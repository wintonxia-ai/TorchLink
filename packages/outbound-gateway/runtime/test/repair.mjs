import assert from "node:assert/strict";
import { Pool } from "pg";
import { blocked, register, revoke, watch } from "../dist/ledger.js";
import { database } from "./database.mjs";
import { fixture, launch, mail, message, settings } from "./fixtures.mjs";

async function exercise(admin, request, count, { arm, n, wait }) {
  const send = (i) => request("send", "/v1/outbound/send", i);
  const revoke = () => request("revoke:caller", "/v1/outbound/revocations", { caller_subject: "sandbox/a" }, 503);
  const query = async (sql, args) => (await admin.query(sql, args)).rows;
  const row = async (i) =>
    (await query("select * from tl_ogw.outbound_actions where effect_key=$1", [i.effect_key]))[0];
  const failures = [];
  async function verify(name, fn) {
    try {
      await fn();
      console.log(name, "PASS");
    } catch (e) {
      failures.push(name);
      console.log(
        name,
        "FAIL",
        e.code,
        e.stack
          .split("\n")
          .find((line) => line.includes("repair.mjs:"))
          ?.split("repair.mjs:")
          .pop(),
      );
    }
  }
  async function noRetry(i, before) {
    await send(i);
    assert.equal(n("batch"), before);
    const a = await row(i);
    assert.equal(a.state, "reconcile_pending");
    assert(a.jmap_email_id === null && a.jmap_submission_id === null);
    assert.equal(await count(a.rfc_message_id, 0), 0);
  }
  const held = message();
  await verify("P1-01", async () => {
    await arm("holdWrite");
    const before = n("batch");
    const pending = send(held);
    await wait("callbackPending");
    assert(/^ogw_dev_[a-f0-9]{20}$/.test(admin.database));
    const locks = await query(`select pid from pg_locks join pg_stat_activity using(pid)
      where datname=current_database() and usename='tl_ogw_writer' and locktype='advisory'
        and granted and classid=7710 and objid=1 and objsubid=2`);
    assert.equal(locks.length, 1);
    const [killed] = await query(
      `select pg_terminate_backend(pid) ok from pg_stat_activity
      where pid=$1 and datname=current_database() and usename='tl_ogw_writer'`,
      [locks[0].pid],
    );
    assert(killed.ok);
    const response = await pending;
    console.log(
      "held_write pg_error=%d pending_callback=%d destroyed_same_error=%d status=%d reason=%s attempts=%d",
      n("pgError"),
      n("callbackPending"),
      n("destroyedOnError"),
      response.status,
      response.body.error_code,
      n("batch") - before,
    );
    assert.equal(response.status, 202);
    assert.equal(response.body.error_code, "UNCONFIRMED");
    await noRetry(held, before + 1);
    assert.equal(n("pgError"), 1);
    assert.equal(n("callbackPending"), 1);
    assert.equal(n("destroyedOnError"), 1);
    assert.equal(n("stillWritable"), 0);
  });

  for (const mode of ["badEnvelope", "badMessageId"])
    await verify(`P1-02 ${mode}`, async () => {
      const i = message(),
        before = n("batch"),
        alerts = n("RECEIPT_UNCONFIRMED");
      await arm(mode);
      const response = await send(i);
      console.log(
        "sim_receipt %s status=%d state=%s alerts=%d",
        mode,
        response.status,
        response.body.state,
        n("RECEIPT_UNCONFIRMED") - alerts,
      );
      assert.equal(response.status, 202);
      assert.equal(response.body.error_code, "UNCONFIRMED");
      await noRetry(i, before + 1);
      assert.equal(n("RECEIPT_UNCONFIRMED") - alerts, 1);
    });

  for (const mode of ["proofIdentity", "proofEnvelope"])
    await verify(`P1-03 ${mode}`, async () => {
      const previous = await row(held);
      const before = n("batch"),
        alerts = n("PROOF_CONFLICT"),
        items = n("sameEmail"),
        later = n("nextPageFailed");
      await arm(mode);
      const response = await request("reconcile", `/v1/outbound/actions/${held.effect_key}/reconcile`, {}, 202);
      const a = await row(held);
      const events = await query(
        `select event_type,reason from tl_ogw.audit_events where action_id=$1 and state_version=$2`,
        [a.action_id, a.state_version],
      );
      console.log(
        "sim_proof %s status=%d reason=%s next_failure_reached=%d alerts=%d audit=%d",
        mode,
        response.status,
        response.body.error_code,
        n("nextPageFailed") - later,
        n("PROOF_CONFLICT") - alerts,
        events.length,
      );
      assert.equal(n("sameEmail") - items, 1);
      assert.equal(n("nextPageFailed") - later, 0);
      assert.equal(response.body.error_code, "CONFLICT");
      assert.equal(a.error_code, "CONFLICT");
      assert.equal(BigInt(a.state_version), BigInt(previous.state_version) + 1n);
      assert.deepEqual(events, [{ event_type: "unresolved", reason: "CONFLICT" }]);
      assert.equal(n("PROOF_CONFLICT") - alerts, 1);
      assert.equal(n("unexpectedMethod"), 0);
      await noRetry(held, before);
    });

  await verify("P2-01", async () => {
    const prev = n("claimed"),
      before = n("batch");
    await arm("pauseClaim");
    const old = send(message());
    await wait("claimed", prev);
    await admin.query("revoke select,insert on tl_ogw.revocations from tl_ogw_writer");
    try {
      await Promise.all([revoke(), revoke()]);
    } finally {
      await admin.query("grant select,insert on tl_ogw.revocations to tl_ogw_writer");
    }
    await arm("continue");
    const original = await old;
    await arm("lostCommit");
    const fresh = await send(message());
    console.log(
      "failed_V unresolved=%d old=%s new=%s attempts=%d",
      n("REVOCATION_UNRESOLVED"),
      original.body.code,
      fresh.body.error_code ?? fresh.body.code,
      n("batch") - before,
    );
    assert.equal(n("REVOCATION_UNRESOLVED"), 2);
    assert.equal(original.status, 503);
    assert.equal(original.body.code, "GUARD_FAILED");
    assert.equal(fresh.status, 202);
    assert.equal(fresh.body.error_code, "UNCONFIRMED");
    assert.equal(n("batch"), before);
    assert.equal((await query("select count(*) from tl_ogw.revocations"))[0].count, "0");
  });
  assert.equal(failures.length, 0);
}

// Only the outages and scheduling are injected. All successful transactions use the sandbox primary.
async function recovery(writer, env) {
  const pool = new Pool({ connectionString: writer, max: 1, connectionTimeoutMillis: 3000 });
  const p = { sub: "sandbox/a", caller_subject: "sandbox/a", box: JSON.parse(env.OGW_BOXES)[0] };
  const caller = (db) => revoke(db, p, "caller_subject", p.caller_subject);
  const outage = {
    connect: async () => {
      throw Error("offline");
    },
  };
  const fail = () => assert.rejects(caller(outage), { code: "UNAVAILABLE" });
  const old = watch(p);
  try {
    const key = message();
    await register(pool, p, key);
    await fail();
    assert(old.signal.aborted && blocked(p));
    assert.equal((await register(pool, p, key)).won, false);
    assert(blocked(p), "replay did not read revocations");
    await assert.rejects(register(outage, p, message()));
    assert(blocked(p), "a failed registration cannot clear a block");

    // Two registrations captured the old generation. Neither can clear the newer failure.
    const gate = Promise.withResolvers();
    const queued = {
      connect: async () => {
        await gate.promise;
        return pool.connect();
      },
    };
    const stale = [register(queued, p, message()), register(queued, p, message())];
    await fail();
    gate.resolve();
    await Promise.all(stale);
    assert(blocked(p), "newer failure survived stale completions");

    // Resolve the old generation twice during an in-flight V. Its live count must still block.
    const resume = Promise.withResolvers();
    const live = caller({
      connect: async () => {
        await resume.promise;
        return pool.connect();
      },
    });
    const interrupted = watch(p);
    try {
      assert(interrupted.signal.aborted);
      await Promise.all([register(pool, p, message()), register(pool, p, message())]);
      assert(blocked(p), "live V must remain blocked");
    } finally {
      resume.resolve();
      assert.equal((await live).status, 201);
      interrupted.release();
    }
    assert(!blocked(p) && old.signal.aborted && interrupted.signal.aborted);
    await fail();
    const rejected = await register(pool, p, message());
    assert(!rejected.won && rejected.action.error_code === "REVOKED");
    assert(!blocked(p) && old.signal.aborted);
    const saved = await pool.query("select count(*) from tl_ogw.revocations");
    assert.equal(saved.rows[0].count, "1");
    console.log("P2-01 recovery PASS replay_preserved=1 stale_pair=1 live_preserved=1 aborted=2 durable=1");
  } finally {
    old.release();
    await pool.end();
  }
}

async function main() {
  const config = settings();
  const mailbox = await mail(config.stalwart);
  await database(config.postgres, async (admin, writer, reader) => {
    await fixture(writer, reader, mailbox.env, async (env, request, port) => {
      await launch(env, port, "repairs", "normal", (state) => exercise(admin, request, mailbox.count, state));
      await recovery(writer, env);
    });
  });
}
main().catch((e) => {
  console.error("REPAIR_FAILED", e.code);
  process.exitCode = 1;
});
