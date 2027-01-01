import assert from "node:assert/strict";
import { setTimeout as pause } from "node:timers/promises";
import { database } from "./database.mjs";
import { fixture, key, launch, mail, message, sender, settings, upgradeSql } from "./fixtures.mjs";
import { reportRecipients, verifyRecord } from "./recipients.mjs";
import { bootCases } from "./startup.mjs";
import { assertWire } from "./wire.mjs";

const base = "/v1/outbound/";
const actions = `${base}actions/`;
const revoke = `${base}revocations`;
const noStore = ["action_id", "effect_key", "error_code", "state", "state_version"];
const config = settings();

async function stats(admin) {
  await pause(1150);
  await admin.query("select pg_stat_clear_snapshot()");
  const r = await admin.query(`select sum(n_tup_ins+n_tup_upd+n_tup_del)::int n
    from pg_stat_user_tables where schemaname='tl_ogw'`);
  return r.rows[0].n;
}

async function suite(admin, request, count, { n, wait, arm, events }) {
  const query = async (sql, args) => (await admin.query(sql, args)).rows;
  const row = async (i) =>
    (await query("select * from tl_ogw.outbound_actions where effect_key=$1", [i.effect_key]))[0];
  const send = (i, status) => request("send", `${base}send`, i, status);
  const get = (i, status = 200, scope = "lookup") => request(scope, actions + i.effect_key, undefined, status);
  const reconcile = (i, status) => request("reconcile", `${actions}${i.effect_key}/reconcile`, {}, status);
  const mcp = async (args) => {
    const result = await request(
      "lookup",
      "/mcp",
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "torchlink_lookup_action", arguments: args },
      },
      200,
    );
    const r = result.body.result;
    assert.equal(r.content.length, 1);
    const text = JSON.parse(r.content[0].text);
    if (r.isError) assert.deepEqual(Object.keys(text).sort(), ["code", "message", "retryable"]);
    else assert.deepEqual(r.structuredContent, text);
    return text;
  };
  const audit = async (i) =>
    (
      await query(
        `select event_type from tl_ogw.audit_events a
    join tl_ogw.outbound_actions x using(action_id) where x.effect_key=$1 order by a.state_version`,
        [i.effect_key],
      )
    ).map((r) => r.event_type);

  assert.deepEqual((await request(null, "/health/live", undefined, 200)).body, { live: true });
  assert.deepEqual((await request(null, "/health/ready", undefined, 200)).body, { ready: true });
  await request(null, actions + key(), undefined, 401);
  await request("lookup", `${base}send`, message(), 403);
  await send({ ...message(), attachments: [1] }, 400);
  await send({ ...message(), callerSubject: "other" }, 400);
  await send({ ...message(), caller_subject: "other" }, 400);
  await send({ ...message(), recipient: sender }, 403);

  await pause(3100);
  const i = message();
  const start = events.length;
  const replies = await Promise.all(Array.from({ length: 16 }, () => send(i)));
  verifyRecord(events, "accepted", 0);
  assert(replies.every((r) => [200, 202].includes(r.status)));
  const accepted = replies.filter((r) => r.status === 200).length;
  assert(accepted >= 1 && new Set(replies.map((r) => r.body.action_id)).size === 1);
  const a = await row(i);
  assert(a.state === "accepted" && a.jmap_email_id && a.jmap_submission_id && a.intent_sha256.length === 32);
  assert.equal((await query("select count(*) from tl_ogw.outbound_actions"))[0].count, "1");
  assert.deepEqual(await audit(i), ["registered", "claimed", "accepted_direct"]);
  assert.deepEqual(
    events.slice(start).filter((e) => ["claimed", "jmap", "batch"].includes(e)),
    ["jmap", "jmap", "claimed", "jmap", "batch"],
  );
  assert.equal(n("batch"), 1);
  assertWire(events.slice(start));
  reportRecipients(events.slice(start), 1);
  await count(a.rfc_message_id, 1);
  const before = n("jmap");
  const conflict = await send(message(i.effect_key, "other subject"), 409);
  assert.equal(conflict.body.code, "INTENT_MISMATCH");
  assert.equal(before, n("jmap"));
  console.log(
    "parallel=16 http200=%d http202=%d actions=1 batch=1 inbox=1 digest_bytes=32 conflict=409",
    accepted,
    16 - accepted,
  );

  await pause(3100);
  const lostStart = events.length;
  await arm("dropReceipt");
  const lost = message();
  const uncertain = await send(lost, 202);
  verifyRecord(events, "reconcile_pending", 0);
  assert.equal(uncertain.body.error_code, "UNCONFIRMED");
  assert.deepEqual(await mcp({ effect_key: lost.effect_key }), (await get(lost)).body);
  assert.equal(n("receiptDropped"), 1);
  assertWire(events.slice(lostStart));
  reportRecipients(events.slice(lostStart), 1, true);
  const pending = await row(lost);
  assert(pending.jmap_submission_id === null && pending.jmap_email_id === null);
  await arm("normal");
  await count(pending.rfc_message_id, 1);
  assert.equal((await reconcile(lost, 200)).body.state, "accepted");
  verifyRecord(events, "accepted", 0, "reconcile");
  assert.deepEqual(await audit(lost), ["registered", "claimed", "uncertain", "accepted_lookup"]);
  const repaired = await row(lost);
  assert(repaired.jmap_email_id && repaired.jmap_submission_id);
  await reconcile(lost, 200);
  await send(lost, 200);
  assert.equal(n("batch"), 2);
  console.log("dropped_response=202 ids_pre=0 lookup=200 ids_post=2 accepted_lookup=1 inbox=1 resend=0");

  await arm("lostCommit");
  const miss = message();
  assert.equal((await send(miss, 202)).body.error_code, "UNCONFIRMED");
  await arm("normal");
  const missRow = await row(miss);
  assert.equal((await reconcile(miss, 202)).body.error_code, "NO_PROOF");
  await send(miss, 202);
  await count(missRow.rfc_message_id, 0);
  assert.equal(n("batch"), 2);
  console.log("sim_lost_C=202 empty_reconcile=202 NO_PROOF batch_delta=0 inbox=0");

  await arm("pauseClaim");
  const expired = message();
  const locked = n("claimed");
  const outstanding = send(expired, 202);
  await wait("claimed", locked);
  assert.equal((await get(expired)).body.state, "claimed");
  assert.equal((await mcp({ effect_key: expired.effect_key })).state, "claimed");
  await reconcile(expired, 409);
  await admin.query(
    `update tl_ogw.outbound_actions set claimed_at=statement_timestamp()-interval '30 seconds'
    where effect_key=$1 and state='claimed'`,
    [expired.effect_key],
  );
  const prevStats = await stats(admin);
  const probes = ["jmap", "writerAction", "readOnly", "readerSelect", "otherReader"];
  const initial = probes.map(n);
  const ref = { effect_key: i.effect_key };
  const byId = { action_id: a.action_id };
  const expected = (await get(i)).body;
  assert.deepEqual(Object.keys(expected).sort(), noStore);
  for (let iter = 0; iter < 8; iter++) {
    assert.deepEqual((await get(i)).body, expected);
    assert.deepEqual((await request("lookup", `${actions}by-id/${a.action_id}`, undefined, 200)).body, expected);
    assert.deepEqual(await mcp(ref), expected);
    assert.deepEqual(await mcp(byId), expected);
  }
  const projected = (await get(expired)).body;
  assert.equal(projected.error_code, "CLAIM_EXPIRED");
  assert.equal(projected.state_version, "2");
  assert.deepEqual(await mcp({ effect_key: expired.effect_key }), projected);
  assert.equal((await get({ effect_key: key() }, 404)).body.code, "NOT_FOUND");
  assert.equal((await mcp({ effect_key: key() })).code, "NOT_FOUND");
  assert.equal((await mcp({ ...ref, ...byId })).code, "INVALID_REQUEST");
  for (const scope of [5, 6]) {
    await get(i, 404, scope);
    await request(scope, `${actions}by-id/${a.action_id}`, undefined, 404);
  }
  const delta = (await stats(admin)) - prevStats;
  const counts = probes.map((tag, j) => n(tag) - initial[j]);
  assert.deepEqual(counts, [0, 0, 41, 41, 0]);
  assert.equal(delta, 0);
  assert.equal((await row(expired)).state, "claimed");
  console.log(
    "GET+MCP reader_RO=%d SELECT=%d writer=0 tuple_delta=%d jmap=0 cache=no-store empty=404 foreign=404 expired=projected",
    counts[2],
    counts[3],
    delta,
  );
  await reconcile(expired, 202);
  await arm("continue");
  await outstanding;
  assert.equal(n("batch"), 2);

  await arm("disconnect");
  await request(null, "/health/ready", undefined, 503);
  await request(null, "/health/live", undefined, 200);
  await send(message(), 503);
  assert.equal((await reconcile(miss, 202)).body.error_code, "LOOKUP_FAILED");
  await arm("normal");
  await request(null, "/health/ready", undefined, 200);
  assert(/^ogw_dev_[a-f0-9]{20}$/.test(admin.database));
  await admin.query(`revoke connect on database ${admin.database} from tl_ogw_writer,tl_ogw_reader`);
  try {
    await admin.query(`select pg_terminate_backend(pid) from pg_stat_activity where datname=current_database()
      and usename in ('tl_ogw_writer','tl_ogw_reader')`);
    await request(null, "/health/ready", undefined, 503);
    await request(null, "/health/live", undefined, 200);
    await send(message(), 503);
    assert.equal((await get(i, 503)).body.retryable, true);
  } finally {
    await admin.query(`grant connect on database ${admin.database} to tl_ogw_writer,tl_ogw_reader`);
  }
  await request(null, "/health/ready", undefined, 200);
  console.log(
    "isolate_tls+own_db ready=503 live=200 send=503 recover=200 GET_retryable=true disconnect_reconcile=LOOKUP_FAILED",
  );

  await arm("pauseClaim");
  const late = message();
  const prev = n("claimed");
  const beforeV = n("jmap");
  const atGate = send(late, 403);
  await wait("claimed", prev);
  assert.equal(n("jmap") - beforeV, 2);
  await arm("blackhole");
  const preparing = message();
  const inPrep = send(preparing, 403);
  await wait("jmap", beforeV + 2);
  assert.equal((await get(preparing)).body.state, "pending");
  assert.equal((await mcp({ effect_key: preparing.effect_key })).state, "pending");
  const target = { caller_subject: "sandbox/a" };
  const v = await request("revoke:caller", revoke, target, 201);
  await arm("continue");
  assert.equal((await atGate).body.code, "REVOKED");
  assert.equal((await inPrep).body.code, "REVOKED");
  assert.equal(n("jmap") - beforeV, 3);
  assert.equal(n("batch"), 2);
  assert.deepEqual((await request("revoke:caller", revoke, target, 200)).body, v.body);
  const beforePre = n("jmap");
  const pre = message();
  assert.equal((await send(pre, 403)).body.code, "REVOKED");
  await send(pre, 403);
  assert.equal((await get(pre)).body.state, "rejected");
  assert.equal((await mcp({ effect_key: pre.effect_key })).state, "rejected");
  await send(i, 200);
  await request("revoke:sender", revoke, { sender_address: sender }, 201);
  assert.deepEqual((await get(i)).body, expected);
  assert.equal(n("jmap") - beforePre, 0);
  assert.equal((await query("select count(*) from tl_ogw.audit_events where event_type='revoked'"))[0].count, "2");
  for (const input of [pre, late, miss, expired, preparing]) await count((await row(input)).rfc_message_id, 0);
  for (const input of [i, lost]) await count((await row(input)).rfc_message_id, 1);
  console.log(
    "C_before_B=403 prep_reads=2 batch_delta=0 prerevoked=403 jmap=0 post_B=accepted revoke=201/200 audit=2_targets",
  );
  console.log("during_prep=403 reads_started=1 writes=0 GET+MCP_states=5");
  console.log("total_batches=2 final_inbox_counts=[1,1,0,0,0,0,0] no_resubmission=true");
}

async function main() {
  const mailbox = await mail(config.stalwart);
  await database(config.postgres, async (admin, writer, reader) => {
    const upgraded = process.argv.includes("--upgrade");
    if (upgraded) await admin.query(upgradeSql());
    await fixture(writer, reader, mailbox.env, async (env, request, port) => {
      await bootCases(admin, env, port, upgraded);
      await launch(env, port, "native", "normal", (state) => suite(admin, request, mailbox.count, state));
    });
  });
}

main().catch((e) => {
  console.error(
    "E2E_FAILED",
    e.code,
    e.stack
      .split("\n")
      .filter((l) => l.includes("at ") && l.includes("/test/"))
      .map((l) => l.split("/test/").pop()),
  );
  if (e.code === "ERR_ASSERTION" && [e.actual, e.expected].every((x) => typeof x === "number"))
    console.error(e.actual, e.expected);
  process.exitCode = 1;
});
