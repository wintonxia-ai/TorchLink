import { setTimeout as pause } from "node:timers/promises";
import type { Pool } from "pg";
import { type Config, current, type Principal } from "./config.js";
import { CommitUnknown, connected } from "./database.js";
import { prepare, receipt } from "./jmap.js";
import { blocked, cas, read, register, reject, revoked, watch, write } from "./ledger.js";
import { type Action, dto } from "./lookup.js";
import { check, Fault, type Intent } from "./protocol.js";

function result(a: Action) {
  if (a.state === "rejected") {
    const code = a.error_code;
    if (code === "REVOKED" || code === "PREP_FAILED" || code === "GUARD_FAILED") throw new Fault(code);
    throw new Fault("UNAVAILABLE");
  }
  return { status: a.state === "accepted" ? 200 : 202, body: dto(a) };
}

async function settle(db: Pool, p: Principal, a: Action, proof?: ReturnType<typeof receipt>) {
  const load = () => write(db, (c) => read(c, p, a.effect_key));
  try {
    return (
      await write(db, (c) =>
        cas(
          c,
          p,
          a,
          proof
            ? { state: "accepted", event: "accepted_direct", ...proof }
            : { state: "reconcile_pending", event: "uncertain", reason: "UNCONFIRMED" },
        ),
      )
    ).action;
  } catch {
    const row = await load();
    if (proof && row.state === "claimed" && row.state_version === a.state_version) {
      console.error("ACCEPTANCE_UNCONFIRMED");
      return (
        await write(db, (c) =>
          cas(c, p, row, { state: "reconcile_pending", event: "uncertain", reason: "UNCONFIRMED" }),
        )
      ).action;
    }
    return row;
  }
}

async function admission(db: Pool, p: Principal, pending: Action, prepared: boolean, stop: AbortSignal) {
  const limit = performance.now() + 1500;
  while (true) {
    const decision = await write(db, async (c) => {
      if (await revoked(c, p)) return reject(c, p, pending, "REVOKED");
      if (blocked(p) && performance.now() < limit) return null;
      if (blocked(p) || stop.aborted) return reject(c, p, pending, "GUARD_FAILED");
      if (!prepared) return reject(c, p, pending, "PREP_FAILED");
      return cas(c, p, pending, { state: "claimed", event: "claimed" });
    });
    if (decision) return decision;
    await pause(10);
  }
}

type Channel = Awaited<ReturnType<typeof prepare>>;

async function transmit(db: Pool, p: Principal, a: Action, wire: Channel, cancelled: () => boolean) {
  const end = performance.now() + 5000;
  const timer = setTimeout(wire.abort, 5000);
  try {
    while (true) {
      const decision = await write(db, async (c) => {
        const row = await read(c, p, a.effect_key);
        if (row.action_id !== a.action_id || row.state !== "claimed" || row.state_version !== a.state_version)
          return row;
        if (await revoked(c, p)) return (await reject(c, p, row, "REVOKED")).action;
        if (blocked(p) && performance.now() < end - 100) return null;
        // Synchronously stop any cancellable I/O if the lock connection fails during the first write.
        c.once("error", wire.abort);
        try {
          check(connected(c), "UNAVAILABLE");
          if (blocked(p) || row.expired || cancelled() || !current(p) || !wire.ready() || performance.now() >= end) {
            return (await reject(c, p, row, "GUARD_FAILED")).action;
          }
          // No yield between the final local guard and B. G spans the write callback.
          await wire.write();
          check(connected(c), "UNAVAILABLE");
        } catch (e) {
          wire.abort();
          throw e;
        } finally {
          c.off("error", wire.abort);
        }
        return undefined;
      });
      if (decision === null) {
        await pause(10);
        continue;
      }
      if (decision) return decision;
      const payload = await wire.reply;
      check(performance.now() < end);
      let proof: ReturnType<typeof receipt>;
      try {
        proof = receipt(payload, p.box, a.rfc_message_id);
      } catch (e) {
        console.error("RECEIPT_UNCONFIRMED");
        throw e;
      }
      return settle(db, p, a, proof);
    }
  } catch {
    wire.abort();
    if (wire.attempted()) return settle(db, p, a);
    const row = await write(db, (c) => read(c, p, a.effect_key));
    if (row.state !== "claimed") return row;
    return (await write(db, async (c) => reject(c, p, row, (await revoked(c, p)) ? "REVOKED" : "GUARD_FAILED"))).action;
  } finally {
    clearTimeout(timer);
  }
}

export async function send(config: Config, db: Pool, p: Principal, input: Intent, cancelled: () => boolean) {
  const stop = watch(p);
  let wire: Channel | undefined;
  try {
    const first = await register(db, p, input).catch(async (e) => {
      if (!(e instanceof CommitUnknown)) throw e;
      const action = await write(db, (c) => read(c, p, input.effect_key)).catch(() => {
        throw new Fault("UNAVAILABLE");
      });
      check(action.intent_sha256.toString("hex") === input.intent_sha256, "INTENT_MISMATCH");
      return { won: false, action };
    });
    if (!first.won) return result(first.action);
    try {
      wire = await prepare(config, p.box, input, first.action.rfc_message_id, stop.signal);
    } catch {
      console.error("PREPARATION_STOPPED");
    }
    let claim: Awaited<ReturnType<typeof admission>>;
    try {
      claim = await admission(db, p, first.action, !!wire, stop.signal);
    } catch (e) {
      if (!(e instanceof CommitUnknown)) throw e;
      const row = await write(db, (c) => read(c, p, input.effect_key));
      return result(row.state === "claimed" ? await settle(db, p, row) : row);
    }
    if (!claim.won || claim.action.state !== "claimed" || !wire) return result(claim.action);
    return result(await transmit(db, p, claim.action, wire, () => cancelled() || stop.signal.aborted));
  } finally {
    stop.release();
    wire?.abort();
  }
}
