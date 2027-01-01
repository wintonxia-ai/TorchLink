import type { Pool, PoolClient } from "pg";
import type { Principal } from "./config.js";
import { transaction } from "./database.js";
import { type Action, binding, columns, find, owner, resolveBox } from "./lookup.js";
import { check, Fault, type Intent } from "./protocol.js";

export function write<T>(db: Pool, fn: (c: PoolClient) => Promise<T>) {
  return transaction(db, false, fn);
}

export function read(c: PoolClient, p: Principal, key: string) {
  return find(c, p, { column: "effect_key", value: key });
}

export function duplicate(e: unknown) {
  return e instanceof Error && "code" in e && e.code === "23505";
}

async function audit(c: PoolClient, p: Principal, a: Action, event: string) {
  await c.query(
    `insert into tl_ogw.audit_events(actor_subject,event_type,action_id,state_version,reason)
    values($1,$2,$3,$4,$5)`,
    [p.sub, event, a.action_id, a.state_version, a.r2 ?? a.error_code],
  );
}

type Change = {
  state: Action["state"];
  event: string;
  reason?: Action["error_code"];
  email?: string;
  submission?: string;
};
export async function cas(c: PoolClient, p: Principal, old: Action, change: Change) {
  const { rows } = await c.query<Action>(
    `update tl_ogw.outbound_actions set
    state=$9,state_version=state_version+1,updated_at=clock_timestamp(),error_code=$10,
    claimed_at=case when $9='claimed' then clock_timestamp() else claimed_at end,
    jmap_email_id=$11,jmap_submission_id=$12
    where ${owner(p)} and effect_key=$5 and action_id=$6 and state=$7 and state_version=$8
    returning ${columns(p)}`,
    [
      ...binding(p),
      old.effect_key,
      old.action_id,
      old.state,
      old.state_version,
      change.state,
      change.reason,
      change.email,
      change.submission,
    ],
  );
  if (!rows.length) return { won: false, action: await read(c, p, old.effect_key) };
  if (p.space && change.state === "accepted") {
    check(old.r2 && /^[ARU?]+$/.test(old.r2));
    rows[0].r2 = "R2:" + old.r2.replaceAll("?", "U");
  }
  await audit(c, p, rows[0], change.event);
  if (rows[0].r2) {
    const action = await read(c, p, old.effect_key);
    return { won: true, action: { ...action, direct: change.event === "accepted_direct" } };
  }
  return { won: true, action: rows[0] };
}

export function reject(c: PoolClient, p: Principal, a: Action, reason: "PREP_FAILED" | "GUARD_FAILED" | "REVOKED") {
  return cas(c, p, a, { state: "rejected", event: "rejected", reason });
}

export async function revoked(c: PoolClient, p: Principal) {
  const result = await c.query(
    `select 1 from tl_ogw.revocations where
    (target_kind='sender_address' and target_value=$1) or
    (target_kind='caller_subject' and target_value=$2)`,
    [p.box.sender_address, p.caller_subject],
  );
  return !!result.rowCount;
}

export async function register(db: Pool, p: Principal, i: Intent) {
  const replay = (action: Action) => {
    check(action.intent_sha256.toString("hex") === i.intent_sha256, "INTENT_MISMATCH");
    return { won: false, action };
  };
  const clearVerified = snapshot(targets(p));
  let checked = false;
  try {
    const outcome = await write(db, async (c) => {
      await resolveBox(c, p);
      const r = i.rich;
      const extra = p.domain ? ",wire_domain,space_key,to_list,cc_list,bcc_list" : "";
      const values = p.domain ? [p.domain, p.space, r?.to, r?.cc, r?.bcc] : [];
      const result = await c.query<Action>(
        `insert into tl_ogw.outbound_actions
        (caller_subject,sender_address,account_id,identity_id,effect_key,recipient,intent_sha256${extra})
        values($1,$2,$3,$4,$5,$6,decode($7,'hex')${extra ? ",$8,$9,$10,$11,$12" : ""})
        on conflict(effect_key) do nothing returning ${columns(p)}`,
        [...binding(p), i.effect_key, i.recipient, i.intent_sha256, ...values],
      );
      if (!result.rowCount) return replay(await read(c, p, i.effect_key));
      const action = result.rows[0];
      await audit(c, p, action, "registered");
      const denied = await revoked(c, p);
      checked = true;
      if (denied) return { won: false, action: (await reject(c, p, action, "REVOKED")).action };
      return { won: true, action };
    });
    if (checked) clearVerified();
    return outcome;
  } catch (e) {
    if (!duplicate(e)) throw e;
    console.error("REGISTRATION_CONFLICT");
    try {
      return replay(await write(db, (c) => read(c, p, i.effect_key)));
    } catch (err) {
      if (err instanceof Fault && err.code === "NOT_FOUND") throw new Fault("UNAVAILABLE");
      throw err;
    }
  }
}

const blocks = new Map<string, number>();
const unresolved = new Map<string, symbol>();

function targets(p: Principal) {
  return [`sender_address:${p.box.sender_address}`, `caller_subject:${p.caller_subject}`];
}

// One primary read under G resolves all prior failures for that target. Never clear a newer failure
// or a live V. Invoke only after a confirmed commit that checked the captured targets.
function snapshot(ids: string[]) {
  const prior = ids.map((id) => [id, unresolved.get(id)] as const);
  return () => {
    for (const [id, ticket] of prior) {
      if (ticket && unresolved.get(id) === ticket) unresolved.delete(id);
    }
  };
}

const active = new Set<{ p: Principal; stop: AbortController }>();

// Retain the cancellation on this invocation even if V later fails and its counter clears.
export function watch(p: Principal) {
  const entry = { p, stop: new AbortController() };
  active.add(entry);
  // A fresh registration can verify old failures. A live V always cancels this invocation.
  if (targets(p).some((id) => blocks.has(id))) entry.stop.abort();
  return { signal: entry.stop.signal, release: () => active.delete(entry) };
}
export function blocked(p: Principal) {
  return targets(p).some((id) => blocks.has(id) || unresolved.has(id));
}

export async function revoke(db: Pool, p: Principal, kind: string, value: string) {
  const id = `${kind}:${value}`;
  blocks.set(id, (blocks.get(id) ?? 0) + 1);
  for (const { p: subject, stop } of active) {
    if (targets(subject).includes(id)) stop.abort();
  }
  const clearVerified = snapshot([id]);
  try {
    const result = await write(db, async (c) => {
      const saved = await c.query(
        `insert into tl_ogw.revocations(target_kind,target_value) values($1,$2)
        on conflict(target_kind,target_value) do nothing returning revoked_at,revocation_epoch`,
        [kind, value],
      );
      const row =
        saved.rows[0] ??
        (
          await c.query(
            `select revoked_at,revocation_epoch from tl_ogw.revocations
        where target_kind=$1 and target_value=$2`,
            [kind, value],
          )
        ).rows[0];
      if (saved.rowCount)
        await c.query(
          `insert into tl_ogw.audit_events(actor_subject,event_type,revocation_epoch)
        values($1,'revoked',$2)`,
          [p.sub, row.revocation_epoch],
        );
      return { status: saved.rowCount ? 201 : 200, body: { [kind]: value, ...row } };
    });
    clearVerified();
    return result;
  } catch {
    try {
      await write(db, (c) =>
        c.query("select 1 from tl_ogw.revocations where target_kind=$1 and target_value=$2", [kind, value]),
      );
      clearVerified();
    } catch {
      unresolved.set(id, Symbol());
      console.error("REVOCATION_UNRESOLVED");
    }
    throw new Fault("UNAVAILABLE");
  } finally {
    const count = blocks.get(id) ?? 1;
    if (count === 1) blocks.delete(id);
    else blocks.set(id, count - 1);
  }
}
