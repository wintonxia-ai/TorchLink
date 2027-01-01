import type { Pool, PoolClient } from "pg";
import type { Principal } from "./config.js";
import { transaction } from "./database.js";
import { type Code, check, failure, reference } from "./protocol.js";

export type Action = {
  effect_key: string;
  action_id: string;
  state: "pending" | "claimed" | "accepted" | "rejected" | "reconcile_pending";
  state_version: string;
  error_code: Code | "UNCONFIRMED" | "CLAIM_EXPIRED" | "CONFLICT" | "NO_PROOF" | "LOOKUP_FAILED" | null;
  expired: boolean;
  intent_sha256: Buffer;
  r2?: string | null;
  direct?: boolean;
  to_list?: string[];
  cc_list?: string[];
  bcc_list?: string[];
  jmap_submission_id?: string;
  recipient: string;
  rfc_message_id: string;
};

export function binding(p: Principal) {
  return [p.caller_subject, p.box.sender_address, p.box.accountId, p.box.identityId];
}

export const owner = (p: Principal) =>
  "caller_subject=$1 and sender_address=$2 and account_id=$3 and identity_id=$4" +
  (p.space ? ` and space_key='${p.space}'` : p.upgraded ? " and space_key is null" : "");
export const columns = (p: Principal) => `effect_key,action_id,state,state_version,error_code,intent_sha256,recipient,
  ${p.upgraded ? "to_list,cc_list,bcc_list,jmap_submission_id,coalesce(wire_id,rfc_message_id) as rfc_message_id" : "rfc_message_id"},
  state='claimed' and statement_timestamp() >= claimed_at + interval '30 seconds' as expired`;

export async function bindingRow(c: PoolClient, p: Principal) {
  const sql = "select * from tl_ogw.v2_bindings where space_key=$1 and caller_subject=$2 and sender_address=$3";
  return (await c.query(sql, [p.space, p.caller_subject, p.box.sender_address])).rows[0];
}
export async function resolveBox(c: PoolClient, p: Principal) {
  if (!p.space || p.box.accountId) return;
  const row = await bindingRow(c, p);
  check(row && row.policy_id === p.rule?.policy_id, p.scope === "lookup" ? "NOT_FOUND" : "UNAVAILABLE");
  Object.assign(p.box, { accountId: row.account_id, identityId: row.identity_id });
}

export async function find(c: PoolClient, p: Principal, ref: ReturnType<typeof reference>) {
  await resolveBox(c, p);
  const owned = `select ${columns(p)} from tl_ogw.outbound_actions where ${owner(p)} and ${ref.column}=$5`;
  const joined = `select x.*,e.reason as r2 from (${owned}) x left join tl_ogw.audit_events e
    on e.action_id=x.action_id and e.state_version=x.state_version and e.event_type in ('accepted_direct','accepted_lookup')`;
  const { rows } = await c.query<Action>(p.space ? joined : owned, [...binding(p), ref.value]);
  check(rows[0], "NOT_FOUND");
  return rows[0];
}

export function dto(a: Action) {
  return {
    effect_key: a.effect_key,
    action_id: a.action_id,
    state: a.expired ? "reconcile_pending" : a.state,
    state_version: a.state_version,
    error_code: a.expired ? "CLAIM_EXPIRED" : a.error_code,
  };
}

export function view(a: Action, p: Principal) {
  const action = dto(a);
  if (!p.claims?.view) return { action };
  if (a.state !== "accepted") return { action, recipient_summary: null };
  const n = targets(a).length;
  const code = a.r2?.length === n + 3 && /^R2:[ARU]+$/.test(a.r2) ? a.r2.slice(3) : "";
  const accepted = code.match(/A/g)?.length ?? 0;
  const failed = code.match(/R/g)?.length ?? 0;
  const unknown = n - accepted - failed;
  const all = accepted === n ? "all_accepted" : failed === n ? "all_failed" : "all_unknown";
  const part = unknown ? (failed ? "failed_unknown" : "some_unknown") : "mixed";
  const result = [accepted, failed, unknown].includes(n) ? all : part;
  return { action, recipient_summary: { accepted, failed, unknown, result } };
}
export const targets = (a: Action) => a.to_list?.concat(a.cc_list ?? [], a.bcc_list ?? []) ?? [a.recipient];
export function lookup(reader: Pool, p: Principal, args: unknown, mcp = false) {
  const ref = reference(args);
  return transaction(reader, true, async (c) => {
    const a = await find(c, p, ref);
    return p.claims?.view && !mcp ? view(a, p) : dto(a);
  });
}

export const tool = {
  name: "torchlink_lookup_action",
  annotations: { readOnlyHint: true },
  description: "Read an outbound action by one key or ID.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    properties: { effect_key: { type: "string" }, action_id: { type: "string" } },
    oneOf: [{ required: ["effect_key"] }, { required: ["action_id"] }],
  },
};

export async function lookupTool(reader: Pool, authenticate: () => Principal, args: unknown) {
  try {
    const result = await lookup(reader, authenticate(), args, true);
    return { isError: false, structuredContent: result, content: [{ type: "text", text: JSON.stringify(result) }] };
  } catch (e) {
    return { isError: true, content: [{ type: "text", text: JSON.stringify(failure(e, true).body) }] };
  }
}
