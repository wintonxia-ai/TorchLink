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
  recipient: string;
  rfc_message_id: string;
};

export function binding(p: Principal) {
  return [p.caller_subject, p.box.sender_address, p.box.accountId, p.box.identityId];
}

export const owner = "caller_subject=$1 and sender_address=$2 and account_id=$3 and identity_id=$4";
export const columns = `effect_key,action_id,state,state_version,error_code,intent_sha256,recipient,rfc_message_id,
  state='claimed' and statement_timestamp() >= claimed_at + interval '30 seconds' as expired`;

export async function find(c: PoolClient, p: Principal, ref: ReturnType<typeof reference>) {
  const { rows } = await c.query<Action>(
    `select ${columns} from tl_ogw.outbound_actions where ${owner} and ${ref.column}=$5`,
    [...binding(p), ref.value],
  );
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

export function lookup(reader: Pool, p: Principal, args: unknown) {
  const ref = reference(args);
  return transaction(reader, true, async (c) => dto(await find(c, p, ref)));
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
    const result = await lookup(reader, authenticate(), args);
    return { isError: false, structuredContent: result, content: [{ type: "text", text: JSON.stringify(result) }] };
  } catch (e) {
    return { isError: true, content: [{ type: "text", text: JSON.stringify(failure(e, true).body) }] };
  }
}
