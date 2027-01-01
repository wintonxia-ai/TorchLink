import type { Pool } from "pg";
import type { Config, Principal } from "./config.js";
import { evidence, getLimit } from "./jmap.js";
import { cas, duplicate, read, write } from "./ledger.js";
import { type Action, dto } from "./lookup.js";
import { prove } from "./proof.js";
import { check, Fault } from "./protocol.js";

type Reason = "NO_PROOF" | "CONFLICT" | "LOOKUP_FAILED";

export async function reconcile(config: Config, db: Pool, p: Principal, key: string) {
  const a = await write(db, async (c) => {
    const row = await read(c, p, key);
    if (row.expired)
      return (await cas(c, p, row, { state: "reconcile_pending", event: "uncertain", reason: "CLAIM_EXPIRED" })).action;
    return row;
  });
  if (a.state === "accepted") return { status: 200, body: dto(a) };
  if (a.state !== "reconcile_pending") throw new Fault("NOT_RECONCILABLE");
  const end = performance.now() + 5000;
  const signal = AbortSignal.timeout(5000);
  const proof = await prove(
    p.box,
    a,
    getLimit(p.box) || 1,
    (method, args) => {
      if (p.slot && !p.box.auth) p.box.auth = p.slot();
      check(performance.now() < end);
      return evidence(config, p.box, method, args, signal);
    },
    end,
  );
  const unresolved = (reason: Reason) => {
    if (reason === "CONFLICT") console.error("PROOF_CONFLICT");
    return write(db, (c) => cas(c, p, a, { state: "reconcile_pending", event: "unresolved", reason }));
  };
  let action: Action;
  try {
    action = (
      proof.reason
        ? await unresolved(proof.reason)
        : await write(db, (c) => cas(c, p, a, { state: "accepted", event: "accepted_lookup", ...proof }))
    ).action;
  } catch (e) {
    action = duplicate(e) ? (await unresolved("CONFLICT")).action : await write(db, (c) => read(c, p, key));
  }
  return { status: action.state === "accepted" ? 200 : 202, body: dto(action) };
}
