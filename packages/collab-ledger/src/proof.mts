import { createHash } from "node:crypto"
import { check, required, missing, type Event, type Fact, type Observations, type Proofs } from "./types.mjs"
import { fields, matches } from "./parse.mjs"
import { anchor, digest, subject } from "./validate.mjs"

export function H(data: Buffer | string) {
  return createHash("sha256").update(data).digest("hex")
}
export function J(value: unknown) {
  return JSON.stringify(value, (_, item) => {
    if (!item || typeof item !== "object" || Array.isArray(item)) return item
    return Object.fromEntries(Object.keys(item).sort().map(k => [k, item[k]]))
  })
}
export function proofs(p: Proofs) {
  fields(p, "origin documents")
  check(Array.isArray(p.origin) && Array.isArray(p.documents))
  const rows = new Set<number>()
  const anchors = new Set<string>()
  for (const o of p.origin) {
    fields(o, "seq rowHash subject anchorCommitOrMsgId")
    check(Number.isSafeInteger(o.seq) && o.seq > 0 && !rows.has(o.seq))
    check(matches(o.subject, subject) && matches(o.rowHash, digest))
    anchor(o.anchorCommitOrMsgId)
    rows.add(o.seq)
  }
  for (const d of p.documents) {
    fields(d, "anchorCommitOrMsgId subject statement sha256")
    check(matches(d.subject, subject) && matches(d.sha256, digest) && matches(d.statement, digest))
    anchor(d.anchorCommitOrMsgId)
    check(!anchors.has(d.anchorCommitOrMsgId))
    anchors.add(d.anchorCommitOrMsgId)
  }
}
export function signed(e: Event): Event {
  const { signer, acceptanceId, verdict, ...signature } = required(e.payload.vote)
  check(signer)
  return { ...e, ...signature, action: "ACCEPTANCE_SIGNED", payload: { acceptanceId, verdict } }
}
export function evidence(f: Fact, p: Proofs, observations: Observations) {
  function inspect(user: string, event: Event) {
    const { anchorCommitOrMsgId: key, sha256: expected, ...body } = event
    const document = p.documents.find(d => d.anchorCommitOrMsgId === key)
    const observed = required(observations.get(key))
    if (!document || observed === missing) return { code: "ORIGINAL_MISSING", expected, observed }
    if (expected !== observed) return { code: "HASH_MISMATCH", expected, observed }
    const statement = H(J([user, body]))
    if (document.subject !== user || document.statement !== statement || document.sha256 !== expected) {
      return { code: "BINDING_MISMATCH", expected, observed }
    }
  }
  const failure = inspect(f.user.subject, f.event)
  const vote = f.event.payload.vote
  const ballotFailure = vote && inspect(vote.signer, signed(f.event))
  return failure ?? ballotFailure
}
