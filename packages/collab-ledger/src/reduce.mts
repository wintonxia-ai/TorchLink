import {
  check, required, missing, none, type Batch, type Book, type Fact,
  type Failure, type Observations, type RecordLine, type Row
} from "./types.mjs"
import { extract, readJson } from "./parse.mjs"
import { validate } from "./validate.mjs"
import { authorize } from "./identity.mjs"
import { H, J, evidence } from "./proof.mjs"
import { receiptValid, target, transition, waiting } from "./transitions.mjs"

export function empty(policy: Book["policy"]): Book {
  return { policy, facts: [], keys: new Map(), locks: new Set(), journal: [], alerts: [] }
}
type Plan = { line: RecordLine, claim?: Fact, old?: Fact }
export function prepare(book: Book, batch: Batch, seq: number): Plan {
  const raw = batch.rows[seq - 1]
  const hash = H(raw)
  const line: RecordLine = {
    seq, rowHash: hash, keyHash: none, subject: none, result: "REJECTED", code: "INVALID", refs: []
  }
  try {
    check(raw.length <= 32768)
    const row = readJson<Row>(raw)
    const event = extract(row)
    validate(event)
    const user = authorize(book.policy, row, event, batch.proofs, hash)
    const { project, table, objectId, revision, action, anchorCommitOrMsgId } = event
    const key = J([project, table, objectId, revision, action, anchorCommitOrMsgId])
    const content = J([row.body, row.attachments])
    const claim: Fact = { seq, event, user, key, content, target: target(event), refs: [] }
    const old = book.keys.get(key)
    check(!old || old.user.subject === user.subject)
    Object.assign(line, { keyHash: H(key), subject: user.subject, code: "PRECONDITION" })
    if (old) return { line, claim, old }
    const locked = [...book.keys.values()].some(f => f.event.objectId === objectId && book.locks.has(f.target))
    if (locked) return { line: { ...line, result: "HALTED", code: "LOCKED" } }
    transition(book, claim)
    return { line, claim }
  } catch {
    return { line }
  }
}

function halt(book: Book, f: Fact, issue: Failure, refs = [f.seq]) {
  const alert = { seq: f.seq, target: f.target, ...issue, refs }
  if (!book.alerts.some(a => J(a) === J(alert))) book.alerts.push(alert)
  book.locks.add(f.target)
  const targets = new Map(book.facts.map(x => [x.seq, x.target]))
  let size: number
  do {
    size = book.locks.size
    for (const fact of book.facts) {
      if (fact.refs.some(n => book.locks.has(required(targets.get(n))))) book.locks.add(fact.target)
    }
  } while (size !== book.locks.size)
}
export function recheck(previous: Book, batch: Batch, observations: Observations) {
  const state = structuredClone(previous)
  for (const f of state.keys.values()) {
    const issue = evidence(f, batch.proofs, observations)
    if (!issue) continue
    halt(state, f, issue)
    state.journal[f.seq - 1] = { ...state.journal[f.seq - 1], result: "HALTED", code: issue.code }
  }
  return state
}
export function reduce(previous: Book, plan: Plan, proof: Failure | undefined, verify: boolean) {
  const { line, claim, old } = plan
  const book = {
    ...previous, keys: new Map(previous.keys), locks: new Set(previous.locks),
    facts: previous.facts.slice(), journal: previous.journal.slice(), alerts: previous.alerts.slice()
  }
  function record(result: string, code = none, refs: number[] = []) {
    book.journal.push({ ...line, result, code, refs })
    return book
  }
  if (!claim) return record(line.result, line.code)
  const { event, seq, refs } = claim
  if (old) {
    if (old.content === claim.content && old.event.sha256 === event.sha256) return record("DUPLICATE", none, [old.seq])
    const issue = { code: "KEY_CONFLICT", expected: H(old.content), observed: H(claim.content) }
    halt(book, claim, issue, [old.seq, seq])
    return record("HALTED", issue.code, [old.seq, seq])
  }
  book.keys.set(claim.key, claim)
  if (!proof && waiting(claim) && !receiptValid(book.policy, event)) {
    proof = { code: "RECEIPT_INVALID", expected: event.sha256, observed: missing }
  }
  if (proof) {
    halt(book, claim, proof)
    return record("HALTED", proof.code, refs)
  }
  book.facts.push(claim)
  if (!verify) return record("UNVERIFIED", none, refs)
  if (waiting(claim)) {
    book.alerts.push({
      seq, code: "READBACK_PENDING", target: claim.target, expected: event.sha256, observed: event.sha256, refs: [seq]
    })
    return record("HALTED", "READBACK_PENDING", refs)
  }
  if (event.action === "READBACK_CONFIRMED") {
    const match = previous.facts.find(f => waiting(f) && f.target === claim.target &&
      f.event.anchorCommitOrMsgId === event.payload.receipt && f.event.payload.vote?.fromSeat === event.fromSeat)
    check(match && match.event.payload.vote?.signer === event.payload.vote?.signer)
    book.alerts = book.alerts.filter(a => a.code !== "READBACK_PENDING" || a.seq !== match.seq)
  }
  return record("APPLIED", none, refs)
}
