import { check, required, seats, writers, type Book, type Event, type Fact, type Policy } from "./types.mjs"
import { J } from "./proof.mjs"
import { dateOf } from "./validate.mjs"

export const target = (e: Event) => J([e.table, e.objectId, e.revision])
export const version = (r: string) => Number(r.split("v").at(-1))
export const action = (f: Fact) => f.event.action
export const strong = (f: Fact) => f.event.payload.blocking || ["P0", "P1"].includes(f.event.payload.severity ?? "")
export const closed = (f: Fact) => action(f) === "CLOSE_BLOCKER" || action(f) === "CLOSE_DEFECT"
export const ballot = (f: Fact) => f.event.payload.vote ?? f.event.payload
export const waiting = (f: Fact) => action(f) === "SURROGATE_RECORDED"
export const slot = (f: Fact) => f.event.payload.vote?.fromSeat ?? f.event.fromSeat
export const onObject = (facts: Fact[], id: string) => facts.filter(f => f.event.objectId === id)
export const revision = (facts: Fact[], r: string) => facts.filter(f => f.event.revision === r && f.event.table !== "T1")
export function lastChange(facts: Fact[], id: string) {
  return required(onObject(facts, id).filter(f => action(f) !== "REPRODUCED").at(-1))
}
export function defects(facts: Fact[]) {
  return facts.filter(f => action(f) === "DEFECT_OPENED" && !closed(lastChange(facts, f.event.objectId)))
}
export function release(facts: Fact[], id: string) {
  const history = onObject(facts, id)
  const slots = seats.map(s => history.filter(f => slot(f) === s).at(-1))
  const pending = slots.filter((f): f is Fact => !!f && waiting(f))
  const failure = slots.find(f => f && !waiting(f) && ballot(f).verdict === "FAIL")
  const returns = facts.filter(f => {
    if (f.event.payload.rel !== id) return false
    const retest = action(f) === "RETESTED" && f.event.payload.verdict === "FAIL"
    return strong(f) || (retest && strong(onObject(facts, f.event.objectId)[0]))
  })
  const failed = !!failure
  const returned = returns.length > 0
  const green = !returned && !failed && slots.every(f => f && !waiting(f) && ballot(f).verdict === "PASS")
  const approval = history.find(f => action(f) === "RELEASE_APPROVED")
  return { slots, pending, failed, returned, green, approval, causes: [failure, ...returns] }
}
export function frozen(book: Book, r: string) {
  return [...book.keys.values()].some(f => f.event.revision === r && book.locks.has(f.target))
}
export function effectiveApproval(book: Book, id: string) {
  const { approval, green } = release(book.facts, id)
  if (!approval || !green || book.locks.has(approval.target)) return
  const r = approval.event.revision
  if (!frozen(book, r) && !defects(revision(book.facts, r)).some(strong)) return approval
}
export function receiptValid(p: Policy, e: Event) {
  const vote = required(e.payload.vote)
  const start = Date.parse(vote.timestamp)
  const end = Date.parse(e.timestamp)
  const covered = (stamp: string) => p.calendar.some(d => d.day === dateOf(stamp))
  if (end < start || !covered(e.timestamp) || !covered(vote.timestamp)) return false
  let elapsed = 0
  for (const { windows } of p.calendar) {
    for (const [a, b] of windows) {
      elapsed += Math.max(0, Math.min(end, Date.parse(b)) - Math.max(start, Date.parse(a)))
    }
  }
  return elapsed <= 7200000
}

// Resolve immutable dependencies before a claim can reserve a key.
export function transition(book: Book, next: Fact) {
  const { facts, policy, locks } = book
  const { event: e, user, refs } = next
  const { objectId: id, revision: r, payload: p, action: op } = e
  const own = onObject(facts, id)
  const first = own[0]
  const prior = own.at(-1)
  const group = revision(facts, r)
  const latest = group.filter(f => action(f) === "RELEASE_LOCKED").at(-1)
  const rel = latest?.event.objectId
  const state = release(group, rel ?? "")
  const open = defects(group)
  function link(...items: (Fact | undefined)[]) {
    for (const f of items) {
      check(f && !locks.has(f.target))
      if (!refs.includes(f.seq)) refs.push(f.seq)
    }
  }
  if (prior) link(prior)
  if (e.table === "T1") {
    check(version(r) === (prior ? version(prior.event.revision) : 0) + 1)
    check((op === "FEATURE_DEFINED") === !prior)
    if (op !== "FEATURE_EFFECTIVE") return
    const approval = effectiveApproval(book, required(p.effectiveVersion))
    check(!e.is_drill && approval)
    const approved = revision(facts, approval.event.revision)
    const last = own.filter(f => action(f) === op).at(-1)
    check(approved[0].event.payload.feature === id)
    check(onObject(facts, approved[0].event.objectId).at(-1)?.event.revision === approval.event.revision)
    check(approved.filter(f => action(f) === "RELEASE_LOCKED").at(-1)?.event.objectId === p.effectiveVersion)
    if (last) {
      const previous = release(facts, required(last.event.payload.effectiveVersion))
      check(required(previous.approval).seq < approval.seq)
    }
    link(approval)
    return
  }
  if (op === "ISSUED") {
    check(version(r) === (prior ? version(prior.event.revision) : 0) + 1)
    link(onObject(facts, required(p.feature)).at(-1))
    if (prior) {
      const old = revision(facts, prior.event.revision)
      check(first.event.payload.feature === p.feature && !frozen(book, prior.event.revision))
      check(!defects(old).length && !old.some(f => waiting(f) && release(old, f.event.objectId).pending.includes(f)))
      link(...old)
    }
    return
  }
  const req = onObject(facts, r.slice(0, r.lastIndexOf("-"))).at(-1)
  check(req && req.event.revision === r && (!prior || prior.event.revision === r))
  link(req)
  if (op === "TAKEN") return check(action(req) === "ISSUED")
  if (op === "SCHEDULED") return check(action(req) === "TAKEN" && required(p.due) >= dateOf(e.timestamp))
  check(action(req) === "SCHEDULED")
  if (latest && (op === "TASK_OPENED" || op === "RELEASE_LOCKED")) {
    const basis = [...state.causes, ...open].find(f => f && !locks.has(f.target))
    link(latest, basis)
  }
  if (op === "TASK_OPENED") return check(!first)
  if (op === "ENGINEERING_SUBMITTED") return check(prior && action(prior) === "TASK_OPENED")
  const tasks = group.filter(f => action(f) === "TASK_OPENED")
  const submissions = group.filter(f => action(f) === "ENGINEERING_SUBMITTED")
  if (op === "RELEASE_LOCKED") {
    check(!first && rel === p.prevVersion && !state.pending.length && tasks.length === submissions.length)
    check(!latest || p.build !== latest.event.payload.build)
    check(submissions.some(f => f.seq > (latest?.seq ?? 0) && f.event.payload.build === p.build))
    link(...submissions)
    return
  }
  check(latest && (e.table === "T5" ? id === rel : !p.rel || p.rel === rel))
  link(latest)
  if (op === "DEFECT_OPENED") {
    check(!first)
    for (const u of [p.owner, p.fixer]) {
      check(policy.people.some(a => a.subject === u && !a.seats.includes("QA") && a.seats.some(s => writers.includes(s))))
    }
    return
  }
  if (e.table === "T4") {
    check(first && action(first) === "DEFECT_OPENED")
    const { owner, fixer } = first.event.payload
    const last = lastChange(own, id)
    check(!closed(last))
    if (op === "REPRODUCED") return
    link(first, last)
    if (op === "READY_FOR_RETEST") return check(user.subject === fixer && latest.seq > last.seq)
    check(user.subject !== owner && user.subject !== fixer && last.event.payload.rel === rel)
    if (op === "RETESTED") return check(action(last) === "READY_FOR_RETEST")
    check(action(last) === "RETESTED" && last.event.payload.verdict === "PASS")
    if (op === "CLOSE_DEFECT") return check(!strong(first) && last.user.subject === user.subject)
    check(op === "CLOSE_BLOCKER" && strong(first) && state.green && !frozen(book, r))
    check(state.slots.every((vote, i) => vote && ballot(vote).acceptanceId === p.passIds?.[i]))
    link(...state.slots)
    return
  }
  if (op === "RELEASE_APPROVED") {
    check(!e.is_drill && !state.approval && state.green && !open.some(strong) && !frozen(book, r))
    link(...state.slots, ...group.filter(f => action(f) === "CLOSE_BLOCKER"))
    return
  }
  const voter = p.vote?.signer ?? user.subject
  check(!submissions.some(f => f.user.subject === voter))
  const current = state.slots[seats.indexOf(slot(next))]
  if (op === "READBACK_CONFIRMED") {
    check(p.vote && current && waiting(current) && p.receipt === current.event.anchorCommitOrMsgId)
    check(J(p.vote) === J(current.event.payload.vote) && e.timestamp >= current.event.timestamp)
    check(e.sha256 !== current.event.sha256 && e.sha256 !== p.vote.sha256)
    check(e.anchorCommitOrMsgId !== p.receipt && e.anchorCommitOrMsgId !== p.vote.anchorCommitOrMsgId)
    link(current)
    return
  }
  check(!current && !facts.some(f => ballot(f).acceptanceId === ballot(next).acceptanceId))
  const vote = p.vote ?? e
  if (p.vote) check(vote.sha256 !== e.sha256 && vote.anchorCommitOrMsgId !== e.anchorCommitOrMsgId)
  for (const f of state.slots) {
    if (!f) continue
    const other = f.event.payload.vote ?? f.event
    check(other.sha256 !== vote.sha256 && other.anchorCommitOrMsgId !== vote.anchorCommitOrMsgId)
  }
}
