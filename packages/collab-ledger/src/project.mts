import { required, seats, tables as names, type Book, type Fact } from "./types.mjs"
import { H } from "./proof.mjs"
import {
  action, ballot, closed, defects, effectiveApproval, frozen, lastChange,
  onObject, release, revision, strong, version, waiting
} from "./transitions.mjs"

function history(f: Fact) {
  const { name, vote, receipt, ...fields } = f.event.payload
  const original = vote && {
    signer: vote.signer, seat: vote.fromSeat, timestamp: vote.timestamp, sha256: vote.sha256,
    anchorHash: H(vote.anchorCommitOrMsgId), acceptanceId: vote.acceptanceId, verdict: vote.verdict
  }
  return {
    seq: f.seq, action: action(f), refs: f.refs, seat: f.event.fromSeat, ...fields,
    nameHash: name && H(name), receiptHash: receipt && H(receipt), original
  }
}
export function project(book: Book, run: string, auditHead: string, verify: boolean) {
  const { policy, journal, locks, keys, alerts } = book
  const facts = verify ? book.facts : []
  const ours = policy.people.filter(p => p.side === policy.team)
  const owns = (role: string) => ours.some(u => u.seats.includes(role) || u.subject === role)
  function row(first: Fact) {
    const { table, objectId, revision: r, payload } = first.event
    const own = onObject(facts, objectId)
    const entries = own.filter(x => x.event.revision === r)
    const group = revision(facts, r)
    const latest = group.filter(x => action(x) === "RELEASE_LOCKED").at(-1)
    const current = latest?.event.objectId
    const rel = release(group, table === "T5" ? objectId : current ?? "")
    const pointer = own.filter(x => x.seq <= first.seq && action(x) === "FEATURE_EFFECTIVE").at(-1)
    const suspended = pointer && !effectiveApproval(book, required(pointer.event.payload.effectiveVersion))
    const halted = locks.has(first.target)
    const releasable = rel.green && !frozen(book, r)
    const active = table === "T1" ? own.at(-1) === first : onObject(facts, group[0].event.objectId).at(-1)?.event.revision === r
    const accepted = releasable && !defects(group).some(strong)
    const versionActive = table !== "T5" || current === objectId
    let status = action(required(entries.at(-1)))
    const todo: string[] = []
    function task(role: string, op: string) {
      if (table === "T4" && latest && locks.has(latest.target)) return
      if ([...keys.values()].some(f => f.event.objectId === objectId && locks.has(f.target))) return
      if (active && versionActive && !halted && owns(role)) todo.push(op)
    }
    if (table === "T2") {
      if (status === "ISSUED") task("LEAD", "TAKEN")
      if (status === "TAKEN") task("LEAD", "SCHEDULED")
      if (current) status = accepted ? "ACCEPTED" : "AWAITING_ACCEPTANCE"
    }
    if (table === "T4") {
      const last = lastChange(entries, objectId)
      if (closed(last)) status = "CLOSED"
      else if ((latest && latest.seq > last.seq) || last === first) status = "OPEN"
      else if (action(last) === "RETESTED") status = last.event.payload.verdict === "PASS" ? "PASS" : "FAIL"
      else status = "READY_FOR_RETEST"
      if (status === "OPEN" || status === "FAIL") {
        task(required(payload.fixer), latest && latest.seq > last.seq ? "READY_FOR_RETEST" : "FIX_REQUIRED")
      }
      if (status === "READY_FOR_RETEST") {
        for (const s of seats) {
          const u = required(policy.people.find(x => x.seats.includes(s))).subject
          if (u !== payload.owner && u !== payload.fixer) task(s, "RETESTED")
        }
      }
      if (status === "PASS" && !strong(first)) task(last.user.subject, "CLOSE_DEFECT")
      if (status === "PASS" && strong(first) && releasable) task("QA", "CLOSE_BLOCKER")
    }
    if (table === "T5") {
      status = rel.failed ? "FAIL" : rel.returned ? "RETURNED" : releasable ? "PASS" : "PENDING"
      if (rel.approval && accepted) status = "APPROVED"
      else if (accepted && !policy.is_drill) task("APPROVER", "RELEASE_APPROVED")
      for (const f of rel.pending) task(required(f.event.payload.vote).signer, "READBACK_CONFIRMED")
    }
    const paused = table === "T5" && rel.pending.length
      ? ["ISSUED", "RELEASE_LOCKED", "CLOSE_BLOCKER", "RELEASE_APPROVED"]
      : []
    const invalidRelease = table === "T5" && (rel.failed || rel.returned)
    const slots = table === "T5" ? rel.slots.map((f, i) => ({
      votes: f && !waiting(f) && !halted ? 1 : 0,
      lock: f && (waiting(f) || halted) ? "AWAITING_AUDIT_HALT" : undefined,
      seat: seats[i], seq: f?.seq, acceptanceId: f && ballot(f).acceptanceId,
      verdict: !f ? "EMPTY" : waiting(f) ? "READBACK_PENDING" : ballot(f).verdict
    })) : undefined
    return {
      objectId, revision: r, status, todo: [...new Set(todo)], slots, history: entries.map(history),
      valid: active && versionActive && !halted && !suspended && !invalidRelease,
      lock: halted ? "AWAITING_AUDIT_HALT" : undefined,
      paused,
      effectiveVersion: pointer?.event.payload.effectiveVersion, blocking: table === "T4" && strong(first),
      veto: table === "T5" && rel.failed, returned: table === "T5" && rel.returned
    }
  }
  const compare = (a: Fact, b: Fact) => a.event.objectId === b.event.objectId
    ? version(a.event.revision) - version(b.event.revision) || a.seq - b.seq
    : a.event.objectId < b.event.objectId ? -1 : 1
  const unique = facts.filter((f, i) => facts.findIndex(x => x.target === f.target) === i)
  const tables = Object.fromEntries(names.map(t => [t, unique.filter(f => f.event.table === t).sort(compare).map(row)] as const))
  const index = Object.fromEntries([...keys.values()].map(({ key, event, refs, seq, target }) => [H(key), {
    target, lock: locks.has(target) ? "AWAITING_AUDIT_HALT" : undefined,
    seq, refs, seat: event.fromSeat, timestamp: event.timestamp, anchorHash: H(event.anchorCommitOrMsgId), sha256: event.sha256
  }]))
  const rejected = journal.filter(f => f.result === "REJECTED" || f.code === "LOCKED")
  const verified = facts.filter(f => !locks.has(f.target)).length
  const stats = {
    rows: journal.length, facts: facts.length, verified, rejected: rejected.length,
    duplicates: journal.filter(f => f.result === "DUPLICATE").length, alerts: alerts.length
  }
  const verification = !verify ? "UNVERIFIED" : alerts.length ? "HALTED" : "VERIFIED"
  const refusals = rejected.map(f => ({
    seq: f.seq, code: f.code, target: "DOMAIN", expected: "MISSING", observed: f.rowHash, refs: [f.seq]
  }))
  return {
    project: policy.project, is_drill: policy.is_drill, verification, run, auditHead,
    tables, index, alerts: [...alerts, ...refusals].sort((a, b) => a.seq - b.seq), stats
  }
}
