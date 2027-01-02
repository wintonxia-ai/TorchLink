import assert from "node:assert/strict"
import test from "node:test"
import { extract, readJson } from "../src/parse.mjs"
import { H, J, evidence } from "../src/proof.mjs"
import { validate } from "../src/validate.mjs"
import { policy } from "../src/identity.mjs"
import { empty, prepare, reduce, recheck } from "../src/reduce.mjs"
import { receiptValid } from "../src/transitions.mjs"
import { project } from "../src/project.mjs"
import { render } from "../src/render.mjs"
import { seats, writers, type Batch, type Event, type Payload, type Policy, type Row, type Vote } from "../src/types.mjs"

const timestamp = "2027-01-02T09:00:00+08:00"
const feature: Event = {
  schema: "TL-COL-EVENT/v1", project: "demo", table: "T1", objectId: "F00-01", revision: "v1",
  action: "FEATURE_DEFINED", fromSeat: "PRODUCT", timestamp, is_drill: false,
  anchorCommitOrMsgId: "git:" + "a".repeat(40), sha256: H("feature"), payload: { name: "演练" }
}
const encode = (data: string) => Buffer.from(data).toString("base64")
const address = (role: string) => [role.toLowerCase(), "example.invalid"].join("@")
const row: Row = {
  seq: 1, botId: "unit", epoch: "1", threadId: "t", messageId: "m",
  senderEmail: address("PRODUCT"), body: "", attachments: []
}
const fence = "\x60".repeat(3)
const attachment = { id: "a", name: "e.json", type: "application/json", data: encode(J(feature)) }
const roles = [...writers, "APPROVER"]
const config: Policy = {
  project: "demo", is_drill: false, botId: "unit", epoch: "1", team: "T",
  calendar: [{ day: "20270102", windows: [[timestamp, "2027-01-02T17:00:00+08:00"]] }],
  people: roles.map(r => ({
    subject: r.toLowerCase(), senderEmail: address(r), side: r === "PRODUCT" ? "G" : "T", seats: [r]
  }))
}
test("body and attachment agree", () => {
  for (const separator of ["\n", "\r\n"]) {
    const text = [fence + "tl-col-event", J(feature), fence].join(separator)
    const body = encode(text)
    assert.deepEqual(extract({ ...row, body }), feature)
    assert.throws(() => extract({ ...row, body, attachments: [attachment] }))
    assert.throws(() => extract({ ...row, body: encode("> " + text) }))
  }
  assert.deepEqual(extract({ ...row, attachments: [attachment] }), feature)
  for (const data of [Buffer.from([0xff]), Buffer.from("\uFEFF" + J(feature)), Buffer.alloc(6145)]) {
    assert.throws(() => extract({ ...row, attachments: [{ ...attachment, data: data.toString("base64") }] }))
  }
  assert.throws(() => extract({ ...row, attachments: [{ ...attachment, type: "text/html" }] }))
})
test("strict syntax, dates and authority", () => {
  for (const data of ['{"x":{"a":true,"\\u0061":false}}', "[[[[[[]]]]]]", '"\\ud800"', '"\\u202e"', "null", "1"]) {
    assert.throws(() => readJson(Buffer.from(data), true))
  }
  assert.throws(() => validate({ ...feature, is_drill: true }))
  assert.throws(() => validate({ ...feature, fromSeat: "MEMBER" }))
  assert.throws(() => validate({ ...feature, payload: { name: "a", due: "20270102" } }))
  assert.throws(() => validate({ ...feature, timestamp: "2027-02-29T08:00:00+08:00" }))
  validate(feature)
  policy(config)
  const alias = { ...config.people[0], senderEmail: address("alias") }
  policy({ ...config, people: [...config.people, alias] })
  assert.throws(() => policy({ ...config, people: [...config.people, { ...alias, seats: ["QA"] }] }))
})
test("working-time boundary", () => {
  const vote: Vote = {
    signer: "qa", fromSeat: "QA", timestamp, anchorCommitOrMsgId: "git:" + "b".repeat(40),
    sha256: H("vote"), acceptanceId: "ACC-20270102-001", verdict: "PASS"
  }
  const entry = { ...feature, action: "SURROGATE_RECORDED", payload: { vote } }
  assert.equal(receiptValid(config, { ...entry, timestamp: "2027-01-02T11:00:00+08:00" }), true)
  assert.equal(receiptValid(config, { ...entry, timestamp: "2027-01-02T11:00:01+08:00" }), false)
  assert.equal(receiptValid(config, { ...entry, timestamp: "2027-01-02T08:59:59+08:00" }), false)
})

const q = "REQ-20270102-001"
const rev = q + "-v1"
const bug = "BUG-20270102-001"
const task = "TSK-20270102-00"
const rel = "REL-20270102-00"
const ids = seats.map((_, i) => "ACC-20270102-00" + (i + 1))
function fixture() {
  const batch: Batch = {
    policy: config, proofs: { origin: [], documents: [] }, rows: [], hashes: [], pin: ""
  }
  let state = empty(config)
  function apply(e: Event, whitespace = "", role = e.fromSeat, absent = false) {
    const seq = batch.rows.length + 1
    const subject = role.toLowerCase()
    const message = { ...row, senderEmail: address(role), seq, attachments: [{ ...attachment, data: encode(J(e) + whitespace) }] }
    const bytes = Buffer.from(J(message))
    batch.rows.push(bytes)
    const { sha256, anchorCommitOrMsgId, ...body } = e
    batch.proofs.origin.push({ seq, rowHash: H(bytes), subject, anchorCommitOrMsgId })
    const statement = H(J([subject, body]))
    if (!batch.proofs.documents.some(d => d.anchorCommitOrMsgId === anchorCommitOrMsgId)) {
      batch.proofs.documents.push({ anchorCommitOrMsgId, subject, sha256, statement })
    }
    const plan = prepare(state, batch, seq)
    const measures = new Map(batch.proofs.documents.map(d => [d.anchorCommitOrMsgId, d.sha256]))
    if (absent) measures.set(anchorCommitOrMsgId, "MISSING")
    const failure = plan.claim && !plan.old ? evidence(plan.claim, batch.proofs, measures) : undefined
    state = reduce(state, plan, failure, true)
    return state.journal[seq - 1].result
  }
  function send(table: string, objectId: string, action: string, fromSeat: string, payload: Payload, wanted = "APPLIED") {
    const sha256 = H(String(batch.rows.length))
    const revision = table === "T1" ? "v" + (state.facts.filter(f => f.event.table === "T1").length + 1) : rev
    const e = { ...feature, table, objectId, action, fromSeat, payload, revision, sha256, anchorCommitOrMsgId: "git:" + sha256.slice(0, 40) }
    assert.equal(apply(e), wanted, action)
  }
  function lock(n: number) {
    const build = String(n).repeat(40)
    send("T3", task + n, "TASK_OPENED", "LEAD", { name: "Task" })
    send("T3", task + n, "ENGINEERING_SUBMITTED", "LEAD", { build })
    const payload = n === 1 ? { build } : { build, prevVersion: rel + (n - 1) }
    send("T5", rel + n, "RELEASE_LOCKED", "LEAD", payload)
  }
  function observe(absentSeq?: number, observation = "MISSING") {
    const seen = new Map(batch.proofs.documents.map(d => [d.anchorCommitOrMsgId, d.sha256]))
    if (absentSeq) seen.set(batch.proofs.origin[absentSeq - 1].anchorCommitOrMsgId, observation)
    state = recheck(state, batch, seen)
  }
  return { observe, apply, send, lock, batch, book: () => state, view: () => project(state, "run", "head", true) }
}
test("same key retains conflict, ignores an unauthorized sender", () => {
  const { apply, view } = fixture()
  assert.equal(apply(feature), "APPLIED")
  assert.equal(apply(feature), "DUPLICATE")
  assert.equal(apply(feature, " ", "MEMBER"), "REJECTED")
  assert.equal(view().verification, "VERIFIED")
  assert.equal(apply(feature, " "), "HALTED")
  assert.equal(view().tables.T1[0].valid, false)
  assert.equal(view().stats.facts, 1)
})
test("free text stays out of the projection", () => {
  const { apply, view } = fixture()
  assert.equal(apply({ ...feature, payload: { name: "<x> | & " + fence + " danger" } }), "APPLIED")
  assert.doesNotMatch(J([view(), render(view())]), /danger|<x>|&lt;x&gt;/)
})
const orders = seats.flatMap(a => seats.filter(b => a !== b).map(b => [a, b, ...seats.filter(c => c !== a && c !== b)]))
for (const order of orders) {
  for (const severity of ["P0", "P1", "P2", "P3"]) {
    test("independent approval " + severity + " " + order.join(" "), () => {
      const { apply, send, lock, view } = fixture()
      assert.equal(apply(feature), "APPLIED")
      send("T2", q, "TAKEN", "LEAD", {}, "REJECTED")
      send("T2", q, "ISSUED", "PRODUCT", { feature: feature.objectId })
      send("T2", q, "TAKEN", "LEAD", {})
      send("T2", q, "SCHEDULED", "LEAD", { due: "20270102" })
      lock(1)
      send("T5", rel + 1, "ACCEPTANCE_SIGNED", "UX", { acceptanceId: "ACC-20270102-004", verdict: "FAIL" })
      send("T4", bug, "DEFECT_OPENED", "LEAD", {
        rel: rel + 1, severity, blocking: severity >= "P2", source: "T", owner: "lead", fixer: "biz"
      })
      lock(2)
      const fixed = { rel: rel + 2 }
      send("T4", bug, "READY_FOR_RETEST", "BIZ", fixed)
      send("T4", bug, "RETESTED", "BIZ", { ...fixed, verdict: "PASS" }, "REJECTED")
      send("T4", bug, "RETESTED", "UX", { ...fixed, verdict: "PASS" })
      send("T4", bug, "CLOSE_DEFECT", "UX", fixed, "REJECTED")
      send("T4", bug, "CLOSE_BLOCKER", "QA", { ...fixed, passIds: ids }, "REJECTED")
      for (const seat of order) {
        send("T5", rel + 2, "ACCEPTANCE_SIGNED", seat, { acceptanceId: ids[seats.indexOf(seat)], verdict: "PASS" })
      }
      assert.equal(view().tables.T2[0].status, "AWAITING_ACCEPTANCE")
      send("T5", rel + 2, "RELEASE_APPROVED", "APPROVER", {}, "REJECTED")
      send("T4", bug, "CLOSE_BLOCKER", "QA", { ...fixed, passIds: ids.slice().reverse() }, "REJECTED")
      send("T4", bug, "CLOSE_BLOCKER", "QA", { ...fixed, passIds: ids })
      send("T5", rel + 2, "RELEASE_APPROVED", "APPROVER", {})
      send("T1", feature.objectId, "FEATURE_EFFECTIVE", "PRODUCT", { effectiveVersion: rel + 2 })
      const tables = view().tables
      assert.equal(tables.T1.at(-1)?.effectiveVersion, rel + 2)
      assert.equal(tables.T2[0].status, "ACCEPTED")
      assert.equal(tables.T4[0].status, "CLOSED")
      assert.equal(tables.T5[0].status, "FAIL")
      assert.equal(tables.T5[1].status, "APPROVED")
    })
  }
}

function scheduled() {
  const run = fixture()
  assert.equal(run.apply(feature), "APPLIED")
  run.send("T2", q, "ISSUED", "PRODUCT", { feature: feature.objectId })
  run.send("T2", q, "TAKEN", "LEAD", {})
  run.send("T2", q, "SCHEDULED", "LEAD", { due: "20270102" })
  run.lock(1)
  return run
}

test("a returned release never regains its effective pointer", () => {
  function trace() {
    const { send, lock, view, book, batch } = scheduled()
    function approve(n: number) {
      send("T5", rel + n, "RELEASE_APPROVED", "APPROVER", {})
    }
    function point(n: number, wanted = "APPLIED") {
      send("T1", feature.objectId, "FEATURE_EFFECTIVE", "PRODUCT", { effectiveVersion: rel + n }, wanted)
    }
    function pass(n: number) {
      const passIds = ids.map(id => id.slice(0, -2) + n + id.at(-1))
      for (const [i, seat] of seats.entries()) {
        send("T5", rel + n, "ACCEPTANCE_SIGNED", seat, { acceptanceId: passIds[i], verdict: "PASS" })
      }
      return passIds
    }
    function historical() {
      const state = view()
      const { T1, T5 } = JSON.parse(J(state)).tables
      assert.equal(T1.at(-1).valid, false)
      assert.equal(T1.at(-1).effectiveVersion, rel + 1)
      assert.equal(T5[0].returned, true)
      assert.equal(T5[0].valid, false)
      assert(T5[0].history.some((h: { action: string }) => h.action === "RELEASE_APPROVED"))
      for (const board of Object.values(render(state))) {
        assert(board.includes("历史指针"))
        assert(!board.includes("生效版"))
        assert(board.includes("RETURNED"))
      }
    }
    pass(1)
    approve(1)
    point(1)
    assert.equal(view().tables.T1.at(-1)?.valid, true)
    send("T4", bug, "DEFECT_OPENED", "LEAD", {
      rel: rel + 1, severity: "P0", blocking: true, source: "T", owner: "lead", fixer: "biz"
    })
    historical()
    lock(2)
    send("T4", bug, "READY_FOR_RETEST", "BIZ", { rel: rel + 2 })
    send("T4", bug, "RETESTED", "UX", { rel: rel + 2, verdict: "PASS" })
    const passIds = pass(2)
    send("T4", bug, "CLOSE_BLOCKER", "QA", { rel: rel + 2, passIds })
    historical()
    send("T1", feature.objectId, "FEATURE_RENAMED", "PRODUCT", { name: "next" })
    historical()
    point(1, "REJECTED")
    point(2, "REJECTED")
    approve(2)
    historical()
    point(2)
    point(2, "REJECTED")
    assert.equal(view().tables.T1.at(-1)?.valid, true)
    assert.equal(view().tables.T1.at(-1)?.effectiveVersion, rel + 2)
    const obs = new Map(batch.proofs.documents.map(d => [d.anchorCommitOrMsgId, d.sha256]))
    const second = book().facts.filter(f => f.event.action === "RELEASE_APPROVED")[1]
    obs.set(second.event.anchorCommitOrMsgId, "MISSING")
    const locked = project(recheck(book(), batch, obs), "run", "head", true)
    assert.equal(locked.tables.T1.at(-1)?.valid, false)
    return J([view(), render(view()), locked, render(locked)])
  }
  assert.equal(trace(), trace())
})

test("a pending receipt pauses only its seat and dependent actions", () => {
  const { send, view, batch, book } = scheduled()
  const vote: Vote = {
    signer: "qa", fromSeat: "QA", timestamp, anchorCommitOrMsgId: "git:" + "b".repeat(40),
    sha256: H("ticket"), acceptanceId: ids[2], verdict: "PASS"
  }
  const { sha256, anchorCommitOrMsgId } = vote
  const event = {
    ...feature, table: "T5", objectId: rel + 1, revision: rev, action: "ACCEPTANCE_SIGNED",
    fromSeat: "QA", payload: { acceptanceId: ids[2], verdict: "PASS" }
  }
  const { sha256: ignoredHash, anchorCommitOrMsgId: ignoredAnchor, ...body } = event
  batch.proofs.documents.push({ sha256, anchorCommitOrMsgId, subject: "qa", statement: H(J(["qa", body])) })
  send("T5", rel + 1, "SURROGATE_RECORDED", "LEAD", { vote }, "HALTED")
  const receipt = book().facts.at(-1)?.event.anchorCommitOrMsgId
  assert(receipt)
  send("T4", bug, "DEFECT_OPENED", "LEAD", {
    rel: rel + 1, severity: "P2", blocking: false, source: "T", owner: "lead", fixer: "biz"
  })
  for (const [i, seat] of seats.slice(0, 2).entries()) {
    send("T5", rel + 1, "ACCEPTANCE_SIGNED", seat, { acceptanceId: ids[i], verdict: "PASS" })
  }
  send("T3", task + 2, "TASK_OPENED", "LEAD", { name: "next" })
  const build = "2".repeat(40)
  send("T3", task + 2, "ENGINEERING_SUBMITTED", "LEAD", { build })
  send("T5", rel + 2, "RELEASE_LOCKED", "LEAD", { build, prevVersion: rel + 1 }, "REJECTED")
  send("T5", rel + 1, "RELEASE_APPROVED", "APPROVER", {}, "REJECTED")
  const pending = view()
  const { T2, T3, T4, T5 } = pending.tables
  assert(T2.every(x => x.valid) && T3.every(x => x.valid) && T4[0].valid)
  assert.equal(T4[0].lock, undefined)
  assert(T4[0].todo.includes("FIX_REQUIRED"))
  assert.deepEqual(T5[0].slots?.map(v => v.votes), [1, 1, 0])
  assert.equal(T5[0].lock, undefined)
  assert.equal(T5[0].slots?.[2].verdict, "READBACK_PENDING")
  assert(T5[0].paused.includes("RELEASE_APPROVED") && T5[0].paused.includes("RELEASE_LOCKED"))
  for (const board of Object.values(render(pending))) {
    const text = board.replaceAll("\\", "")
    assert(text.includes("QA READBACK_PENDING 零票"))
    assert(text.includes("RELEASE_LOCKED") && text.includes("RELEASE_APPROVED"))
    assert(text.split("阻断缺陷与退回")[0].includes(bug))
    assert(!text.split("异常停线待验")[1].split("T1　功能")[0].includes(bug))
  }
  send("T5", rel + 1, "READBACK_CONFIRMED", "UX", { vote, receipt }, "REJECTED")
  send("T5", rel + 1, "READBACK_CONFIRMED", "QA", { vote, receipt: anchorCommitOrMsgId }, "REJECTED")
  const [waiting, ...refusals] = view().alerts
  assert.equal(waiting.code, "READBACK_PENDING")
  assert.equal(refusals.length, 4)
  assert(refusals.every(a => a.target === "DOMAIN"))
  send("T5", rel + 1, "READBACK_CONFIRMED", "QA", { vote, receipt })
  assert.equal(book().alerts.length, 0)
  assert.deepEqual(view().alerts, refusals)
  assert.deepEqual(view().tables.T5[0].slots?.map(v => v.votes), [1, 1, 1])
  assert.deepEqual(view().tables.T5[0].paused, [])
})

test("rechecking immutable observations preserves the caller and latches failures", () => {
  const { book, batch } = scheduled()
  const state = book()
  const observations = new Map(batch.proofs.documents.map(d => [d.anchorCommitOrMsgId, d.sha256]))
  const first = structuredClone(state)
  observations.set(feature.anchorCommitOrMsgId, H("different"))
  const locked = recheck(state, batch, observations)
  assert.deepEqual(state, first)
  assert.deepEqual(locked, recheck(state, batch, observations))
  assert.equal(locked.alerts[0].code, "HASH_MISMATCH")
  assert(locked.locks.size > 1)
  assert.equal(locked.journal[0].result, "HALTED")
  const snapshot = structuredClone(locked)
  observations.set(feature.anchorCommitOrMsgId, feature.sha256)
  const restored = recheck(locked, batch, observations)
  assert.deepEqual(locked, snapshot)
  assert.deepEqual(restored, snapshot)
  restored.alerts[0].refs.push(999)
  restored.journal[0].refs.push(999)
  restored.locks.clear()
  assert.deepEqual(locked, snapshot)
})

test("two pending seats and an unrelated hard lock survive selective confirmation", () => {
  const { apply, send, view, book, batch } = scheduled()
  const other = { ...feature, objectId: "F00-02", anchorCommitOrMsgId: "git:" + "c".repeat(40) }
  assert.equal(apply(other), "APPLIED")
  assert.equal(apply(other, " "), "HALTED")
  function record(seat: string, acceptanceId: string) {
    const signer = seat.toLowerCase()
    const sha256 = H("pending " + seat)
    const anchorCommitOrMsgId = "git:" + sha256.slice(0, 40)
    const { sha256: oldHash, anchorCommitOrMsgId: oldAnchor, ...parent } = feature
    const ballot = {
      ...parent, table: "T5", objectId: rel + 1, revision: rev, action: "ACCEPTANCE_SIGNED",
      fromSeat: seat, payload: { acceptanceId, verdict: "PASS" }
    }
    const vote = { signer, fromSeat: seat, timestamp, sha256, anchorCommitOrMsgId, ...ballot.payload }
    const statement = H(J([signer, ballot]))
    batch.proofs.documents.push({ sha256, anchorCommitOrMsgId, subject: signer, statement })
    send("T5", rel + 1, "SURROGATE_RECORDED", "LEAD", { vote }, "HALTED")
    const receipt = book().facts.at(-1)?.event.anchorCommitOrMsgId
    assert(receipt)
    return { vote, receipt }
  }
  const ux = record("UX", ids[1])
  const qa = record("QA", ids[2])
  send("T5", rel + 1, "READBACK_CONFIRMED", "UX", ux)
  assert.deepEqual(view().tables.T5[0].slots?.map(s => s.verdict), ["EMPTY", "PASS", "READBACK_PENDING"])
  assert.deepEqual(book().alerts.map(a => a.code), ["KEY_CONFLICT", "READBACK_PENDING"])
  send("T5", rel + 1, "READBACK_CONFIRMED", "QA", qa)
  assert.deepEqual(book().alerts.map(a => a.code), ["KEY_CONFLICT"])
  assert.equal(book().locks.size, 1)
  assert.equal(view().tables.T1[1].lock, "AWAITING_AUDIT_HALT")
})

type Trial = ReturnType<typeof scheduled>
function missingDefect(run: Trial, n: number) {
  const e: Event = {
    ...feature, table: "T4", objectId: "BUG-20270102-009", revision: rev, action: "DEFECT_OPENED",
    fromSeat: "LEAD", anchorCommitOrMsgId: "git:" + "e".repeat(40), sha256: H("absent"),
    payload: { rel: rel + n, source: "T", severity: "P0", blocking: true, owner: "lead", fixer: "biz" }
  }
  assert.equal(run.apply(e, "", "LEAD", true), "HALTED")
  assert.equal(run.book().facts.some(f => f.event.objectId === e.objectId), false)
  assert.equal(run.book().alerts.at(-1)?.code, "ORIGINAL_MISSING")
}

function passTwoAndRecord(run: Trial, releaseId = rel + 1, passIds = ids) {
  for (const [i, seat] of seats.slice(0, 2).entries()) {
    run.send("T5", releaseId, "ACCEPTANCE_SIGNED", seat, { acceptanceId: passIds[i], verdict: "PASS" })
  }
  const vote = {
    signer: "qa", fromSeat: "QA", timestamp, anchorCommitOrMsgId: "git:" + "b".repeat(40),
    sha256: H("original"), acceptanceId: passIds[2], verdict: "PASS"
  }
  const { sha256, anchorCommitOrMsgId } = vote
  const { sha256: oldHash, anchorCommitOrMsgId: oldAnchor, ...parent } = feature
  const body = {
    ...parent, table: "T5", objectId: releaseId, revision: rev, action: "ACCEPTANCE_SIGNED",
    fromSeat: "QA", payload: { acceptanceId: passIds[2], verdict: "PASS" }
  }
  run.batch.proofs.documents.push({ sha256, anchorCommitOrMsgId, subject: "qa", statement: H(J(["qa", body])) })
  run.send("T5", releaseId, "SURROGATE_RECORDED", "LEAD", { vote }, "HALTED")
  const receipt = run.book().facts.at(-1)?.event.anchorCommitOrMsgId
  assert(receipt)
  return { vote, receipt }
}

test("same revision missing defect preserves valid votes, tasks and exact readback", () => {
  function episode() {
    const run = scheduled()
    const payload = passTwoAndRecord(run)
    missingDefect(run, 1)
    function inspect(pending: boolean) {
      const state = run.view()
      const { T2, T3, T4, T5 } = state.tables
      assert.equal(state.verification, "HALTED")
      assert.equal(T2[0].status, "AWAITING_ACCEPTANCE")
      assert(T3[0].valid && !T3[0].lock)
      assert.equal(T4.length, 0)
      assert(T5[0].valid && !T5[0].lock)
      assert.equal(T5[0].status, "PENDING")
      assert.deepEqual(T5[0].todo, pending ? ["READBACK_CONFIRMED"] : [])
      assert.deepEqual(T5[0].slots?.map(s => s.votes), [1, 1, pending ? 0 : 1])
      assert.deepEqual(T5[0].slots?.map(s => s.verdict), ["PASS", "PASS", pending ? "READBACK_PENDING" : "PASS"])
      const index = Object.values(state.index)
      assert.equal(index.filter(i => i.lock).length, 1)
      assert.equal(index.find(i => i.lock)?.target, J(["T4", "BUG-20270102-009", rev]))
      for (const s of T5[0].slots ?? []) assert(index.some(i => i.seq === s.seq && !i.lock))
      for (const output of Object.values(render(state))) {
        const text = output.replaceAll("\\", "")
        const todo = text.split("阻断缺陷与退回")[0]
        const slots = text.split("待三岗并行验收")[1].split("异常停线待验")[0]
        assert.equal(todo.includes("READBACK_CONFIRMED"), pending)
        assert(!todo.includes("RELEASE_APPROVED"))
        assert(slots.includes("BIZ PASS") && slots.includes("UX PASS"))
        assert(slots.includes(pending ? "QA READBACK_PENDING 零票" : "QA PASS"))
        assert.equal(slots.split("零票").length, pending ? 2 : 1)
        assert(text.includes("BUG-20270102-009") && text.includes("ORIGINAL_MISSING"))
        assert(text.includes("AWAITING_ACCEPTANCE"))
      }
      return J([state, render(state)])
    }
    const before = inspect(true)
    run.send("T5", rel + 1, "READBACK_CONFIRMED", "QA", payload)
    assert.deepEqual(run.book().alerts.map(a => a.code), ["ORIGINAL_MISSING"])
    const after = inspect(false)
    const restored = new Map(run.batch.proofs.documents.map(d => [d.anchorCommitOrMsgId, d.sha256]))
    const book = recheck(run.book(), run.batch, restored)
    const state = project(book, "run", "head", true)
    assert.equal(J([state, render(state)]), after)
    run.send("T5", rel + 1, "RELEASE_APPROVED", "APPROVER", {}, "REJECTED")
    const next = {
      ...feature, table: "T2", objectId: q, revision: q + "-v2", action: "ISSUED",
      anchorCommitOrMsgId: "git:" + "f".repeat(40), payload: { feature: feature.objectId }
    }
    assert.equal(run.apply(next), "REJECTED")
    return [before, after]
  }
  assert.deepEqual(episode(), episode())
})

test("a real submission dependency halts the affected release and its pending task", () => {
  const run = scheduled()
  passTwoAndRecord(run)
  const measures = new Map(run.batch.proofs.documents.map(d => [d.anchorCommitOrMsgId, d.sha256]))
  const submission = run.book().facts.find(f => f.event.action === "ENGINEERING_SUBMITTED")
  assert(submission)
  measures.set(submission.event.anchorCommitOrMsgId, "MISSING")
  const halted = recheck(run.book(), run.batch, measures)
  const state = project(halted, "run", "head", true)
  const release = state.tables.T5[0]
  assert.equal(state.tables.T3[0].valid, false)
  assert.equal(release.lock, "AWAITING_AUDIT_HALT")
  assert.deepEqual(release.slots?.map(s => s.votes), [0, 0, 0])
  assert.deepEqual(release.todo, [])
  for (const item of Object.values(state.index).filter(i => JSON.parse(i.target)[0] === "T5")) {
    assert.equal(item.lock, release.lock)
  }
  for (const output of Object.values(render(state))) {
    const text = output.replaceAll("\\", "")
    assert(!text.split("阻断缺陷与退回")[0].includes("READBACK_CONFIRMED"))
    assert.equal(text.split("待三岗并行验收")[1].split("异常停线待验")[0].split("零票").length, 4)
  }
  measures.set(submission.event.anchorCommitOrMsgId, submission.event.sha256)
  assert.deepEqual(project(recheck(halted, run.batch, measures), "run", "head", true), state)
})

test("a missing sibling blocks strong closure but permits ordinary closure", () => {
  const run = scheduled()
  const ordinary = "BUG-20270102-002"
  for (const id of [ordinary, bug]) {
    run.send("T4", id, "DEFECT_OPENED", "LEAD", {
      rel: rel + 1, source: "T", severity: id === bug ? "P1" : "P2", blocking: false, owner: "lead", fixer: "biz"
    })
  }
  run.lock(2)
  for (const id of [ordinary, bug]) {
    run.send("T4", id, "READY_FOR_RETEST", "BIZ", { rel: rel + 2 })
    run.send("T4", id, "RETESTED", "QA", { rel: rel + 2, verdict: "PASS" })
  }
  for (const [i, seat] of seats.entries()) {
    run.send("T5", rel + 2, "ACCEPTANCE_SIGNED", seat, { acceptanceId: ids[i], verdict: "PASS" })
  }
  assert(run.view().tables.T4[0].todo.includes("CLOSE_BLOCKER"))
  missingDefect(run, 2)
  const { T4, T5 } = run.view().tables
  assert.deepEqual(T4[0].todo, [])
  assert.deepEqual(T4[1].todo, ["CLOSE_DEFECT"])
  assert.deepEqual(T5[1].slots?.map(s => s.votes), [1, 1, 1])
  run.send("T4", bug, "CLOSE_BLOCKER", "QA", { rel: rel + 2, passIds: ids }, "REJECTED")
  run.send("T4", ordinary, "CLOSE_DEFECT", "QA", { rel: rel + 2 })
})

test("a later missing defect suspends an existing pointer while preserving votes", () => {
  const run = scheduled()
  const payload = passTwoAndRecord(run)
  run.send("T5", rel + 1, "READBACK_CONFIRMED", "QA", payload)
  run.send("T5", rel + 1, "RELEASE_APPROVED", "APPROVER", {})
  run.send("T1", feature.objectId, "FEATURE_EFFECTIVE", "PRODUCT", { effectiveVersion: rel + 1 })
  assert.equal(run.view().tables.T1.at(-1)?.valid, true)
  missingDefect(run, 1)
  const { T1, T2, T5 } = run.view().tables
  assert.equal(T1.at(-1)?.valid, false)
  assert.equal(T2[0].status, "AWAITING_ACCEPTANCE")
  assert.equal(T5[0].status, "PENDING")
  assert.deepEqual(T5[0].slots?.map(s => s.votes), [1, 1, 1])
  for (const output of Object.values(render(run.view()))) assert(output.includes("历史指针"))
})

const secondTask = task + 2
const nextBuild = "2".repeat(40)
const secondLock = { build: nextBuild, prevVersion: rel + 1 }
const openPayload = {
  rel: rel + 1, severity: "P2", blocking: false, source: "T", owner: "lead", fixer: "member"
}
function signedWithDefect(severity = "P2") {
  const run = scheduled()
  run.send("T5", rel + 1, "ACCEPTANCE_SIGNED", "BIZ", { acceptanceId: ids[0], verdict: "PASS" })
  run.send("T4", bug, "DEFECT_OPENED", "QA", { ...openPayload, severity })
  assert.deepEqual(run.book().facts[8].refs, [4, 7])
  assert.equal(run.view().verification, "VERIFIED")
  assert.equal(run.view().tables.T4[0].valid, true)
  return run
}
function checkRevision(run: ReturnType<typeof scheduled>, locked: number[], refused: number[]) {
  const state = run.view()
  const index = Object.values(state.index).sort((a, b) => a.seq - b.seq)
  const facts = run.book().facts
  assert.deepEqual(index.map(i => i.seq), facts.map(f => f.seq))
  assert.deepEqual(index.filter(i => i.lock).map(i => i.seq), locked)
  assert.deepEqual(run.book().journal.filter(j => j.result === "REJECTED").map(j => j.seq), refused)
  for (const n of refused) assert(!state.index[run.book().journal[n - 1].keyHash])
  const history = Object.values(state.tables).flat().flatMap(r => r.history).sort((a, b) => a.seq - b.seq)
  assert.deepEqual(history.map(h => h.refs), facts.map(f => f.refs))
  assert.deepEqual(index.map(i => i.refs), facts.map(f => f.refs))
  assert.equal(state.tables.T2[0].status, "AWAITING_ACCEPTANCE")
  for (const output of Object.values(render(state))) {
    const board = output.replaceAll("\\", "")
    for (const item of Object.values(state.tables).flat()) {
      const fields = [item.objectId, item.revision, item.status, item.lock]
      if (item.effectiveVersion) fields.push(item.valid ? "生效版" : "历史指针", item.effectiveVersion)
      const label = fields.filter(Boolean).join(" ")
      assert(board.includes(`${label} · ${item.valid ? "当前" : "历史或暂停"}`))
    }
    assert.equal(board.includes(secondTask), state.tables.T3.length > 1)
    assert.equal(board.includes(rel + 2), state.tables.T5.length > 1)
  }
  return J([state, render(state)])
}

for (const severity of ["P2", "P1"]) {
  test(`P1-08 locked open or return cannot authorize revision ${severity}`, () => {
    const run = signedWithDefect(severity)
    run.observe(9)
    run.send("T3", secondTask, "TASK_OPENED", "LEAD", { name: "Task" }, "REJECTED")
    run.send("T3", secondTask, "ENGINEERING_SUBMITTED", "LEAD", { build: nextBuild }, "REJECTED")
    run.send("T5", rel + 2, "RELEASE_LOCKED", "LEAD", secondLock, "REJECTED")
    for (const i of [1, 2]) {
      run.send("T5", rel + 1, "ACCEPTANCE_SIGNED", seats[i], { acceptanceId: ids[i], verdict: "PASS" })
    }
    const a = run.view().tables.T5[0]
    assert.equal(a.returned, severity === "P1")
    assert.deepEqual(a.slots?.map(s => s.votes), [1, 1, 1])
    assert.equal(a.lock, undefined)
    run.send("T5", rel + 1, "RELEASE_APPROVED", "APPROVER", {}, "REJECTED")
    checkRevision(run, [9], [10, 11, 12, 15])
  })
}
test("P1-08 a task loses its actual permission before the successor lock", () => {
  const run = signedWithDefect()
  run.send("T3", secondTask, "TASK_OPENED", "LEAD", { name: "Task" })
  run.send("T3", secondTask, "ENGINEERING_SUBMITTED", "LEAD", { build: nextBuild })
  assert.deepEqual(run.book().facts[9].refs, [4, 7, 9])
  run.observe(9)
  run.send("T5", rel + 2, "RELEASE_LOCKED", "LEAD", secondLock, "REJECTED")
  assert.equal(run.view().tables.T3[1].valid, false)
  assert.equal(run.view().tables.T5[0].valid, true)
  checkRevision(run, [9, 10, 11], [12])
})
test("P1-08 the same dependency reaches a locked successor even after restoration", () => {
  function play() {
    const run = signedWithDefect()
    run.lock(2)
    assert.deepEqual(run.book().facts[11].refs, [4, 7, 9, 6, 11])
    assert.equal(run.view().tables.T5[1].valid, true)
    run.observe(9)
    assert.equal(run.view().tables.T5[1].valid, false)
    const frozen = checkRevision(run, [9, 10, 11, 12], [])
    for (const missing of [9, undefined, undefined]) {
      run.observe(missing)
      assert.equal(checkRevision(run, [9, 10, 11, 12], []), frozen)
    }
    return frozen
  }
  assert.equal(play(), play())
})
for (const source of ["open", "return", "failure"]) {
  test(`P1-08 deterministic active basis only ${source}`, () => {
    const run = signedWithDefect()
    run.send("T4", "BUG-20270102-002", "DEFECT_OPENED", "QA", openPayload)
    const severity = source === "open" ? "P2" : "P1"
    run.send("T4", "BUG-20270102-003", "DEFECT_OPENED", "QA", { ...openPayload, severity })
    if (source === "failure") {
      run.send("T5", rel + 1, "ACCEPTANCE_SIGNED", "QA", { acceptanceId: ids[2], verdict: "FAIL" })
      run.send("T5", rel + 1, "ACCEPTANCE_SIGNED", "UX", { acceptanceId: ids[1], verdict: "FAIL" })
    }
    run.observe(9)
    run.lock(2)
    const cause = source === "open" ? 10 : source === "return" ? 11 : 13
    const facts = run.book().facts
    assert.deepEqual(facts.at(-3)?.refs, [4, 7, cause])
    assert.deepEqual(facts.at(-1)?.refs, [4, 7, cause, 6, facts.length - 1])
    assert(run.view().tables.T5[1].valid)
    checkRevision(run, [9], [])
    run.observe(cause === 10 ? 11 : 10)
    assert(run.view().tables.T5[1].valid)
    checkRevision(run, [9, cause === 10 ? 11 : 10], [])
  })
}

const approvalB = rel + 2
const pendingC = rel + 3
const passesB = ["ACC-20270102-004", "ACC-20270102-005", "ACC-20270102-006"]
const passesC = ["ACC-20270102-007", "ACC-20270102-008", "ACC-20270102-009"]
function retestedB(kind: string) {
  const run = scheduled()
  const verdict = kind === "basis" ? "PASS" : "FAIL"
  const severity = kind === "blocker" ? "P1" : "P2"
  run.send("T5", rel + 1, "ACCEPTANCE_SIGNED", "BIZ", { acceptanceId: ids[0], verdict })
  run.send("T4", bug, "DEFECT_OPENED", "QA", { ...openPayload, severity })
  run.lock(2)
  run.send("T4", bug, "READY_FOR_RETEST", "MEMBER", { rel: approvalB })
  run.send("T4", bug, "RETESTED", "QA", { rel: approvalB, verdict: "PASS" })
  for (const [i, seat] of seats.entries()) {
    run.send("T5", approvalB, "ACCEPTANCE_SIGNED", seat, { acceptanceId: passesB[i], verdict: "PASS" })
  }
  const basis = kind === "basis" ? 9 : 8
  assert.deepEqual(run.book().facts[9].refs, [4, 7, basis])
  assert.deepEqual(run.book().facts[11].refs, [4, 7, basis, 6, 11])
  return run
}

for (const kind of ["closed-first", "approved-first", "basis", "blocker"]) {
  for (const altered of [false, true]) {
    test(`P1-09 approval dependencies ${kind} changed=${altered}`, () => {
      const run = retestedB(kind)
      const approve = () => run.send("T5", approvalB, "RELEASE_APPROVED", "APPROVER", {})
      const approvedFirst = kind === "approved-first"
      const closure = approvedFirst ? 19 : 18
      if (approvedFirst) {
        assert.equal(run.view().tables.T4[0].status, "PASS")
        approve()
      }
      if (kind === "blocker") {
        run.send("T4", bug, "CLOSE_BLOCKER", "QA", { rel: approvalB, passIds: passesB })
      } else {
        run.send("T4", bug, "CLOSE_DEFECT", "QA", { rel: approvalB })
      }
      if (!approvedFirst) approve()
      const approval = run.book().facts[approvedFirst ? 17 : 18]
      assert.equal(approval.event.action, "RELEASE_APPROVED")
      const approvalRefs = [17, 4, 12, 15, 16]
      if (kind === "blocker") approvalRefs.push(closure)
      assert.deepEqual(approval.refs, approvalRefs)
      assert.equal(run.view().tables.T5[1].status, "APPROVED")
      run.send("T4", "BUG-20270102-002", "DEFECT_OPENED", "QA", { ...openPayload, rel: approvalB })
      run.lock(3)
      const confirmation = passTwoAndRecord(run, pendingC, passesC)
      assert.equal(run.book().facts.length, 26)
      assert.deepEqual(run.book().facts[20].refs, [4, 12, 20])
      assert.deepEqual(run.book().facts[22].refs, [4, 12, 20, 6, 11, 22])
      assert.deepEqual(run.view().tables.T5[2].todo, ["READBACK_CONFIRMED"])
      const linked = kind === "basis" || kind === "blocker"
      const priorLocks = kind === "basis" ? [9, 10, 11] : [9]
      const downstream = Array.from({ length: 15 }, (_, i) => 12 + i)
      const locked = linked ? [...priorLocks, ...downstream] : [9, 13, 14, closure]
      const issue = altered ? "HASH_MISMATCH" : "ORIGINAL_MISSING"
      run.observe(closure, altered ? H("different content") : "MISSING")
      function inspect(confirmed: boolean) {
        const state = run.view()
        const { T2, T4, T5 } = state.tables
        assert.equal(T2[0].status, "AWAITING_ACCEPTANCE")
        assert.equal(T4[0].lock, "AWAITING_AUDIT_HALT")
        assert.deepEqual(T5[1].slots?.map(s => s.votes), linked ? [0, 0, 0] : [1, 1, 1])
        assert.deepEqual(T5[2].slots?.map(s => s.votes), linked ? [0, 0, 0] : [1, 1, Number(confirmed)])
        assert.deepEqual(T5[2].todo, linked || confirmed ? [] : ["READBACK_CONFIRMED"])
        assert.equal(T5[2].status, "PENDING")
        assert.deepEqual(run.book().alerts.map(a => a.code).sort(), confirmed ? [issue] : [issue, "READBACK_PENDING"])
        for (const output of Object.values(render(state))) {
          const board = output.replaceAll("\\", "")
          const todo = board.split("阻断缺陷与退回")[0]
          assert(!todo.includes("RELEASE_APPROVED") && !todo.includes("CLOSE_BLOCKER"))
          assert.equal(todo.includes("READBACK_CONFIRMED"), !linked && !confirmed)
          assert.equal(board.split("零票").length - 1, linked ? 6 : confirmed ? 0 : 1)
          assert(board.includes(issue) && board.includes("AWAITING_ACCEPTANCE"))
        }
        return checkRevision(run, locked, [])
      }
      inspect(false)
      run.send("T5", pendingC, "READBACK_CONFIRMED", "QA", confirmation, linked ? "HALTED" : "APPLIED")
      if (linked) {
        assert.equal(run.book().journal[26].code, "LOCKED")
        assert.equal(run.book().keys.size, 26)
      } else {
        assert.deepEqual(run.book().facts[26].refs, [26, 4, 23])
        assert.equal(run.book().keys.size, 27)
      }
      const after = inspect(!linked)
      run.observe()
      assert.equal(inspect(!linked), after)
      run.observe()
      assert.equal(inspect(!linked), after)
      if (!linked) {
        run.send("T5", pendingC, "RELEASE_APPROVED", "APPROVER", {}, "REJECTED")
        run.send("T1", feature.objectId, "FEATURE_EFFECTIVE", "PRODUCT", { effectiveVersion: approvalB }, "REJECTED")
      }
    })
  }
}

test("P1-09 the revision freeze still suspends a previously effective pointer", () => {
  const run = retestedB("closed-first")
  run.send("T4", bug, "CLOSE_DEFECT", "QA", { rel: approvalB })
  run.send("T5", approvalB, "RELEASE_APPROVED", "APPROVER", {})
  run.send("T1", feature.objectId, "FEATURE_EFFECTIVE", "PRODUCT", { effectiveVersion: approvalB })
  assert.equal(run.view().tables.T1[1].valid, true)
  run.observe(18)
  const { T1, T2, T5 } = run.view().tables
  assert.equal(T1[1].valid, false)
  assert.equal(T1[1].effectiveVersion, approvalB)
  assert.equal(T2[0].status, "AWAITING_ACCEPTANCE")
  assert.deepEqual(T5[1].slots?.map(s => s.votes), [1, 1, 1])
  checkRevision(run, [9, 13, 14, 18], [])
})
