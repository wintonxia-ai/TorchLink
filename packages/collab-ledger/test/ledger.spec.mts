import assert from "node:assert/strict"
import test from "node:test"
import { extract, readJson } from "../src/parse.mjs"
import { H, J, evidence } from "../src/proof.mjs"
import { validate } from "../src/validate.mjs"
import { policy } from "../src/identity.mjs"
import { empty, prepare, reduce } from "../src/reduce.mjs"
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
  function apply(e: Event, whitespace = "", role = e.fromSeat) {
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
    const failure = plan.claim && !plan.old ? evidence(plan.claim, batch.proofs, () => sha256) : undefined
    state = reduce(state, plan, failure, true)
    return state.journal[seq - 1].result
  }
  function send(table: string, objectId: string, action: string, fromSeat: string, payload: Payload, wanted = "APPLIED") {
    const sha256 = H(String(batch.rows.length))
    const revision = table === "T1" ? "v2" : rev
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
  return { apply, send, lock, view: () => project(state, "run", "head", true) }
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
