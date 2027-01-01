import assert from "node:assert/strict";
import test from "node:test";
import { batch, receipt } from "../dist/jmap.js";
import { digest, Fault, failure, intent, parse, reference } from "../dist/protocol.js";

const box = { sender_address: "a@example.test", recipient: "b@example.test", accountId: "a", identityId: "i" };
const content = { sender: box.sender_address, recipient: box.recipient, subject: "QA", body_text: "你好\nA" };
const request = { ...content, effect_key: "a".repeat(64), attachments: [], intent_sha256: digest(content) };

test("TL-INTENT/v1 both original vectors", () => {
  assert.equal(digest(content), "e1c649b912a9d49ccc83477731a5e7476f3cb6c744b98f2b8c6dfeffd2058d2e");
  assert.equal(
    digest({ ...content, body_text: "你好\r\nA" }),
    "d290b1ee69504ed24275313a2f6b1c2944a0737238d133dfd5d4cfe2b777e95f",
  );
});
test("duplicate, escaped duplicate, invalid UTF8, null, surrogate and BOM", () => {
  for (const bad of [
    '{"a":1,"\\u0061":2}',
    '[{"a":1,"a":2}]',
    '"\\u0000"',
    '"\\udfff"',
    "\ufeff{}",
    Buffer.from([0xff]),
  ]) {
    assert.throws(() => parse(bad), Fault);
  }
  assert.deepEqual(parse('{"s":"\\"}😄","a":[{"s":""}]}'), { s: '"}😄', a: [{ s: "" }] });
});
test("exact shape, direction and digest", () => {
  for (const diff of [
    { sender: "other" },
    { subject: "a\nb" },
    { attachments: [1] },
    { body_text: 42 },
    { extra: true },
    { caller_subject: "other" },
    { callerSubject: "other" },
    { intent_sha256: "a".repeat(64) },
  ]) {
    assert.throws(() => intent({ ...request, ...diff }, box), Fault);
  }
  const input = intent(request, box);
  assert(Object.isFrozen(input));
  const {
    methodCalls: [c0, c1],
  } = JSON.parse(batch(box, input, "bare@example.test", "draft", "sent"));
  assert.deepEqual(c0[1].create.d.messageId, ["bare@example.test"]);
  assert.equal(c1[1].create.s.emailId, "#d");
  assert.equal(c1[1].create.s.envelope.rcptTo.length, 1);
  assert.deepEqual(c1[1].onSuccessUpdateEmail["#s"].mailboxIds, { sent: true });
});
test("ambiguous reference rejected, unavailable retryable only on lookup", () => {
  assert.throws(() => reference({ effect_key: request.effect_key, action_id: "x" }), Fault);
  assert.throws(() => reference({}), Fault);
  assert.equal(failure(Error()).body.retryable, false);
  assert.equal(failure(Error(), true).body.retryable, true);
});
test("both created labels, account, call tags and no contradiction", () => {
  const c0 = ["Email/set", { accountId: "a", created: { d: { id: "e" } } }, "c0"];
  const c1 = ["EmailSubmission/set", { accountId: "a", created: { s: { id: "s" } } }, "c1"];
  assert.deepEqual(receipt({ methodResponses: [c0, c1] }, box, "bare@tl.invalid"), { email: "e", submission: "s" });
  for (const rs of [
    [c0],
    [c1],
    [c0, c1, c1],
    [c0, [c1[0], { ...c1[1], accountId: "x" }, "c1"]],
    [c0, [c1[0], { ...c1[1], notCreated: { s: {} } }, "c1"]],
  ])
    assert.throws(() => receipt({ methodResponses: rs }, box, "bare@tl.invalid"));
});

test("P1-02 explicit bindings and malformed or contradictory echoes", () => {
  const mailFrom = { email: box.sender_address };
  const to = { email: box.recipient };
  const envelope = { mailFrom, rcptTo: [to] };
  const bare = "bare@tl.invalid";
  const verify = (d, s) =>
    receipt(
      {
        methodResponses: [
          ["Email/set", { accountId: "a", created: { d: { id: "e", ...d } } }, "c0"],
          ["EmailSubmission/set", { accountId: "a", created: { s: { id: "s", ...s } } }, "c1"],
        ],
      },
      box,
      bare,
    );
  assert.deepEqual(verify({ messageId: [bare], from: [mailFrom], to: [to] }, { envelope }), {
    email: "e",
    submission: "s",
  });
  for (const d of [
    { messageId: ["other@tl.invalid"] },
    { messageId: null },
    { messageId: bare },
    { messageId: [bare, bare] },
    { from: [to] },
    { to: [mailFrom] },
    { from: [] },
    { to: [to, to] },
    { from: null },
    { to: [{}] },
  ])
    assert.throws(() => verify(d, {}));
  for (const value of [
    null,
    {},
    { mailFrom: to, rcptTo: [to] },
    { mailFrom, rcptTo: [mailFrom] },
    { mailFrom, rcptTo: [] },
    { mailFrom, rcptTo: to },
    { mailFrom, rcptTo: [to, to] },
  ])
    assert.throws(() => verify({}, { envelope: value }));
});
