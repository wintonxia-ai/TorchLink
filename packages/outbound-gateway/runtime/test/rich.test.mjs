import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { batch, receipt } from "../dist/jmap.js";
import { prove } from "../dist/proof.js";
import { Fault } from "../dist/protocol.js";
import { hash, richIntent } from "../dist/rich.js";

const sender = "sender@example.test",
  recipient = "first@example.test";
const box = { sender_address: sender, recipient, accountId: "a", identityId: "i" };
const bytes = Buffer.from([0, 255, 12]);
const file = {
  id: "file",
  name: "safe.bin",
  content_type: "application/octet-stream",
  size_bytes: 3,
  sha256: createHash("sha256").update(bytes).digest("hex"),
};
const intent = {
  sender,
  to: [recipient, "second@example.test"],
  cc: ["copy@example.test"],
  bcc: ["hidden@example.test"],
  from_display: "Team",
  to_display: "",
  subject: "text",
  body_text: "body",
  body_html: "<p>body</p>",
  in_reply_to: "p@example.test",
  references: ["p@example.test"],
  attachments: [file],
  imip: null,
};
const make = (i = intent) => ({
  intent: i,
  blobs: [bytes.toString("base64")],
  intent_sha256: hash("TL-INTENT/v2", i),
  effect_key: "1".repeat(64),
});
const input = richIntent(make(), sender);
const bare = "id@example.test";
test("v2 binds ordered headers and original attachment bytes", () => {
  const {
    methodCalls: [
      [
        name,
        {
          create: { d },
        },
      ],
    ],
  } = JSON.parse(batch(box, input, bare, "drafts", "sent", { file: "blob" }));
  assert.equal(name, "Email/set");
  assert.deepEqual(
    d.to.map((x) => x.email),
    intent.to,
  );
  assert(!("bcc" in d));
  assert.equal(d.attachments[0].blobId, "blob");
  assert.equal(d.bodyValues["2"].value, intent.body_html);
  assert.equal(hash("TL-INTENT/v2", { b: 1, a: [2, 3] }), hash("TL-INTENT/v2", { a: [2, 3], b: 1 }));
  for (const change of [{ to: intent.to.toReversed() }, { body_html: null }, { cc: [] }, { references: [] }]) {
    assert.throws(() => richIntent({ ...make(), intent: { ...intent, ...change } }, sender), {
      code: "INTENT_MISMATCH",
    });
  }
  for (const change of [
    { to: [] },
    { cc: [recipient] },
    { subject: "x\r\ny" },
    { unexpected: true },
    { in_reply_to: "<a@b>" },
    { to_display: "multiple" },
  ])
    assert.throws(() => richIntent(make({ ...intent, ...change }), sender), Fault);
  for (const change of [
    { id: "constructor" },
    { name: "../unsafe" },
    { name: "bad.js" },
    { name: "COM1.bin" },
    { content_type: "text/html" },
    { size_bytes: 5 },
  ])
    assert.throws(() => richIntent(make({ ...intent, attachments: [{ ...file, ...change }] }), sender), Fault);
  for (const blobs of [[], [""], ["///+"], ["AB=="]])
    assert.throws(() => richIntent({ ...make(), blobs }, sender), Fault);
});
test("ambiguous V2 response is never accepted", () => {
  const mail = ["Email/set", { accountId: "a", created: { d: { id: "e" } } }, "c0"];
  const sub = ["EmailSubmission/set", { accountId: "a", created: { s: { id: "s" } } }, "c1"];
  const check = (...methodResponses) => receipt({ methodResponses }, box, bare, input.rich);
  assert.deepEqual(check(mail, sub), { email: "e", submission: "s" });
  assert.throws(() => check(sub, mail), Fault);
  assert.throws(() => check(mail, sub, ["Email/set", { accountId: "a", notCreated: { d: {} } }, "c1"]), Fault);
  assert.throws(
    () => check(mail, [sub[0], { accountId: "a", created: { s: { id: "s", emailId: "other" } } }, "c1"]),
    Fault,
  );
});
test("ordered 01b full identity evidence includes blind recipients and does not trust missing ones", async () => {
  const action = { recipient, rfc_message_id: bare, to_list: intent.to, cc_list: intent.cc, bcc_list: intent.bcc };
  const address = (email) => ({ email });
  for (const omit of [true, false]) {
    const scans = [];
    const proof = await prove(box, action, 1, async (method, args) => {
      if (method.endsWith("/query")) {
        if (method === "EmailSubmission/query") scans.push(args.filter);
        return { total: 1, queryState: "stable", ids: [method === "Email/query" ? "E" : "S"], position: 0 };
      }
      if (method === "Email/get")
        return {
          list: [
            {
              id: "E",
              messageId: [bare],
              threadId: "T",
              from: [address(sender)],
              to: intent.to.map(address),
              cc: intent.cc.map(address),
              bcc: null,
            },
          ],
        };
      const recipients = [...intent.to, ...intent.cc, ...(omit ? [] : intent.bcc)].reverse();
      return {
        state: "stable",
        list: [
          {
            id: "S",
            emailId: "E",
            threadId: "T",
            identityId: "i",
            envelope: { mailFrom: address(sender), rcptTo: recipients.map(address) },
          },
        ],
      };
    });
    assert.deepEqual(scans[0], { operator: "AND", conditions: [{ threadIds: ["T"] }, { identityIds: ["i"] }] });
    if (omit) assert.equal(proof.reason, "CONFLICT");
    else {
      assert.deepEqual(scans[1], { threadIds: ["T"] });
      assert.deepEqual(proof, { email: "E", submission: "S" });
    }
  }
});
