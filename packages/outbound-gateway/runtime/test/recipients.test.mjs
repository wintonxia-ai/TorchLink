import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import test from "node:test";
import { capture, facts, reportRecipients } from "./recipients.mjs";

const expected = ["one", "two", "three"];
const mixed = {
  one: { smtpReply: "250 2.1.5 private one", delivered: "queued" },
  two: { smtpReply: "452 4.4.5 private two", delivered: "no" },
  three: { smtpReply: "unexpected", delivered: "no" },
};
function response(deliveryStatus) {
  return {
    methodResponses: [
      ["Email/set", {}, "c0"],
      ["EmailSubmission/set", { created: { s: { id: "private", deliveryStatus } } }, "c1"],
      ["Email/set", { created: { s: { id: "private" } } }, "c1"],
    ],
  };
}
test("direct per-target evidence distinguishes explicit replies, missing fields and unknown values", () => {
  assert.equal(facts(response(mixed), expected), "rcpt|created|0|250/2.1.5/queued|452/4.4.5/no|?/?/no");
  assert.equal(facts(response(), expected), "rcpt|created|0|missing|missing|missing");
  assert.equal(
    facts(response({ one: mixed.two, two: mixed.two }), expected),
    "rcpt|created|0|452/4.4.5/no|452/4.4.5/no|missing",
  );
  assert.equal(facts(response({ other: mixed.one }), expected), "rcpt|created|1|missing|missing|missing");
});
test("capture reassembles a split response in memory without exposing identities", () => {
  const events = [],
    socket = new EventEmitter();
  const s = { envelope: { rcptTo: expected.map((email) => ({ email })) } };
  const frame = Buffer.from("\r\n\r\n" + JSON.stringify({ methodCalls: [null, [null, { create: { s } }]] }));
  assert.throws(() => capture(socket, frame, () => {}, expected.slice(1)));
  capture(socket, frame, (e) => events.push(e), expected);
  const body = Buffer.from(JSON.stringify(response(mixed)));
  socket.emit("data", Buffer.from("HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\n\r\n"));
  socket.emit("data", body.subarray(0, 11));
  assert.deepEqual(events, ["targets:3"]);
  socket.emit("data", body.subarray(11));
  assert.deepEqual(events, ["targets:3", "rcpt|created|0|250/2.1.5/queued|452/4.4.5/no|?/?/no"]);
  reportRecipients(events, 3);
  reportRecipients(["targets:3"], 3, true);
  assert.throws(() => reportRecipients(["targets:3"], 3));
});
