import assert from "node:assert/strict";
import test from "node:test";
import { assertWire, observer } from "./wire.mjs";

const endpoint = { host: "127.0.0.1", port: 58443 };
const to = [{ email: "to" }],
  from = [{ email: "from" }];
const d = { to, from };
const s = { emailId: "#d", identityId: "i", envelope: { mailFrom: from[0], rcptTo: to } };
const body = JSON.stringify({
  methodCalls: [
    ["Email/set", { accountId: "a", create: { d } }, "c0"],
    ["EmailSubmission/set", { accountId: "a", create: { s }, onSuccessUpdateEmail: { "#s": {} } }, "c1"],
  ],
});
const frame = Buffer.from(`POST /jmap/ HTTP/1.1\r\nContent-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
function fixture() {
  const events = [];
  const sink = {
    writes: 0,
    write() {
      this.writes++;
      return true;
    },
  };
  return { events, sink, wire: observer((e) => events.push(e)) };
}

test("V2 separates prepared submission and exact extra read, rejects duplicates or missing observation", () => {
  const { events, sink, wire } = fixture(),
    spare = fixture().sink;
  wire.attach(endpoint, sink);
  wire.attach(endpoint, spare);
  events.push("claimed");
  sink.write(frame);
  assertWire(events, 1, 2);
  const extra = Buffer.from("\r\n\r\n" + JSON.stringify({ methodCalls: [["EmailSubmission/get", {}, "q"]] }));
  events.push("needRead");
  assert.throws(() => assertWire(events, 1, 2));
  spare.write(extra);
  assertWire(events, 1, 2);
  spare.write(extra);
  assert.throws(() => assertWire(events, 1, 2));
  assert.equal(sink.writes, 1);
  assert.equal(spare.writes, 2);
});
test("target: zero writes on an attached socket", () => {
  const { wire, events, sink } = fixture();
  wire.attach(endpoint, sink);
  assertWire(events, 0);
  assert.throws(() => assertWire(events), /submission writes/);
});
test("target: one write reaches original socket", () => {
  const { wire, events, sink } = fixture();
  wire.attach(endpoint, sink);
  assert(sink.write(frame));
  assert.equal(sink.writes, 1);
  assertWire(events);
  assert.deepEqual(events, ["wireMounted", "wireWrite", "jmap", "batch"]);
});
test("target: second write and double attachment fail", () => {
  const { wire, events, sink } = fixture();
  wire.attach(endpoint, sink);
  assert.throws(() => wire.attach(endpoint, sink), /duplicate observer/);
  sink.write(frame);
  sink.write(frame);
  assert.equal(sink.writes, 2);
  assert.throws(() => assertWire(events), /submission writes/);
});
test("unrelated port and host are ignored", () => {
  const { wire, events, sink } = fixture();
  wire.attach({ ...endpoint, port: 0 }, sink);
  wire.attach({ ...endpoint, host: "unrelated.invalid" }, sink);
  sink.write(frame);
  assert.deepEqual(events, []);
});
test("missing attachment is never evidence, including expected zero", () => {
  const { events, sink } = fixture();
  sink.write(frame);
  for (const n of [0, 1]) assert.throws(() => assertWire(events, n), /mount count/);
});
test("prepare traffic is counted separately, including a binary upload", () => {
  const { wire, events, sink } = fixture();
  for (const path of ["session", "", "upload/a/"])
    wire.request("https://example.test/jmap/" + path, () => {
      wire.attach(endpoint, sink);
      sink.write(frame);
    });
  assert.deepEqual(events, ["session", "rpc", "upload"]);
  wire.attach(endpoint, sink);
  sink.write(frame);
  assertWire(events);
});
test("fragment or malformed frame cannot satisfy a single-write assertion", () => {
  const { wire, events, sink } = fixture();
  wire.attach(endpoint, sink);
  sink.write(frame.subarray(0, 40));
  assert.throws(() => assertWire(events), /unexpected frame/);
});
