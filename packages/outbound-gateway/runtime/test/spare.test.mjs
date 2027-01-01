import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import https from "node:https";
import { syncBuiltinESMExports } from "node:module";
import test from "node:test";
import tls from "node:tls";
import { prepare, receipt } from "../dist/jmap.js";
import { fields } from "../dist/proof.js";
import { capture } from "./recipients.mjs";
import { assertWire, observer } from "./wire.mjs";

const api = "https://127.0.0.1:58443/jmap/";
const config = { api, session: api + "session" };
const box = { accountId: "a", identityId: "i", sender_address: "from", auth: "mock" };
const using = ["core", "mail", "submission"].map((k) => "urn:ietf:params:jmap:" + k);
const user = {
  isPersonal: true,
  isReadOnly: false,
  accountCapabilities: { [using[1]]: { maxSizeAttachmentsPerEmail: 1024 }, [using[2]]: {} },
};
const session = {
  apiUrl: api,
  uploadUrl: api + "upload/{accountId}/",
  capabilities: {
    ...user.accountCapabilities,
    [using[0]]: { maxCallsInRequest: 2, maxObjectsInSet: 3, maxSizeRequest: 9999, maxObjectsInGet: 10 },
  },
  primaryAccounts: { [using[1]]: "a", [using[2]]: "a" },
  accounts: { a: user },
};
const call = (name, tag, data) => [name, { accountId: "a", ...data }, tag];
const normalize = {
  methodResponses: [
    call("Identity/get", "i", { list: [{ email: "from", id: "i" }] }),
    call("Mailbox/get", "m", {
      list: [
        { role: "sent", id: "sent" },
        { role: "drafts", id: "drafts" },
      ],
    }),
  ],
};
const rich = { to: ["t"], cc: [], bcc: [], recipients: ["t"], references: [], files: [] };
const input = { sender: "from", recipient: "t", subject: "test", body_text: "hello", rich };
const yes = { undoStatus: "final", deliveryStatus: { t: { delivered: "yes", smtpReply: "250" } } };
const full = {
  id: "s",
  threadId: "tid",
  emailId: "e",
  identityId: "i",
  envelope: { mailFrom: { email: "from" }, rcptTo: [{ email: "t" }] },
  ...yes,
};
async function run(
  t,
  { direct = {}, extra = {}, bad = false, closed = false, expired = false, conflict = false, fault } = {},
) {
  const calls = [],
    events = [],
    checks = [],
    context = { typed: true };
  const event = (e) => events.push(e);
  const wire = observer(event);
  const original = [https.request, tls.connect];
  t.after(() => {
    [https.request, tls.connect] = original;
    syncBuiltinESMExports();
  });
  https.request = (url, opts, callback) => {
    checks.push(opts.rejectUnauthorized);
    const req = new EventEmitter();
    req.end = () => {
      const res = Object.assign(new EventEmitter(), { statusCode: 200, complete: true });
      callback(res);
      res.emit("data", Buffer.from(JSON.stringify(url === config.session ? session : normalize)));
      res.emit("end");
    };
    return req;
  };
  let channels = 0;
  const lease = new AbortController();
  const sockets = [];
  tls.connect = (options) => {
    const index = ++channels;
    checks.push(options.rejectUnauthorized);
    const socket = Object.assign(new EventEmitter(), {
      authorized: true,
      writable: true,
      destroyed: false,
      bytesRead: 0,
      destroy() {
        this.destroyed = true;
        this.emit("close");
      },
      write(frame, done) {
        const { methodCalls } = JSON.parse(frame.subarray(frame.indexOf("\r\n\r\n") + 4));
        calls.push([index, methodCalls]);
        if (fault === "attempted") return true;
        done();
        const response =
          index === 1
            ? [
                call("Email/set", "c0", { created: { d: { id: "e", threadId: "tid" } } }),
                call("EmailSubmission/set", "c1", { created: { s: { id: "s", ...direct } } }),
              ]
            : [call("EmailSubmission/get", bad ? "wrong" : "q", { list: [{ ...full, ...extra }], notFound: [] })];
        const body = JSON.stringify({ methodResponses: response });
        this.emit(
          "data",
          Buffer.from("HTTP/1.1 200 OK\r\nContent-Length: " + Buffer.byteLength(body) + "\r\n\r\n" + body),
        );
      },
    });
    sockets.push(socket);
    wire.attach(options, socket, (_, frame, get) => {
      capture(socket, frame, event, ["t"], context, get);
    });
    queueMicrotask(() => {
      socket.emit("secureConnect");
      if (index === 2 && closed) socket.destroy();
    });
    return socket;
  };
  syncBuiltinESMExports();
  const prepared = await prepare(config, box, input, "message", lease.signal, lease.signal);
  assert.equal(channels, 2);
  assert.deepEqual(checks, [true, true, true, true]);
  assert.equal(calls.length, 0);
  event("claimed");
  if (fault) {
    const attempted = fault === "attempted";
    const pending = attempted ? prepared.write() : null;
    lease.abort();
    assert(sockets.every((s) => s.destroyed));
    assert.equal(prepared.attempted(), attempted);
    if (pending) await assert.rejects(pending);
    assertWire(events, attempted ? 1 : 0, 2);
    return;
  }
  await prepared.write();
  const pair = receipt(await prepared.reply, box, "message", rich, prepared.observed);
  const action = { to_list: ["t"], cc_list: [], bcc_list: [] };
  const complete = prepared.complete(action, pair, performance.now() + (expired ? -1 : 1000));
  if (conflict) await assert.rejects(complete);
  else await complete;
  prepared.abort();
  assert.equal(channels, 2);
  assert.equal(calls[0][0], 1);
  assert.equal(calls[0][1].length, 2);
  if (closed || expired) {
    assert.equal(calls.length, 1);
    assert.equal(events.filter((e) => e === "wireWrite").length, 1);
    assert.equal(events.filter((e) => e === "extraRead").length, 0);
  } else assertWire(events, 1, 2);
  if (calls.length === 2)
    assert.deepEqual(calls[1], [2, [["EmailSubmission/get", { accountId: "a", ids: ["s"], properties: fields }, "q"]]]);
  return [action.r2, calls.length];
}
for (const [label, options, expected] of [
  ["complete", { direct: yes }, ["A", 1]],
  ["failure", { direct: { ...yes, deliveryStatus: { t: { delivered: "no", smtpReply: "452" } } } }, ["R", 1]],
  ["missing", {}, ["A", 2]],
  ["null", { direct: { undoStatus: "final", deliveryStatus: { t: null } } }, ["A", 2]],
  ["invalid tag", { bad: true }, ["?", 2]],
  ["not connected", { closed: true }, ["?", 1]],
  ["budget", { expired: true }, ["?", 1]],
  ["unknown", { extra: { undoStatus: "pending" } }, ["U", 2]],
  ...["emailId", "identityId", "threadId"].map((k) => [k, { extra: { [k]: "other" }, conflict: true }, ["?", 2]]),
  ["envelope", { extra: { envelope: { ...full.envelope, rcptTo: [{ email: "other" }] } }, conflict: true }, ["?", 2]],
])
  test("preconnected extra read: " + label, async (t) => {
    assert.deepEqual(await run(t, options), expected);
  });

for (const fault of ["before", "attempted"])
  test("loss aborts both generation sockets " + fault, (t) => run(t, { fault }));
