import { EventEmitter } from "node:events";

// No transmission in these scenarios. The prepared TLS stream is real, but the write stays here.
export function intercept(mode, socket, client, callback, event) {
  if (mode === "holdWrite") {
    client.once("error", () => {
      event("pgError");
      event(socket.destroyed ? "destroyedOnError" : "stillWritable");
    });
    event("callbackPending");
    return true;
  }
  if (mode !== "badEnvelope" && mode !== "badMessageId") return false;
  const [{ accountId, sender_address }] = JSON.parse(process.env.OGW_BOXES);
  const d = { id: "e" };
  const s = { id: mode };
  if (mode === "badMessageId") d.messageId = ["other@tl.invalid"];
  else s.envelope = { mailFrom: { email: sender_address }, rcptTo: [{ email: sender_address }] };
  const payload = JSON.stringify({
    methodResponses: [
      ["Email/set", { accountId, created: { d } }, "c0"],
      ["EmailSubmission/set", { accountId, created: { s } }, "c1"],
    ],
  });
  queueMicrotask(() => {
    callback();
    socket.emit(
      "data",
      Buffer.from(`HTTP/1.1 200 OK\r\nContent-Length: ${Buffer.byteLength(payload)}\r\n\r\n${payload}`),
    );
  });
  return true;
}

let bare;
export function mockEvidence(mode, respond, event) {
  const req = new EventEmitter();
  req.end = (body) => {
    const [[method, args, tag]] = JSON.parse(body).methodCalls;
    const [{ accountId, identityId, sender_address, recipient }] = JSON.parse(process.env.OGW_BOXES);
    const from = { email: sender_address };
    const to = { email: recipient };
    const result = { accountId, queryState: "stable", position: 0 };
    if (method === "Email/query") {
      bare = args.filter.header[1];
      Object.assign(result, { total: 1, ids: ["E"] });
    } else if (method === "Email/get") {
      result.list = [{ id: "E", threadId: "T", messageId: [bare], from: [from], to: [to] }];
    } else if (method === "EmailSubmission/query") {
      if (args.position !== 0) {
        event("nextPageFailed");
        req.emit("error", Error("late page failure"));
        return;
      }
      if (args.filter.operator === "AND") Object.assign(result, { total: 0, ids: [] });
      else Object.assign(result, { total: 2, ids: ["s"] });
    } else if (method === "EmailSubmission/get") {
      event("sameEmail");
      result.state = "stable";
      result.list = [
        {
          id: "s",
          emailId: "E",
          threadId: "T",
          identityId: mode === "proofIdentity" ? "other" : identityId,
          envelope: { mailFrom: from, rcptTo: [mode === "proofEnvelope" ? from : to] },
        },
      ];
    } else {
      event("unexpectedMethod");
      req.emit("error", Error("not a read"));
      return;
    }
    const res = Object.assign(new EventEmitter(), { statusCode: 200, complete: true });
    respond(res);
    res.emit("data", Buffer.from(JSON.stringify({ methodResponses: [[method, result, tag]] })));
    res.emit("end");
  };
  return req;
}
