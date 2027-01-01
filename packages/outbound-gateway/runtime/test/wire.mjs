import assert from "node:assert/strict";
import { AsyncLocalStorage } from "node:async_hooks";

// Inspect only the outgoing method shape. Emit fixed event names, never headers or values.
function validFrame(chunk) {
  try {
    if (!Buffer.isBuffer(chunk) || !chunk.subarray(0, 22).equals(Buffer.from("POST /jmap/ HTTP/1.1\r\n"))) return false;
    const end = chunk.indexOf("\r\n\r\n");
    const body = chunk.subarray(end + 4);
    if (end < 0 || Number(/\r\nContent-Length: (\d+)/i.exec(chunk.toString("latin1", 0, end))?.[1]) !== body.length)
      return false;
    const { methodCalls } = JSON.parse(body);
    const [[name, a, c0], [method, b, c1]] = methodCalls;
    const s = b.create.s;
    if (methodCalls.length !== 2 || !a.accountId || a.accountId !== b.accountId || c0 !== "c0" || c1 !== "c1")
      return false;
    if (method !== "EmailSubmission/set" || !s.identityId || s.emailId !== "#d" || !b.onSuccessUpdateEmail["#s"])
      return false;
    const { mailFrom, rcptTo } = s.envelope;
    const addresses = rcptTo.map((x) => x.email);
    if (!rcptTo.length || addresses.length !== new Set(addresses).size) return false;
    if (![mailFrom, ...rcptTo].every((x) => typeof x.email === "string" && x.email && Object.keys(x).length === 1))
      return false;
    if (name === "Email/import") return Boolean(a.emails.d.blobId);
    const d = a.create.d;
    return (
      name === "Email/set" &&
      d.from.length === 1 &&
      d.from[0].email === mailFrom.email &&
      !("bcc" in d) &&
      d.to.length > 0 &&
      d.to.concat(d.cc ?? []).every((x, i) => x.email === addresses[i])
    );
  } catch {
    return false;
  }
}

export function observer(event) {
  const http = new AsyncLocalStorage();
  const mounted = new WeakSet();
  function request(url, send) {
    const path = new URL(url).pathname;
    event(path.endsWith("/session") ? "session" : path.includes("/upload/") ? "upload" : "rpc");
    return http.run(true, send);
  }
  function attach(options, socket, intercept) {
    if (options.host !== "127.0.0.1" || Number(options.port) !== 58443 || http.getStore()) return;
    assert(!mounted.has(socket), "duplicate observer");
    mounted.add(socket);
    const write = socket.write;
    socket.write = function (chunk, ...args) {
      // The only permitted non-submission on a preconnected socket is a single exact SID get.
      if (Buffer.isBuffer(chunk)) {
        let calls;
        try {
          calls = JSON.parse(chunk.subarray(chunk.indexOf("\r\n\r\n") + 4)).methodCalls;
        } catch {}
        if (calls?.length === 1 && calls[0]?.[0] === "EmailSubmission/get") {
          event("extraRead");
          if (intercept?.(args[0], chunk, calls[0])) return true;
          return write.call(this, chunk, ...args);
        }
      }
      event("wireWrite");
      if (!validFrame(chunk)) event("wireInvalid");
      if (Buffer.isBuffer(chunk) && chunk.subarray(0, 5).toString() === "POST ") {
        event("jmap");
        event("batch");
        if (intercept?.(args[0], chunk)) return true;
      }
      return write.call(this, chunk, ...args);
    };
    event("wireMounted");
  }
  return { request, attach };
}

// Check attachment independently even for an intentionally cancelled, zero-write channel.
export function assertWire(events, writes = 1, mounts = 1) {
  const count = (name) => events.filter((e) => e === name).length;
  assert.equal(count("wireMounted"), mounts, "observer mount count");
  assert(count("extraRead") <= (mounts === 2 ? 1 : 0));
  if (mounts === 2) {
    const claim = events.indexOf("claimed");
    assert(claim >= 0 && events.lastIndexOf("wireMounted") < claim);
    assert(!events.slice(claim).some((e) => ["rpc", "upload", "session"].includes(e)));
    assert.equal(count("extraRead"), count("needRead"));
    if (count("extraRead")) assert(events.indexOf("extraRead") > events.indexOf("batch"));
  }
  assert.equal(count("wireInvalid"), 0, "unexpected frame");
  assert.equal(count("wireWrite"), writes, "submission writes");
  assert.equal(count("batch"), writes, "submission batches");
}
