import { request } from "node:https";
import { connect, type TLSSocket } from "node:tls";
import type { Config, Principal } from "./config.js";
import type { Action } from "./lookup.js";
import { fields, statuses } from "./proof.js";
import { check, type Dict, digest, type Intent, nonempty, object, parse, type Rich } from "./protocol.js";
import { mime } from "./rich.js";

type Box = Principal["box"];
const using = ["core", "mail", "submission"].map((s) => `urn:ietf:params:jmap:${s}`);
const [, mail, submission] = using;
const max = 4 * 1024 * 1024;
const limits = new WeakMap<Box, number>();
export const getLimit = (box: Box) => limits.get(box) ?? 0;

function rpc(url: string, box: Box, signal: AbortSignal, calls?: unknown[] | Buffer, type = "application/json") {
  return new Promise<Dict>((resolve, reject) => {
    const req = request(
      url,
      {
        method: calls ? "POST" : "GET",
        signal,
        agent: false,
        rejectUnauthorized: true,
        headers: { authorization: box.auth, "content-type": type },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("error", reject);
        res.on("data", (b: Buffer) => {
          size += b.length;
          if (size > max) res.destroy(new Error());
          else chunks.push(b);
        });
        res.on("end", () => {
          try {
            check((res.statusCode === 200 || (Buffer.isBuffer(calls) && res.statusCode === 201)) && res.complete);
            const result = parse(Buffer.concat(chunks));
            object(result);
            resolve(result);
          } catch (e) {
            reject(e);
          }
        });
      },
    );
    req.on("error", reject);
    req.end(Buffer.isBuffer(calls) ? calls : calls ? JSON.stringify({ using, methodCalls: calls }) : undefined);
  });
}

export function response(data: unknown, box: Box, method: string, tag: string) {
  object(data);
  const rs = data.methodResponses;
  check(Array.isArray(rs) && rs.every((r) => Array.isArray(r) && r.length === 3));
  check(!rs.some((r) => r[2] === tag && r[0] === "error"));
  const hits = rs.filter((r) => r[2] === tag && r[0] === method);
  check(hits.length === 1);
  const result: unknown = hits[0][1];
  object(result);
  check(result.accountId === box.accountId);
  return result;
}

export async function discover(config: Config, box: Box, signal: AbortSignal) {
  signal.throwIfAborted();
  const s = await rpc(config.session, box, signal);
  check(s.apiUrl === config.api);
  const { capabilities, primaryAccounts, accounts } = s;
  object(capabilities);
  object(primaryAccounts);
  object(accounts);
  const { accountId, identityId } = box;
  const user = accounts[accountId];
  object(user);
  const caps = user.accountCapabilities;
  object(caps);
  check(user.isPersonal === true && user.isReadOnly === false && using.every((k) => capabilities[k]));
  const core = capabilities[using[0]];
  object(core);
  const limit = Number(core.maxObjectsInGet);
  check(Number.isSafeInteger(limit) && limit > 0);
  check([mail, submission].every((k) => primaryAccounts[k] === accountId && caps[k]));
  signal.throwIfAborted();
  const result = await rpc(config.api, box, signal, [
    ["Identity/get", { accountId }, "i"],
    ["Mailbox/get", { accountId }, "m"],
  ]);
  function find(method: string, tag: string, field: string, value: string) {
    const { list, notFound } = response(result, box, method, tag);
    check(Array.isArray(list) && (!notFound || (Array.isArray(notFound) && !notFound.length)));
    const matches = list.filter((row) => row[field] === value);
    check(matches.length === 1 && nonempty(matches[0].id));
    return matches[0].id as string;
  }
  check(find("Identity/get", "i", "email", box.sender_address) === identityId);
  const drafts = find("Mailbox/get", "m", "role", "drafts");
  const sent = find("Mailbox/get", "m", "role", "sent");
  check(drafts !== sent);
  limits.set(box, limit);
  return { drafts, sent, upload: s.uploadUrl, core, caps: caps[mail] };
}

export function batch(
  box: Box,
  input: Intent,
  bareId: string,
  drafts: string,
  sent: string,
  ids: Record<string, string> = {},
  blobId?: string,
) {
  const { sender, recipient, subject, body_text } = input;
  const { accountId, identityId } = box;
  const r = input.rich;
  check(sender === box.sender_address && (r || (recipient === box.recipient && digest(input) === input.intent_sha256)));
  const addr = (email: string) => ({ email });
  const draft = { mailboxIds: { [drafts]: true }, keywords: { $draft: true } };
  const d = {
    ...draft,
    messageId: [bareId],
    from: [{ email: sender, name: r?.from_display || undefined }],
    to: r?.to_display ? [{ email: recipient, name: r.to_display }] : (r?.to ?? [recipient]).map(addr),
    cc: r?.cc.length ? r.cc.map(addr) : undefined,
    inReplyTo: r?.in_reply_to ? [r.in_reply_to] : undefined,
    references: r?.references.length ? r.references : undefined,
    attachments: r?.files.length
      ? r.files.map(({ type, id, name }) => ({ blobId: ids[id], type, name, disposition: "attachment" }))
      : undefined,
    subject,
    textBody: [{ partId: "1", type: "text/plain" }],
    htmlBody: r?.body_html != null ? [{ partId: "2", type: "text/html" }] : undefined,
    bodyValues: { "1": { value: body_text }, "2": r?.body_html != null ? { value: r.body_html } : undefined },
  };
  const s = {
    emailId: "#d",
    identityId,
    envelope: { mailFrom: { email: sender }, rcptTo: (r?.recipients ?? [recipient]).map(addr) },
  };
  const onSuccessUpdateEmail = { "#s": { "keywords/$draft": null, mailboxIds: { [sent]: true } } };
  return Buffer.from(
    JSON.stringify({
      using,
      methodCalls: [
        blobId
          ? ["Email/import", { accountId, emails: { d: { ...draft, blobId } } }, "c0"]
          : ["Email/set", { accountId, create: { d } }, "c0"],
        ["EmailSubmission/set", { accountId, create: { s }, onSuccessUpdateEmail }, "c1"],
      ],
    }),
  );
}

export function receipt(data: unknown, box: Box, bareId: string, r?: Rich["rich"], observed?: Dict[]) {
  function single(value: unknown) {
    check(Array.isArray(value) && value.length === 1);
    return value[0] as unknown;
  }
  function match(value: unknown, expected: string) {
    object(value);
    check(value.email === expected);
  }
  function created(method: string, tag: string, label: string) {
    const r = response(data, box, method, tag);
    if (r.notCreated != null) object(r.notCreated, "");
    object(r.created, label);
    const row = r.created[label];
    object(row);
    check(nonempty(row.id));
    return { id: row.id, row };
  }
  object(data);
  const responses = data.methodResponses;
  check(Array.isArray(responses) && responses.length >= 2 && responses.length <= 3);
  check(responses[0][2] === "c0" && responses[1][2] === "c1");
  if (responses.length === 3) {
    const [method, result, tag] = responses[2];
    check(method === "Email/set" && tag === "c1" && result.accountId === box.accountId);
    if (result.created != null) object(result.created, "");
    if (result.notCreated != null) object(result.notCreated, "");
  }
  const email = created(r?.invite ? "Email/import" : "Email/set", "c0", "d");
  const sub = created("EmailSubmission/set", "c1", "s");
  check(sub.row.emailId === undefined || sub.row.emailId === email.id);
  check(sub.row.identityId === undefined || sub.row.identityId === box.identityId);
  const { messageId, from, to } = email.row;
  if (messageId !== undefined) check(single(messageId) === bareId);
  if (from !== undefined) match(single(from), box.sender_address);
  function group(value: unknown, expected: string[]) {
    if (value === null && !expected.length) return;
    check(Array.isArray(value) && value.length === expected.length);
    for (const [i, v] of value.entries()) match(v, expected[i]);
  }
  if (to !== undefined) group(to, r?.to ?? [box.recipient]);
  if (r && email.row.cc !== undefined) group(email.row.cc, r.cc);
  if (r && email.row.bcc !== undefined) group(email.row.bcc, []);
  const { envelope } = sub.row;
  if (envelope !== undefined) {
    object(envelope);
    match(envelope.mailFrom, box.sender_address);
    group(envelope.rcptTo, r?.recipients ?? [box.recipient]);
  }
  observed?.push(email.row, sub.row);
  return { email: email.id, submission: sub.id };
}

// A single HTTP/1.1 write on the already authenticated stream. Unexpected framing is uncertain.
function receive(socket: TLSSocket) {
  return new Promise<unknown>((resolve) => {
    let raw = Buffer.alloc(0);
    socket.once("close", () => resolve(null));
    socket.on("data", (chunk: Buffer) => {
      try {
        check(raw.length + chunk.length <= max);
        raw = Buffer.concat([raw, chunk]);
        const end = raw.indexOf("\r\n\r\n");
        if (end < 0) return;
        const header = raw.toString("latin1", 0, end);
        check(/^HTTP\/1\.[01] 200 /.test(header) && !/^transfer-encoding:/im.test(header));
        const lengths = [...header.matchAll(/^content-length: *(\d+) *\r?$/gim)];
        check(lengths.length === 1);
        const body = raw.subarray(end + 4);
        if (body.length < +lengths[0][1]) return;
        check(body.length === +lengths[0][1]);
        resolve(parse(body));
      } catch {
        resolve(null);
      }
      socket.destroy();
    });
  });
}

export async function prepare(
  config: Config,
  box: Box,
  input: Intent,
  bareId: string,
  stop: AbortSignal,
  lease?: AbortSignal,
) {
  const signal = AbortSignal.any([AbortSignal.timeout(input.rich ? 15000 : 3000), stop]);
  const { drafts, sent, upload, core, caps } = await discover(config, box, signal);
  signal.throwIfAborted();
  const url = new URL(config.api);
  const ids: Record<string, string> = {};
  let blobId: string | undefined;
  if (input.rich) {
    object(caps);
    const template = new URL("upload/", url).href + "{accountId}/";
    check(upload === template && Number(core.maxCallsInRequest) >= 2 && Number(core.maxObjectsInSet) >= 1);
    const target = template.replace("{accountId}", encodeURIComponent(box.accountId));
    async function put(bytes: Buffer, type: string) {
      check(bytes.length <= Number(core.maxSizeUpload));
      const data = await rpc(target, box, signal, bytes, type);
      check(data.accountId === box.accountId && data.size === bytes.length && nonempty(data.blobId));
      return data.blobId;
    }
    const { files, invite } = input.rich;
    check(files.reduce((n, f) => n + f.bytes.length, 0) <= Number(caps.maxSizeAttachmentsPerEmail));
    for (const file of files) ids[file.id] = await put(file.bytes, file.type);
    if (invite) blobId = await put(mime(input as Rich, bareId), "message/rfc822");
  }
  const body = batch(box, input, bareId, drafts, sent, ids, blobId);
  if (input.rich) check(body.length <= Number(core.maxSizeRequest));
  const primary = await channel(url, signal, lease);
  const spare = input.rich ? await channel(url, signal, lease).catch(() => null) : null;
  if (signal.aborted) {
    primary.abort();
    spare?.abort();
    signal.throwIfAborted();
  }
  const bytes = frame(url, box, body);
  const observed: Dict[] = [];
  async function complete(a: Action, proof: ReturnType<typeof receipt>, end: number) {
    const [d, s] = observed;
    if (s.threadId != null && d.threadId != null) check(s.threadId === d.threadId);
    if (!statuses(a, s) || !spare?.ready() || performance.now() >= end) return;
    let row: Dict;
    try {
      const args = { accountId: box.accountId, ids: [proof.submission], properties: fields };
      const method = "EmailSubmission/get";
      const query = Buffer.from(JSON.stringify({ using, methodCalls: [[method, args, "q"]] }));
      await spare.write(frame(url, box, query));
      const extra = await spare.reply;
      object(extra);
      check(Array.isArray(extra.methodResponses) && extra.methodResponses.length === 1);
      const { list, notFound } = response(extra, box, method, "q");
      check(Array.isArray(list) && list.length === 1 && (!notFound || (Array.isArray(notFound) && !notFound.length)));
      row = list[0];
      check(performance.now() < end && row?.id === proof.submission);
    } catch {
      return;
    }
    const { emailId, identityId, threadId } = row;
    const thread = s.threadId ?? d.threadId;
    if (nonempty(emailId)) check(emailId === proof.email);
    if (nonempty(identityId)) check(identityId === box.identityId);
    if (nonempty(threadId) && thread != null) check(threadId === thread);
    const envelope = row.envelope as Dict | undefined;
    const sender = (envelope?.mailFrom as Dict)?.email;
    if (nonempty(sender)) check(sender === box.sender_address);
    if (!Array.isArray(envelope?.rcptTo)) return;
    const addresses = envelope.rcptTo.map((v) => v?.email);
    if (!addresses.every(nonempty)) return;
    check(JSON.stringify(addresses.sort()) === JSON.stringify(input.rich?.recipients.toSorted()));
    if ([emailId, identityId, threadId, sender].every(nonempty)) statuses(a, row);
  }
  return {
    ...primary,
    observed,
    rich: input.rich,
    ids,
    complete,
    write: () => primary.write(bytes),
    abort() {
      primary.abort();
      spare?.abort();
    },
  };
}
function frame(url: URL, box: Box, body: Buffer) {
  return Buffer.concat([
    Buffer.from(
      [
        `POST ${url.pathname}${url.search} HTTP/1.1`,
        `Host: ${url.host}`,
        `Authorization: ${box.auth}`,
        "Connection: close",
        "Content-Type: application/json",
        `Content-Length: ${body.length}`,
        "",
        "",
      ].join("\r\n"),
    ),
    body,
  ]);
}
async function channel(url: URL, signal: AbortSignal, lease?: AbortSignal) {
  signal.throwIfAborted();
  const socket = connect({
    host: url.hostname,
    port: Number(url.port || 443),
    rejectUnauthorized: true,
    servername: url.hostname.includes(":") || /^[\d.]+$/.test(url.hostname) ? undefined : url.hostname,
  });
  const abort = () => socket.destroy();
  lease?.addEventListener("abort", abort, { once: true });
  socket.once("close", () => lease?.removeEventListener("abort", abort));
  try {
    await new Promise<void>((resolve, reject) => {
      signal.addEventListener("abort", abort);
      socket.on("error", reject);
      socket.once("close", () => reject(new Error()));
      socket.once("secureConnect", resolve);
      signal.throwIfAborted();
    });
    signal.throwIfAborted();
  } catch (e) {
    abort();
    throw e;
  } finally {
    signal.removeEventListener("abort", abort);
  }
  const reply = receive(socket);
  let attempted = false;
  return {
    abort,
    reply,
    attempted: () => attempted,
    ready: () => !attempted && socket.authorized && socket.writable && !socket.destroyed && !socket.bytesRead,
    write(bytes: Buffer) {
      attempted = true;
      return new Promise<void>((resolve, reject) => {
        socket.once("close", () => reject(new Error()));
        socket.write(bytes, (err) => (err ? reject(err) : resolve()));
      });
    },
  };
}

export type Query = "Email/query" | "Email/get" | "EmailSubmission/query" | "EmailSubmission/get";
export async function evidence(config: Config, box: Box, method: Query, args: Dict, signal: AbortSignal) {
  check(["Email/query", "Email/get", "EmailSubmission/query", "EmailSubmission/get"].includes(method));
  if (method.endsWith("/get")) check(Array.isArray(args.ids) && args.ids.length && args.ids.every(nonempty));
  else {
    object(args.filter);
    if (method === "Email/query") check(Array.isArray(args.filter.header));
    else if (args.filter.operator === "AND") {
      object(args.filter, "operator conditions");
      const clauses = args.filter.conditions;
      check(Array.isArray(clauses) && clauses.length === 2);
      object(clauses[0], "threadIds");
      object(clauses[1], "identityIds");
    } else object(args.filter, "threadIds");
  }
  const r = await rpc(config.api, box, signal, [[method, { ...args, accountId: box.accountId }, "q"]]);
  return response(r, box, method, "q");
}
