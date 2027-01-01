import type { Principal } from "./config.js";
import type { Query } from "./jmap.js";
import { type Action, targets } from "./lookup.js";
import { check, type Dict, nonempty, object } from "./protocol.js";

export const fields = ["id", "emailId", "threadId", "identityId", "envelope", "deliveryStatus", "undoStatus"];
const verified = process.env.OGW_VERIFIED_JMAP === "stalwart-ce/0.13.3:immediate";
export function statuses(a: Action, { undoStatus: undo, deliveryStatus }: Dict) {
  const emails = targets(a);
  const ds = deliveryStatus as Record<string, Dict>;
  const valid = ds && typeof ds === "object" && !Array.isArray(ds) && Object.keys(ds).every((k) => emails.includes(k));
  const ce = verified && a.to_list && process.env.OGW_PROFILE === "v2";
  function packet(item: Dict | undefined) {
    if (item?.delivered === "no") return "R";
    if (undo != null && undo !== "final" && !(ce && undo === "pending")) return "U";
    if (item == null || undo == null) return "?";
    if (ce && undo === "final" && item.delivered === "unknown" && item.smtpReply === "250 2.1.5 Queued") return "A";
    const ok = typeof item.smtpReply === "string" && /^2\d\d( |$)/.test(item.smtpReply);
    return ok && (item.delivered === "yes" || item.delivered === "queued") ? "A" : "U";
  }
  const codes = emails.map((k, i) => {
    const current = valid ? packet(ds[k]) : ds == null ? packet(undefined) : "U";
    return ["R", "U", "A", "?"].find((code) => code === current || code === a.r2?.[i]);
  });
  a.r2 = codes.join("");
  return undo == null || ds == null || (valid && emails.some((k) => ds[k] == null));
}
type Page = { state: string; ids: string[]; total: number };
type Binding = { email: string; identity: string; from: string; to: string[] };
type Read = (method: Query, args: Dict) => Promise<Dict>;

class Conflict extends Error {}
function consistent(condition: unknown): asserts condition {
  if (!condition) throw new Conflict();
}

function address(v: unknown) {
  object(v);
  check(nonempty(v.email));
  return v.email;
}

function single(list: unknown) {
  check(Array.isArray(list));
  consistent(list.length === 1);
  return list[0] as unknown;
}

function stable(first: Page, last: Page) {
  check(
    first.total === last.total && first.state === last.state && JSON.stringify(first.ids) === JSON.stringify(last.ids),
  );
}

export async function prove(
  box: Principal["box"],
  a: Action,
  maxGet: number,
  read: Read,
  end = performance.now() + 5000,
) {
  let snapshot: string | undefined;
  let incomplete = false;
  const hits = new Set<string>();
  const all = new Map<string, Binding>();

  async function page(filter: Dict, position: number, mail = false): Promise<Page> {
    const limit = mail ? 2 : 32;
    const sort = mail ? {} : { sort: [{ property: "sentAt", isAscending: true }] };
    const q = await read(mail ? "Email/query" : "EmailSubmission/query", {
      filter,
      position,
      limit,
      calculateTotal: true,
      ...sort,
    });
    const { queryState, ids, total } = q;
    if (mail && typeof total === "number") consistent(total <= 1);
    check(Array.isArray(ids) && ids.every(nonempty));
    if (mail) consistent(new Set(ids).size <= 1);
    check(nonempty(queryState) && typeof total === "number" && Number.isSafeInteger(total) && total >= 0);
    check(position === q.position && ids.length <= limit && new Set(ids).size === ids.length);
    check(position + ids.length <= total && total <= 256 && (ids.length || !total));
    return { state: queryState, ids, total };
  }

  async function get(ids: string[], mail = false) {
    check(ids.length && ids.length <= maxGet);
    const properties = mail
      ? ["id", "messageId", "threadId", "from", "to", ...(a.to_list ? ["cc", "bcc"] : [])]
      : a.to_list
        ? fields
        : fields.slice(0, 5);
    const result = await read(mail ? "Email/get" : "EmailSubmission/get", { ids, properties });
    if (!mail) {
      check(nonempty(result.state));
      snapshot ??= result.state;
      if (snapshot !== result.state) incomplete = true;
    }
    check(Array.isArray(result.list));
    const remaining = new Set(ids);
    const rows: Dict[] = [];
    for (const item of result.list) {
      object(item);
      check(nonempty(item.id) && remaining.delete(item.id));
      rows.push(item);
    }
    if (remaining.size || (result.notFound != null && (!Array.isArray(result.notFound) || result.notFound.length))) {
      incomplete = true;
    }
    return rows;
  }

  const header = { header: ["Message-ID", a.rfc_message_id] };
  async function locate() {
    const first = await page(header, 0, true);
    if (first.total === 0) return { first };
    check(first.ids.length === 1);
    const [row] = await get(first.ids, true);
    check(row && nonempty(row.threadId));
    consistent(single(row.messageId) === a.rfc_message_id && address(single(row.from)) === box.sender_address);
    if (a.to_list) {
      for (const [name, values] of Object.entries({ to: a.to_list, cc: a.cc_list, bcc: [] })) {
        const list = row[name] === null ? [] : row[name];
        check(Array.isArray(list));
        consistent(JSON.stringify(list.map(address)) === JSON.stringify(values));
      }
    } else consistent(address(single(row.to)) === a.recipient);
    return { first, thread: row.threadId, email: first.ids[0] };
  }

  function observe(row: Dict, thread: string, email: string, restricted: boolean) {
    const { id, emailId, identityId, threadId, envelope } = row;
    check(nonempty(id) && nonempty(emailId) && nonempty(identityId) && nonempty(threadId));
    consistent(threadId === thread);
    if (!restricted && emailId === email) {
      hits.add(id);
      consistent(hits.size === 1);
    }
    if (restricted || emailId === email) consistent(identityId === box.identityId);
    object(envelope);
    // A known contradiction survives any later truncation. A match still requires both complete scans.
    const from = address(envelope.mailFrom);
    if (emailId === email) consistent(from === box.sender_address);
    check(Array.isArray(envelope.rcptTo));
    const group = targets(a);
    if (emailId === email) consistent(envelope.rcptTo.length === group.length);
    const to = envelope.rcptTo.map(address);
    if (emailId === email) consistent(JSON.stringify(to.toSorted()) === JSON.stringify(group.sort()));
    const entry = { email: emailId, identity: identityId, from, to };
    // The final decision is made against the complete B set, never the first A match.
    const prior = all.get(id);
    consistent(!prior || JSON.stringify(prior) === JSON.stringify(entry));
    if (a.to_list && emailId === email) statuses(a, row);
    all.set(id, entry);
  }

  async function scan(thread: string, email: string, restricted: boolean) {
    const filter = restricted
      ? { operator: "AND", conditions: [{ threadIds: [thread] }, { identityIds: [box.identityId] }] }
      : { threadIds: [thread] };
    const seen = new Set<string>();
    const first = await page(filter, 0);
    let current = first;
    for (let i = 0; i < 8; i++) {
      if (i) current = await page(filter, seen.size);
      if (current.state !== first.state || current.total !== first.total) incomplete = true;
      for (const id of current.ids) {
        check(!seen.has(id));
        seen.add(id);
      }
      for (let start = 0; start < current.ids.length; start += maxGet) {
        const rows = await get(current.ids.slice(start, start + maxGet));
        for (const row of rows) observe(row, thread, email, restricted);
      }
      if (seen.size === first.total) return { seen, first, filter };
    }
    throw Error("incomplete");
  }

  try {
    check(Number.isSafeInteger(maxGet) && maxGet > 0);
    consistent((a.to_list?.[0] ?? box.recipient) === a.recipient);
    const { first, thread, email } = await locate();
    if (!first.total) {
      stable(first, (await locate()).first);
      check(performance.now() < end);
      return { reason: "NO_PROOF" as const };
    }
    check(thread && email);
    const primary = await scan(thread, email, true);
    const full = await scan(thread, email, false);
    const [submission] = hits;

    const last = await locate();
    stable(first, last.first);
    consistent(thread === last.thread);
    stable(primary.first, await page(primary.filter, 0));
    stable(full.first, await page(full.filter, 0));
    check(!incomplete && performance.now() < end);
    const matching = [...full.seen].filter((id) => all.get(id)?.identity === box.identityId);
    consistent(primary.seen.size === matching.length && matching.every((id) => primary.seen.has(id)));
    if (!submission) return { reason: "NO_PROOF" as const };
    consistent(full.seen.has(submission) && primary.seen.has(submission));
    return { email, submission };
  } catch (e) {
    return { reason: e instanceof Conflict ? ("CONFLICT" as const) : ("LOOKUP_FAILED" as const) };
  }
}
