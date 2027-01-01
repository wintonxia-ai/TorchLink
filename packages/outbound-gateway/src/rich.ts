import { hash as digest, randomUUID } from "node:crypto";
import { mailbox } from "./config.js";
import { check, key, nonempty, object } from "./protocol.js";

export function hash(tag: string, value: unknown) {
  const canonical = JSON.stringify(value, (_, x) => {
    if (typeof x === "number") check(Number.isSafeInteger(x));
    if (!x || typeof x !== "object" || Array.isArray(x)) return x;
    const keys = Object.keys(x).sort();
    return Object.fromEntries(keys.map((k) => [k, x[k]]));
  });
  return digest("sha256", tag + "\0" + canonical);
}

const header = (s: unknown): s is string => typeof s === "string" && [...s].every((c) => c >= " " && c !== "\x7f");
const messageId = (s: unknown) => nonempty(s) && s.length <= 256 && /^[!-~]+$/.test(s) && /^[^<>@]+@[^<>@]+$/.test(s);

function calendar(raw: unknown, sender: string, target: string) {
  object(raw, "method uid sequence filename ics");
  const { method, uid, sequence, filename, ics } = raw;
  check((method === "REQUEST" || method === "CANCEL") && filename === "invite.ics" && nonempty(uid));
  check(typeof sequence === "number" && Number.isSafeInteger(sequence) && sequence >= 0);
  check(nonempty(ics) && Buffer.byteLength(ics) <= 262144 && !/[\r\n]/.test(ics.replaceAll("\r\n", "")));
  const lines = ics.replace(/\r\n[ \t]/g, "").split("\r\n");
  const values = (k: string) =>
    lines.flatMap((line) => {
      const match = new RegExp("^" + k + '(?:;(?:[^:"]|"[^"]*")*)?:(.*)$').exec(line);
      return match ? [match[1]] : [];
    });
  const one = (k: string, v: string) => check(JSON.stringify(values(k)) === JSON.stringify([v]));
  check(lines[0] === "BEGIN:VCALENDAR" && lines.at(-2) === "END:VCALENDAR" && lines.at(-1) === "");
  check(lines.filter((line) => line === "BEGIN:VEVENT").length === 1 && lines.includes("END:VEVENT"));
  one("METHOD", method);
  one("UID", uid);
  one("SEQUENCE", String(sequence));
  one("ORGANIZER", "mailto:" + sender);
  check(values("ATTENDEE").includes("mailto:" + target));
  return Object.freeze({ method, ics });
}

const blockedName =
  /\.(exe|bat|cmd|com|msi|dll|scr|pif|vbs|vbe|js|mjs|cjs|jse|wsf|wsh|ps1|psm1|sh|bash|zsh|hta|jar|app|dmg|pkg|lnk|reg|cpl|html?|xhtml|svg|xml)$/i;
const blockedType =
  /^(application\/(x-(msdownload|dosexec|executable|sh|shellscript|bat|csh|javascript)|javascript|java-archive|hta|xhtml\+xml|xml)|text\/(javascript|vbscript|html|xml)|image\/svg\+xml)$/;
export function richIntent(raw: unknown, from: string) {
  object(raw, "effect_key intent_sha256 intent blobs");
  const { effect_key, intent_sha256, intent, blobs } = raw;
  key(effect_key);
  key(intent_sha256);
  object(
    intent,
    "sender from_display to_display to cc bcc subject body_text body_html in_reply_to references attachments imip",
  );
  const { sender, from_display, to_display, to, cc, bcc } = intent;
  const { subject, body_text, body_html, in_reply_to, references } = intent;
  const { attachments, imip } = intent;
  check(mailbox(sender) && Array.isArray(to) && to.length && Array.isArray(cc) && Array.isArray(bcc));
  check(sender === from, "FORBIDDEN");
  const recipients = to.concat(cc, bcc);
  check(recipients.length <= 20 && recipients.every(mailbox) && new Set(recipients).size === recipients.length);
  check(header(from_display) && header(to_display) && (!to_display || to.length === 1));
  check(header(subject) && subject.length <= 500 && typeof body_text === "string" && body_text.length <= 100000);
  check(body_html === null || (typeof body_html === "string" && body_html.length <= 200000));
  check(in_reply_to === null || messageId(in_reply_to));
  check(Array.isArray(references) && references.length <= 20);
  check(references.every(messageId) && references.join(" ").length <= 4096);
  check(Array.isArray(attachments) && attachments.length <= 5);
  check(Array.isArray(blobs) && blobs.length === attachments.length);
  const ids = new Set<string>();
  let total = 0;
  const files = attachments.map((a: unknown, j) => {
    object(a, "id name content_type size_bytes sha256");
    const { id, name, content_type: type, size_bytes, sha256 } = a;
    check(nonempty(id) && !(id in Object.prototype) && !ids.has(id));
    ids.add(id);
    check(header(name) && name === name.trim() && name.length && name.length <= 180 && !/[\\/:]|\.\.|\.$/.test(name));
    check(!/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i.test(name));
    check(!blockedName.test(name));
    check(header(type) && type.length <= 128 && /^[a-z0-9][a-z0-9.+-]*\/[a-z0-9][a-z0-9.+-]*$/.test(type));
    check(!blockedType.test(type));
    key(sha256);
    check(nonempty(blobs[j]));
    const bytes = Buffer.from(blobs[j], "base64");
    total += bytes.length;
    check(bytes.length && bytes.length <= 5242880 && total <= 10485760 && bytes.toString("base64") === blobs[j]);
    const actual = digest("sha256", bytes);
    check(bytes.length === size_bytes && actual === sha256, "INTENT_MISMATCH");
    return Object.freeze({ id, name, type, bytes });
  });
  if (imip !== null) check(to.length === 1 && recipients.length === 1 && !files.length && body_text && body_html);
  const invite = imip === null ? null : calendar(imip, sender, to[0]);
  check(hash("TL-INTENT/v2", intent) === intent_sha256, "INTENT_MISMATCH");
  for (const array of [to, cc, bcc, recipients, references, files]) Object.freeze(array);
  const headers = { from_display, to_display, to, cc, bcc, recipients };
  const rich = Object.freeze({ ...headers, body_html, in_reply_to, references, files, invite });
  return Object.freeze({ sender, recipient: to[0] as string, subject, body_text, effect_key, intent_sha256, rich });
}

export function mime(input: ReturnType<typeof richIntent>, bare: string) {
  const { sender, recipient, subject, body_text, rich } = input;
  const { invite, body_html, from_display, to_display } = rich;
  check(invite && body_html);
  const [mixed, alt] = [randomUUID(), randomUUID()];
  const encode = (s: string) => Buffer.from(s).toString("base64");
  const word = (s: string) => "=?UTF-8?B?" + encode(s) + "?=";
  const encoded = (s: string) => Array.from(s.matchAll(/.{1,15}/gu), ([chunk]) => word(chunk)).join("\r\n ");
  const fold = (s: string) =>
    encode(s)
      .match(/.{1,76}/g)
      ?.join("\r\n");
  const part = (s: string) => "Content-Transfer-Encoding: base64\r\n\r\n" + fold(s);
  const text = (type: string, s: string) => `--${alt}\r\nContent-Type: text/${type}; charset=utf-8\r\n${part(s)}`;
  return Buffer.from(
    [
      `From: ${encoded(from_display)} <${sender}>`,
      `To: ${encoded(to_display)} <${recipient}>`,
      `Subject: ${encoded(subject)}`,
      `Date: ${new Date().toUTCString()}`,
      `Message-ID: <${bare}>`,
      "MIME-Version: 1.0",
      `Content-Type: multipart/mixed; boundary="${mixed}"`,
      "",
      `--${mixed}`,
      `Content-Type: multipart/alternative; boundary="${alt}"`,
      "",
      text("plain", body_text),
      text("html", body_html),
      text("calendar; method=" + invite.method, invite.ics),
      `--${alt}--`,
      `--${mixed}`,
      'Content-Type: application/ics; name="invite.ics"',
      'Content-Disposition: attachment; filename="invite.ics"',
      part(invite.ics),
      `--${mixed}--`,
      "",
    ].join("\r\n"),
  );
}
