import { check, type Event, type Row } from "./types.mjs"

export function fields(value: unknown, required: string, optional = "") {
  check(value && typeof value === "object" && !Array.isArray(value))
  const keys = Object.keys(value)
  const must = required ? required.split(" ") : []
  const allowed = optional ? must.concat(optional.split(" ")) : must
  check(must.every(key => keys.includes(key)) && keys.every(key => allowed.includes(key)))
}
export function matches(value: unknown, pattern: RegExp): value is string {
  return typeof value === "string" && pattern.test(value)
}
function decode(bytes: Buffer) {
  const text = bytes.toString("utf8")
  check(Buffer.from(text).equals(bytes) && !text.startsWith("\uFEFF"))
  return text
}
export function readJson<T,>(bytes: Buffer, event = false): T {
  const text = decode(bytes)
  const parsed = JSON.parse(text)
  // Recover all key tokens from the validated syntax, including escaped duplicates.
  const stack: Set<string>[] = []
  const tokens = /"(?:[^"\\]|\\.)*"|[{}[\]]|null|-?[0-9][0-9.eE+-]*/g
  for (const match of text.matchAll(tokens)) {
    const token = match[0]
    if (token[0] === '"') {
      const value: string = JSON.parse(token)
      check(value === value.normalize("NFC") && !/[\p{Cc}\p{Cs}\p{Bidi_Control}]/u.test(value))
      if (/^[ \r\n\t]*:/.test(text.slice(match.index + token.length))) {
        const keys = stack.at(-1)
        check(keys && !keys.has(value))
        keys.add(value)
      }
    } else if (token === "{" || token === "[") {
      stack.push(new Set())
      check(stack.length <= (event ? 5 : 12))
    } else if (token === "}" || token === "]") {
      stack.pop()
    } else {
      check(!event && /^[1-9]\d*$/.test(token) && Number.isSafeInteger(Number(token)))
    }
  }
  return parsed
}
function base64(value: string) {
  check(typeof value === "string")
  const bytes = Buffer.from(value, "base64")
  check(bytes.toString("base64") === value)
  return bytes
}
export const id = /^[A-Za-z0-9_-]{1,128}$/
export function extract(row: Row): Event {
  fields(row, "seq botId epoch threadId messageId senderEmail body attachments")
  check([row.botId, row.threadId, row.messageId].every(value => matches(value, id)))
  check(Array.isArray(row.attachments) && row.attachments.length <= 1)
  const body = base64(row.body)
  check(body.length <= 7168)
  const text = decode(body)
  const [attachment] = row.attachments
  let bytes: Buffer
  if (row.attachments.length) {
    check(text === "" || text === "TL-COL-EVENT/v1")
    fields(attachment, "id name type data")
    check(matches(attachment.id, id) && attachment.type === "application/json")
    check(matches(attachment.name, /^[a-z0-9][a-z0-9_-]{0,59}\.json$/))
    bytes = base64(attachment.data)
  } else {
    const fence = "\x60".repeat(3)
    const end = text.includes("\r") ? "\r\n" : "\n"
    const lines = text.split(end)
    if (lines.at(-1) === "") lines.pop()
    check(lines.shift() === fence + "tl-col-event" && lines.pop() === fence)
    check(lines.every(line => !/[\r\n]/.test(line) && !line.includes(fence)))
    bytes = Buffer.from(lines.join(end))
  }
  check(bytes.length > 0 && bytes.length <= 6144)
  return readJson<Event>(bytes, true)
}
