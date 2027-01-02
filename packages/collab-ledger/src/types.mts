export type Scope = { org: string, room: string }
export type Person = { subject: string, senderEmail: string, seats: string[], side: string }
export type Day = { day: string, windows: [string, string][] }
export type Domain = { project: string, is_drill: boolean, scope?: Scope }
export type Policy = Domain & {
  botId: string, epoch: string, team: string, people: Person[], calendar: Day[]
}
export type Attachment = { id: string, name: string, type: string, data: string }
export type Row = {
  seq: number, senderEmail: string, botId: string, epoch: string
  threadId: string, messageId: string, body: string, attachments: Attachment[]
}
export type Seal = { anchorCommitOrMsgId: string, subject: string }
export type Proofs = {
  origin: (Seal & { seq: number, rowHash: string })[]
  documents: (Seal & { statement: string, sha256: string })[]
}
export type Signature = {
  fromSeat: string, timestamp: string, anchorCommitOrMsgId: string, sha256: string
}
export type Ballot = { acceptanceId: string, verdict: string }
export type Vote = Ballot & Signature & { signer: string }
export type Payload = Partial<Ballot> & {
  name?: string, feature?: string, effectiveVersion?: string, due?: string
  build?: string, prevVersion?: string, rel?: string, source?: string
  severity?: string, blocking?: boolean, owner?: string, fixer?: string
  passIds?: string[], receipt?: string, vote?: Vote
}
export type Event = Domain & Signature & {
  schema: string, table: string, objectId: string, revision: string, action: string, payload: Payload
}
export type Fact = {
  seq: number, event: Event, user: Person, refs: number[], key: string, content: string, target: string
}
export type Failure = { code: string, expected: string, observed: string }
export type Alert = Failure & { seq: number, target: string, refs: number[] }
export type RecordLine = {
  seq: number, rowHash: string, keyHash: string, subject: string
  result: string, code: string, refs: number[]
}
export type Book = {
  policy: Policy, facts: Fact[], keys: Map<string, Fact>, locks: Set<string>
  journal: RecordLine[], alerts: Alert[]
}
export type Observations = ReadonlyMap<string, string>
export type Batch = { policy: Policy, proofs: Proofs, rows: Buffer[], hashes: string[], pin: string }
export type Pairs = [string, string][]
export type Segment = [string, string, string[], string, boolean, Pairs]
export type Options = {
  root: string, project: string, mode: string, pin: string, head: string, verify: boolean
}
export const seats = ["BIZ", "UX", "QA"]
export const writers = ["PRODUCT", "LEAD", ...seats, "MEMBER"]
export const tables = ["T1", "T2", "T3", "T4", "T5"]
export const missing = "MISSING"
export const none = "NONE"
export const zero = "0".repeat(64)
export function required<T,>(value: T | undefined): T {
  check(value !== undefined)
  return value
}
export function check(value: unknown): asserts value {
  if (!value) throw new Error("INVALID")
}
