import { check, seats, writers, type Event, type Signature } from "./types.mjs"
import { fields, matches } from "./parse.mjs"

const lead = ["LEAD"]
const product = ["PRODUCT"]
const rules: Record<string, [string, string[], string, string?]> = {
  FEATURE_DEFINED: ["T1", product, "name"],
  FEATURE_RENAMED: ["T1", product, "name"],
  FEATURE_EFFECTIVE: ["T1", product, "effectiveVersion"],
  ISSUED: ["T2", product, "feature"],
  TAKEN: ["T2", lead, ""],
  SCHEDULED: ["T2", lead, "due"],
  TASK_OPENED: ["T3", lead, "name"],
  ENGINEERING_SUBMITTED: ["T3", lead, "build"],
  DEFECT_OPENED: ["T4", writers, "rel source severity blocking owner fixer"],
  REPRODUCED: ["T4", writers, "source"],
  READY_FOR_RETEST: ["T4", writers, "rel"],
  RETESTED: ["T4", seats, "rel verdict"],
  CLOSE_DEFECT: ["T4", seats, "rel"],
  CLOSE_BLOCKER: ["T4", ["QA"], "rel passIds"],
  RELEASE_LOCKED: ["T5", lead, "build", "prevVersion"],
  ACCEPTANCE_SIGNED: ["T5", seats, "acceptanceId verdict"],
  SURROGATE_RECORDED: ["T5", lead, "vote"],
  READBACK_CONFIRMED: ["T5", seats, "receipt vote"],
  RELEASE_APPROVED: ["T5", ["APPROVER"], ""]
}
export const digest = /^[a-f0-9]{64}$/
export const subject = /^[a-z][a-z0-9-]{0,31}$/
export function project(value: string) {
  return matches(value, /^[A-Za-z](?:[A-Za-z0-9.-]{0,46}[A-Za-z0-9])?$/) && !value.includes("..")
}
export function day(value: string) {
  check(matches(value, /^20\d{6}$/))
  const time = Date.UTC(+value.slice(0, 4), +value.slice(4, 6) - 1, +value.slice(6))
  check(new Date(time).toISOString().slice(0, 10).replaceAll("-", "") === value)
  return time
}
export function dateOf(value: string) {
  check(matches(value, /^20\d\d-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d\+08:00$/))
  const date = value.slice(0, 10).replaceAll("-", "")
  day(date)
  return date
}
export function anchor(value: string) {
  if (typeof value === "string" && /^git:[a-f0-9]{40}$/.test(value)) return
  check(matches(value, /^mid:[A-Za-z0-9_-]{7,342}$/))
  const raw = Buffer.from(value.slice(4), "base64url")
  check(raw.toString("base64url") === value.slice(4) && raw.length <= 256)
  check(/^<[A-Za-z0-9._+-]+@[A-Za-z0-9._+-]+>$/.test(raw.toString("latin1")))
}
function signature(value: Signature) {
  dateOf(value.timestamp)
  anchor(value.anchorCommitOrMsgId)
  check(matches(value.sha256, digest))
}
export function validate(e: Event) {
  fields(e, "schema project table objectId revision action fromSeat timestamp anchorCommitOrMsgId sha256 is_drill payload", "scope")
  check(e.schema === "TL-COL-EVENT/v1" && typeof e.is_drill === "boolean" && project(e.project))
  check(typeof e.action === "string" && Object.hasOwn(rules, e.action))
  const [table, roles, required, optional] = rules[e.action]
  check(e.table === table && roles.includes(e.fromSeat))
  signature(e)
  const prefix = e.is_drill ? "DRILL-" : ""
  const number = "(?!000)[0-9]{3}"
  const feature = new RegExp("^(?:F00-" + prefix + "[0-9]{2}|SET-" + prefix + number + ")$")
  const version = "v[1-9][0-9]{0,3}"
  function identifier(value: string, type: string, revision = false) {
    const end = type === "REL" && e.is_drill ? "[A-Z]" : number
    const pattern = "^" + type + "-" + prefix + "(20[0-9]{6})-" + end + (revision ? "-" + version : "") + "$"
    check(matches(value, new RegExp(pattern)))
    day(value.slice(type.length + 1 + prefix.length, type.length + 9 + prefix.length))
  }
  if (table === "T1") {
    check(matches(e.objectId, feature) && matches(e.revision, new RegExp("^" + version + "$")))
  } else {
    identifier(e.revision, "REQ", true)
    identifier(e.objectId, ["", "", "REQ", "TSK", "BUG", "REL"][Number(table[1])])
    if (table === "T2") check(e.revision.startsWith(e.objectId + "-"))
  }
  const p = e.payload
  fields(p, required, optional)
  if (p.name !== undefined) {
    check(typeof p.name === "string" && p.name.trim() === p.name && p.name.length && [...p.name].length <= 60)
  }
  if (p.feature !== undefined) check(matches(p.feature, feature))
  if (p.due !== undefined) day(p.due)
  if (p.build !== undefined) check(matches(p.build, /^[a-f0-9]{40}$/))
  if (p.source !== undefined) check(["G", "T"].includes(p.source))
  if (p.severity !== undefined) {
    check(matches(p.severity, /^P[0-3]$/) && typeof p.blocking === "boolean")
    check(matches(p.owner, subject) && matches(p.fixer, subject))
  }
  for (const rel of [p.rel, p.prevVersion, p.effectiveVersion]) if (rel !== undefined) identifier(rel, "REL")
  if (p.passIds !== undefined) {
    check(Array.isArray(p.passIds) && p.passIds.length === 3 && new Set(p.passIds).size === 3)
    for (const value of p.passIds) identifier(value, "ACC")
  }
  if (p.receipt !== undefined) anchor(p.receipt)
  if (p.vote !== undefined) {
    fields(p.vote, "signer fromSeat timestamp anchorCommitOrMsgId sha256 acceptanceId verdict")
    check(matches(p.vote.signer, subject) && seats.includes(p.vote.fromSeat))
    signature(p.vote)
  }
  const vote = p.vote ?? p
  if (vote.acceptanceId !== undefined) identifier(vote.acceptanceId, "ACC")
  if (vote.verdict !== undefined) check(["PASS", "FAIL"].includes(vote.verdict))
}
