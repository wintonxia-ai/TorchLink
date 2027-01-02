import { check, required, writers, type Event, type Policy, type Proofs, type Row } from "./types.mjs"
import { fields, id, matches } from "./parse.mjs"
import { dateOf, day, project, subject } from "./validate.mjs"
import { J } from "./proof.mjs"

const email = /^[a-z0-9_+-](?:[a-z0-9._+-]{0,62}[a-z0-9_+-])?@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/
const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
export function policy(p: Policy) {
  fields(p, "project is_drill botId epoch team people calendar", "scope")
  check(project(p.project) && typeof p.is_drill === "boolean" && matches(p.botId, id))
  check(matches(p.epoch, /^[1-9]\d*$/) && ["G", "T"].includes(p.team))
  if (p.scope !== undefined) {
    fields(p.scope, "org room")
    check(matches(p.scope.org, subject) && matches(p.scope.room, subject))
  }
  const roles = [...writers.filter(r => r !== "MEMBER"), "APPROVER"]
  const owners = new Map<string, string>()
  const addresses = new Set<string>()
  const users = new Map<string, string>()
  check(Array.isArray(p.people) && Array.isArray(p.calendar))
  for (const person of p.people) {
    fields(person, "senderEmail subject side seats")
    const { senderEmail: address, subject: user, side, seats } = person
    check(matches(address, email) && !address.includes("..") && address.length <= 254)
    check(address.split("@")[1].split(".").every(s => label.test(s)) && !addresses.has(address))
    addresses.add(address)
    check(matches(user, subject) && ["G", "T"].includes(side))
    check(Array.isArray(seats) && seats.length && new Set(seats).size === seats.length)
    const binding = J([side, [...seats].sort()])
    check(!users.has(user) || users.get(user) === binding)
    users.set(user, binding)
    for (const seat of seats) {
      if (seat === "MEMBER") continue
      check(roles.includes(seat) && (!owners.has(seat) || owners.get(seat) === user))
      if (seat === "PRODUCT") check(side === "G")
      if (seat === "LEAD" || seat === "QA") check(side === "T")
      owners.set(seat, user)
    }
  }
  check(new Set(owners.values()).size === roles.length)
  let next: number | undefined
  for (const item of p.calendar) {
    fields(item, "day windows")
    const start = day(item.day)
    check((next === undefined || next === start) && Array.isArray(item.windows))
    next = start + 86400000
    let prior = ""
    for (const window of item.windows) {
      check(Array.isArray(window) && window.length === 2)
      const [a, b] = window
      check(dateOf(a) === item.day && dateOf(b) === item.day && prior <= a && a < b)
      prior = b
    }
  }
}
export function authorize(p: Policy, row: Row, e: Event, proofs: Proofs, hash: string) {
  check(e.project === p.project && e.is_drill === p.is_drill && J([p.scope]) === J([e.scope]))
  check(row.botId === p.botId && row.epoch === p.epoch)
  const user = required(p.people.find(u => u.senderEmail === row.senderEmail))
  const origin = proofs.origin.find(o => o.seq === row.seq)
  check(user.seats.includes(e.fromSeat) && origin?.subject === user.subject)
  check(origin.rowHash === hash && origin.anchorCommitOrMsgId === e.anchorCommitOrMsgId)
  check(e.payload.source === undefined || e.payload.source === user.side)
  const vote = e.payload.vote
  if (vote) check(p.people.some(u => u.subject === vote.signer && u.seats.includes(vote.fromSeat)))
  if (e.action === "READBACK_CONFIRMED") check(user.subject === vote?.signer && e.fromSeat === vote.fromSeat)
  return user
}
