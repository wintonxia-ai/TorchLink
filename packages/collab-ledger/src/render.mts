import { tables } from "./types.mjs"
import type { project } from "./project.mjs"

function html(text: string) {
  return text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;").replaceAll("'", "&#39;")
}
function markdown(text: string) {
  return text.replace(/[\r\n]/g, " ").replace(/[!-/:-@[-\x60{-~]/g, "\\$&")
}
export function render(state: ReturnType<typeof project>) {
  const mode = state.is_drill ? "【演练】" : "【正式】"
  const title = mode + " 五表协作 · " + state.verification
  const { rows, facts, rejected, duplicates, alerts } = state.stats
  const summary = "来件 " + rows + "　事实 " + facts + "　拒收 " + rejected + "　重复 " + duplicates + "　停线告警 " + alerts
  const note = state.is_drill ? "演练映射含模拟身份与事件，不能证明真实签发或放行。正式批准栏　＿＿＿＿" : "核件不代表批准。"
  const sections = new Map<string, string[]>()
  const data = state.tables
  const all = tables.flatMap(t => data[t])
  type Item = (typeof all)[number]
  const label = (item: Item) => [item.objectId, item.revision, item.status, item.lock].filter(Boolean).join(" ")
  const steps: Record<string, string> = {
    DEFECT_OPENED: "开单", READY_FOR_RETEST: "待复验", RETESTED: "复验", CLOSE_BLOCKER: "关闭阻塞单",
    SURROGATE_RECORDED: "代录", READBACK_CONFIRMED: "本人回读", ACCEPTANCE_SIGNED: "签验"
  }
  const stages = (item: Item) => item.history.map(h => {
    const result = h.action === "SURROGATE_RECORDED" ? "READBACK_PENDING" : h.verdict ?? h.original?.verdict
    return ["#" + h.seq, h.seat, steps[h.action] ?? h.action, h.rel, h.severity, h.due, result].filter(Boolean).join(" ")
  }).join(" → ")
  sections.set("我方待办", all.flatMap(item => item.todo.map(op => label(item) + " · " + op)))
  const blocked = data.T4.filter(item => item.status !== "CLOSED" && (item.blocking || item.status === "FAIL"))
  const failed = data.T5.filter(item => item.veto || item.returned)
  sections.set("阻断缺陷与退回", [...blocked, ...failed].map(item => label(item) + " · " + stages(item)))
  sections.set("待三岗并行验收", data.T5.map(item => {
    const votes = (item.slots ?? []).map(v => [
      v.seat, v.verdict, v.lock && "零票", v.acceptanceId, v.seq && "#" + v.seq
    ].filter(Boolean).join(" "))
    const paused = item.paused.length ? "待回读，暂停 " + item.paused.join("、") : ""
    return [label(item), ...votes, paused].filter(Boolean).join("　·　")
  }))
  const locks = all.filter(item => item.lock).map(label)
  const issues = state.alerts.map(a => {
    const ref = a.target === "DOMAIN" ? "DOMAIN" : JSON.parse(a.target).join(" ")
    return ["#" + a.seq, ref, a.code, ...a.refs.filter(n => n !== a.seq).map(n => "#" + n)].join(" ")
  })
  sections.set("异常停线待验", locks.concat(issues))
  const titles = ["功能", "需求", "任务", "缺陷", "锁版与验收"]
  tables.forEach((t, i) => {
    sections.set(t + "　" + titles[i], data[t].map(item => {
      const prefix = item.valid ? " 生效版 " : " 历史指针 "
      const effect = item.effectiveVersion ? prefix + item.effectiveVersion : ""
      const validity = item.valid ? "当前" : "历史或暂停"
      return label(item) + effect + " · " + validity + " · " + stages(item)
    }))
  })
  const md = ["# " + markdown(title), "", markdown(summary), "", markdown(note)]
  const page = [
    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width,initial-scale=1">',
    "<title>" + html(title) + "</title>",
    "<style>body{max-width:75rem;margin:auto;padding:2rem;color:#19334c;background:#f5f8fa;line-height:1.7}",
    "h2{border-top:2px solid #39716f;padding-top:1rem}li{margin:.6rem 0;overflow-wrap:anywhere}</style>",
    "</head><body><main><h1>" + html(title) + "</h1><p>" + html(summary) + "</p><p>" + html(note) + "</p>"
  ]
  for (const [name, entries] of sections) {
    const list = entries.length ? entries : ["0"]
    md.push("", "## " + markdown(name), "", ...list.map(text => "- " + markdown(text)))
    page.push("<section><h2>" + html(name) + "</h2><ul>")
    page.push(...list.map(text => "<li>" + html(text) + "</li>"), "</ul></section>")
  }
  page.push("</main></body></html>")
  return { "BOARD.md": md.join("\n") + "\n", "BOARD.html": page.join("\n") + "\n" }
}
