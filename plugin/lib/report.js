// Rolling final-report refresh for OpenCode sessions. The Python helper owns
// workspace JSON/Markdown/SARIF assembly; the plugin supplies OpenCode usage
// metrics and triggers refreshes after workspace mutations and turn end.

import { execFile, spawnSync } from "node:child_process"

export const DEFAULT_REPORT_SUMMARY =
  "Authorized security test workspace. See findings, coverage, and open follow-ups for current status."

export function reportArgs(root, metrics, summary = DEFAULT_REPORT_SUMMARY) {
  const args = ["report", root, "--summary", summary]
  if (metrics) args.push("--metrics-json", JSON.stringify(metrics))
  return args
}

export function runReport(root, metrics, options = {}) {
  const bin = options.bin ?? process.env.ZORO_TOOL_BIN ?? "zoro-tool"
  const args = reportArgs(root, metrics, options.summary)
  const timeout = options.timeout ?? 15000
  return new Promise((resolve) => {
    execFile(bin, args, { timeout, env: process.env }, () => resolve())
  })
}

export function runReportSync(root, metrics, options = {}) {
  const bin = options.bin ?? process.env.ZORO_TOOL_BIN ?? "zoro-tool"
  const args = reportArgs(root, metrics, options.summary)
  const timeout = options.timeout ?? 5000
  spawnSync(bin, args, { timeout, env: process.env, stdio: "ignore" })
}
