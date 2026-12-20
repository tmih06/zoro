// Zoro OpenCode plugin: registers guardrail hooks, rolling final-report
// refreshes, and OpenCode session metrics collection.

import { realpathSync } from "node:fs"
import { resolve } from "node:path"
import { Workspace, guardToolCall, refreshesFinalReport } from "./guard.js"
import { collectMetrics, rootSessionID } from "./metrics.js"
import { runReport, runReportSync } from "./report.js"

function normalizeRoot(root) {
  let path = resolve(String(root || process.cwd()))
  try {
    path = realpathSync(path)
  } catch {
    // Keep the absolute path when the directory is not resolvable yet.
  }
  return path
}

const EXECUTION_EVENTS = [
  "session.execution.succeeded",
  "session.execution.failed",
  "session.execution.interrupted",
]

export async function setupZoro(ctx, deps = {}) {
  const root = normalizeRoot(ctx.location?.directory || process.cwd())
  const workspace = new Workspace(root)
  const collect = deps.collectMetrics ?? ((sessionID) => collectMetrics(ctx, sessionID, root))
  const findRoot = deps.rootSessionID ?? ((sessionID) => rootSessionID(ctx, sessionID))
  const report = deps.runReport ?? ((metrics) => runReport(root, metrics))
  const reportSync = deps.runReportSync ?? ((metrics) => runReportSync(root, metrics))
  let lastSessionID = ""
  let lastMetrics = undefined
  let refreshChain = Promise.resolve()

  const refresh = (sessionID) => {
    refreshChain = refreshChain
      .then(async () => {
        let rootID = sessionID
        if (sessionID) {
          try {
            rootID = await findRoot(sessionID)
          } catch {
            rootID = sessionID
          }
          lastSessionID = rootID
        }
        let metrics
        try {
          metrics = await collect(rootID)
        } catch {
          metrics = undefined
        }
        if (metrics !== undefined) lastMetrics = metrics
        await report(metrics)
      })
      .catch(() => {})
    return refreshChain
  }

  await ctx.tool.hook("execute.before", (event) => {
    const reason = guardToolCall(workspace, event?.tool, event?.input)
    if (reason) throw new Error(reason)
  })

  await ctx.tool.hook("execute.after", async (event) => {
    if (event?.sessionID) lastSessionID = event.sessionID
    if (refreshesFinalReport(event?.tool)) await refresh(event?.sessionID)
  })

  const controller = new AbortController()
  if (typeof ctx.event?.subscribe === "function") {
    void (async () => {
      try {
        for await (const event of ctx.event.subscribe({ types: EXECUTION_EVENTS, signal: controller.signal })) {
          const sessionID = event?.data?.sessionID
          if (!sessionID) continue
          let info
          try {
            info = await ctx.session.get({ sessionID })
          } catch {
            continue
          }
          const directory = info?.location?.directory
          if (directory && normalizeRoot(directory) !== root) continue
          await refresh(sessionID)
        }
      } catch (error) {
        if (!controller.signal.aborted) {
          console.error("zoro plugin event subscription:", error?.message ?? error)
        }
      }
    })()
  }

  return () => {
    controller.abort()
    if (deps.disableShutdownReport) return
    // Best-effort final refresh using the last OpenCode metrics snapshot so a
    // shutdown never wipes report metrics to zero or touches reports from a
    // previous session that had no report-relevant activity.
    try {
      if (lastMetrics !== undefined) reportSync(lastMetrics)
    } catch {
      // Shutdown reporting must never interrupt OpenCode cleanup.
    }
  }
}
