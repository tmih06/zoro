import assert from "node:assert/strict"
import test from "node:test"
import { setupZoro } from "../lib/plugin.js"
import { collectMetrics, descendantSessionIDs, rootSessionID, tokenTotal } from "../lib/metrics.js"

function fakeContext(root) {
  const hooks = { before: [], after: [] }
  let subscribed
  return {
    hooks,
    location: { directory: root },
    tool: {
      async hook(name, callback) {
        if (name === "execute.before") hooks.before.push(callback)
        if (name === "execute.after") hooks.after.push(callback)
        return { dispose() {} }
      },
    },
    event: {
      subscribe(options) {
        subscribed = options
        return {
          async *[Symbol.asyncIterator]() {
            // Keep the subscription idle until aborted.
            await new Promise((resolve) => {
              options.signal.addEventListener("abort", resolve, { once: true })
            })
          },
        }
      },
    },
    session: {
      async get() {
        return { id: "ses_main", tokens: { input: 10, output: 5 }, cost: 0.5 }
      },
      async list() {
        return { data: [] }
      },
    },
    get subscribed() {
      return subscribed
    },
  }
}

test("setup registers hooks, guards shell, and refreshes reports after mutations", async () => {
  const root = "/tmp/zoro-plugin-test"
  const ctx = fakeContext(root)
  const reports = []
  const cleanup = await setupZoro(ctx, {
    collectMetrics: async () => ({ main: { tokens: 15, cost: 0.5 }, subagents: { tokens: 0, cost: 0, runs: 0, duration_ms: 0 } }),
    runReport: async (metrics) => reports.push(metrics),
    runReportSync: () => {},
    disableShutdownReport: true,
  })
  assert.equal(ctx.hooks.before.length, 1)
  assert.equal(ctx.hooks.after.length, 1)
  assert.deepEqual(ctx.subscribed.types, [
    "session.execution.succeeded",
    "session.execution.failed",
    "session.execution.interrupted",
  ])
  assert.throws(
    () => ctx.hooks.before[0]({ tool: "shell", input: { command: "curl https://169.254.169.254/" } }),
    /metadata\/internal/,
  )
  assert.equal(ctx.hooks.before[0]({ tool: "read", input: { path: "notes/x.json" } }), undefined)
  await ctx.hooks.after[0]({ tool: "read", sessionID: "ses_main", input: {} })
  assert.equal(reports.length, 0)
  await ctx.hooks.after[0]({ tool: "write", sessionID: "ses_main", input: {} })
  assert.equal(reports.length, 1)
  assert.equal(reports[0].main.tokens, 15)
  cleanup()
})

test("metrics compute descendant sessions", async () => {
  assert.equal(tokenTotal({ input: 3, output: 4, reasoning: 1, cache: { read: 2, write: 5 } }), 14)
  const sessions = [
    { id: "ses_main", parentID: undefined, tokens: { input: 10, output: 5 }, cost: 0.1 },
    { id: "ses_child", parentID: "ses_main", tokens: { input: 20, output: 5 }, cost: 0.2, time: { created: 100, idle: 250 } },
    { id: "ses_grand", parentID: "ses_child", tokens: { input: 1, output: 1 }, cost: 0.05, time: { created: 300, updated: 350 } },
    { id: "ses_other", parentID: undefined, tokens: { input: 99, output: 99 }, cost: 9 },
  ]
  assert.deepEqual([...descendantSessionIDs(sessions, "ses_main")].sort(), ["ses_child", "ses_grand"])
  const ctx = {
    session: {
      async get({ sessionID }) {
        return sessions.find((s) => s.id === sessionID)
      },
      async list() {
        return { data: sessions }
      },
    },
  }
  const metrics = await collectMetrics(ctx, "ses_main", "/workspace")
  assert.deepEqual(metrics, {
    main: { tokens: 15, cost: 0.1 },
    subagents: { tokens: 27, cost: 0.25, runs: 2, duration_ms: 200 },
  })
  assert.equal(await rootSessionID(ctx, "ses_grand"), "ses_main")
  assert.equal(await rootSessionID(ctx, "ses_main"), "ses_main")
})
