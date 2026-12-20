// OpenCode session metrics for the rolling final report. OpenCode stores token
// and cost usage on sessions (including child subagent sessions), so the plugin
// passes a compact snapshot to zoro-tool report instead of parsing transcripts.

function number(value) {
  const n = Number(value)
  return Number.isFinite(n) ? n : 0
}

export function tokenTotal(tokens) {
  if (!tokens || typeof tokens !== "object") return 0
  return (
    number(tokens.input) +
    number(tokens.output) +
    number(tokens.cache?.read) +
    number(tokens.cache?.write)
  )
}

export function sessionTotals(info) {
  return {
    tokens: tokenTotal(info?.tokens),
    cost: number(info?.cost),
  }
}

export function descendantSessionIDs(sessions, rootSessionID) {
  const children = new Map()
  for (const session of sessions ?? []) {
    if (!session?.parentID) continue
    const list = children.get(session.parentID) ?? []
    list.push(session.id)
    children.set(session.parentID, list)
  }
  const found = new Set()
  const stack = [...(children.get(rootSessionID) ?? [])]
  while (stack.length > 0) {
    const id = stack.pop()
    if (!id || found.has(id)) continue
    found.add(id)
    for (const child of children.get(id) ?? []) stack.push(child)
  }
  return found
}

function sessionDurationMs(info) {
  const created = number(info?.time?.created)
  const ended = number(info?.time?.idle ?? info?.time?.updated)
  if (!created || !ended || ended < created) return 0
  return ended - created
}

export async function rootSessionID(ctx, sessionID) {
  let current = sessionID
  const seen = new Set()
  for (let depth = 0; depth < 8; depth++) {
    if (!current || seen.has(current)) break
    seen.add(current)
    let info
    try {
      info = await ctx.session.get({ sessionID: current })
    } catch {
      break
    }
    if (!info?.parentID) return current
    current = info.parentID
  }
  return current || sessionID
}

export async function collectMetrics(ctx, sessionID, root) {
  let mainInfo = null
  try {
    mainInfo = await ctx.session.get({ sessionID })
  } catch {
    mainInfo = null
  }
  let sessions = []
  try {
    const page = await ctx.session.list({ directory: root, limit: 500 })
    sessions = Array.isArray(page) ? page : (page?.data ?? [])
  } catch {
    sessions = []
  }
  const childIDs = descendantSessionIDs(sessions, sessionID)
  let subTokens = 0
  let subCost = 0
  let subRuns = 0
  let subDurationMs = 0
  for (const session of sessions) {
    if (!childIDs.has(session.id)) continue
    subRuns += 1
    subTokens += tokenTotal(session.tokens)
    subCost += number(session.cost)
    subDurationMs += sessionDurationMs(session)
  }
  return {
    main: sessionTotals(mainInfo),
    subagents: {
      tokens: subTokens,
      cost: subCost,
      runs: subRuns,
      duration_ms: subDurationMs,
    },
  }
}
