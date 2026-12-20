/** @jsxImportSource @opentui/solid */
import { Plugin } from "@opencode/plugin/tui"
import { createMemo, createRenderEffect, createSignal, onCleanup } from "solid-js"
import { createElement, createTextNode, insertNode, setProp } from "@opentui/solid"
import { buildToolUsage } from "./lib/tool-usage.js"

const MAX_TOOLS = 6
const FLASH_MS = 1100
const SPINNER_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]

function accentColor(theme, step, fallback) {
  return theme.hue?.accent?.[step] ?? theme.hue?.red?.[step] ?? fallback ?? theme.text.base
}

function flashColor(theme, age) {
  if (age < 140) return accentColor(theme, 300, theme.text.feedback.error.base)
  if (age < 380) return accentColor(theme, 400, theme.text.feedback.error.base)
  if (age < 700) return accentColor(theme, 600, theme.text.base)
  return accentColor(theme, 800, theme.text.muted)
}

function box(props = {}, ...children) {
  const node = createElement("box")
  for (const [key, value] of Object.entries(props)) if (value !== undefined) setProp(node, key, value)
  for (const child of children) if (child) insertNode(node, child)
  return node
}

function text(initial, fg) {
  const node = createElement("text")
  if (fg) setProp(node, "fg", fg)
  const content = createTextNode(initial)
  insertNode(node, content)
  return { node, content }
}

function setText(entry, value) {
  if (entry.content.text === value) return
  entry.content.text = value
  entry.node.requestRender()
}

function ToolUsage(context, props) {
  const theme = context.theme

  const family = createMemo(() => {
    let root = props.sessionID
    try {
      root = context.data.session.root(props.sessionID) ?? props.sessionID
    } catch {
      root = props.sessionID
    }
    let ids = []
    try {
      ids = context.data.session.family(root) ?? []
    } catch {
      ids = []
    }
    return { root, ids: [...new Set([root, ...ids])] }
  })

  const [remote, setRemote] = createSignal(new Map())
  const requested = new Set()
  const inflight = new Set()
  const queued = new Set()
  let lastRoot = ""
  let pollTimer: ReturnType<typeof setInterval> | undefined
  let disposed = false

  const refresh = (id) => {
    if (!id || disposed) return
    if (inflight.has(id)) {
      queued.add(id)
      return
    }
    inflight.add(id)
    Promise.resolve(context.client.message.list({ sessionID: id, limit: 200, order: "asc" }))
      .then((result) => {
        if (disposed) return
        const list = Array.isArray(result?.data) ? result.data : Array.isArray(result?.messages) ? result.messages : []
        setRemote((previous) => {
          const next = new Map(previous)
          next.set(id, list)
          return next
        })
      })
      .catch(() => {})
      .finally(() => {
        inflight.delete(id)
        if (!disposed && queued.delete(id)) refresh(id)
      })
  }

  createRenderEffect(() => {
    const { root, ids } = family()
    if (root !== lastRoot) {
      lastRoot = root
      requested.clear()
      setRemote(new Map())
    }
    for (const id of ids) {
      if (requested.has(id)) continue
      requested.add(id)
      refresh(id)
    }
  })

  const usage = createMemo(() => {
    const { root, ids } = family()
    const fetched = remote()
    const members = ids.map((id) => {
      let local = []
      try {
        local = context.data.session.message.list(id) ?? []
      } catch {
        local = []
      }
      const remoteMessages = fetched.get(id)
      let messages = local
      if (id !== props.sessionID || local.length === 0) {
        if (Array.isArray(remoteMessages) && remoteMessages.length > 0) messages = remoteMessages
      }
      return { isSub: id !== root, messages }
    })
    const summary = buildToolUsage(members)
    let active = summary.runningLabels.size > 0
    if (!active) {
      for (const id of ids) {
        try {
          if (context.data.session.status(id) === "running") {
            active = true
            break
          }
        } catch {
          // Transient session-store misses are ignored.
        }
      }
    }
    return { ...summary, active }
  })

  // --- static VNode tree; reactive values are written in place below --------------
  const header = box({ flexDirection: "row", width: "100%", gap: 1 })
  const title = createElement("text")
  setProp(title, "fg", theme.text.base)
  const bold = createElement("b")
  insertNode(bold, createTextNode("Tools"))
  insertNode(title, bold)
  insertNode(header, title)
  const spinner = text("◆", theme.text.faint)
  insertNode(header, spinner.node)
  insertNode(header, box({ flexGrow: 1 }))
  const total = text("0", theme.text.muted)
  insertNode(header, total.node)

  const breakdown = text("", theme.text.faint)
  setProp(breakdown.node, "visible", false)
  const empty = text("", theme.text.faint)

  const root = box({ flexDirection: "column", flexShrink: 0 }, header, breakdown.node, empty.node)

  const rows = []
  for (let i = 0; i < MAX_TOOLS; i++) {
    const row = box({ flexDirection: "row", width: "100%", gap: 1 })
    setProp(row, "visible", false)
    const prefix = text("▸", theme.text.faint)
    const label = text("", theme.text.base)
    const labelBox = box({ flexGrow: 1 }, label.node)
    const delta = text("", accentColor(theme, 300, theme.text.feedback.error.base))
    setProp(delta.node, "visible", false)
    const count = text("", theme.text.muted)
    insertNode(row, prefix.node)
    insertNode(row, labelBox)
    insertNode(row, delta.node)
    insertNode(row, count.node)
    insertNode(root, row)
    rows.push({ row, prefix, label, delta, count })
  }
  const more = text("", theme.text.faint)
  setProp(more.node, "visible", false)
  insertNode(root, more.node)

  // --- animation state -------------------------------------------------------------
  const [now, setNow] = createSignal(Date.now())
  const [flashes, setFlashes] = createSignal(new Map())
  let previous = new Map()
  let previousSession = ""

  createRenderEffect(() => {
    const sessionID = props.sessionID
    const current = new Map(usage().tools.map((tool) => [tool.label, tool.count]))
    if (previousSession !== sessionID) {
      previousSession = sessionID
      previous = current
      setFlashes(new Map())
      return
    }
    const updated = new Map(flashes())
    let changed = false
    const stamp = Date.now()
    for (const [label, count] of current) {
      const before = previous.get(label) ?? 0
      if (count > before) {
        updated.set(label, { at: stamp, delta: count - before })
        changed = true
      }
    }
    for (const label of [...updated.keys()]) {
      if (!current.has(label)) {
        updated.delete(label)
        changed = true
      }
    }
    previous = current
    if (changed) {
      setNow(stamp)
      setFlashes(updated)
    }
  })

  const liveFlashes = createMemo(() => {
    const t = now()
    const out = new Map()
    for (const [label, info] of flashes()) {
      const age = t - info.at
      if (age >= 0 && age < FLASH_MS) out.set(label, { ...info, age })
    }
    return out
  })

  const busy = createMemo(() => usage().active || liveFlashes().size > 0)
  let timer: ReturnType<typeof setInterval> | undefined
  createRenderEffect(() => {
    const on = busy()
    if (on && timer === undefined) {
      timer = setInterval(() => setNow(Date.now()), 80)
    } else if (!on && timer !== undefined) {
      clearInterval(timer)
      timer = undefined
    }
  })

  // Poll the server only while the family has active work (including subagents),
  // then do one final refresh so child-session tool counts settle accurately.
  createRenderEffect(() => {
    const on = usage().active
    if (on && pollTimer === undefined) {
      pollTimer = setInterval(() => {
        for (const id of family().ids) refresh(id)
      }, 450)
    } else if (!on && pollTimer !== undefined) {
      clearInterval(pollTimer)
      pollTimer = undefined
      for (const id of family().ids) refresh(id)
    }
  })

  onCleanup(() => {
    disposed = true
    if (timer !== undefined) clearInterval(timer)
    if (pollTimer !== undefined) clearInterval(pollTimer)
  })

  // --- paint reactive state into the VNode tree ------------------------------------
  createRenderEffect(() => {
    const data = usage()
    const flashMap = liveFlashes()
    const tick = now()
    const spinning = SPINNER_FRAMES[Math.floor(tick / 90) % SPINNER_FRAMES.length]
    const anyFlash = flashMap.size > 0
    const accent = accentColor(theme, 400, theme.text.feedback.error.base)

    if (data.active) {
      setProp(spinner.node, "fg", accent)
      setText(spinner, spinning)
    } else if (anyFlash) {
      setProp(spinner.node, "fg", accent)
      setText(spinner, "✦")
    } else {
      setProp(spinner.node, "fg", theme.text.faint)
      setText(spinner, "◆")
    }
    setProp(total.node, "fg", anyFlash ? accentColor(theme, 300, theme.text.feedback.error.base) : theme.text.muted)
    setText(total, String(data.total))

    if (data.subCalls > 0) {
      setProp(breakdown.node, "visible", true)
      setText(breakdown, `root ${data.rootCalls} · sub ${data.subCalls}`)
    } else {
      setProp(breakdown.node, "visible", false)
    }

    if (data.total === 0) {
      setProp(empty.node, "visible", true)
      setText(empty, data.active ? "starting…" : "waiting for tool use…")
    } else {
      setProp(empty.node, "visible", false)
    }

    const tools = data.tools
    const hidden = tools.length > MAX_TOOLS ? 1 : 0
    const visibleCount = tools.length > MAX_TOOLS ? MAX_TOOLS - 1 : tools.length
    for (let i = 0; i < MAX_TOOLS; i++) {
      const slot = rows[i]
      const tool = i < visibleCount ? tools[i] : undefined
      if (!tool) {
        setProp(slot.row, "visible", false)
        continue
      }
      setProp(slot.row, "visible", true)
      const running = data.runningLabels.has(tool.label)
      const flash = flashMap.get(tool.label)
      const age = flash?.age ?? Infinity
      setText(slot.prefix, running ? spinning : age < 520 ? "✦" : "▸")
      setProp(slot.prefix.node, "fg", running || flash ? accent : theme.text.faint)
      setText(slot.label, tool.label)
      setProp(slot.label.node, "fg", running ? accent : flash ? flashColor(theme, flash.age) : theme.text.base)
      if (flash && flash.age < 480) {
        setProp(slot.delta.node, "visible", true)
        setText(slot.delta, `+${flash.delta}`)
      } else {
        setProp(slot.delta.node, "visible", false)
      }
      setText(slot.count, `×${tool.count}`)
      setProp(slot.count.node, "fg", flash ? accent : theme.text.muted)
    }
    if (hidden) {
      setProp(more.node, "visible", true)
      setText(more, `+${tools.length - visibleCount} more`)
    } else {
      setProp(more.node, "visible", false)
    }
    context.renderer.requestRender?.()
  })

  return root
}

// The zoro extension's behavior lives in the server part (index.js). This TUI
// part customizes the home footer version readout with `-zoro` and adds a
// compact live tool-usage section (root + subagents) to the session sidebar.
export default Plugin.define({
  id: "zoro.tui",
  setup(context) {
    const mcpStatus = () => {
      let servers = []
      try {
        servers = context.data?.location?.mcp?.server?.list?.(context.location) ?? []
      } catch {
        servers = []
      }
      if (!servers.length) return null
      const failed = servers.filter((item) => item.status?.status === "failed").length
      const connected = servers.filter((item) => item.status?.status === "connected").length
      return failed > 0
        ? <text fg={context.theme.text.feedback.error.base}>⊙ {failed} MCP failed</text>
        : <text fg={context.theme.text.muted}>⊙ {connected} MCP</text>
    }

    context.ui.slot({
      append: "sidebar.content",
      render: (props) => ToolUsage(context, props),
    })

    context.ui.slot({
      replace: "home.footer",
      render: () => (
        <box width="100%" paddingLeft={2} paddingRight={2} flexDirection="row" gap={2} flexShrink={0}>
          {mcpStatus()}
          <box flexGrow={1} />
          <text fg={context.theme.text.muted}>
            {context.app.version}
            <span style={{ fg: context.theme.text.feedback.error.base }}>-zoro</span>
          </text>
        </box>
      ),
    })
  },
})
