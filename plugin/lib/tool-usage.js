// Tool-usage summary for the OpenCode Native sidebar. Shell tool calls are
// broken down into the actual commands they ran (nmap, nuclei, sqlmap, ...)
// so subagent recon/hunting work is visible without opening each transcript.

const SHELL_TOOLS = new Set(["shell", "bash"])

// Shell plumbing and control flow that would otherwise flood the sidebar.
// Domain tools (nmap, nuclei, curl, sqlmap, zoro-tool, ...) stay visible.
const NOISE_COMMANDS = new Set([
  "cd", "echo", "printf", "export", "set", "unset", "source", ".", "true", "false",
  "test", "[", "[[", "sleep", "pwd", "which", "command", "builtin", "env", "read",
  "for", "while", "until", "do", "done", "then", "fi", "if", "else", "elif", "case",
  "esac", "function", "return", "exit", "break", "continue", "select", "time", "nohup",
  "mkdir", "rmdir", "touch", "chmod", "chown", "cp", "mv", "rm", "ls", "cat", "head",
  "tail", "wc", "tee", "cut", "tr", "sort", "uniq", "grep", "egrep", "fgrep", "sed",
  "awk", "find", "xargs", "basename", "dirname", "realpath", "stat", "date", "id",
  "whoami", "uname", "hostname", "df", "du", "ps", "kill", "wait", "jobs", "bg", "fg",
  "alias", "unalias", "type", "hash", "ulimit", "umask", "locale", "printenv", "yes",
  "seq", "nl", "rev", "tac", "less", "more", "man", "ln", "readlink", "jq", "yq",
  "sha256sum", "sha1sum", "md5sum", "base64", "xxd", "od", "hexdump", "strings",
])

export function shellTokens(segment) {
  const tokens = []
  let current = ""
  let quote = ""
  let escaped = false
  let started = false
  const flush = () => {
    if (started) {
      tokens.push(current)
      current = ""
      started = false
    }
  }
  for (const ch of String(segment ?? "")) {
    if (escaped) {
      current += ch
      started = true
      escaped = false
      continue
    }
    if (quote) {
      if (ch === quote) {
        quote = ""
      } else if (ch === "\\" && quote === '"') {
        escaped = true
      } else {
        current += ch
        started = true
      }
      continue
    }
    if (ch === "\\") {
      escaped = true
      started = true
    } else if (ch === "'" || ch === '"') {
      quote = ch
      started = true
    } else if (/\s/.test(ch)) {
      flush()
    } else {
      current += ch
      started = true
    }
  }
  flush()
  return tokens
}

export function splitShellCommands(command) {
  const segments = []
  let current = ""
  let quote = ""
  let escaped = false
  const push = () => {
    const text = current.trim()
    if (text) segments.push(text)
    current = ""
  }
  const text = String(command ?? "")
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (escaped) {
      current += ch
      escaped = false
      continue
    }
    if (quote) {
      current += ch
      if (ch === quote) quote = ""
      else if (ch === "\\" && quote === '"') escaped = true
      continue
    }
    if (ch === "\\") {
      current += ch
      escaped = true
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
      current += ch
      continue
    }
    if (ch === "\n" || ch === ";") {
      push()
      continue
    }
    if (ch === "&") {
      if (text[i + 1] === "&") i++
      push()
      continue
    }
    if (ch === "|") {
      if (text[i + 1] === "|") i++
      push()
      continue
    }
    current += ch
  }
  push()
  return segments
}

const ENV_ASSIGN = /^[A-Za-z_][A-Za-z0-9_]*=/

function stripWrappers(tokens) {
  let i = 0
  while (i < tokens.length) {
    const token = tokens[i]
    if (ENV_ASSIGN.test(token)) {
      i++
      continue
    }
    if (token === "sudo" || token === "doas") {
      i++
      while (i < tokens.length && tokens[i].startsWith("-")) i++
      continue
    }
    if (token === "env") {
      i++
      while (i < tokens.length && (tokens[i].startsWith("-") || ENV_ASSIGN.test(tokens[i]))) i++
      continue
    }
    if (token === "timeout") {
      i++
      while (i < tokens.length && tokens[i].startsWith("-")) {
        if (tokens[i] === "-s" || tokens[i] === "-k") i += 2
        else i++
      }
      if (i < tokens.length && /^\d/.test(tokens[i])) i++
      continue
    }
    if (token === "nice") {
      i++
      if (tokens[i] === "-n") i += 2
      else if (tokens[i]?.startsWith("-")) i++
      continue
    }
    if (token === "nohup" || token === "time") {
      i++
      while (i < tokens.length && tokens[i].startsWith("-")) i++
      continue
    }
    break
  }
  return tokens.slice(i)
}

function commandName(token) {
  let name = String(token ?? "").trim()
  name = name.replace(/^[({]+/, "")
  const slash = Math.max(name.lastIndexOf("/"), name.lastIndexOf("\\"))
  if (slash >= 0) name = name.slice(slash + 1)
  return name.toLowerCase()
}

export function extractCommandLabels(command) {
  const labels = []
  for (const segment of splitShellCommands(command)) {
    const tokens = stripWrappers(shellTokens(segment))
    if (!tokens.length) continue
    const exe = commandName(tokens[0])
    if (!exe) continue
    if (["bash", "sh", "zsh", "dash", "ksh"].includes(exe)) {
      const cIndex = tokens.findIndex((token) => token === "-c" || token === "--command")
      if (cIndex >= 0 && tokens[cIndex + 1]) {
        labels.push(...extractCommandLabels(tokens[cIndex + 1]))
      }
      continue
    }
    if (exe === "zoro-tool") {
      if (tokens[1] === "scan" && tokens[2]) {
        labels.push(tokens[2].toLowerCase())
      } else {
        labels.push("zoro-tool")
      }
      continue
    }
    if (NOISE_COMMANDS.has(exe)) continue
    labels.push(exe)
  }
  return labels
}

export function toolCallInfo(item) {
  if (!item || item.type !== "tool" || !item.name) return null
  const state = item.state && typeof item.state === "object" ? item.state : {}
  if (state.status === "streaming") return null
  const input = state.input && typeof state.input === "object" ? state.input : {}
  let labels
  if (SHELL_TOOLS.has(item.name)) {
    labels = extractCommandLabels(input.command ?? "")
  } else {
    labels = [String(item.name)]
  }
  if (!labels.length) return null
  return {
    labels: [...new Set(labels)],
    running: state.status === "running",
  }
}

export function buildToolUsage(members) {
  const byLabel = new Map()
  const runningLabels = new Set()
  let rootCalls = 0
  let subCalls = 0
  for (const member of members ?? []) {
    const isSub = member?.isSub === true
    for (const message of member?.messages ?? []) {
      if (message?.type !== "assistant" || !Array.isArray(message.content)) continue
      for (const item of message.content) {
        if (item?.type !== "tool") continue
        const info = toolCallInfo(item)
        if (!info) continue
        for (const label of info.labels) {
          const row = byLabel.get(label) ?? { label, count: 0, root: 0, sub: 0 }
          row.count += 1
          if (isSub) row.sub += 1
          else row.root += 1
          byLabel.set(label, row)
          if (info.running) runningLabels.add(label)
          if (isSub) subCalls += 1
          else rootCalls += 1
        }
      }
    }
  }
  const tools = [...byLabel.values()].sort(
    (a, b) => b.count - a.count || b.root - a.root || a.label.localeCompare(b.label),
  )
  return {
    tools,
    total: rootCalls + subCalls,
    rootCalls,
    subCalls,
    runningLabels,
  }
}
