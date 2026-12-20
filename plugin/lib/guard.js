// Always-on tool boundary for the zoro harness. OpenCode's native tools remain
// normal; zoro only blocks unsafe URL/shell work and out-of-scope egress once a
// structured scan target is seen in this workspace.

import { Store } from "./store.js"
import {
  blockedFetchURL,
  hostsInCommand,
  isLocalLiteral,
  normalizeHost,
} from "./scope.js"

// Session memory only: workspace root -> first structured scan target.
const workspaceTargets = new Map()

export class Workspace {
  constructor(root, targetMap = workspaceTargets) {
    this.root = root
    this.store = new Store(root)
    this.targetMap = targetMap
  }

  boundTarget() {
    return this.targetMap.get(this.root) ?? ""
  }

  bindTarget(target) {
    if (!this.targetMap.has(this.root)) this.targetMap.set(this.root, target)
    return this.targetMap.get(this.root)
  }
}

// guardToolCall returns a block reason string, or "" when the call is allowed.
export function guardToolCall(workspace, toolName, input) {
  input = input && typeof input === "object" ? input : {}
  if (toolName === "read") {
    const path = String(input.path ?? "").trim()
    const lowerPath = path.toLowerCase()
    if (lowerPath.startsWith("http://") || lowerPath.startsWith("https://") || lowerPath.startsWith("www.")) {
      if (blockedFetchURL(path)) {
        return "Blocked: URL resolves to a restricted metadata/internal address."
      }
      return "Zoro blocks URL reads in the local read tool. Use the native webfetch tool for external documentation/intel, shell for target requests, and read for local files/directories."
    }
  }
  if (toolName === "webfetch") {
    const url = String(input.url ?? "").trim()
    if (blockedFetchURL(url)) {
      return "Blocked by scan safety guardrail: URL resolves to a restricted metadata/internal address."
    }
    return ""
  }
  if (toolName !== "shell" && toolName !== "bash") return ""
  const cmd = String(input.command ?? "")
  return guardShellCommand(workspace, cmd, "Shell command")
}

export function guardShellCommand(workspace, cmd, label = "Shell command") {
  const danger = dangerousCommandReason(cmd)
  if (danger) return "Blocked by scan safety guardrail: " + danger
  const hosts = restrictedCommandHosts(cmd)
  if (hosts.length > 0) {
    return `Blocked by scan safety guardrail: ${label} references restricted metadata/internal host(s): ${hosts.join(", ")}.`
  }
  let target = workspace.boundTarget()
  const scanTarget = zoroScanTarget(cmd)
  if (scanTarget !== "") {
    if (target === "") {
      target = workspace.bindTarget(scanTarget)
    } else if (!workspace.store.scopeForTarget(target).permits(scanTarget)) {
      return `Blocked by scan safety guardrail: scan target is outside this session's authorized scope (${target}); use the authorized target or start a new session for a different target`
    }
  }
  if (target !== "") {
    const violations = workspace.store.scopeForTarget(target).commandViolations(cmd)
    if (violations && violations.length > 0) {
      return `${label} references out-of-scope host(s): ${violations.join(", ")}. Scope is the scan target(s) plus public egress infrastructure declared in scan egress JSON.`
    }
  }
  return ""
}

const restrictedHosts = new Set([
  "169.254.169.254",
  "metadata.google.internal",
  "100.100.2.136",
])

export function restrictedCommandHosts(cmd) {
  const out = []
  for (const raw of hostsInCommand(cmd)) {
    const host = normalizeHost(raw)
    if (restrictedHosts.has(host)) out.push(host)
  }
  return out
}

// zoroScanTarget extracts the explicit target from `zoro-tool scan MODE TARGET`.
// The first structured scan target becomes this workspace session's scope boundary.
export function zoroScanTarget(cmd) {
  const parsed = simpleShellTokens(cmd)
  if (!parsed.safe) return ""
  const tokens = parsed.tokens
  if (tokens.length < 4 || tokens[0] !== "zoro-tool" || tokens[1] !== "scan") return ""
  if (!["nmap", "nuclei", "recon-sweep"].includes(tokens[2])) return ""
  if (tokens[3].startsWith("-")) return ""
  return normalizeHost(tokens[3])
}

export function simpleShellTokens(cmd) {
  const out = []
  let tok = ""
  let quote = ""
  let escaped = false
  const flush = () => {
    if (tok.length > 0) {
      out.push(tok)
      tok = ""
    }
  }
  for (const r of String(cmd ?? "")) {
    if (escaped) {
      tok += r
      escaped = false
      continue
    }
    if (r === "\\" && quote !== "'") {
      escaped = true
      continue
    }
    if (quote !== "") {
      if (r === quote) {
        quote = ""
        continue
      }
      tok += r
      continue
    }
    if (r === "'" || r === '"') {
      quote = r
    } else if (r === " " || r === "\t" || r === "\n" || r === "\r") {
      flush()
    } else if (";&|<>()`$".includes(r)) {
      return { tokens: [], safe: false }
    } else {
      tok += r
    }
  }
  if (escaped || quote !== "") return { tokens: [], safe: false }
  flush()
  return { tokens: out, safe: true }
}

const dangerousCommands = [
  {
    pattern: /\brm\s+(-[a-zA-Z]*f[a-zA-Z]*\s+(-[a-zA-Z]*r[a-zA-Z]*)?|(-[a-zA-Z]*r[a-zA-Z]*\s+)?-[a-zA-Z]*f[a-zA-Z]*)\s+(?:--\s+)?\/(\s|$|\*|etc|boot|bin|sbin|usr|lib|var|dev|proc|sys|root|home)/,
    reason: "Recursive forced deletion of system-critical paths",
  },
  { pattern: /\bdd\b.*\bof\s*=\s*\/dev\//, reason: "Direct write to block device" },
  { pattern: /\bmkfs\b/, reason: "Filesystem format command" },
  { pattern: />\s*\/dev\/[sh]d[a-z]/, reason: "Redirect to block device" },
  { pattern: /:\(\)\{\s*:\|\s*:&\s*\}\s*;/, reason: "Fork bomb" },
  { pattern: /\b(shutdown|poweroff|halt)\b(\s|$)/, reason: "System shutdown/halt" },
  { pattern: /\bcurl\b.*\$\(env\)/, reason: "Environment variable exfiltration via curl" },
  { pattern: /\bcurl\b.*\$\(cat\s+\/etc\/(passwd|shadow)/, reason: "Credential exfiltration via curl" },
  { pattern: /\bbase64\s+(-d|--decode)\b.*\|\s*(ba)?sh\b/, reason: "Base64 decode-and-pipe to shell" },
]

export function dangerousCommandReason(cmd) {
  for (const entry of dangerousCommands) {
    if (entry.pattern.test(cmd)) return entry.reason
  }
  return ""
}

// Tools that can mutate workspace state and therefore trigger a rolling
// final-report refresh. Read/search/web/subagent tools do not refresh directly;
// session execution events cover subagent completion and turn end.
const reportRefreshTools = new Set(["write", "edit", "patch", "shell", "execute"])

export function refreshesFinalReport(toolName) {
  return reportRefreshTools.has(toolName)
}

// Keep the helper exported for tests/docs without changing guard behavior.
export function permittedHost(scope, host) {
  const h = normalizeHost(host)
  return isLocalLiteral(h) || scope.permits(h)
}
