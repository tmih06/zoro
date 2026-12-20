// Host-scope policy module for the zoro OpenCode plugin.
// One home for: host extraction (command literals, prose mentions, fetch URLs),
// normalization, private/metadata host classification, the allowed set, and
// verdicts.

const scopeSchemeRe = /^[a-z][a-z0-9+.-]*:\/\//
const localLiteralRe = /^127(?:\.\d{1,3}){3}$/
const internalSuffixRe = /\.(internal|local|lan|corp|home|private|svc|cluster)$/
const dottedHostRe = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/
const schemeHostOnlyRe = /[a-z][a-z0-9+.-]*:\/\/([a-z0-9.-]+\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})/g
const standaloneIPRe = /\d{1,3}(?:\.\d{1,3}){3}/g
const proseHostRe = /\b(?:https?:\/\/)?([a-z0-9.-]+\.[a-z]{2,}|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/gi

// NormalizeHost strips scheme, userinfo, port, and path from a target token.
export function normalizeHost(token) {
  let h = String(token ?? "").trim().toLowerCase()
  h = h.replace(scopeSchemeRe, "")
  const at = h.lastIndexOf("@")
  if (at >= 0) h = h.slice(at + 1)
  const slash = h.indexOf("/")
  if (slash >= 0) h = h.slice(0, slash)
  h = h.replace(/:\d+$/, "")
  return h.replace(/^\.+|\.+$/g, "")
}

// HostAllowed is symmetric label-boundary containment: example.com <-> sub.example.com.
export function hostAllowed(host, allowed) {
  for (const t of allowed) {
    if (host === t || host.endsWith("." + t) || t.endsWith("." + host)) {
      return true
    }
  }
  return false
}

// IsLocalLiteral reports loopback/unspecified literals (local forwarders, never targets).
export function isLocalLiteral(host) {
  return localLiteralRe.test(host) || host === "0.0.0.0"
}

// IsPublicEgressHost reports whether a host may be registered as egress
// infrastructure — never an internal/metadata address.
export function isPublicEgressHost(host) {
  const parts = String(host).split(".")
  if (parts.length === 4) {
    const oct = [0, 0, 0, 0]
    let isIP = true
    for (let i = 0; i < 4; i++) {
      if (!/^\d+$/.test(parts[i])) {
        isIP = false
        break
      }
      const n = Number(parts[i])
      if (!Number.isInteger(n) || n < 0 || n > 255) {
        isIP = false
        break
      }
      oct[i] = n
    }
    if (isIP) {
      const a = oct[0]
      const b = oct[1]
      if (a === 0 || a === 10 || a === 127 || a >= 224) return false
      if (a === 169 && b === 254) return false // link-local — cloud metadata lives here
      if (a === 100 && b >= 64 && b <= 127) return false // CGNAT
      if (a === 172 && b >= 16 && b <= 31) return false
      if (a === 192 && b === 168) return false
      if (a === 198 && (b === 18 || b === 19)) return false
      return true
    }
  }
  if (!dottedHostRe.test(host)) return false
  return !internalSuffixRe.test(host)
}

// HostsInCommand extracts literal network destinations from a shell command:
// scheme://host literals plus standalone IPs whose neighbouring characters
// are not alnum/dot/slash (so IPs inside longer tokens don't count).
// Occurrence order: all scheme hosts first, then standalone IPs.
export function hostsInCommand(command) {
  const lower = String(command ?? "").toLowerCase()
  const out = []
  for (const match of lower.matchAll(schemeHostOnlyRe)) {
    out.push(match[1])
  }
  for (const match of lower.matchAll(standaloneIPRe)) {
    const start = match.index
    const end = start + match[0].length
    if (start > 0) {
      const prev = lower[start - 1]
      if (prev === "." || prev === "/" || (prev >= "a" && prev <= "z") || (prev >= "0" && prev <= "9")) {
        continue
      }
    }
    if (end < lower.length) {
      const next = lower[end]
      if (next === "." || next === "/" || (next >= "a" && next <= "z") || (next >= "0" && next <= "9")) {
        continue
      }
    }
    out.push(match[0])
  }
  return out
}

// HostsInProse extracts bare dotted words (hosts, IPs, filenames like
// package.json) from prose. Duplicates kept, occurrence order.
export function hostsInProse(text) {
  const out = []
  for (const match of String(text ?? "").matchAll(proseHostRe)) {
    out.push(match[1])
  }
  return out
}

const blockedFetchPatterns = [
  /^https?:\/\/169\.254\.169\.254/i,
  /^https?:\/\/metadata\.google\.internal/i,
  /^https?:\/\/100\.100\.2\.136/i,
  /^https?:\/\/(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|0\.0\.0\.0|localhost|\[::1\])/i,
]

// BlockedFetchURL reports whether a URL is a metadata/internal literal the
// fetch tool must never request. Anchored-prefix semantics preserved.
export function blockedFetchURL(rawURL) {
  const url = String(rawURL ?? "").trim()
  for (const pattern of blockedFetchPatterns) {
    if (pattern.test(url)) return true
  }
  return false
}

// Scope is the allowed-egress verdict for one scan: target hosts plus
// registered egress endpoints. active is false when the target produced no
// host token (guard then fails open).
export class Scope {
  constructor(allowed, active) {
    this.allowed = allowed
    this.active = active
  }

  permits(host) {
    const h = normalizeHost(host)
    return isLocalLiteral(h) || hostAllowed(h, this.allowed)
  }

  commandViolations(command) {
    if (!this.active) return null
    const violations = []
    for (const raw of hostsInCommand(command)) {
      const host = normalizeHost(raw)
      if (host === "" || isLocalLiteral(host) || hostAllowed(host, this.allowed)) continue
      violations.push(host)
    }
    return violations
  }
}

// NewScope tokenizes and normalizes the target, then appends egress hosts.
export function newScope(target, egressHosts) {
  const allowed = []
  let active = false
  if (String(target ?? "").trim() !== "") {
    for (const tok of String(target).split(/[ ,\t\n]+/)) {
      const h = normalizeHost(tok)
      if (h !== "") {
        allowed.push(h)
        active = true
      }
    }
  }
  for (const host of egressHosts ?? []) allowed.push(host)
  return new Scope(allowed, active)
}
