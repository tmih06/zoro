// Workspace-state store. Zoro runs inside its container with the host's .zoro/
// folder mounted at /workspace, so state lives directly in that directory:
//
//   <workspace>/                     (host .zoro/, container /workspace)
//     notes/<id>.json                -> one file per note (append-only, no RMW races)
//     coverage/<id>.json             -> one file per coverage entry
//     egress/<id>.json               -> declared infra egress endpoints
//     threat-models/<slug>.json      -> { target, model, amendments[] }
//     candidates/<CLASS>-NN.json     -> hunter queue entries
//     verdicts/<id>.json             -> validator decisions
//     signals/<id>.json              -> cross-agent signal bus
//     artifacts/<id>.json            -> harvested credentials / object refs
//     attack-path/<id>.json          -> directed exploit hop graph
//     degradation/<id>.json          -> partial-coverage reason codes
//     plan.json                      -> shared task decomposition
//     reports/vuln-NNNN.json         -> filed report (+ vuln-NNNN.md sibling)
//     final-report.json              -> automatic final report payload (+ .md/.sarif)

import { readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { isPublicEgressHost, newScope, normalizeHost } from "./scope.js"

export class Store {
  constructor(root) {
    this.root = root
  }

  listEgress() {
    const dir = join(this.root, "egress")
    let entries
    try {
      entries = readdirSync(dir, { withFileTypes: true })
    } catch {
      return []
    }
    const out = []
    for (const entry of entries) {
      if (entry.isDirectory() || !entry.name.endsWith(".json")) continue
      try {
        const row = JSON.parse(readFileSync(join(dir, entry.name), "utf8"))
        if (row && typeof row === "object" && !Array.isArray(row)) out.push(row)
      } catch {
        // Malformed workspace files are ignored, never guard exceptions.
      }
    }
    out.sort((a, b) => String(a.createdAt ?? "").localeCompare(String(b.createdAt ?? "")))
    return out
  }

  // ScopeForTarget builds the host-scope verdict for an in-memory session target.
  // Native egress JSON is filtered here as well as in schema guidance so
  // malformed/private entries cannot become guard exceptions merely because
  // they were written to disk.
  scopeForTarget(target) {
    const egress = []
    for (const endpoint of this.listEgress()) {
      const host = normalizeHost(endpoint.host)
      if (isPublicEgressHost(host)) egress.push(host)
    }
    return newScope(target, egress)
  }
}
