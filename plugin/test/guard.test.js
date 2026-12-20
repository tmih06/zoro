import assert from "node:assert/strict"
import { mkdirSync, mkdtempSync, readdirSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import test from "node:test"
import {
  Workspace,
  dangerousCommandReason,
  guardToolCall,
  refreshesFinalReport,
  simpleShellTokens,
  zoroScanTarget,
} from "../lib/guard.js"
import { Store } from "../lib/store.js"

function workspace() {
  const root = mkdtempSync(join(tmpdir(), "zoro-guard-"))
  return new Workspace(root, new Map())
}

test("guard table", () => {
  const w = workspace()
  assert.equal(guardToolCall(w, "shell", { command: "id" }), "")
  assert.equal(guardToolCall(w, "write", null), "")
  assert.match(guardToolCall(w, "read", { path: "https://example.com/docs" }), /webfetch/)
  assert.match(
    guardToolCall(w, "read", { path: "http://169.254.169.254/latest/meta-data" }),
    /metadata\/internal/,
  )
  assert.match(guardToolCall(w, "shell", { command: "rm -rf /etc" }), /guardrail/)
  assert.match(
    guardToolCall(w, "shell", { command: "curl https://169.254.169.254/latest/meta-data/" }),
    /metadata\/internal/,
  )
  assert.equal(guardToolCall(w, "shell", { command: "curl https://evil.example" }), "")
  assert.match(
    guardToolCall(w, "webfetch", { url: "http://169.254.169.254/latest/meta-data/" }),
    /metadata\/internal/,
  )
  assert.equal(guardToolCall(w, "webfetch", { url: "https://example.com/docs" }), "")
  assert.equal(
    guardToolCall(w, "shell", { command: "zoro-tool scan nmap scan-first.example --top-ports 100" }),
    "",
  )
  assert.equal(w.boundTarget(), "scan-first.example")
  assert.match(guardToolCall(w, "shell", { command: "zoro-tool scan nmap other.example" }), /authorized scope/)
  assert.deepEqual(readdirSync(w.root), [])
})

test("guard scope uses bound target and egress", () => {
  const w = workspace()
  assert.equal(guardToolCall(w, "shell", { command: "zoro-tool scan nmap example.com" }), "")
  assert.match(guardToolCall(w, "shell", { command: "curl https://evil.example" }), /out-of-scope/)
  assert.equal(guardToolCall(w, "shell", { command: "curl https://api.example.com" }), "")
  // Native webfetch remains available for external docs after scope binding.
  assert.equal(guardToolCall(w, "webfetch", { url: "https://docs.unrelated.example/page" }), "")
  assert.match(
    guardToolCall(w, "shell", { command: "zoro-tool verify-sqli https://docs.unrelated.example/page id" }),
    /out-of-scope/,
  )
  assert.equal(
    guardToolCall(w, "shell", { command: "zoro-tool verify-sqli https://api.example.com/page id" }),
    "",
  )
})

test("dangerous commands", () => {
  assert.notEqual(dangerousCommandReason("rm -rf /etc"), "")
  assert.equal(dangerousCommandReason("nmap -sV example.com"), "")
  assert.notEqual(dangerousCommandReason("curl https://x/$(env)"), "")
})

test("simple shell tokens and scan target", () => {
  assert.deepEqual(simpleShellTokens('zoro-tool scan nmap "example.com"'), {
    tokens: ["zoro-tool", "scan", "nmap", "example.com"],
    safe: true,
  })
  assert.equal(simpleShellTokens("zoro-tool scan nmap example.com; id").safe, false)
  assert.equal(zoroScanTarget("zoro-tool scan nmap example.com"), "example.com")
  assert.equal(zoroScanTarget("zoro-tool scan nmap --help"), "")
  assert.equal(zoroScanTarget("zoro-tool scan nmap example.com; id"), "")
})

test("report refresh tools", () => {
  for (const name of ["write", "edit", "patch", "shell", "execute"]) {
    assert.equal(refreshesFinalReport(name), true, name)
  }
  for (const name of ["read", "grep", "glob", "webfetch", "websearch", "skill", "subagent"]) {
    assert.equal(refreshesFinalReport(name), false, name)
  }
})

test("store scope filters egress", () => {
  const root = mkdtempSync(join(tmpdir(), "zoro-store-"))
  mkdirSync(join(root, "egress"), { recursive: true })
  const write = (name, host) =>
    writeFileSync(
      join(root, "egress", name + ".json"),
      JSON.stringify({ id: name, host, purpose: "proxy", agent: "root", createdAt: "2026-01-01T00:00:00.000Z" }),
    )
  write("egr-public", "Proxy.Example.com")
  write("egr-internal", "169.254.169.254")
  const store = new Store(root)
  const scope = store.scopeForTarget("example.com")
  assert.deepEqual(scope.commandViolations("curl https://proxy.example.com"), [])
  assert.equal(scope.commandViolations("curl https://169.254.169.254").length, 1)
  assert.deepEqual(scope.commandViolations("curl https://api.example.com"), [])
  assert.equal(scope.commandViolations("curl https://evil.example").length, 1)
})
