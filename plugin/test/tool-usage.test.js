import assert from "node:assert/strict"
import test from "node:test"
import {
  buildToolUsage,
  extractCommandLabels,
  shellTokens,
  splitShellCommands,
  toolCallInfo,
} from "../lib/tool-usage.js"

test("shell tokenization and splitting respect quotes", () => {
  assert.deepEqual(shellTokens(`nmap -sV "target.example" --script 'http-title'`), [
    "nmap",
    "-sV",
    "target.example",
    "--script",
    "http-title",
  ])
  assert.deepEqual(splitShellCommands(`nmap -sV example.com && nuclei -u https://example.com; echo "a;b"`), [
    "nmap -sV example.com",
    "nuclei -u https://example.com",
    'echo "a;b"',
  ])
})

test("command extraction finds domain tools and maps zoro-tool scan", () => {
  assert.deepEqual(extractCommandLabels("nmap -sV -p 80,443 target.example"), ["nmap"])
  assert.deepEqual(
    extractCommandLabels("cd /workspace && sudo timeout 30 nmap -sV target.example | tee out.txt"),
    ["nmap"],
  )
  assert.deepEqual(extractCommandLabels("zoro-tool scan nuclei target.example"), ["nuclei"])
  assert.deepEqual(extractCommandLabels("bash -c 'sqlmap -u https://target.example/?id=1 --batch'"), ["sqlmap"])
  assert.deepEqual(extractCommandLabels("curl -s https://target.example | jq ."), ["curl"])
  assert.deepEqual(extractCommandLabels("echo hello && cd /tmp && ls -la"), [])
})

test("tool calls split shell commands and keep native tools", () => {
  const shell = {
    type: "tool",
    name: "shell",
    state: { status: "running", input: { command: "ffuf -u https://target.example/FUZZ -w words.txt" } },
  }
  assert.deepEqual(toolCallInfo(shell), { labels: ["ffuf"], running: true })
  const read = {
    type: "tool",
    name: "read",
    state: { status: "completed", input: { path: "notes/x.json" } },
  }
  assert.deepEqual(toolCallInfo(read), { labels: ["read"], running: false })
  const streaming = { type: "tool", name: "shell", state: { status: "streaming", input: "nmap" } }
  assert.equal(toolCallInfo(streaming), null)
  const noisy = { type: "tool", name: "shell", state: { status: "completed", input: { command: "cd /workspace" } } }
  assert.equal(toolCallInfo(noisy), null)
})

test("usage aggregation combines root and subagent counts", () => {
  const assistant = (items) => ({ type: "assistant", content: items })
  const tool = (name, input, status = "completed") => ({
    type: "tool",
    name,
    state: { status, input },
  })
  const usage = buildToolUsage([
    {
      isSub: false,
      messages: [
        assistant([
          tool("shell", { command: "nmap -sV example.com" }),
          tool("read", { path: "notes/a.json" }),
        ]),
      ],
    },
    {
      isSub: true,
      messages: [
        assistant([
          tool("shell", { command: "nmap -sV api.example.com && nuclei -u https://api.example.com" }, "running"),
          tool("shell", { command: "nmap -p- example.com" }),
        ]),
      ],
    },
  ])
  assert.equal(usage.total, 5)
  assert.equal(usage.rootCalls, 2)
  assert.equal(usage.subCalls, 3)
  assert.deepEqual(
    usage.tools.map((row) => [row.label, row.count, row.root, row.sub]),
    [
      ["nmap", 3, 1, 2],
      ["read", 1, 1, 0],
      ["nuclei", 1, 0, 1],
    ],
  )
  assert.equal(usage.runningLabels.has("nmap"), true)
  assert.equal(usage.runningLabels.has("nuclei"), true)
})
