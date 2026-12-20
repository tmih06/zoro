import assert from "node:assert/strict"
import test from "node:test"
import {
  blockedFetchURL,
  hostsInCommand,
  hostsInProse,
  hostAllowed,
  isLocalLiteral,
  isPublicEgressHost,
  newScope,
  normalizeHost,
} from "../lib/scope.js"

test("scope extraction parity", () => {
  assert.deepEqual(
    hostsInCommand("curl https://api.example.com/x && curl 8.8.8.8:443 && cat package.json"),
    ["api.example.com", "8.8.8.8"],
  )
  assert.deepEqual(hostsInCommand("cp backup-1.2.3.4.html /tmp"), [])
  assert.deepEqual(hostsInCommand("curl http://localhost:8080 http://[::1]/"), [])
  assert.deepEqual(hostsInProse("see package.json and https://example.com/a and main.go"), [
    "package.json",
    "example.com",
    "main.go",
  ])
})

test("scope verdicts", () => {
  const scope = newScope("example.com", ["proxy.example.org"])
  const cases = {
    "example.com": true,
    "api.example.com": true,
    "proxy.example.org": true,
    "evil.com": false,
    "evil-example.com": false,
    "example.com.evil.com": false,
    "127.0.0.1": true,
    "0.0.0.0": true,
    localhost: false,
    "169.254.169.254": false,
  }
  for (const [host, want] of Object.entries(cases)) {
    assert.equal(scope.permits(host), want, `Permits(${host})`)
  }
  const idle = newScope("", [])
  assert.equal(idle.commandViolations("curl https://evil.com"), null)
  assert.deepEqual(
    scope.commandViolations("curl https://evil.com && curl 1.2.3.4 && curl https://bad.org"),
    ["evil.com", "bad.org", "1.2.3.4"],
  )
})

test("public egress host table", () => {
  const cases = {
    "8.8.8.8": true,
    "proxy.example.com": true,
    "172.15.0.1": true,
    "172.16.0.1": false,
    "172.31.0.1": false,
    "172.32.0.1": true,
    "100.63.0.1": true,
    "100.64.0.1": false,
    "100.127.0.1": false,
    "100.128.0.1": true,
    "198.18.0.1": false,
    "198.19.0.1": false,
    "198.20.0.1": true,
    "169.254.169.254": false,
    "10.0.0.1": false,
    "192.168.1.1": false,
    "127.0.0.1": false,
    "0.0.0.0": false,
    "224.0.0.1": false,
    "255.255.255.255": false,
    "db.internal": false,
    "app.local": false,
    "svc.cluster": false,
    localhost: false,
    "EXAMPLE.COM": false,
    "999.1.1.1": true,
  }
  for (const [host, want] of Object.entries(cases)) {
    assert.equal(isPublicEgressHost(host), want, `isPublicEgressHost(${host})`)
  }
})

test("normalize host table", () => {
  const cases = {
    "https://User@Example.COM:8443/path": "example.com",
    "example.com.": "example.com",
    "EXAMPLE.COM": "example.com",
    "http://[::1]:8080/": "[::1]",
    "  sub.example.com:443/x ": "sub.example.com",
  }
  for (const [input, want] of Object.entries(cases)) {
    assert.equal(normalizeHost(input), want, `normalizeHost(${input})`)
  }
})

test("blocked fetch URL quirks", () => {
  const blocked = [
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/",
    "http://100.100.2.136/",
    "http://10.0.0.5/",
    "http://172.16.0.5/",
    "http://192.168.1.1/",
    "http://127.0.0.1:8080/",
    "http://localhost/admin",
    "http://[::1]/",
    "http://10.evil.com/",
    "http://localhost.evil.com/",
  ]
  for (const url of blocked) assert.equal(blockedFetchURL(url), true, url)
  const allowed = [
    "https://example.com/",
    "http://172.32.0.1/",
    "http://100.64.0.1/",
    "http://user@169.254.169.254/",
    "http://metadata.google/",
    "http://::1/",
  ]
  for (const url of allowed) assert.equal(blockedFetchURL(url), false, url)
})

test("host helpers", () => {
  assert.equal(hostAllowed("api.example.com", ["example.com"]), true)
  assert.equal(isLocalLiteral("127.0.0.1"), true)
  assert.equal(isLocalLiteral("127.1.2.3"), true)
  assert.equal(isLocalLiteral("127.1.2.333"), true)
  assert.equal(isLocalLiteral("127.0.0.2"), true)
})
