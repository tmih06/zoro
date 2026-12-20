---
name: proxies
description: Acquire, validate, and apply free public proxies when the scan egress IP is blocked — WAF IP ban, 429 storms tied to IP, connection resets after bursts, geo-blocks. Routes HTTP(S) tools through validated proxies and raw-socket tools through proxychains4.
---

# Proxies — Egress Rotation When the Scan IP Is Blocked

Reach for this when the *IP* is blocked, not the request shape. Symptoms:
every request 403/429 regardless of payload, TCP RSTs after a burst, timeouts
that started at a fixed moment, CAPTCHA walls, `curl` to the target fails while
other hosts still work. If only some request patterns trip the WAF, that's a
signature block — fix the request (timing/UA/payload), read `references/tooling/tool_recovery.md` first.

## Reality check (validated 2026-10-01)

- ~20% of any freshly fetched list is alive; ~half of those can tunnel HTTPS.
- ~3–5% end up elite + CONNECT-capable. Validate 100–200 candidates minimum.
- Entries die continuously — a proxy checked 10 minutes ago may already be gone.
- Never send credentials, session cookies, or cleartext secrets through a free
  proxy: unknown operators, assume logging. Target traffic only.
- A public proxy may carry a *worse* IP reputation than your blocked egress —
  if fresh proxies get banned instantly, the target scores behavior or ASN, not
  the IP alone. Drop a timing profile and rotate slower.

## 0. Declare egress first (scope guard)

The shell scope guard rejects commands containing literal hosts/IPs that are
not the scan target — proxy sources, validators, and the proxies themselves
all need egress declarations BEFORE the commands below run. Entries are
per-scan and shared, so read the scan's `egress/*.json` files before writing
duplicates. Write one native JSON file per host under `$SCAN_DIR/egress/`
using the `state_files.md` schema, for example:

```json
{"id":"egress-proxyscrape","host":"api.proxyscrape.com","purpose":"proxy_list_source","agent":"root","createdAt":"2026-01-02T15:04:05.000Z"}
```

Use bare hosts/IPs in `host` (no scheme or port). Declare the list sources and
validation endpoints first: `api.proxyscrape.com`, `proxylist.geonode.com`,
`raw.githubusercontent.com`, `api.ipify.org`, and `httpbin.org`. Then write one
egress JSON for each validated proxy IP before routing traffic through it.
Malformed, private, loopback, or metadata hosts are ignored by the guard.

Loopback forwarders (`127.0.0.1` socat/tor listeners in §3/§5) never need
registration — the guard always allows loopback literals.

## 1. Fetch candidates

```bash
cd /tmp/zoro-scratch
# ProxyScrape — best hit rate, all protocols, ~2000 entries (CRLF file: strip \r)
curl -sS --max-time 15 \
  'https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&proxy_format=protocolipport&format=text' \
  | tr -d '\r' > candidates.txt

# TheSpeedX — GitHub-hosted, good second source (ip:port, add the scheme)
curl -sS --max-time 15 https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt \
  | tr -d '\r' | sed 's|^|socks5://|' >> candidates.txt
curl -sS --max-time 15 https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt \
  | tr -d '\r' | sed 's|^|http://|' >> candidates.txt

# GeoNode — richest metadata (country/latency/anonymity), lowest hit rate; optional
curl -sS --max-time 15 \
  'https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc&filterUpTime=90' \
  | jq -r '.data[] | .protocols[] as $p | ($p | gsub("https";"http")) + "://" + .ip + ":" + .port' \
  >> candidates.txt

sort -u -o candidates.txt candidates.txt
```

## 2. Validate — liveness, CONNECT, anonymity

Three probes per candidate: HTTP fetch (alive?), HTTPS fetch (can it CONNECT?),
`httpbin.org/headers` echo (does it leak `X-Forwarded-For`/`Via`?).

```bash
cat > /tmp/zoro-scratch/pxcheck.sh <<'EOF'
#!/bin/bash
p="$1"
lat=$(curl -sS --max-time 6 -x "$p" -o /tmp/pxb.$$ -w '%{time_total}' http://api.ipify.org 2>/dev/null) \
  || { printf '%s\t-\t-\t-\n' "$p"; rm -f /tmp/pxb.$$; exit 0; }
https=-; curl -sS --max-time 8 -x "$p" -o /dev/null https://api.ipify.org 2>/dev/null && https=https
anon=transp
curl -sS --max-time 8 -x "$p" http://httpbin.org/headers 2>/dev/null \
  | grep -qiE 'x-forwarded-for|via|forwarded|client-ip|x-real-ip' || anon=elite
printf '%s\t%s\t%s\t%s\n' "$p" "$lat" "$https" "$anon"; rm -f /tmp/pxb.$$
EOF
chmod +x /tmp/zoro-scratch/pxcheck.sh

head -300 candidates.txt | xargs -P 60 -I{} /tmp/zoro-scratch/pxcheck.sh {} > scored.tsv
# Working pool for HTTPS targets — elite + CONNECT-capable first, fastest first
awk -F'\t' '$3=="https" && $4=="elite"' scored.tsv | sort -t$'\t' -k2 -n | cut -f1 > elite.txt
# Fallback pool: anything alive (http-only targets, or chain fodder)
awk -F'\t' '$2!="-"' scored.tsv | sort -t$'\t' -k2 -n | cut -f1 > alive.txt
wc -l elite.txt alive.txt
```

Zero `elite.txt` entries → fetch another source or the next 300 candidates; a
300-proxy validation batch takes ~1–2 min at `-P 60`.

## 3. Apply — per tool

Environment (covers curl, wget, katana, gau, most Go tools — use `socks5h` so
DNS resolves remotely too):

```bash
export HTTPS_PROXY=socks5h://IP:PORT HTTP_PROXY=socks5h://IP:PORT ALL_PROXY=socks5h://IP:PORT
```

| Tool | Flag / method |
|---|---|
| curl, wget | `-x socks5h://IP:PORT` or the env vars above |
| httpx, naabu, dnsx | `-proxy socks5://IP:PORT` |
| nuclei | `-proxy socks5://IP:PORT` |
| ffuf, feroxbuster | `-x socks5://IP:PORT` (also accepts http://) |
| gobuster, wfuzz | `-x|--proxy http://IP:PORT` |
| sqlmap | `--proxy socks5://IP:PORT` (`--proxy-file` rotates per request) |
| nikto | `-useproxy http://IP:PORT` |
| hydra, medusa, ncrack, patator, enum4linux(-ng), nxc, nmap | no native proxy → `proxychains4 -f /tmp/zoro-scratch/pxc.conf <cmd>` |
| masscan, rustscan (raw socket), arp-scan, nbtscan, ping, UDP scans | cannot ride proxies — raw/syn packets bypass TCP proxying; use Tor or accept reduced rate |
| browser/JS flows | `chromium --proxy-server=socks5://IP:PORT` |

### proxychains4 for tools without proxy flags

```bash
cat > /tmp/zoro-scratch/pxc.conf <<EOF
strict_chain
proxy_dns
quiet_mode
tcp_read_time_out 15000
tcp_connect_time_out 8000
[ProxyList]
socks5 IP PORT
EOF
proxychains4 -f /tmp/zoro-scratch/pxc.conf nmap -sT -Pn -p 80,443 TARGET
```

nmap: always `-sT -Pn` under proxychains — SYN scan and host discovery use raw
sockets that bypass the wrapper; `-sT` connect-scan is what actually tunnels.

The container is non-root — `apt-get` inside it fails. If `proxychains4` is
missing (stale image), point `socat` at the proxy instead — a local TCP
forwarder per target:

```bash
# forwards 127.0.0.1:8080 -> TARGET:443 via the socks5 proxy
socat TCP-LISTEN:8080,fork,reuseaddr SOCKS5:PROXY_IP:TARGET:443,socksport=PROXY_PORT &
# then aim the tool at the forwarder
curl -sk https://127.0.0.1:8080/ -H 'Host: TARGET'
```

## 4. Rotate on failure

Per-request rotation churns dead proxies; rotate *when the current one fails*:

```bash
proxies=($(<alive.txt)); i=0
probe() { curl -sS --max-time 8 -x "${proxies[$i]}" "$@"; }
until probe -o out -w '%{http_code}' https://TARGET/health | grep -q 200; do
  i=$((i+1)); [ $i -ge ${#proxies[@]} ] && { echo "pool exhausted"; break; }
done; echo "egress via ${proxies[$i]}"
```

Long scans: re-run the validator every ~15 min; swap `alive.txt` in place.

## 5. If free proxies can't beat the block

Tor is the escalation: it's baked into the image (`tor` on PATH). Run it
non-root with scratch state, then point tools at `socks5h://127.0.0.1:9050`
(same flags/env as above). New exit identity: `killall -HUP tor`.

```bash
tor --DataDirectory /tmp/zoro-scratch/tor --SocksPort 9050 --Log "notice file /tmp/zoro-scratch/tor.log" &
sleep 15   # first bootstrap takes seconds
curl -sS --max-time 15 -x socks5h://127.0.0.1:9050 https://api.ipify.org   # != your egress IP
```

Slower than a good datacenter proxy, but exits aren't on proxy-list reputation
databases and rotate on demand. Some targets pre-block known Tor exits — if the
exit IP is rejected instantly, the target runs an exit-list ban; go residential
(out of scope for free tooling) or slow down and keep hunting on other surface.

## Rules

1. Validate before trusting — a list is a candidate pool, never a proxy.
2. HTTPS targets need CONNECT or SOCKS — test it; "http proxy" doesn't imply it.
3. Discard transparent proxies — they advertise your origin IP.
4. Keep state in `/tmp/zoro-scratch` (`elite.txt`, `alive.txt`, `pxc.conf`) and
   write the working egress as a note JSON file so sibling agents reuse it — each agent
   validating its own pool triples the block-detection surface.
5. Drop one timing profile when rotating (see `tool_recovery`) — a fresh IP
   hitting the same burst rate gets banned in the same number of requests.
6. A block that follows you across 3+ validated elite proxies is behavior- or
   ASN-scored, not IP-scored — record that in the scan notes; more rotation
   won't fix it.
