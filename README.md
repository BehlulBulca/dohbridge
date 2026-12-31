# DoHBridge

A small Windows app that turns an always-on PC into a **local DNS server for devices that can't do
encrypted DNS themselves**: game consoles, smart TVs, set-top boxes — anything with a "DNS server"
text box and nothing else.

Devices send ordinary DNS to the PC over the LAN. The PC forwards those queries upstream over
**DNS-over-HTTPS on port 443**, so the ISP sees normal HTTPS traffic instead of plain DNS on port 53.

> **Status: M4 complete (M5 — broader ISP & console testing — next).** The forwarder picks the LAN
> adapter, binds UDP and TCP on its address, filters non-private sources, rate-limits per client,
> caches with RFC 2308 semantics, fails over between providers, names the process holding a
> conflicting port, installs its firewall rule automatically, starts at login in the tray, rebinds
> automatically if the LAN IP changes, and embeds its own executable icon. Custom DoH and plain-DNS
> upstreams can be added from the tray or the CLI; a configured custom upstream replaces the
> built-in resolvers instead of competing with them.

## Why this exists

Some ISPs intercept or block plain DNS (port 53) and well-known resolver IPs such as `1.1.1.1`. On a PC
you can switch to DoH in OS settings. A console cannot — it only accepts a plain DNS address. The usual
workarounds (OpenWrt router, a Raspberry Pi running AdGuard Home, a rented VPS) all require hardware or
access the target user doesn't have.

This targets people with **no extra hardware**, **no modem access**, and a Windows PC: run one
program, type one IP address into the console.

## How it works

```
 Console / TV                 Your PC (this app)                    Internet
 ───────────                  ──────────────────                    ────────
 DNS = 192.168.1.20  ──UDP/TCP 53──►  DoHBridge  ──HTTPS :443 (DoH)──►  DoH provider
 (plain DNS, LAN only)                 │                                (Cloudflare,
                                       ├─ provider pool + failover       Google, Quad9)
                                       ├─ TTL-aware cache
                                       └─ address to type on the console
```

Request path:

```
UDP/TCP on the LAN IP
 → reject malformed messages
 → drop non-private sources
 → per-client token bucket (over budget → REFUSED)
 → cache lookup (hit → shape and return)
 → coalesce identical misses → failover pool → DoH POST (HTTP/2, pinned dial)
 → cache store → shape response (ID, question case, EDNS, UDP truncation)
```

## Verified on real hardware

| Item | Result |
|---|---|
| DoH POST to `cloudflare-dns.com` | **200**, `application/dns-message` |
| DoH POST to `dns.google` | **200** |
| DoH POST to `dns.quad9.net` | **505** with HTTP/1.1 — Quad9 requires HTTP/2 (RFC 8484 §5.2) |
| Quad9 through the Go client | **NOERROR** — HTTP/2 negotiated automatically |
| `spike` end to end: plain DNS in, DoH out | **NOERROR** for A, AAAA, and MX records |
| `serve` over UDP and TCP | **NOERROR** on both transports, sharing one port |
| Cache hit | **~1 ms** versus ~450 ms for the first query |
| Provider selftest | `cloudflare`, `google`, and `quad9` all **NOERROR** |
| LAN address selection | Picks physical Ethernet over competing virtual/VPN adapters via default route |
| Port 53 owner attribution | Identifies `svchost.exe` (`SharedAccess`/ICS) and local DNS proxies across UDP/TCP |
| Binding the LAN address alongside ICS | Works even while ICS holds `0.0.0.0:53`, because Windows routes to the more specific bind |
| Automatic firewall setup | First run raises one UAC prompt and installs both UDP and TCP rules |
| Firewall status / non-elevated add | Reports absence; manual add fails cleanly and prints copy-pasteable `netsh` commands |
| Autostart round-trip | `enable` → `status` → `disable` against `HKCU\...\Run`, leaving no residue |
| Double-click launch | Bare executable starts the tray, detaches its console, and logs to file |
| Executable icon | Globe icon embedded via Windows resource (16×16 and 32×32) |
| Custom providers (DoH and plain DNS) | Added via CLI/config; selftest and forwarder both return **NOERROR** |
| Android device as client | Manual DNS set to the PC's LAN IP; resolution worked |
| Xbox console as client | Queries from the console resolved cleanly through the PC |
| Cloudflare pinned IPs | `104.16.248.249`, `104.16.249.249` — distinct from commonly blocked `1.1.1.1` |

## Design

### Language and dependencies

- **Go 1.25+**, single binary.
- [`github.com/miekg/dns`](https://github.com/miekg/dns) for DNS parsing, servers, and the plain-DNS
  client.
- `golang.org/x/sys` for Windows adapter and IPHLPAPI access; `golang.org/x/sync` for request
  coalescing.
- `fyne.io/systray` for the tray and `github.com/ncruces/zenity` for native dialogs (pure Go on
  Windows, no C compiler required to build).

### Upstream: DoH with pinned bootstrap

The app needs to reach its DoH providers without leaking every lookup over plain port-53 DNS:

- **Cloudflare** ships with built-in pinned IPs (`104.16.248.249`, `104.16.249.249`, avoiding the
  commonly blocked `1.1.1.1` anycast IP) so it can connect even without working system DNS.
- **Google** (`dns.google`), **Quad9** (`dns.quad9.net`), and custom DoH providers resolve their
  hostname once at startup through the system resolver and pin those IPs for the process lifetime.
- The HTTP/2 transport dials the pinned IP directly (racing pins in parallel so one blackholed pin
  does not burn the timeout budget), while TLS certificates are always verified against the provider
  **hostname** via `ServerName`. Pins are reachability hints, never trust anchors.
- If a provider fails or has no usable pin, the pool fails over to the next healthy DoH provider.

There is deliberately **no per-query plain-DNS fallback**. Resolving a query over port 53 would
reintroduce the exact traffic this app exists to hide.

A provider may instead be a plain DNS server (`server` in the config, or a bare address in the tray
dialog). That path is an explicit, per-provider choice — useful for a LAN resolver or testing — and
is never selected automatically when a DoH provider fails. See the warning in
[Configuration](#configuration).

### Failover

Providers are tried in configured order, skipping any whose circuit breaker is open. A query gets at
most two attempts within a four-second budget, two seconds each. Three consecutive transient failures
open a breaker for thirty seconds with a single half-open probe; repeated failures double the cooldown
up to five minutes.

Health means *the last real DoH exchange succeeded* — not ICMP, not a TCP connect, not TLS alone, all
of which can succeed while the provider is blocked.

### Cache

Keyed on lowercase name, type, class, and the DO and CD bits. OPT records are stripped before storing
and rebuilt per client. Positive TTLs come from the smallest answer TTL; negative TTLs from the SOA
per RFC 2308. Truncated responses, TTL zero, and failures are never cached. Identical concurrent
misses are coalesced into one upstream query.

### LAN address selection

Enumeration order is not trustworthy — virtual adapters from VMware, Hyper-V, VPN clients, and
Tailscale all present private-looking addresses. Selection asks Windows which interface reaches the
internet (`GetBestInterfaceEx`), rejects known-virtual adapters by name and type, and scores the rest.
Network category is deliberately ignored: the correct adapter can be Public while a VPN adapter is
Private.

If no suitable address is found, `--addr` overrides. `doctor` prints the chosen adapter and the
reasoning.

### Port 53 conflicts

Port 53 is frequently taken by Internet Connection Sharing, Hyper-V/WSL switches, or another DNS tool.
The app binds first, and on conflict resolves the owning process through the Windows IPHLPAPI tables —
covering both UDP and TCP, because they can be held by different processes — then explains the remedy.
It never stops a service on its own.

Binding a **specific** LAN address also coexists with another process holding the wildcard
`0.0.0.0:53`: Windows routes each connection to the more specific bind, so the console can reach this
app while the rest of the machine keeps using whatever held the port first. This is why the listener
binds the interface address rather than `0.0.0.0`.

### Windows integration

- `firewall add|remove|status` manages two rules, one UDP and one TCP, named `DoHBridge DNS (UDP)` and
  `DoHBridge DNS (TCP)`. They default to the **private and public** profiles because consoles often
  sit on networks Windows classifies as Public; the listener still answers only RFC 1918 sources, so
  this does not create an open resolver.
- Rule creation happens automatically on startup. When the rules are missing and the process is not
  elevated, the app re-launches itself with the `runas` verb, so Windows shows a single UAC prompt
  and the rules are installed. No elevated shell is needed.
- `firewall add|remove|status` remains available for scripting, and `--no-firewall` (or
  `"firewall": { "auto": false }`) disables the automatic path. A failed elevation is a warning, not
  a crash.
- The rule name is deliberately not `dohbridge.exe`, because Windows may already carry
  program-scoped rules under the executable's name.
- `autostart enable|disable|status` writes the per-user Run key (`HKCU\...\Run`), so it needs no
  administrator. `enable` registers `tray --background` (respecting your `config.json`, or pass
  `--port` to override), so login starts the tray cleanly with no lingering console window.

### Tray

`dohbridge tray` starts the listener in a background goroutine and gives the notification area a menu
with the console address, the port, a **Test query** action, a preferred-provider selector,
**Add custom provider…** (a DoH URL or a plain DNS server), **Remove custom provider…**, and **Quit**.
Running the executable with no arguments (double-click) or with `tray --background` detaches the
console window and writes logs to `%APPDATA%\DoHBridge\dohbridge.log`.

The icon is drawn in memory as a blue globe at 16 and 32 pixels. The same image is compiled into the
executable as a Windows icon resource, so Explorer and the taskbar show it too.

Windows tray icons cannot show text, so the address appears both as the first menu item and in the
tooltip. If the PC's LAN IP changes (for example after a DHCP lease renewal), the listener
automatically rebinds to the new address and updates the tray menu and tooltip.

If startup or the listener fails — most often because another DNS tool owns the address — the tray
closes and a message box explains why instead of leaving a dead icon in the notification area.

### Security

- Binds the selected LAN address, not `0.0.0.0`.
- Only answers loopback, RFC 1918, IPv4 link-local, IPv6 ULA, and link-local sources; everything else
  is dropped silently.
- Per-client token buckets; responses over UDP are capped at the client's advertised EDNS size
  (up to 1232 bytes).
- Never sets `SO_REUSEADDR` on Windows, which would allow another process to hijack the socket.
- Ignores `HTTP_PROXY` (`Proxy: nil`) so DoH traffic does not leak through an ambient proxy.
- No telemetry, no accounts, and no network calls beyond the configured providers. DoH is the
  default; a plain-DNS provider only exists if the user added one deliberately.

## Configuration

`%APPDATA%\DoHBridge\config.json`, all fields optional:

```json
{
  "listen":  { "port": 53, "addr": "", "allowPartial": false },
  "upstream": {
    "providers": ["cloudflare", "google", "quad9", "adguard", "pihole"],
    "custom": [
      { "name": "adguard", "url": "https://dns.adguard-dns.com/dns-query" },
      { "name": "pihole",  "server": "192.168.1.10" }
    ],
    "maxTries": 2
  },
  "cache":   { "maxEntries": 8192, "maxBytes": 8388608, "maxTTL": 86400 },
  "limits":  { "perClientQPS": 50, "burst": 100, "maxClients": 4096 },
  "firewall": { "auto": true, "profiles": ["private", "public"] }
}
```

A custom entry is either an RFC 8484 endpoint (`url`), the default and encrypted, or a plain DNS
server (`server`, an IP or host with an optional port; 53 is the default). A custom provider is only
used once its name also appears in `upstream.providers`; the `provider add` command does both for you
and puts the custom name first.

```powershell
.\dohbridge.exe provider list
.\dohbridge.exe provider add adguard https://dns.adguard-dns.com/dns-query
.\dohbridge.exe provider add pihole 192.168.1.10
.\dohbridge.exe provider remove adguard
```

**Custom providers replace the built-ins.** While at least one custom provider is configured, the
built-in Cloudflare / Google / Quad9 resolvers are not used. That is deliberate: falling back to a
public resolver would quietly replace the answers of the DNS the user chose with someone else's. The
startup log prints the providers actually in use, and `provider list` and `doctor` show them too. If
none of the custom providers is usable, the app warns and keeps serving on the built-ins rather than
failing every query.

> **Plain DNS is opt-in and unencrypted.** Pointing a provider at `1.1.1.1` or a LAN resolver sends
> ordinary port-53 queries upstream — exactly the traffic this app exists to avoid. It is useful for
> a local Pi-hole or for testing, and the app warns before accepting one. DoH providers remain the
> default.

> **`0.0.0.0` is not "none".** Windows routes it to the local machine, so queries silently go to
> whatever listens on `127.0.0.1:53` and DoH is bypassed. The app rejects it; remove the provider
> instead of pointing it at `0.0.0.0`.

Custom **DoH** providers are resolved once at startup through the system resolver, then dialed by
that address with the hostname used for certificate validation — the same model as the built-in pins.
Plain-DNS entries skip resolution and dial their address directly.

From the tray, **Add custom provider…** asks for a name and then either a DoH URL or a DNS server in
native dialogs, and **Remove custom provider…** lists the configured ones. Changes are written to the
config file and take effect on the next start.

### Troubleshooting

A double-clicked or autostart launch writes every query to `%APPDATA%\DoHBridge\dohbridge.log` at
debug level (the file rotates once at 5 MiB). From a terminal, pass `--log-level debug` to see the
same lines live:

```
level=DEBUG msg=query client=192.168.1.25 qname=example.com. qtype=A rcode=NOERROR dur=33ms cached=false provider=cloudflare answers=2 truncated=false
```

> **Note:** Debug logs record queried domain names and LAN client IPs. Review and redact
> `dohbridge.log` before sharing it publicly.

- No lines from the console's IP: it is not reaching the PC — check the subnet, guest-network
  isolation, the firewall rule (`doctor`), and IPv6 preference.
- `rcode=SERVFAIL`: upstream failed; the `qname` and error are logged.
- `msg="query refused"`: rate limit or a refused query type (`ANY`, `AXFR`, `IXFR`).
- `provider=` naming a plain entry means that query bypassed DoH.
- The app returns the upstream's answers unchanged. If a console shows a service as available while
  the same DNS makes it unavailable on another device, check `provider=` in the log and
  `provider list` → `in use:`: the upstream may apply per-client policy, and a forwarded query
  arrives from the PC, not from the console.
- Providers are warmed in the background at startup (TCP + TLS + HTTP/2) so cold starts do not spend
  the query budget on handshake setup.

## Download

Grab the latest prebuilt **`dohbridge.exe`** (and `SHA256SUMS.txt`) from
[GitHub Releases](https://github.com/BehlulBulca/dohbridge/releases/latest) and double-click it to
start in the notification area.

## Build and run

### Prerequisites

- **Go 1.25+** (pure Go build on Windows via `CGO_ENABLED=0`; a C compiler is only needed if you run
  `go test -race`)

### Commands

```powershell
git clone https://github.com/BehlulBulca/dohbridge.git
cd dohbridge

go build -o dohbridge.exe ./cmd/dohbridge
# Release-style stripped build with version string
go build -trimpath -ldflags "-s -w -X main.version=0.1.0" -o dohbridge.exe ./cmd/dohbridge

# One-shot: prove the DoH path without opening a listener
.\dohbridge.exe spike --query example.com --provider cloudflare

# Loopback forwarder: plain DNS in, DoH out
.\dohbridge.exe spike --listen 127.0.0.1:15353
.\dohbridge.exe query --server 127.0.0.1:15353 example.com

# Notification-area app (double-clicking the executable also does this)
.\dohbridge.exe tray --port 53

# Same forwarder without the UI
.\dohbridge.exe serve --port 5454
.\dohbridge.exe query --server 192.168.1.20:5454 example.com

.\dohbridge.exe doctor
.\dohbridge.exe selftest

# The firewall rule is installed automatically on first run (one UAC prompt).
# Manual equivalents remain available:
.\dohbridge.exe firewall status
.\dohbridge.exe firewall add --port 53

# Optional: start in the tray at login (no administrator needed)
.\dohbridge.exe autostart enable
```

> Windows `nslookup` and `Resolve-DnsName` cannot target a port other than 53 — the familiar
> `nslookup <name> <server> -port=<n>` form is BIND's, not Microsoft's. `dohbridge query` exists for
> that reason.

### Regenerating the executable icon

The executable icon is already embedded via `cmd/dohbridge/rsrc_windows_amd64.syso`. After changing
`internal/tray/icon.go`, regenerate the `.ico` and `.syso` with:

```powershell
go run ./cmd/icongen -o assets/dohbridge.ico
go run github.com/tc-hib/go-winres@latest simply --arch amd64 --out cmd/dohbridge/rsrc `
    --icon assets/dohbridge.ico --manifest cli --product-name DoHBridge `
    --original-filename dohbridge.exe --file-version 0.1.0 --product-version 0.1.0
```

## Roadmap

- [x] **M0: Spike.** CLI, pinned-IP DoH client, loopback UDP forwarder. Verified end to end against
      Cloudflare, Google, and Quad9.
- [x] **M1: Real forwarder.** UDP + TCP, provider pool with circuit breakers, cache with RFC 2308
      negative caching, request coalescing, and a mock-DoH test suite.
- [x] **M2: LAN mode.** Adapter scoring, LAN binding on UDP + TCP, port-owner attribution, and the
      `doctor` diagnostics.
- [x] **M3: Windows integration.** Firewall rule add/remove/status, run-at-login through the per-user
      Run key, and graceful shutdown.
- [x] **M4: Tray UI.** Console address, status, Test button, preferred-provider selector,
      address-change watcher with live rebind, native add/remove-provider dialogs, and the
      executable icon.
- [ ] **M5: Real-world testing.** Multiple ISPs, Xbox / PlayStation / Switch / smart TVs.
- [ ] **M6: Packaging.** Signed binary, per-console setup guide.

## Known limitations

- The PC must stay on while the console is in use.
- Only addresses DNS-level interference. If the ISP blocks at the IP or TLS SNI level, this does not
  help.
- DoH providers themselves can be blocked; multiple providers on different networks mitigate but do
  not guarantee access.
- Some devices ignore manual DNS or hardcode a resolver.
- Windows Firewall can still block inbound if the automatic rule is declined; the app warns when it
  cannot install the rule.
- IPv6-only clients are not served.
- Plain-DNS upstreams are unencrypted by definition; they are opt-in and the app warns before adding
  one.

## Legal and responsible use

The tool runs entirely on the user's own machine and network and forwards to public DoH providers.
Rules about DNS and content access vary by country; users are responsible for how they use it. The
project operates no public infrastructure.

## License

MIT — see [LICENSE](LICENSE).
