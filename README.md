# IP Safety Belt

A Windows tool that blocks chosen domains on your normal ISP connection and
allows them only when their traffic actually goes through a VPN interface you
have marked as trusted. Traffic to other domains is not touched.

The full requirements are in [docs/specification.md](docs/specification.md).
The design and how it maps to the spec are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

> **Status: 0.1.1, command-line tool.** `ipsb-netdiag enforce` blocks
> configured domains outside trusted VPN interfaces using Windows Filtering
> Platform (WFP) filters. A DNS gate makes sure no new address gets through
> before it is blocked, and open connections are cut when the trusted VPN goes
> away. The filters are dynamic: they disappear when the process exits. Every
> other command is a dry run. A Windows service, SQLite storage, UI and tray
> icon are planned (Phases 4–5).

## What is in 0.1.1

| Area | Status |
| --- | --- |
| Policy engine: the decision sequence from spec §7.4, including uncertainty handling, strict mode and the emergency off switch | ✅ done, unit-tested |
| Domain rules: input normalization, exact or include-subdomains matching, coverage descriptions | ✅ done, unit-tested |
| DNS attribution: bounds-checked wire parser, CNAME chains, TTL plus a stale grace period, detection of shared IPs (ambiguous attribution) | ✅ done, unit-tested |
| TLS SNI attribution, with ECH-aware fallback | ✅ in the engine. Capturing SNI from live traffic comes in Phase 2/3. |
| Trusted interfaces: identity by GUID, plus checks on adapter description and type and on operational state | ✅ done, unit-tested |
| Route classification for each destination (trusted VPN, direct, untrusted VPN, unknown) and connection status | ✅ done, unit-tested |
| Settle window so a VPN that is connecting or disconnecting never briefly allows traffic | ✅ done, unit-tested |
| Outer VPN transport is never filtered | ✅ in the engine. Endpoints are added manually or picked from suggested host routes. |
| Public IP tracking: IPv4 and IPv6 handled separately, history, change detection, and ISP-address mismatches reported without rewriting the rule | ✅ done, unit-tested |
| Windows: adapter enumeration, per-destination route lookup (`GetBestRoute2`), route/interface/address change notifications, HTTPS public IP check (WinHTTP), system resolver seeding (`DnsQuery`) | ✅ Phase 1 |
| Plain-text state file (rules, trusted interfaces, settings) | ✅ temporary. SQLite replaces it in Phase 4. |
| Passive DNS through the `Microsoft-Windows-DNS-Client` event trace (`dns-monitor`) | ✅ verified on Windows in CI |
| WFP enforcement at connect time, permitted only via trusted interfaces, dynamic session (`enforce`) | ✅ block, allow and recovery verified in CI |
| Zero-passthrough DNS gate: NRPT sends configured domains to a local resolver that blocks before answering | ✅ CI: 0 of 8 never-seen addresses got through, versus 6–7 of 8 without the gate. |
| Cutting open connections when the trusted VPN is disabled or trust is removed | ✅ CI: an open connection was reset about 1 s after trust was removed. |
| VPN clients in proxy mode (local proxy behind the Windows system proxy): detection, `trust-proxy`, status and public IP through the proxy | ✅ 0.1.1. CI: a local proxy was detected and trusted. Its direct connection to a configured domain was blocked, while other sites through it kept working. |
| TLS ClientHello parser (SNI, ALPN, ECH detection) | ✅ unit-tested. Live capture is not wired up yet. |
| Windows service, persistent filters, SQLite, UI, tray | ⏳ Phases 4–5 |

## `ipsb-netdiag` (Phase 1 prototype CLI)

Download `ipsb-netdiag.exe` from the release. It is a self-contained 64-bit
Windows 10/11 binary. Run it from a terminal:

```
ipsb-netdiag interfaces                 # adapters with GUID, type, state, trust, default routes
ipsb-netdiag status                     # Direct / Trusted VPN active / Untrusted VPN / Route unknown ...
ipsb-netdiag public-ip                  # public IPv4 + IPv6 over HTTPS, and which path the check used
ipsb-netdiag trust {GUID}               # mark your VPN adapter as trusted (GUID from `interfaces`)
ipsb-netdiag proxy                      # VPN client in proxy mode? shows the system proxy and its program
ipsb-netdiag trust-proxy                # trust the program serving the system proxy
ipsb-netdiag rule add example.com --use-current-ip
ipsb-netdiag check example.com          # dry run: what would happen to each resolved address
ipsb-netdiag route example.com          # which interface the OS would route it over
ipsb-netdiag watch                      # live: interface/route changes, decisions, public IP every 60 s
ipsb-netdiag filtering off              # global off switch
ipsb-netdiag dns-monitor                # (admin) watch every system DNS resolution live
ipsb-netdiag enforce                    # (admin) BLOCK configured domains outside trusted VPNs until Ctrl+C
```

State is stored in `%ProgramData%\IpSafetyBelt\state.txt`. You can choose a
different file with `--state <file>`.

A typical experiment for the Phase 1 checks in spec §8.3:

1. Run `ipsb-netdiag interfaces` and find your VPN adapter's GUID.
2. Run `ipsb-netdiag trust {that GUID}`.
3. Run `ipsb-netdiag rule add example.com --use-current-ip`.
4. Run `ipsb-netdiag watch`, then connect and disconnect the VPN. Each address
   of `example.com` should move between `block (direct-route)`,
   `block (trust-pending)` and `allow (trusted-route)`.
5. Try split tunnelling, a second untrusted VPN, IPv6-only and Wi-Fi to
   Ethernet switches, and note the results.

## VPN clients in proxy mode

Some VPN clients, such as Xray or sing-box based apps, offer a *proxy mode*.
In that mode they don't create a network adapter. They run a local proxy and
point the Windows system proxy at it. Run `ipsb-netdiag proxy` to see it, then
`ipsb-netdiag trust-proxy` to trust the program behind it.

- **Apps that use the system proxy:** most browsers do. Their connections go
  to the local proxy and are never blocked.
- **Configured domains the proxy sends direct:** blocked, because that is
  your ISP route.
- **Apps that ignore the system proxy:** they go direct, so configured
  domains are blocked for them.

## Releases

`.github/workflows/release.yml` builds with MSVC, runs the tests, and
publishes a release with the zip and a SHA-256 checksum. You can start it in
two ways:

* Push a tag such as `v0.1.1`. The version in `CMakeLists.txt` must match the
  tag.
* Run it manually from **Actions → release → Run workflow**. Give it a tag and,
  optionally, the commit to build. If a release with that tag already exists,
  only its assets are replaced.

Release notes are read from `docs/release-notes/<tag>.md`.

## Building

You need CMake 3.20 or newer and a C++20 compiler.

**Windows (MSVC):**

```
cmake -S . -B build -A x64
cmake --build build --config Release
ctest --test-dir build -C Release
```

**Linux (core library and tests only):**

```
cmake -S . -B build && cmake --build build && ctest --test-dir build
```

**Cross-compiling for Windows from Linux (MinGW-w64)**, which is how the
release binary is built:

```
cmake -S . -B build-win -DCMAKE_TOOLCHAIN_FILE=cmake/mingw-w64-x86_64.cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build-win
```

CI builds and tests on Linux (with ASan and UBSan) and on Windows (MSVC). On
Windows it also smoke-tests `ipsb-netdiag` against a real network stack.

## Layout

```
src/core/                portable policy engine and models (no OS calls)
src/platform/windows/    iphlpapi / WinHTTP / DnsQuery integration
src/tools/netdiag.cpp    phase 1 CLI
tests/                   unit tests (dependency-free harness)
docs/                    specification and architecture notes
```

## Known limitations (by design, see spec §7.3 and §17)

* Without a visible host name, domain attribution is impossible. That covers
  direct-IP connections, apps with their own DoH or DoT resolver, answers
  cached before monitoring started, and ECH. These flows are logged and left
  untouched rather than guessed at.
* If an address is shared by a configured domain and an unrelated domain
  (CDNs), the flow is left untouched by default. Strict mode, which is off by
  default, blocks such flows instead.
* No TLS interception, ever.
