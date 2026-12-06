# IP Safety Belt

A Windows tool that blocks chosen domains on your normal ISP connection and
allows them only when their traffic actually goes through a VPN interface you
have marked as trusted. Traffic to other domains is not touched.

The full requirements are in [docs/specification.md](docs/specification.md).
The design and how it maps to the spec are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

> **Status: 2.2.2.** IP Safety Belt runs as a Windows service from boot and
> has a tray icon and a settings window. It also includes the `ipsb-netdiag`
> command-line tool.

## Install

1. Download `ipsb-2.2.2-setup.exe` from the release. The zip contains the
   same `ipsb.exe` plus the `ipsb-netdiag.exe` command-line tool.
2. Double-click it and approve the administrator prompt.

The installer does the following:

- Copies the program to `C:\Program Files\IP Safety Belt`.
- Starts the **IP Safety Belt** service. It starts automatically with
  Windows and restarts itself if it fails.
- Adds the tray icon at sign-in and a Start menu entry.
- Adds an entry under **Settings → Apps → Installed apps** for uninstalling.

Installing a new version over an old one keeps your domains, trusted
networks, settings and the **Start with Windows** choice.

To uninstall:
- **Remove everything:** click **Uninstall…** on the Status page. This deletes
  the program, the service, your settings, the logs and the language choice.
  Same as `ipsb.exe --uninstall --purge`.
- **Keep your settings for a later reinstall:** use **Settings → Apps →
  Installed apps**, or run `ipsb.exe --uninstall`.

## Using it

Open **IP Safety Belt** from the Start menu or the tray icon.

| Page | What it does |
| --- | --- |
| **Status** | Whether you are protected, the current connection, the system proxy, and how many addresses are blocked. Pause, resume or start protection here, and turn **Start with Windows** on or off. |
| **Domains** | The domains to block unless they go through a trusted VPN. "Include subdomains" also covers `www.`, `api.` and so on. |
| **Network** | Your adapters. Select your VPN adapter and click **Trust as VPN**. If your VPN client uses proxy mode, click **Trust proxy program** instead. Strict mode is also here. |
| **Activity** | What the service did: addresses blocked, connections cut, network changes. |

Changing settings needs administrator rights. Click **Unlock editing**,
approve the prompt, and the window reopens with editing enabled. The
service applies changes within about two seconds.

The app is available in English, Russian, Ukrainian, German, Spanish, French
and Simplified Chinese. It follows your Windows language. To change it, click
the globe button at the bottom of the sidebar.

To stop IP Safety Belt from starting with Windows, turn off **Start with
Windows** on the Status page. Use **Start protection** to run it when you need
it. From the command line: `ipsb.exe --autostart off`, `ipsb.exe --start-service`.

The tray icon is the red shield with the blue stripe. A badge shows the
status:

| Tray icon | Meaning |
| --- | --- |
| Shield with a green badge | Protected. A trusted VPN or proxy is active, so configured domains are allowed through it. |
| Shield, no badge | Protected. Configured domains are blocked on this connection. |
| Shield with an amber badge | Paused. Nothing is blocked. |
| Grey shield | Not protected. The service is stopped or not installed. |

## What is in 2.2.2

| Area | Status |
| --- | --- |
| Windows service: enforces from boot as LocalSystem, restarts automatically after a crash, reloads settings live | ✅ 1.0.0; steadier in 2.2.1. CI: installed, blocked, paused and resumed, killed and restarted, uninstalled. |
| Tray icon (notifies only when protection is lost or restored) and a dark settings window in 7 languages | ✅ 2.0.0 |
| Start with Windows switch, Start protection button | ✅ 2.0.0. CI: switched off and on, service stopped and started. |
| Installer and uninstaller (Program Files, service, sign-in tray icon, Start menu, Installed apps) | ✅ 1.0.0 |
| Settings protected by permissions: only administrators can change them, everyone can read status | ✅ 1.0.0 |
| Policy engine: the decision sequence from spec §7.4, including uncertainty handling, strict mode and the emergency off switch | ✅ unit-tested |
| Domain rules: input normalization, exact or include-subdomains matching | ✅ unit-tested |
| DNS attribution: CNAME chains, TTL plus a stale grace period, detection of shared IPs | ✅ unit-tested |
| Trusted interfaces: identity by GUID, plus checks on adapter description, type and operational state | ✅ unit-tested |
| Route classification for each destination, with a settle window so a reconnecting VPN never briefly allows traffic | ✅ unit-tested |
| WFP enforcement at connect time, permitted only through trusted interfaces | ✅ verified in CI |
| Zero-passthrough DNS gate: configured domains resolve through a local resolver that blocks before answering | ✅ CI: 0 of 8 never-seen addresses got through, versus 6–8 of 8 without the gate |
| Open connections cut when the trusted VPN goes away | ✅ CI: an open connection was reset about 1 s after trust was removed |
| VPN clients in proxy mode (a local proxy behind the Windows system proxy) | ✅ verified in CI |
| Passive DNS through the `Microsoft-Windows-DNS-Client` event trace | ✅ verified in CI |
| Public IP tracking, direct and through the proxy, with ISP-address mismatch reports | ✅ |
| Live TLS SNI capture | ⏳ The parser is done and unit-tested, but it isn't connected to live traffic yet. |

## `ipsb-netdiag` (command-line tool)

`ipsb-netdiag.exe` is in the zip and is installed next to `ipsb.exe`. It reads
and writes the same settings as the window, and the service picks up its
changes too. Settings commands need an administrator terminal.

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
ipsb-netdiag enforce                    # (admin) enforce in this window, for testing without the service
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

* Push a tag such as `v2.0.0`. The version in `CMakeLists.txt` must match the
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
src/app/                 enforcement engine shared by the service and the CLI
src/gui/                 ipsb.exe: service, tray, window, installer
src/tools/netdiag.cpp    ipsb-netdiag command-line tool
tests/                   unit tests (dependency-free harness)
docs/                    specification and architecture notes
```

## Known limitations (by design, see spec §7.3 and §17)

* The service starts with Windows, so there are a few seconds at boot before
  it blocks anything. Stopping the service (administrators only) also stops
  blocking.
* Without a visible host name, domain attribution is impossible. That covers
  direct-IP connections, apps with their own DoH or DoT resolver, answers
  cached before monitoring started, and ECH. These flows are logged and left
  untouched rather than guessed at.
* If an address is shared by a configured domain and an unrelated domain
  (CDNs), the flow is left untouched by default. Strict mode, which is off by
  default, blocks such flows instead.
* No TLS interception, ever.
