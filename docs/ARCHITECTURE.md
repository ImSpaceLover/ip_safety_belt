# Architecture notes

This document records the design decisions taken so far and maps them to
the [specification](specification.md).

## Layering

```
                +------------------------------------------------+
  Phase 4/5     | Windows service (C++20)        Desktop UI/tray |
                +------------------------------------------------+
  Phase 3       | Enforcement adapter: WFP ALE_AUTH_CONNECT      |
                |   (or WinDivert prototype) -> FlowContext      |
                +------------------------------------------------+
  Phase 1  ✅   | src/platform/windows                           |
                |   interfaces, routes, change monitor,          |
                |   public IP (WinHTTP), resolver (DnsQuery)     |
                +------------------------------------------------+
  Core     ✅   | src/core (portable, pure, unit-tested)         |
                |   policy  dns_cache  dns_message  rules        |
                |   network  public_ip  event_log  state_store   |
                +------------------------------------------------+
```

The core never calls the OS. Every input is passed in explicitly: interface
snapshot, trust store, DNS mappings, current time and "network settling".
That means each row of the spec's test matrix can be expressed as a
deterministic unit test (`tests/test_policy.cpp`). It also means the same
`decide()` function will run unchanged inside the enforcement layer.

## Decision sequence (spec §7.4) — `core/policy.cpp`

| Step | Implementation |
| --- | --- |
| Filtering disabled | `Untouched / filtering-disabled` (emergency switch, §12.12) |
| 1–2 Outer VPN transport | If the destination is a trusted interface's tunnel endpoint and the flow is not inside the tunnel: `Allow / vpn-transport`. This check runs **before** attribution, so a VPN server whose name matches a rule still works. |
| 3–4 Attribution | `attribute()`: TLS SNI first (ignored when ECH is present), otherwise DNS chains for the address. The result is `NotConfigured` / `Configured` / `Ambiguous` / `Unknown`. |
| Not configured / unknown | `Untouched` |
| Ambiguous (shared IP) | `Untouched` and flagged `uncertain` by default. In strict mode (`ambiguous_domain=block`): `Block`. |
| 5–8 Route | `classify_egress()` on the interface the flow uses. Trusted VPN gives `Allow`. Direct, untrusted VPN or any other non-trusted interface gives `Block`. |
| 9 Route unknown | `Untouched` and flagged `uncertain` by default. In strict mode: `Block`. |
| VPN transition | A trusted interface while the network is settling gives `Block / trust-pending`. There is never an allow window (§6.4). |

### Why chains, not just names, in the DNS cache

`www.example.com → example.cdn.net → edge7.cdn.net = 203.0.113.7`

Each address stores the whole resolution chain, keyed by the name the
application asked for. A CNAME hop of a configured domain is therefore not an
"unrelated domain sharing the IP". Only a separate chain without a matching
name, such as `innocent.org → … = 203.0.113.7`, makes the address ambiguous.
That separation is what prevents collateral blocking (§7.2).

### Trust (spec §6.3)

An interface is trusted only if all of the following hold:

1. Its GUID is in the trust store, recorded with its description and ifType
   at the moment the user trusted it. If a different adapter appears behind
   the same GUID, it is not trusted. Renaming the adapter (its alias) does not
   affect trust.
2. It is operational (`IfOperStatusUp`).
3. The route for *this destination* selects it. This is evaluated per flow,
   so split tunnels work naturally.

`looks_like_vpn()` is a name heuristic used **only** for display labels. It
never grants trust.

### Connection status

`summarize_connection()` classifies the interfaces chosen by
`GetBestRoute2` for a public IPv4 and a public IPv6 probe address. No packets
are sent. The possible statuses are: Connecting, Trusted VPN active, Trusted
VPN (one family only), Trusted VPN (split tunnel), Direct, Untrusted VPN,
Route unknown and Offline.

### Public IP (spec §4)

Requests go to family-specific HTTPS endpoints (`api.ipify.org` /
`api6.ipify.org`, falling back to `ipv4.`/`ipv6.icanhazip.com`). After each
request, WinHTTP's `WINHTTP_OPTION_CONNECTION_INFO` reports the local address
of the connection it actually used. That address identifies the egress
interface, so each observation is labelled with its path (direct, trusted
VPN, and so on).

Only observations made over the direct path update the ISP identity, and
only those are compared with the ISP addresses stored on rules. A mismatch is
reported but never written back automatically (§4.4).

## Phase 2–3 plan (next steps)

* **Passive DNS:** use a WinDivert sniff handle on UDP/TCP port 53, or the
  ETW `Microsoft-Windows-DNS-Client` provider, as the input to
  `DnsAttributionCache::ingest()`. The ETW provider also sees answers
  returned from the local cache.
* **SNI:** parse the ClientHello from the first TCP payload with WinDivert
  in sniff mode, or with a stream-layer WFP callout if user-mode filtering
  proves insufficient.
* **Enforcement:** register WFP filters at `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6`.
  The candidate design uses dynamic per-address block filters that are
  limited by `FWPM_CONDITION_IP_LOCAL_INTERFACE` to every interface except
  the trusted one. Filters are recomputed from `decide()` whenever the DNS
  cache or the route table changes. Because filtering happens at
  connect-authorization time, the actual egress interface is known (§7.4 step
  5) and outer tunnel packets, which belong to the VPN client's own socket,
  are evaluated separately from the inner flows.
* **Measure before committing (§8.3):** run the `ipsb-netdiag watch` matrix
  against WireGuard, OpenVPN (TAP/DCO), IKEv2 and a split-tunnel corporate
  VPN.

## Zero passthrough

### The race and how it is closed

Passive DNS through ETW learns an address only *after* the app has received
it. CI measured this: with only ETW, 6–7 of 8 connections to never-seen
addresses got through.

`enforce` therefore adds a **synchronous DNS gate**:

1. NRPT rules, tagged `IpSafetyBelt`, send lookups for each configured
   namespace (`example.com`, plus `.example.com` when subdomains are included)
   to `127.0.0.1:53`. Other names are not affected.
2. The gate forwards the query unchanged to the upstream DNS servers of the
   interface carrying default traffic.
3. It ingests the answer, recomputes the plan and commits the WFP
   transaction.
4. Only then does it reply.

Because of this order, Windows' DNS client, and therefore the app, cannot get
the address before the block exists. In CI, 0 of 8 connections got through.

### Cutting open connections

ALE filters judge new connections. Existing connections are cut in two ways:

1. **WFP re-check:** replacing the filters (for example withdrawing a permit
   when the VPN goes down) makes Windows re-check existing flows. Flows that
   are now blocked are reset. This was measured with `--no-cut`.
2. **Explicit reset:** after every plan change and network event, IPv4 TCP
   connections to blocked addresses are reset with `SetTcpEntry(DELETE_TCB)`
   unless their local address belongs to an interface that is trusted and up
   *right now*.

The stabilizer only delays *new* permits, so a VPN that stays up through
unrelated network churn keeps its connections.

## Proxy mode (0.1.1)

A VPN client in proxy mode runs a local proxy, such as Xray on
`127.0.0.1:10809`, and sets the Windows system proxy to it. There is no
interface to trust.

- **Detection:** `core/proxy` parses the WinINet proxy syntax and the
  exception list. `win_proxy` reads the current user's settings, with
  `WinHttpGetIEProxyConfigForCurrentUser` first and the registry as a
  fallback. It then finds the program listening on the proxy port with
  `GetExtendedTcpTable` and `QueryFullProcessImageNameW`.
- **Trust:** bound to the listening program's full path. A port alone is not
  trusted, because any program could open it.
- **Enforcement needs no special case:**
  - An app's connection to the loopback proxy carries no destination, so it
    never matches a block filter.
  - The proxy program's onward connections are ordinary flows. Connections to
    its VPN server are not configured domains. A direct-routed connection to a
    configured domain is blocked on the ISP route.
- **What trust changes:** reporting only. `status`, `check` and `enforce` show
  the proxy state, and `public-ip` measures the exit address through the
  proxy, kept separate from the direct (ISP) identity.

## Service and UI (1.0)

```
 ipsb.exe --service (LocalSystem)          ipsb.exe --tray / --window (user)
 +---------------------------------+       +-------------------------------+
 | app::run_enforcement()          |       | tray icon + notifications     |
 |  WFP, DNS gate, ETW, cutting    |       | window: Status/Domains/       |
 |  reloads state.txt by mtime     |       |         Network/Activity      |
 +---------------------------------+       +-------------------------------+
        | writes                    reads |        | writes (elevated only)
        v                                 v        v
   %ProgramData%\IpSafetyBelt\  status.txt  events.log  state.txt
   ACL: SYSTEM + Administrators full control, Users read
```

- **One engine:** `src/app` holds the engine shared by the service and
  `ipsb-netdiag enforce`. Both run the same code.
- **Settings are protected by the folder's permissions,** so no service
  endpoint is needed. A non-elevated window is read-only. Editing reopens it
  elevated through UAC. The service notices the file change and reloads it.
- **Status:** the service publishes `status.txt` after every cycle. The UI
  treats a status older than 15 s, or a stopped service, as "not protected".
- **Failures:** recovery actions restart the service 2 s, 5 s and then every
  30 s after a crash or a failed start, including non-crash failures. WFP
  filters are dynamic, bound to the service process, and never outlive it.
  NRPT rules are removed when the service stops. If the process is killed
  they remain until it restarts and replaces them.
- **Proxy mode under SYSTEM:** the proxy settings are read from the console
  user's registry hive. The service finds that user with
  `WTSQueryUserToken`.

## Persistence

`core/state_store` writes a line-based text file. It is replaced atomically
and protected by the data folder's permissions: only SYSTEM and
Administrators can write it. It is still a text file rather than SQLite,
because a few dozen rules don't need a database, and the file is easy to
inspect and back up.
