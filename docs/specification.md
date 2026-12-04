# Technical Specification: Selective Domain Blocking with Trusted VPN Bypass

## 1. Project overview

Build a Windows desktop application that allows a user to block access
to specified internet domains whenever the computer uses its normal,
direct ISP connection.

When the user connects through a VPN interface they have explicitly
marked as trusted, those configured domains become accessible. When that
trusted VPN disconnects, the domains are blocked again over the direct
connection.

The application must affect only configured domains. All other internet
traffic should continue working normally.

**Core principle:** The application decides whether to allow or block
traffic based on the actual network route and interface used by the
traffic---not simply whether a VPN application is running or what public
IP address is displayed.

## 2. Main objectives

The application must:

1.  Automatically detect and display the computer's current public IPv4
    and IPv6 addresses.
2.  Allow the user to add domains to a blocklist.
3.  Allow the user to associate a domain rule with the currently
    detected public ISP IP using a **Use current public IP** action.
4.  Block configured domains when traffic uses the direct ISP
    connection.
5.  Allow configured domains when traffic actually travels through a VPN
    interface explicitly marked as trusted.
6.  Block configured domains when traffic uses an untrusted VPN or
    another non-trusted route.
7.  Automatically change its filtering behavior when network routes
    change.
8.  Leave all domains without configured rules unaffected.

## 3. Expected behavior

### 3.1 Traffic decision table

  -----------------------------------------------------------------------
  Destination             Actual network route    Result
  ----------------------- ----------------------- -----------------------
  Configured domain       Direct ISP connection   **Block**

  Configured domain       Trusted VPN interface   **Allow**

  Configured domain       Untrusted VPN interface **Block**

  Configured domain       Unknown or ambiguous    **Log and leave
                          route                   untouched by default**

  Unconfigured domain     Any route               **Allow**
  -----------------------------------------------------------------------

The application must not block unrelated websites simply because they
share an IP address with a configured domain.

### 3.2 Example workflow

1.  The user starts the application.
2.  The application detects and displays the current public IP address.
3.  The user adds a domain, such as `example.com`.
4.  The user selects **Use current public IP**.
5.  The user enables the rule.
6.  While connected directly through their ISP, access to `example.com`
    is blocked.
7.  The user connects to a VPN interface marked as trusted.
8.  Once traffic to `example.com` actually routes through that trusted
    interface, access is allowed.
9.  The user disconnects the VPN.
10. The application detects the route change and blocks access to
    `example.com` over the direct connection again.

This behavior should happen automatically, without requiring the user to
restart the application or manually toggle the rule.

## 4. Public IP detection and monitoring

### 4.1 Automatic detection

The application must retrieve the computer's public IP addresses using
HTTPS requests to external IP-check services.

Possible services include:

-   `https://api.ipify.org`
-   `https://ifconfig.me`

The application should support IPv4 and IPv6 independently.

### 4.2 Dashboard display

The dashboard should display:

-   Current public IPv4 address.
-   Current public IPv6 address, if available.
-   Current connection classification.
-   Currently active network interface.
-   Whether a trusted VPN is active.
-   Last successful public IP check.

### 4.3 Refresh behavior

Public IP detection should run:

-   On application startup.
-   Automatically every 60 seconds.
-   When the user presses **Refresh**.
-   After significant network changes, where appropriate.

The application should maintain a history of detected IP changes and
notify the user when the public IP changes.

### 4.4 Public IP and rule association

When a user creates a rule using **Use current public IP**, the
application stores the detected public IP as the normal ISP connection
identity associated with that rule.

If the ISP public IP changes:

-   Notify the user.
-   Display the old and new addresses.
-   Offer an option to update the rule.
-   Do not silently change the stored address.

**Important technical distinction:** The public IP is not normally
visible in the computer's outbound packet headers. A router usually
performs NAT, and a VPN may replace the public egress address.
Therefore, the stored public IP is used as connection identity and
verification information. Actual filtering decisions must primarily use
the route and network interface selected for the traffic.

If the application cannot reliably establish the direct ISP path, it
must report that uncertainty rather than assume the public IP proves
which route a packet used.

## 5. Domain rule management

### 5.1 Adding rules

The user must be able to:

-   Enter a domain.
-   Detect and display the current public IP.
-   Associate the rule with that IP using **Use current public IP**.
-   Enable or disable the rule.
-   Edit the domain.
-   Update the associated IP.
-   Delete the rule.

### 5.2 Rule properties

Each rule should store:

  -----------------------------------------------------------------------
  Property                            Description
  ----------------------------------- -----------------------------------
  Domain                              Domain to control

  ISP public IP                       Public IP recorded when the rule
                                      was created or last updated

  Enabled                             Whether the rule is active

  Created                             Creation timestamp

  Updated                             Last modification timestamp

  Status                              Current rule state
  -----------------------------------------------------------------------

Domain matching should support the intended domain and its subdomains,
with clear controls for exact-domain versus include-subdomains behavior.

For example, a rule for `example.com` could optionally cover:

-   `example.com`
-   `www.example.com`
-   `api.example.com`
-   `subdomain.example.com`

The user should be able to understand exactly which names a rule covers.

## 6. Trusted VPN management

### 6.1 Trusted interface selection

The application must allow the user to explicitly designate VPN network
interfaces as trusted.

The application must not automatically trust every VPN or virtual
network adapter.

### 6.2 Interface identification

A trusted VPN should be identified using more than its display name.

Where available, store and check:

-   Windows network interface GUID.
-   Interface index.
-   Adapter identity and description.
-   Interface operational state.
-   VPN-specific configuration or endpoint information, where available.

The interface GUID and other stable identifiers should be preferred over
a display name, because adapter names can change.

### 6.3 Trust verification

A VPN must not be considered trusted merely because:

-   A VPN application is running.
-   A VPN process exists.
-   A virtual adapter is installed.
-   An adapter name contains words such as "VPN" or "Tunnel".

The application should consider a VPN trusted only when:

1.  Its interface matches a user-configured trusted interface.
2.  The interface is operational.
3.  The route for the relevant destination actually selects that
    interface.

For split-tunnel VPNs, the decision must be made per destination/flow.
If a configured domain's traffic bypasses the VPN and uses the direct
ISP route, it must remain blocked.

### 6.4 VPN connection transitions

The application must monitor interface and route changes.

-   Do not grant trusted status until the VPN interface is operational
    and the route to the destination selects it.
-   Revoke trusted status promptly when the interface or route becomes
    unavailable.
-   Re-evaluate active rules when routes change.
-   Avoid a temporary allow window during connection or disconnection
    transitions.

The application should expose a clear status such as **Connecting**,
**Trusted VPN active**, **Direct connection**, **Untrusted VPN**, or
**Route unknown**.

## 7. Domain identification and traffic filtering

### 7.1 Domain-to-traffic correlation

IP packets do not contain the domain name requested by an application.
The application therefore needs a reliable way to associate network
connections with configured domain rules.

Potential information sources include:

-   DNS query and response monitoring.
-   DNS cache information and record lifetimes.
-   TLS Server Name Indication (SNI), when visible.
-   Windows Filtering Platform (WFP) connection metadata.
-   Flow and socket metadata.

DNS monitoring should account for:

-   A and AAAA records.
-   CNAME chains.
-   DNS record TTLs and expiration.
-   IPv4 and IPv6 connections.
-   Multiple domains resolving to the same IP address.
-   DNS cache reuse.
-   Applications using DNS-over-HTTPS (DoH) or DNS-over-TLS (DoT).

### 7.2 Avoiding collateral blocking

A domain can share an IP address with unrelated domains, especially when
hosted on a CDN or shared hosting platform.

The application must not assume that every connection to an IP address
belongs to the configured domain.

If domain ownership of a connection is ambiguous, the default behavior
should be to leave the connection untouched and write an explanatory log
entry. A future stricter mode may be considered, but it must clearly
explain the risk of blocking unrelated traffic.

### 7.3 Encrypted DNS and encrypted hostnames

DoH and DoT can prevent the application from observing ordinary DNS
queries. Encrypted Client Hello (ECH) can also hide hostname information
that might otherwise be visible in TLS metadata.

The application must not claim perfect domain identification in these
cases. It should report when domain attribution is unavailable or
uncertain.

The application should not decrypt TLS traffic or install a
man-in-the-middle certificate as part of this design.

Direct-IP connections, cached DNS answers, and applications that use
their own encrypted resolver may also limit domain identification. These
cases should be documented and tested.

### 7.4 Filtering decision sequence

For each outbound application flow or packet:

1.  Identify whether the traffic is application traffic or outer VPN
    tunnel transport.
2.  Allow outer VPN transport so the VPN tunnel can operate.
3.  Determine whether the destination can be associated with a
    configured domain.
4.  If it is not a configured domain, leave it untouched.
5.  Determine the actual egress interface and route for the flow.
6.  If the route is a user-configured trusted VPN interface, allow the
    traffic.
7.  If the route is the direct ISP interface, block the traffic.
8.  If the route is an untrusted VPN or other non-trusted interface,
    block the traffic.
9.  If the domain or route cannot be determined confidently, follow the
    configured uncertainty policy; default to logging and leaving the
    traffic untouched.

The implementation must distinguish the inner application traffic
carried through a VPN from the outer encrypted packets that transport
the VPN tunnel.

## 8. Filtering technology and implementation approach

### 8.1 Preferred evaluation: Windows Filtering Platform

Windows Filtering Platform (WFP) should be evaluated as the primary
enforcement technology because it provides Windows-native filtering
layers and connection metadata that may help identify applications,
flows, and network paths.

The implementation should investigate whether the required domain and
route policy can be implemented using built-in WFP filtering layers. A
custom callout driver should only be introduced if the required behavior
cannot be achieved reliably with supported user-mode mechanisms.

### 8.2 WinDivert as a prototype option

WinDivert may be evaluated for an early prototype because it can
capture, inspect, block, and reinject packets.

However, WinDivert packet capture alone does not provide reliable domain
identity. Domain correlation and route classification must be
implemented separately.

Relevant considerations:

-   NETWORK-layer packet handling can block or reinject packets.
-   FLOW events can provide process association but are not a
    packet-blocking mechanism.
-   SOCKET events can provide process and socket information but have
    different enforcement capabilities.
-   Flow-to-packet correlation must account for timing races, UDP, and
    process ID reuse.

Do not assume that WinDivert by itself solves domain filtering or
application attribution.

### 8.3 Technology decision

Before committing to the production architecture, build a small proof of
concept that tests:

-   Domain identification for normal DNS and HTTPS traffic.
-   IPv4 and IPv6 behavior.
-   Trusted VPN route detection.
-   Split-tunnel route behavior.
-   Prompt blocking after VPN disconnection.
-   No collateral blocking of domains sharing an IP address.
-   Compatibility with common Windows networking and VPN configurations.

Choose WFP, WinDivert, or a combination based on measured reliability
and maintainability.

## 9. System architecture

A proposed initial architecture is:

  -----------------------------------------------------------------------
  Component                           Responsibility
  ----------------------------------- -----------------------------------
  Windows service                     Runs enforcement and monitoring in
                                      the background

  Network/interface monitor           Detects interface and route changes

  Trusted VPN manager                 Stores trusted interfaces and
                                      verifies their state

  Public IP monitor                   Retrieves and tracks public
                                      IPv4/IPv6 addresses

  DNS/domain monitor                  Observes DNS information and
                                      maintains domain mappings

  Flow tracker                        Associates connections with process
                                      and network metadata where
                                      available

  Packet/filtering engine             Enforces allow/block decisions

  Policy engine                       Applies rules and route trust
                                      decisions

  SQLite database                     Stores rules, interfaces, settings,
                                      and event history

  Desktop UI                          Displays status and lets the user
                                      manage rules
  -----------------------------------------------------------------------

### 9.1 Suggested technologies

-   **Operating system:** Windows 10/11.
-   **Background service:** C++20 Windows service.
-   **Desktop UI:** C# with WinUI 3.
-   **Database:** SQLite.
-   **Enforcement:** WFP preferred for evaluation; WinDivert may be used
    for a prototype.
-   **Public IP detection:** HTTPS requests to external IP-check
    endpoints.

The final technology choices should be confirmed after the
proof-of-concept phase.

## 10. User interface requirements

### 10.1 Dashboard

The dashboard should display:

-   Public IPv4 and IPv6 addresses.
-   Public IP refresh control.
-   Current connection classification.
-   Active network interface.
-   Trusted VPN status.
-   Number of enabled domain rules.
-   Recent rule and network events.

### 10.2 Domain rules screen

The screen should provide:

-   Domain input field.
-   **Use current public IP** button.
-   Stored ISP public IP display.
-   Enable/disable control.
-   Subdomain matching option.
-   Edit and delete actions.
-   Current rule status.

### 10.3 Trusted VPN screen

The screen should provide:

-   List of detected network adapters.
-   Adapter name and description.
-   Interface GUID or other stable identifier.
-   Current operational status.
-   A control to mark an interface trusted or untrusted.
-   Clear indication of which interface is currently carrying relevant
    traffic.

### 10.4 Event log

The application should record useful events, including:

-   Public IP detected or changed.
-   Network interface connected or disconnected.
-   VPN interface recognized or rejected.
-   Route changed.
-   Domain rule enabled or disabled.
-   Connection blocked or allowed.
-   Domain attribution or route uncertainty.

Logs should avoid storing unnecessary sensitive browsing information.
The user should be able to clear the log.

## 11. Data storage

SQLite should store at least the following:

### DomainRules

-   Rule ID.
-   Domain.
-   Include-subdomains setting.
-   Associated ISP public IPv4, if available.
-   Associated ISP public IPv6, if available.
-   Enabled state.
-   Creation timestamp.
-   Last updated timestamp.

### TrustedInterfaces

-   Interface GUID.
-   Interface index (as a runtime reference, not the only identity).
-   Adapter name and description.
-   Optional VPN endpoint or configuration fingerprint.
-   Trusted state.
-   Creation and update timestamps.

### PublicIPHistory

-   Address.
-   Address family (IPv4 or IPv6).
-   Detection timestamp.
-   Interface/path classification, if known.
-   Detection result and source.

### EventLog

-   Event ID.
-   Timestamp.
-   Event category.
-   Relevant rule or interface ID.
-   Action taken.
-   Reason or diagnostic details.

## 12. Reliability and safety requirements

1.  The service should start and stop cleanly.
2.  The UI should be able to communicate with the service securely.
3.  Filtering should continue if the UI is closed.
4.  A UI crash must not silently disable the configured policy.
5.  Network changes must trigger route and policy reevaluation.
6.  IPv4 and IPv6 must be handled consistently.
7.  The application must not block unrelated domains by default.
8.  The application must not trust unknown VPN interfaces.
9.  The application must not interfere with outer VPN tunnel transport.
10. Uncertain domain or route classification must be visible in logs and
    status.
11. The application should recover safely after service or system
    restart.
12. The user must have a clear way to disable all filtering and recover
    normal connectivity.

A configurable strict mode may be considered later. It must not be
enabled by default because blocking ambiguous shared-IP traffic can
break unrelated services.

## 13. Security and permissions

-   The enforcement service will require appropriate Windows privileges.
-   The desktop UI should use a restricted privilege level wherever
    possible.
-   Communication between the UI and service should be authenticated and
    access-controlled.
-   Rule and trusted-interface changes should be validated by the
    service.
-   Database contents should be protected against unauthorized
    modification.
-   The application should not collect or transmit browsing history to
    an external server.
-   Public IP checks should use HTTPS and should not include unrelated
    browsing data.

## 14. Testing requirements

### 14.1 Core functional tests

  -----------------------------------------------------------------------
  Test                                Expected result
  ----------------------------------- -----------------------------------
  Configured domain over direct ISP   Blocked

  Configured domain over trusted VPN  Allowed

  Configured domain over untrusted    Blocked
  VPN                                 

  Unconfigured domain over direct ISP Unaffected

  Unconfigured domain over trusted    Unaffected
  VPN                                 

  Trusted VPN disconnects             Configured domain becomes blocked
                                      over direct route

  Trusted VPN connects                Configured domain becomes allowed
                                      once its route uses the trusted
                                      interface

  ISP public IP changes               User is notified; stored rule IP is
                                      not silently changed

  Rule disabled                       Domain is no longer filtered by
                                      that rule
  -----------------------------------------------------------------------

### 14.2 Network edge cases

Test at minimum:

-   IPv4-only connection.
-   IPv6-only connection.
-   Dual-stack connection.
-   VPN with full-tunnel routing.
-   VPN with split-tunnel routing.
-   Two VPN interfaces, only one trusted.
-   VPN connection and disconnection transitions.
-   Wi-Fi to Ethernet changes.
-   Network adapter reconnects.
-   DHCP address changes.
-   Public IP changes.
-   DNS cache reuse.
-   DNS A, AAAA, and CNAME records.
-   DoH and DoT.
-   CDN/shared IP hosting.
-   Direct-IP access.
-   Multiple applications accessing the same domain.
-   VPN kill-switch behavior.

### 14.3 Acceptance criteria

The first production-ready release should not be considered complete
until:

-   Configured domains are blocked on the direct ISP route.
-   Configured domains are allowed only when their traffic uses an
    explicitly trusted VPN interface.
-   Untrusted VPN routes do not bypass the rule.
-   Unconfigured domains remain unaffected.
-   VPN tunnel transport remains operational.
-   Route changes are detected and applied promptly.
-   IPv4 and IPv6 behavior is tested.
-   Ambiguous domain attribution does not cause silent collateral
    blocking.
-   The UI accurately communicates public IP and VPN status.
-   The user can disable filtering and restore normal connectivity.

## 15. Development phases

### Phase 1 --- Network discovery prototype

-   Enumerate Windows network interfaces.
-   Detect route changes.
-   Retrieve public IPv4 and IPv6 addresses.
-   Identify direct and VPN routes.
-   Allow manual trusted-interface selection.

### Phase 2 --- Domain identification prototype

-   Monitor DNS requests and responses.
-   Maintain domain-to-address mappings with TTL handling.
-   Test HTTPS hostname visibility where available.
-   Evaluate encrypted DNS and shared-IP limitations.

### Phase 3 --- Enforcement prototype

-   Evaluate WFP and WinDivert against the requirements.
-   Implement domain rule matching.
-   Implement route-aware allow/block decisions.
-   Ensure VPN outer transport is not blocked.
-   Test split-tunnel behavior and transitions.

### Phase 4 --- Windows service and database

-   Implement the background service.
-   Add SQLite persistence.
-   Add logging and recovery behavior.
-   Add secure UI-to-service communication.

### Phase 5 --- Desktop interface

-   Build the dashboard.
-   Add domain rule management.
-   Add trusted VPN management.
-   Add public IP history and notifications.
-   Add event logs and emergency disable control.

### Phase 6 --- Integration and release testing

-   Run the full test matrix.
-   Test common VPN clients and Windows network configurations.
-   Measure performance and resource usage.
-   Validate install, upgrade, uninstall, and recovery behavior.

## 16. Scope decisions and non-goals

The initial release is intended to provide **system-wide domain rules**:
a configured domain is filtered regardless of which application accesses
it.

Per-application rules are not required for the initial version. They may
be added later if needed.

The initial release will not:

-   Decrypt HTTPS traffic.
-   Install a TLS interception certificate.
-   Treat every VPN as trusted automatically.
-   Block all traffic whenever any VPN is disconnected.
-   Change the user's ISP public IP.
-   Guarantee domain identification when hostname information is
    unavailable or encrypted.
-   Block unrelated websites merely because they share an IP address
    with a configured domain.

## 17. Key implementation caveat

Reliable domain-level blocking on Windows is more complex than blocking
a fixed IP address. DNS caching, encrypted DNS, shared CDN addresses,
ECH, and direct-IP connections can prevent a packet filter from knowing
with certainty which domain a connection targets.

The implementation must therefore be validated experimentally before
promising complete domain coverage. The preferred design is route-aware
enforcement with conservative domain attribution, explicit
trusted-interface selection, and transparent reporting when the
application cannot make a confident decision.


## 18. Automatic startup and background operation

The application must be able to start automatically when Windows boots.

Requirements:

1. **Start with Windows:** The user can enable or disable automatic startup in the application settings.
2. **Background service:** The network filtering service should start automatically during Windows startup, preferably before the user logs in.
3. **Early policy enforcement:** Enabled domain rules should be restored and enforced as soon as the service initializes.
4. **No UI required:** Filtering must continue when the desktop application is closed or the user has not opened it.
5. **Desktop startup:** Optionally launch the desktop interface when the user logs in.
6. **Startup status:** Display whether automatic startup is enabled and whether the background service is running.
7. **Recovery:** If the service unexpectedly stops, Windows should attempt to restart it according to a configured recovery policy.
8. **Safe initialization:** If network interfaces or routes are not yet available during startup, the service should monitor for them and apply the correct rules as soon as they become available.

The Windows background service and desktop interface must have separate startup behavior. The service should start automatically for protection; launching the visible interface should be optional.

## 19. System tray integration

The desktop application must provide a Windows notification-area (system tray) icon.

Requirements:

1. **Persistent tray presence:** Once the user has launched the desktop application, it should be able to remain available in the system tray when its main window is closed.
2. **Minimize to tray:** Provide an option to minimize the application to the tray instead of exiting.
3. **Close behavior:** Provide a configurable behavior for the window's Close button: minimize to tray or exit the UI. Closing the UI must not stop the background filtering service.
4. **Tray context menu:** Right-clicking the tray icon should provide actions such as:
   - Open dashboard.
   - Show current connection and trusted VPN status.
   - Enable or disable filtering, subject to confirmation where appropriate.
   - Refresh public IP information.
   - Open settings.
   - Exit the desktop interface.
5. **Status indication:** The tray icon and its tooltip should communicate the current protection state, for example:
   - Protection active — direct connection.
   - Trusted VPN active — configured domains allowed through the trusted VPN.
   - Service starting.
   - Attention required or route status unknown.
   - Service unavailable.
6. **Notifications:** Use Windows notifications for important events, such as a public IP change, trusted VPN connection/disconnection, service failure, or a rule state change. Notifications should be configurable.
7. **No false protection status:** The tray must not show protection as active unless the background service confirms that it is running and has loaded the enabled rules.
8. **Independent service lifecycle:** Exiting the tray application must not stop or uninstall the Windows service. The service continues enforcing policy until the user explicitly disables filtering or stops the service through an authorized control.

The tray icon is a status and control surface; it is not responsible for enforcing network rules. Enforcement remains the responsibility of the Windows background service.
