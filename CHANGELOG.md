# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [4.3.0] - Cygnus - 2026-12-31

A release that brings the country-aware Find Best SNIs workflow with its reference catalog and scan evidence, makes the admin VPN page and per-host server statistics much lighter under concurrent viewers, and retires the AmneziaDNS experiment.

### Added
- Find Best SNIs across countries: import CrUX country lists into a searchable SNI reference catalog, run automatic batches from the server page, measure connectivity from the deployment host, classify target compatibility against supported Xray profiles, preflight the deployment host, and show scan evidence with an explicit target choice in a compact result panel (#1040, #1041, #1043, #1114, #1120, #1137, #1141, #1156, #1161).
- Server configuration refuses telemt settings the service cannot apply (#1095).
- The VPN Overview reports Transferred where it previously showed Dataplane drops (#1140).

### Changed
- Server operations on AmneziaWG, NaiveProxy and Xray targets serialize through a kernel file lock (`flock`) on the target host, so an operation stopped by a crash or a dropped connection no longer leaves that target locked. Target hosts need util-linux's `flock`, which mainstream Linux distributions already provide (#222).
- Upgrading requires a quiet handover: let remote operations started by an older panel finish before starting this version. While a gate directory left by an interrupted older operation cannot be proven idle, the panel refuses the operation and names this requirement in the error instead of running alongside work it cannot account for (#222).
- Asset cache keys are derived from the asset bytes instead of the release version, so changed scripts and styles refresh without a manual version bump (#1044).
- Every SFTP operation opens its own SSH channel, and an unread remote outcome is reported as unknown rather than as a failure (#1079, #1094, #1104).
- Dependencies updated: Alpine 3.25 base image, Go 1.26.12, amneziawg-go v3.1.20261221, sing-box 1.14.11 and related modules (#1058, #1063, #1067, #1158, #1188).
- CI runs the repository's Python baseline gates (Black, Flake8, mypy) and their wiring checks on every change (#1176, #1181).

### Performance
- Concurrent administrators share one VPN status and sessions sample per 2-second window: snapshot builds and database enrichment no longer grow with viewer count, and status p95 fell by 20 to 58 percent in same-day matched runs (#1165).
- Per-host SSH statistics are coalesced into one SSH command per host and refresh window: with 32 concurrent viewers this takes SSH commands from 32 to 1 per host and p95 from 628 ms to 20 ms (#1164).
- The admin user list is paginated in SQLite (#1162).

### Fixed
- The managed helper Xray companion inbound moved out of the ephemeral port range: it now uses 24443 instead of 54321; an existing primary already on 24443 keeps it and moves the companion to 24444 (#1183).
- Oversized backend TCP returns are segmented to the portal MTU, and portal-side MTU refusals are counted as oversized returns (#1179).
- The server check reports protocol absence rather than unknown when Docker is not installed (#1174).
- In VPN Active problems, Show details opens and focuses the matching detail section for global conditions, including sessions whose inventory loads after the click (#1167).
- AmneziaWG reports success only after the fresh setup is verified, converges peer state and re-applies the live interface before returning, and reports a refused remote change as 409 (#1048, #1050, #1069).
- Remote lock acquisition for AmneziaWG work is fenced with a kernel flock, and protected remote work is refused when the lock cannot be established (#1031, #1051).
- Backup export and restore keep a share link's protection (#1029).
- VPN: pending failover debt is cleared when the service stops, the idle reaper owns teardown of an already-evicted session, and queued plaintext stays bound to the ownership incarnation that accepted it (#1025, #1026, #1052).
- Country data for AS35661 45.157.116.0/22 is split between DE Frankfurt and NL Amsterdam (#1152).
- MTProxyL falls back to curl when wget is absent (#1098); telemt settings are read byte-for-byte (#1089); REALITY templates are admitted only when fresh or managed (#1110).
- A lock gate directory left by an interrupted older operation is reclaimed once it is provably idle (#222).
- Security scanner findings addressed and gosec pinned (#1145, #1148).

### Removed
- AmneziaDNS is no longer installed, configured, toggled or uninstalled by the panel: its protocol entry, remote manager, server-page card, Services tab and install/config routes are gone, and an AmneziaWG install neither creates nor joins `amnezia-dns-net` (#1045). Nothing removes an existing DNS install any more, including the administrator's server clear, which no longer stops that container or deletes its network. The panel also keeps no DNS-specific compatibility path: a stored DNS protocol entry or connection is still stored, but nothing labels it, reads its status or offers help removing it.

## [4.2.0] - Rigel - 2026-11-30

A release that makes an operator's statement about a legacy order count as evidence, removes finished deployments from the section that manages live servers, and settles several places where the panel named a number without saying what it counted.

### Added
- An administrator can declare which provider account owns a legacy order, choosing the offered orders individually, so a successful inventory read that omits one can retire it. The statement is kept as durable history naming who made it; withdrawal stops future omissions without undoing a retirement already recorded (#1015).
- The Settings and VPN section rails sit in normal page flow with no filled band behind them, and mark the current section by weight and underline instead of a block. The rail no longer sticks to the top (#1018).

### Changed
- The connection diagnostics badge names its subject, so a session count can no longer be read as a problem count, and the route disclosure names whether it is counting problem routes or all routes (#1016).
- In-page navigation scrolls to its section without painting a focus ring on the heading, while keyboard focus still moves there (#1017).

### Fixed
- The Servers section no longer lists deployments whose order has ended. They remain in the deployment history with their DELETED state, and nothing that can carry traffic is hidden (#1014).
- An order recorded as ended is preserved as the authoritative record, and an older observation can no longer overwrite it.
- A keyboard return to the section rail lands clear of the mobile header instead of hiding the focused link behind it.

## [4.1.0] - Vega - 2026-11-29

A release that puts the VPN subject back on one page, brings every server and deployment into one Servers section, and makes the retirement of a finished hosting order a decision the whole panel obeys.

### Added
- One Servers section: registered servers, deployments awaiting setup, terminal deployments and the hosting controls share a single grid, and the Settings hosting card is gone with its copy removed from all five locales (#1005).
- Orders the provider no longer lists stop being polled and stop offering setup, recorded only from a successful inventory read attributed to the account that bought them.
- A cancelled order, or any order that ended without a panel server, shows as DELETED with no action, is excluded from awaiting-setup counts and is never polled.
- The VPN page is one page again: four signals and the health headline above the fold, Backends below, Diagnostics behind a disclosure, and the retired routes redirect into it (#1006).
- A browser coverage gate: a pull request that changes a page must run a suite covering that page, with shared modules mapped to every surface that consumes them (#1010).

### Changed
- Retirement now stops setup work wherever it can still commit, and one predicate is shared by the polling loop, the status readout and the store, so no later observation can overwrite a recorded ending.
- The race shard has its own budget, and the production password hash factor is pinned by a test rather than left implicit.

### Fixed
- The diagnostics browser test drives the lazy chart module after opening its section, so the lifecycle job stops failing on a page the test never opened (#1009).

### Removed
- The Settings > Gigahost Cloud Hosting card, with its controls moved into the Servers section.
- The separate VPN Overview, Backends and Diagnostics pages, replaced by the single VPN page.

## [4.0.0] - Sirius - 2026-11-27

A release that gives routing and VPN health their own pages, stops the panel offering a server the provider no longer lists, and retires the last legacy API routes.

### Added
- Policy routing renders on its own Routing page, carrying the four readouts, the controls that change them and the per-client diagnosis (#990).
- Each policy readout answers one question and shows one state, replacing five dense blocks and the traffic counters they carried (#985).
- The VPN page is split into Overview, Backends and Diagnostics, each with its own sidebar entry and loading only its own controllers and data (#988).
- A server whose provider order is absent from a successful inventory read shows as DELETED in recent deployments, keeps its order identity, offers no retry, setup, resume or approval action, and returns to ordinary treatment if the provider lists it again (#986).

### Changed
- Pinned versions come from one shared definition: the scheduled upstream monitor, the DEV image parity check and the runtime module version all read it rather than scraping files, and a pin the monitor cannot see now fails instead of defaulting silently (#271).
- The server page protocol tabs wrap at phone widths instead of scrolling the document sideways (#975).
- Minor and patch dependency updates across the Go module set (#994).

### Removed
- The legacy route aliases `/api/my/connections/*` and the root server-management routes (`POST /add`, `POST /confirm-fingerprint`, `POST/GET /{server_id}/*`); the canonical `/api/connections/*` and `/api/servers/*` routes remain (#261).
- Four diagnosis reason tokens that no production path assigned, the labels two of them would have rendered, and the orphaned `policy_client_reason_*` label family (#982).

### Fixed
- AmneziaWG IP allocations are keyed by one explicit identity, so a re-keyed or re-added client is not handed an address another client holds (#177).
- A server recorded as provider-absent is no longer probed or offered, and an inventory read that failed or omitted the order changes nothing (#986).
- The VPN update handler propagates a database read or write error instead of saving an unmerged configuration when the configuration read fails (#367).
- The policy hints describe the address-based routing model the panel implements instead of the retired DNS observation (#983).

## [3.0.0] - Andromeda - 2026-11-24

A release that moves policy routing onto the destination address itself, retires the DNS-driven surfaces it replaces, and rebuilds the portal around the operator's first question.

### Added
- Destination-address policy routing: each flow is classified by its IPv4 destination against a committed Russian allocation inventory and the CDN exclusion set the build ships, with the router's precedence and refusal guards stated on the page (#923, #926, #927, #932, #939, #941, #943).
- Live flows table with four readable columns and per-flow decision evidence next to the inventory override (#932, #941).
- Problem-first VPN health: the summary names the active problem, and the full technical cards stay available behind advanced diagnostics (#955).
- Per-session transferred traffic in the VPN sessions table, summed from the forwarder counters in readable units, with an explicit not-measured state (#976, #978).
- One page heading per portal page and one two-step control scale, measured across 1144 controls (#967, #968).
- Settings rebuilt into four labelled groups with in-page navigation, per-card saving, an unsaved badge and a result region in each card (#884, #887, #969).
- Gigahost deployments shown with their real provider state, and listed in Servers from the moment the order exists (#970, #974).

### Changed
- Paid VPS orders require a confirmation that names plan, region, datacenter, image and price. Cancelling sends nothing, and a second press cannot place a second order (#972, #973).
- A deployment is identified by its provider server id; the address is only a fallback for a ledger row that never recorded one (#974).
- The Settings navigation takes the sidebar's selected treatment instead of borrowing the button surface, and the two policy lists are named for the routing they force (#969).
- Hint text, notification feedback and badge states meet 4.5:1 in both themes, with hints keeping their own tone below field labels (#977, #980).
- The routing contract is documented as the destination classifier implements it, replacing the DNS-policy prose (#961).

### Removed
- The encrypted upstream resolver editor and its DNS-over-HTTPS and DNS-over-TLS upstreams, which the address-based classifier replaces (#954).
- DNS-based routing evidence and the surfaces built on it: the DNS history store, the route cache and its diagnosis table, the per-client DNS diagnosis panel and the DNS evidence producer (#945, #948, #949, #951).
- Steering of generated client profiles at the panel DNS resolver (#942).
- The external list source for policy routing; only IPv4 PROXY exceptions remain operator-editable (#917).

### Fixed
- A stale upstream handshake is no longer reported as a fault, while genuine routing, queue and write failures still are (#964).
- Naive backends wait for daemon recovery instead of accepting a port that answers (#937).
- Mixed IPv4 inventory overrides are refused, and the copy states the rule the router applies (#936).
- Protocol container logs stay readable, size-capped and complete (#930).
- The share page is judged by navigation status rather than token text in the end-to-end suite (#921).

Upgrading from 2.6.x: a configured encrypted upstream resolver is gone, and routing decisions now come from the destination address rather than DNS evidence. Review the two policy lists in Settings after upgrading.

## [2.6.0] - Meridian - 2026-11-19

A release centred on the Settings experience, together with policy routing gains, a credential-free backup export, and lower-level VPN and test-infrastructure fixes.

### Added
- Multi-protocol backends: Xray and NaiveProxy remote protocol managers with a REALITY SNI scanner and portal UI, a generalized backend tunnel schema, Naive installation from a pinned prebuilt Caddy image, and a pure-Go NaiveProxy HTTP/2 and HTTP/3 client dialer with a CONNECT prober.
- Gigahost hosting inside the panel: datacenter placement chosen on the Settings page, durable VPS setup with an automatic policy that is off by default and enforced at every effect boundary, host identity pinned on first contact, hourly orders pinned to a documented datacenter, and interactive order status refreshing every 30 seconds.
- Client routing diagnostics: recorded terminal DNS query events, retained per-client route state, correlated flow decisions, attempted DNS names on uncorrelated flows, and a per-client diagnosis answer that states its own evidence gap (#862).
- Forwarder visibility: PROXY return-direction observation, per-flow decision and dispatch evidence, oversized-return attribution to the direct or backend producer, and bounded per-client pre-flow refusals.
- Encrypted upstream resolver editor in Settings, with DNS-over-HTTPS and DNS-over-TLS upstreams carried through policy (#862).
- Ingress dispatch to proxy or direct WAN, with admission onto canary-proven backends.
- Per-card Settings saving: every card commits its own fields from a control inside it, shows an unsaved-changes badge and reports success or failure within that card, replacing the single page-level button (#884, #888).
- Rebuilt Settings layout: two equal columns above 1024 px and one below, one heading outline, one two-step button scale, and no inline layout styles left in any settings template (#884, #887).
- Upstream policy aggregation with a never-proxy guard and operator-managed local entries, VK domains treated as direct, and editable exclusion lists (#883, #892, #894).
- Durable Gotify delivery with authoritative notification producers (#785).

### Changed
- DNS and forwarding behaviour was tightened across the range: replies for expired direct-flow incarnations are refused, oversized direct TCP returns are normalized to the client MTU, mixed DNS admission is repaired with panel overload reported, and policy attribution identity survives a restart.
- The Settings page and the settings API are now Admin-only. The Support role keeps ordinary backup downloads and still receives no administrator-only policy records (#893, #909).
- Settings saves write only the sections a request carries. An omitted section is left as stored instead of being reset, and credential material that cannot be decrypted refuses the save with a recoverable error instead of being overwritten (#888).
- Static asset URLs now carry the build version automatically, so a browser holding an older controller cannot run it against newer markup (#896, #902).
- Backup payload gains `format_version` (`0`/absent = legacy export that may contain decrypted secrets, `2` = credential-free). Restore rejects a newer format with `400 unsupported_backup_format`, overlays settings on the live values so a redacted backup cannot blank the TLS key or bot token, and writes a tokenless share disabled instead of half-enabled.
- Restore keeps the TLS identity coherent: a backup that does not supply both the certificate and its private key leaves the live pair untouched, because a certificate from the backup over the live key is a mismatched pair that `tls.X509KeyPair` rejects at the next listener start.
- Migration: a legacy backup restores unchanged on a version-2 panel. A version-2 backup must not be restored on a pre-#343 panel, which ignores `format_version` and would write the settings map without its secrets. Regenerate the export before downgrading. VLESS UUIDs are authentication credentials and are redacted for every role, so restored VLESS connections have no usable client identity until they are re-provisioned (#343).

### Fixed
- The Settings page no longer renders stored credentials into its HTML. Telegram bot tokens, the alternate token, and TLS key and certificate text are withheld for every role, matching the API (#897).
- Keyboard focus is visible again. An undefined colour token had invalidated the outline rule, so the indicator had been silently absent on every page loading the shared stylesheet (#902).
- Hint text and script-rendered status text in Settings now meet 4.5:1 contrast in both themes, where they previously measured 2.95:1 and 2.56:1 (#902).
- A settings card can commit the values it loaded even when a stored value would not satisfy its own markup, while a value the operator types is still validated (#888).
- DEV end-to-end verification now names the step that actually failed, distinguishes a stalled container start from an architecture problem, and tolerates the runner's demonstrated stalls without weakening the fail-closed data-plane requirement (#911).
- Failover retries when self-healing is disabled, and pending failovers are retried instead of waiting for the next self-heal pass (#903).

### Security
- Backup export no longer carries panel or authentication credentials: the JSON download previously set `X-Backup-Credentials-Excluded: true` while including the decrypted TLS private key, the portal VPN private key (`server_private_key`, encrypted at rest but still a credential), the AWG header-protection key, Telegram bot tokens, the Gigahost API key, every user's share bearer token, AWG 3.1 backend header-protection keys stored in server protocol metadata (under `HeaderProtectionKey`, `header_protection_key` and `hpkey`), and, for administrators, VLESS authentication UUIDs and names derived from them. Secrets are now omitted recursively from both settings and server protocol metadata, including future `*_private_key` / `*_api_key` / `*_secret` / `*_token` / `*_password` fields (#343).
- The Settings page no longer discloses stored credentials to a lower-privileged role, and the settings API accepts only the Admin role (#897, #909).

## [2.5.0] - Eclipse - 2026-10-24

Feature and maintenance release adding direct QR code PNG image download in connection modals, offline server connection guards, automated architectural health tracking, and completed modularization across VPN services and WireGuard managers.

### Added
- Direct QR code image download: added PNG download button to connection share modals and user connection cards (#622, #623).
- Architecture health report and ratcheting baseline: added automated CI verification tool measuring file line counts and commit churn against baseline ceilings (#521, #606).
- Module ownership conventions and agent navigation hub: added repository standards guide, PR review checklist, navigation hub, and official MIT license (#522, #628).

### Changed
- Offline server protection: added reachability guard preventing client connection creation on unreachable or offline servers, returning HTTP 409 Conflict with `server_unavailable` and displaying `(Offline)` in UI server selection (#626, #627).
- Configuration format labeling: corrected modal title and filename attributes for AmneziaWG configuration downloads (.conf vs .vpn) (#622, #623).

### Fixed
- WireGuard identity synchronization: reconciled tunnel public key updates, CAS versioning, and compensation rollback handlers to prevent key divergence and state split-brains during configuration failures (#438, #442).

### Refactored
- VPN service modularization: extracted portal endpoint discovery to endpoint.go (#514, #624), and decoupled live session queries and test hooks to sessions_live.go and service_test_hooks.go (#515, #625).
- WireGuard manager decomposition: extracted host install, Docker setup, container lifecycle, and NAT/routing helpers into awg_install.go, and container caching into awg_container_cache.go (#540, #629).
- WireGuard test suite decomposition: split monolithic awg_test.go into five focused companion test files (awg_install_test.go, awg_container_cache_test.go, awg_server_config_test.go, awg_client_test.go, awg_status_test.go), reducing awg_test.go from 2,706 to 382 lines while strictly preserving all 264 tests and 85.6% coverage (#541, #630).

## [2.4.0] - Quasar - 2026-10-22

Feature and stability release introducing full-stack SIP obfuscation and CPS auto-mimicry defaults, operation-aware router context timeouts, concurrent keypair persistence synchronization, and complete architectural modularization across backend services and frontend interfaces.

### Added
- Full-stack SIP obfuscation: added SIP-compatible I1 packet header obfuscation to client configuration generation and VPN backend tunnel interfaces (#611, #613, #616).
- CPS default parameters: defaulted server installation to SIP, resolved automatic mimicry to SIP, prioritized DPI-passing rotation, and added autotrial rotation safeguards for dormant clients (#611, #617).
- Operation-aware context timeouts: added `OperationTimeout` middleware providing bounded 15-minute context windows for protocol installation and 5-minute windows for uninstallation, while preserving client cancellation propagation and 60-second defaults for standard routes (#619, #620).
- Modular frontend architecture: extracted server actions, server telemetry, user management, and VPN diagnostic charts into dedicated modules with strict CSP-compliant delegated event listeners (#501, #502, #542, #574).

### Changed
- Increased baseline HTTP server `WriteTimeout` from 60 seconds to 300 seconds to provide headroom for remote server operations (#619, #620).
- Simplified obfuscation engine to immutable obfuscation parameters, eliminating runtime race hazards during dynamic hot-switching (#611, #616).
- Updated Go toolchain to `go1.26.10` addressing stdlib security advisories (#616).
- Aligned default outbound TUN capacity to 2048 packets to eliminate buffer pressure (#561, #603).

### Fixed
- Protocol installation timeouts: eliminated premature 60-second HTTP terminations and prevented background SSH pool idle sweeps from severing active installation sessions (#619, #620).
- Keypair convergence on initial fetch: synchronized connection key assignment under lock to prevent divergent client private key generation during concurrent first fetches (#614, #618).
- CPS packet framing: corrected wire layout and framing for DNS and Lite packet generators, and bounded random prefix parsing (#611, #615).
- Backend enable version guard: protected `EnableBackend` against concurrent administrative disables during state version increments (#607, #608).
- Client error visibility: added explicit error logging for swallowed failures in server connection handlers (#609).
- Lock registry cleanup: eliminated test-only lock setter and construction-time lock races in AWG manager (#581, #599).

### Refactored
- Core service boundaries: decomposed VPN service into dedicated modules for lifecycle, session migration, reaper orchestration, backend enable/disable, and route management (#508, #509, #510, #511, #512, #513, #517, #518, #519, #520).
- Database and model separation: split VPN database queries by entity and separated HTTP DTOs from persisted database models (#543, #545).
- Modular stylesheet architecture: split global CSS into shared base and feature-scoped stylesheets with strict cascade ordering (#505).
- Test suite partitioning: reorganized and partitioned monolithic test suites across database, router, web, and VPN subsystems to ensure isolated execution under 1,000-line file caps (#480, #481, #482, #483, #485, #553).

## [2.3.0] - Horizon - 2026-10-13

Feature and stability release introducing streamlined VPN operational diagnostics, consolidated historical telemetry charts with tooltips and KPI badges, actionable upstream handshake problem detection, and resilience against WAF method blocking.

### Added
- Consolidated historical charts: unified throughput, latency, loss, and queue pressure charts with interactive tooltips, time-aligned axes, and KPI badges (#459).
- Actionable problem detection for stale upstream handshakes: synthesized diagnostics warnings when peer handshakes exceed timeout thresholds (#458).
- POST route for backend deletion: added POST endpoint alongside DELETE to prevent WAF and reverse-proxy method blocking (#443).
- Server generation fencing: fenced `EnableBackend` calls against concurrent server generation changes to prevent race conditions during reconfiguration (#451).

### Changed
- Streamlined VPN diagnostics dashboard: reorganized dashboard layout placing backends and active sessions above forwarder health, and streamlined technical diagnostics into four focused operational cards (#465, #466).
- Streamlined sessions table: consolidated connection troubleshooting table to five key columns with persistent section collapse states (#461, #462, #463, #464).
- Decoupled return-direction ownership mismatch severity: adjusted return-path routing severity to warning and scoped loss rate publication to observation windows (#457).

### Fixed
- Stale generation resets in telemetry: ensured GenerationSampler and RateTracker resets guard against stale generations without corrupting active counters (#445).
- Upstream handshake attribution: attributed stale handshakes correctly when peer snapshots are initially empty (#458).
- Mobile viewport containment: fixed route and connection table layout and text overflow on narrow and RTL screens (#381).
- Toolchain and dependency updates: updated Go toolchain to 1.26.9 to eliminate stdlib security advisories and pinned jsdom in CI test suites (#381, #452).

### Refactored
- Diagnostics subsystem decomposition: modularized diagnostics collection into dedicated input, routing, backend fleet, handshake freshness, and runtime resource components (#486, #487, #488, #489, #490).
- Removed legacy reason-rate tracking infrastructure from the forwarder data plane (#523).

## [2.2.0] - Voyager - 2026-10-08

Minor release introducing comprehensive forwarder health and operational diagnostics, redesigned Web UI telemetry with progressive disclosure, connection troubleshooting tables with user correlation, backend teardown on server deletion, and startup secret key persistence guarantees.

### Added
- Forwarder health and operational diagnostics: explicit health classification, route telemetry with opaque fingerprints, write duration histograms, per-backend traffic telemetry, and Prometheus metrics (#424, #429, #431, #432, #433, #434).
- Redesigned VPN diagnostics dashboard: progressive disclosure panel wrapping technical diagnostics, actionable problem alert cards, and 1m and 5m rolling telemetry horizons (#447, #450).
- User-to-config connection correlation: troubleshooting table with live throughput, packet loss alarms, queue pressure metrics, expandable drilldowns, and 5-language translation parity (#447, #450).
- Multi-horizon forwarder history: rolling 1m and 5m ring buffers for loss and pressure rates alongside truthful start-epoch baselines (#447, #450).

### Changed
- VPN status schema v2: versioned status schema at `/api/vpn/status` with opaque route fingerprints, decoupled active packet loss rate from historical drop counters, and truth-in-advertising start-epoch telemetry (#424, #429, #447, #450).
- Forwarder rate tracking and sampling: enforced whole-vector monotonicity, generation-aware rate sampling, and thread-safe route inspection (#424, #429).
- Documentation structure: extracted architectural mechanics into `HOW_IT_WORKS.md` and streamlined `README.md` (#427, #428).

### Fixed
- In-memory backend teardown on server delete: dismantled in-memory VPN backend tunnels and quarantined interfaces upon server deletion, preventing resource leaks and tombstoning against concurrent resurrection (#443, #449).
- Durability of encryption key generation: fail-fast startup enforcement if generated secret encryption keys cannot be atomically persisted and synced to disk, preventing unpersisted ephemeral key state (#345, #382).
- Data directory durability: coordinated directory publishing with cross-process locks and guaranteed parent directory synchronization on first boot (#345, #382).

### Removed
- Compatibility policy document: removed redundant internal compatibility policy document (`useful_notes/COMPATIBILITY.md`) (#436).
- Obsolete crypto telemetry fields: removed legacy custom-engine decryption counters from internal diagnostics payloads (#424, #429).

## [2.1.0] - Pulsar - 2026-10-02

Minor release establishing the official upstream amneziawg-go protocol engine as the permanent client-facing data plane in Amnezia Nexus, decommissioning the legacy custom WireGuard/AmneziaWG state machine, and introducing the differential compatibility qualification suite.

### Added
- Upstream AmneziaWG engine integration: integrated official upstream amneziawg-go device.Device as the exclusive client-facing protocol engine, terminating handshakes and transport encryption in userspace via an in-memory VirtualTUN interface (#384, #387, #394).
- Plaintext ingress router and return path: implemented zero-copy plaintext packet routing from VirtualTUN into Nexus backend sessions with fail-closed durable IP ownership and route-bound ReturnPath injection (#388, #389).
- Durable runtime synchronization: synchronized upstream peer state directly with authoritative user connections, automating dynamic peer creation, key rotation, and revocation without client config regeneration (#391).
- Differential qualification test harness: added automated cross-validation testing real Linux non-netstack clients, sustained bidirectional TCP/UDP, 10+ natural rekeys, and same-DB restart durability against reference AmneziaWG (#392, #407).

### Changed
- Peer and session lifetime decoupling: separated client AmneziaWG cryptographic lifetime from backend routing sessions so idle session reaping is routing-only and never tears down client transport keys (#390).
- Forwarder route ownership: unified forwarder status reporting to upstream-only semantics and replaced custom route retirement with RetireUnmanagedRoutes (#420, #422).

### Removed
- Custom client protocol engine: permanently deleted legacy custom UDP listener, Noise handshake derivation, manual receiver index tables, and transport crypto state machines (#394, #419).
- Packet-driven source IP rebinding: eliminated unmanaged packet-driven IP self-rebinds, enforcing fail-closed source IP validation against durable database leases (#420).
- Rollback-era dual-engine machinery: removed temporary dual-engine status and legacy rollback rehearsal scripts (#422, #425).

## [2.0.0] - Zenith - 2026-09-27

Major release splitting backend administrative state from runtime health. It contains an intentional, documented breaking change to the `/api/vpn/*` response semantics (see Changed).

### Added
- VPN forwarder health telemetry surfaced in the admin portal (#362)
- Automated data plane traffic verification test suite (#239, #369)

### Changed
- Breaking: `status` in `/api/vpn/backends` and `/api/vpn/tunnels` responses now reports runtime health only (`connecting`/`active`/`degraded`/`disabled`); administrative enable/disable intent moved to the new `enabled` field (#90). The combination `{"enabled": false, "status": "active"}` is valid and expected: an administratively disabled backend whose runtime health remains active.

### Fixed
- Portal traffic increments preserved across remote sync and monthly rollover (#378)
- Portal key protected across config API edits and daemon restarts (#376)
- Startup fails fast on unreadable persisted VPN configuration (#344, #364)
- Existing-tunnel persistence failures propagate before pool state mutation (#346, #363)
- Mobile bottom navigation no longer occludes the logout button (#352)

## [1.4.1] - Nebula · Patch 1 - 2026-09-25

Maintenance and stability patch release resolving VPN daemon startup crashes caused by duplicate persisted client IP assignments in SQLite.

### Fixed

- Startup IPAM collision reconciliation: resolved daemon launch crashes when pre-existing databases contain duplicate connection IP assignments by implementing deterministic multi-claimant tie-breaking, collapsing same-peer redundant rows, and quarantining colliding leases until client configuration regeneration (#338, #339).
- Losing keypair retirement: retired duplicate cryptographic keypairs on losing connection rows sharing a peer public key, preventing ambiguous runtime peer lookup and ensuring config regeneration allocates a fresh independent keypair and IPAM lease without clearing the winner (#338, #339).
- Quarantine write safety: enforced synchronous SQLite write verification when persisting lease quarantines, halting startup if quarantine state cannot be reliably committed to disk (#338, #339).

## [1.4.0] - Nebula - 2026-09-25

Minor release introducing server IP address modification via the Web UI, an embedded slide puzzle CAPTCHA, three-slot responder key modeling for seamless AmneziaWG rekey continuity, isolated handshake processing, atomic live forwarder route migration during session rebalancing, and robust remote peer lifecycle reconciliation.

### Added

- Server IP address editing: enabled administrators to update server host and IP addresses via the Web UI, featuring runtime tunnel endpoint propagation, SSH connection pool eviction, symmetrical state rollback on error, and live forwarder reconciliation (#278, #323).
- Embedded slide puzzle CAPTCHA: replaced legacy bitmap CAPTCHA with an embedded SVG slide puzzle challenge on the login screen, improving user experience and bot resistance without external dependencies (#181, #324).

### Fixed

- AmneziaWG rekey continuity: modeled responder transport keys with a three-slot architecture (previous, current, next), confirmed responder next key before outbound switch, consumed authenticated keepalives locally, and preserved logical VPN sessions across rekeys to ensure zero packet drop during rollover (#326, #328, #329, #330, #331, #332, #333, #335, #336).
- Handshake and transport isolation: decoupled cryptographic handshake parsing from transport packet workers in the UDP endpoint listener, ensuring established data plane traffic continues uninhibited during handshake storms or stalled handshakes (#82, #320).
- Live forwarder route migration during rebalancing: atomically migrated live forwarder routes, in-memory sessions, tunnel pool connection counters, and sticky affinities during VPN session rebalancing, eliminating traffic divergence to old backend devices and preserving connected session status (#289, #313).
- Remote peer rollback and zombie reconciliation: added automatic compensating rollback of remote peers on database failures using decoupled cleanup contexts, tracked peer lifecycles in SQLite, and implemented periodic background zombie peer cleanup with creation grace periods and per-server legacy peer adoption (#128, #318, #319).
- Data plane restart session invalidation: invalidated stale in-memory and database sessions on daemon startup before activating the data plane while preserving durable client IP leases in portal IPAM (#297, #314).
- Stale probe abortion on backend deletion: aborted stale probes and fenced mutations to tunnel generations after backend deletion, preventing deleted backends from being falsely reattached (#304, #312).
- Disabled migration target rejection: prevented the orchestrator from selecting disabled or degraded backend tunnels as migration targets following health probe cycles (#325).
- Self-healing E2E test SSH provisioning: added idempotent SSH key provisioning and credential fallback resolution in the dev server E2E test workflow (#316, #317).

## [1.3.2] - Orion · Patch 2 - 2026-09-24

Maintenance and stability patch release addressing VPN forwarder route lifecycle management, session teardown synchronization, and monotonic endpoint handshake fencing.

### Fixed

- Forwarder route retirement by session identity: replaced registration and unregistration counter balance accounting with explicit session ID matching (`BeginUnregisterSession(peerKey, sessionID)`), eliminating stale route removals from delayed teardowns of superseded sessions and ensuring forwarder routes are reliably retired after repeated rekeys (#309, #310).
- Monotonic endpoint handshake fencing under service lock: advanced and fenced peer handshake generation (`FencePeerGeneration`) under `Service.mu` before awaiting forwarder route retirement, immediately rejecting stale in-flight handshakes from older generations while route teardown waits for admitted device writes to drain (#309, #310).
- Unified two-phase fence and prune across teardown paths: coordinated generational fencing and delayed transport state pruning across all VPN teardown paths (`DisconnectSession`, `DisconnectUser`, `ReleaseClient`, and idle reaper `reapSession`), ensuring transport keys remain available for active return writes during route retirement and pruning transport state only after retirement finishes while guarding against concurrent reconnect replacement sessions (#309, #310).

## [1.3.1] - Orion · Patch 1 - 2026-09-24

Maintenance and stability patch release focusing on VPN data plane reliability, rekey rollover resilience, forwarder queue observability and safe runtime reconfiguration, session liveness tracking, and tunnel state synchronization.

### Added

- Forwarder queue observability: live buffer telemetry, per-route write metrics, queue capacity metrics, stall tracking, and oversized packet drop counters (`oversized_packet_drops`) (#296, #300).
- Handshake generation fence: monotonic peer generation fencing (`CommitHandshake`) in endpoint listener to eliminate out-of-order cryptographic state commits (#296, #300).
- Dynamic forwarder reconfiguration: safe runtime reconfiguration of route queues and payload memory budgets, rejecting populations that exceed active route limits (#296, #300).

### Fixed

- Rekey rollover keypair retention: retained previous transport keypair across WireGuard and AmneziaWG handshake rekeys to eliminate in-flight packet loss during rollover (#295, #301).
- Outbound transport nonce isolation: bound ChaCha20-Poly1305 outbound transport send counter directly to `TransportKeys` rather than per-address state, completely eliminating nonce reuse and client replay rejection during UDP endpoint roaming or NAT rebinding (#295, #301).
- Atomic timeout pruning: implemented generation-aware transport state pruning under listener lock to prevent idle sweeps from deleting newly committed replacement sessions, indexes, or addresses (#295, #301).
- Data plane session liveness: refreshed session timestamps upon successful transport decryption with a 2-second atomic CAS throttle, preventing active clients from being falsely reaped as idle (#294, #298).
- Sticky affinity retention: preserved sticky session affinity across idle sweeps, delegating lifecycle management to StickyManager TTL expiration and preventing egress IP changes on reconnect (#294, #298).
- Memory reclamation for expired affinities: implemented physical reclamation of expired sticky session records in a post-sweep hook and the gauge reconciler without lock contention (#294, #298).
- Administrative tunnel disable protection: guarded administrative disable state against concurrent health probe races using CAS updates in failure handlers (#284, #291).
- Health probe auto-disable CAS reconciliation: added `reconcileThresholdAutoDisable` helper to reconcile out-of-order failure transitions and maintain self-healing eligibility (#284, #291).
- Tunnel state version synchronization: wired tunnel status updater across both normal and TUN-unavailable management modes to synchronize state versions between in-memory pool and database (#285, #292).
- Orchestrator database fallback restriction: restricted direct database CAS fallbacks strictly to uninitialized pool errors (`tunnel.ErrTunnelNotFound`) (#285, #292).
- Endpoint listener handshake rejection telemetry: excluded unroutable non-initiation datagrams and short packets from `handshake_rejections` metric and throttled logs, confining increments strictly to genuine cryptographic handshake failures (#288, #290).
- Transport packet disambiguation: disambiguated transport packets with H4 framing before initiation parsing to prevent packet loss when payload bytes match handshake headers (#288, #290).
- Curve25519 token regex false positives: tightened Fernet token regular expression to require `^gAAAAA` prefix and minimum 70-character length, eliminating false positives on raw base64 Curve25519 private keys (#296, #300).

## [1.3.0] - Orion - 2026-09-23

Major feature release introducing backend self-healing reconciliation, sticky session affinity TTL, upstream AmneziaWG release monitoring and admin visibility, periodic server resource telemetry polling, automated Playwright E2E verification, and compatibility policy governance.

### Added

- Self-healing reconciliation: background periodic health sweeps, flap damping, and automated re-activation of healthy backend servers with persistent disable provenance and two-phase atomic state transitions (#279, #282).
- Sticky session affinity TTL: configurable session affinity duration (default 30 minutes) with automatic eviction of expired affinities to balance returning client connections (#281, #283).
- Upstream release monitoring: automated tracking of upstream amneziawg-go, amneziawg-tools, and Docker base images with admin visibility in Settings, daily scheduled monitor workflow, and GET /api/system/upstream-status endpoint (#242, #270).
- Periodic server telemetry polling: dynamic resource monitoring (CPU, RAM, disk, network) in the server dashboard via Telemetry.poll streams with tab-visibility awareness and in-flight request guards (#206, #232).
- End-to-end integration test suite: in-tree Playwright test suite covering onboarding, protocol installation, session handling, settings, and full lifecycle automation (#246, #247, #264, #265).
- Automated CI DEV verification: hardware-locked E2E verification workflow on self-hosted ARM64 runners with clean-slate volume teardown and ephemeral environment overrides (#240, #248, #266).
- Compatibility policy: formalized and adopted the Amnezia Nexus Compatibility Policy in `useful_notes/COMPATIBILITY.md`, defining HTTP API, Go internal, frontend, and data migration lifecycles (#263, #275).

### Changed

- Portal stylesheet cleanup: pruned dead CSS selectors and orphaned pulse-dot animation rules from the portal stylesheet (#250, #251, #252, #253, #254, #255, #256, #267).
- Router template shims: removed unused template compatibility shims from router initialization (#249, #269).

### Fixed

- Idle session reaper teardown: eliminated race conditions and deadlocks in the session idle reaper by removing lock inversion, synchronizing lifecycle mutations, and verifying session generation before clearing affinities (#281, #283).
- Upstream version comparison and status reporting: aligned version comparison with SemVer 2.0.0 prerelease precedence rules, fixed partial-failure cache poisoning, and added degraded health badges (#273, #274).
- Remote lock release race: eliminated concurrent `.gate` directory deletion in `remoteLockReleaseCmd` that caused flaky `ENOTEMPTY` errors and lock release failures under acquisition contention (#263, #275).
- SSH command empty password handling: avoided typed nil pointer boxing in RunSudoCommand and added defensive reflection checks in SSH session setup (#248, #266).

### Removed

- Frontend compatibility aliases: removed unused `window.apiCall`, `window.confirmModal`, and `window.DataTable` aliases in favor of `API`, `UI`, and `NexusTable` per `useful_notes/COMPATIBILITY.md` §4.2 (#257, #258, #259, #280).
- Legacy internal/vpn constructors: removed unused compatibility shims `NewService`, `NewLeastConnectionsLoadBalancer`, and type alias `LeastConnectionsLoadBalancer` per `useful_notes/COMPATIBILITY.md` (#260, #276).

## [1.2.1] - Polaris - 2026-09-21

Maintenance and stability release introducing ARM64 AWG container support, removing legacy speed limits, hardening cross-process concurrency and peer rollback, and fixing session invalidation on password changes.

### Fixed

- ARM64 AmneziaWG installation: pinned multi-arch base image v3.1.20260828-1 and added preflight port validation to prevent container failures on ARM64 hosts (#225, #231).
- Session invalidation: bumped session version on admin password reset to terminate existing user sessions across devices (#171, #228).
- AWG parameter collision: synchronized static default parameters to satisfy S1/S2 packet length difference invariants and prevent handshake failures (#227, #233, #234, #235).
- Remote process concurrency: secured multi-process execution, improved peer rollback handling, and stabilized lease re-keying (#186).
- Endpoint ordering: enforced deterministic sorting for active session snapshots (#219).

### Changed

- Speed limit removal: retired legacy client speed limiting and migrated traffic control cleanup into container execution boundaries (#225, #231).
- Active sessions UI: simplified table layout by removing unmetered traffic columns (#189, #218).

## [1.2.0] - Polaris - 2026-09-19

Feature release introducing admin load balancer session visibility, revocable user sessions with session versioning, atomic IP allocation for AmneziaWG clients, remote command shell escaping, and header protection range exclusivity.

### Added

- Admin load balancer session visibility: real-time visibility into active user sessions across backend servers, memory-authoritative session tracking, connection configuration display, monotonic traffic accounting, and peer public key identity resolution (#189, #204, #210, #214).
- Revocable user sessions: per-user session version tracking to instantly invalidate active sessions on password change, along with a dedicated logout-all endpoint (#97, #169).
- Atomic IP allocation: dedicated allocation table with concurrency locking and transaction safety to eliminate duplicate IP provisioning under concurrent requests (#126, #172).

### Security

- Remote command sanitization: strict shell escaping and argument validation across remote SSH and Docker execution boundaries (#124, #170).
- AmneziaWG header validation: enforced mutual exclusivity across H1-H4 header ranges to prevent fallback to un-obfuscated WireGuard headers (#127, #168).

### Changed

- Increased user management cards per page from 10 to 12 for three-column grid layouts (#176, #178).
- Removed deprecated and non-functional Connection Kit feature (#179, #187).

## [1.1.4] - Aurora - 2026-09-16

Amnezia Nexus 1.1.4 ("Aurora") is a patch release optimizing upstream packet forwarding
performance and buffer sizing, enforcing AmneziaWG handshake packet length invariants,
stabilizing race detector tests under CI, and migrating module imports.

### Performance

- Decoupled endpoint listener UDP read loop from transport decryption via a bounded worker pool (eliminating per-packet SetReadDeadline syscalls), enlarged VirtualTUN buffer capacity to 2048 packets, tuned backend AWG UDP socket buffers to 4 MB (SO_RCVBUF and SO_SNDBUF) via TunedBind, and added ingress drop accounting (#160).

### Fixed

- Enforced AmneziaWG S1/S2 packet length invariant (|s1 - s2| >= 10 and s2 != s1+56 && s1 != s2+56) in GenerateStandardObfuscationValues and GenerateAWGParams across all profiles, and in ValidateAWGParams, preventing cryptographic handshake failure caused by Initiation (148B) and Response (92B) packet size collisions (#125).
- Stabilized TestListener_ConcurrentHighThroughputStream delivery threshold (90%) and sender pacing (75us) under the race detector on shared 2-core CI runners (#165).

### Refactor

- Migrated Go module path and package imports across the entire repository to github.com/devops-igor/amnezia-nexus (#161).

## [1.1.3] - Aurora - 2026-09-16

Amnezia Nexus 1.1.3 ("Aurora") is a patch release improving downstream packet forwarding
performance and UDP socket buffer sizing, adding backend tunnel health check retry thresholds,
rate-limiting transport decryption failure logging, returning proper HTTP 404/400 status codes
for missing client connection configs, and sanitizing MTProxy links.

### Performance

- Downstream return queue capacity enlarged to 2048 packets and 4 MB SO_RCVBUF/SO_SNDBUF socket buffers on endpoint listener (#151); SendToPeer return hot path optimized with cached UDP addresses and pre-instantiated AEAD ciphers (#151).

### Resilience

- Backend tunnel health check retry threshold (default 3 consecutive failures) in orchestrator to prevent false failovers on transient WAN packet loss (#152).

### Fixed

- Rate-limited transport decryption failure logging and decoupled decryption failures from handshake rejection counters in endpoint listener (#148, #149); returned HTTP 404 Not Found and 400 Bad Request instead of 500 when client connection configs are not found (#150); stripped ANSI escape sequences and sanitized trailing formatting artifacts from generated MTProxy links in mtproxyl manager (#157).

## [1.1.2] — Aurora - 2026-09-15

Amnezia Nexus 1.1.2 ("Aurora") is a patch release fixing WireGuard/AmneziaWG routing
table hijack and routing loops on server reboot, Server #0 user connection configuration
deletion and retrieval, streamlining the CI/CD pipeline, and cleaning up repository history.

### Fixed

- WireGuard/AmneziaWG post-reboot routing table hijack: added `Table = off` to server
  interface configurations, automated config sanitization on disk, scoped portal peer
  AllowedIPs to portal subnet CIDR, and added defensive startup cleanup for stale
  table 51820 policy rules and route tables, preventing routing loops and packet
  loss after container or node reboots (#139, #140)
- Server #0 connection management: supported Server ID 0 (virtual cluster / auto load-balanced
  servers) in connection deletion and configuration retrieval handlers, added orphaned
  connection cleanup, and updated Web UI labeling to "Cluster (Auto)" (#138, #137)

### Changed

- Streamlined CI/CD pipeline: removed automated downstream CD/SSH deployment workflow
  in favor of focused CI validation and automated multi-arch container image publishing
  to GHCR (#141, #142)
- Repository hygiene: completely purged legacy `docs/` and `deploy/` directories from
  git history across all commits and added both to `.gitignore` (#143, #144)

## [1.1.1] — Aurora - 2026-09-13

Amnezia Nexus 1.1.1 ("Aurora") is a patch release resolving HTTP/2 connectivity
failures across VPN forwarding paths, backend enabling timeout vulnerabilities,
and server configuration parsing.

### Fixed

- HTTP/2 Path MTU black hole: enabled TCP MSS clamping (`--clamp-mss-to-pmtu`)
  on backend forward path and aligned default MTU to 1280, resolving connection
  timeouts and protocol errors on HTTP/2 traffic while preserving existing client
  configs (#136)
- Backend enabling timeout resilience: decoupled `/api/vpn/backends/{id}/enable`
  from client request cancellation with a bounded 45s deadline, bypassed redundant
  NAT rules on probe peers, and batched container routing/NAT rules into a single
  compound SSH execution (#48, #135)
- Server config parsing: stripped inline comments (`#` and `;`) and skipped
  full-line semicolon comments in `ParseServerConfig` (#129, #131)

## [1.1.0] — Aurora - 2026-09-12

Amnezia Nexus 1.1.0 ("Aurora") upgrades backend server deployments to AmneziaWG 3.1
with modern container naming (`amnezia-awg2`), preventing "Legacy 2.0 outdated" warnings
in official Amnezia clients, adds interface self-healing, multi-language localization,
and built-in release version and codename reporting.

### Added

- AmneziaWG 3.1 container installer: backend installer upgraded to AmneziaWG 3.1
  using container name `amnezia-awg2` matching the official amnezia-client
  specification, eliminating "Legacy 2.0 outdated" warnings while preserving
  full backward compatibility for existing `amnezia-awg` deployments (#119, #122)
- Extended AmneziaWG protocol parameters: support for `DisableCookies`,
  `RandomTrailers`, and `HeaderProtectionKey` propagated to server configs and
  client profile generation (#117, #120)
- Interface self-healing: automated detection and recovery (`awg-quick up`) of
  downed `awg0` interfaces during configuration synchronization (#132, #134)
- Multi-language localization: complete translations across 5 languages (EN, RU,
  FR, ZH, FA) for server protocol installation and modal titles (#130, #133)
- Application release reporting: `--version` / `-v` CLI flags, startup logging,
  and web UI console badges displaying the active version and codename

### Changed

- Modernized `/users` management page with responsive layouts, action controls,
  and user modals (#113, #114)
- Removed incomplete and deprecated settings endpoints and navigation items
  (API Documentation and Import Users) (#115, #116)
- Pinned production Docker Compose example to `v1.1.0` release image (#112)

### Fixed

- Enforced S1..S4 >= 12 floor constraint in parameter generation under Header
  Protection, preventing `awg syncconf` failures with `Invalid argument` /
  `Protocol not supported` (#132, #134)
- Fixed AWG 3.1 server public key retrieval and config generation for
  non-default containers (#117, #118)
- Hardened server config synchronization to fail loudly with actionable error
  messages instead of silently ignoring `awg syncconf` failures (#117, #120)
- Fixed hardcoded Cyrillic strings in server protocol installation modals (#130, #133)

## [1.0.0] - 2026-09-11

First public release of amnezia-nexus, a self-hosted VPN management panel
(AmneziaWG / WireGuard) with a web UI, multi-server orchestration, and a
load-balancing mode. Everything below ships in 1.0.0.

### Added

- Web panel UI: modern responsive portal with a design system, interactive
  tables, live telemetry, dashboard, VPN and user management pages (#58, #61–#65)
- Client portal: connection creation with load-balancer mode highlighted and
  AmneziaWG pre-selected; client config creation via web UI in LB mode (#13, #70)
- Backend (server) management: add, rename, and delete backends from the UI (#29, #35)
- Load balancer: backend pool with health probing, WRR balancing, sticky
  sessions with automatic failover, and session rebalancing (#32, #33, #39, #43)
- Full AmneziaWG 3.x parameter compliance: header protection (H1–H4 ranges),
  timing ranges, and systematic spec-compliance verification against
  amneziawg-go 3.1 (#25, #33, #34, #37, #38, #49)
- Server-side CAPTCHA store with rate limits on the auth and share endpoints (#84)
- VPN endpoint auto-detection with public-IP validation (#71)
- Connections gauge and live backend connection counters in the UI (#30, #54, #74)
- Leaderboard with monthly traffic snapshots (#87)
- Packet-path performance benchmarks as a baseline for routing and token-bucket
  rate limiting (#93)
- Failure-injection test matrix covering failover, reconciliation, and
  persistence paths (#88)
- TokenBucket burst-semantics documentation with sustained, idle, and
  concurrency test coverage (#94)
- CI/CD with GitHub Actions; multi-arch Docker images published to GHCR;
  branch protection on main; automated deployments to a DEV environment (#12, #14, #72)
- Comprehensive README with overview, architecture, and setup guide (#80)

### Fixed

- VPN traffic blocked from reaching the public internet through backends
  when connected via the load balancer (#36)
- Backend NAT masquerade scoping so forwarded portal traffic works (#27)
- Return-path stalls (packet queue overflow) and failed client rekeys after a
  portal restart — unstable connections despite stable handshakes (#39, #43)
- Health prober could not handshake AmneziaWG 3.1 backends using header
  protection; H1/H2 header ranges are now preserved end-to-end (#18, #49)
- Health-probe fail counts were not reset on manual backend re-enable,
  causing instant re-disable; rebalancer also drained sessions when fewer
  than one existed (threshold math bug) (#44, #50)
- Disabled backends were immediately reactivated by the health prober /
  reconnect manager (#28)
- AWG parameter key mismatches in client device creation and tunnel probes (#26)
- VPN listen-port env variable ignored by the LB listener; editing the public
  endpoint failed behind the reverse proxy (#16)
- Backend connections counter only incremented and never decremented, showing
  stale lifetime values (#30, #54)
- Periodic reconcile of backend active connections: missed decrements on
  abrupt session ends now repaired hourly, with per-path instrumentation (#78)
- Sticky failover reworked: no database I/O under the session lock and no
  sessions silently stranded during failover (#85)
- Rekey replacement counter leak fixed: stale rows are closed and counters
  migrated on session replacement (#78)
- Authenticated peers could hijack another peer's traffic by rebinding the
  forwarder's return routes from a spoofed source IP — such rebinds are now
  rejected and counted (#89)
- Silent auto-creation of phantom per-user configs on config fetch (#77)
- Infinite recursion in CSRF token retrieval crashing login with a stack
  overflow (#68)
- Non-admin users received 403 Forbidden instead of a redirect to their portal (#11)
- Leaderboard "last month" toggle returned all-time traffic instead of the
  historical snapshot (#87)

### Security

- Session cookie Secure flag was hardcoded to false at every call site —
  replaced by one centralized policy, honoring `X-Forwarded-Proto` from
  trusted proxies so secure cookies work behind TLS-terminating proxies (#83, #100)
- Server-side CAPTCHA verification with rate limits on `/api/auth/captcha`
  and `/api/share/{token}/auth` to curb credential stuffing (#84)
- TRACE removed from the CSRF safe-method list (#95)
- Load-balancer DNS defaults moved to privacy-respecting resolvers (#42)

### Changed

- Backends UI and VPN section modernized: clean tables, metrics, and action
  controls (#101)
- Connections indicator reworked into an intuitive connector symbol (#74)
- Backend capacity serialization contract documented at every mutation and
  read path, with a stress test proving correctness under concurrency (#86)