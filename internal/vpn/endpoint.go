package vpn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

var externalIPDetector = detectExternalPublicIP

// outboundDial is the seam used by detectOutboundInterfaceIP; tests stub it
// to fake the container's local address without a real UDP dial.
var outboundDial = net.DialTimeout

// ipServiceEndpoints lists the public IP echo services consulted by
// detectExternalPublicIP (issue #71: ipify + icanhazip stay, no new
// external service dependencies).
var ipServiceEndpoints = []string{
	"https://api.ipify.org",
	"https://icanhazip.com",
}

// Detection retry budget (issue #71 requirement 2): up to ipServiceAttempts
// rounds over the endpoint list, 2s per-attempt timeout, short backoff
// between rounds. Worst case stays bounded (~13s) under the ~15s ceiling.
const (
	ipServiceAttempts     = 3
	ipServiceRetryBackoff = 300 * time.Millisecond
)

// publicIPNegativeCacheTTL bounds how long a failed portal host detection is
// remembered (issue #354): repeated status polls must not each launch the
// ~13s detection chain, while a network that recovers is still noticed
// within seconds. A variable so tests can shorten the window.
var publicIPNegativeCacheTTL = 5 * time.Second

// portalHostDetectionTimeout is the detector's own budget for one shared
// detection. It sits above the chain's worst case (~13s: ipServiceAttempts × 2s
// × 2 endpoints plus backoff), so it only fires for a detector that misbehaves;
// it exists because detection no longer inherits any caller's deadline.
const portalHostDetectionTimeout = 20 * time.Second

// ErrNoPublicEndpoint reports that no usable public endpoint exists: nothing is
// configured, no environment override is set, and public-address detection
// failed. Status may still render the documented loopback fallback, but a
// generated client profile must never carry it (issue #354).
var ErrNoPublicEndpoint = errors.New("no public endpoint available: set vpn.public_endpoint or VPN_PUBLIC_ENDPOINT/PUBLIC_IP; public address detection failed")

// portalHostFlight is one shared detection. Its result belongs to the flight
// itself: the leader writes ip/source before closing done, so a follower reads
// exactly the result of the flight it joined, never a value published by a
// different flight (issue #354).
type portalHostFlight struct {
	done   chan struct{}
	ip     string
	source string
	// seams are the detector/dial functions captured when this flight was
	// admitted, so the detached flight goroutine never reads the package-level
	// test seams after the admitting call has returned.
	seams portalHostProbeSeams
}

// portalHostProbeSeams is the detection chain's injectable boundary.
type portalHostProbeSeams struct {
	externalIP   func(context.Context) string
	outboundDial func(network, address string, timeout time.Duration) (net.Conn, error)
}

func currentPortalHostProbeSeams() portalHostProbeSeams {
	return portalHostProbeSeams{externalIP: externalIPDetector, outboundDial: outboundDial}
}

// portalHostEntry is the outcome of entering the discovery state, decided in one
// critical section: an already-known result, or the flight this caller leads or
// joined.
type portalHostEntry struct {
	ip      string
	source  string
	decided bool
	leader  bool
	flight  *portalHostFlight
}

// portalHostDiscovery is the Service's portal host detection state.
//
// It is guarded by its own mutex and never by Service.mu: endpoint resolution
// runs after GetStatus releases the service lock, because detection can block
// on external HTTP for many seconds and must not delay ingress admission
// (issue #354).
type portalHostDiscovery struct {
	mu            sync.Mutex
	cached        string            // validated global-unicast result (positive cache)
	negativeUntil time.Time         // failures are suppressed until this deadline
	inflight      *portalHostFlight // the flight currently running, or nil
	// waitHookForTest runs when a caller waits on a flight, so a test can prove
	// the join deterministically; startsFlight marks the caller that admitted it
	// (that caller is a waiter too, since the flight runs on its own goroutine).
	// Production leaves it nil.
	waitHookForTest func(startsFlight bool)
}

// Endpoint sources for observability (issue #71 requirement 4).
const (
	endpointSourceConfigured = "configured"
	endpointSourceEnv        = "env"
	endpointSourceIPService  = "detected(ip-service)"
	endpointSourceOutbound   = "detected(outbound-interface)"
	endpointSourceFallback   = "fallback(127.0.0.1)"
	// endpointSourcePending marks an auto-detection that has been admitted but
	// has no result yet. It is never logged as a resolved source.
	endpointSourcePending = "pending"
)

// sanitizeLogValue makes untrusted text safe for single-line logs: control
// characters (including CR/LF used to forge log lines) become visible
// escapes. Applied to response bodies and externally supplied endpoint
// values before they reach the log.
func sanitizeLogValue(s string) string {
	if s == "" {
		return s
	}
	replaced := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '\\'
		}
		return r
	}, s)
	if len(replaced) > 96 {
		replaced = replaced[:93] + "..."
	}
	return replaced
}

// vpnDebugf logs opt-in debug detail: emitted only when VPN_DEBUG is set.
// internal/vpn has no leveled logger; per-attempt detection noise stays
// behind this gate so default logs carry the single INFO source line.
func vpnDebugf(format string, args ...any) {
	if os.Getenv("VPN_DEBUG") == "" {
		return
	}
	// #nosec G706 -- format strings are compile-time constants inside this
	// file; variable arguments are validated IPs, fixed endpoint URLs, or
	// sanitized via sanitizeLogValue before reaching this wrapper.
	log.Printf(format, args...)
}

// logWriter returns the standard logger's current output writer so tests
// can capture endpoint-source log lines.
func logWriter() io.Writer {
	return log.Writer()
}

// detectPortalHostIPFallback runs the detection chain and reports which
// source produced the result (issue #71 observability). It returns "" with
// endpointSourceFallback when every stage fails; callers treat "" as
// failure and fall back to 127.0.0.1 without caching.
func detectPortalHostIPFallback(ctx context.Context) (string, string) {
	return detectPortalHostIPWithSeams(ctx, currentPortalHostProbeSeams())
}

func detectPortalHostIPWithSeams(ctx context.Context, seams portalHostProbeSeams) (string, string) {
	if seams.externalIP != nil {
		if ip := seams.externalIP(ctx); ip != "" {
			// Trust boundary: whatever the detector (or its test seam)
			// returns is only usable if it is a validated global-unicast
			// address; anything else counts as detection failure (issue #71).
			if isPublicIP(net.ParseIP(ip)) {
				return ip, endpointSourceIPService
			}
			vpnDebugf("[vpn] portal host detection: ip-service returned non-public %q; rejected", sanitizeLogValue(ip))
		}
	}
	if ip := detectOutboundInterfaceIPWithDial(seams.outboundDial); ip != "" {
		return ip, endpointSourceOutbound
	}
	return "", endpointSourceFallback
}

// isPublicIP reports whether ip is a validated global-unicast address:
// not loopback, unspecified, multicast/broadcast, link-local, private
// (RFC1918), or CGNAT 100.64.0.0/10 (issue #71 requirement 1).
func isPublicIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return false
	}
	// net.IP.IsPrivate does not cover carrier-grade NAT 100.64.0.0/10;
	// the live incident showed container/network ranges in that space.
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] < 128 {
		return false
	}
	return true
}

func detectExternalPublicIP(ctx context.Context) string {
	endpoints := ipServiceEndpoints

	client := &http.Client{
		Timeout: 2 * time.Second,
	}

	// Issue #71: the observed failure was both services failing once during
	// a boot window while egress came up seconds later. Retry the endpoint
	// list with a short backoff; total worst case stays bounded.
	for attempt := 1; attempt <= ipServiceAttempts; attempt++ {
		for _, ep := range endpoints {
			// Per-attempt timeout: 2s each, as before the retry loop.
			lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			req, err := http.NewRequestWithContext(lookupCtx, http.MethodGet, ep, nil)
			if err != nil {
				cancel()
				continue
			}
			// #nosec G107 -- fixed public IP detection endpoints
			resp, err := client.Do(req)
			if err != nil {
				cancel()
				vpnDebugf("[vpn] public IP detection: %s attempt %d failed: %v", ep, attempt, err)
				continue
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
			_ = resp.Body.Close()
			cancel()
			if err != nil {
				vpnDebugf("[vpn] public IP detection: %s attempt %d read failed: %v", ep, attempt, err)
				continue
			}
			ipStr := strings.TrimSpace(string(body))
			if parsed := net.ParseIP(ipStr); parsed != nil && isPublicIP(parsed) {
				return ipStr
			}
			vpnDebugf("[vpn] public IP detection: %s attempt %d returned unusable body %q", ep, attempt, sanitizeLogValue(ipStr))
		}
		if attempt < ipServiceAttempts {
			select {
			case <-ctx.Done():
				return ""
			case <-time.After(time.Duration(attempt) * ipServiceRetryBackoff):
			}
		}
	}
	return ""
}

func detectOutboundInterfaceIP() string {
	return detectOutboundInterfaceIPWithDial(outboundDial)
}

func detectOutboundInterfaceIPWithDial(dial func(network, address string, timeout time.Duration) (net.Conn, error)) string {
	// Issue #71: the UDP dial to 8.8.8.8:80 returns the container's local
	// IP inside Docker (observed: 172.19.0.3). Only a validated global
	// unicast address may leave this function; anything else is treated
	// as detection failure.
	if dial == nil {
		dial = net.DialTimeout
	}
	conn, err := dial("udp", "8.8.8.8:80", 500*time.Millisecond)
	if err != nil {
		vpnDebugf("[vpn] outbound interface detection: UDP dial failed: %v", err)
		return ""
	}
	defer conn.Close()
	udpAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || udpAddr.IP == nil {
		return ""
	}
	localIP := udpAddr.IP
	if !isPublicIP(localIP) {
		vpnDebugf("[vpn] outbound interface detection: rejected non-public local address %s", localIP)
		return ""
	}
	return localIP.String()
}

func formatEndpoint(val string, defaultPort int) string {
	val = strings.TrimSpace(val)
	if val == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(val); err == nil {
		return val
	}
	cleanVal := strings.Trim(val, "[]")
	return net.JoinHostPort(cleanVal, strconv.Itoa(defaultPort))
}

func resolveClientEndpointInternal(ctx context.Context, s *Service, cfg *models.VPNConfig, listenPort int) string {
	endpoint, _ := resolveClientEndpointWithSource(ctx, s, cfg, listenPort)
	return endpoint
}

// resolveExplicitClientEndpoint applies the first two endpoint stages —
// configured, then environment — shared by the waiting and non-waiting
// resolvers so their precedence can never drift. ok is false when neither
// stage has a value and auto-detection is the remaining decision.
func resolveExplicitClientEndpoint(cfg *models.VPNConfig, listenPort int) (endpoint, source string, ok bool) {
	// 1. Configured cfg.PublicEndpoint
	if cfg != nil && strings.TrimSpace(cfg.PublicEndpoint) != "" {
		logEndpointSource(endpointSourceConfigured, cfg.PublicEndpoint)
		return formatEndpoint(cfg.PublicEndpoint, listenPort), endpointSourceConfigured, true
	}

	// 2. Environment variables: VPN_PUBLIC_ENDPOINT, PUBLIC_ENDPOINT, PUBLIC_IP
	for _, envKey := range []string{"VPN_PUBLIC_ENDPOINT", "PUBLIC_ENDPOINT", "PUBLIC_IP"} {
		if envVal := strings.TrimSpace(os.Getenv(envKey)); envVal != "" {
			logEndpointSource(endpointSourceEnv, envVal)
			return formatEndpoint(envVal, listenPort), endpointSourceEnv, true
		}
	}
	return "", "", false
}

// resolveClientEndpointWithSource applies the documented endpoint precedence —
// configured, environment, detected, fallback — and reports which stage answered
// so a consumer can refuse the loopback placeholder (issue #354).
func resolveClientEndpointWithSource(ctx context.Context, s *Service, cfg *models.VPNConfig, listenPort int) (string, string) {
	if endpoint, source, ok := resolveExplicitClientEndpoint(cfg, listenPort); ok {
		return endpoint, source
	}

	// 3. Portal Host Auto-Detection (validated public IPs only; see #71)
	var hostIP, source string
	if s != nil {
		hostIP, source = s.detectPortalHostIP(ctx)
	} else {
		hostIP, source = detectPortalHostIPFallback(ctx)
	}
	if hostIP == "" {
		hostIP = "127.0.0.1"
	}
	logEndpointSource(source, hostIP)
	return net.JoinHostPort(hostIP, strconv.Itoa(listenPort)), source
}

// resolveKnownClientEndpoint resolves the endpoint for the bounded shared
// viewer status sample. Precedence is identical to
// resolveClientEndpointWithSource, but the optional auto-detection stage never
// blocks: when no result is known yet the detection flight is admitted (or
// joined) and the endpoint is reported as unknown instead of holding the
// known local listener/forwarder state behind public-IP discovery.
func resolveKnownClientEndpoint(_ context.Context, s *Service, cfg *models.VPNConfig, listenPort int) string {
	return resolveKnownClientEndpointInternal(s, cfg, listenPort)
}

func resolveKnownClientEndpointInternal(s *Service, cfg *models.VPNConfig, listenPort int) string {
	if endpoint, _, ok := resolveExplicitClientEndpoint(cfg, listenPort); ok {
		return endpoint
	}
	if s == nil {
		return ""
	}
	hostIP, source := s.detectPortalHostIPAvailable()
	if hostIP == "" {
		if source != endpointSourceFallback {
			// Discovery was admitted/joined but has not answered yet. Reporting
			// the loopback fallback here would present an unresolved question as
			// a detected failure, so leave the endpoint unknown.
			return ""
		}
		hostIP = "127.0.0.1"
	}
	logEndpointSource(source, hostIP)
	return net.JoinHostPort(hostIP, strconv.Itoa(listenPort))
}

// resolveClientConfigEndpoint resolves the endpoint a generated client profile
// may carry. The loopback placeholder is a status-only fallback: a profile that
// says 127.0.0.1 makes the client dial its own machine, so a failed detection is
// reported instead of rendered (issue #354).
func (s *Service) resolveClientConfigEndpoint(ctx context.Context, cfg *models.VPNConfig, listenPort int) (string, error) {
	endpoint, source := resolveClientEndpointWithSource(ctx, s, cfg, listenPort)
	if source == endpointSourceFallback {
		return "", ErrNoPublicEndpoint
	}
	return endpoint, nil
}

// lastEndpointSource/lastEndpointValue back the issue #71 observability
// line: log once per source change, not per resolve (cache hits must not
// spam). atomic.Pointer[string] is swap-only, so no ABA hazard.
var (
	lastEndpointSource atomic.Pointer[string]
	lastEndpointValue  atomic.Pointer[string]
)

// logEndpointSource emits the observability line required by issue #71:
// one INFO line whenever the resolved (source, value) pair changes, and a
// debug line (VPN_DEBUG-gated) otherwise, so cache hits and steady-state
// fallback resolves don't spam the log.
func logEndpointSource(source, value string) {
	value = sanitizeLogValue(value)
	prevSrc := lastEndpointSource.Swap(&source)
	prevVal := lastEndpointValue.Swap(&value)
	unchanged := prevSrc != nil && *prevSrc == source && prevVal != nil && *prevVal == value
	if unchanged {
		vpnDebugf("[vpn] client endpoint source: %s (%s) (unchanged)", source, value)
		return
	}
	// #nosec G706 -- source is a compile-time endpointSource* constant and
	// value passed through sanitizeLogValue above (control characters
	// including CR/LF replaced with escapes), so log lines cannot be forged.
	log.Printf("[vpn] client endpoint source: %s (%s)", source, value)
}

// detectPortalHostIP resolves the portal host address for endpoint stage 3.
//
// Issue #71: only validated global-unicast results are cached, so a bad value
// can never be pinned for the process lifetime. Issue #354: a failed detection
// is remembered for publicIPNegativeCacheTTL and concurrent callers share one
// in-flight detection, so repeated status polls cannot each launch the
// expensive chain. It touches only discovery state, never Service.mu, so
// external detection cannot delay ingress admission.
//
// The caller's context bounds only this caller's own wait. The detection runs in
// its own goroutine under a context the detector owns (see runPortalHostFlight),
// so a request that ends mid-detection neither fails the result for anyone else
// nor stays trapped waiting for work it can no longer use.
func (s *Service) detectPortalHostIP(ctx context.Context) (string, string) {
	if s == nil {
		return detectPortalHostIPFallback(ctx)
	}
	entry := s.enterPortalHostDiscovery()
	if entry.decided {
		return entry.ip, entry.source
	}
	s.launchPortalHostFlight(entry)
	// Every caller waits on the flight with its own request context: the leader
	// included, so ending any request's context ends only that request's wait.
	return s.awaitPortalHostFlight(ctx, entry.flight, entry.leader)
}

// detectPortalHostIPAvailable is the non-blocking counterpart of
// detectPortalHostIP for callers that cannot wait for discovery. It returns a
// decided cache/negative-window answer, starts or joins the shared flight when
// the question is still open, and reports endpointSourcePending when the
// answer is not known yet.
func (s *Service) detectPortalHostIPAvailable() (string, string) {
	if s == nil {
		return "", endpointSourcePending
	}
	entry := s.enterPortalHostDiscovery()
	if entry.decided {
		return entry.ip, entry.source
	}
	s.launchPortalHostFlight(entry)
	return "", endpointSourcePending
}

// launchPortalHostFlight starts the shared detection flight on its own
// goroutine when this caller admitted it. The flight owns its lifetime:
// its context is detached from the request that happened to admit it, and it
// terminates on its own budget rather than on any caller's cancellation
// (issue #354 review findings #354-R2-01 and G118).
func (s *Service) launchPortalHostFlight(entry portalHostEntry) {
	if !entry.leader {
		return
	}
	flightCtx, cancelFlight := context.WithTimeout(context.Background(), portalHostDetectionTimeout)
	go func() {
		defer cancelFlight()
		s.runPortalHostFlight(flightCtx, entry.flight)
	}()
}

// enterPortalHostDiscovery decides how this caller participates in detection.
//
// The positive cache, the negative window and flight admission are evaluated in
// ONE critical section. A caller that arrives while another flight publishes
// therefore sees either the filled cache or that flight, never a stale "empty"
// that would admit a second detection for an already-answered question.
func (s *Service) enterPortalHostDiscovery() portalHostEntry {
	s.publicIP.mu.Lock()
	defer s.publicIP.mu.Unlock()
	if ip := s.publicIP.cached; ip != "" {
		return portalHostEntry{ip: ip, source: endpointSourceIPService, decided: true}
	}
	if time.Now().Before(s.publicIP.negativeUntil) {
		return portalHostEntry{ip: "", source: endpointSourceFallback, decided: true}
	}
	if flight := s.publicIP.inflight; flight != nil {
		return portalHostEntry{flight: flight}
	}
	flight := &portalHostFlight{done: make(chan struct{}), seams: currentPortalHostProbeSeams()}
	s.publicIP.inflight = flight
	return portalHostEntry{flight: flight, leader: true}
}

// awaitPortalHostFlight waits for the flight this caller joined and reports that
// flight's own result. The caller's cancellation ends only its own wait: it
// publishes nothing and leaves the flight running for the callers still waiting,
// including when the caller is the one that started it.
func (s *Service) awaitPortalHostFlight(ctx context.Context, flight *portalHostFlight, startsFlight bool) (string, string) {
	s.publicIP.mu.Lock()
	hook := s.publicIP.waitHookForTest
	s.publicIP.mu.Unlock()
	if hook != nil {
		hook(startsFlight)
	}
	select {
	case <-flight.done:
		return flight.ip, flight.source
	case <-ctx.Done():
		return "", endpointSourceFallback
	}
}

// runPortalHostFlight performs one detection on its own goroutine under the
// flight-owned context its caller created, then publishes to the callers that
// joined it.
//
// The flight owns the result: it publishes exactly once, and a caller that has
// already given up is never a reason to skip publication.
//
// The context passed in is deliberately not request-scoped, so that no caller's
// deadline or cancellation can fail the shared result for anyone else (issue
// #354). Publication is deferred, so the flight is closed even when detection
// panics — and because this runs outside any request goroutine, a panic is
// recovered here rather than crashing the process that owns the HTTP server; the
// recovered panic is published as the documented failure.
func (s *Service) runPortalHostFlight(ctx context.Context, flight *portalHostFlight) {
	detected, source := "", endpointSourceFallback
	defer func() {
		if r := recover(); r != nil {
			// #nosec G706 -- the panic value is sanitized before it reaches the log.
			log.Printf("[vpn] portal host detection panic: %s", sanitizeLogValue(fmt.Sprint(r)))
			detected, source = "", endpointSourceFallback
		}
		s.finishPortalHostFlight(flight, detected, source)
	}()

	detected, source = detectPortalHostIPWithSeams(ctx, flight.seams)
}

// finishPortalHostFlight publishes a flight's own result to the callers that
// joined it, records the caches and closes the flight. A validated public
// address becomes the positive cache; any other result starts the bounded
// negative window and is reported as the documented fallback.
func (s *Service) finishPortalHostFlight(flight *portalHostFlight, detected, source string) {
	s.publicIP.mu.Lock()
	if isPublicIP(net.ParseIP(detected)) {
		s.publicIP.cached = detected
		s.publicIP.negativeUntil = time.Time{}
	} else {
		detected, source = "", endpointSourceFallback
		s.publicIP.negativeUntil = time.Now().Add(publicIPNegativeCacheTTL)
	}
	flight.ip, flight.source = detected, source
	if s.publicIP.inflight == flight {
		s.publicIP.inflight = nil
	}
	close(flight.done)
	s.publicIP.mu.Unlock()
}

func (s *Service) resolveClientEndpoint(ctx context.Context, cfg *models.VPNConfig, listenPort int) string {
	return resolveClientEndpointInternal(ctx, s, cfg, listenPort)
}

// ResolveClientEndpoint resolves the public endpoint for the Load Balancer entry point.
func (s *Service) ResolveClientEndpoint(ctx context.Context) string {
	s.mu.RLock()
	cfg := s.cfg
	listenPort := 51820
	if cfg != nil && cfg.ListenPort > 0 {
		listenPort = cfg.ListenPort
	}
	s.mu.RUnlock()
	return s.resolveClientEndpoint(ctx, cfg, listenPort)
}
