package vpn

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg/health"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/policy"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel"
)

// isRealProbeFunc reports whether fn is one of the production probe implementations
// rather than an offline test mock closure.
func isRealProbeFunc(fn tunnel.ProbeFunc) bool {
	if fn == nil {
		return false
	}
	p := reflect.ValueOf(fn).Pointer()
	return p == reflect.ValueOf(health.ProbeAWGEndpointRange).Pointer() ||
		p == reflect.ValueOf(health.ProbeAWGEndpoint).Pointer()
}

// SetProbeFunc sets the health probe function for testing or customized reachability probing.
// When an offline mock probe closure is supplied, a default offline canary is installed
// unless a custom canary probe function has already been set or real probing is requested.
// Custom canaries are preserved; use SetCanaryProbeFunc(nil) afterward to test real probing.
// Production constructors must configure HealthProber directly instead.
func (s *Service) SetProbeFunc(fn tunnel.ProbeFunc) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.prober != nil {
		s.prober.SetProbeFunc(fn)
		// Service-level probe setters share s.mu, preserving custom fixture overrides.
		if isRealProbeFunc(fn) {
			s.prober.SetCanaryProbeFunc(nil)
		} else if fn != nil && s.prober.GetCanaryProbeFunc() == nil {
			s.prober.SetCanaryProbeFunc(func(context.Context, *models.BackendTunnel) error {
				return nil
			})
		}
	}
}

// SetProxyProbeFuncsForTest configures the protocol health probe test fixtures.
func (s *Service) SetProxyProbeFuncsForTest(vless tunnel.VLESSProbeFunc, naive tunnel.NaiveProbeFunc) {
	if s.prober == nil {
		return
	}
	s.prober.SetVLESSProbeFunc(vless)
	s.prober.SetNaiveProbeFunc(naive)
}

// SetProxyTrafficProbeFuncForTest configures the proxy application-traffic
// qualification fixture used to verify the enrollment lifecycle.
func (s *Service) SetProxyTrafficProbeFuncForTest(fn tunnel.ProxyTrafficProbeFunc) {
	if s.prober == nil {
		return
	}
	s.prober.SetProxyTrafficProbeFunc(fn)
}

// SetBackendDeviceForTest sets a backend device for testing.
func (s *Service) SetBackendDeviceForTest(tunID int64, dev BackendDevice) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.backendDevices == nil {
		s.backendDevices = make(map[int64]BackendDevice)
	}
	s.backendDevices[tunID] = dev
}

// SetBackendDeviceEndpointForTest sets the recorded endpoint for a backend device for testing.
func (s *Service) SetBackendDeviceEndpointForTest(tunID int64, endpoint string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.backendDeviceEndpoints == nil {
		s.backendDeviceEndpoints = make(map[int64]string)
	}
	s.backendDeviceEndpoints[tunID] = endpoint
}

// GetBackendDeviceForTest returns the backend device for a tunnel ID.
func (s *Service) GetBackendDeviceForTest(tunID int64) BackendDevice {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.backendDevices == nil {
		return nil
	}
	return s.backendDevices[tunID]
}

// GetBackendDeviceEndpointForTest returns the recorded endpoint for a backend device for testing.
func (s *Service) GetBackendDeviceEndpointForTest(tunID int64) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.backendDeviceEndpoints == nil {
		return ""
	}
	return s.backendDeviceEndpoints[tunID]
}

// ProbeTunnel probes a tunnel using the service's health prober.
func (s *Service) ProbeTunnel(ctx context.Context, t *models.BackendTunnel) (int64, error) {
	if s.prober == nil {
		return 0, errors.New("health prober not initialized")
	}
	return s.prober.ProbeTunnel(ctx, t)
}

// SelfHealSweep sweeps auto-disabled backend tunnels and attempts to recover them.
func (s *Service) SelfHealSweep(ctx context.Context) int {
	s.mu.RLock()
	prober := s.prober
	s.mu.RUnlock()

	if prober == nil {
		return 0
	}
	return prober.SelfHealSweep(ctx)
}

// SetHealthProber sets a custom health prober instance.
func (s *Service) SetHealthProber(prober *tunnel.HealthProber) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prober = prober
	if s.prober != nil {
		s.prober.SetOnActiveHook(func(ctx context.Context, t *models.BackendTunnel) error {
			return s.ensureBackendDeviceAttached(ctx, t)
		})
		s.prober.SetOnSelfHealHook(func(ctx context.Context, t *models.BackendTunnel) error {
			return s.EnableBackend(tunnel.ContextWithSelfHealing(ctx), t.ServerID)
		})
	}
}

// SetEnsureDevicePreLockHook sets a hook called immediately before acquiring s.mu in ensureBackendDeviceAttached.
func (s *Service) SetEnsureDevicePreLockHook(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureDevicePreLockHook = fn
}

// SetUpdateBackendServerHostPreLockHook sets a hook called immediately before acquiring s.mu in UpdateBackendServerHost.
func (s *Service) SetUpdateBackendServerHostPreLockHook(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updateBackendServerHostPreLockHook = fn
}

// SetUpdateServerHostPreLockHook is an alias for SetUpdateBackendServerHostPreLockHook.
func (s *Service) SetUpdateServerHostPreLockHook(fn func()) {
	s.SetUpdateBackendServerHostPreLockHook(fn)
}

// SetUpdateBackendServerHostErrorForTest sets an error to be returned by UpdateBackendServerHost for testing.
func (s *Service) SetUpdateBackendServerHostErrorForTest(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updateBackendServerHostErr = err
}

// SetUpdateBackendServerPublicKeyPreLockHook sets a hook called immediately before acquiring s.mu in UpdateBackendServerPublicKey.
func (s *Service) SetUpdateBackendServerPublicKeyPreLockHook(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publicKeyUpdateSeams.preLockHook = fn
}

// SetUpdateBackendServerPublicKeyErrorForTest sets an error to be returned by UpdateBackendServerPublicKey for testing.
func (s *Service) SetUpdateBackendServerPublicKeyErrorForTest(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publicKeyUpdateSeams.err = err
}

// SetTunnelEnabledHookForTest sets a test hook for SetTunnelEnabled on the pool.
func (s *Service) SetTunnelEnabledHookForTest(fn func(ctx context.Context, serverID int64, enabled bool, disableReason string) error) {
	if s == nil || s.pool == nil {
		return
	}
	s.pool.SetSetTunnelEnabledHookForTest(fn)
}

// SetTunnelPublicKeyHookForTest sets a test hook for SetTunnelPublicKey on the pool.
func (s *Service) SetTunnelPublicKeyHookForTest(fn func(ctx context.Context, tunnelID int64, publicKey string) error) {
	if s == nil || s.pool == nil {
		return
	}
	s.pool.SetSetTunnelPublicKeyHookForTest(fn)
}

// SetDeleteBackendErrorForTest sets an error to be returned by DeleteBackend for testing.
func (s *Service) SetDeleteBackendErrorForTest(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleteBackendErr = err
}

// SetEnableBackendPreAddTunnelHookForTest sets a hook called immediately before calling pool.AddTunnel in EnableBackend.
func (s *Service) SetEnableBackendPreAddTunnelHookForTest(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enableBackendPreAddTunnelHook = fn
}

// SetEnableBackendPostAddTunnelHookForTest sets a hook called immediately after calling pool.AddTunnel in EnableBackend.
func (s *Service) SetEnableBackendPostAddTunnelHookForTest(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enableBackendPostAddTunnelHook = fn
}

// SetSyncBackendForwarderHookForTest sets a test hook called inside syncBackendForwarderOnHostUpdateLocked.
func (s *Service) SetSyncBackendForwarderHookForTest(fn func() error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncBackendForwarderHook = fn
}

// SetTunnelEndpointHookForTest sets a test hook for SetTunnelEndpoint on the pool.
func (s *Service) SetTunnelEndpointHookForTest(fn func(ctx context.Context, tunnelID int64, endpoint string) error) {
	if s == nil || s.pool == nil {
		return
	}
	s.pool.SetSetTunnelEndpointHookForTest(fn)
}

// policyActivationHookForTest, when set, runs at the very start of
// StartPolicyRouting, before any activation work. Tests in other packages install
// it to hold one settings mutation inside its activation while a second mutation is
// attempted, which is the schedule the settings-mutation boundary has to serialize.
// Production leaves it nil.
var policyActivationHookForTest func()

// SetPolicyActivationHookForTest installs the activation-entry hook and returns a
// function that restores the previous value. Test-only.
func SetPolicyActivationHookForTest(fn func()) func() {
	previous := policyActivationHookForTest
	policyActivationHookForTest = fn
	return func() { policyActivationHookForTest = previous }
}

// SetWANDeviceFactoryForTest substitutes the production WAN device constructor and
// returns a function that restores the production one. Tests in other packages that
// drive the real policy settings path install a mock packet device so activation can
// proceed without a TUN capability. Test-only.
func SetWANDeviceFactoryForTest(fn func(name string) (forwarder.PacketDevice, error)) func() {
	previous := newProductionWANDevice
	if fn != nil {
		newProductionWANDevice = fn
	}
	return func() { newProductionWANDevice = previous }
}

// SetDestinationClassifierFactoryForTest substitutes the production address
// classifier constructor and returns a function that restores it. A nil fn
// restores the production constructor, so a caller can name "the real authority"
// explicitly rather than relying on the previous value.
//
// It exists so a test can model a host whose committed routing authority is
// unusable, which is the only state activation may refuse. Test-only.
func SetDestinationClassifierFactoryForTest(fn func(*policy.InventoryOverride) forwarder.DestinationClassifier) func() {
	previous := newDestinationClassifier
	if fn == nil {
		fn = buildDestinationClassifier
	}
	newDestinationClassifier = fn
	return func() { newDestinationClassifier = previous }
}

// DestinationClassifierForTest exposes the address classifier installed on the
// packet path, so a test in another package can assert what an activated data
// path actually consults. Test-only.
func (s *Service) DestinationClassifierForTest() forwarder.DestinationClassifier {
	if s == nil || s.forwarder == nil {
		return nil
	}
	return s.forwarder.DestinationClassifier()
}

// SetForwarderForTest installs a forwarder on the service for tests outside
// this package that need a real route inventory and route-pressure observation.
// Test-only.
func (s *Service) SetForwarderForTest(f *forwarder.Forwarder) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.forwarder = f
	s.mu.Unlock()
}

// SetPolicySyncerForTest registers a policy syncer as the service's live policy
// runtime, so handlers exercising the sync endpoint can drive the
// already-running branch without a real fetch. It is test-only and exists because
// the policy runtime registry is package-private.
func (s *Service) SetPolicySyncerForTest(syncer *policy.Syncer) {
	policyRuntimeMu.Lock()
	defer policyRuntimeMu.Unlock()
	policyRuntimes[s] = &policyRuntime{syncer: syncer}
}

// SetPortalHostDetectionWaitHookForTest installs a hook that runs when a caller
// waits on a detection flight, so a test can prove which callers are waiting
// without sleeps. startsFlight reports whether this caller is the one that
// admitted the flight (the flight itself now runs on its own goroutine, so the
// caller that started it is a waiter too). It returns a function that restores
// the previous hook. Test-only.
func (s *Service) SetPortalHostDetectionWaitHookForTest(fn func(startsFlight bool)) func() {
	s.publicIP.mu.Lock()
	previous := s.publicIP.waitHookForTest
	s.publicIP.waitHookForTest = fn
	s.publicIP.mu.Unlock()
	return func() {
		s.publicIP.mu.Lock()
		s.publicIP.waitHookForTest = previous
		s.publicIP.mu.Unlock()
	}
}

// CachedPortalHostIPForTest reports the validated public IP currently cached
// for portal host detection ("" when nothing validated is cached), so a test
// can assert that only validated addresses are cached. Test-only.
func (s *Service) CachedPortalHostIPForTest() string {
	s.publicIP.mu.Lock()
	defer s.publicIP.mu.Unlock()
	return s.publicIP.cached
}

// ExpirePortalHostIPNegativeCacheForTest ends the current negative-cache
// window, so a test can prove the next resolve retries detection instead of
// waiting out publicIPNegativeCacheTTL. Test-only.
func (s *Service) ExpirePortalHostIPNegativeCacheForTest() {
	s.publicIP.mu.Lock()
	s.publicIP.negativeUntil = time.Time{}
	s.publicIP.mu.Unlock()
}

// PortalHostDetectionInFlightForTest reports whether a detection flight is
// currently registered on this service, so a test can prove that a caller which
// gives up does not leave a flight open. Test-only.
func (s *Service) PortalHostDetectionInFlightForTest() bool {
	s.publicIP.mu.Lock()
	defer s.publicIP.mu.Unlock()
	return s.publicIP.inflight != nil
}

// SetPortalHostDetectorForTest swaps the public-IP detector seam and returns a
// restore function, so a test in another package can hold the optional public
// address discovery at a known point. Test-only.
func SetPortalHostDetectorForTest(fn func(context.Context) string) func() {
	previous := externalIPDetector
	externalIPDetector = fn
	return func() {
		externalIPDetector = previous
	}
}
