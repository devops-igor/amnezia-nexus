package handlers

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
)

// The status handler acknowledges a shared sample's route-pressure observation
// only after the response body was fully written to a still-viable request. A
// failed write or a request cancelled after admission must retain the
// observation for the next viable viewer.

const (
	handlerPressurePeer = "handler-route-pressure-peer"
	handlerPressureIP   = "198.51.100.24"
)

type failingStatusWriter struct {
	header http.Header
	code   int
}

func (w *failingStatusWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *failingStatusWriter) WriteHeader(code int) { w.code = code }

func (w *failingStatusWriter) Write(p []byte) (int, error) {
	return 0, errors.New("simulated status write failure")
}

type shortStatusWriter struct {
	header http.Header
	code   int
}

func (w *shortStatusWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *shortStatusWriter) WriteHeader(code int) { w.code = code }

func (w *shortStatusWriter) Write(p []byte) (int, error) {
	if len(p) <= 1 {
		return len(p), nil
	}
	return len(p) - 1, nil
}

func handlerReturnPacket(destination string) []byte {
	p := make([]byte, 28)
	p[0] = 0x45
	p[9] = 17
	binary.BigEndian.PutUint16(p[2:4], 28)
	ip := netip.MustParseAddr(destination).As4()
	copy(p[16:20], ip[:])
	return p
}

type handlerPressureFixture struct {
	h     *Handlers
	clock *handlerSampleClock
	fwd   *forwarder.Forwarder
}

func newHandlerPressureFixture(t *testing.T) *handlerPressureFixture {
	t.Helper()
	t.Setenv("VPN_PUBLIC_ENDPOINT", "203.0.113.9:51820")
	h, _, _ := setupTestHandlers(t)
	svc := h.vpnSvc
	if svc == nil {
		t.Fatal("handler fixture has no VPN service")
	}
	clock := &handlerSampleClock{at: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	svc.ConfigureViewerSamplesForTest(vpn.ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         time.Minute,
		RequestTimeout: 2 * time.Second,
	})
	fwd, err := forwarder.NewForwarderWithLimits(nil, "192.0.2.0/24", 2, 10)
	if err != nil {
		t.Fatalf("NewForwarderWithLimits: %v", err)
	}
	svc.SetForwarderForTest(fwd)
	fwd.RegisterSession("handler-pressure-session", "handler-pressure-connection", handlerPressurePeer, handlerPressureIP, 1)
	prime := fwd.InspectRoutes()
	if len(prime) != 1 || prime[0].HasPressure {
		t.Fatalf("route pressure baseline = %+v, want one quiet route", prime)
	}
	return &handlerPressureFixture{h: h, clock: clock, fwd: fwd}
}

// triggerDrop records exactly one real queue-full drop and drains the queue so
// only the recent drop delta marks the incident once the sampling floor passes.
func (f *handlerPressureFixture) triggerDrop(t *testing.T) {
	t.Helper()
	time.Sleep(250 * time.Millisecond)
	q, ok := f.fwd.GetClientPacketChannel(handlerPressurePeer)
	if !ok {
		t.Fatal("pressure fixture has no client queue")
	}
	packet := handlerReturnPacket(handlerPressureIP)
	for i := 0; i < cap(q); i++ {
		if err := f.fwd.RouteBackendToClient(1, packet, handlerPressureIP); err != nil {
			t.Fatalf("fill queue %d: %v", i, err)
		}
	}
	if err := f.fwd.RouteBackendToClient(1, packet, handlerPressureIP); !errors.Is(err, forwarder.ErrQueueFull) {
		t.Fatalf("expected queue-full drop, got %v", err)
	}
	for len(q) > 0 {
		<-q
	}
}

// decodeHandlerStatus decodes a handler response and returns the route
// pressure counters for the fixture route.
func decodeHandlerStatus(t *testing.T, rec *httptest.ResponseRecorder) (lifetime, recent uint64) {
	t.Helper()
	var status vpn.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatalf("decode status response: %v (%s)", err, rec.Body.String())
	}
	for _, route := range status.AllRoutes {
		if route.AssignedIP == handlerPressureIP {
			return route.Drops, route.QueueFullDropsRecent
		}
	}
	t.Fatalf("status response lost route %s: %s", handlerPressureIP, rec.Body.String())
	return 0, 0
}

// nextWindowStatus crosses the sample window and the forwarder sampling floor,
// then performs one delivered status request and returns the route counts.
func (f *handlerPressureFixture) nextWindowStatus(t *testing.T) (lifetime, recent uint64) {
	t.Helper()
	f.clock.Advance(2 * time.Minute)
	time.Sleep(250 * time.Millisecond)
	rec := httptest.NewRecorder()
	f.h.VPNStatusHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("next-window status = %d: %s", rec.Code, rec.Body.String())
	}
	return decodeHandlerStatus(t, rec)
}

func assertHandlerPressure(t *testing.T, lifetime, recent, wantLifetime, wantRecent uint64) {
	t.Helper()
	if lifetime != wantLifetime || recent != wantRecent {
		t.Fatalf("route lifetime/recent drops = %d/%d, want %d/%d", lifetime, recent, wantLifetime, wantRecent)
	}
}

func TestVPNStatusHandlerRetainsRoutePressureUntilResponseDelivered(t *testing.T) {
	t.Run("failed_write_retains", func(t *testing.T) {
		f := newHandlerPressureFixture(t)
		f.triggerDrop(t)

		failed := &failingStatusWriter{}
		f.h.VPNStatusHandler(failed, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
		if failed.code != http.StatusOK {
			t.Fatalf("failed writer status = %d, want 200 headers written before body failure", failed.code)
		}

		lifetime, recent := f.nextWindowStatus(t)
		assertHandlerPressure(t, lifetime, recent, 1, 1)
	})

	t.Run("short_write_retains", func(t *testing.T) {
		f := newHandlerPressureFixture(t)
		f.triggerDrop(t)

		short := &shortStatusWriter{}
		f.h.VPNStatusHandler(short, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))

		lifetime, recent := f.nextWindowStatus(t)
		assertHandlerPressure(t, lifetime, recent, 1, 1)
	})

	t.Run("cancelled_ready_reader_retains", func(t *testing.T) {
		f := newHandlerPressureFixture(t)
		f.triggerDrop(t)

		// First attempt fails its write after the shared build consumed the
		// drop: the ready sample stays cached and the observation stays pending.
		failed := &failingStatusWriter{}
		f.h.VPNStatusHandler(failed, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))

		// A ready-sample reader whose request was cancelled after admission is
		// still served the built sample into the recorder, but the handler must
		// not acknowledge the observation for a cancelled request.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		rec := httptest.NewRecorder()
		f.h.VPNStatusHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil).WithContext(ctx))
		if rec.Code != http.StatusOK {
			t.Fatalf("cancelled ready reader status = %d: %s", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-VPN-Sample-Version") == "" {
			t.Fatalf("cancelled ready reader did not read the cached sample: %s", rec.Body.String())
		}
		sampleLifetime, sampleRecent := decodeHandlerStatus(t, rec)
		assertHandlerPressure(t, sampleLifetime, sampleRecent, 1, 1)

		lifetime, recent := f.nextWindowStatus(t)
		assertHandlerPressure(t, lifetime, recent, 1, 1)
	})

	t.Run("delivered_once_control", func(t *testing.T) {
		f := newHandlerPressureFixture(t)
		f.triggerDrop(t)

		rec := httptest.NewRecorder()
		f.h.VPNStatusHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("delivered status = %d: %s", rec.Code, rec.Body.String())
		}

		lifetime, recent := f.nextWindowStatus(t)
		assertHandlerPressure(t, lifetime, recent, 1, 0)
	})
}
