package vpn

import "testing"

// Listener-state regressions for shared viewer status (#1056).
//
// Unavailable telemetry (no engine handle while the service reports running, or
// a failed status build) must never be presented as a confirmed stopped
// listener; the two states are distinct and ListenerRunning only reports the
// running state.

func TestListenerStateDistinguishesUnavailableFromStopped(t *testing.T) {
	cases := []struct {
		name     string
		inputs   diagnosticsInputs
		running  bool
		want     string
		wantBool bool
	}{
		{name: "stopped_service", running: false, want: ListenerStateStopped, wantBool: false},
		{name: "running_without_engine_telemetry", running: true, want: ListenerStateUnavailable, wantBool: false},
		{name: "running_with_stopped_engine", inputs: diagnosticsInputs{ingressEngine: &IngressEngine{}}, running: true, want: ListenerStateStopped, wantBool: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var status Status
			applyStatusEngine(&status, tc.inputs, tc.running)
			if status.ListenerState != tc.want {
				t.Fatalf("listener state = %q, want %q", status.ListenerState, tc.want)
			}
			if status.ListenerRunning != tc.wantBool {
				t.Fatalf("listener_running = %v, want %v for state %q", status.ListenerRunning, tc.wantBool, tc.want)
			}
			if status.EngineRunning {
				t.Fatalf("engine_running = true for listener state %q", status.ListenerState)
			}
		})
	}
}

func TestGetStatusListenerStateSeparatesUnavailableFromStopped(t *testing.T) {
	t.Setenv("VPN_PUBLIC_ENDPOINT", "203.0.113.9:51820")

	t.Run("stopped_service_is_confirmed_stopped", func(t *testing.T) {
		svc := &Service{}
		status, err := svc.GetStatus(t.Context())
		if err != nil {
			t.Fatalf("GetStatus: %v", err)
		}
		if status.ListenerState != ListenerStateStopped || status.ListenerRunning {
			t.Fatalf("stopped service listener = %q/running=%v, want stopped/false", status.ListenerState, status.ListenerRunning)
		}
	})

	t.Run("running_service_without_engine_is_unavailable", func(t *testing.T) {
		svc := &Service{}
		svc.mu.Lock()
		svc.running = true
		svc.mu.Unlock()
		status, err := svc.GetStatus(t.Context())
		if err != nil {
			t.Fatalf("GetStatus: %v", err)
		}
		if status.ListenerState != ListenerStateUnavailable || status.ListenerRunning {
			t.Fatalf("running service without engine telemetry = %q/running=%v, want unavailable/false",
				status.ListenerState, status.ListenerRunning)
		}
	})
}

func TestSharedStatusListenerStateThroughStartedService(t *testing.T) {
	svc, _, _ := startViewerEndpointServiceForTest(t)

	running, _, _, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("SharedStatus (running): %v", err)
	}
	if !running.ListenerRunning || running.ListenerState != ListenerStateRunning {
		t.Fatalf("started service listener = %q/running=%v, want running/true",
			running.ListenerState, running.ListenerRunning)
	}

	if err := svc.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	stopped, _, _, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("SharedStatus (stopped): %v", err)
	}
	if stopped.ListenerRunning || stopped.ListenerState != ListenerStateStopped {
		t.Fatalf("stopped service listener = %q/running=%v, want stopped/false",
			stopped.ListenerState, stopped.ListenerRunning)
	}
}
