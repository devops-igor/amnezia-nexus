package handlers

import (
	"errors"
	"reflect"
	"testing"
)

// TestRecordProtocolStatus_AcceptsOnlyExplicitAnswers pins the ordinary
// manager-answer projector: valid explicit answers survive with their
// metadata, while an error, partial data, an empty answer and a
// running-list-only miss all become exactly the protocol-scoped unknown marker.
func TestRecordProtocolStatus_AcceptsOnlyExplicitAnswers(t *testing.T) {
	type testCase struct {
		name     string
		proto    string
		status   map[string]any
		err      error
		wantKeep bool
	}
	cases := []testCase{
		{
			name:     "vless_running_with_metadata",
			proto:    "vless",
			status:   map[string]any{"container_running": true, "container_state": "running", "port": 443, "clients_count": 2},
			wantKeep: true,
		},
		{
			name:     "vless_stopped",
			proto:    "vless",
			status:   map[string]any{"container_running": false, "container_state": "stopped"},
			wantKeep: true,
		},
		{
			name:     "vless_absent",
			proto:    "vless",
			status:   map[string]any{"container_running": false, "container_state": "absent"},
			wantKeep: true,
		},
		{
			name:   "vless_running_list_only_miss",
			proto:  "vless",
			status: map[string]any{"container_running": false},
		},
		{
			name:   "vless_missing_running_bit",
			proto:  "vless",
			status: map[string]any{"container_state": "absent"},
		},
		{
			name:   "vless_state_disagrees_with_running_bit",
			proto:  "vless",
			status: map[string]any{"container_running": true, "container_state": "absent"},
		},
		{
			name:   "vless_unknown_state_word",
			proto:  "vless",
			status: map[string]any{"container_running": false, "container_state": "maybe"},
		},
		{
			name:   "vless_state_wrong_type",
			proto:  "vless",
			status: map[string]any{"container_running": false, "container_state": 5},
		},
		{
			name:   "vless_running_bit_wrong_type",
			proto:  "vless",
			status: map[string]any{"container_running": "true", "container_state": "absent"},
		},
		{
			name:   "vless_running_state_with_false_bit",
			proto:  "vless",
			status: map[string]any{"container_running": false, "container_state": "running"},
		},
		{
			name:   "vless_empty_answer",
			proto:  "vless",
			status: map[string]any{},
		},
		{
			name:   "vless_error_with_partial_data",
			proto:  "vless",
			status: map[string]any{"container_running": true, "container_state": "running"},
			err:    errors.New("docker ps exit 1"),
		},
		{
			name:     "naive_running",
			proto:    "naive",
			status:   map[string]any{"container_running": true, "container_state": "running", "domain": "example.invalid", "port": 8443},
			wantKeep: true,
		},
		{
			name:   "naive_running_list_only_miss",
			proto:  "naive",
			status: map[string]any{"container_running": false},
		},
		{
			name:     "awg_running",
			proto:    "awg",
			status:   map[string]any{"protocol": "awg", "container_exists": true, "container_running": true, "port": 51820},
			wantKeep: true,
		},
		{
			name:     "awg_stopped",
			proto:    "awg",
			status:   map[string]any{"protocol": "awg", "container_exists": true, "container_running": false},
			wantKeep: true,
		},
		{
			name:     "awg_absent",
			proto:    "awg",
			status:   map[string]any{"protocol": "awg", "container_exists": false, "container_running": false},
			wantKeep: true,
		},
		{
			name:   "awg_partial_missing_existence",
			proto:  "awg",
			status: map[string]any{"container_running": false},
		},
		{
			name:   "awg_existence_wrong_type",
			proto:  "awg",
			status: map[string]any{"container_exists": "true", "container_running": true},
		},
		{
			name:   "awg_running_bit_wrong_type",
			proto:  "awg",
			status: map[string]any{"container_exists": true, "container_running": "true"},
		},
		{
			name:   "awg_running_without_existence",
			proto:  "awg",
			status: map[string]any{"container_exists": false, "container_running": true},
		},
		{
			name:   "awg_error_with_partial_existence",
			proto:  "awg",
			status: map[string]any{"protocol": "awg", "container_exists": true},
			err:    errors.New("docker ps failed"),
		},
		{
			name:     "telemt_own_absent_answer",
			proto:    "telemt",
			status:   map[string]any{"protocol": "telemt", "container_exists": false, "container_running": false},
			wantKeep: true,
		},
		{
			name:     "telemt_running_with_metadata",
			proto:    "telemt",
			status:   map[string]any{"protocol": "telemt", "container_exists": true, "container_running": true, "clients_count": 1},
			wantKeep: true,
		},
		{
			name:   "telemt_empty_lookup_shape",
			proto:  "telemt",
			status: map[string]any{},
		},
		{
			name:   "telemt_error_with_partial_data",
			proto:  "telemt",
			status: map[string]any{"protocol": "telemt"},
			err:    errors.New("lookup failed"),
		},
		{
			name:   "unknown_protocol_is_never_answered",
			proto:  "dns",
			status: map[string]any{"container_running": false, "container_state": "absent"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			statuses := map[string]any{}
			recordProtocolStatus(statuses, tc.proto, func() (map[string]any, error) {
				return tc.status, tc.err
			})
			got, ok := statuses[tc.proto].(map[string]any)
			if !ok {
				t.Fatalf("%s entry = %T %v, want a status map", tc.proto, statuses[tc.proto], statuses[tc.proto])
			}
			if tc.wantKeep {
				if !reflect.DeepEqual(got, tc.status) {
					t.Errorf("stored status = %v, want the explicit manager answer %v preserved", got, tc.status)
				}
				return
			}
			if len(got) != 1 || got[protocolStatusUnknownKey] != true {
				t.Errorf("stored status = %v, want exactly the status_unknown marker", got)
			}
		})
	}
}
