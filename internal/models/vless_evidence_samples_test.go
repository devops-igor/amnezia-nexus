package models

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestVLESSTargetScanEvidenceObservationSamplePresence proves the decoder
// distinguishes truly omitted legacy counters from an explicitly supplied
// zero or missing Phase 5 observation sample claim.
func TestVLESSTargetScanEvidenceObservationSamplePresence(t *testing.T) {
	decode := func(t *testing.T, body string) VLESSTargetScanEvidence {
		t.Helper()
		var evidence VLESSTargetScanEvidence
		if err := json.Unmarshal([]byte(body), &evidence); err != nil {
			t.Fatalf("decode evidence: %v", err)
		}
		return evidence
	}
	t.Run("omitted legacy counters", func(t *testing.T) {
		evidence := decode(t, `{"domain":"legacy.example.test","scanned_at":"2026-12-19T10:00:00Z"}`)
		if evidence.ObservationSamplesSpecified() {
			t.Fatalf("omitted counters marked specified: %+v", evidence)
		}
	})
	t.Run("explicit zero counters", func(t *testing.T) {
		evidence := decode(t, `{"domain":"zero.example.test","observation_count":0,"success_count":0}`)
		if !evidence.ObservationSamplesSpecified() {
			t.Fatalf("explicit zero counters marked omitted: %+v", evidence)
		}
		if evidence.ObservationCount != 0 || evidence.SuccessCount != 0 {
			t.Fatalf("counts = %d/%d, want explicit zero", evidence.ObservationCount, evidence.SuccessCount)
		}
	})
	t.Run("one omitted counter is a missing sample claim", func(t *testing.T) {
		for _, body := range []string{
			`{"domain":"a.example.test","observation_count":3}`,
			`{"domain":"a.example.test","success_count":3}`,
			`{"domain":"a.example.test","Observation_Count":0,"SUCCESS_COUNT":0}`,
		} {
			if evidence := decode(t, body); !evidence.ObservationSamplesSpecified() {
				t.Fatalf("payload %s marked legacy", body)
			}
		}
	})
	t.Run("positive counters and nonzero literals are specified", func(t *testing.T) {
		evidence := decode(t, `{"domain":"good.example.test","observation_count":3,"success_count":3}`)
		if !evidence.ObservationSamplesSpecified() || evidence.ObservationCount != 3 || evidence.SuccessCount != 3 {
			t.Fatalf("valid positive evidence = %+v", evidence)
		}
		if (&VLESSTargetScanEvidence{ObservationCount: 3}).ObservationSamplesSpecified() != true {
			t.Fatal("nonzero observation count treated as omitted")
		}
		if (&VLESSTargetScanEvidence{}).ObservationSamplesSpecified() {
			t.Fatal("zero literal treated as specified")
		}
	})
	t.Run("nested install request preserves presence", func(t *testing.T) {
		body := `{"protocol":"vless","port":"443","vless_options":{"server_name":"nested.example.test","scan_evidence":{"domain":"nested.example.test","observation_count":0,"success_count":0}}}`
		var request InstallProtocolRequest
		if err := json.Unmarshal([]byte(body), &request); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if request.VLESSOptions == nil || request.VLESSOptions.ScanEvidence == nil {
			t.Fatal("nested scan evidence missing")
		}
		if !request.VLESSOptions.ScanEvidence.ObservationSamplesSpecified() {
			t.Fatal("nested explicit zero did not survive the install decoder")
		}
	})
	t.Run("malformed payload fails decode", func(t *testing.T) {
		var evidence VLESSTargetScanEvidence
		err := json.Unmarshal([]byte(`{"domain":"bad.example.test","observation_count":"not-a-number"}`), &evidence)
		if err == nil || !strings.Contains(err.Error(), "cannot unmarshal") {
			t.Fatalf("error = %v, want decode failure", err)
		}
	})
}
