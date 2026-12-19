package handlers

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestCanonicalSSHIdentityProofInputs(t *testing.T) {
	const rawFingerprint = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
	const canonicalFingerprint = "SHA256:" + rawFingerprint
	for _, tc := range []struct {
		name  string
		input string
		want  string
		ok    bool
	}{
		{name: "prefixed canonical", input: canonicalFingerprint, want: canonicalFingerprint, ok: true},
		{name: "bare canonical", input: rawFingerprint, want: canonicalFingerprint, ok: true},
		{name: "trimmed whitespace", input: "  " + rawFingerprint + "  ", want: canonicalFingerprint, ok: true},
		{name: "legacy colon md5", input: "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99", ok: false},
		{name: "prefixed md5", input: "MD5:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99", ok: false},
		{name: "lowercase prefix", input: "sha256:" + rawFingerprint, ok: false},
		{name: "padded base64", input: rawFingerprint + "=", ok: false},
		{name: "wrong length", input: "SHA256:" + rawFingerprint[:42], ok: false},
		{name: "malformed base64", input: "SHA256:" + strings.Repeat("!", 43), ok: false},
		{name: "missing binding", input: "", ok: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := canonicalSSHHostFingerprint(tc.input)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("canonicalSSHHostFingerprint(%q) = %q,%t want %q,%t", tc.input, got, ok, tc.want, tc.ok)
			}
		})
	}

	for _, tc := range []struct {
		name string
		host string
		port int
		want string
		ok   bool
	}{
		{name: "default port", host: "192.0.2.10", port: 0, want: "192.0.2.10:22", ok: true},
		{name: "effective port", host: "192.0.2.10", port: 22, want: "192.0.2.10:22", ok: true},
		{name: "custom port bracketed ipv6", host: "2600:0000::9", port: 2222, want: "[2600::9]:2222", ok: true},
		{name: "bracketed literal host", host: "[2600::9]", port: 2200, want: "[2600::9]:2200", ok: true},
		{name: "hostname needs resolution", host: "panel.example.test", port: 22, want: "panel.example.test:22", ok: false},
		{name: "invalid port", host: "192.0.2.10", port: 70000, want: "192.0.2.10:70000", ok: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := canonicalScanSSHEndpoint(tc.host, tc.port)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("canonicalScanSSHEndpoint(%q,%d) = %q,%t want %q,%t", tc.host, tc.port, got, ok, tc.want, tc.ok)
			}
		})
	}

	if effectiveSSHUser("") != "root" || effectiveSSHUser("root") != "root" || effectiveSSHUser("ops") != "ops" {
		t.Fatalf("effectiveSSHUser = %q/%q/%q, want root/root/ops", effectiveSSHUser(""), effectiveSSHUser("root"), effectiveSSHUser("ops"))
	}
}

func TestScanEvidenceScopeCanonicalPanelIdentityAndInvariance(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	server := testEvidenceServer(t, db, "192.0.2.42")
	base, verified, err := h.sniEvidenceScope(t.Context(), server, scanner.EngineProfileLegacy)
	if err != nil || !verified {
		t.Fatalf("base scope verified=%t err=%v", verified, err)
	}
	if !strings.HasPrefix(base.NetworkContext, "sni-evidence-v3:") {
		t.Fatalf("base scope context = %q, want v3 prefix", base.NetworkContext)
	}

	// Field ordering and duplicate entries in the configured authorized set
	// normalize to the same digest.
	cfg := h.cfg
	cfg.RealityScanDomains = "b.example.test, a.example.test, a.example.test"
	reordered := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
	cfg.RealityScanDomains = "a.example.test,b.example.test"
	normalized := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
	if reordered != normalized {
		t.Fatalf("configured domain order/duplicates changed scope: %+v vs %+v", reordered, normalized)
	}

	// Display label and credential edits that leave the effective login and
	// trusted authenticated peer unchanged do not change the scope.
	if err := db.UpdateServer(t.Context(), server.ID, map[string]any{
		"name":     "renamed display label",
		"ssh_pass": "different-panel-credential",
	}); err != nil {
		t.Fatalf("update unrelated server fields: %v", err)
	}
	reloaded, err := db.GetServer(t.Context(), server.ID)
	if err != nil || reloaded == nil {
		t.Fatalf("reload server: %v", err)
	}
	afterLabel := mustEvidenceScope(t, h, reloaded, scanner.EngineProfileLegacy)
	if afterLabel != normalized {
		t.Fatalf("display label/credential edit changed scope: %+v vs %+v", afterLabel, normalized)
	}

	// Default and explicit root are the same effective SSH login. Another
	// login or SSH port selects a different scope.
	if err := db.UpdateServer(t.Context(), server.ID, map[string]any{"ssh_user": "root"}); err != nil {
		t.Fatal(err)
	}
	reloaded, err = db.GetServer(t.Context(), server.ID)
	if err != nil || reloaded == nil {
		t.Fatalf("reload root-login server: %v", err)
	}
	if got := mustEvidenceScope(t, h, reloaded, scanner.EngineProfileLegacy); got != normalized {
		t.Fatalf("default vs explicit root login changed scope: %+v vs %+v", got, normalized)
	}
	if err := db.UpdateServer(t.Context(), server.ID, map[string]any{"ssh_user": "ops"}); err != nil {
		t.Fatal(err)
	}
	reloaded, _ = db.GetServer(t.Context(), server.ID)
	if got := mustEvidenceScope(t, h, reloaded, scanner.EngineProfileLegacy); got == normalized {
		t.Fatalf("different effective SSH login kept the same scope: %+v", got)
	}
	if err := db.UpdateServer(t.Context(), server.ID, map[string]any{"ssh_user": "", "ssh_port": 2222}); err != nil {
		t.Fatal(err)
	}
	reloaded, _ = db.GetServer(t.Context(), server.ID)
	if got := mustEvidenceScope(t, h, reloaded, scanner.EngineProfileLegacy); got == normalized {
		t.Fatalf("different effective SSH port kept the same scope: %+v", got)
	}
}

func TestScanEvidenceScopeLiteralExclusionsMatchGenerationAssembly(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	h.cfg.RealityScanExcluded = "198.51.100.7/24, 198.51.100.0/24"
	testEvidenceServer(t, db, "192.0.2.42")
	serverIP := netip.MustParseAddr("192.0.2.42")

	excluded, unsupported, literal, err := h.scanExclusions(t.Context(), serverIP, nil)
	if err != nil || !literal || len(unsupported) != 0 {
		t.Fatalf("literal generation assembly: literal=%t unsupported=%v err=%v", literal, unsupported, err)
	}
	material, err := h.readScanExclusionMaterial(t.Context(), serverIP)
	if err != nil {
		t.Fatalf("read exclusion material: %v", err)
	}
	digestValues, verified := currentScanExclusionPrefixStrings(material)
	if !verified {
		t.Fatalf("literal exclusion material reported unverified: %+v", digestValues)
	}
	if got := canonicalPrefixStrings(excluded); !reflect.DeepEqual(got, digestValues) {
		t.Fatalf("generation exclusions %v differ from read-time scope proof %v", got, digestValues)
	}

	hostnameMaterial := material
	hostnameMaterial.hosts = append(append([]string(nil), material.hosts...), "tunnel.example.test:22")
	if _, verified := currentScanExclusionPrefixStrings(hostnameMaterial); verified {
		t.Fatal("hostname admission input was reported as a verified literal scope")
	}
}

func TestScanEvidenceScopeNarrowRequestIsNotANewNamespace(t *testing.T) {
	const candidateIP = "2600::9"
	h, db, cfg := setupTestHandlers(t)
	cfg.RealityScanDomains = "a.example.test, b.example.test"
	_, addr, signer := startScanSSHExecFixture(t, nil, func(cmd, _ string) scanExecReply {
		switch scanExecMode(cmd) {
		case "resolve":
			return scanExecReply{stdout: scanResolveJSON(t, candidateIP)}
		case "measure":
			return scanExecReply{stdout: scanMeasureJSON(t, candidateIP, scanOKFields(5, 7, 1))}
		default:
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		}
	})
	server := registerScanSSHServer(t, db, addr, signer)
	id := fmt.Sprint(server.ID)

	narrow := decodeR3ScanReport(t, realityScanRequest(t, h, id, `{"domains":["b.example.test"]}`, false))
	if narrow.Outcome != scanner.OutcomeMeasured || len(narrow.Results) != 1 ||
		narrow.Results[0].Domain != "b.example.test" || !narrow.Results[0].Recommended {
		t.Fatalf("narrowed POST = %+v, want recommended b.example.test", narrow)
	}
	hit := decodeR3ScanReport(t, realityEvidenceRequest(t, h, id))
	if hit.Outcome != scanner.OutcomeMeasured || len(hit.Results) != 1 || !hit.Results[0].Recommended {
		t.Fatalf("GET after narrowed request = %+v, want the same configured-set hit", hit)
	}
	// The request filter is not a namespace: the current configured set must
	// still equal the captured one. Changing it withholds the hit.
	cfg.RealityScanDomains = "b.example.test"
	miss := decodeR3ScanReport(t, realityEvidenceRequest(t, h, id))
	if miss.Outcome != scanner.OutcomeUnavailable || miss.Reason != "no_cached_evidence" ||
		len(miss.Results) != 0 {
		t.Fatalf("GET after configured-set change = %+v, want unavailable/no_cached_evidence", miss)
	}
}

func TestScanEvidenceAdmissionScopeCapturePolicy(t *testing.T) {
	scopeA := models.SNIEvidenceScope{ServerID: 1, EngineProfile: "legacy", DeploymentHost: "192.0.2.1", NetworkContext: "sni-evidence-v3:a"}
	scopeB := scopeA
	scopeB.NetworkContext = "sni-evidence-v3:b"

	// A preflight generation that never admitted a candidate leaves no capture.
	unused := &scanSSHLane{}
	if admission := unused.capturedAdmission(); admission != (scanEvidenceAdmission{}) {
		t.Fatalf("unused generation captured admission scope: %+v", admission)
	}

	lane := &scanSSHLane{}
	lane.recordAdmissionScopeLocked(scopeA, true)
	admission := lane.capturedAdmission()
	if !admission.captured || !admission.verified || admission.scope != scopeA {
		t.Fatalf("first admitting generation capture = %+v, want verified scope A", admission)
	}
	// A same-scope replacement generation stays cacheable.
	lane.recordAdmissionScopeLocked(scopeA, true)
	if admission := lane.capturedAdmission(); !admission.verified || admission.scope != scopeA {
		t.Fatalf("same-scope replacement capture = %+v, want verified scope A", admission)
	}
	// A generation admitting a different scope makes the scan permanently
	// non-cacheable; a later equal generation cannot restore eligibility.
	lane.recordAdmissionScopeLocked(scopeB, true)
	if admission := lane.capturedAdmission(); admission != (scanEvidenceAdmission{}) {
		t.Fatalf("different-scope generation stayed cacheable: %+v", admission)
	}
	lane.recordAdmissionScopeLocked(scopeA, true)
	if admission := lane.capturedAdmission(); admission != (scanEvidenceAdmission{}) {
		t.Fatalf("permanent non-cacheable scan became cacheable again: %+v", admission)
	}

	unverified := &scanSSHLane{}
	unverified.recordAdmissionScopeLocked(scopeA, false)
	unverified.recordAdmissionScopeLocked(scopeA, true)
	if admission := unverified.capturedAdmission(); admission != (scanEvidenceAdmission{}) {
		t.Fatalf("unverified admitting generation became cacheable later: %+v", admission)
	}
}
