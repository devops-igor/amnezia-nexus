package handlers

import (
	"fmt"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	gossh "golang.org/x/crypto/ssh"
)

// TestScanEvidenceCacheFirstSeenAndLegacyUpgradeBindAuthenticatedPeer proves
// the unchanged SSH host-key callback can persist a first-seen SHA-256
// fingerprint or upgrade a matching legacy MD5 binding through the one-shot
// scan dial, after which the scan may cache under the canonical peer it
// actually authenticated.
func TestScanEvidenceCacheFirstSeenAndLegacyUpgradeBindAuthenticatedPeer(t *testing.T) {
	const candidateIP = "2600::9"
	const fixtureDomain = "audit.example.test"

	for _, tc := range []struct {
		name      string
		legacyMD5 bool
	}{
		{name: "first-seen fingerprint persists and caches"},
		{name: "legacy md5 binding upgrades and caches", legacyMD5: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, db, cfg := setupTestHandlers(t)
			cfg.RealityScanDomains = fixtureDomain
			fixture, addr, signer := startScanSSHExecFixture(t, nil, func(cmd, _ string) scanExecReply {
				switch scanExecMode(cmd) {
				case "resolve":
					return scanExecReply{stdout: scanResolveJSON(t, candidateIP)}
				case "measure":
					return scanExecReply{stdout: scanMeasureJSON(t, candidateIP, scanOKFields(5, 7, 1))}
				default:
					return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
				}
			})
			server := &models.Server{
				Name: "fresh-scan-peer", Host: addr.Addr().String(), SSHPort: int(addr.Port()),
				SSHUser: "fixture", SSHPass: "fixture-credential",
			}
			id, err := db.CreateServer(t.Context(), server)
			if err != nil {
				t.Fatalf("create server: %v", err)
			}
			server.ID = id
			if tc.legacyMD5 {
				legacy := gossh.FingerprintLegacyMD5(signer.PublicKey())
				if err := db.SaveKnownHostFingerprint(t.Context(), id, legacy); err != nil {
					t.Fatalf("save legacy md5 binding: %v", err)
				}
			}

			report := decodeR3ScanReport(t, realityScanRequest(t, h, fmt.Sprint(id), `{}`, false))
			if report.Outcome != scanner.OutcomeMeasured || len(report.Results) != 1 ||
				report.Results[0].SuccessCount != 3 || !report.Results[0].Recommended {
				t.Fatalf("scan report = %+v, want measured recommended evidence", report)
			}
			wantFP := gossh.FingerprintSHA256(signer.PublicKey())
			if stored, err := db.GetKnownHostFingerprint(t.Context(), id); err != nil || stored != wantFP {
				t.Fatalf("stored fingerprint after scan = %q err=%v, want canonical %q", stored, err, wantFP)
			}
			scope := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
			rows := evidenceRowsForScope(t, db, scope)
			if len(rows) != 1 || rows[0].Domain != fixtureDomain {
				t.Fatalf("cached rows = %+v, want one %s", rows, fixtureDomain)
			}
			commandsBefore := len(fixture.commandsSnapshot())
			cached := decodeR3ScanReport(t, realityEvidenceRequest(t, h, fmt.Sprint(id)))
			if cached.Outcome != scanner.OutcomeMeasured || len(cached.Results) != 1 || !cached.Results[0].Recommended {
				t.Fatalf("cached GET = %+v, want recommended row", cached)
			}
			if len(fixture.commandsSnapshot()) != commandsBefore {
				t.Fatal("cached GET probed the deployment host")
			}
		})
	}
}
