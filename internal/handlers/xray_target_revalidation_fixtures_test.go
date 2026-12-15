package handlers

import (
	"context"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// allowXrayTargetRevalidation stubs the pre-apply target revalidation for
// handler fixtures that exercise other install behaviour with a mock SSH client
// that has no deployment tunnel. Revalidation itself is covered directly in
// the xray package and mapped to the API response in xray_install_error_test.go.
func allowXrayTargetRevalidation(mgr *xray.XrayManager) *xray.XrayManager {
	mgr.SetTargetRevalidator(func(context.Context, ssh.SSHClient, string, xray.RealityEndpointScope, *models.VLESSTargetScanEvidence) error {
		return nil
	})
	return mgr
}
