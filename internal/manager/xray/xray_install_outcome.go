package xray

import "errors"

// Recovery outcomes that are reported separately from the launch stage that
// failed (ErrXrayContainerStart or ErrXrayReadiness). A launch error carries no
// recovery sentinel only when the previous container and configuration were
// both restored; every other recovery state has its own sentinel so the
// operator is never told a rollback happened when one did not.
var (
	// ErrXrayFreshInstallLeftover reports that a fresh installation failed
	// after the new configuration was written. There was no previous container
	// and no previous configuration to restore, so the new configuration
	// remains on disk and removal of the failed container was not confirmed.
	ErrXrayFreshInstallLeftover = errors.New("xray fresh installation failed; the new configuration remains on disk and the failed container removal was not confirmed")

	// ErrXrayConfigRestoredCleanupUnconfirmed reports that there was no
	// previous container to restore. The previous configuration was uploaded
	// back, but removal of the failed container was not confirmed.
	ErrXrayConfigRestoredCleanupUnconfirmed = errors.New("xray previous configuration restored; there was no previous container and the failed container removal was not confirmed")
)
