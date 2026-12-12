package handlers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/manager/dns"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// rawConfigDNSContainerPath is the file the amnezia-dns image entrypoint reads.
// The entrypoint writes its generated configuration only when this file is
// absent, so a copy placed here is what the container starts with on the next
// restart, and the container's own checker can validate it before that.
const rawConfigDNSContainerPath = "/opt/unbound/etc/unbound/unbound.conf"

const (
	// rawConfigPendingSuffix stages a candidate file without touching the live
	// path; rawConfigBackupSuffix keeps what the service currently reads so a
	// rejected or unhealthy apply can be restored.
	rawConfigPendingSuffix = ".nexus-pending"
	rawConfigBackupSuffix  = ".nexus-backup"
	rawConfigContainerTemp = "/tmp/nexus-unbound.conf"
)

// precheckDNS refuses a save whose predecessor an earlier save never settled. The
// recovery copies are only removed once a save settles, so a copy that is still
// there means an earlier attempt never established its outcome, and replacing it
// would destroy the only known-good text while telling the operator that recovery
// material was retained. Nothing is written on this path.
func (s *rawConfigSave) precheckDNS() error {
	backupPath := s.path + rawConfigBackupSuffix
	for _, path := range []string{backupPath, backupPath + ".saved"} {
		exists, err := s.client.FileExists(s.ctx, path)
		if exists || err != nil {
			return &rawConfigStepError{rawConfigStepRefuse, "A prior DNS recovery copy may still be on the server. Resolve it before saving again.", err}
		}
	}
	return nil
}

// applyDNS validates the candidate with the container's own unbound-checkconf,
// applies it to the file the container starts from, restarts the container and
// verifies both the running state and the file the container reports.
func (s *rawConfigSave) applyDNS() error {
	backupPath := s.path + rawConfigBackupSuffix
	savedBackup := backupPath + ".saved"
	pendingPath := s.path + rawConfigPendingSuffix
	if err := s.dockerCopyFromDNSContainer(s.ctx, rawConfigDNSContainerPath, backupPath); err != nil {
		return &rawConfigStepError{rawConfigStepApply, "The DNS container did not expose a configuration file to replace.", err}
	}
	if err := s.stageDNSConfig(pendingPath); err != nil {
		s.cleanupDNSFiles(pendingPath, backupPath)
		return err
	}
	if s.existed {
		_, stderr, code, err := s.client.RunSudoCommand(s.ctx, "cp -p "+ssh.EscapeShellArg(s.path)+" "+ssh.EscapeShellArg(savedBackup))
		if err != nil || code != 0 {
			s.cleanupDNSFiles(pendingPath, backupPath, savedBackup)
			return &rawConfigStepError{rawConfigStepStore, "Failed to retain the previous saved DNS configuration. Nothing was applied.", commandFailure("back up DNS config", code, stderr, err)}
		}
	}
	if err := s.client.UploadSudoFile(s.ctx, s.path, s.text, rawConfigMode(s.protocol)); err != nil {
		return s.recoverDNSStoreFailure(pendingPath, backupPath, savedBackup, &rawConfigStepError{rawConfigStepStore, "Failed to store the configuration on the server.", err})
	}
	if err := s.dockerCopyToDNSContainer(s.ctx, s.path, rawConfigDNSContainerPath); err != nil {
		return s.rollbackDNS(pendingPath, backupPath, savedBackup, &rawConfigStepError{rawConfigStepApply, "The DNS container did not accept the configuration.", err})
	}
	if err := s.restartDNSContainer(s.ctx); err != nil {
		return s.rollbackDNS(pendingPath, backupPath, savedBackup, &rawConfigStepError{rawConfigStepReload, "The DNS container could not be restarted with the new configuration.", err})
	}
	if err := s.verifyDNSRunning(s.ctx); err != nil {
		return s.rollbackDNS(pendingPath, backupPath, savedBackup, &rawConfigStepError{rawConfigStepVerify, "The DNS container did not report a healthy running state after the reload.", err})
	}
	if err := s.verifyDNSContainerText(s.ctx); err != nil {
		return s.rollbackDNS(pendingPath, backupPath, savedBackup, &rawConfigStepError{rawConfigStepVerify, "The configuration the DNS container reports after the reload does not match the saved text.", err})
	}
	s.cleanupDNSFiles(pendingPath, backupPath, savedBackup)
	return nil
}

// appliedTextMatches reports whether the running container already holds the
// requested text. A saved host file matching the request does not prove that, so
// a container rebuilt from its image is repaired rather than reported applied.
func (s *rawConfigSave) appliedTextMatches() (bool, error) {
	content, err := s.readDNSContainerText(s.ctx, rawConfigDNSContainerPath)
	if err != nil {
		return false, err
	}
	return bytes.Equal(content, s.text), nil
}

// stageDNSConfig puts the candidate inside the container and runs the protocol's
// own parser against it, so an unusable file never reaches the live path.
func (s *rawConfigSave) stageDNSConfig(pendingPath string) error {
	if err := s.client.UploadSudoFile(s.ctx, pendingPath, s.text, rawConfigMode(s.protocol)); err != nil {
		return &rawConfigStepError{rawConfigStepStore, "Failed to store the candidate configuration on the server.", err}
	}
	if err := s.dockerCopyToDNSContainer(s.ctx, pendingPath, rawConfigContainerTemp); err != nil {
		return &rawConfigStepError{rawConfigStepApply, "Failed to stage the candidate configuration in the DNS container.", err}
	}
	_, stderr, code, err := s.execInDNSContainer(s.ctx, "unbound-checkconf "+ssh.EscapeShellArg(rawConfigContainerTemp))
	if err != nil || code != 0 {
		return &rawConfigStepError{rawConfigStepValidate, "The DNS service's own configuration check (unbound-checkconf) rejected the staged file, so nothing was applied.", commandFailure("unbound-checkconf", code, stderr, err)}
	}
	return nil
}

// recoverDNSStoreFailure handles a stored-file upload that returned an error
// after it may already have replaced the destination. The upload helper moves
// the new bytes into place and then applies mode and owner, so a later failure
// or a lost acknowledgement leaves the new text on the host while the container
// still serves the previous one. The save is therefore refused only after the
// saved file is back on the generation this save started from; the staged
// candidate and the captured container copy are kept when that cannot be
// established, because they are what recovery needs.
func (s *rawConfigSave) recoverDNSStoreFailure(pendingPath, backupPath, savedBackup string, storeErr error) error {
	if ssh.CommandOutcomeUnknown(storeErr) {
		// The upload may still be writing: restoring the predecessor now would
		// race it, and the staged candidate plus the captured container copy are
		// exactly what a later recovery needs. They are kept, not cleaned up.
		return storeErr
	}
	recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), s.budget.recovery)
	defer cancel()
	// Restore even if the bytes already match: the failed upload may have
	// replaced the inode but not finished setting its mode or ownership.
	if err := s.restoreDNSHostFile(recoveryCtx, pendingPath, savedBackup); err != nil {
		return &rawConfigStepError{rawConfigStepRollback, "The previous saved DNS configuration could not be confirmed after the upload error. Recovery copies were retained; check the server before saving again.", errors.Join(storeErr, err)}
	}
	s.cleanupDNSFiles(pendingPath, backupPath, savedBackup)
	return storeErr
}

func (s *rawConfigSave) restoreDNSHostFile(ctx context.Context, pendingPath, savedBackup string) error {
	if s.existed {
		stage := ssh.EscapeShellArg(pendingPath)
		cmd := "cp -p " + ssh.EscapeShellArg(savedBackup) + " " + stage + " && mv " + stage + " " + ssh.EscapeShellArg(s.path)
		if _, stderr, code, err := s.client.RunSudoCommand(ctx, cmd); err != nil || code != 0 {
			return commandFailure("restore saved DNS config", code, stderr, err)
		}
	} else {
		// A checked removal restores the absent predecessor without using SFTP
		// Stat, which could not be interrupted by the recovery context.
		return s.restoreSavedFile(ctx)
	}
	content, err := readRawConfigText(ctx, s.client, rawConfigReadCommand(s.path))
	if err != nil {
		return err
	}
	if !bytes.Equal(content, s.previous) {
		return errors.New("saved DNS configuration does not match its predecessor after restore")
	}
	return nil
}

// rollbackDNS restores the configuration the container read before this save and
// then restores the saved file, restarting only when a changed container file
// could be in effect.
func (s *rawConfigSave) rollbackDNS(pendingPath, backupPath, savedBackup string, applyErr error) error {
	if ssh.CommandOutcomeUnknown(applyErr) {
		// A copy or restart whose outcome nobody read may still be running. The
		// recovery copies stay on the server for that reason.
		return applyErr
	}
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), s.budget.recovery)
	defer cancel()
	var rollbackErrs []error
	if err := s.dockerCopyToDNSContainer(rbCtx, backupPath, rawConfigDNSContainerPath); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("restore the container configuration: %w", err))
	}
	if err := s.restoreDNSHostFile(rbCtx, pendingPath, savedBackup); err != nil {
		rollbackErrs = append(rollbackErrs, err)
	}
	if len(rollbackErrs) == 0 {
		if err := s.restartDNSContainer(rbCtx); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("restart the DNS container with the previous configuration: %w", err))
		} else if err := s.verifyDNSRunning(rbCtx); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("verify the DNS container after the restore: %w", err))
		}
	}
	if len(rollbackErrs) > 0 {
		return &rawConfigStepError{rawConfigStepRollback, "The previous DNS configuration could not be confirmed after the apply error. Recovery copies were retained; check the server before saving again.", errors.Join(append([]error{applyErr}, rollbackErrs...)...)}
	}
	s.cleanupDNSFiles(pendingPath, backupPath, savedBackup)
	return applyErr
}

func (s *rawConfigSave) dockerCopyToDNSContainer(ctx context.Context, hostPath, containerPath string) error {
	destination := ssh.EscapeShellArg(dns.DNSContainerName + ":" + containerPath)
	_, stderr, code, err := s.client.RunSudoCommand(ctx, fmt.Sprintf("docker cp %s %s", ssh.EscapeShellArg(hostPath), destination))
	if err != nil || code != 0 {
		return commandFailure("docker cp", code, stderr, err)
	}
	return nil
}

func (s *rawConfigSave) dockerCopyFromDNSContainer(ctx context.Context, containerPath, hostPath string) error {
	source := ssh.EscapeShellArg(dns.DNSContainerName + ":" + containerPath)
	_, stderr, code, err := s.client.RunSudoCommand(ctx, fmt.Sprintf("docker cp %s %s", source, ssh.EscapeShellArg(hostPath)))
	if err != nil || code != 0 {
		return commandFailure("docker cp", code, stderr, err)
	}
	return nil
}

func (s *rawConfigSave) execInDNSContainer(ctx context.Context, command string) (string, string, int, error) {
	return s.client.RunSudoCommand(ctx, fmt.Sprintf("docker exec %s %s", ssh.EscapeShellArg(dns.DNSContainerName), command))
}

func (s *rawConfigSave) restartDNSContainer(ctx context.Context) error {
	_, stderr, code, err := s.client.RunSudoCommand(ctx, "docker restart "+ssh.EscapeShellArg(dns.DNSContainerName))
	if err != nil || code != 0 {
		return commandFailure("docker restart", code, stderr, err)
	}
	return nil
}

// verifyDNSRunning inspects the container state instead of `docker ps` so a
// container that is restarting or crash-looping is not mistaken for healthy.
func (s *rawConfigSave) verifyDNSRunning(ctx context.Context) error {
	inspect := fmt.Sprintf("docker inspect -f '{{.State.Running}} {{.State.Restarting}} {{.State.Pid}}' %s", ssh.EscapeShellArg(dns.DNSContainerName))
	out, stderr, code, err := s.client.RunSudoCommand(ctx, inspect)
	if err != nil || code != 0 {
		return commandFailure("docker inspect", code, stderr, err)
	}
	fields := strings.Fields(out)
	if len(fields) != 3 {
		return fmt.Errorf("unexpected DNS container state %q", strings.TrimSpace(out))
	}
	pid, pidErr := strconv.Atoi(fields[2])
	if pidErr != nil {
		return fmt.Errorf("parse DNS container pid %q: %w", fields[2], pidErr)
	}
	if fields[0] != "true" || fields[1] != "false" || pid <= 0 {
		return fmt.Errorf("DNS container is not healthy after restart (state %q)", strings.TrimSpace(out))
	}
	return nil
}

// readDNSContainerText reads the file the container starts from byte-for-byte.
// The command transport trims stdout, so the read is encoded; a plain `cat`
// would drop the terminal newline an ordinary configuration ends with and make
// an exact comparison impossible.
func (s *rawConfigSave) readDNSContainerText(ctx context.Context, path string) ([]byte, error) {
	command := fmt.Sprintf("docker exec %s base64 %s", ssh.EscapeShellArg(dns.DNSContainerName), ssh.EscapeShellArg(path))
	return readRawConfigText(ctx, s.client, command)
}

// verifyDNSContainerText reads the applied file from inside the container, which
// is the copy the service starts from.
func (s *rawConfigSave) verifyDNSContainerText(ctx context.Context) error {
	content, err := s.readDNSContainerText(ctx, rawConfigDNSContainerPath)
	if err != nil {
		return err
	}
	if !bytes.Equal(content, s.text) {
		return errors.New("the container configuration does not match the requested text")
	}
	return nil
}

// cleanupDNSFiles removes the staged candidate, the captured backup and the
// container's temporary copy; leftover files are harmless, so a failure only logs.
func (s *rawConfigSave) cleanupDNSFiles(paths ...string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), s.budget.cleanup)
	defer cancel()
	args := make([]string, 0, len(paths))
	for _, path := range paths {
		args = append(args, ssh.EscapeShellArg(path))
	}
	if _, _, _, err := s.client.RunSudoCommand(ctx, "rm -f "+strings.Join(args, " ")); err != nil {
		slog.Debug("failed to remove raw configuration staging files", "error", err)
	}
	if _, _, _, err := s.execInDNSContainer(ctx, "rm -f "+ssh.EscapeShellArg(rawConfigContainerTemp)); err != nil {
		slog.Debug("failed to remove the staged configuration inside the DNS container", "error", err)
	}
}
