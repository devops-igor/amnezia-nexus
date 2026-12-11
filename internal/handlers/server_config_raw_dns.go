package handlers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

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

// applyDNS validates the candidate with the container's own unbound-checkconf,
// applies it to the file the container starts from, restarts the container and
// verifies both the running state and the file the container reports.
func (s *rawConfigSave) applyDNS() error {
	backupPath := s.path + rawConfigBackupSuffix
	pendingPath := s.path + rawConfigPendingSuffix
	if err := s.dockerCopyFromDNSContainer(s.ctx, rawConfigDNSContainerPath, backupPath); err != nil {
		return &rawConfigStepError{rawConfigStepApply, "The DNS container did not expose a configuration file to replace.", err}
	}
	if err := s.stageDNSConfig(pendingPath); err != nil {
		s.cleanupDNSFiles(pendingPath, backupPath)
		return err
	}
	if err := s.client.UploadSudoFile(s.ctx, s.path, s.text, rawConfigMode(s.protocol)); err != nil {
		s.cleanupDNSFiles(pendingPath, backupPath)
		return &rawConfigStepError{rawConfigStepStore, "Failed to store the configuration on the server.", err}
	}
	if err := s.dockerCopyToDNSContainer(s.ctx, s.path, rawConfigDNSContainerPath); err != nil {
		return s.rollbackDNS(pendingPath, backupPath, &rawConfigStepError{rawConfigStepApply, "The DNS container did not accept the configuration.", err})
	}
	if err := s.restartDNSContainer(s.ctx); err != nil {
		return s.rollbackDNS(pendingPath, backupPath, &rawConfigStepError{rawConfigStepReload, "The DNS container could not be restarted with the new configuration.", err})
	}
	if err := s.verifyDNSRunning(s.ctx); err != nil {
		return s.rollbackDNS(pendingPath, backupPath, &rawConfigStepError{rawConfigStepVerify, "The DNS container did not report a healthy running state after the reload.", err})
	}
	if err := s.verifyDNSContainerText(s.ctx); err != nil {
		return s.rollbackDNS(pendingPath, backupPath, &rawConfigStepError{rawConfigStepVerify, "The configuration the DNS container reports after the reload does not match the saved text.", err})
	}
	s.cleanupDNSFiles(pendingPath, backupPath)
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

// rollbackDNS restores the configuration the container read before this save and
// then restores the saved file, restarting only when a changed container file
// could be in effect.
func (s *rawConfigSave) rollbackDNS(pendingPath, backupPath string, applyErr error) error {
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), 30*time.Second)
	defer cancel()
	var rollbackErrs []error
	if err := s.dockerCopyToDNSContainer(rbCtx, backupPath, rawConfigDNSContainerPath); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("restore the container configuration: %w", err))
	}
	if err := s.restoreSavedFile(rbCtx); err != nil {
		rollbackErrs = append(rollbackErrs, err)
	}
	if err := s.restartDNSContainer(rbCtx); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("restart the DNS container with the previous configuration: %w", err))
	} else if err := s.verifyDNSRunning(rbCtx); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("verify the DNS container after the restore: %w", err))
	}
	s.cleanupDNSFiles(pendingPath, backupPath)
	if len(rollbackErrs) > 0 {
		return &rawConfigStepError{rawConfigStepRollback, "The new configuration was not applied and the previous one could not be restored; check the DNS service on the server.", errors.Join(append([]error{applyErr}, rollbackErrs...)...)}
	}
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
	ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), 15*time.Second)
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
