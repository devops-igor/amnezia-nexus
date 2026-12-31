package vpn

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel/naive"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel/streambridge"
)

// prepareNaiveCandidateDevice initializes and starts the candidate naive client outside Service.mu (H4).
func (s *Service) prepareNaiveCandidateDevice(
	ctx context.Context,
	tun *models.BackendTunnel,
	prepared ...map[string]any,
) (BackendDevice, io.Closer, error) {
	if tun == nil || len(tun.ProtocolParams) == 0 {
		return nil, nil, fmt.Errorf("naive protocol params cannot be empty for server %d", tun.ServerID)
	}
	var naiveParams models.NaiveProxyParams
	if err := json.Unmarshal(tun.ProtocolParams, &naiveParams); err != nil {
		return nil, nil, fmt.Errorf("failed to decode naive params for server %d: %w", tun.ServerID, err)
	}
	var dialerOpts []naive.Option
	if testing.Testing() && !naive.IsBinaryAvailable() {
		dialerOpts = append(dialerOpts, naive.WithInProcessFallback())
	}
	if len(prepared) > 0 && prepared[0] != nil {
		if opt, ok := prepared[0]["naive_dialer_option"].(naive.Option); ok && opt != nil {
			dialerOpts = append(dialerOpts, opt)
		}
		if opts, ok := prepared[0]["naive_dialer_options"].([]naive.Option); ok {
			dialerOpts = append(dialerOpts, opts...)
		}
	}
	dialer, err := naive.New(tun.Endpoint, naiveParams, dialerOpts...)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create naive dialer for server %d: %w", tun.ServerID, err)
	}
	readyTimeout := 30 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		dur := time.Until(deadline)
		if dur > 0 && dur < readyTimeout {
			readyTimeout = dur
		}
	}
	readyCtx, readyCancel := context.WithTimeout(context.WithoutCancel(ctx), readyTimeout)
	defer readyCancel()

	if err := dialer.EnsureReady(readyCtx); err != nil {
		_ = dialer.Close()
		return nil, nil, fmt.Errorf("failed to start and validate naive client for server %d: %w", tun.ServerID, err)
	}
	bridgeCfg := streambridge.Config{MTU: 1280}
	bridgeDev, err := streambridge.New(bridgeCfg, dialer)
	if err != nil {
		_ = dialer.Close()
		return nil, nil, fmt.Errorf("failed to create stream bridge device for server %d: %w", tun.ServerID, err)
	}
	dev := NewProxyBackendDevice(bridgeDev, dialer)
	return dev, dev, nil
}
