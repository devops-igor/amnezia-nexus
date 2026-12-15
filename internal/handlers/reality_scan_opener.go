package handlers

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
)

// maxPendingScanOpens bounds the direct-tcpip channel opens one scan may leave
// unresolved on its SSH transport. An individual SSH channel open cannot be
// canceled, so a timed-out attempt is abandoned until the peer answers or the
// scan closes the transport; the scan's candidate budget bounds how many can
// accumulate.
const maxPendingScanOpens = scanner.MaxCandidates

var errScanOpenLimit = errors.New("scan channel open limit reached")

// scanOpenFunc opens a direct-tcpip channel on the scan-owned transport.
type scanOpenFunc func(network, address string) (net.Conn, error)

// scanChannelOpener makes one candidate's channel-open attempt cancellable
// without closing the shared transport used by the other candidates.
type scanChannelOpener struct {
	open    scanOpenFunc
	tokens  chan struct{}
	pending sync.WaitGroup
}

func newScanChannelOpener(open scanOpenFunc) *scanChannelOpener {
	opener := &scanChannelOpener{
		open:   open,
		tokens: make(chan struct{}, maxPendingScanOpens),
	}
	for range maxPendingScanOpens {
		opener.tokens <- struct{}{}
	}
	return opener
}

// dial starts one channel open and returns when it completes or ctx expires.
// An open that outlives its attempt keeps its token until the peer answers or
// the transport closes; a channel that completes after the attempt gave up is
// closed instead of handed to nobody.
func (o *scanChannelOpener) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-o.tokens:
	default:
		return nil, errScanOpenLimit
	}
	if err := ctx.Err(); err != nil {
		o.tokens <- struct{}{}
		return nil, err
	}
	type openResult struct {
		conn net.Conn
		err  error
	}
	done := make(chan openResult)
	o.pending.Add(1)
	go func() {
		defer o.pending.Done()
		defer func() { o.tokens <- struct{}{} }()
		conn, err := o.open(network, address)
		select {
		case done <- openResult{conn: conn, err: err}:
		case <-ctx.Done():
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()
	select {
	case res := <-done:
		return res.conn, res.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// wait returns once every channel-open goroutine has finished. Call it only
// after the scan transport is closed, which releases pending opens.
func (o *scanChannelOpener) wait() { o.pending.Wait() }
