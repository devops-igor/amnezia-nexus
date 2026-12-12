package dnshost

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// Config is the root-owned enrollment of this host store.
type Config struct {
	Incarnation string
	BaseToken   string
	GrantUser   string
	GrantUID    int
	StateDir    string
	ResultsDir  string
}

// Launcher starts the driver's bounded apply run outside the SSH session. The
// helper owns durable admission; the launcher only starts work for an
// operation that was already admitted.
type Launcher interface {
	Start(op, expectedIPv4, candidatePath, envPath string) error
}

// Host serves one frame per invocation.
type Host struct {
	cfg    Config
	store  *Store
	launch Launcher
	now    func() time.Time
}

func NewHost(cfg Config, launch Launcher) (*Host, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if cfg.StateDir == "" || cfg.ResultsDir == "" || launch == nil {
		return nil, fmt.Errorf("incomplete host enrollment")
	}
	return &Host{cfg: cfg, store: NewStore(cfg.StateDir, cfg.ResultsDir), launch: launch, now: time.Now}, nil
}

// Serve answers exactly one frame. Exit 0 means one complete application reply,
// including a typed refusal; any framing or internal failure is nonzero with a
// bounded diagnostic on stderr and no reply, so the panel reports unknown.
func (h *Host) Serve(in io.Reader, out, errOut io.Writer) int {
	frame, err := ReadFrame(in)
	if err != nil {
		return fail(errOut, 2, err)
	}
	var (
		reply any
		code  int
	)
	if frame.Kind == "receipt" {
		reply, code, err = h.receipt(frame)
	} else {
		reply, code, err = h.submit(frame)
	}
	if err != nil {
		return fail(errOut, code, err)
	}
	body, err := encodeReply(reply)
	if err != nil {
		return fail(errOut, 3, err)
	}
	if _, err := out.Write(append(body, '\n')); err != nil {
		return fail(errOut, 3, err)
	}
	return 0
}

func fail(w io.Writer, code int, err error) int {
	if w != nil {
		message := strings.ReplaceAll(err.Error(), "\n", " ")
		if len(message) > 400 {
			message = message[:400]
		}
		fmt.Fprintf(w, "nexus-dns-v1: %s\n", message)
	}
	return code
}

// submit acknowledges durable admission or refuses before any effect. It never
// reports an applied state: the reply carries admission origin only, and the
// operation is read by its own receipt.
func (h *Host) submit(f Frame) (any, int, error) {
	unlock, err := h.store.lock(true)
	if err != nil {
		return nil, 3, err
	}
	defer unlock()
	if f.Incarnation != h.cfg.Incarnation {
		return refused(f, "retired"), 0, nil
	}
	ops, err := h.store.ops()
	if err != nil {
		return nil, 3, err
	}
	decision, active, err := h.admissionDecision(f, ops)
	if err != nil {
		return nil, 3, err
	}
	if decision != nil {
		return decision, 0, nil
	}
	if f.BaseToken != h.cfg.BaseToken {
		return refused(f, "stale"), 0, nil
	}
	if active >= MaxIntents {
		return refused(f, "capacity"), 0, nil
	}
	reply, err := h.admit(f)
	if err != nil {
		return nil, 3, err
	}
	return reply, 0, nil
}

// admissionDecision answers the retained-identity and host-fenced cases. A nil
// decision means no earlier record decides this submit. Only admissions of the
// enrolled incarnation fence new work: a replacement enrollment keeps the old
// store readable for the host operator without inheriting its pending slots.
func (h *Host) admissionDecision(f Frame, ops []string) (any, int, error) {
	active := 0
	for _, op := range ops {
		intent, err := h.incarnationIntent(op)
		if err != nil {
			return nil, 0, err
		}
		if intent == nil {
			continue
		}
		active++
		decision, err := h.oneDecision(f, *intent)
		if err != nil || decision != nil {
			return decision, active, err
		}
	}
	return nil, active, nil
}

// incarnationIntent loads one admission, or nil when it belongs to a previous
// enrollment and is therefore host-operator material rather than live state.
func (h *Host) incarnationIntent(op string) (*Intent, error) {
	intent, found, err := h.store.readIntent(op)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("admitted operation %s has no intent record", op)
	}
	if intent.Incarnation != h.cfg.Incarnation {
		return nil, nil
	}
	return &intent, nil
}

func (h *Host) oneDecision(f Frame, intent Intent) (any, error) {
	if intent.OperationID == f.OperationID {
		if intent.sameRequest(f) {
			return accepted(f, "replay"), nil
		}
		return refused(f, "id_conflict"), nil
	}
	result, err := h.store.result(intent)
	if err != nil {
		return nil, err
	}
	switch result.State {
	case "pending":
		return refused(f, "busy"), nil
	case "unresolved":
		return refused(f, "repair_required"), nil
	}
	return nil, nil
}

// admit publishes the intent durably and then starts the bounded apply run.
// A start failure is recorded, because admission already happened.
func (h *Host) admit(f Frame) (any, error) {
	intent := Intent{
		OperationID: f.OperationID, Incarnation: f.Incarnation, BaseToken: f.BaseToken,
		CandidateSHA256: f.CandidateSHA256, ExpectedIPv4: f.ExpectedIPv4, Length: f.Length,
		AdmittedAt: h.now().UTC().Format(time.RFC3339),
	}
	if err := h.store.admit(intent, f.Candidate); err != nil {
		return nil, err
	}
	dir := h.store.opsDir() + "/" + f.OperationID + "/"
	if err := h.launch.Start(f.OperationID, f.ExpectedIPv4, dir+candidateLog, dir+envFile); err != nil {
		_ = h.store.markLaunchFailure(f.OperationID)
	}
	return accepted(f, "new"), nil
}

// receipt answers a by-ID read of the enrolled store. An identity that does not
// match the retained operation is unavailable, never another operation's
// receipt.
func (h *Host) receipt(f Frame) (any, int, error) {
	if f.Incarnation != h.cfg.Incarnation {
		return nil, 3, fmt.Errorf("receipt read for a store this host is not")
	}
	unlock, err := h.store.lock(false)
	if err != nil {
		return nil, 3, err
	}
	defer unlock()
	intent, found, err := h.store.readIntent(f.OperationID)
	if err != nil {
		return nil, 3, err
	}
	if !found {
		return notObserved(f), 0, nil
	}
	if !intent.sameIdentity(f) {
		return nil, 3, fmt.Errorf("receipt identity mismatch")
	}
	result, err := h.store.result(intent)
	if err != nil {
		return nil, 3, err
	}
	if result.State != "pending" {
		h.store.prune(f.OperationID)
	}
	return operation(f, result), 0, nil
}
