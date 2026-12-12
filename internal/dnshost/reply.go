package dnshost

import "encoding/json"

// The closed v1 reply union. Every shape echoes the complete request identity;
// the panel rejects any extra, missing, or altered field, so each result is a
// concrete type rather than one struct with optional members.
type replyCommon struct {
	Version         int    `json:"version"`
	Kind            string `json:"kind"`
	RequestID       string `json:"request_id"`
	Incarnation     string `json:"incarnation"`
	OperationID     string `json:"operation_id"`
	BaseToken       string `json:"base_token"`
	CandidateSHA256 string `json:"candidate_sha256"`
	ExpectedIPv4    string `json:"expected_ipv4"`
}

type acceptedReply struct {
	replyCommon
	Result    string `json:"result"`
	Admission string `json:"admission"`
}

type refusedReply struct {
	replyCommon
	Result string `json:"result"`
	Reason string `json:"reason"`
}

type operationReply struct {
	replyCommon
	Result            string  `json:"result"`
	State             string  `json:"state"`
	ObservedAt        string  `json:"observed_at"`
	CandidateRevision *string `json:"candidate_revision"`
	VerifiedRevision  *string `json:"verified_revision"`
	Reason            *string `json:"reason"`
}

type notObservedReply struct {
	replyCommon
	Result string `json:"result"`
}

func commonFor(f Frame) replyCommon {
	return replyCommon{
		Version: 1, Kind: f.Kind, RequestID: f.RequestID, Incarnation: f.Incarnation,
		OperationID: f.OperationID, BaseToken: f.BaseToken,
		CandidateSHA256: f.CandidateSHA256, ExpectedIPv4: f.ExpectedIPv4,
	}
}

func accepted(f Frame, admission string) acceptedReply {
	return acceptedReply{replyCommon: commonFor(f), Result: "accepted", Admission: admission}
}

func refused(f Frame, reason string) refusedReply {
	return refusedReply{replyCommon: commonFor(f), Result: "refused", Reason: reason}
}

func notObserved(f Frame) notObservedReply {
	return notObservedReply{replyCommon: commonFor(f), Result: "receipt_not_observed"}
}

func operation(f Frame, r Result) operationReply {
	reply := operationReply{
		replyCommon: commonFor(f), Result: "operation", State: r.State, ObservedAt: r.ObservedAt,
		CandidateRevision: r.CandidateRevision, VerifiedRevision: r.VerifiedRevision,
	}
	if r.Reason != "" {
		reason := r.Reason
		reply.Reason = &reason
	}
	return reply
}

// encodeReply marshals exactly one strict JSON object for stdout.
func encodeReply(v any) ([]byte, error) {
	return json.Marshal(v)
}
