package scanner

import "fmt"

// profileEvidenceRequirements names the evidence a completed deciding
// handshake must carry before a candidate may be classified under a profile.
// The deployment helper declares the same per-profile requirements in
// PROFILE_REQUIRED_CRITERIA; a missing required measurement is incomplete
// evidence, never compatibility.
type profileEvidenceRequirements struct {
	// requireChainBytes: the profile mirrors the handshake flight inside a
	// bounded buffer, so the presented certificate-chain size must be measured.
	requireChainBytes bool
	// allowUnobservedGroup: the profile accepts the helper's explicit
	// unobserved-group descriptor, because its TLS stack cannot name the
	// accepted key-exchange group. Every other profile requires the observed
	// group; pq_capable and the descriptive curve name are never required.
	allowUnobservedGroup bool
}

var profileEvidenceByProfile = map[string]profileEvidenceRequirements{
	EngineProfileLegacy:   {requireChainBytes: true, allowUnobservedGroup: false},
	EngineProfileModernPQ: {requireChainBytes: true, allowUnobservedGroup: true},
}

// profileEvidenceFor returns the required evidence of a supported profile. An
// unrecognized name keeps the strictest (legacy) requirements: an unknown
// profile is refused at entry, so it must never be more permissive here.
func profileEvidenceFor(profile string) profileEvidenceRequirements {
	if requirements, ok := profileEvidenceByProfile[profile]; ok {
		return requirements
	}
	return profileEvidenceByProfile[EngineProfileLegacy]
}

// missingRequiredEvidence names the first criterion a completed ("ok")
// observation did not measure under the profile, or "" when the observation
// carries every required criterion. A descriptor the profile allows to be
// absent — a modern_pq unobserved group or the optional pq_capable bit — is
// not missing required evidence.
func missingRequiredEvidence(profile string, measurement AddressMeasurement) string {
	if measurement.Status != "ok" {
		return ""
	}
	requirements := profileEvidenceFor(profile)
	if requirements.requireChainBytes && measurement.CertChainBytes == nil {
		return fmt.Sprintf("presented certificate chain size was not measured; the %s profile handshake budget cannot be verified", profile)
	}
	if !acceptedGroupEvidence(requirements, measurement) {
		return fmt.Sprintf("accepted key-exchange group was not observed for the %s profile", profile)
	}
	return ""
}

// acceptedGroupEvidence reports whether a completed observation carries an
// accepted-group observation: a named X25519 or hybrid observation, or the
// explicit unobserved-group descriptor where the profile allows it.
func acceptedGroupEvidence(requirements profileEvidenceRequirements, measurement AddressMeasurement) bool {
	if measurement.X25519 {
		return true
	}
	if measurement.PQCapable != nil && *measurement.PQCapable {
		return true
	}
	return requirements.allowUnobservedGroup && measurement.GroupUnobserved
}

// okMeasurementCompatibility classifies a measurement whose handshake
// completed. A positively measured chain over the profile budget is a
// conclusive incompatibility; a missing required measurement leaves the
// candidate inconclusive rather than compatible.
func okMeasurementCompatibility(profile string, measurement AddressMeasurement) Compatibility {
	if exceedsProfileChainLimit(profile, measurement.CertChainBytes) {
		return CompatibilityProtocolIncompatible
	}
	if missingRequiredEvidence(profile, measurement) != "" {
		return CompatibilityUnknownCapability
	}
	return CompatibilityCompatible
}

// tlsFailedCompatibility maps a failed observation to its class. A named
// failure token is authoritative; otherwise only a completed negotiation that
// is not an inconclusive curve retry counts as a measured rejection.
func tlsFailedCompatibility(measurement AddressMeasurement) Compatibility {
	if class, ok := failureCompatibility[measurement.Failure]; ok {
		return class
	}
	if measurement.NegotiationMeasured && !measurement.CurveInconclusive {
		return CompatibilityProtocolIncompatible
	}
	return CompatibilityUnknownCapability
}

// positiveCompatibility combines completed ("ok") measurements, keeping the
// strongest observed class: a conclusive rejection outranks a sibling's
// missing required measurement, which outranks compatibility.
func positiveCompatibility(profile string, measurements []AddressMeasurement) Compatibility {
	strongest := CompatibilityCompatible
	for _, measurement := range measurements {
		if class := measurementCompatibility(profile, measurement); compatibilityRank(class) > compatibilityRank(strongest) {
			strongest = class
		}
	}
	return strongest
}

// classifyMissingRequiredEvidence reports a completed handshake that left a
// criterion the profile requires unmeasured. The host observed a handshake but
// could not measure the profile's required criterion, so the candidate is
// incomplete evidence: never compatible and never selectable.
func classifyMissingRequiredEvidence(profile string, measurements []AddressMeasurement) (measurementClassification, bool) {
	for _, measurement := range measurements {
		if missing := missingRequiredEvidence(profile, measurement); missing != "" {
			return measurementClassification{
				status:            "measurement_unavailable",
				reason:            missing,
				representative:    measurement,
				hasRepresentative: true,
			}, true
		}
	}
	return measurementClassification{}, false
}
