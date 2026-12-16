package xray

import (
	"fmt"
	"sort"
	"strings"
)

// managedEngineImagePin is one recognized incumbent engine image identity: the
// image repository and the immutable digest that names its manifest. A familiar
// executable path or launch shape inside a derivative image is not provenance,
// so the incumbent container's own recorded image must resolve to one of these
// pins before its configuration may be replaced.
type managedEngineImagePin struct {
	repository string
	digest     string
}

// recognizedManagedEngineImages derives the accepted incumbent image pins from
// SupportedEngineProfiles, the same exported definitions used to deploy a
// replacement, so the provenance rule cannot drift from the pinned engine
// images. Only the currently supported pins are recognized: the earlier
// 26.10.29 modern reference was withdrawn upstream together with its manifest,
// so it is not a supported historical pin.
func recognizedManagedEngineImages() []managedEngineImagePin {
	pins := make([]managedEngineImagePin, 0, len(SupportedEngineProfiles))
	for _, profile := range SupportedEngineProfiles {
		pins = append(pins, managedEngineImagePin{
			repository: imageRepository(profile.Image),
			digest:     profile.ImageDigest,
		})
	}
	sort.Slice(pins, func(i, j int) bool {
		if pins[i].repository != pins[j].repository {
			return pins[i].repository < pins[j].repository
		}
		return pins[i].digest < pins[j].digest
	})
	return pins
}

// recognizedManagedEngineImageRefs lists the pinned image references for an
// operator-facing refusal message.
func recognizedManagedEngineImageRefs() []string {
	pins := recognizedManagedEngineImages()
	refs := make([]string, 0, len(pins))
	for _, pin := range pins {
		refs = append(refs, pin.repository+"@"+pin.digest)
	}
	return refs
}

// imageRepository strips an optional tag and digest from an image reference,
// returning only its repository name.
func imageRepository(reference string) string {
	repo, _, _ := strings.Cut(reference, "@")
	if idx := strings.LastIndex(repo, ":"); idx > strings.LastIndex(repo, "/") {
		repo = repo[:idx]
	}
	return repo
}

// imageDigestPart splits an image reference into the repository and its
// immutable digest. found is false for a reference without a digest (for
// example a mutable tag only, or a bare image ID).
func imageDigestPart(reference string) (repo, digest string, found bool) {
	name, digest, found := strings.Cut(reference, "@")
	if !found {
		return "", "", false
	}
	return imageRepository(name), digest, true
}

// validateIncumbentEngineImage refuses a retained container unless its recorded
// image names one of the pinned engine images by immutable digest. Docker
// records the exact reference passed to `docker run`, so the panel's own launch
// records the pinned tag-and-digest reference; an equivalent reference for the
// same repository and pinned digest (with or without a tag) identifies the same
// immutable manifest and is accepted. A derivative image, a mutable tag, a
// different digest or an unobservable reference is unknown provenance.
func validateIncumbentEngineImage(image string) error {
	observed := strings.TrimSpace(image)
	if repo, digest, found := imageDigestPart(observed); found {
		for _, pin := range recognizedManagedEngineImages() {
			if repo == pin.repository && digest == pin.digest {
				return nil
			}
		}
	}
	observedLabel := fmt.Sprintf("image %q", observed)
	if observed == "" {
		observedLabel = "no recorded image reference (unobservable)"
	}
	return unsupportedConfigRefusal(fmt.Sprintf(
		"the existing xray container was not started from a pinned managed engine image: its recorded %s is unknown provenance (recognized pinned images: %s)",
		observedLabel, strings.Join(recognizedManagedEngineImageRefs(), ", ")))
}
