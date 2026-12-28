package vpn

import (
	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
)

// Route-pressure carry-over for shared viewer status samples (issue #1056).
//
// InspectRoutes is a consuming observation: reading the forwarder route
// inventory advances each route's recent-pressure baseline, so only the status
// response renders that pressure. A status build can stop being deliverable
// after it consumed the delta (the sample expired or was superseded while the
// build was in flight, or the build failed). The consumed observation is held
// here until a delivered status response reports it, and the next coherent
// build folds in only the forwarder pressure windows not yet counted.

// viewerRoutePressureKey identifies one forwarder route across observations
// and sample versions. Pressure deltas belong to the session that owns the
// route, so a replacement session never inherits its predecessor's pressure.
type viewerRoutePressureKey struct {
	sessionID  string
	peerKey    string
	assignedIP string
}

// viewerPendingRoute is one route's undelivered recent-pressure observation:
// the deltas a coherent status build consumed that no delivered response has
// reported yet. sampleSeq is the forwarder pressure sample window the counts
// include; the lifetime counters recorded with it detect a route object
// replaced under the same key (its counters restart at zero).
type viewerPendingRoute struct {
	sampleSeq      uint64
	dropsRecent    uint64
	errorsRecent   uint64
	stallsRecent   uint64
	elapsedSec     float64
	lifetimeDrops  uint64
	lifetimeErrors uint64
	lifetimeStalls uint64
}

// viewerPendingRoutePressure is a route-pressure observation carried between
// status builds until one of its responses is delivered to a viewer.
type viewerPendingRoutePressure struct {
	id         uint64
	generation diagGeneration
	routes     map[viewerRoutePressureKey]viewerPendingRoute
}

func newViewerPendingRoute(route forwarder.RouteInfo) viewerPendingRoute {
	return viewerPendingRoute{
		sampleSeq:      route.PressureSampleSeq,
		dropsRecent:    route.Stats.QueueFullDropsRecent,
		errorsRecent:   route.Stats.WriteErrorsRecent,
		stallsRecent:   route.Stats.WriteStallsRecent,
		elapsedSec:     route.PressureElapsedSec,
		lifetimeDrops:  route.Stats.QueueFullDrops,
		lifetimeErrors: route.Stats.WriteErrors,
		lifetimeStalls: route.Stats.WriteStalls,
	}
}

// sameRouteObject reports whether the fresh snapshot still describes the route
// object the pending observation came from: a recreated route restarts its
// lifetime counters and its pressure sample sequence.
func (p viewerPendingRoute) sameRouteObject(route forwarder.RouteInfo) bool {
	return route.PressureSampleSeq >= p.sampleSeq &&
		route.Stats.QueueFullDrops >= p.lifetimeDrops &&
		route.Stats.WriteErrors >= p.lifetimeErrors &&
		route.Stats.WriteStalls >= p.lifetimeStalls
}

// foldViewerPendingRoute adds the fresh window's deltas to the observation
// carried since the last delivered status. A fresh read that re-reports a
// window the pending observation already counted (a repeat inside the
// forwarder's sampling floor) contributes nothing, so a repeat is never
// counted twice.
func foldViewerPendingRoute(prior, fresh viewerPendingRoute) viewerPendingRoute {
	if fresh.sampleSeq <= prior.sampleSeq {
		merged := prior
		merged.lifetimeDrops = fresh.lifetimeDrops
		merged.lifetimeErrors = fresh.lifetimeErrors
		merged.lifetimeStalls = fresh.lifetimeStalls
		return merged
	}
	return viewerPendingRoute{
		sampleSeq:      fresh.sampleSeq,
		dropsRecent:    prior.dropsRecent + fresh.dropsRecent,
		errorsRecent:   prior.errorsRecent + fresh.errorsRecent,
		stallsRecent:   prior.stallsRecent + fresh.stallsRecent,
		elapsedSec:     prior.elapsedSec + fresh.elapsedSec,
		lifetimeDrops:  fresh.lifetimeDrops,
		lifetimeErrors: fresh.lifetimeErrors,
		lifetimeStalls: fresh.lifetimeStalls,
	}
}

// applyViewerPendingPressure writes the accumulated unreported pressure onto a
// fresh route snapshot; every other field stays the fresh observation.
func applyViewerPendingPressure(route *forwarder.RouteInfo, entry viewerPendingRoute) {
	route.Stats.QueueFullDropsRecent = entry.dropsRecent
	route.Stats.WriteErrorsRecent = entry.errorsRecent
	route.Stats.WriteStallsRecent = entry.stallsRecent
	route.Stats.QueueFullDropRatePPS = 0
	if entry.dropsRecent > 0 && entry.elapsedSec > 0 {
		route.Stats.QueueFullDropRatePPS = float64(entry.dropsRecent) / entry.elapsedSec
	}
	route.HasPressure = route.HasPressure ||
		entry.dropsRecent > 0 || entry.errorsRecent > 0 || entry.stallsRecent > 0
}

// observeSharedStatusRoutes takes the coherent status observation for a shared
// sample and returns the routes its status response must be built from. Route
// pressure is a consuming observation: InspectRoutes advances the forwarder's
// recency baseline, so an observation whose status response is never delivered
// (the sample expired or was superseded mid-build, or the build failed) must
// not evaporate. The combined observation stays pending until
// markViewerStatusDelivered reports a delivered status response carrying it;
// the next coherent build folds it in instead.
func (s *Service) observeSharedStatusRoutes(sample *viewerSample) (viewerSampleSeed, []forwarder.RouteInfo, bool) {
	cache := &s.viewerSamples
	cache.routePressureMu.Lock()
	defer cache.routePressureMu.Unlock()
	seed, routes, coherent := s.observeViewerStatus(&sample.seed)
	if !coherent {
		return seed, nil, false
	}
	sample.statusPendingID = s.foldPendingRoutePressureLocked(seed.generation, routes)
	return seed, routes, true
}

// foldPendingRoutePressureLocked folds any undelivered pending observation into
// fresh and records the combined result as the new pending observation, so the
// next abandonment carries every unreported delta forward. Requires
// routePressureMu.
func (s *Service) foldPendingRoutePressureLocked(gen diagGeneration, fresh []forwarder.RouteInfo) uint64 {
	cache := &s.viewerSamples
	prior := cache.pendingRoutes
	if prior != nil && prior.generation != gen {
		prior = nil
	}
	accumulated := make(map[viewerRoutePressureKey]viewerPendingRoute, len(fresh))
	for i := range fresh {
		route := &fresh[i]
		key := viewerRoutePressureKey{
			sessionID:  route.SessionID,
			peerKey:    route.PeerKey,
			assignedIP: route.AssignedIP,
		}
		entry := newViewerPendingRoute(*route)
		if prior != nil {
			if old, ok := prior.routes[key]; ok && old.sameRouteObject(*route) {
				entry = foldViewerPendingRoute(old, entry)
				applyViewerPendingPressure(route, entry)
			}
		}
		accumulated[key] = entry
	}
	cache.pendingSeq++
	cache.pendingRoutes = &viewerPendingRoutePressure{
		id:         cache.pendingSeq,
		generation: gen,
		routes:     accumulated,
	}
	return cache.pendingSeq
}

// ViewerStatusDelivery is the delivery handle for one shared status response.
// It names the pending route-pressure observation that response rendered, and
// the observation stays pending until Acknowledge reports that the response
// actually reached a viewer.
//
// The zero handle (a direct non-shared read, or the handler's fallback
// response) acknowledges nothing.
type ViewerStatusDelivery struct {
	svc    *Service
	sample *viewerSample
}

// Acknowledge marks the route-pressure observation this response carried as
// delivered, so a later build does not report the same pressure twice.
//
// Callers must invoke it only after the response write succeeded for a request
// whose context is still live. A canceled request or a failed write leaves
// the observation pending, and the next viable status response folds it in
// instead of losing the incident. The pending-observation id check keeps the
// acknowledgment precise: an observation superseded by a newer fold is not
// cleared here.
func (d ViewerStatusDelivery) Acknowledge() {
	if d.svc == nil || d.sample == nil {
		return
	}
	d.svc.markViewerStatusDelivered(d.sample)
}

// markViewerStatusDelivered clears the pending route-pressure observation a
// delivered status response carried, so a later build does not report the same
// pressure twice. It runs only from ViewerStatusDelivery.Acknowledge at the
// response boundary, never during the build or before the write.
func (s *Service) markViewerStatusDelivered(sample *viewerSample) {
	cache := &s.viewerSamples
	cache.routePressureMu.Lock()
	defer cache.routePressureMu.Unlock()
	if pending := cache.pendingRoutes; pending != nil && pending.id == sample.statusPendingID {
		cache.pendingRoutes = nil
	}
}
