package database

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// ErrGigahostObservationRetired means a newer affirmative repair owns the row.
var ErrGigahostObservationRetired = errors.New("gigahost order observation retired")

// UpdateGigahostOrderObservation commits the status and its repair evidence together,
// only if no other reader repaired the order since this observation began.
//
// The repair consistency check is not the only authority this commit respects. It also asks
// the store whether the row now records an ending this answer would replace, because a
// cancellation committed by a different ordinary refresh between this read and this write
// changes no repair stamp at all - see gigahostStatusOverwriteRefused. Both questions are
// asked in the write's own critical section, against the row the ledger holds at that
// instant rather than the one this reader loaded before it waited on the provider.
func (d *DB) UpdateGigahostOrderObservation(ctx context.Context, order *models.GigahostOrder, observedRepair *time.Time) error {
	if d == nil || d.sqlDB == nil {
		return nil
	}
	return d.updateGigahostOrder(ctx, order, observedRepair, gigahostWriteObservationFenced)
}

// CorrectGigahostOrderDeletion records that the provider's inventory names this order's
// server again, which corrects a recorded deletion.
//
// It is the one status a recorded ending admits being replaced by, because a deletion claims
// the server is gone and an affirmative listing of that same server is the newer observation
// of the same fact. It is deliberately not a general "write any status over an ending" entry
// point: a cancellation or a terminal failure is the order's own outcome, which an inventory
// read cannot decide, and the store refuses to replace either - see
// gigahostStatusOverwriteRefused.
//
// observedRepair is the repair evidence the caller read before it performed this listing, and
// it keeps the same consistency check the observation entry carries: a listing may only record
// its correction on the row it actually observed, never on top of a repair another reader
// committed while this one was in flight.
func (d *DB) CorrectGigahostOrderDeletion(
	ctx context.Context, order *models.GigahostOrder, observedRepair *time.Time,
) error {
	if d == nil || d.sqlDB == nil {
		return nil
	}
	return d.updateGigahostOrder(ctx, order, observedRepair, gigahostWriteDeletionRepair)
}

func gigahostRepairTimeValue(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func parseGigahostRepairTime(value sql.NullString) *time.Time {
	if !value.Valid {
		return nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, value.String)
	if err != nil {
		return nil
	}
	return &parsed
}
