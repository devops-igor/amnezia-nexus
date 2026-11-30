package database

// Persistence for the Gigahost hourly order ledger.
//
// The ledger is the durable record of what was ordered and what the provider
// answered, so it keeps the price identity the provider contracted at order time
// (price id, hourly rate, currency, provider monthly ceiling) and never deletes a
// row. Those price fields are recorded history: nothing compares them against a
// configured spending limit.
//
// Only this package issues SQL for the table (module ownership rules, section
// 6.1). The handlers call these methods.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/security"
)

// gigahostOrdersSchema is the current table definition. It is created when
// missing and upgraded column by column for databases created by earlier
// versions.
var gigahostOrdersSchema = `CREATE TABLE IF NOT EXISTS gigahost_orders (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	order_id TEXT NOT NULL,
	server_id INTEGER DEFAULT 0,
	status TEXT NOT NULL,
	plan_id INTEGER NOT NULL,
	region_id INTEGER NOT NULL,
	hourly_price_nok REAL NOT NULL DEFAULT 0.0,
	assigned_ip TEXT DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	price_id INTEGER DEFAULT 0,
	monthly_cap_nok REAL DEFAULT 0.0,
	currency TEXT DEFAULT '',
	provider_account_id TEXT NOT NULL DEFAULT '',
	provider_absent_at TEXT NOT NULL DEFAULT '',
	provider_absent_account_id TEXT NOT NULL DEFAULT '',
	provider_observed_at TEXT NOT NULL DEFAULT '',
	provider_account_stated_by TEXT NOT NULL DEFAULT '',
	provider_account_stated_at TEXT NOT NULL DEFAULT '',
	provider_account_withdrawn_by TEXT NOT NULL DEFAULT '',
	provider_account_withdrawn_at TEXT NOT NULL DEFAULT '',
	provider_account_statement TEXT NOT NULL DEFAULT ''
)`

// gigahostOrderColumns lists every optional column added after the original
// table. Each entry is applied with ALTER TABLE ADD COLUMN and an existing
// column is not an error, which makes the upgrade idempotent on any version.
var gigahostOrderColumns = []struct {
	name string
	ddl  string
}{
	{"nexus_server_id", `ALTER TABLE gigahost_orders ADD COLUMN nexus_server_id INTEGER DEFAULT 0`},
	{"last_error", `ALTER TABLE gigahost_orders ADD COLUMN last_error TEXT DEFAULT ''`},
	{"step", `ALTER TABLE gigahost_orders ADD COLUMN step TEXT DEFAULT ''`},
	{"price_id", `ALTER TABLE gigahost_orders ADD COLUMN price_id INTEGER DEFAULT 0`},
	{"monthly_cap_nok", `ALTER TABLE gigahost_orders ADD COLUMN monthly_cap_nok REAL DEFAULT 0.0`},
	{"currency", `ALTER TABLE gigahost_orders ADD COLUMN currency TEXT DEFAULT ''`},
	{"ssh_key_enc", `ALTER TABLE gigahost_orders ADD COLUMN ssh_key_enc TEXT DEFAULT ''`},
	{"ssh_public_key", `ALTER TABLE gigahost_orders ADD COLUMN ssh_public_key TEXT DEFAULT ''`},
	{"provider_ssh_key_id", `ALTER TABLE gigahost_orders ADD COLUMN provider_ssh_key_id INTEGER DEFAULT 0`},
	// The purchase-provenance stamp. It is added last and defaults to the empty
	// value, so every row that already exists - legacy, imported, mirror-created -
	// reads as "not purchased by this panel" and can never gain the stamp later.
	{"purchase_origin", `ALTER TABLE gigahost_orders ADD COLUMN purchase_origin TEXT NOT NULL DEFAULT ''`},
	{"purchase_recorded_at", `ALTER TABLE gigahost_orders ADD COLUMN purchase_recorded_at TEXT NOT NULL DEFAULT ''`},
	// Unknown historical rows remain NULL: neither identity nor registration proves repair.
	{"live_repaired_at", `ALTER TABLE gigahost_orders ADD COLUMN live_repaired_at TEXT`},
	// The order-level existence record. Absence used to be recordable only on the
	// server row an order registered, so an order that never registered one could not
	// be retired at all. Every existing row starts with an empty observation, which is
	// exactly "nothing has been observed", never an inferred deletion.
	{"provider_account_id", `ALTER TABLE gigahost_orders ADD COLUMN provider_account_id TEXT NOT NULL DEFAULT ''`},
	{"provider_absent_at", `ALTER TABLE gigahost_orders ADD COLUMN provider_absent_at TEXT NOT NULL DEFAULT ''`},
	{"provider_absent_account_id", `ALTER TABLE gigahost_orders ADD COLUMN provider_absent_account_id TEXT NOT NULL DEFAULT ''`},
	// The instant the existence record above was observed. Without it the record has
	// no order: two inventory reads complete in whatever order the provider answers,
	// and the last writer would win even when it describes the older instant. Every
	// existing row starts empty, which is "no observation yet" - it predates every
	// read rather than competing with one.
	{"provider_observed_at", `ALTER TABLE gigahost_orders ADD COLUMN provider_observed_at TEXT NOT NULL DEFAULT ''`},
	// Who stated, by hand, which provider account owns this order, and when. Both are
	// empty for every row whose owner was written by the purchase or read from a
	// provider answer, which is what keeps an observed owner from being mistaken for
	// a statement somebody can withdraw.
	{"provider_account_stated_by", `ALTER TABLE gigahost_orders ADD COLUMN provider_account_stated_by TEXT NOT NULL DEFAULT ''`},
	{"provider_account_stated_at", `ALTER TABLE gigahost_orders ADD COLUMN provider_account_stated_at TEXT NOT NULL DEFAULT ''`},
	{"provider_account_withdrawn_by", `ALTER TABLE gigahost_orders ADD COLUMN provider_account_withdrawn_by TEXT NOT NULL DEFAULT ''`},
	{"provider_account_withdrawn_at", `ALTER TABLE gigahost_orders ADD COLUMN provider_account_withdrawn_at TEXT NOT NULL DEFAULT ''`},
	// The lifecycle of the current attribution. It is what the omission decision consults,
	// so a statement an operator withdrew cannot be reinstated from the order's own server
	// row, and it is what makes "may this owner be withdrawn?" readable without inferring
	// it from an actor that a provider answer may have superseded. Every existing row starts
	// empty, which is "nobody stated an owner here".
	{"provider_account_statement", `ALTER TABLE gigahost_orders ADD COLUMN provider_account_statement TEXT NOT NULL DEFAULT ''`},
}

var gigahostOrderIndexes = []string{
	`CREATE INDEX IF NOT EXISTS idx_gigahost_orders_order_id ON gigahost_orders(order_id)`,
	`CREATE INDEX IF NOT EXISTS idx_gigahost_orders_status ON gigahost_orders(status)`,
}

// EnsureGigahostOrdersSchema creates or upgrades the ledger table. It is safe to
// call on every request and from a migration.
func (d *DB) EnsureGigahostOrdersSchema(ctx context.Context) error {
	if d == nil || d.sqlDB == nil {
		return nil
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	return d.ensureGigahostOrdersSchemaLocked(ctx)
}

func (d *DB) ensureGigahostOrdersSchemaLocked(ctx context.Context) error {
	if _, err := d.sqlDB.ExecContext(ctx, gigahostOrdersSchema); err != nil {
		return fmt.Errorf("failed to init gigahost_orders schema: %w", err)
	}
	if _, err := d.sqlDB.ExecContext(ctx, gigahostOrderAccountDecisionsSchema); err != nil {
		return fmt.Errorf("failed to init the order account decision journal: %w", err)
	}
	for _, col := range gigahostOrderColumns {
		// A duplicate column means the upgrade already ran; any other error is
		// a real failure and must not be swallowed silently.
		if _, err := d.sqlDB.ExecContext(ctx, col.ddl); err != nil && !isDuplicateColumnError(err) {
			return fmt.Errorf("failed to add gigahost_orders column %s: %w", col.name, err)
		}
	}
	for _, q := range gigahostOrderIndexes {
		if _, err := d.sqlDB.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("failed to create gigahost_orders index: %w", err)
		}
	}
	for _, q := range gigahostOrderAccountDecisionIndexes {
		if _, err := d.sqlDB.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("failed to create the order account decision index: %w", err)
		}
	}
	return nil
}

// isDuplicateColumnError reports the SQLite "duplicate column name" error that
// makes an ADD COLUMN upgrade idempotent.
func isDuplicateColumnError(err error) bool {
	return err != nil && containsFold(err.Error(), "duplicate column name")
}

func containsFold(haystack, needle string) bool {
	if len(needle) > len(haystack) {
		return false
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			a, b := haystack[i+j], needle[j]
			if 'A' <= a && a <= 'Z' {
				a += 'a' - 'A'
			}
			if 'A' <= b && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// migrateGigahostOrders upgrades an existing database at startup.
//
// It runs from runMigrationsLocked, which already holds writeMu, so it must not
// take the lock itself.
func (d *DB) migrateGigahostOrders(ctx context.Context) error {
	return d.ensureGigahostOrdersSchemaLocked(ctx)
}

// ListGigahostOrders returns every ledger row, newest first.
func (d *DB) ListGigahostOrders(ctx context.Context) ([]models.GigahostOrder, error) {
	if d == nil || d.sqlDB == nil {
		return []models.GigahostOrder{}, nil
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return nil, err
	}
	return d.readGigahostOrders(ctx)
}

// gigahostOrderSelectColumns is the canonical column list every ledger read scans in
// this order, so a second reader cannot drift from the first.
const gigahostOrderSelectColumns = `id, order_id, server_id, status, plan_id, region_id, hourly_price_nok, assigned_ip,
             created_at, updated_at, price_id, monthly_cap_nok, currency,
             purchase_origin, purchase_recorded_at, live_repaired_at, nexus_server_id,
             provider_account_id, provider_absent_at, provider_absent_account_id, provider_observed_at, step,
             provider_account_stated_by, provider_account_stated_at,
             provider_account_withdrawn_by, provider_account_withdrawn_at,
             provider_account_statement`

// readGigahostOrders is the shared SELECT body.
func (d *DB) readGigahostOrders(ctx context.Context) ([]models.GigahostOrder, error) {
	q := `SELECT ` + gigahostOrderSelectColumns + `
	      FROM gigahost_orders
	      ORDER BY id DESC`
	return d.scanGigahostOrders(ctx, q)
}

// ListGigahostDeployments reads the ledger for a page that only displays it.
//
// It differs from ListGigahostOrders in one decision: it never creates or upgrades the
// table. A dashboard render must not run schema DDL, and a panel that has never placed
// an order has no ledger, so a missing table is answered as "no deployments" instead of
// being created on the read path. Every other error is returned unchanged, because
// "could not read" is not "nothing is there".
func (d *DB) ListGigahostDeployments(ctx context.Context) ([]models.GigahostOrder, error) {
	if d == nil || d.sqlDB == nil {
		return []models.GigahostOrder{}, nil
	}
	list, err := d.scanGigahostOrders(ctx, `SELECT `+gigahostOrderSelectColumns+`
	      FROM gigahost_orders
	      ORDER BY id DESC`)
	if err != nil && containsFold(err.Error(), "no such table") {
		return []models.GigahostOrder{}, nil
	}
	return list, err
}

// gigahostOrderRowScanner is what both a single-row read and the list read decode from, so
// the two readers share one column list and one scan body instead of drifting apart.
type gigahostOrderRowScanner interface {
	Scan(dest ...any) error
}

// scanGigahostOrders runs a query with the canonical column order and scans it.
func (d *DB) scanGigahostOrders(ctx context.Context, q string) ([]models.GigahostOrder, error) {
	rows, err := d.sqlDB.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("failed to query gigahost orders: %w", err)
	}
	defer func() { _ = rows.Close() }()

	list := []models.GigahostOrder{}
	for rows.Next() {
		order, err := scanGigahostOrder(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *order)
	}
	return list, rows.Err()
}

// InsertGigahostOrder writes a new ledger row and sets its ID.
func (d *DB) InsertGigahostOrder(ctx context.Context, o *models.GigahostOrder) error {
	if d == nil || d.sqlDB == nil {
		return nil
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return err
	}
	// The provenance stamp is written here and nowhere else. It is one statement with
	// the row it describes, so a row cannot exist that claims a purchase origin
	// without having been written by the purchase path, and no later writer can add
	// the stamp to a row that appeared some other way.
	origin := strings.TrimSpace(o.PurchaseOrigin)
	recordedAt := ""
	if origin != "" {
		if o.PurchaseRecordedAt.IsZero() {
			o.PurchaseRecordedAt = o.CreatedAt
		}
		recordedAt = o.PurchaseRecordedAt.UTC().Format(time.RFC3339Nano)
	}
	// The panel's own registration is part of the row's provenance: a deployment records the
	// server it created on the order it was created for. Without this the ledger holds no
	// attribution between an order and the backend it admitted, so the one durable fact that
	// answers "may this backend be admitted?" cannot be asked for an immediate setup at all -
	// only a saved job carried it, on the intent row.
	//
	// The provider account is written here with the row for the same reason: the purchase is
	// the one instant at which the panel knows which account it bought from, because it is
	// the credential it just asked to sell the server. Reading it later from whichever
	// credential happens to be configured would make an order's ownership follow the key.
	// o.ProviderAccountID is empty when the provider did not name its account at purchase
	// time, which is recorded as unknown rather than guessed.
	q := `INSERT INTO gigahost_orders
	      (order_id, server_id, status, plan_id, region_id, hourly_price_nok, assigned_ip,
	       created_at, updated_at, price_id, monthly_cap_nok, currency,
	       purchase_origin, purchase_recorded_at, nexus_server_id, provider_account_id)
	      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	res, err := d.sqlDB.ExecContext(ctx, q,
		o.OrderID, o.ServerID, o.Status, o.PlanID, o.RegionID, o.HourlyPriceNOK, o.AssignedIP,
		o.CreatedAt.Format(time.RFC3339), o.UpdatedAt.Format(time.RFC3339),
		o.PriceID, o.MonthlyCapNOK, o.Currency,
		origin, recordedAt, o.NexusServerID, strings.TrimSpace(o.ProviderAccountID),
	)
	if err != nil {
		return fmt.Errorf("failed to insert gigahost order: %w", err)
	}
	if id, idErr := res.LastInsertId(); idErr == nil {
		o.ID = id
	}
	return nil
}

// UpdateGigahostOrder updates the provider identity and status of a row.
//
// Price identity is written once at order time and is not rewritten here, and neither
// is purchase provenance: this is not the purchase writer, so a row that reached the
// ledger some other way must not be able to acquire the stamp by being updated. The
// columns are simply absent from the SET list, which is the enforcement.
//
// It is an ordinary provider-observation commit, so an ending the ledger already records
// for this order outranks the status it carries - see gigahostStatusOverwriteRefused.
func (d *DB) UpdateGigahostOrder(ctx context.Context, o *models.GigahostOrder) error {
	if d == nil || d.sqlDB == nil {
		return nil
	}
	return d.updateGigahostOrder(ctx, o, o.LiveRepairedAt, gigahostWriteObservation)
}

// gigahostOrderWrite names what one ledger commit is allowed to replace.
//
// It is the entry point's identity, not a permission: the decision is still made here, at
// the commit, against the row the ledger actually holds at that instant. Naming the three
// operations keeps the repair consistency check the observation entry has always carried
// separate from the one correction a recorded deletion admits, so neither can weaken the
// other.
type gigahostOrderWrite int

const (
	// gigahostWriteObservation records a provider answer about an order - the outcome of an
	// orders refresh, of the purchase call, or of a reconciliation pass. A recorded ending
	// outranks it: the read that produced the answer began before that ending was committed,
	// so the status it carries describes an order whose life had not yet been decided, and
	// writing it would replace the fact every later fence consults.
	gigahostWriteObservation gigahostOrderWrite = iota
	// gigahostWriteObservationFenced is the same answer committed together with the repair
	// evidence it was read with: it may only land if no other reader recorded a repair since
	// this observation began, and it writes the repair stamp. It is guarded against a
	// recorded ending exactly as the ordinary writer is.
	gigahostWriteObservationFenced
	// gigahostWriteDeletionRepair records the single correction an ending admits: an
	// affirmative provider inventory listing that names this order as live. It corrects a
	// recorded deletion only. A deletion is the panel's copy of an observation about the
	// server, so a listing that names that server again is the newer observation of the same
	// thing. A cancellation or a terminal failure is the order's own outcome, which no
	// inventory read can decide, so neither is corrected here.
	gigahostWriteDeletionRepair
)

// gigahostWriteIsFenced reports whether this commit carries the repair consistency check and
// writes the repair stamp. Only the ordinary observation leaves the stamp alone.
func gigahostWriteIsFenced(write gigahostOrderWrite) bool {
	return write != gigahostWriteObservation
}

// gigahostStatusOverwriteRefused decides whether this commit may replace the status the
// ledger holds right now.
//
// The authority is models.GigahostOrder.Retired - the one predicate the grid, the history
// view, the setup approvals and every admission fence read - so no surface can disagree with
// this writer about which rows are protected. A recorded ending is what all of them consult,
// so an observation may not replace it with anything but itself: repeating the recorded
// ending replaces nothing, and the provenance around it may still move.
//
// It is deliberately a wider predicate than gigahostOrderEndingRecorded, which the progress
// writer uses. That writer is what supplies the onboarding journal, so refusing on the derived
// provider-final reading would make every honest install failure unwritable. This writer
// writes no journal column at all - its statement cannot clear the step or the registration -
// so the derived reading is not circular here, and a journal-free `failed` row is a hard stop
// this commit must respect like any other.
//
// A row the ledger does not hold is not an observation about an order, and a row that holds
// no ending has nothing to protect.
func gigahostStatusOverwriteRefused(
	recorded *models.GigahostOrder, incoming *models.GigahostOrder, write gigahostOrderWrite,
) bool {
	if recorded == nil || incoming == nil {
		return false
	}
	// Asked before the ending question, because a journal-backed failure is deliberately
	// NOT an ending - it is live and polled - and that is exactly the row whose status a
	// provider progress word must not replace.
	if !gigahostRecordedFailureAdmitsStatus(recorded, incoming) {
		return true
	}
	if !recorded.Retired() {
		return false
	}
	if gigahostDeletionCorrectionAdmitted(recorded, incoming, write) {
		return false
	}
	return !gigahostOrderStatusesEqual(recorded.Status, incoming.Status)
}

// gigahostRecordedFailureAdmitsStatus reports whether this commit may replace a recorded
// failure the panel's own onboarding journal accompanies.
//
// That status is the panel's execution outcome, not a provider observation, and the two are
// different facts about the same row. Once the polling loop consults
// models.GigahostOrder.Retired - which is what makes such a row still live and worth asking
// about - the provider is read again, and its answer is a *progress* word: an operator's
// failed install on a VPS that is up is exactly `installing_protocol` recorded beside
// `ready` at the provider. Writing that word over the failure would report the install as
// merely not-started-yet and take away the Retry the operator needs, which is the same
// defect the inventory writer already refuses to create (see
// gigahostInventoryStatusRecorded: its spelling is an adjective about the server, and the
// row's status is also read as "did this install work").
//
// Only the panel's own execution may supersede its own failure, and it does so through
// RecordGigahostDeployProgress, which is the writer that supplies the journal. A provider
// *ending* is different in kind and is still applied: the provider has said how the
// deployment ended, which is a fact about this order rather than a progress word.
func gigahostRecordedFailureAdmitsStatus(recorded *models.GigahostOrder, incoming *models.GigahostOrder) bool {
	if recorded == nil || incoming == nil {
		return true
	}
	if recorded.FailureIsProviderFinal() || !models.IsGigahostOrderFailedStatus(recorded.Status) {
		return true
	}
	// A report that repeats the recorded failure replaces nothing, so the provenance
	// around it may still move - that is the ordinary admission every ending row keeps.
	if gigahostOrderStatusesEqual(recorded.Status, incoming.Status) {
		return true
	}
	return models.IsGigahostOrderEndedStatus(incoming.Status)
}

// gigahostDeletionCorrectionAdmitted reports whether this commit is the one correction a
// recorded ending admits: an affirmative provider inventory listing that names this order's
// server live, replacing a recorded deletion.
//
// A deletion claims the deployed server is gone, so a listing that names that server again is
// the newer observation of the same fact. The exception is keyed on both halves deliberately.
// A cancellation says nothing about the server, so an inventory read cannot decide it and must
// not correct it. And the incoming status must be live: admitting one ending in place of
// another would turn this into a general license to swap endings.
func gigahostDeletionCorrectionAdmitted(
	recorded *models.GigahostOrder, incoming *models.GigahostOrder, write gigahostOrderWrite,
) bool {
	return write == gigahostWriteDeletionRepair &&
		models.IsGigahostOrderDeletedStatus(recorded.Status) &&
		!models.IsGigahostOrderEndedStatus(incoming.Status)
}

// gigahostOrderStatusesEqual compares two recorded statuses the way the ledger stores
// them: case and surrounding whitespace are not part of the value.
func gigahostOrderStatusesEqual(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// gigahostOrderForWriteLocked reads the row this commit addresses, inside the write mutex,
// so the decision above and the write it guards are one critical section.
//
// It addresses the row exactly as the UPDATE does - by row id, or by a non-empty order id -
// so the row that is judged is the row that is written. A missing row answers nil, which is
// the pre-existing behavior for a deployment the ledger does not hold: no record is not an
// observation, and a first-time write may legitimately have none. It deliberately performs
// no schema work, because it runs while the write mutex is held.
func (d *DB) gigahostOrderForWriteLocked(ctx context.Context, o *models.GigahostOrder) (*models.GigahostOrder, error) {
	row := d.sqlDB.QueryRowContext(ctx,
		`SELECT `+gigahostOrderSelectColumns+`
		   FROM gigahost_orders
		  WHERE (id = ? OR (order_id = ? AND order_id != ''))
		  ORDER BY id DESC LIMIT 1`, o.ID, o.OrderID)
	recorded, err := scanGigahostOrder(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) || containsFold(err.Error(), "no such table") {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read the order %q this write addresses: %w", o.OrderID, err)
	}
	return recorded, nil
}

func (d *DB) updateGigahostOrder(ctx context.Context, o *models.GigahostOrder, observedRepair *time.Time, write gigahostOrderWrite) error {
	o.UpdatedAt = time.Now().UTC()
	q := `UPDATE gigahost_orders
	      SET order_id = ?, server_id = ?, status = ?, assigned_ip = ?, updated_at = ?,
	          price_id = CASE WHEN ? > 0 THEN ? ELSE price_id END,
	          monthly_cap_nok = CASE WHEN ? > 0 THEN ? ELSE monthly_cap_nok END,
	          hourly_price_nok = CASE WHEN ? > 0 THEN ? ELSE hourly_price_nok END,
	          currency = CASE WHEN ? != '' THEN ? ELSE currency END,
	          live_repaired_at = CASE WHEN ? THEN ? ELSE live_repaired_at END
	      WHERE (id = ? OR (order_id = ? AND order_id != ''))
	        AND (? = 0 OR live_repaired_at IS ?)`
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	// The row is read under this mutex, immediately before the statement that writes it, so
	// the ending this commit must respect is the ending that is durable at this instant -
	// not the state the caller loaded before it waited on the provider.
	recorded, err := d.gigahostOrderForWriteLocked(ctx, o)
	if err != nil {
		return err
	}
	if gigahostStatusOverwriteRefused(recorded, o, write) {
		return fmt.Errorf("%w: order %s records %q, so this observation's %q may not replace it",
			ErrOrderEnded, o.OrderID, recorded.Status, o.Status)
	}
	fenced := gigahostWriteIsFenced(write)
	result, err := d.sqlDB.ExecContext(ctx, q,
		o.OrderID, o.ServerID, o.Status, o.AssignedIP, o.UpdatedAt.Format(time.RFC3339),
		o.PriceID, o.PriceID,
		o.MonthlyCapNOK, o.MonthlyCapNOK,
		o.HourlyPriceNOK, o.HourlyPriceNOK,
		o.Currency, o.Currency,
		fenced, gigahostRepairTimeValue(o.LiveRepairedAt),
		o.ID, o.OrderID, fenced, gigahostRepairTimeValue(observedRepair),
	)
	if err != nil {
		return err
	}
	if fenced {
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return ErrGigahostObservationRetired
		}
	}
	return nil
}

// orderCredentialQuery is the shared SELECT for one credential row. Both readers
// use it so the column list and scan order cannot drift apart.
const orderCredentialQuery = `SELECT order_id, ssh_key_enc, ssh_public_key, provider_ssh_key_id
	FROM gigahost_orders`

// scanOrderCredential reads one credential row, decrypting the private key.
//
// A row with no stored credential reports found=false without an error; a stored
// credential that cannot be decrypted is an error, never a silent absence.
func (d *DB) scanOrderCredential(row *sql.Row, what string) (*models.GigahostOrderCredential, bool, error) {
	var cred models.GigahostOrderCredential
	var encKey, publicKey sql.NullString
	var providerKeyID sql.NullInt64
	if err := row.Scan(&cred.OrderID, &encKey, &publicKey, &providerKeyID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("failed to read %s: %w", what, err)
	}
	if !encKey.Valid || encKey.String == "" {
		return nil, false, nil
	}
	plain, err := security.DecryptCredential(encKey.String, d.secretKey)
	if err != nil {
		return nil, false, fmt.Errorf("failed to decrypt %s: %w", what, err)
	}
	cred.PrivateKey = plain
	cred.PublicKey = publicKey.String
	cred.ProviderKeyID = providerKeyID.Int64
	return &cred, true, nil
}

// SetGigahostOrderCredential attaches the managed SSH credential to an existing
// ledger row, addressed by the row's order_id.
//
// The private key is encrypted with the same credential encryption the server
// table uses, so the panel holds one encryption boundary rather than a second
// key store. PublicKey and ProviderKeyID are the correlation between what this
// order authorized at the provider and the material the panel will log in with;
// they are deliberately stored in clear because neither is a secret.
//
// An update that matches no row is an error: a credential with no order would be
// access material nobody owns, and silently dropping it would lose the ability to
// ever reach the server.
func (d *DB) SetGigahostOrderCredential(ctx context.Context, cred *models.GigahostOrderCredential) error {
	if d == nil || d.sqlDB == nil {
		return nil
	}
	if err := validateOrderCredential(cred); err != nil {
		return err
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return err
	}
	encKey, err := d.encryptOrderCredential(cred.PrivateKey)
	if err != nil {
		return err
	}
	return d.writeOrderCredential(ctx, cred, encKey)
}

// writeOrderCredential performs the row update and refuses an update that matched
// no row, so a credential can never exist without the order it belongs to.
func (d *DB) writeOrderCredential(ctx context.Context, cred *models.GigahostOrderCredential, encKey string) error {
	q := `UPDATE gigahost_orders
	      SET ssh_key_enc = ?, ssh_public_key = ?, provider_ssh_key_id = ?, updated_at = ?
	      WHERE order_id = ?`
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	res, err := d.sqlDB.ExecContext(ctx, q,
		encKey, cred.PublicKey, cred.ProviderKeyID, time.Now().UTC().Format(time.RFC3339), cred.OrderID,
	)
	if err != nil {
		return fmt.Errorf("failed to store gigahost order ssh credential: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to confirm gigahost order ssh credential write: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("no gigahost order row matches order id %q", cred.OrderID)
	}
	return nil
}

// validateOrderCredential rejects a credential that could not be stored
// meaningfully: it must name an existing order and carry material.
func validateOrderCredential(cred *models.GigahostOrderCredential) error {
	if cred == nil || strings.TrimSpace(cred.OrderID) == "" {
		return errors.New("gigahost order credential requires an order id")
	}
	if strings.TrimSpace(cred.PrivateKey) == "" {
		return errors.New("gigahost order credential requires private key material")
	}
	return nil
}

// encryptOrderCredential applies the repository credential encryption, and leaves
// an already-encrypted value untouched so a re-store cannot double-encrypt.
func (d *DB) encryptOrderCredential(privateKey string) (string, error) {
	if security.LooksLikeFernetToken(privateKey) {
		return privateKey, nil
	}
	enc, err := security.EncryptCredential(privateKey, d.secretKey)
	if err != nil {
		return "", fmt.Errorf("failed to encrypt gigahost order ssh key: %w", err)
	}
	return enc, nil
}

// IsGigahostOrderRetired reports whether the panel's own durable records say this
// order's life has ended, through the one predicate every consumer shares
// (models.GigahostOrder.Retired).
//
// It is the question a saved setup approval and a background worker must ask before
// producing an effect for an order: an approval is addressed by an order id, and its own
// row carries neither the provider absence observation nor the onboarding journal, so
// without this read a job could work on a deployment the panel has already recorded as
// gone. A missing row is not a retirement: found=false means the ledger never recorded
// this order, which is a different fact and must not silently remove an action.
func (d *DB) IsGigahostOrderRetired(ctx context.Context, orderID string) (bool, error) {
	if d == nil || d.sqlDB == nil || strings.TrimSpace(orderID) == "" {
		return false, nil
	}
	order, found, err := d.GetGigahostOrder(ctx, orderID)
	if err != nil || !found || order == nil {
		return false, err
	}
	return order.Retired(), nil
}

// GigahostOrderRetirementByOrderID answers, per order id, whether the panel's own
// durable records say that order's life has ended.
//
// It exists because saved setup work is not the order list. The list computes a row's
// ending from the row it already holds, but a saved approval is addressed by its own
// order id and its row is read from a different query, so a surface that only knows the
// approval had no way to ask the question at all. Without this join, an order the panel
// has recorded as gone stayed offered for setup, and its background tracker kept
// polling a provider that no longer held the deployment.
//
// One decision produces every answer: models.GigahostOrder.Retired is the same predicate
// the grid and the history view present from, so no two surfaces can disagree about the
// same order. A missing row and a failed read both answer "not retired": absence of a
// record is not an observation, and this read must never be the reason an action
// disappears.
func (d *DB) GigahostOrderRetirementByOrderID(ctx context.Context, orderIDs []string) map[string]bool {
	retired := make(map[string]bool, len(orderIDs))
	if d == nil || d.sqlDB == nil || len(orderIDs) == 0 {
		return retired
	}
	wanted := make([]string, 0, len(orderIDs))
	seen := make(map[string]struct{}, len(orderIDs))
	for _, orderID := range orderIDs {
		id := strings.TrimSpace(orderID)
		if id == "" {
			continue
		}
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		wanted = append(wanted, id)
	}
	if len(wanted) == 0 {
		return retired
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return retired
	}
	// The order id is bound, never interpolated; only the marker count is rendered.
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(wanted)), ",")
	args := make([]any, 0, len(wanted))
	for _, id := range wanted {
		args = append(args, id)
	}
	q := `SELECT ` + gigahostOrderSelectColumns + `
	      FROM gigahost_orders
	      WHERE order_id IN (` + placeholders + `)` // #nosec G202 -- placeholder count only; all values are bound arguments
	rows, err := d.sqlDB.QueryContext(ctx, q, args...)
	if err != nil {
		return retired
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		order, scanErr := scanGigahostOrder(rows)
		if scanErr != nil {
			return retired
		}
		if order.Retired() {
			retired[order.OrderID] = true
		}
	}
	if rows.Err() != nil {
		return retired
	}
	return retired
}

// GetGigahostOrder returns one ledger row addressed by its provider order id.
// found=false means the ledger has no such order.
//
// It reads the canonical column list, so a caller that reloads a row after a refused write
// sees the same record the list read: every column, including the panel server the order
// registered. A narrower projection here made a reloaded row look as though it had never
// registered a server, which silently withdrew the durable existence record the caller was
// about to consult.
func (d *DB) GetGigahostOrder(ctx context.Context, orderID string) (*models.GigahostOrder, bool, error) {
	if d == nil || d.sqlDB == nil || strings.TrimSpace(orderID) == "" {
		return nil, false, nil
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return nil, false, err
	}
	q := `SELECT ` + gigahostOrderSelectColumns + `
	      FROM gigahost_orders WHERE order_id = ? ORDER BY id DESC LIMIT 1`
	row := d.sqlDB.QueryRowContext(ctx, q, orderID)
	order, err := scanGigahostOrder(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("failed to read gigahost order: %w", err)
	}
	return order, true, nil
}

// scanGigahostOrder decodes one row selected with gigahostOrderSelectColumns, so the
// single-order read and the list read cannot drift from each other.
func scanGigahostOrder(row gigahostOrderRowScanner) (*models.GigahostOrder, error) {
	var o models.GigahostOrder
	var createdAt, updatedAt string
	var assignedIP, currency sql.NullString
	var purchaseOrigin, purchaseRecordedAt, liveRepairedAt sql.NullString
	var priceID, nexusServerID sql.NullInt64
	var monthlyCap sql.NullFloat64
	var providerAccountID, providerAbsentAt, providerAbsentAccountID, providerObservedAt, step sql.NullString
	var providerAccountStatedBy, providerAccountStatedAt sql.NullString
	var providerAccountWithdrawnBy, providerAccountWithdrawnAt, providerAccountStatement sql.NullString
	if err := row.Scan(
		&o.ID, &o.OrderID, &o.ServerID, &o.Status, &o.PlanID, &o.RegionID,
		&o.HourlyPriceNOK, &assignedIP, &createdAt, &updatedAt,
		&priceID, &monthlyCap, &currency,
		&purchaseOrigin, &purchaseRecordedAt, &liveRepairedAt, &nexusServerID,
		&providerAccountID, &providerAbsentAt, &providerAbsentAccountID, &providerObservedAt, &step,
		&providerAccountStatedBy, &providerAccountStatedAt,
		&providerAccountWithdrawnBy, &providerAccountWithdrawnAt, &providerAccountStatement,
	); err != nil {
		return nil, err
	}
	o.AssignedIP = assignedIP.String
	o.Currency = currency.String
	o.PriceID = int(priceID.Int64)
	o.NexusServerID = nexusServerID.Int64
	o.MonthlyCapNOK = monthlyCap.Float64
	o.PurchaseOrigin = purchaseOrigin.String
	o.PurchaseRecordedAt = parseSetupTimestamp(purchaseRecordedAt.String)
	o.LiveRepairedAt = parseGigahostRepairTime(liveRepairedAt)
	o.ProviderAccountID = strings.TrimSpace(providerAccountID.String)
	o.ProviderAbsentAt = strings.TrimSpace(providerAbsentAt.String)
	o.ProviderAbsentAccountID = strings.TrimSpace(providerAbsentAccountID.String)
	o.ProviderObservedAt = strings.TrimSpace(providerObservedAt.String)
	o.ProviderAccountStatedBy = strings.TrimSpace(providerAccountStatedBy.String)
	o.ProviderAccountStatedAt = strings.TrimSpace(providerAccountStatedAt.String)
	o.ProviderAccountWithdrawnBy = strings.TrimSpace(providerAccountWithdrawnBy.String)
	o.ProviderAccountWithdrawnAt = strings.TrimSpace(providerAccountWithdrawnAt.String)
	o.ProviderAccountStatement = strings.TrimSpace(providerAccountStatement.String)
	o.Step = strings.TrimSpace(step.String)
	o.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
	o.UpdatedAt, _ = time.Parse(time.RFC3339, updatedAt)
	return &o, nil
}

// HasGigahostOrderCredential reports whether the order row carries a non-empty
// stored credential.
//
// It deliberately does not decrypt: a background tracker only needs to know
// whether a usable credential reference exists, and there is no reason to bring
// private key material into a scheduler loop. An undecryptable credential is
// still reported as present here; the setup path that actually uses it will fail
// loudly at that point.
func (d *DB) HasGigahostOrderCredential(ctx context.Context, orderID string) (bool, error) {
	if d == nil || d.sqlDB == nil || strings.TrimSpace(orderID) == "" {
		return false, nil
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return false, err
	}
	var encKey sql.NullString
	err := d.sqlDB.QueryRowContext(ctx,
		`SELECT ssh_key_enc FROM gigahost_orders WHERE order_id = ?`, orderID).Scan(&encKey)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("failed to read gigahost order credential presence: %w", err)
	}
	return encKey.Valid && strings.TrimSpace(encKey.String) != "", nil
}

// GetGigahostOrderCredential returns the managed credential stored against an
// order id, with the private key decrypted.
//
// It reports found=false when the row has no credential recorded (every order
// created before this existed, and any order placed without a managed key).
// A stored credential that cannot be decrypted is an error, never a silent
// "no credential": the server would otherwise look unreachable for a reason the
// operator cannot see.
func (d *DB) GetGigahostOrderCredential(ctx context.Context, orderID string) (*models.GigahostOrderCredential, bool, error) {
	if d == nil || d.sqlDB == nil || strings.TrimSpace(orderID) == "" {
		return nil, false, nil
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return nil, false, err
	}
	row := d.sqlDB.QueryRowContext(ctx, orderCredentialQuery+` WHERE order_id = ?`, orderID)
	return d.scanOrderCredential(row, "gigahost order ssh credential")
}

// LatestGigahostOrderCredential returns the most recently written managed
// credential, with the private key decrypted.
//
// It exists so a new order does not add another account key: the account has a
// finite, operator-visible key list, and re-using the material already recorded
// keeps that list from growing on every order. found=false means no order has ever
// recorded a credential, which is the only case that needs new key material.
func (d *DB) LatestGigahostOrderCredential(ctx context.Context) (*models.GigahostOrderCredential, bool, error) {
	if d == nil || d.sqlDB == nil {
		return nil, false, nil
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return nil, false, err
	}
	row := d.sqlDB.QueryRowContext(ctx, orderCredentialQuery+`
		WHERE ssh_key_enc IS NOT NULL AND ssh_key_enc != ''
		ORDER BY id DESC LIMIT 1`)
	return d.scanOrderCredential(row, "reusable gigahost order ssh credential")
}
