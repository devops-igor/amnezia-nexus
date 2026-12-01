package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/security"
)

// GetAllServers retrieves all server records ordered by ID, decrypting credentials and deserializing protocols.
func (d *DB) GetAllServers(ctx context.Context) ([]models.Server, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.sqlDB.QueryContext(ctx, "SELECT id, name, host, ssh_user, ssh_port, ssh_pass, ssh_key, protocols, created_at, provider_absent_at, provider_absent_account_id, provider_account_id FROM servers ORDER BY id")
	if err != nil {
		return nil, fmt.Errorf("failed to query servers: %w", err)
	}
	defer rows.Close()

	var servers []models.Server
	for rows.Next() {
		s, err := d.scanServer(rows)
		if err != nil {
			return nil, err
		}
		servers = append(servers, s)
	}

	return servers, rows.Err()
}

// GetServer retrieves a server by ID, decrypting credentials. Returns nil, nil if not found.
func (d *DB) GetServer(ctx context.Context, id int64) (*models.Server, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	row := d.sqlDB.QueryRowContext(ctx, "SELECT id, name, host, ssh_user, ssh_port, ssh_pass, ssh_key, protocols, created_at, provider_absent_at, provider_absent_account_id, provider_account_id FROM servers WHERE id = ?", id)
	s, err := d.scanServerRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to get server %d: %w", id, err)
	}
	return &s, nil
}

// GetServerByID is an alias for GetServer.
func (d *DB) GetServerByID(ctx context.Context, id int64) (*models.Server, error) {
	return d.GetServer(ctx, id)
}

// IsServerProviderAbsent reports whether the provider's own inventory has
// confirmed that a server no longer exists. A row that is not found reports
// false: nothing is known about it, and a caller must not read "missing" as
// "provider-confirmed absent".
func (d *DB) IsServerProviderAbsent(ctx context.Context, id int64) (bool, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	var observed sql.NullString
	err := d.sqlDB.QueryRowContext(ctx,
		"SELECT provider_absent_at FROM servers WHERE id = ?", id).Scan(&observed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("failed to read provider absence for server %d: %w", id, err)
	}
	return observed.Valid && strings.TrimSpace(observed.String) != "", nil
}

// ListProviderAbsentServerIDs returns the ids of the servers the provider's own
// inventory has already contradicted.
//
// It is the narrow read a selection path needs: one indexed column, no credential
// decryption, no row materialization, and no interpretation. An empty result means
// "nothing is confirmed absent", which is also what a caller must assume when the read
// fails - absence is a positive observation, never a default.
func (d *DB) ListProviderAbsentServerIDs(ctx context.Context) ([]int64, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.sqlDB.QueryContext(ctx,
		"SELECT id FROM servers WHERE provider_absent_at IS NOT NULL AND TRIM(provider_absent_at) <> '' ORDER BY id")
	if err != nil {
		return nil, fmt.Errorf("failed to list provider-absent servers: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to read provider-absent server id: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to list provider-absent servers: %w", err)
	}
	return ids, nil
}

// GetServerCount returns the total number of configured servers.
func (d *DB) GetServerCount(ctx context.Context) (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	var count int
	err := d.sqlDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM servers").Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count servers: %w", err)
	}
	return count, nil
}

// CountServers is an alias for GetServerCount.
func (d *DB) CountServers(ctx context.Context) (int, error) {
	return d.GetServerCount(ctx)
}

// CreateServer inserts a new server record, encrypting credentials and serializing protocols.
func (d *DB) CreateServer(ctx context.Context, s *models.Server) (int64, error) {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	return d.insertServer(ctx, d.sqlDB, s)
}

type serverInserter interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (d *DB) insertServer(ctx context.Context, db serverInserter, s *models.Server) (int64, error) {
	encPass, encKey, err := d.encryptedCredentials(s.SSHPass, s.SSHKey)
	if err != nil {
		return 0, err
	}

	cleanedProtocols := security.StripSensitiveProtocolFields(s.Protocols)
	if cleanedProtocols == nil {
		cleanedProtocols = make(map[string]any)
	}
	protoBytes, err := json.Marshal(cleanedProtocols)
	if err != nil {
		return 0, fmt.Errorf("failed to marshal protocols JSON: %w", err)
	}

	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	createdAtStr := formatTime(s.CreatedAt)

	var res sql.Result
	if s.ID > 0 {
		res, err = db.ExecContext(ctx,
			"INSERT INTO servers (id, name, host, ssh_user, ssh_port, ssh_pass, ssh_key, protocols, created_at, provider_account_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			s.ID, s.Name, s.Host, s.SSHUser, s.SSHPort, encPass, encKey, string(protoBytes), createdAtStr, s.ProviderAccountID,
		)
	} else {
		res, err = db.ExecContext(ctx,
			"INSERT INTO servers (name, host, ssh_user, ssh_port, ssh_pass, ssh_key, protocols, created_at, provider_account_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
			s.Name, s.Host, s.SSHUser, s.SSHPort, encPass, encKey, string(protoBytes), createdAtStr, s.ProviderAccountID,
		)
	}

	if err != nil {
		return 0, fmt.Errorf("failed to insert server: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	s.ID = id
	return id, nil
}

// encryptedCredentials encrypts the credentials a row is inserted with. A value
// that is empty or already carries a Fernet token is passed through unchanged, so
// a caller that decrypted a stored credential does not wrap it twice.
//
// It is separate from the insert so both credentials follow one rule and the
// insert statement itself stays readable.
func (d *DB) encryptedCredentials(pass, key string) (string, string, error) {
	encPass, err := d.encryptCredentialIfNeeded(pass, "ssh password")
	if err != nil {
		return "", "", err
	}
	encKey, err := d.encryptCredentialIfNeeded(key, "ssh key")
	if err != nil {
		return "", "", err
	}
	return encPass, encKey, nil
}

func (d *DB) encryptCredentialIfNeeded(value, what string) (string, error) {
	if value == "" || security.LooksLikeFernetToken(value) {
		return value, nil
	}
	encrypted, err := security.EncryptCredential(value, d.secretKey)
	if err != nil {
		return "", fmt.Errorf("failed to encrypt %s: %w", what, err)
	}
	return encrypted, nil
}

// UpdateServer dynamically updates fields on a server, validating against the column allowlist.
func (d *DB) UpdateServer(ctx context.Context, id int64, updates map[string]any) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	fieldMap := map[string]string{
		"name":        "name",
		"host":        "host",
		"username":    "ssh_user",
		"ssh_user":    "ssh_user",
		"ssh_port":    "ssh_port",
		"password":    "ssh_pass",
		"ssh_pass":    "ssh_pass",
		"private_key": "ssh_key",
		"ssh_key":     "ssh_key",
		"protocols":   "protocols",
	}

	mapped := make(map[string]any)
	for k, v := range updates {
		col, ok := fieldMap[k]
		if !ok {
			col = k
		}
		if !allowedServerColumns[col] {
			return fmt.Errorf("unknown server column: %s", col)
		}
		mapped[col] = v
	}

	if len(mapped) == 0 {
		return nil
	}

	var setClauses []string
	var values []any

	for col, val := range mapped {
		if col == "protocols" {
			if m, ok := val.(map[string]any); ok {
				cleaned := security.StripSensitiveProtocolFields(m)
				b, err := json.Marshal(cleaned)
				if err != nil {
					return fmt.Errorf("failed to marshal protocols: %w", err)
				}
				val = string(b)
			}
		}
		if col == "ssh_pass" || col == "ssh_key" {
			strVal, _ := val.(string)
			if strVal != "" && !security.LooksLikeFernetToken(strVal) {
				enc, err := security.EncryptCredential(strVal, d.secretKey)
				if err != nil {
					return fmt.Errorf("failed to encrypt %s: %w", col, err)
				}
				val = enc
			}
		}

		setClauses = append(setClauses, fmt.Sprintf("%s = ?", col))
		values = append(values, val)
	}

	values = append(values, id)
	// #nosec G201 -- Column names are validated against allowedServerColumns allowlist
	query := fmt.Sprintf("UPDATE servers SET %s WHERE id = ?", strings.Join(setClauses, ", "))

	_, err := d.sqlDB.ExecContext(ctx, query, values...)
	if err != nil {
		return fmt.Errorf("failed to update server %d: %w", id, err)
	}
	return nil
}

// UpdateServerStats updates runtime statistics or server status metadata.
func (d *DB) UpdateServerStats(ctx context.Context, id int64, stats map[string]any) error {
	return d.UpdateServer(ctx, id, map[string]any{"protocols": stats})
}

// UpdateServerReachability updates reachability probe state.
func (d *DB) UpdateServerReachability(ctx context.Context, id int64, status models.ReachabilityStatus) error {
	d.reachabilityMu.Lock()
	defer d.reachabilityMu.Unlock()
	d.reachabilityCache[id] = status
	return nil
}

// UpdateServerReachabilityExtended updates reachability probe state with extended probe details.
func (d *DB) UpdateServerReachabilityExtended(ctx context.Context, id int64, status models.ReachabilityStatus, details map[string]any) error {
	return d.UpdateServerReachability(ctx, id, status)
}

// UpdateServerProtocols updates the protocols JSON blob for a server.
func (d *DB) UpdateServerProtocols(ctx context.Context, id int64, protocols map[string]any) error {
	return d.updateServerProtocols(ctx, id, protocols, "")
}

// UpdateServerProtocolsForOrder records a protocol installation for a server a deployment
// registered, refusing when the order that deployment belongs to has ended.
//
// It exists because this record IS the evidence that a remote installation happened:
// writing it after the order ended persists the outcome of an effect the panel should not
// have issued at all. The question and the write are one critical section under the mutex
// every retirement writer takes, so a retirement committed before this call is visible to
// it, and a refusal leaves the row exactly as it was.
//
// An empty order id asks no question. That is the pre-existing behavior for the
// administrator's own install path, where no order is involved.
func (d *DB) UpdateServerProtocolsForOrder(
	ctx context.Context, id int64, protocols map[string]any, orderID string,
) error {
	return d.updateServerProtocols(ctx, id, protocols, orderID)
}

// updateServerProtocols performs the write, asking the order's own ending first when the
// caller named one.
func (d *DB) updateServerProtocols(ctx context.Context, id int64, protocols map[string]any, orderID string) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	if strings.TrimSpace(orderID) != "" {
		// The metadata this writes describes the server the order's installation
		// produced. A setup attempt that lost the order may not rewrite it, so the
		// ownership question is asked under the same mutex as the write.
		if err := d.setupAttemptAdmitsBackendWriteLocked(ctx, d.sqlDB); err != nil {
			return err
		}
		ended, err := gigahostOrderEndedFrom(ctx, d.sqlDB, orderID)
		if err != nil {
			return err
		}
		if ended {
			return fmt.Errorf("%w: order %s", ErrOrderEnded, orderID)
		}
	}

	cleaned := security.StripSensitiveProtocolFields(protocols)
	if cleaned == nil {
		cleaned = make(map[string]any)
	}
	b, err := json.Marshal(cleaned)
	if err != nil {
		return fmt.Errorf("failed to marshal protocols JSON: %w", err)
	}

	_, err = d.sqlDB.ExecContext(ctx, "UPDATE servers SET protocols = ? WHERE id = ?", string(b), id)
	if err != nil {
		return fmt.Errorf("failed to update server protocols: %w", err)
	}
	return nil
}

// UpdateServerSSHStatus updates SSH status for a server.
func (d *DB) UpdateServerSSHStatus(ctx context.Context, id int64, status string) error {
	// Status tracking
	return nil
}

// SetServerProviderAbsence records the provider's current view of a
// provider-provisioned server. A non-zero observedAt records that the provider's
// inventory confirmed the server no longer exists; a zero observedAt clears that
// state, which is what a server the provider lists again must end up with.
//
// Only the observation columns are written, together: which account the listing was read
// from is part of the observation, so a later key change is visible rather than silent.
// The row's address, credentials, sessions and reachability state are left exactly as
// they were, because this is a statement about the provider's inventory rather than a
// deletion or a health verdict.
func (d *DB) SetServerProviderAbsence(ctx context.Context, id int64, observedAt time.Time, accountID string) error {
	value, account := "", ""
	if !observedAt.IsZero() {
		value = formatTime(observedAt.UTC())
		account = strings.TrimSpace(accountID)
	}

	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	if _, err := d.sqlDB.ExecContext(ctx,
		"UPDATE servers SET provider_absent_at = ?, provider_absent_account_id = ? WHERE id = ?",
		value, account, id); err != nil {
		return fmt.Errorf("failed to record provider absence for server %d: %w", id, err)
	}
	return nil
}

// The ledger's own existence record.
//
// The two methods below are the ledger siblings of SetServerProviderAbsence and live
// beside it, because they are one writer family: the same observation about the same
// provider inventory, kept on the row that owns it. The server-row record covers a
// deployment that registered a panel server. An order the provider no longer lists that
// never became a server has no such row to mark, so its observation is kept on the ledger
// entry itself and that order can be retired rather than refreshed and offered for setup
// forever.
//
// This is the only writer of the ledger's absence columns. The single-writer rule the
// absence guard states is satisfied structurally: the columns are written in this file,
// which the guard names as the store, and the gated DECISION stays in one place - the
// inventory reconciliation decides, these methods only record - so the one entry point
// for "something concluded a server is gone" does not depend on where the statement lives.
//
// Both are addressed by the provider order id, which is the ledger's identity for an
// order, and both refuse an update that matched no row: an observation about an order the
// ledger does not hold is a caller defect, not a silent no-op.

// SetGigahostOrderProviderAccount records the provider account an order was
// observed under.
//
// The association is what makes absence decidable: one account's inventory answer
// says nothing about another account's orders, so an order whose account is
// unknown is never judged. It is written only from a provider answer that named
// this order or the server it registered, never inferred from whichever
// credential happens to be configured.
//
// A provider answer outranks a person's statement, so this write supersedes the
// statement's authority: the attribution is now something the panel observed rather
// than something somebody decided, and it must stop being withdrawable. What it does
// NOT do is erase who made the earlier decision or when. Those columns are history, and
// the whole point of keeping them is that a later reader can still audit the decision a
// provider answer overrode.
func (d *DB) SetGigahostOrderProviderAccount(ctx context.Context, orderID, accountID string) error {
	orderID = strings.TrimSpace(orderID)
	accountID = strings.TrimSpace(accountID)
	if d == nil || d.sqlDB == nil || orderID == "" || accountID == "" {
		return nil
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return err
	}
	q := `UPDATE gigahost_orders
	      SET provider_account_id = ?, updated_at = ?,
	          provider_account_statement = ?
	      WHERE order_id = ? AND provider_account_id != ?`
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	_, err := d.recordGigahostAccountDecisionWrite(ctx, q,
		[]any{
			accountID, time.Now().UTC().Format(time.RFC3339),
			models.GigahostAccountStatementNone,
			orderID, accountID,
		},
		orderID, GigahostAccountDecisionObserved, accountID, "", time.Now())
	if err != nil {
		return fmt.Errorf("failed to record the provider account of order %q: %w", orderID, err)
	}
	return nil
}

// SetGigahostOrderAbsence records one order's existence observation.
//
// observedAt is the instant the listing that produced this answer was requested, and it
// is the observation in both directions: absent true records that a complete, attributed
// listing omitted the order, absent false records that one named it.
//
// The write is ordered by that instant. Two inventory reads complete in whatever order
// the provider answers them, so "the last writer wins" lets a listing taken before a
// removal return a deployment to live - and, the direction that costs money, an older
// omission retire a deployment a newer listing had just confirmed. Retirement now closes
// saved approvals and blocks registration, so a stale absence is not merely a wrong label.
//
// Clearing is written together with the observation, so a row can never carry an absence
// stamp that belongs to a different account than the one currently recorded.
func (d *DB) SetGigahostOrderAbsence(
	ctx context.Context, orderID string, observedAt time.Time, accountID string, absent bool,
) error {
	stamp := ""
	account := ""
	if absent {
		stamp = observedAt.UTC().Format(time.RFC3339)
		account = strings.TrimSpace(accountID)
	}
	const q = `UPDATE gigahost_orders
	      SET provider_absent_at = ?, provider_absent_account_id = ?,
	          provider_observed_at = ?, updated_at = ?
	      WHERE order_id = ?`
	return d.gigahostOrderExistenceWrite(ctx, orderID, observedAt, gigahostAbsenceStillAuthorized(account, absent),
		func(ex gigahostAccountDecisionRunner, orderID, observed string) error {
			if _, err := ex.ExecContext(ctx, q,
				stamp, account, observed, time.Now().UTC().Format(time.RFC3339), orderID,
			); err != nil {
				return fmt.Errorf("failed to record the existence state of order %q: %w", orderID, err)
			}
			return nil
		})
}

// gigahostAbsenceStillAuthorized is the fence an omission passes at commit time, read
// against the row as it stands rather than against the copy the caller decided from.
//
// An inventory read loads the ledger, waits on the provider, and only then writes; the
// association that authorized its answer can be withdrawn or replaced while it waits. Its
// answer describes the instant it was requested, so the association it was attributed
// under is re-checked here, in the same critical section as the write:
//
//   - a row that still records the answering account is authorized - that is the
//     association the omission was decided from;
//   - a row that records a different account is not - the owner was replaced, and this
//     answer is about an account that no longer owns the order;
//   - a row that records no account is authorized only while its attribution was never
//     withdrawn, because the caller may legitimately have resolved the owner from the
//     server row this order registered. A withdrawal is the operator saying the account
//     they named was wrong, and an omission must not outlive it through that fallback.
//
// Clearing an absence (absent false) needs none of this: it is positive evidence.
func gigahostAbsenceStillAuthorized(account string, absent bool) func(*models.GigahostOrder) error {
	if !absent {
		return nil
	}
	return func(recorded *models.GigahostOrder) error {
		if recorded == nil {
			return nil
		}
		if owner := strings.TrimSpace(recorded.ProviderAccountID); owner != "" {
			if owner == account {
				return nil
			}
			return fmt.Errorf("%w: order %s records account %q, so an omission read under %q may not retire it",
				ErrGigahostAbsenceAuthorityChanged, recorded.OrderID, owner, account)
		}
		if recorded.ProviderAccountWithdrawn() {
			return fmt.Errorf("%w: order %s holds no owner, and the statement naming one was withdrawn, so an omission may not retire it",
				ErrGigahostAbsenceAuthorityChanged, recorded.OrderID)
		}
		return nil
	}
}

// SetGigahostOrderPresenceObservation records that a listing named this order at
// observedAt, and clears any absence the ledger holds, in one write.
//
// It exists beside the absence writer because the two facts have different columns.
// "The provider listed this order at this instant" is recorded on every read, while
// updated_at means "this row changed" and must not move for an answer that repeats what
// the ledger already says. Clearing the absence is part of the same statement, because
// presence and absence cannot both be true of one instant: writing only the instant let a
// row carry a newer observation beside an older absence, and every consumer that reads the
// absence columns - the grid, the saved approvals, the admission fences - then reported a
// deployment the newest listing had just confirmed as gone.
//
// Which columns need to move is decided from the row as it is stored, inside this write,
// never from the caller's snapshot: two refreshes overlap while their provider reads wait,
// and the one that began first can commit an absence after the other has already loaded
// the live row. The caller's row therefore says nothing about the state this statement is
// about to replace.
//
// updated_at moves only when the statement changed the row's existence record, which keeps
// its meaning as "this row changed" rather than "this order was re-read".
//
// The attribution's lifecycle is reset here, and the statement's actor and instant are NOT.
// A listing that names this order is the provider stating who owns it, which outranks a
// person's statement about it, so the row must stop reading as a decision somebody can take
// back. The decision itself stays on the row - and in the decision record beside it - because
// erasing who stated an owner and when turned the panel's record of an administrative
// decision into nothing the moment a routine refresh named the order.
func (d *DB) SetGigahostOrderPresenceObservation(ctx context.Context, orderID string, observedAt time.Time) error {
	const q = `UPDATE gigahost_orders
	      SET provider_absent_at = '', provider_absent_account_id = '',
	          provider_observed_at = ?,
	          updated_at = CASE
	                         WHEN provider_absent_at != '' OR provider_absent_account_id != ''
	                         THEN ? ELSE updated_at
	                       END,
	          provider_account_statement = ?
	      WHERE order_id = ?`
	return d.gigahostOrderExistenceWrite(ctx, orderID, observedAt, nil,
		func(ex gigahostAccountDecisionRunner, orderID, observed string) error {
			if _, err := ex.ExecContext(ctx, q,
				observed, time.Now().UTC().Format(time.RFC3339),
				models.GigahostAccountStatementNone, orderID,
			); err != nil {
				return fmt.Errorf("failed to record the presence observation of order %q: %w", orderID, err)
			}
			return nil
		})
}

// gigahostOrderExistenceWrite is the one entry point both existence writers share: the
// guard, the schema, the read that decides, and the instant the write records.
//
// Sharing it is what makes the two writers order their answers identically. Two copies of
// this preamble would be two places to forget the comparison, and the failure mode of
// forgetting it is silent - the older answer simply wins.
//
// authorizes, when non-nil, is the decision only the row AS IT STANDS can make - not the
// copy the caller loaded before it waited on the provider. It runs inside this critical
// section, immediately before the write, and its refusal changes nothing.
//
// write runs under the write mutex, against a row that has just been read and admitted, and
// commits in one transaction. It is handed the runner to write through rather than closing
// over the database handle, so a writer can journal its decision with the column it wrote.
func (d *DB) gigahostOrderExistenceWrite(
	ctx context.Context, orderID string, observedAt time.Time,
	authorizes func(recorded *models.GigahostOrder) error,
	write func(ex gigahostAccountDecisionRunner, orderID, observedAt string) error,
) error {
	orderID = strings.TrimSpace(orderID)
	if d == nil || d.sqlDB == nil || orderID == "" || observedAt.IsZero() {
		return nil
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return err
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	if err := d.admitGigahostExistenceWrite(ctx, orderID, observedAt, authorizes); err != nil {
		return err
	}
	return d.commitGigahostExistenceWrite(ctx, orderID, observedAt, write)
}

// admitGigahostExistenceWrite is the read-and-decide half of the preamble: the row is loaded
// under the write mutex, ordered against the instant this answer describes, and handed to the
// caller's authority check. It runs whole or refuses whole, and the caller holds the mutex.
func (d *DB) admitGigahostExistenceWrite(
	ctx context.Context, orderID string, observedAt time.Time,
	authorizes func(recorded *models.GigahostOrder) error,
) error {
	recorded, err := d.gigahostOrderForWriteLocked(ctx, &models.GigahostOrder{OrderID: orderID})
	if err != nil {
		return err
	}
	if !gigahostObservationIsNewer(recorded, observedAt) {
		return fmt.Errorf("%w: order %s records an observation at %q",
			ErrStaleGigahostObservation, orderID, recorded.ProviderObservedAt)
	}
	if authorizes == nil {
		return nil
	}
	return authorizes(recorded)
}

// commitGigahostExistenceWrite runs one existence writer and commits it, so the column and the
// decision record the writer appends land together or not at all.
//
// It is separate from the decision above because it is a different phase: the read and the
// admission are the store's judgment, and this is the commit of what that judgment produced.
func (d *DB) commitGigahostExistenceWrite(
	ctx context.Context, orderID string, observedAt time.Time,
	write func(ex gigahostAccountDecisionRunner, orderID, observedAt string) error,
) error {
	tx, err := d.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin the existence write for order %q: %w", orderID, err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := write(tx, orderID, observedAt.UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit the existence write for order %q: %w", orderID, err)
	}
	return nil
}

// gigahostObservationIsNewer reports whether an inventory answer describes a later instant
// than the existence observation the ledger already holds.
//
// The comparison is on the recorded instants, in Go rather than in SQL: the column is
// RFC3339Nano text, whose fractional digits vary in width, so a lexical comparison would
// order "12Z" after "12.5Z" and accept exactly the stale answer this exists to refuse. A
// row with no recorded observation predates every answer, which is what lets the first
// read after an upgrade be recorded.
func gigahostObservationIsNewer(recorded *models.GigahostOrder, observedAt time.Time) bool {
	if recorded == nil {
		return true
	}
	previous, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(recorded.ProviderObservedAt))
	if err != nil {
		return true
	}
	return observedAt.UTC().After(previous)
}

// UpdateServerCredentials updates and encrypts SSH password and private key.
func (d *DB) UpdateServerCredentials(ctx context.Context, id int64, sshPass, sshKey string) error {
	return d.UpdateServer(ctx, id, map[string]any{
		"ssh_pass": sshPass,
		"ssh_key":  sshKey,
	})
}

// GetServerStatus returns the ReachabilityStatus of a server.
func (d *DB) GetServerStatus(ctx context.Context, id int64) (models.ReachabilityStatus, error) {
	d.reachabilityMu.RLock()
	defer d.reachabilityMu.RUnlock()

	if status, ok := d.reachabilityCache[id]; ok {
		return status, nil
	}
	return models.ReachabilityUnknown, nil
}

// ServerExists checks whether a server with the specified ID exists.
func (d *DB) ServerExists(ctx context.Context, id int64) (bool, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	var dummy int
	err := d.sqlDB.QueryRowContext(ctx, "SELECT 1 FROM servers WHERE id = ?", id).Scan(&dummy)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// DeleteServer deletes a server and cascades to user connections, known hosts, and backend tunnels.
func (d *DB) DeleteServer(ctx context.Context, id int64) (bool, error) {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	tx, err := d.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("failed to begin delete transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if _, err := tx.ExecContext(ctx, "DELETE FROM user_connections WHERE server_id = ?", id); err != nil {
		slog.Warn("failed to delete user_connections for server", "server_id", id, "error", err)
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM known_hosts WHERE server_id = ?", id); err != nil {
		slog.Warn("failed to delete known_hosts for server", "server_id", id, "error", err)
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM backend_tunnels WHERE server_id = ?", id); err != nil {
		slog.Warn("failed to delete backend_tunnels for server", "server_id", id, "error", err)
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM settings WHERE key = ?", fmt.Sprintf("backend_pending_enrollment:%d", id)); err != nil {
		slog.Warn("failed to delete pending enrollment setting for server", "server_id", id, "error", err)
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM awg_ip_allocations WHERE server_id = ?", id); err != nil {
		slog.Warn("failed to delete awg_ip_allocations for server", "server_id", id, "error", err)
	}

	res, err := tx.ExecContext(ctx, "DELETE FROM servers WHERE id = ?", id)
	if err != nil {
		return false, fmt.Errorf("failed to delete server %d: %w", id, err)
	}

	rowsAffected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}

	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("failed to commit delete server: %w", err)
	}

	return rowsAffected > 0, nil
}

// Internal scan helpers

type scannable interface {
	Scan(dest ...any) error
}

func (d *DB) scanServer(s scannable) (models.Server, error) {
	var srv models.Server
	var sshPass, sshKey, protoJSON, createdAt, providerAbsentAt, providerAbsentAccountID, providerAccountID sql.NullString

	err := s.Scan(
		&srv.ID,
		&srv.Name,
		&srv.Host,
		&srv.SSHUser,
		&srv.SSHPort,
		&sshPass,
		&sshKey,
		&protoJSON,
		&createdAt,
		&providerAbsentAt,
		&providerAbsentAccountID,
		&providerAccountID,
	)
	if err != nil {
		return srv, err
	}

	d.decodeServerColumns(&srv, sshPass, sshKey, protoJSON, createdAt, providerAbsentAt, providerAbsentAccountID, providerAccountID)

	d.reachabilityMu.RLock()
	if st, ok := d.reachabilityCache[srv.ID]; ok {
		srv.Status = st
	} else {
		srv.Status = models.ReachabilityUnknown
	}
	d.reachabilityMu.RUnlock()

	return srv, nil
}

// decodeServerColumns fills the server fields whose stored shape is not a plain
// value: credentials are decrypted, the protocols blob is decoded and sanitized,
// and the optional timestamps are parsed only when present.
func (d *DB) decodeServerColumns(
	srv *models.Server, sshPass, sshKey, protoJSON, createdAt, providerAbsentAt, providerAbsentAccountID, providerAccountID sql.NullString,
) {
	assignOptionalText(&srv.ProviderAbsentAt, providerAbsentAt)
	assignOptionalText(&srv.ProviderAbsentAccountID, providerAbsentAccountID)
	assignOptionalText(&srv.ProviderAccountID, providerAccountID)

	if sshPass.Valid && sshPass.String != "" {
		srv.SSHPass = security.DecryptCredentialSafe(sshPass.String, d.secretKey)
	}
	if sshKey.Valid && sshKey.String != "" {
		srv.SSHKey = security.DecryptCredentialSafe(sshKey.String, d.secretKey)
	}

	srv.Protocols = decodeServerProtocols(protoJSON)

	if createdAt.Valid && createdAt.String != "" {
		srv.CreatedAt = parseTime(createdAt.String)
	}
}

// assignOptionalText stores a nullable text column on its target when the row carried
// it, trimmed. The three provider columns are all "empty means not recorded", so they
// share one rule instead of three copies of it.
func assignOptionalText(target *string, value sql.NullString) {
	if value.Valid {
		*target = strings.TrimSpace(value.String)
	}
}

// decodeServerProtocols decodes the stored protocols blob, always returning a
// non-nil map so a caller never has to nil-check it. A blob that is absent or not
// valid JSON yields no protocols rather than an error: nothing usable can be read
// from it, and one unreadable row must not fail the whole listing.
func decodeServerProtocols(protoJSON sql.NullString) map[string]any {
	protocols := make(map[string]any)
	if protoJSON.Valid && protoJSON.String != "" {
		_ = json.Unmarshal([]byte(protoJSON.String), &protocols)
		protocols = security.StripSensitiveProtocolFields(protocols)
	}
	return protocols
}

func (d *DB) scanServerRow(row *sql.Row) (models.Server, error) {
	return d.scanServer(row)
}
