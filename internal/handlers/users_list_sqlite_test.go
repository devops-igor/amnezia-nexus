package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func ulhStrPtr(s string) *string { return &s }

type userListHTTPFixture struct {
	ordered  []string
	connsFor map[string]int
	tokens   map[string]string
}

func seedUserListHTTPFixture(t *testing.T, db *database.DB) userListHTTPFixture {
	t.Helper()
	ctx := context.Background()
	base := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	at := func(mins int) time.Time { return base.Add(time.Duration(mins) * time.Minute) }
	create := func(u *models.User) {
		t.Helper()
		if u.Role == "" {
			u.Role = models.RoleUser
		}
		if _, err := db.CreateUser(ctx, u); err != nil {
			t.Fatalf("create user %s: %v", u.ID, err)
		}
	}
	create(&models.User{
		ID: "h-admin", Username: "h-admin", Email: ulhStrPtr("Admin@Example.com"), PasswordHash: "secret-hash-admin",
		Role: models.RoleAdmin, Enabled: true, CreatedAt: at(10), ShareEnabled: true,
		ShareToken: ulhStrPtr("admin-share-token"), SharePasswordHash: ulhStrPtr("admin-share-hash"),
		Description: ulhStrPtr("administrator"), TrafficLimit: 600, TrafficUsed: 12, TrafficTotal: 20,
		TrafficResetStrategy: models.ResetStrategyMonthly, AWGMimicry: models.AWGMimicryTLS,
	})
	create(&models.User{
		ID: "h-support", Username: "h-support", TelegramID: ulhStrPtr("TG-777"), PasswordHash: "secret-hash-support",
		Role: models.RoleSupport, Enabled: true, CreatedAt: at(9), ShareEnabled: true,
		ShareToken: ulhStrPtr("support-share-token"),
	})
	create(&models.User{
		ID: "h-istanbul", Username: "h-istanbul", Email: ulhStrPtr("İSTANBUL@Example.COM"), PasswordHash: "secret-hash-istanbul",
		Role: models.RoleUser, Enabled: false, CreatedAt: at(8),
	})
	create(&models.User{
		ID: "h-sharp", Username: "h-sharp", Email: ulhStrPtr("Straße@Example.COM"), PasswordHash: "secret-hash-sharp",
		Role: models.RoleUser, Enabled: true, CreatedAt: at(7), ShareEnabled: true,
		ShareToken: ulhStrPtr("strasse-share-token"), SharePasswordHash: ulhStrPtr(""),
		ShareProtectionPending: true, ExpirationDate: func() *time.Time { x := at(7).Add(48 * time.Hour); return &x }(),
	})
	create(&models.User{
		ID: "h-percent", Username: "100%real", Email: ulhStrPtr("pct_under@example.com"), PasswordHash: "secret-hash-percent",
		TelegramID: ulhStrPtr(`back\slash`), Role: models.RoleUser, Enabled: true, CreatedAt: at(6),
	})
	create(&models.User{
		ID: "h-plain", Username: "100xreal", PasswordHash: "secret-hash-plain",
		Role: models.RoleUser, Enabled: true, CreatedAt: at(5),
	})
	create(&models.User{
		ID: "h-quote", Username: `quote'user`, Email: ulhStrPtr(`quote"user@example.com`), PasswordHash: "secret-hash-quote",
		Role: models.RoleUser, Enabled: true, CreatedAt: at(4),
	})
	create(&models.User{
		ID: "h-delconn", Username: "h-delconn", PasswordHash: "secret-hash-delconn",
		Role: models.RoleUser, Enabled: true, CreatedAt: at(3),
	})
	create(&models.User{
		ID: "h-noemail", Username: "h-noemail", PasswordHash: "secret-hash-noemail",
		Role: models.RoleUser, Enabled: true, CreatedAt: at(2),
	})
	if _, err := db.SQLDB().ExecContext(ctx,
		`INSERT INTO users (id, username, email, password_hash, role, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"h-legacy", "LEGACYCASE", "", "", "", 0, at(1).Format(time.RFC3339)); err != nil {
		t.Fatalf("insert legacy user: %v", err)
	}

	addConn := func(id, userID string, serverID int64, name string) {
		t.Helper()
		if _, err := db.CreateConnection(ctx, &models.UserConnection{
			ID: id, UserID: userID, ServerID: serverID, Protocol: "awg", ClientID: "client-" + id, Name: name,
		}); err != nil {
			t.Fatalf("create connection %s: %v", id, err)
		}
	}
	addConn("h-c1", "h-admin", 1, "admin-1")
	addConn("h-c2", "h-admin", 2, "admin-2")
	addConn("h-c3", "h-support", 1, "support-1")
	addConn("h-c4", "h-istanbul", 1, "uni-1")
	addConn("h-c5", "h-istanbul", 1, "uni-2")
	addConn("h-c6", "h-istanbul", 0, "uni-3")
	addConn("h-c7", "h-sharp", 1, "sharp-1")
	addConn("h-c8", "h-delconn", 1, "del-1")
	addConn("h-c9", "h-delconn", 1, "del-2")
	if _, err := db.DeleteConnection(ctx, "h-c9"); err != nil {
		t.Fatalf("delete connection: %v", err)
	}
	if _, err := db.UpdateConnection(ctx, "h-c4", map[string]any{
		"client_params": map[string]any{"disabled": true},
	}); err != nil {
		t.Fatalf("mark connection disabled: %v", err)
	}
	if _, err := db.SQLDB().ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		t.Fatalf("disable foreign keys: %v", err)
	}
	if _, err := db.SQLDB().ExecContext(ctx,
		`INSERT INTO user_connections (id, user_id, server_id, protocol, client_id, name) VALUES (?, ?, ?, ?, ?, ?)`,
		"h-orphan", "h-ghost", 1, "awg", "ghost-client", "ghost"); err != nil {
		t.Fatalf("insert orphan connection: %v", err)
	}
	if _, err := db.SQLDB().ExecContext(ctx, "PRAGMA foreign_keys=ON"); err != nil {
		t.Fatalf("enable foreign keys: %v", err)
	}

	return userListHTTPFixture{
		ordered: []string{"h-admin", "h-support", "h-istanbul", "h-sharp", "h-percent", "h-plain", "h-quote", "h-delconn", "h-noemail", "h-legacy"},
		connsFor: map[string]int{
			"h-admin": 2, "h-support": 1, "h-istanbul": 3, "h-sharp": 1, "h-delconn": 1,
		},
		tokens: map[string]string{
			"h-admin": "admin-share-token", "h-support": "support-share-token", "h-sharp": "strasse-share-token",
		},
	}
}

func userListSession(role models.UserRole, id string) *models.SessionData {
	return &models.SessionData{UserID: id, Role: role}
}

func serveUsersList(h *Handlers, query string, sess *models.SessionData) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/users"+query, nil)
	if sess != nil {
		req = req.WithContext(middleware.WithSession(req.Context(), sess))
	}
	w := httptest.NewRecorder()
	setupFullUsersRouter(h).ServeHTTP(w, req)
	return w
}

func decodeUsersList(t *testing.T, w *httptest.ResponseRecorder) models.PaginatedUsersResponse {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	var resp models.PaginatedUsersResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode users list: %v", err)
	}
	return resp
}

func TestListUsersHTTPPaginationMetadataAndOrder(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	fixture := seedUserListHTTPFixture(t, db)
	admin := userListSession(models.RoleAdmin, "h-admin")

	first := decodeUsersList(t, serveUsersList(h, "?page=1&size=3", admin))
	if first.Total != 10 || first.Page != 1 || first.Size != 3 || first.Pages != 4 {
		t.Fatalf("page1 metadata = total:%d page:%d size:%d pages:%d", first.Total, first.Page, first.Size, first.Pages)
	}
	if got := ulhItemIDs(first.Users); strings.Join(got, ",") != strings.Join(fixture.ordered[:3], ",") {
		t.Errorf("page1 ids = %v, want %v", got, fixture.ordered[:3])
	}

	deep := decodeUsersList(t, serveUsersList(h, "?page=4&size=3", admin))
	if got := ulhItemIDs(deep.Users); strings.Join(got, ",") != fixture.ordered[9] {
		t.Errorf("page4 ids = %v, want %v", got, fixture.ordered[9])
	}

	far := decodeUsersList(t, serveUsersList(h, "?page=99&size=3", admin))
	if far.Total != 10 || far.Page != 99 || far.Pages != 4 || len(far.Users) != 0 {
		t.Errorf("out of range = total:%d page:%d pages:%d users:%d", far.Total, far.Page, far.Pages, len(far.Users))
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(serveUsersList(h, "?page=99&size=3", admin).Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode raw out-of-range: %v", err)
	}
	if string(raw["users"]) != "[]" {
		t.Errorf("out-of-range users JSON = %s, want []", raw["users"])
	}

	huge := decodeUsersList(t, serveUsersList(h, "?page=9223372036854775807&size=12", admin))
	if huge.Total != 10 || huge.Pages != 1 || len(huge.Users) != 0 {
		t.Errorf("max-int page = total:%d pages:%d users:%d, want 10/1/0", huge.Total, huge.Pages, len(huge.Users))
	}

	defaults := decodeUsersList(t, serveUsersList(h, "", admin))
	if defaults.Size != 12 || defaults.Page != 1 || defaults.Pages != 1 || defaults.Total != 10 {
		t.Errorf("defaults = total:%d page:%d size:%d pages:%d", defaults.Total, defaults.Page, defaults.Size, defaults.Pages)
	}
	badSize := decodeUsersList(t, serveUsersList(h, "?size=0&page=0", admin))
	if badSize.Size != 12 || badSize.Page != 1 {
		t.Errorf("invalid page/size fallback = page:%d size:%d, want 1/12", badSize.Page, badSize.Size)
	}
	tooBig := decodeUsersList(t, serveUsersList(h, "?size=101", admin))
	if tooBig.Size != 12 {
		t.Errorf("size=101 fallback = %d, want 12", tooBig.Size)
	}
}

func TestListUsersHTTPConnectionsCountsAndRedaction(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	fixture := seedUserListHTTPFixture(t, db)

	adminResp := decodeUsersList(t, serveUsersList(h, "?size=100", userListSession(models.RoleAdmin, "h-admin")))
	for _, item := range adminResp.Users {
		if item.ConnectionsCount != fixture.connsFor[item.ID] {
			t.Errorf("%s connections_count = %d, want %d", item.ID, item.ConnectionsCount, fixture.connsFor[item.ID])
		}
		if want, ok := fixture.tokens[item.ID]; ok {
			if item.ShareToken == nil || *item.ShareToken != want {
				t.Errorf("admin token for %s = %v, want %q", item.ID, item.ShareToken, want)
			}
		}
		if item.ID == "h-sharp" && item.HasSharePassword {
			t.Error("empty share password hash must report has_share_password=false")
		}
		if item.ID == "h-admin" && !item.HasSharePassword {
			t.Error("non-empty share password hash must report has_share_password=true")
		}
	}

	supportResp := decodeUsersList(t, serveUsersList(h, "?size=100", userListSession(models.RoleSupport, "h-support")))
	for _, item := range supportResp.Users {
		if item.ID == "h-support" {
			if item.ShareToken == nil || *item.ShareToken != "support-share-token" {
				t.Errorf("support own token = %v, want preserved", item.ShareToken)
			}
			continue
		}
		if item.ShareToken != nil {
			t.Errorf("support saw %s share token %q", item.ID, *item.ShareToken)
		}
	}

	body := serveUsersList(h, "?size=100", userListSession(models.RoleAdmin, "h-admin")).Body.String()
	for _, secret := range []string{"secret-hash-admin", "admin-share-hash", "secret-hash-support", "share_password_hash", "password_hash"} {
		if strings.Contains(body, secret) {
			t.Errorf("users list response leaked credential material %q", secret)
		}
	}
	if resp := decodeUsersList(t, serveUsersList(h, "?search=secret-hash-admin", userListSession(models.RoleAdmin, "h-admin"))); resp.Total != 0 {
		t.Errorf("search over password hash matched %d users, want 0", resp.Total)
	}
	if resp := decodeUsersList(t, serveUsersList(h, "?search=admin-share-hash", userListSession(models.RoleAdmin, "h-admin"))); resp.Total != 0 {
		t.Errorf("search over share password hash matched %d users, want 0", resp.Total)
	}
}

func TestListUsersHTTPRoleAndSearchCases(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	seedUserListHTTPFixture(t, db)
	admin := userListSession(models.RoleAdmin, "h-admin")

	roleCases := []struct {
		role  string
		total int
	}{
		{"", 10}, {"all", 10}, {"ALL", 10}, {"admin", 1}, {"ADMIN", 1}, {" support ", 1}, {"user", 8}, {"no-such-role", 0},
	}
	for _, tc := range roleCases {
		resp := decodeUsersList(t, serveUsersList(h, "?size=100&role="+url.QueryEscape(tc.role), admin))
		if resp.Total != tc.total {
			t.Errorf("role %q total = %d, want %d", tc.role, resp.Total, tc.total)
		}
	}

	searchCases := []struct {
		search string
		ids    []string
	}{
		{"100%", []string{"h-percent"}},
		{"%", []string{"h-percent"}},
		{"pct_under", []string{"h-percent"}},
		{"_", []string{"h-percent"}},
		{"\\", []string{"h-percent"}},
		{`quote'`, []string{"h-quote"}},
		{`quote"`, []string{"h-quote"}},
		{"istanbul", []string{"h-istanbul"}},
		{"İSTANBUL", []string{"h-istanbul"}},
		{"ıstanbul", nil},
		{"straße", []string{"h-sharp"}},
		{"STRAẞE", []string{"h-sharp"}},
		{"strasse", nil},
		{"legacycase", []string{"h-legacy"}},
		{"tg-777", []string{"h-support"}},
		{"no-such-user", nil},
	}
	for _, tc := range searchCases {
		resp := decodeUsersList(t, serveUsersList(h, "?size=100&search="+url.QueryEscape(tc.search), admin))
		got := ulhItemIDs(resp.Users)
		if strings.Join(got, ",") != strings.Join(tc.ids, ",") {
			t.Errorf("search %q ids = %v, want %v", tc.search, got, tc.ids)
		}
		if resp.Total != len(tc.ids) {
			t.Errorf("search %q total = %d, want %d", tc.search, resp.Total, len(tc.ids))
		}
	}

	empty := decodeUsersList(t, serveUsersList(h, "?size=100&search=", admin))
	spaces := decodeUsersList(t, serveUsersList(h, "?size=100&search="+url.QueryEscape("   "), admin))
	if !reflect.DeepEqual(empty.Users, spaces.Users) || empty.Total != spaces.Total {
		t.Error("whitespace-only search must behave as an empty search")
	}
	legacyRow := decodeUsersList(t, serveUsersList(h, "?size=100&search=legacycase", admin))
	if len(legacyRow.Users) != 1 || legacyRow.Users[0].Role != "user" {
		t.Errorf("legacy role row = %+v, want normalized role user", legacyRow.Users)
	}
}

func TestListUsersHTTPDifferentialAgainstLegacyResponse(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	seedUserListHTTPFixture(t, db)
	allUsers, err := db.GetAllUsers(context.Background())
	if err != nil {
		t.Fatalf("GetAllUsers: %v", err)
	}
	allConns, err := db.GetAllConnections(context.Background())
	if err != nil {
		t.Fatalf("GetAllConnections: %v", err)
	}

	sessions := []struct {
		name string
		sess *models.SessionData
	}{
		{"admin", userListSession(models.RoleAdmin, "h-admin")},
		{"support", userListSession(models.RoleSupport, "h-support")},
	}
	queries := []string{
		"?page=1&size=12", "?page=2&size=3&role=all", "?page=4&size=3",
		"?page=99&size=10", "?search=example.com&role=all",
		"?search=İSTANBUL&role=user", "?search=STRAẞE&role=user",
		"?search=100%25&role=all", "?search=_&role=all", "?search=%5C&role=all",
		"?search=quote%27&role=user", "?search=+lgacy+&size=5", "?search=user&role=no-such-role",
		"?search=%20%20&role=all&size=4", "?size=0&page=-3", "?size=101&page=2",
	}
	for _, s := range sessions {
		for _, q := range queries {
			want := legacyUsersResponse(t, h, allUsers, allConns, q, s.sess)
			got := decodeUsersList(t, serveUsersList(h, q, s.sess))
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s %s response differs from legacy semantics:\n got=%+v\nwant=%+v", s.name, q, got, want)
			}
		}
	}
}

func TestListUsersHTTPEmptyDatabase(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	w := serveUsersList(h, "", userListSession(models.RoleAdmin, "admin"))
	resp := decodeUsersList(t, w)
	if resp.Total != 0 || resp.Page != 1 || resp.Size != 12 || resp.Pages != 0 || len(resp.Users) != 0 {
		t.Errorf("empty database response = %+v", resp)
	}
	if !strings.Contains(w.Body.String(), `"users":[]`) {
		t.Errorf("empty database users JSON = %s, want []", w.Body.String())
	}
}

func ulhItemIDs(items []models.UserItemResponse) []string {
	out := make([]string, len(items))
	for i, u := range items {
		out[i] = u.ID
	}
	return out
}

// legacyUsersResponse reproduces the pre-pagination handler semantics using
// GetAllUsers/GetAllConnections and in-memory filtering.
func legacyUsersResponse(t testing.TB, h *Handlers, allUsers []models.User, allConns []models.UserConnection, rawQuery string, sess *models.SessionData) models.PaginatedUsersResponse {
	t.Helper()
	values, err := url.ParseQuery(strings.TrimPrefix(rawQuery, "?"))
	if err != nil {
		t.Fatalf("parse query %q: %v", rawQuery, err)
	}
	search := strings.ToLower(strings.TrimSpace(values.Get("search")))
	roleFilter := strings.ToLower(strings.TrimSpace(values.Get("role")))
	page := 1
	if p, err := parseIntForLegacy(values.Get("page")); err == nil && p > 0 {
		page = p
	}
	size := 12
	if s, err := parseIntForLegacy(values.Get("size")); err == nil && s > 0 && s <= 100 {
		size = s
	}
	counts := map[string]int{}
	for _, c := range allConns {
		counts[c.UserID]++
	}
	filtered := make([]models.User, 0)
	for _, u := range allUsers {
		if roleFilter != "" && roleFilter != "all" && strings.ToLower(string(u.Role)) != roleFilter {
			continue
		}
		if search != "" &&
			!strings.Contains(strings.ToLower(u.Username), search) &&
			!(u.Email != nil && strings.Contains(strings.ToLower(*u.Email), search)) &&
			!(u.TelegramID != nil && strings.Contains(strings.ToLower(*u.TelegramID), search)) &&
			!strings.Contains(strings.ToLower(string(u.Role)), search) {
			continue
		}
		filtered = append(filtered, u)
	}
	total := len(filtered)
	start := min((page-1)*size, total)
	end := min(start+size, total)
	items := filtered[start:end]
	userItems := make([]models.UserItemResponse, len(items))
	for i, u := range items {
		var expStr, expiresStr *string
		if u.ExpirationDate != nil {
			s := u.ExpirationDate.Format(time.RFC3339)
			expStr = &s
		}
		if u.ExpiresAt != nil {
			s := u.ExpiresAt.Format(time.RFC3339)
			expiresStr = &s
		}
		shareToken := u.ShareToken
		if sess != nil && sess.Role == models.RoleSupport && u.ID != sess.UserID {
			shareToken = nil
		}
		mimicryStr := string(u.AWGMimicry)
		userItems[i] = models.UserItemResponse{
			ID: u.ID, Username: u.Username, Role: string(u.Role), Enabled: u.Enabled,
			CreatedAt: u.CreatedAt.Format(time.RFC3339), TelegramID: u.TelegramID, Email: u.Email,
			Description: u.Description, ConnectionsCount: counts[u.ID], TrafficUsed: u.TrafficUsed,
			TrafficTotal: u.TrafficTotal, TrafficLimit: u.TrafficLimit,
			TrafficResetStrategy: string(u.TrafficResetStrategy), LastResetAt: u.LastResetAt,
			ExpirationDate: expStr, ExpiresAt: expiresStr, AWGMimicry: &mimicryStr,
			ShareEnabled: u.ShareEnabled, ShareToken: shareToken,
			HasSharePassword:       u.SharePasswordHash != nil && *u.SharePasswordHash != "",
			ShareProtectionPending: u.ShareProtectionPending, Source: "Local",
		}
	}
	pages := 0
	if size > 0 {
		pages = (total + size - 1) / size
	}
	return models.PaginatedUsersResponse{Users: userItems, Total: total, Page: page, Size: size, Pages: pages}
}

func parseIntForLegacy(s string) (int, error) {
	return strconv.Atoi(s)
}
