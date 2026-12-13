package models

import (
	"strings"
	"testing"
)

func TestProtocolValidationAndNormalization(t *testing.T) {
	tests := []struct {
		input     string
		wantNorm  string
		wantValid bool
	}{
		{"awg", "awg", true},
		{"xray", "xray", false},
		{"telemt", "telemt", true},
		// AmneziaDNS is retired. Stored rows may still carry the name, so
		// NormalizeProtocol keeps it verbatim while IsValidProtocol refuses it.
		{"dns", "dns", false},
		{"awg2", "awg", true},
		{"awg_legacy", "awg", true},
		{"unknown_proto", "unknown_proto", false},
		{"", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			gotNorm := NormalizeProtocol(tt.input)
			if gotNorm != tt.wantNorm {
				t.Errorf("NormalizeProtocol(%q) = %q, want %q", tt.input, gotNorm, tt.wantNorm)
			}
			gotValid := IsValidProtocol(tt.input)
			if gotValid != tt.wantValid {
				t.Errorf("IsValidProtocol(%q) = %v, want %v", tt.input, gotValid, tt.wantValid)
			}
		})
	}
}

func TestEnums(t *testing.T) {
	if AWGProfileLite != "lite" || AWGProfileStandard != "standard" || AWGProfilePro != "pro" {
		t.Errorf("unexpected AWGProfile enums")
	}
	if AWGMimicryAuto != "auto" || AWGMimicryTLS != "tls" || AWGMimicryDNS != "dns" || AWGMimicrySIP != "sip" || AWGMimicryQUIC != "quic" {
		t.Errorf("unexpected AWGMimicry enums")
	}
	if RoleAdmin != "admin" || RoleSupport != "support" || RoleUser != "user" {
		t.Errorf("unexpected role enums: %s, %s, %s", RoleAdmin, RoleSupport, RoleUser)
	}
	if ResetStrategyNever != "never" || ResetStrategyMonthly != "monthly" || ResetStrategyDaily != "daily" {
		t.Errorf("unexpected ResetStrategy enums")
	}
	if ReachabilityOnline != "online" || ReachabilityOffline != "offline" || ReachabilityUnknown != "unknown" {
		t.Errorf("unexpected ReachabilityStatus enums")
	}
	if LBLeastConnections != "least_conn" || LBWeighted != "weighted" || LBRoundRobin != "round_robin" {
		t.Errorf("unexpected LB enums")
	}
}

func TestUserRoleAndPrivileges(t *testing.T) {
	if !RoleAdmin.IsAdminOrSupport() {
		t.Errorf("expected RoleAdmin.IsAdminOrSupport() to be true")
	}
	if !RoleSupport.IsAdminOrSupport() {
		t.Errorf("expected RoleSupport.IsAdminOrSupport() to be true")
	}
	if RoleUser.IsAdminOrSupport() {
		t.Errorf("expected RoleUser.IsAdminOrSupport() to be false")
	}
	if UserRole("guest").IsAdminOrSupport() {
		t.Errorf("expected UserRole(guest).IsAdminOrSupport() to be false")
	}

	if !ValidateRole(RoleAdmin) || !ValidateRole(RoleSupport) || !ValidateRole(RoleUser) {
		t.Errorf("ValidateRole failed for valid roles")
	}
	if ValidateRole(UserRole("invalid_role")) {
		t.Errorf("ValidateRole succeeded for invalid role")
	}
	if !IsValidRole("admin") || !IsValidRole("support") || !IsValidRole("user") {
		t.Errorf("IsValidRole failed for valid role strings")
	}
	if IsValidRole("root") || IsValidRole("") {
		t.Errorf("IsValidRole succeeded for invalid role strings")
	}

	var nilUser *User
	if nilUser.IsAdmin() {
		t.Errorf("nil user should not be admin")
	}

	adminUser := &User{Role: RoleAdmin}
	if !adminUser.IsAdmin() {
		t.Errorf("admin user should be admin")
	}

	supportUser := &User{Role: RoleSupport}
	if !supportUser.IsAdmin() {
		t.Errorf("support user should be admin")
	}

	regularUser := &User{Role: RoleUser}
	if regularUser.IsAdmin() {
		t.Errorf("regular user should not be admin")
	}
}

func TestLoginRequestValidation(t *testing.T) {
	tests := []struct {
		name    string
		req     LoginRequest
		wantErr bool
	}{
		{"valid login", LoginRequest{Username: "admin", Password: "Password123!"}, false},
		{"empty username", LoginRequest{Username: "", Password: "Password123!"}, true},
		{"whitespace username", LoginRequest{Username: "   ", Password: "Password123!"}, true},
		{"empty password", LoginRequest{Username: "admin", Password: ""}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.req.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("LoginRequest.Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestSetupRequestValidation(t *testing.T) {
	tests := []struct {
		name    string
		req     SetupRequest
		wantErr bool
	}{
		{"valid setup", SetupRequest{Username: "admin_user", Password: "SecurePassword1!", ConfirmPassword: "SecurePassword1!"}, false},
		{"short username", SetupRequest{Username: "ad", Password: "SecurePassword1!", ConfirmPassword: "SecurePassword1!"}, true},
		{"invalid username chars", SetupRequest{Username: "admin@user", Password: "SecurePassword1!", ConfirmPassword: "SecurePassword1!"}, true},
		{"short password", SetupRequest{Username: "admin_user", Password: "Ab1", ConfirmPassword: "Ab1"}, true},
		{"password mismatch", SetupRequest{Username: "admin_user", Password: "SecurePassword1!", ConfirmPassword: "SecurePassword2!"}, true},
		{"missing uppercase", SetupRequest{Username: "admin_user", Password: "password123!", ConfirmPassword: "password123!"}, true},
		{"missing lowercase", SetupRequest{Username: "admin_user", Password: "PASSWORD123!", ConfirmPassword: "PASSWORD123!"}, true},
		{"missing digit", SetupRequest{Username: "admin_user", Password: "PasswordSecure!", ConfirmPassword: "PasswordSecure!"}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.req.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("SetupRequest.Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestChangePasswordRequestValidation(t *testing.T) {
	tests := []struct {
		name    string
		req     ChangePasswordRequest
		wantErr bool
	}{
		{"valid change", ChangePasswordRequest{CurrentPassword: "OldPassword1!", NewPassword: "NewSecurePassword2!", ConfirmPassword: "NewSecurePassword2!"}, false},
		{"null byte in password", ChangePasswordRequest{CurrentPassword: "OldPassword1!", NewPassword: "New\x00Password2!", ConfirmPassword: "New\x00Password2!"}, true},
		{"short password", ChangePasswordRequest{CurrentPassword: "OldPassword1!", NewPassword: "Short1!", ConfirmPassword: "Short1!"}, true},
		{"password mismatch", ChangePasswordRequest{CurrentPassword: "OldPassword1!", NewPassword: "NewSecurePassword2!", ConfirmPassword: "DifferentPassword2!"}, true},
		{"no digit in new password", ChangePasswordRequest{CurrentPassword: "OldPassword1!", NewPassword: "NewSecurePassword!", ConfirmPassword: "NewSecurePassword!"}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.req.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("ChangePasswordRequest.Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAddServerRequestValidation(t *testing.T) {
	reqDefaultPort := AddServerRequest{Host: "192.0.2.1", SSHPort: 0}
	if err := reqDefaultPort.Validate(); err != nil || reqDefaultPort.SSHPort != 22 {
		t.Errorf("expected SSHPort to default to 22, got %d, err: %v", reqDefaultPort.SSHPort, err)
	}

	reqInvalidPort := AddServerRequest{Host: "192.0.2.1", SSHPort: 70000}
	if err := reqInvalidPort.Validate(); err == nil {
		t.Errorf("expected error for invalid SSHPort 70000")
	}

	reqValidHost := AddServerRequest{Host: "vpn.example.com", SSHPort: 2222}
	if err := reqValidHost.Validate(); err != nil {
		t.Errorf("unexpected error for valid host: %v", err)
	}

	reqInvalidHost := AddServerRequest{Host: "invalid host with spaces!", SSHPort: 22}
	if err := reqInvalidHost.Validate(); err == nil {
		t.Errorf("expected error for invalid host")
	}

	reqBracketedIPv6 := AddServerRequest{Host: "[2001:db8::10]", SSHPort: 22}
	if err := reqBracketedIPv6.Validate(); err != nil {
		t.Errorf("unexpected error for bracketed IPv6 host: %v", err)
	}
	if reqBracketedIPv6.Host != "2001:db8::10" {
		t.Errorf("expected Host to be normalized to '2001:db8::10', got %q", reqBracketedIPv6.Host)
	}
}

func TestInstallProtocolRequestValidation(t *testing.T) {
	domain := "tls.example.com"
	req := InstallProtocolRequest{
		Protocol:  "awg2",
		Port:      "51820",
		TLSDomain: &domain,
	}
	if err := req.Validate(); err != nil || req.Protocol != "awg" {
		t.Errorf("expected protocol normalized to awg, got %s, err: %v", req.Protocol, err)
	}

	invalidProto := InstallProtocolRequest{Protocol: "unknown", Port: "443"}
	if err := invalidProto.Validate(); err == nil {
		t.Errorf("expected error for unknown protocol")
	}

	invalidPort := InstallProtocolRequest{Protocol: "awg", Port: "invalid_port"}
	if err := invalidPort.Validate(); err == nil {
		t.Errorf("expected error for non-integer port")
	}

	invalidDomainStr := "bad domain with spaces!"
	invalidDomain := InstallProtocolRequest{Protocol: "awg", Port: "443", TLSDomain: &invalidDomainStr}
	if err := invalidDomain.Validate(); err == nil {
		t.Errorf("expected error for invalid TLS domain")
	}
}

func TestAddUserRequestValidation(t *testing.T) {
	validAWG := "awg"
	req := AddUserRequest{
		Username: "Test_User-1",
		Password: "Password123!",
		Role:     RoleSupport,
		Protocol: &validAWG,
	}

	if err := req.Validate(); err != nil {
		t.Fatalf("unexpected error validating AddUserRequest: %v", err)
	}
	if req.Username != "test_user-1" {
		t.Errorf("expected username normalized to lowercase, got %s", req.Username)
	}

	// Invalid role
	reqInvalidRole := AddUserRequest{
		Username: "valid_user",
		Password: "Password123!",
		Role:     UserRole("superuser"),
	}
	if err := reqInvalidRole.Validate(); err == nil {
		t.Errorf("expected error for invalid user role")
	}

	// Invalid username characters
	reqInvalidUsername := AddUserRequest{
		Username: "user@domain.com",
		Password: "Password123!",
		Role:     RoleUser,
	}
	if err := reqInvalidUsername.Validate(); err == nil {
		t.Errorf("expected error for invalid username characters")
	}

	// Invalid protocol
	invalidProto := "unknown_proto"
	reqInvalidProto := AddUserRequest{
		Username: "user_valid",
		Password: "Password123!",
		Role:     RoleUser,
		Protocol: &invalidProto,
	}
	if err := reqInvalidProto.Validate(); err == nil {
		t.Errorf("expected error for unknown protocol in AddUserRequest")
	}
}

func TestValidationHelpers(t *testing.T) {
	if err := ValidateHost("127.0.0.1"); err != nil {
		t.Errorf("ValidateHost failed for 127.0.0.1: %v", err)
	}
	if err := ValidateHost("::1"); err != nil {
		t.Errorf("ValidateHost failed for IPv6 ::1: %v", err)
	}
	if err := ValidateHost("example.com"); err != nil {
		t.Errorf("ValidateHost failed for example.com: %v", err)
	}
	if err := ValidateHost("invalid host $$"); err == nil {
		t.Errorf("ValidateHost succeeded for invalid host")
	}

	if err := ValidateTLSDomain("example.com"); err != nil {
		t.Errorf("ValidateTLSDomain failed for example.com: %v", err)
	}
	if err := ValidateTLSDomain("sub.domain-1.example.org"); err != nil {
		t.Errorf("ValidateTLSDomain failed for sub.domain-1.example.org: %v", err)
	}
	if err := ValidateTLSDomain("bad domain!"); err == nil {
		t.Errorf("ValidateTLSDomain succeeded for invalid domain")
	}
}

func TestSessionDataMethods(t *testing.T) {
	var nilSession *SessionData
	if nilSession.IsAuthenticated() {
		t.Errorf("nil session should not be authenticated")
	}
	if nilSession.IsAdmin() {
		t.Errorf("nil session should not be admin")
	}
	if nilSession.IsAdminOrSupport() {
		t.Errorf("nil session should not be admin or support")
	}
	if nilSession.ToMap() != nil {
		t.Errorf("nil session ToMap should return nil")
	}
	if SessionDataFromMap(nil) != nil {
		t.Errorf("SessionDataFromMap(nil) should return nil")
	}

	userSession := &SessionData{
		UserID:                 "user-1",
		Username:               "john",
		Role:                   RoleUser,
		PasswordChangeRequired: true,
		SessionVersion:         3,
		CaptchaID:              "captcha-abc123",
		ShareAuthenticated:     map[string]bool{"token1": true},
		Extra:                  map[string]any{"custom": "val"},
	}

	if !userSession.IsAuthenticated() {
		t.Errorf("userSession should be authenticated")
	}
	if userSession.IsAdmin() {
		t.Errorf("userSession should not be admin")
	}
	if userSession.IsAdminOrSupport() {
		t.Errorf("userSession should not be admin or support")
	}

	m := userSession.ToMap()
	if m["user_id"] != "user-1" || m["role"] != "user" || m["captcha_id"] != "captcha-abc123" || m["session_version"] != 3 {
		t.Errorf("ToMap serialized incorrectly: %+v", m)
	}

	parsed := SessionDataFromMap(m)
	if parsed.UserID != "user-1" || parsed.Role != RoleUser || !parsed.PasswordChangeRequired || parsed.CaptchaID != "captcha-abc123" || parsed.SessionVersion != 3 {
		t.Errorf("SessionDataFromMap parsed incorrectly: %+v", parsed)
	}
	if !parsed.ShareAuthenticated["token1"] {
		t.Errorf("ShareAuthenticated not restored: %+v", parsed.ShareAuthenticated)
	}

	// Test SessionVersion handling of float64 and int64 (JSON map decodings)
	fromFloat := SessionDataFromMap(map[string]any{"user_id": "u-flt", "session_version": float64(5)})
	if fromFloat.SessionVersion != 5 {
		t.Errorf("expected SessionVersion 5 from float64, got %d", fromFloat.SessionVersion)
	}
	fromInt64 := SessionDataFromMap(map[string]any{"user_id": "u-i64", "session_version": int64(7)})
	if fromInt64.SessionVersion != 7 {
		t.Errorf("expected SessionVersion 7 from int64, got %d", fromInt64.SessionVersion)
	}

	adminSession := &SessionData{
		UserID: "admin-1",
		Role:   RoleAdmin,
	}
	if !adminSession.IsAdmin() || !adminSession.IsAdminOrSupport() {
		t.Errorf("adminSession should be admin and admin_or_support")
	}

	supportSession := &SessionData{
		UserID: "support-1",
		Role:   RoleSupport,
	}
	if supportSession.IsAdmin() || !supportSession.IsAdminOrSupport() {
		t.Errorf("supportSession should be admin_or_support but not admin")
	}
}

func TestAdditionalRequestModelsValidation(t *testing.T) {
	// ProtocolRequest
	prValid := ProtocolRequest{Protocol: "awg"}
	if err := prValid.Validate(); err != nil {
		t.Errorf("ProtocolRequest.Validate failed: %v", err)
	}
	prInvalid := ProtocolRequest{Protocol: "invalid_proto"}
	if err := prInvalid.Validate(); err == nil {
		t.Errorf("ProtocolRequest.Validate should fail for invalid proto")
	}

	// ServerConfigSaveRequest
	scValid := ServerConfigSaveRequest{Protocol: "awg", Config: "[Interface]\nPrivateKey = ..."}
	if err := scValid.Validate(); err != nil {
		t.Errorf("ServerConfigSaveRequest.Validate failed: %v", err)
	}
	scInvalidProto := ServerConfigSaveRequest{Protocol: "unknown", Config: "valid"}
	if err := scInvalidProto.Validate(); err == nil {
		t.Errorf("ServerConfigSaveRequest.Validate should fail for invalid proto")
	}
	scEmptyConfig := ServerConfigSaveRequest{Protocol: "awg", Config: ""}
	if err := scEmptyConfig.Validate(); err == nil {
		t.Errorf("ServerConfigSaveRequest.Validate should fail for empty config")
	}

	// AddConnectionRequest
	acValid := AddConnectionRequest{Protocol: "awg", Name: "my-conn"}
	if err := acValid.Validate(); err != nil {
		t.Errorf("AddConnectionRequest.Validate failed: %v", err)
	}
	acInvalidName := AddConnectionRequest{Protocol: "awg", Name: "   "}
	if err := acInvalidName.Validate(); err == nil {
		t.Errorf("AddConnectionRequest.Validate should fail for empty name")
	}

	// MyAddConnectionRequest
	myAcValid := MyAddConnectionRequest{ServerID: 1, Protocol: "awg", Name: "conn-1"}
	if err := myAcValid.Validate(); err != nil {
		t.Errorf("MyAddConnectionRequest.Validate failed: %v", err)
	}
	myAcLBValid := MyAddConnectionRequest{ServerID: 0, Protocol: "awg", Name: "conn-lb"}
	if err := myAcLBValid.Validate(); err != nil {
		t.Errorf("MyAddConnectionRequest.Validate should allow server_id == 0 for awg: %v", err)
	}
	myAcLBFlagValid := MyAddConnectionRequest{ServerID: 0, Protocol: "awg", Name: "conn-lb-flag", LoadBalanced: true}
	if err := myAcLBFlagValid.Validate(); err != nil {
		t.Errorf("MyAddConnectionRequest.Validate should allow LoadBalanced == true: %v", err)
	}
	myAcLBInvalidProto := MyAddConnectionRequest{ServerID: 0, Protocol: "telemt", Name: "conn-lb-telemt"}
	if err := myAcLBInvalidProto.Validate(); err == nil {
		t.Errorf("MyAddConnectionRequest.Validate should fail for server_id == 0 with non-awg protocol")
	}
	myAcInvalidNegID := MyAddConnectionRequest{ServerID: -1, Protocol: "awg", Name: "conn-neg"}
	if err := myAcInvalidNegID.Validate(); err == nil {
		t.Errorf("MyAddConnectionRequest.Validate should fail for negative server_id")
	}
	myAcInvalidNegIDLB := MyAddConnectionRequest{ServerID: -1, Protocol: "awg", Name: "conn-neg-lb", LoadBalanced: true}
	if err := myAcInvalidNegIDLB.Validate(); err == nil {
		t.Errorf("MyAddConnectionRequest.Validate should fail for negative server_id with LoadBalanced=true")
	}

	// AddUserConnectionRequest
	aucValid := AddUserConnectionRequest{ServerID: 1, Protocol: "awg", Name: "conn-1"}
	if err := aucValid.Validate(); err != nil {
		t.Errorf("AddUserConnectionRequest.Validate failed: %v", err)
	}
	aucInvalidID := AddUserConnectionRequest{ServerID: -1, Protocol: "awg", Name: "conn-1"}
	if err := aucInvalidID.Validate(); err == nil {
		t.Errorf("AddUserConnectionRequest.Validate should fail for server_id <= 0")
	}

	// RenameConnectionRequest
	rcValid := RenameConnectionRequest{Name: "new-name"}
	if err := rcValid.Validate(); err != nil {
		t.Errorf("RenameConnectionRequest.Validate failed: %v", err)
	}
	rcNullByte := RenameConnectionRequest{Name: "new\x00name"}
	if err := rcNullByte.Validate(); err == nil {
		t.Errorf("RenameConnectionRequest.Validate should fail for null bytes")
	}

	// UpdateUserRequest
	validPass := "NewPassword123!"
	uuValid := UpdateUserRequest{Password: &validPass}
	if err := uuValid.Validate(); err != nil {
		t.Errorf("UpdateUserRequest.Validate failed: %v", err)
	}
	shortPass := "short"
	uuShort := UpdateUserRequest{Password: &shortPass}
	if err := uuShort.Validate(); err == nil {
		t.Errorf("UpdateUserRequest.Validate should fail for short password")
	}

	// ConnectionActionRequest
	caValid := ConnectionActionRequest{ClientID: "c1", Protocol: "awg"}
	if err := caValid.Validate(); err != nil {
		t.Errorf("ConnectionActionRequest.Validate failed: %v", err)
	}
	caEmptyClient := ConnectionActionRequest{ClientID: "", Protocol: "awg"}
	if err := caEmptyClient.Validate(); err == nil {
		t.Errorf("ConnectionActionRequest.Validate should fail for empty client_id")
	}
}

func TestContainerAndConfigPathMapping(t *testing.T) {
	for proto, wantContainer := range map[string]string{
		"awg": "amnezia-awg", "awg2": "amnezia-awg", "telemt": "telemt",
	} {
		got, ok := ContainerNameForProtocol(proto)
		if !ok || got != wantContainer {
			t.Errorf("ContainerNameForProtocol(%q) = (%q, %v), want (%q, true)", proto, got, ok, wantContainer)
		}
	}
	if _, ok := ContainerNameForProtocol("awg; malicious-cmd"); ok {
		t.Errorf("ContainerNameForProtocol should reject injection-style input")
	}
	// A stored AmneziaDNS row must not yield a container name: nothing in this
	// build can address a DNS container any more.
	if got, ok := ContainerNameForProtocol("dns"); ok || got != "" {
		t.Errorf("ContainerNameForProtocol(\"dns\") = (%q, %v), want (\"\", false)", got, ok)
	}

	for proto, wantPath := range map[string]string{
		"awg": "/opt/amnezia/awg/awg0.conf", "telemt": "/opt/mtproxyl/settings.conf",
	} {
		got, ok := ConfigPathForProtocol(proto)
		if !ok || got != wantPath {
			t.Errorf("ConfigPathForProtocol(%q) = (%q, %v), want (%q, true)", proto, got, ok, wantPath)
		}
	}
	if _, ok := ConfigPathForProtocol("../../etc/shadow"); ok {
		t.Errorf("ConfigPathForProtocol should reject path-injection input")
	}
	if got, ok := ConfigPathForProtocol("dns"); ok || got != "" {
		t.Errorf("ConfigPathForProtocol(\"dns\") = (%q, %v), want (\"\", false)", got, ok)
	}
}

func TestRenameServerRequest_Validate(t *testing.T) {
	tests := []struct {
		name     string
		req      RenameServerRequest
		wantErr  bool
		errMsg   string
		wantName string
	}{
		{
			name:     "valid name",
			req:      RenameServerRequest{Name: "US-East-1"},
			wantErr:  false,
			wantName: "US-East-1",
		},
		{
			name:     "valid name with whitespace trimming",
			req:      RenameServerRequest{Name: "  Frankfurt Node 2   "},
			wantErr:  false,
			wantName: "Frankfurt Node 2",
		},
		{
			name:    "empty name",
			req:     RenameServerRequest{Name: ""},
			wantErr: true,
			errMsg:  "name must be between 1 and 255 characters",
		},
		{
			name:    "whitespace only name",
			req:     RenameServerRequest{Name: "   \t\n  "},
			wantErr: true,
			errMsg:  "name must be between 1 and 255 characters",
		},
		{
			name:    "null byte in name",
			req:     RenameServerRequest{Name: "server\x00malicious"},
			wantErr: true,
			errMsg:  "name cannot contain null bytes",
		},
		{
			name:     "maximum length 255 chars",
			req:      RenameServerRequest{Name: strings.Repeat("a", 255)},
			wantErr:  false,
			wantName: strings.Repeat("a", 255),
		},
		{
			name:    "exceeds 255 chars",
			req:     RenameServerRequest{Name: strings.Repeat("a", 256)},
			wantErr: true,
			errMsg:  "name must be between 1 and 255 characters",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.req.Validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				if tt.errMsg != "" && !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("expected error message containing %q, got %q", tt.errMsg, err.Error())
				}
			} else {
				if tt.req.Name != tt.wantName {
					t.Errorf("expected trimmed name %q, got %q", tt.wantName, tt.req.Name)
				}
			}
		})
	}
}

func TestUpdateServerHostRequest_Validate(t *testing.T) {
	tests := []struct {
		name     string
		req      UpdateServerHostRequest
		wantErr  bool
		errMsg   string
		wantHost string
	}{
		{
			name:     "valid IPv4 address",
			req:      UpdateServerHostRequest{Host: "192.168.1.1"},
			wantErr:  false,
			wantHost: "192.168.1.1",
		},
		{
			name:     "valid IPv4 with whitespace trimming",
			req:      UpdateServerHostRequest{Host: "  10.0.0.1  "},
			wantErr:  false,
			wantHost: "10.0.0.1",
		},
		{
			name:     "valid IPv6 address",
			req:      UpdateServerHostRequest{Host: "2001:db8::1"},
			wantErr:  false,
			wantHost: "2001:db8::1",
		},
		{
			name:     "valid IPv6 loopback",
			req:      UpdateServerHostRequest{Host: "::1"},
			wantErr:  false,
			wantHost: "::1",
		},
		{
			name:     "valid hostname domain",
			req:      UpdateServerHostRequest{Host: "vpn.example.com"},
			wantErr:  false,
			wantHost: "vpn.example.com",
		},
		{
			name:     "valid hostname with hyphens and numbers",
			req:      UpdateServerHostRequest{Host: "node-1.servers.net"},
			wantErr:  false,
			wantHost: "node-1.servers.net",
		},
		{
			name:    "empty host",
			req:     UpdateServerHostRequest{Host: ""},
			wantErr: true,
			errMsg:  "host cannot be empty",
		},
		{
			name:    "whitespace only host",
			req:     UpdateServerHostRequest{Host: "   \t\n  "},
			wantErr: true,
			errMsg:  "host cannot be empty",
		},
		{
			name:     "valid bracketed IPv6 address",
			req:      UpdateServerHostRequest{Host: "[2001:db8::1]"},
			wantErr:  false,
			wantHost: "2001:db8::1",
		},
		{
			name:     "valid bracketed IPv6 loopback",
			req:      UpdateServerHostRequest{Host: "[::1]"},
			wantErr:  false,
			wantHost: "::1",
		},
		{
			name:     "valid bracketed IPv6 with whitespace trimming",
			req:      UpdateServerHostRequest{Host: "  [2001:db8::1]  "},
			wantErr:  false,
			wantHost: "2001:db8::1",
		},
		{
			name:    "invalid bracketed host",
			req:     UpdateServerHostRequest{Host: "[invalid]"},
			wantErr: true,
			errMsg:  "host must be a valid IPv4 address or hostname",
		},
		{
			name:    "invalid empty bracketed host",
			req:     UpdateServerHostRequest{Host: "[]"},
			wantErr: true,
			errMsg:  "host must be a valid IPv4 address or hostname",
		},
		{
			name:    "invalid host with spaces",
			req:     UpdateServerHostRequest{Host: "invalid host"},
			wantErr: true,
			errMsg:  "host must be a valid IPv4 address or hostname",
		},
		{
			name:    "invalid host with special characters",
			req:     UpdateServerHostRequest{Host: "server$name.com"},
			wantErr: true,
			errMsg:  "host must be a valid IPv4 address or hostname",
		},
		{
			name:    "invalid host with URL scheme",
			req:     UpdateServerHostRequest{Host: "http://example.com"},
			wantErr: true,
			errMsg:  "host must be a valid IPv4 address or hostname",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.req.Validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				if tt.errMsg != "" && !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("expected error message containing %q, got %q", tt.errMsg, err.Error())
				}
			} else {
				if tt.req.Host != tt.wantHost {
					t.Errorf("expected trimmed host %q, got %q", tt.wantHost, tt.req.Host)
				}
			}
		})
	}
}

func TestValidateHost(t *testing.T) {
	tests := []struct {
		host    string
		wantErr bool
	}{
		{"192.168.1.1", false},
		{"10.0.0.1", false},
		{"2001:db8::1", false},
		{"::1", false},
		{"[2001:db8::1]", false},
		{"[::1]", false},
		{"vpn.example.com", false},
		{"node-1.servers.net", false},
		{"[invalid]", true},
		{"[]", true},
		{"invalid host", true},
		{"server$name.com", true},
		{"http://example.com", true},
		{"", true},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			err := ValidateHost(tt.host)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateHost(%q) error = %v, wantErr %v", tt.host, err, tt.wantErr)
			}
		})
	}
}

func TestSameTunnelIdentity(t *testing.T) {
	base := &BackendTunnel{
		ID:              1,
		ServerID:        10,
		InterfaceName:   "awg1",
		PublicKey:       "pubkey1",
		PrivateKey:      "privkey1",
		ProbePrivateKey: "probekey1",
		Endpoint:        "192.0.2.1:51820",
		Enabled:         true,
		Status:          "active",
		DisableReason:   "",
		StateVersion:    1,
		LatencyMS:       10,
	}

	if !SameTunnelIdentity(nil, nil) {
		t.Error("expected SameTunnelIdentity(nil, nil) to be true")
	}
	if SameTunnelIdentity(base, nil) || SameTunnelIdentity(nil, base) {
		t.Error("expected SameTunnelIdentity with one nil to be false")
	}

	clone := *base
	if !SameTunnelIdentity(base, &clone) {
		t.Error("expected identical tunnel copies to match")
	}

	// Runtime health and admin flags do not affect identity
	runtimeDiff := *base
	runtimeDiff.Enabled = false
	runtimeDiff.Status = "disabled"
	runtimeDiff.DisableReason = "health"
	runtimeDiff.StateVersion = 42
	runtimeDiff.LatencyMS = 999
	runtimeDiff.ActiveConnections = 50
	if !SameTunnelIdentity(base, &runtimeDiff) {
		t.Error("expected runtime/admin differences to not affect identity")
	}

	// Any identity field difference must fail
	diffID := *base
	diffID.ID = 2
	if SameTunnelIdentity(base, &diffID) {
		t.Error("expected ID difference to break identity")
	}

	diffEndpoint := *base
	diffEndpoint.Endpoint = "192.0.2.2:51820"
	if SameTunnelIdentity(base, &diffEndpoint) {
		t.Error("expected Endpoint difference to break identity")
	}

	diffPub := *base
	diffPub.PublicKey = "diff-pub"
	if SameTunnelIdentity(base, &diffPub) {
		t.Error("expected PublicKey difference to break identity")
	}

	diffPriv := *base
	diffPriv.PrivateKey = "diff-priv"
	if SameTunnelIdentity(base, &diffPriv) {
		t.Error("expected PrivateKey difference to break identity")
	}

	diffProbePriv := *base
	diffProbePriv.ProbePrivateKey = "diff-probe-priv"
	if SameTunnelIdentity(base, &diffProbePriv) {
		t.Error("expected ProbePrivateKey difference to break identity")
	}
}
