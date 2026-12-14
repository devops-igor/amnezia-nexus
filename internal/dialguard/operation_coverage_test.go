package dialguard

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

func TestOperationAndQualificationCoverage(t *testing.T) {
	root := repoRoot(t)
	channelFile := "internal/manager/ssh/client_channel.go"
	// New global requests have exactly one admission seam: SendGatedRequest
	// admits presence before it writes anything, and SendRequest may only delegate
	// to it, so neither a caller nor a retained method value can skip the gate.
	for _, name := range []string{"OpenChannel", "SendGatedRequest"} {
		body := functionBody(t, root, channelFile, "*presenceConn", name)
		if len(body.List) == 0 || !isPresenceAdmission(body.List[0]) {
			t.Errorf("%s must admit presence before issuing a new exchange", name)
		}
	}
	sendBody := functionBody(t, root, channelFile, "*presenceConn", "SendRequest")
	if !mentions(sendBody, "SendGatedRequest") {
		t.Error("SendRequest no longer delegates to the guarded admission seam")
	}
	if len(ifStatements(sendBody)) > 0 {
		t.Error("SendRequest re-implements the gate instead of delegating to SendGatedRequest")
	}
	channelBody := functionBody(t, root, channelFile, "*presenceChannel", "SendRequest")
	for _, stmt := range ifStatements(channelBody) {
		if !isPresenceAdmission(stmt) {
			t.Error("preopened session request must refuse before dispatch")
		}
	}
	if len(ifStatements(channelBody)) == 0 {
		t.Error("preopened session has no admission")
	}
	for _, request := range []string{`"exec"`, `"shell"`, `"subsystem"`} {
		found := false
		ast.Inspect(channelBody, func(node ast.Node) bool {
			if value, ok := node.(*ast.BasicLit); ok && value.Value == request {
				found = true
			}
			return true
		})
		if !found {
			t.Errorf("preopened session no longer fences %s", request)
		}
	}
	channel := functionBody(t, root, channelFile, "*presenceConn", "OpenChannel")
	if !mentions(channel, "presenceChannel") {
		t.Error("opened sessions must retain request admission")
	}
	// The SFTP subsystem's open path is registered below as a reviewed route. It
	// is safe for the same reason the seam above is asserted: it opens its
	// session on the transport connect built over presenceConn, so the channel
	// open and the sftp subsystem request each pass a presence admission. It
	// carries no command. The registration is bound to that function, to that
	// receiver and to the parameter that carries the admitted transport: a
	// second session in the same function, a same-named function on another
	// type, or one session on a differently bound expression fails here instead
	// of inheriting the exemption.
	openFn := functionDecl(t, root, "internal/manager/ssh/sftp.go", "", "openSFTPChannel")
	opensOnTransport := false
	ast.Inspect(openFn.Body, func(node ast.Node) bool {
		if sel, ok := node.(*ast.SelectorExpr); ok && sel.Sel.Name == "NewSession" && sessionOpenerOnParameter(openFn, sel) {
			opensOnTransport = true
		}
		return true
	})
	if !opensOnTransport {
		t.Error("the registered SFTP new-session route must open its session on the transport parameter")
	}
	body := functionBody(t, root, sshClientFile, "*Client", "connect")
	wrappers := map[string]bool{}
	ast.Inspect(body, func(node ast.Node) bool {
		if assignment, ok := node.(*ast.AssignStmt); ok && len(assignment.Lhs) == 1 && len(assignment.Rhs) == 1 {
			if name, ok := assignment.Lhs[0].(*ast.Ident); ok && mentions(assignment.Rhs[0], "presenceConn") {
				wrappers[name.Name] = true
			}
		}
		return true
	})
	ast.Inspect(body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if ok && mentions(call.Fun, "NewClient") {
			if len(call.Args) == 0 {
				t.Error("raw SSH client must carry presenceConn, including retained method values")
				return true
			}
			guarded := mentions(call.Args[0], "presenceConn")
			if ident, ok := call.Args[0].(*ast.Ident); ok && wrappers[ident.Name] {
				guarded = true
			}
			if !guarded {
				t.Error("raw SSH client must carry presenceConn, including retained method values")
			}
		}
		return true
	})
	body = functionBody(t, root, "internal/vpn/tunnel/health_qualify.go", "*HealthProber", "QualifyProxyTraffic")
	if len(body.List) < 3 || !hasPlainCallGuard(&ast.BlockStmt{List: body.List[:3]}, "providerAbsent", "ErrProviderAbsent") {
		t.Error("qualification must refuse before hook or protocol network dispatch")
	}
	if !mentions(functionBody(t, root, "internal/vpn/backend_enable.go", "*Service", "finishEnableBackend"), "preparePresentNaiveCandidate") {
		t.Error("native readiness lost its provider-presence admission")
	}
	report := func(rel string, fn *ast.FuncDecl) {
		for _, finding := range checkNewExchangeRoutes(rel, fn) {
			t.Error(finding)
		}
	}
	for _, rel := range productionFiles(t, root) {
		file := parseFile(t, root, rel)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				if globals, ok := decl.(*ast.GenDecl); ok && globals.Tok == token.VAR {
					for _, spec := range globals.Specs {
						for _, value := range spec.(*ast.ValueSpec).Values {
							report(rel, &ast.FuncDecl{Name: ast.NewIdent("global"), Body: &ast.BlockStmt{List: []ast.Stmt{&ast.ExprStmt{X: value}}}})
						}
					}
				}
				continue
			}
			report(rel, fn)
		}
	}
}

func isPresenceAdmission(stmt ast.Stmt) bool {
	guard, ok := stmt.(*ast.IfStmt)
	if !ok || guard.Init == nil || !mentions(guard.Init, "checkProviderPresence") {
		return false
	}
	cond, ok := guard.Cond.(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ || !mentions(cond.X, "err") || !mentions(cond.Y, "nil") {
		return false
	}
	if len(guard.Body.List) != 1 {
		return false
	}
	ret, ok := guard.Body.List[0].(*ast.ReturnStmt)
	return ok && len(ret.Results) > 0 && mentions(ret.Results[len(ret.Results)-1], "err")
}

// checkNewExchangeRoutes reports every exchange that opens a new session, channel
// or protocol dispatch outside the reviewed set, and every reviewed function that
// performs one of them more often than it was reviewed for.
//
// Each reviewed entry is one exchange, not one method: the key names the file,
// the receiver-bound function and the selector, and the count is part of the
// entry. A method-wide exemption would let an extra opener — or a second session
// on the same admitted receiver — inherit the review silently, which is exactly
// the gap this check exists to close.
func checkNewExchangeRoutes(rel string, fn *ast.FuncDecl) []string {
	allowed := map[string]int{
		"internal/manager/ssh/client_channel.go:*presenceConn.OpenChannel:OpenChannel":      1,
		"internal/manager/ssh/client_channel.go:*presenceConn.SendRequest:SendRequest":      1,
		"internal/manager/ssh/client_channel.go:*presenceConn.SendGatedRequest:SendRequest": 1,
		"internal/manager/ssh/client_channel.go:*presenceConn.SendRequest:SendGatedRequest": 1,
		"internal/manager/ssh/client_channel.go:*presenceChannel.SendRequest:SendRequest":   1,
		"internal/manager/ssh/client.go:*Client.alive:SendGatedRequest":                     1,
		"internal/manager/ssh/client.go:*Client.alive:SendRequest":                          1,
		"internal/manager/ssh/exec.go:RunSession:NewSession":                                1,
		// One operation opens one session on the transport connect built over
		// presenceConn; the channel open and the sftp subsystem request each pass
		// a presence admission, and the route carries no command. A second
		// opener in this function is a second unreviewed route.
		"internal/manager/ssh/sftp.go:openSFTPChannel:NewSession":                                       1,
		"internal/vpn/tunnel/health_qualify.go:*HealthProber.QualifyProxyTraffic:qualifyProxyTraffic":   1,
		"internal/vpn/tunnel/health_qualify.go:*HealthProber.qualifyProxyTraffic:qualifyVLESS":          1,
		"internal/vpn/tunnel/health_qualify.go:qualifyVLESS:ProbeVLESSTraffic":                          1,
		"internal/vpn/tunnel/health_qualify.go:*HealthProber.qualifyProxyTraffic:ProbeNaiveProxyTunnel": 1,
		"internal/vpn/backend_enable.go:*Service.prepareNaiveCandidateDevice:EnsureReady":               1,
		"internal/vpn/tunnel/health_canary_proxy.go:probeVLESSViaEgress:ProbeVLESSTrafficViaDialerTo":   1,
		"internal/vpn/tunnel/health_canary_proxy.go:probeVLESSViaEgress:ProbeVLESSTrafficViaDialer":     1,
		"internal/manager/xray/xray.go:NewXrayManager:ProbeVLESSTraffic":                                1,
	}
	watched := map[string]bool{"OpenChannel": true, "SendRequest": true, "SendGatedRequest": true, "NewSession": true, "ProbeVLESSTraffic": true, "ProbeVLESSTrafficWithTarget": true, "ProbeVLESSTrafficViaDialer": true, "ProbeVLESSTrafficViaDialerTo": true, "ProbeNaiveProxyTunnel": true, "EnsureReady": true, "qualifyProxyTraffic": true, "qualifyVLESS": true}

	seen := map[string]int{}
	label := routeLabel(rel, fn)
	var findings []string
	record := func(name string) {
		key := label + ":" + name
		want, reviewed := allowed[key]
		switch {
		case !reviewed:
			findings = append(findings, fmt.Sprintf("%s adds unreviewed new-exchange route %s", label, name))
		case seen[key] >= want:
			findings = append(findings, fmt.Sprintf("%s is reviewed for %d exchange(s) and performs another", key, want))
		}
		seen[key]++
	}
	// A selector's own field name is also an identifier; it is counted once, on
	// the selector, so a reviewable route is never mistaken for a second one.
	selectorFields := map[*ast.Ident]bool{}
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		if sel, ok := node.(*ast.SelectorExpr); ok {
			selectorFields[sel.Sel] = true
			if watched[sel.Sel.Name] {
				record(sel.Sel.Name)
				// A session is admitted on a transport this function received,
				// so the selector must be bound to one of its parameters. The
				// route key names the function and the selector, which a local
				// that reuses the parameter's spelling would satisfy while
				// opening the session somewhere else.
				if sel.Sel.Name == "NewSession" && !sessionOpenerOnParameter(fn, sel) {
					binding := "an expression that is not a plain identifier"
					if ident, ok := sel.X.(*ast.Ident); ok {
						binding = "the local binding " + ident.Name
					}
					findings = append(findings, fmt.Sprintf(
						"%s opens a session on %s, which is not a parameter of that function, so the reviewed route does not admit it",
						label, binding))
				}
			}
		}
		return true
	})
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		ident, ok := node.(*ast.Ident)
		if !ok || selectorFields[ident] {
			return true
		}
		if ident.Name == "qualifyVLESS" || ident.Name == "qualifyProxyTraffic" {
			record(ident.Name)
		}
		return true
	})
	return findings
}

// routeLabel names one function the way a reviewed route names it.
func routeLabel(rel string, fn *ast.FuncDecl) string {
	if receiver := receiverName(fn); receiver != "" {
		return rel + ":" + receiver + "." + fn.Name.Name
	}
	return rel + ":" + fn.Name.Name
}

// sessionOpenerOnParameter reports whether sel opens a session on one of fn's
// own parameters, rather than on another binding that happens to be spelled the
// same way.
//
// The route key names a file, a function and a selector, which cannot tell the
// admitted transport from a local that shadows the parameter name: a spelling
// check accepts that local, and the route then covers an expression nobody
// reviewed. The binding is resolved from the parser's object table instead — the
// identifier at the selector must be declared by this function's signature — so a
// shadowing local, a package value or any other expression is a different,
// unreviewed route.
func sessionOpenerOnParameter(fn *ast.FuncDecl, sel *ast.SelectorExpr) bool {
	receiver, ok := sel.X.(*ast.Ident)
	if !ok || receiver.Obj == nil {
		return false
	}
	declared, ok := receiver.Obj.Decl.(*ast.Field)
	if !ok {
		return false
	}
	for _, param := range fn.Type.Params.List {
		if param == declared {
			return true
		}
	}
	return false
}

// parseSyntheticFunc parses one function declaration the guard's own controls are
// built from, so each control exercises the real checker without editing source.
func parseSyntheticFunc(t *testing.T, source string) *ast.FuncDecl {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", source, 0)
	if err != nil {
		t.Fatalf("parsing guard fixture: %v", err)
	}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			return fn
		}
	}
	t.Fatal("guard fixture has no function declaration")
	return nil
}

// TestNewExchangeRouteGuardIsBoundToOneReviewedExchange is the control the
// round-2 guard finding asked for. The reviewed route must stay accepted, a
// second selected exchange inside that same function must be rejected, and a
// same-named function on another receiver must not inherit the exemption.
func TestNewExchangeRouteGuardIsBoundToOneReviewedExchange(t *testing.T) {
	reviewed := parseSyntheticFunc(t, `package ssh

func openSFTPChannel(ctx context.Context, transport *ssh.Client) error {
	session, err := transport.NewSession()
	_ = session
	return err
}`)
	if findings := checkNewExchangeRoutes("internal/manager/ssh/sftp.go", reviewed); len(findings) != 0 {
		t.Fatalf("the reviewed exchange was rejected: %v", findings)
	}

	duplicate := parseSyntheticFunc(t, `package ssh

func openSFTPChannel(ctx context.Context, transport *ssh.Client) error {
	first, err := transport.NewSession()
	second, other := transport.NewSession()
	_, _ = first, second
	if other != nil {
		return other
	}
	return err
}`)
	if findings := checkNewExchangeRoutes("internal/manager/ssh/sftp.go", duplicate); len(findings) == 0 {
		t.Fatal("a second session opener inside the reviewed function was accepted")
	}

	otherReceiver := parseSyntheticFunc(t, `package ssh

func (s *otherSubsystem) openSFTPChannel(ctx context.Context, transport *ssh.Client) error {
	session, err := transport.NewSession()
	_ = session
	return err
}`)
	if findings := checkNewExchangeRoutes("internal/manager/ssh/sftp.go", otherReceiver); len(findings) == 0 {
		t.Fatal("a same-named function on another receiver inherited the reviewed route")
	}

	// The admitted opener is the transport this function was given. A local that
	// reuses the parameter's spelling is a different binding, and the reviewed
	// route must not admit it just because the selector reads the same.
	shadowedBinding := parseSyntheticFunc(t, `package ssh

func openSFTPChannel(ctx context.Context, transport *ssh.Client) error {
	session, err := func() (*ssh.Session, error) {
		transport := auditAlternateTransport
		return transport.NewSession()
	}()
	_ = session
	return err
}`)
	if findings := checkNewExchangeRoutes("internal/manager/ssh/sftp.go", shadowedBinding); len(findings) == 0 {
		t.Fatal("a session opened on a shadowing binding inherited the reviewed route")
	}

	// The genuine positive stays admitted after that rejection, so the binding
	// rule rejects the shadow rather than every routed opener.
	reusedParameter := parseSyntheticFunc(t, `package ssh

func openSFTPChannel(ctx context.Context, transport *ssh.Client) error {
	session, err := transport.NewSession()
	_ = session
	return err
}`)
	if findings := checkNewExchangeRoutes("internal/manager/ssh/sftp.go", reusedParameter); len(findings) != 0 {
		t.Fatalf("the reviewed binding was rejected: %v", findings)
	}

	otherFunction := parseSyntheticFunc(t, `package ssh

func openAnotherChannel(transport *ssh.Client) error {
	session, err := transport.NewSession()
	_ = session
	return err
}`)
	if findings := checkNewExchangeRoutes("internal/manager/ssh/sftp.go", otherFunction); len(findings) == 0 {
		t.Fatal("an opener in a second function was accepted")
	}
}
