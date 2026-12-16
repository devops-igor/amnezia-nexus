package dialguard

import (
	"fmt"
	"go/ast"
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
	for _, rel := range productionFiles(t, root) {
		file := parseFile(t, root, rel)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				if globals, ok := decl.(*ast.GenDecl); ok && globals.Tok == token.VAR {
					for _, spec := range globals.Specs {
						for _, value := range spec.(*ast.ValueSpec).Values {
							checkNewExchangeRoutes(t, rel, &ast.FuncDecl{Name: ast.NewIdent("global"), Body: &ast.BlockStmt{List: []ast.Stmt{&ast.ExprStmt{X: value}}}})
						}
					}
				}
				continue
			}
			checkNewExchangeRoutes(t, rel, fn)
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

// reviewedRoute is one new-exchange route this package has reviewed.
//
// binding names the function parameter the exchange must be invoked on, so the
// review covers the transport value the function received rather than the
// spelling of the selector. Every reviewed session opener must name that
// parameter: an entry that omits it is reported, so a registration cannot skip
// the binding rule by leaving the field out. Routes that invoke a package-level
// sender, or a method on the receiver that already carries the admission
// wrapper, have no such parameter and leave it empty.
type reviewedRoute struct {
	binding string
}

// sessionOpener is the exchange that opens a new SSH session. It is the route
// that runs on a transport the function received, so each registration of it
// names the parameter that carries that transport.
const sessionOpener = "NewSession"

// checkNewExchangeRoutes reports every finding newExchangeRouteFindings returns
// for one function.
func checkNewExchangeRoutes(t *testing.T, rel string, fn *ast.FuncDecl) {
	t.Helper()
	for _, finding := range newExchangeRouteFindings(rel, fn) {
		t.Error(finding)
	}
}

// newExchangeRouteFindings reports every exchange that opens a new session,
// channel or protocol dispatch outside the reviewed set, and every reviewed
// session opener that is not invoked on the transport parameter its route names.
func newExchangeRouteFindings(rel string, fn *ast.FuncDecl) []string {
	// The SFTP subsystem opens one session channel on the transport connect
	// built over presenceConn, so its channel open and subsystem request pass
	// the admission seam this test asserts, and it carries no command.
	allowed := map[string]reviewedRoute{
		"internal/manager/ssh/client_channel.go:OpenChannel:OpenChannel":                              {},
		"internal/manager/ssh/client_channel.go:SendRequest:SendRequest":                              {},
		"internal/manager/ssh/client_channel.go:SendGatedRequest:SendRequest":                         {},
		"internal/manager/ssh/client_channel.go:SendRequest:SendGatedRequest":                         {},
		"internal/manager/ssh/client.go:alive:SendGatedRequest":                                       {},
		"internal/manager/ssh/client.go:alive:SendRequest":                                            {},
		"internal/manager/ssh/exec.go:RunSession:NewSession":                                          {binding: "client"},
		"internal/manager/ssh/sftp.go:openSFTPChannel:NewSession":                                     {binding: "transport"},
		"internal/vpn/tunnel/health_qualify.go:QualifyProxyTraffic:qualifyProxyTraffic":               {},
		"internal/vpn/tunnel/health_qualify.go:qualifyProxyTraffic:qualifyVLESS":                      {},
		"internal/vpn/tunnel/health_qualify.go:qualifyVLESS:ProbeVLESSTraffic":                        {},
		"internal/vpn/tunnel/health_qualify.go:qualifyProxyTraffic:ProbeNaiveProxyTunnel":             {},
		"internal/vpn/backend_enable.go:prepareNaiveCandidateDevice:EnsureReady":                      {},
		"internal/vpn/tunnel/health_canary_proxy.go:probeVLESSViaEgress:ProbeVLESSTrafficViaDialerTo": {},
		"internal/vpn/tunnel/health_canary_proxy.go:probeVLESSViaEgress:ProbeVLESSTrafficViaDialer":   {},
		"internal/manager/xray/xray.go:NewXrayManager:ProbeVLESSTraffic":                              {},
		// openSession is the bounded open phase of the ungated RunSession
		// path. It issues the new session on the reviewed transport parameter
		// "client" (the guard's binding check still requires that exact
		// parameter), and its late channel is closed by the caller-side
		// cleanup path.
		"internal/manager/ssh/exec.go:openSession:NewSession": {binding: "client"},
		// SessionGate.openPreparedSession issues the admission session on the
		// reviewed transport parameter "client". It holds the capacity token
		// until peer-confirmed teardown and retires the generation instead of
		// returning an unverified slot; the guard still checks the binding.
		"internal/manager/ssh/exec_gate.go:openPreparedSession:NewSession": {binding: "client"},
	}
	watched := map[string]bool{"OpenChannel": true, "SendRequest": true, "SendGatedRequest": true, "NewSession": true, "ProbeVLESSTraffic": true, "ProbeVLESSTrafficWithTarget": true, "ProbeVLESSTrafficViaDialer": true, "ProbeVLESSTrafficViaDialerTo": true, "ProbeNaiveProxyTunnel": true, "EnsureReady": true, "qualifyProxyTraffic": true, "qualifyVLESS": true}

	label := rel + ":" + fn.Name.Name
	var findings []string
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		if ident, ok := node.(*ast.Ident); ok && (ident.Name == "qualifyVLESS" || ident.Name == "qualifyProxyTraffic") {
			if _, reviewed := allowed[label+":"+ident.Name]; !reviewed {
				findings = append(findings, fmt.Sprintf("%s adds unreviewed qualification dispatch %s", label, ident.Name))
			}
		}
		sel, ok := node.(*ast.SelectorExpr)
		if !ok || !watched[sel.Sel.Name] {
			return true
		}
		key := label + ":" + sel.Sel.Name
		route, reviewed := allowed[key]
		if !reviewed {
			findings = append(findings, fmt.Sprintf("%s adds unreviewed new-exchange route %s", label, sel.Sel.Name))
			return true
		}
		if sel.Sel.Name == sessionOpener && route.binding == "" {
			findings = append(findings, fmt.Sprintf("%s is reviewed without naming the transport parameter %s opens on", key, sessionOpener))
			return true
		}
		if route.binding != "" {
			if reason := bindingMismatch(fn, sel, route.binding); reason != "" {
				findings = append(findings, fmt.Sprintf("%s opens %s %s, so the reviewed route does not admit it", key, sel.Sel.Name, reason))
			}
		}
		return true
	})
	return findings
}

// bindingMismatch reports why sel is not invoked on the transport parameter the
// reviewed route names, or "" when it is.
//
// The receiver is resolved through the parser's object table, so the check
// follows the declaration rather than the spelling: a local reusing the
// parameter's name declares its own object, a parameter grouped with another of
// the same type is a different object, and any other expression is not a
// parameter at all. Object identity alone cannot tell the parameter from a
// reassigned one, because an assignment keeps the parameter's object, so the
// body is also required not to replace the parameter anywhere in the function.
// That covers a replacement written after the opener as well, which a goroutine
// or a retained method value would otherwise read.
func bindingMismatch(fn *ast.FuncDecl, sel *ast.SelectorExpr, binding string) string {
	receiver, ok := sel.X.(*ast.Ident)
	if !ok {
		return fmt.Sprintf("on an expression that is not the transport parameter %s", binding)
	}
	param := parameterObject(fn, binding)
	if param == nil {
		return fmt.Sprintf("on %s, and %s declares no parameter named %s", receiver.Name, fn.Name.Name, binding)
	}
	if receiver.Obj != param {
		return fmt.Sprintf("on %s, which is not the transport parameter %s", receiver.Name, binding)
	}
	if replacesParameter(fn.Body, param) {
		return fmt.Sprintf("on %s, which the function replaces", binding)
	}
	return ""
}

// parameterObject returns the parser object of fn's parameter with the given
// name. The object, not the field, is the identity: parameters grouped in one
// field declaration each have their own.
func parameterObject(fn *ast.FuncDecl, name string) *ast.Object { //nolint:staticcheck // SA1019: the guard's fixtures are parse-only, so the parser-resolved parameter identity is the only one available.
	for _, param := range fn.Type.Params.List {
		for _, ident := range param.Names {
			if ident.Name == name {
				return ident.Obj
			}
		}
	}
	return nil
}

// replacesParameter reports any assignment to the parameter object in the body.
// It compares objects, so a new local that reuses the name is not mistaken for
// a replacement of the parameter, and a short declaration that assigns the
// existing parameter is not mistaken for a new local.
func replacesParameter(body *ast.BlockStmt, param *ast.Object) bool { //nolint:staticcheck // SA1019: compares the declaration object a parameter ident resolves to, which is what the parse-only fixtures can supply.
	replaced := false
	ast.Inspect(body, func(node ast.Node) bool {
		if replaced {
			return false
		}
		switch n := node.(type) {
		case *ast.AssignStmt:
			for _, lhs := range n.Lhs {
				if refersToObject(lhs, param) {
					replaced = true
				}
			}
		case *ast.IncDecStmt:
			if refersToObject(n.X, param) {
				replaced = true
			}
		case *ast.RangeStmt:
			if n.Tok == token.ASSIGN && (refersToObject(n.Key, param) || refersToObject(n.Value, param)) {
				replaced = true
			}
		}
		return !replaced
	})
	return replaced
}

// refersToObject reports whether expr is a plain identifier bound to obj.
func refersToObject(expr ast.Expr, obj *ast.Object) bool { //nolint:staticcheck // SA1019: same parser-resolved parameter object; the identifier must be the declared parameter, not merely spelled like it.
	ident, ok := expr.(*ast.Ident)
	return ok && ident.Obj == obj
}
