package handlers

// The guard that keeps an order-scoped backend mutation behind the ownership decision.
//
// Two rounds of this work placed a read before the destructive step and each read was a
// snapshot: the attempt's own network work follows it, and another attempt can take the
// order inside that work. The decision therefore moved into the store, where every write
// that replaces, enables, admits or withdraws an order-scoped backend asks it inside the
// transaction that commits the change.
//
// A boundary nobody can forget is a boundary that fails when a caller is added later, so
// this file derives the population from the code instead of trusting a list:
//
//   - every call in this package to a VPN method that changes backend state is collected
//     from the parsed source, and must sit inside a function that a scope establisher can
//     reach, or be declared below with the reason it is not order-scoped;
//   - every store function whose SQL writes a backend row or a server's protocol metadata
//     must ask the shared decision, or be declared as a writer that is not order-scoped.
//
// Both directions are checked. An exemption that no longer matches a call site fails, and a
// new call site with no exemption fails, so a bypass cannot ship quietly and a stale
// exemption cannot hide one.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// backendMutationSelectors are the VPN service methods that change a backend's
// administrative state, enrollment, admission or protocol identity. A call to one of them
// from this package is the kind of site the ownership decision has to cover; the read
// methods (GetTunnel, ProbeTunnel, ...) are not listed, and a new mutating method must be
// added here to be examined.
var backendMutationSelectors = map[string]bool{
	"EnableBackend":                 true,
	"EnableBackendWithConfig":       true,
	"DisableBackend":                true,
	"DeleteBackend":                 true,
	"DeleteServer":                  true,
	"WithdrawObservedEnrollment":    true,
	"PromoteQualifiedTunnel":        true,
	"SetPendingEnrollment":          true,
	"SetTunnelStatus":               true,
	"SetTunnelStatusWithVersion":    true,
	"UpdateBackendServerHost":       true,
	"UpdateBackendServerPublicKey":  true,
	"RotateSharedBackendCredential": true,
}

// orderScopedExemptions lists the backend-mutation call sites in this package that are
// not acting for an order's setup, with the reason. The value is the authority the site
// runs under.
var orderScopedExemptions = map[string]string{
	"servers.go|DeleteServerHandler|DeleteServer":                              "an administrator deletes the server; the deletion is the authority that ends every lifecycle acting on it",
	"servers.go|UpdateServerHostHandler|UpdateBackendServerHost":               "an administrator edits the host of an existing backend; no order setup attempt is in flight for the edit",
	"server_config.go|writeAWGSaveError|DisableBackend":                        "an administrator's configuration change failed; the backend is quarantined under that change, not under an order's setup",
	"server_config.go|reconcileAWGServerIdentity|DisableBackend":               "administrator reconciliation of a saved configuration; the config write is the authority",
	"server_config.go|reconcileAWGServerIdentity|UpdateBackendServerPublicKey": "same reconciliation, converging the backend identity on the saved configuration",
	"vpn.go|VPNEnableBackendHandler|EnableBackendWithConfig":                   "the generic VPN backend enable, with no order involved",
	"vpn.go|VPNEnableBackendHandler|DisableBackend":                            "rollback of the generic enable above",
	"vpn.go|VPNDisableBackendHandler|DisableBackend":                           "the generic VPN backend disable, with no order involved",
	"vpn.go|VPNDeleteBackendHandler|DeleteBackend":                             "the generic backend removal, with no order involved",
	"gigahost_setup_withdrawal.go|withdrawEnrollment|DisableBackend":           "an administrative revocation withdraws the backend of the job it canceled; the revocation is the authority that ends the attempt, not a competing attempt",
	"gigahost_setup_withdrawal.go|withdrawEnrollment|SetPendingEnrollment":     "the same revocation marks the backend it is about to withdraw",
	"users_backend.go|withdrawUserConnection|RotateSharedBackendCredential":    "a user's session withdrawal rotates the shared backend credential; no order setup attempt is involved",
}

// requiredBoundaryWriters are the store functions that must ask the ownership decision
// inside the transaction that commits their write. Removing the ask from one of them fails
// this guard; adding one is admitted.
var requiredBoundaryWriters = []string{
	"CreateBackendTunnelWithEnrollment",
	"commitEnrollmentReset",
	"UpdateBackendTunnelEnabled",
	"PromoteTunnelAndClearEnrollment",
	"updateServerProtocols",
}

// TestEveryBackendMutationCarriesAnAttemptIdentity is the handler-side guard.
func TestEveryBackendMutationCarriesAnAttemptIdentity(t *testing.T) {
	files := parsePackage(t, ".")

	// The scope establishers are derived: whoever calls the model's scope helper, and
	// whoever calls the function that records the immediate attempt's identity.
	roots := map[string]bool{}
	edges := map[string]map[string]bool{}
	sites := map[string]bool{}
	var observed []string

	for _, file := range files {
		for _, decl := range file.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			name := fn.Name.Name
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				callee := calleeName(call.Fun)
				if callee == "" {
					return true
				}
				if callee == "WithSetupAttemptScope" || callee == "captureDeployOwnership" {
					roots[name] = true
				}
				if edges[name] == nil {
					edges[name] = map[string]bool{}
				}
				edges[name][callee] = true
				if method, ok := vpnServiceMethod(call.Fun); ok && backendMutationSelectors[method] {
					key := file.name + "|" + name + "|" + method
					sites[key] = true
					observed = append(observed, key)
				}
				return true
			})
		}
	}
	if len(roots) == 0 {
		t.Fatal("no scope establisher was found; the guard cannot tell a scoped caller from an unscoped one")
	}

	reachable := map[string]bool{}
	queue := make([]string, 0, len(roots))
	for name := range roots {
		reachable[name] = true
		queue = append(queue, name)
	}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for next := range edges[current] {
			if !reachable[next] && edges[next] != nil {
				reachable[next] = true
				queue = append(queue, next)
			}
		}
	}

	sort.Strings(observed)
	for _, key := range observed {
		parts := strings.SplitN(key, "|", 3)
		fnName := parts[1]
		if reachable[fnName] {
			if _, exempt := orderScopedExemptions[key]; exempt {
				t.Errorf("%s is reachable from a scope establisher and no longer needs its exemption; remove the entry", key)
			}
			continue
		}
		if _, exempt := orderScopedExemptions[key]; exempt {
			continue
		}
		t.Errorf("%s changes a backend without an attempt identity.\n"+
			"Drive it from a function that establishes the attempt's scope (captureDeployOwnership "+
			"for the immediate request, RunSetupInstall for the saved installer), or declare it in "+
			"orderScopedExemptions with the authority it runs under.", key)
	}
	for key := range orderScopedExemptions {
		if !sites[key] {
			t.Errorf("exemption %s is stale: no such call site exists. Remove it so the guard keeps describing the tree.", key)
		}
	}
	if len(observed) == 0 {
		t.Fatal("no backend mutation call site was found; the guard would pass over an empty population")
	}
}

// TestEveryBackendWriteAsksTheOwnershipDecision is the store-side guard: the decision is
// asked by the write, so every write to a backend row or to a server's protocol metadata
// must ask it or be declared as one that is not order-scoped.
func TestEveryBackendWriteAsksTheOwnershipDecision(t *testing.T) {
	const storeDir = "../database"
	files := parsePackage(t, storeDir)

	consts := map[string]string{}
	for _, file := range files {
		for _, decl := range file.file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				value, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, name := range value.Names {
					if i < len(value.Values) {
						if text, ok := literalText(value.Values[i]); ok {
							consts[name.Name] = text
						}
					}
				}
			}
		}
	}

	writeStatement := regexp.MustCompile(`(?is)\binsert\s+into\s+backend_tunnels\b|\bupdate\s+backend_tunnels\b|\bupdate\s+servers\s+set\s+protocols\b`)
	gated := map[string]bool{}
	observed := map[string]string{}
	for _, file := range files {
		for _, decl := range file.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			name := fn.Name.Name
			// Statements are usually kept in a local variable or const before they are
			// executed, so those are resolved as the walk reaches them.
			locals := map[string]string{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.AssignStmt:
					if len(node.Lhs) == 1 && len(node.Rhs) == 1 {
						if ident, ok := node.Lhs[0].(*ast.Ident); ok {
							if text := sqlText(node.Rhs[0], mergeText(consts, locals)); text != "" {
								locals[ident.Name] = text
							}
						}
					}
				case *ast.ValueSpec:
					for i, ident := range node.Names {
						if i < len(node.Values) {
							if text := sqlText(node.Values[i], mergeText(consts, locals)); text != "" {
								locals[ident.Name] = text
							}
						}
					}
				case *ast.CallExpr:
					if calleeName(node.Fun) == "setupAttemptAdmitsBackendWriteLocked" {
						gated[name] = true
					}
					if calleeName(node.Fun) == "ExecContext" && len(node.Args) >= 2 {
						text := sqlText(node.Args[1], mergeText(consts, locals))
						if text != "" && writeStatement.MatchString(text) {
							observed[name] = file.name
						}
					}
				}
				return true
			})
		}
	}

	keys := make([]string, 0, len(observed))
	for name := range observed {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	for _, name := range keys {
		if gated[name] {
			continue
		}
		if reason, exempt := nonOrderScopedBackendWriters[name]; exempt {
			if strings.TrimSpace(reason) == "" {
				t.Errorf("writer %s has an empty exemption reason", name)
			}
			continue
		}
		t.Errorf("%s (%s) writes a backend row or a server's protocol metadata without asking "+
			"the ownership decision. Call setupAttemptAdmitsBackendWriteLocked inside its "+
			"transaction, or declare it in nonOrderScopedBackendWriters with the reason its "+
			"callers are not acting for an order's setup.", name, observed[name])
	}
	for name := range nonOrderScopedBackendWriters {
		if _, ok := observed[name]; !ok {
			t.Errorf("exemption %s is stale: no such writing function exists", name)
		}
		if gated[name] {
			t.Errorf("%s asks the ownership decision and no longer needs its exemption", name)
		}
	}
	for _, name := range requiredBoundaryWriters {
		if !gated[name] {
			t.Errorf("required boundary writer %s no longer asks the ownership decision", name)
		}
	}
}

// mergeText resolves a name against package constants first, then the statement a local
// variable or local constant holds.
func mergeText(consts, locals map[string]string) map[string]string {
	merged := make(map[string]string, len(consts)+len(locals))
	for name, text := range consts {
		merged[name] = text
	}
	for name, text := range locals {
		merged[name] = text
	}
	return merged
}

// nonOrderScopedBackendWriters are the store functions that write a backend row or a
// server's protocol metadata without an order's setup behind them.
var nonOrderScopedBackendWriters = map[string]string{
	"CreateBackendTunnel":                       "the generic backend registration used by an administrator's VPN operation, not a deployment enrollment",
	"InvalidateVPNSessionsForRestart":           "startup: it clears the live connection counters of every backend so a restart does not inherit them",
	"migrateBackendTunnelsEnabled":              "schema migration of the legacy enabled column, run at startup before any request",
	"migrateXraySensitiveKeys":                  "schema migration of stored protocol metadata, run at startup before any request",
	"UpdateBackendTunnel":                       "the generic row update used by maintenance and probe-key persistence; it carries no order's setup and its callers pass no attempt identity",
	"UpdateBackendTunnelStatus":                 "a health/status verdict about a backend generation, fenced by the pool's generation compare-and-swap; it does not admit, enable or withdraw",
	"UpdateBackendTunnelStatusWithReason":       "same health/status verdict, with its disable-reason provenance",
	"CompareAndSwapTunnelStatus":                "the version-fenced status commit the health and qualification writers use; the generation it names is the fence",
	"ResetEnabledBackendTunnelHealthForStartup": "startup: it makes every enabled backend's health unknown until a fresh probe, before any request runs",
	"UpdateBackendTunnelEndpoint":               "host maintenance of an existing backend, run by an administrator's host change rather than by a setup attempt",
	"promoteAndRelease":                         "the promotion statement itself; its only caller, PromoteTunnelAndClearEnrollment, asks the ownership decision inside the same transaction before this runs",
}

// parsedFile is one parsed non-test source file.
type parsedFile struct {
	name string
	file *ast.File
}

// parsePackage parses the non-test Go files of one package directory.
func parsePackage(t *testing.T, dir string) []parsedFile {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read package directory %s: %v", dir, err)
	}
	fset := token.NewFileSet()
	var files []parsedFile
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		files = append(files, parsedFile{name: name, file: parsed})
	}
	if len(files) == 0 {
		t.Fatalf("no production source found in %s", dir)
	}
	return files
}

// calleeName is the identifier a call names, for a plain function or a method.
func calleeName(fun ast.Expr) string {
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	case *ast.FuncLit:
		return ""
	default:
		return ""
	}
}

// vpnServiceMethod reports the method name when the call is made on a receiver named
// vpnSvc, which is this package's handle on the VPN service.
func vpnServiceMethod(fun ast.Expr) (string, bool) {
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	receiver, ok := sel.X.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	if receiver.Sel.Name != "vpnSvc" {
		return "", false
	}
	return sel.Sel.Name, true
}

// literalText returns a string literal's value.
func literalText(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	return strings.Trim(lit.Value, "`\""), true
}

// sqlText resolves the text of a query argument through string literals, package
// constants and fmt.Sprintf call sites, so a statement kept in a constant is attributed to
// the function that executes it.
func sqlText(expr ast.Expr, consts map[string]string) string {
	switch node := expr.(type) {
	case *ast.BasicLit:
		text, _ := literalText(node)
		return text
	case *ast.Ident:
		return consts[node.Name]
	case *ast.BinaryExpr:
		if node.Op == token.ADD {
			return sqlText(node.X, consts) + sqlText(node.Y, consts)
		}
		return ""
	case *ast.CallExpr:
		// fmt.Sprintf("... %s ...", ...) - the format string carries the statement.
		if len(node.Args) > 0 && calleeName(node.Fun) == "Sprintf" {
			return sqlText(node.Args[0], consts)
		}
		return ""
	default:
		return ""
	}
}
