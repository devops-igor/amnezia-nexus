package dialguard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// reviewedSessionRoute keeps the reviewed route key constant across every
// fixture below, so the only thing that differs between the admitted and the
// wrong-binding case is the binding the opener uses. A fixture that moved the
// route instead would be rejected as unreviewed whatever the binding check did.
const reviewedSessionRoute = "internal/manager/ssh/exec.go"

// parseRouteFixture parses one function declaration the route guard's controls
// are built from, so each control exercises the real checker without editing
// source.
func parseRouteFixture(t *testing.T, source string) *ast.FuncDecl {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", source, 0)
	if err != nil {
		t.Fatalf("parsing route fixture: %v", err)
	}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			return fn
		}
	}
	t.Fatal("route fixture has no function declaration")
	return nil
}

// TestRouteGuardRejectsOpenerOnWrongBinding pins the reviewed session route to
// the transport parameter it names. The route admits the one opener on that
// parameter and refuses the same single opener when it is invoked on any other
// binding: a second parameter of the same type, a sibling in a grouped
// signature, a shadowing local, a replaced parameter, or an expression that is
// not a parameter at all.
func TestRouteGuardRejectsOpenerOnWrongBinding(t *testing.T) {
	const bindingRefusal = "so the reviewed route does not admit it"

	tests := []struct {
		name     string
		source   string
		rejected bool
	}{
		{
			name: "opener on the reviewed transport parameter is admitted",
			source: `package ssh

func RunSession(ctx context.Context, client *gossh.Client) error {
	session, err := client.NewSession()
	_ = session
	return err
}
`,
		},
		{
			name: "single opener on a second transport parameter is refused",
			source: `package ssh

func RunSession(ctx context.Context, client *gossh.Client, alternate *gossh.Client) error {
	session, err := alternate.NewSession()
	_ = session
	return err
}
`,
			rejected: true,
		},
		{
			name: "grouped parameter list keeps the two bindings apart",
			source: `package ssh

func RunSession(ctx context.Context, client, alternate *gossh.Client) error {
	session, err := alternate.NewSession()
	_ = session
	return err
}
`,
			rejected: true,
		},
		{
			name: "local shadowing the parameter name is refused",
			source: `package ssh

func RunSession(ctx context.Context, client *gossh.Client) error {
	session, err := func() (*gossh.Session, error) {
		client := alternateTransport
		return client.NewSession()
	}()
	_ = session
	return err
}
`,
			rejected: true,
		},
		{
			name: "parameter replaced before the opener is refused",
			source: `package ssh

func RunSession(ctx context.Context, client *gossh.Client, alternate *gossh.Client) error {
	client = alternate
	session, err := client.NewSession()
	_ = session
	return err
}
`,
			rejected: true,
		},
		{
			name: "parameter replaced after the opener is refused",
			source: `package ssh

func RunSession(ctx context.Context, client *gossh.Client, alternate *gossh.Client) error {
	sessions := make(chan error, 1)
	go func() {
		session, err := client.NewSession()
		_ = session
		sessions <- err
	}()
	client = alternate
	return <-sessions
}
`,
			rejected: true,
		},
		{
			name: "parameter reassigned through a short declaration is refused",
			source: `package ssh

func RunSession(ctx context.Context, client *gossh.Client, alternate *gossh.Client) error {
	client, err := alternate, error(nil)
	session, openErr := client.NewSession()
	_, _ = session, openErr
	return err
}
`,
			rejected: true,
		},
		{
			name: "opener on a non-identifier expression is refused",
			source: `package ssh

func RunSession(ctx context.Context, transports []*gossh.Client) error {
	session, err := transports[0].NewSession()
	_ = session
	return err
}
`,
			rejected: true,
		},
		{
			name: "signature without the reviewed parameter is refused",
			source: `package ssh

func RunSession(ctx context.Context, transport *gossh.Client) error {
	session, err := transport.NewSession()
	_ = session
	return err
}
`,
			rejected: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings := newExchangeRouteFindings(reviewedSessionRoute, parseRouteFixture(t, tc.source))
			if !tc.rejected {
				if len(findings) != 0 {
					t.Fatalf("the reviewed binding was rejected: %v", findings)
				}
				return
			}
			if len(findings) == 0 {
				t.Fatal("the guard admitted an opener that is not on the reviewed transport parameter")
			}
			joined := strings.Join(findings, "\n")
			if !strings.Contains(joined, bindingRefusal) {
				t.Fatalf("refused for a reason other than the binding: %s", joined)
			}
			if strings.Contains(joined, "unreviewed") {
				t.Fatalf("refused as an unreviewed route instead of a wrong binding: %s", joined)
			}
		})
	}
}
