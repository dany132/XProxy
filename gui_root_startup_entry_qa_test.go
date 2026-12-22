package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// Non-Windows CI cannot exercise the actual GUI. Guard the real entry-point
// ordering independently of the native synthetic-workspace tests.
func TestOrdinaryGUIShowsBeforeWorkspaceWarning(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "main_windows.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var body *ast.BlockStmt
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "main" {
			body = fn.Body
			break
		}
	}
	if body == nil {
		t.Fatal("cannot find the Windows GUI entry point")
	}
	containsCall := func(n ast.Node, want string) bool {
		got := false
		ast.Inspect(n, func(v ast.Node) bool {
			if c, ok := v.(*ast.CallExpr); ok {
				if id, ok := c.Fun.(*ast.Ident); ok && id.Name == want {
					got = true
				}
			}
			return !got
		})
		return got
	}
	if containsCall(body, "initProtected") {
		t.Fatal("ordinary GUI still calls the pre-window ACL writer")
	}
	show, inspect, warn := -1, -1, -1
	ast.Inspect(body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "showRememberedMainWindow" && show < 0 {
				show = int(c.Pos())
			}
		}
		if a, ok := n.(*ast.AssignStmt); ok {
			for _, expr := range a.Lhs {
				if id, ok := expr.(*ast.Ident); ok && id.Name == "workspaceErr" && containsCall(a, "checkRuntimeWorkspace") {
					inspect = int(a.Pos())
				}
			}
		}
		if x, ok := n.(*ast.IfStmt); ok {
			if cond, ok := x.Cond.(*ast.BinaryExpr); ok {
				if v, ok := cond.X.(*ast.Ident); ok && v.Name == "workspaceErr" && containsCall(x.Body, "journalLine") {
					warn = int(x.Pos())
					if containsCall(x.Body, "message") {
						t.Fatal("workspace warning blocks the ordinary GUI in a modal")
					}
					ast.Inspect(x.Body, func(n ast.Node) bool {
						if a, ok := n.(*ast.AssignStmt); ok {
							for _, e := range a.Lhs {
								if id, ok := e.(*ast.Ident); ok && id.Name == "locked" {
									t.Fatal("workspace fault globally locks local settings")
								}
							}
						}
						if _, ok := n.(*ast.ReturnStmt); ok {
							t.Fatal("workspace fault prematurely exits ordinary GUI")
						}
						return true
					})
				}
			}
		}
		return true
	})
	if show < 0 || inspect <= show || warn <= inspect {
		t.Fatalf("ordinary GUI must show before reporting workspace failure; sequence indexes %d %d %d", show, inspect, warn)
	}
}
