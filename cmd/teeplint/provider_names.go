package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
)

// registryPath is the file of registry.New. Its package is the one package
// that may compare a provider name.
const registryPath = "internal/provider/registry/registry.go"

// checkProviderNameComparisons fails on a comparison with a provider name
// outside the registry package: an == or != with the name as a string
// literal, or a case of a switch with a tag. Construction in registry.New
// sets a field for each behavior, and the code reads the field. The provider
// names are the case labels of registry.New. Test files and testdata
// directories are not checked.
//
// The check finds the literal forms only. It does not resolve a named
// constant, and it does not see a strings or slices function or a map keyed
// by the name.
func checkProviderNameComparisons(r *result, roots []string) {
	fmt.Println("  provider name comparisons outside " + filepath.Dir(registryPath))
	names, err := registryProviderNames()
	if err != nil {
		r.failf("%v", err)
		return
	}
	found := 0
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" || filepath.Clean(path) == filepath.Dir(filepath.FromSlash(registryPath)) {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			comparisons, err := providerNameComparisons(path, names)
			if err != nil {
				r.failf("%v", err)
				found++
				return nil
			}
			for _, c := range comparisons {
				r.failf("%s compares the provider name %q: read a field that registry.New sets", c.pos, c.name)
				found++
			}
			return nil
		})
		if err != nil {
			r.failf("walk %s: %v", root, err)
			return
		}
	}
	if found == 0 {
		r.passf("no provider name comparison outside %s", filepath.Dir(registryPath))
	}
	fmt.Println()
}

// registryProviderNames returns the string case labels of the switch on the
// provider name in registry.New, not of a switch nested in one of its cases.
func registryProviderNames() (map[string]bool, error) {
	f, err := parser.ParseFile(token.NewFileSet(), registryPath, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", registryPath, err)
	}
	fd := findFunc(f, "New")
	if fd == nil {
		return nil, fmt.Errorf("function New not found in %s", registryPath)
	}
	cases, _, ok := registrySwitch(fd)
	if !ok {
		return nil, fmt.Errorf("registry.New in %s has no switch on the provider name", registryPath)
	}
	names := make(map[string]bool)
	for _, c := range cases {
		for _, name := range c.names {
			names[name] = true
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("registry.New in %s names no provider", registryPath)
	}
	return names, nil
}

type nameComparison struct {
	pos  string
	name string
}

// providerNameComparisons returns each comparison with a name in names in
// the file at path, or an error when the file does not parse.
func providerNameComparisons(path string, names map[string]bool) ([]nameComparison, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var found []nameComparison
	add := func(expr ast.Expr) {
		if name, ok := stringLiteral(expr); ok && names[name] {
			found = append(found, nameComparison{pos: fset.Position(expr.Pos()).String(), name: name})
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.BinaryExpr:
			if n.Op == token.EQL || n.Op == token.NEQ {
				add(n.X)
				add(n.Y)
			}
		case *ast.SwitchStmt:
			if n.Tag == nil {
				return true
			}
			for _, stmt := range n.Body.List {
				if cc, ok := stmt.(*ast.CaseClause); ok {
					for _, expr := range cc.List {
						add(expr)
					}
				}
			}
		}
		return true
	})
	return found, nil
}

// stringLiteral returns the value of a string literal, also in parentheses.
func stringLiteral(expr ast.Expr) (string, bool) {
	for {
		paren, ok := expr.(*ast.ParenExpr)
		if !ok {
			break
		}
		expr = paren.X
	}
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	value, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return value, true
}
