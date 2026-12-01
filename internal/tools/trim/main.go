// Command trim removes top-level declarations from a Go file. It is used by
// scripts/sync-upstream.sh to drop the parts of the copied getsops/sops code
// that minisops does not need (key services, other KMS backends).
//
// Usage: trim -drop 'Name,Type.Method,...' file.go
package main

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
)

func main() {
	drop := flag.String("drop", "", "comma-separated names: Func, Type.Method, Type, Var, Const")

	flag.Parse()

	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: trim -drop 'A,B.c' file.go")
		os.Exit(2)
	}

	err := trim(flag.Arg(0), strings.Split(*drop, ","))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type span struct{ start, end int }

func trim(path string, names []string) error {
	src, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}

	fset := token.NewFileSet()

	file, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return fmt.Errorf("parsing %s: %w", path, err)
	}

	found := map[string]bool{}

	var spans []span

	add := func(name string, doc *ast.CommentGroup, node ast.Node) {
		if !slices.Contains(names, name) {
			return
		}

		found[name] = true

		start := node.Pos()
		if doc != nil {
			start = doc.Pos()
		}

		spans = append(spans, span{fset.Position(start).Offset, fset.Position(node.End()).Offset})
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			add(funcName(d), d.Doc, d)
		case *ast.GenDecl:
			if len(d.Specs) == 1 || !d.Lparen.IsValid() {
				for _, n := range specNames(d.Specs[0]) {
					add(n, d.Doc, d)
				}

				continue
			}

			for _, spec := range d.Specs {
				for _, n := range specNames(spec) {
					add(n, specDoc(spec), spec)
				}
			}
		}
	}

	for _, n := range names {
		if n != "" && !found[n] {
			return fmt.Errorf("%s: declaration %q not found (did upstream change?)", path, n)
		}
	}

	slices.SortFunc(spans, func(a, b span) int { return b.start - a.start })

	out := src
	for _, s := range spans {
		out = append(out[:s.start:s.start], out[s.end:]...)
	}

	err = os.WriteFile(path, out, 0o600) //nolint:gosec // path comes from scripts/sync-upstream.sh
	if err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}

	return nil
}

func funcName(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}

	t := d.Recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}

	if ident, ok := t.(*ast.Ident); ok {
		return ident.Name + "." + d.Name.Name
	}

	return d.Name.Name
}

func specNames(spec ast.Spec) []string {
	switch s := spec.(type) {
	case *ast.TypeSpec:
		return []string{s.Name.Name}
	case *ast.ValueSpec:
		names := make([]string, 0, len(s.Names))
		for _, n := range s.Names {
			names = append(names, n.Name)
		}

		return names
	}

	return nil
}

func specDoc(spec ast.Spec) *ast.CommentGroup {
	switch s := spec.(type) {
	case *ast.TypeSpec:
		return s.Doc
	case *ast.ValueSpec:
		return s.Doc
	}

	return nil
}
