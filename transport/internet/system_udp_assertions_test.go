package internet

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// udpConnAssertionSites lists the production code that asserts a value to
// *net.UDPConn, with the number of assertions in each file. A reader of a
// socket ListenSystemUDP opened must call SystemUDPConn instead: on Windows
// that socket comes inside windowsUDPConn, which the assertion misses.
var udpConnAssertionSites = map[string]int{
	// SystemUDPConn itself.
	"transport/internet/system_udp_conn.go": 1,
	// ListenSystemUDP, which builds the wrapper (upstream a9f182b3).
	"transport/internet/system_listener.go": 1,
	// PacketConnFromConn, for a socket DialUDP or DialSystem dialed.
	"transport/internet/finalmask.go": 1,
	// The connected and the unconnected reader of freedom: their sockets
	// come from DialRawUDP, which never wraps them.
	"proxy/freedom/freedom.go": 2,
}

// The UDP hub, DropCutDatagrams and TempUDPConn read the socket under
// ListenSystemUDP's Windows wrapper through SystemUDPConn; an assertion to
// *net.UDPConn in their place would pass every test on Linux and lose the
// physical peer and the cut-datagram check on Windows. No other code
// asserts *net.UDPConn unless it is listed with the reason its socket is
// never wrapped.
func TestOnlyListedCodeAssertsUDPConn(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]int{}
	fileSet := token.NewFileSet()
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			name := entry.Name()
			// The go tool ignores directories whose names begin with "." or
			// "_" (.git, and worktrees of other checkouts under .claude), so
			// no code of this module lives there.
			if path != root && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")) {
				return filepath.SkipDir
			}
			switch name {
			case "third_party", "testdata", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fileSet, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		netNames := netImportNames(file)
		if len(netNames) == 0 {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.TypeAssertExpr:
				if isUDPConnPointer(n.Type, netNames) {
					found[relative]++
				}
			case *ast.TypeSwitchStmt:
				for _, clause := range n.Body.List {
					for _, expr := range clause.(*ast.CaseClause).List {
						if isUDPConnPointer(expr, netNames) {
							found[relative]++
						}
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	files := make([]string, 0, len(found)+len(udpConnAssertionSites))
	for file := range found {
		files = append(files, file)
	}
	for file := range udpConnAssertionSites {
		if _, ok := found[file]; !ok {
			files = append(files, file)
		}
	}
	slices.Sort(files)
	for _, file := range files {
		if got, want := found[file], udpConnAssertionSites[file]; got != want {
			t.Errorf("%s asserts *net.UDPConn %d times, want %d: read a socket of ListenSystemUDP through SystemUDPConn, or list the site with the reason its socket is never wrapped", file, got, want)
		}
	}
}

// netImportNames returns the names under which file imports the standard
// net package or common/net, which aliases its UDPConn.
func netImportNames(file *ast.File) []string {
	var names []string
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil || path != "net" && path != "github.com/xtls/xray-core/common/net" {
			continue
		}
		name := "net"
		if spec.Name != nil {
			name = spec.Name.Name
		}
		names = append(names, name)
	}
	return names
}

func isUDPConnPointer(expr ast.Expr, netNames []string) bool {
	star, ok := expr.(*ast.StarExpr)
	if !ok {
		return false
	}
	selector, ok := star.X.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "UDPConn" {
		return false
	}
	pkg, ok := selector.X.(*ast.Ident)
	return ok && slices.Contains(netNames, pkg.Name)
}
