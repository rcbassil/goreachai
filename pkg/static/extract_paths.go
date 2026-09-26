package static

import (
	"fmt"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa/ssautil"
)

func main() {
	cfg := &packages.Config{Mode: packages.LoadAllSyntax}
	pkgs, _ := packages.Load(cfg, "./...")
	prog, ssaPkgs := ssautil.AllPackages(pkgs, 0)
	prog.Build()

	// Analyze reachability graph nodes
	fmt.Printf("Loaded %d SSA packages for reachability analysis\n", len(ssaPkgs))
}
