package analyzer

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/rcbassil/goreachai/pkg/osv"
	"github.com/rcbassil/goreachai/pkg/vulndb"
)

// AffectedModule is a dependency from go.mod that has at least one advisory whose affected
// version range contains the installed version.
type AffectedModule struct {
	Module     string   // module path exactly as written in go.mod
	Version    string   // installed version from go.mod
	Advisories []string // sorted, de-duplicated OSV IDs affecting that version
}

// FindAffectedModules is the cheap first stage of a scan: it reads go.mod and checks every
// dependency's installed version against the advisory index, and returns only the modules
// that are in an affected range. It runs no extractor and makes no LLM call, so it is the
// stage that decides which modules are worth the expensive ones. The result is sorted by
// module path so output is stable.
//
// Every go.mod requirement is considered, including `// indirect` ones: an indirect
// dependency can still be on the call graph. A module with no advisory, or whose installed
// version is outside every affected range, is left out.
func FindAffectedModules(repoPath string, vulnIndex *vulndb.VulnerabilityIndex) ([]AffectedModule, error) {
	deps, err := ParseGoMod(filepath.Join(repoPath, "go.mod"))
	if err != nil {
		return nil, err
	}

	var affected []AffectedModule
	for module, version := range deps {
		ids := make(map[string]bool)
		for _, v := range vulnIndex.LookupPackage("Go", module) {
			for _, a := range v.Affected {
				if strings.EqualFold(a.Package.Name, module) && osv.IsVersionAffected(version, a.Ranges) {
					ids[v.ID] = true
				}
			}
		}
		if len(ids) == 0 {
			continue
		}
		sorted := make([]string, 0, len(ids))
		for id := range ids {
			sorted = append(sorted, id)
		}
		sort.Strings(sorted)
		affected = append(affected, AffectedModule{Module: module, Version: version, Advisories: sorted})
	}

	sort.Slice(affected, func(i, j int) bool { return affected[i].Module < affected[j].Module })
	return affected, nil
}
