package analyzer

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/rcbassil/goreachai/pkg/vulndb"
)

func osvRecord(id, module, fixed string) string {
	return `{"id":"` + id + `","modified":"2024-01-01T00:00:00Z","summary":"s",` +
		`"affected":[{"package":{"ecosystem":"Go","name":"` + module + `"},` +
		`"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"` + fixed + `"}]}]}]}`
}

func TestFindAffectedModules(t *testing.T) {
	dir := t.TempDir()
	vulnDir := filepath.Join(dir, "vulns")
	if err := os.MkdirAll(vulnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	records := map[string]string{
		"GO-A1.json": osvRecord("GO-A1", "example.com/affected", "1.2.0"),
		"GO-A2.json": osvRecord("GO-A2", "example.com/affected", "1.5.0"),
		"GO-F.json":  osvRecord("GO-F", "example.com/fixed", "1.0.0"), // installed v1.3.0 is past the fix
	}
	for name, body := range records {
		if err := os.WriteFile(filepath.Join(vulnDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	idx := vulndb.NewVulnerabilityIndex()
	if err := idx.IngestDirectory(vulnDir); err != nil {
		t.Fatal(err)
	}

	repo := filepath.Join(dir, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	gomod := "module example.com/app\n\ngo 1.22\n\nrequire (\n" +
		"\texample.com/affected v1.1.0\n" +
		"\texample.com/fixed v1.3.0\n" +
		"\texample.com/clean v1.0.0\n" +
		"\texample.com/indirect-affected v0.1.0 // indirect\n" +
		")\n"
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte(gomod), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := FindAffectedModules(repo, idx)
	if err != nil {
		t.Fatal(err)
	}
	want := []AffectedModule{
		{Module: "example.com/affected", Version: "v1.1.0", Advisories: []string{"GO-A1", "GO-A2"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestFindAffectedModulesNoneAffected(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"),
		[]byte("module example.com/app\n\nrequire example.com/clean v1.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := FindAffectedModules(dir, vulndb.NewVulnerabilityIndex())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no affected modules, got %+v", got)
	}
}
