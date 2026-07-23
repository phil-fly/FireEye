package rulefile_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	fireeye "github.com/phil-fly/FireEye"
	"github.com/phil-fly/FireEye/rulefile"
)

func TestDirectoryProviderLoadsCompleteSnapshot(t *testing.T) {
	directory := t.TempDir()
	writeFile(t, directory, "_global_base.yml", "patterns:\n  ADMIN: /admin\n")
	writeFile(t, directory, "rule.yml", `id: directory-rule
enabled: true
rules:
  Path:
    type: string
    data: ["${ADMIN}"]
`)

	engine := fireeye.NewEngine()
	provider := rulefile.NewDirectoryProvider(directory)
	if err := engine.LoadFromProvider(context.Background(), provider, fireeye.LoadOptions{}); err != nil {
		t.Fatal(err)
	}
	if result := engine.Detect(map[string]string{"Path": "/admin"}); !result.Matched {
		t.Fatalf("directory rule did not match: %+v", result)
	}
}

func TestDirectoryProviderRejectsPartialSnapshot(t *testing.T) {
	directory := t.TempDir()
	writeFile(t, directory, "good.yml", "id: good\nenabled: true\nrules:\n  Path: {type: exists}\n")
	badPath := writeFile(t, directory, "bad.yml", "rules: [invalid\n")

	_, err := rulefile.NewDirectoryProvider(directory).Load(context.Background())
	if err == nil || !strings.Contains(err.Error(), badPath) {
		t.Fatalf("expected aggregated path-aware error, got %v", err)
	}
	if _, err := rulefile.NewDirectoryProvider("").Load(context.Background()); !errors.Is(err, rulefile.ErrDirectoryNotSet) {
		t.Fatalf("missing directory error=%v", err)
	}
}

func TestWriteRuleIsReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rule.yml")
	want := fireeye.ThreatRule{
		ID:      "written",
		Enabled: true,
		Rules:   map[string]fireeye.Rule{"Path": {Type: fireeye.MatchExists}},
	}
	if err := rulefile.WriteRule(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := rulefile.ReadRule(path)
	if err != nil || got.ID != want.ID {
		t.Fatalf("ReadRule=%+v err=%v", got, err)
	}
}

func writeFile(t *testing.T, directory, name, content string) string {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
