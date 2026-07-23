package rulewatch_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	fireeye "github.com/phil-fly/FireEye"
	"github.com/phil-fly/FireEye/rulefile"
	"github.com/phil-fly/FireEye/rulewatch"
)

func TestRunReloadsAtomicallyAndPreservesLastGoodSnapshot(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "rules.yml")
	writeRule(t, path, "initial", "/initial")

	engine := fireeye.NewEngine()
	engine.SetPrimaryFields([]string{"Path"})
	provider := rulefile.NewDirectoryProvider(directory)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errors := make(chan error, 4)
	done := make(chan error, 1)
	go func() {
		done <- rulewatch.Run(ctx, engine, provider, rulewatch.Options{
			Debounce: 20 * time.Millisecond,
			OnError: func(err error) {
				errors <- err
			},
		})
	}()

	waitForRule(t, engine, "/initial", "initial")
	if err := os.WriteFile(path, []byte("not: [valid"), 0o644); err != nil {
		t.Fatal(err)
	}
	select {
	case <-errors:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for reload error")
	}
	if result := engine.Detect(map[string]string{"Path": "/initial"}); !result.Matched || result.RuleID != "initial" {
		t.Fatalf("invalid reload replaced last good snapshot: %+v", result)
	}

	writeRule(t, path, "updated", "/updated")
	waitForRule(t, engine, "/updated", "updated")

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error after cancellation: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not stop after cancellation")
	}
}

func writeRule(t *testing.T, path, id, value string) {
	t.Helper()
	err := rulefile.WriteRule(path, fireeye.ThreatRule{
		ID:       id,
		Enabled:  true,
		Priority: fireeye.PriorityHigh,
		Rules: map[string]fireeye.Rule{
			"Path": {Type: fireeye.MatchString, Values: []any{value}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func waitForRule(t *testing.T, engine *fireeye.Engine, path, id string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		result := engine.Detect(map[string]string{"Path": path})
		if result.Matched && result.RuleID == id {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for rule %q", id)
}
