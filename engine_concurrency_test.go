package fireeye

import (
	"fmt"
	"sync"
	"testing"
)

func TestEnginePublishesCoherentStateSnapshots(t *testing.T) {
	engine := NewEngine()
	if err := engine.ReplaceRules(RuleBundle{Rules: []ThreatRule{
		{
			ID:       "path-rule",
			Enabled:  true,
			Priority: PriorityHigh,
			Rules: map[string]Rule{
				"Path": {Type: MatchString, Values: []any{"/admin"}},
			},
		},
		{
			ID:       "method-rule",
			Enabled:  true,
			Priority: PriorityMedium,
			Rules: map[string]Rule{
				"Method": {Type: MatchString, Values: []any{"POST"}},
			},
		},
	}}, LoadOptions{}); err != nil {
		t.Fatalf("ReplaceRules: %v", err)
	}
	engine.SetPrimaryFields([]string{"Path"})

	const iterations = 500
	errCh := make(chan error, 4)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			if i%2 == 0 {
				engine.SetPrimaryFields([]string{"Method"})
			} else {
				engine.SetPrimaryFields([]string{"Path"})
			}
		}
	}()

	for reader := 0; reader < 3; reader++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				state := engine.stateSnapshot()
				if state == nil || len(state.primaryFields) != 1 || state.ruleTree == nil {
					errCh <- fmt.Errorf("invalid state snapshot: %#v", state)
					return
				}
				field := state.primaryFields[0]
				_, indexed := state.ruleTree.fieldNodes[field]
				if !indexed {
					errCh <- fmt.Errorf("snapshot field %q is missing from its rule tree", field)
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestEngineStateUpdatesUseCopyOnWrite(t *testing.T) {
	engine := NewEngine()
	before := engine.stateSnapshot()

	if err := engine.UpsertRule(ThreatRule{
		ID:       "copy-on-write",
		Enabled:  true,
		Priority: PriorityHigh,
		Rules: map[string]Rule{
			"Path": {Type: MatchString, Values: []any{"/copy"}},
		},
	}, LoadOptions{}); err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}

	after := engine.stateSnapshot()
	if before == after {
		t.Fatal("state update mutated the published snapshot in place")
	}
	if before.ruleIDExists("copy-on-write") {
		t.Fatal("previous snapshot was changed after publication")
	}
	if !after.ruleIDExists("copy-on-write") {
		t.Fatal("new snapshot does not contain the upserted rule")
	}
}

func TestDetectAllDetailedUsesCoherentSnapshotsDuringUpdates(t *testing.T) {
	engine := NewEngine()
	if err := engine.ReplaceRules(RuleBundle{Rules: []ThreatRule{
		{ID: "path", Enabled: true, Priority: PriorityHigh, Rules: map[string]Rule{"Path": {Type: MatchString, Values: []any{"/same"}}}},
		{ID: "method", Enabled: true, Priority: PriorityMedium, Rules: map[string]Rule{"Method": {Type: MatchString, Values: []any{"POST"}}}},
	}}, LoadOptions{}); err != nil {
		t.Fatalf("ReplaceRules: %v", err)
	}

	const iterations = 250
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			if i%2 == 0 {
				engine.SetPrimaryFields([]string{"Path"})
			} else {
				engine.SetPrimaryFields([]string{"Method"})
			}
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			result := engine.DetectAllDetailed(map[string]string{"Path": "/same", "Method": "POST"}, 2)
			if result.TotalMatches != 2 || len(result.Matches) != 2 || result.Matches[0].Rule.ID != "path" || result.Matches[1].Rule.ID != "method" {
				errCh <- fmt.Errorf("incoherent multi-match result: %+v", result)
				return
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestZeroValueEngineCanReplaceRules(t *testing.T) {
	var engine Engine
	if err := engine.ReplaceRules(RuleBundle{Rules: []ThreatRule{{
		ID:       "zero-value",
		Enabled:  true,
		Priority: PriorityHigh,
		Rules: map[string]Rule{
			"Path": {Type: MatchString, Values: []any{"/zero"}},
		},
	}}}, LoadOptions{}); err != nil {
		t.Fatalf("ReplaceRules on zero-value Engine: %v", err)
	}
	if result := engine.Detect(map[string]string{"Path": "/zero"}); !result.Matched || result.RuleID != "zero-value" {
		t.Fatalf("zero-value Engine detection = %+v", result)
	}
}
