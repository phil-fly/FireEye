package fireeye_test

import (
	"testing"

	fireeye "github.com/phil-fly/FireEye"
)

func TestExplicitDetectionOptions(t *testing.T) {
	engine := fireeye.NewEngine()
	if err := engine.UpsertRule(fireeye.ThreatRule{
		ID:       "sensitive-api",
		Enabled:  true,
		Priority: fireeye.PriorityHigh,
		Rules: map[string]fireeye.Rule{
			"Path": {
				Type:        fireeye.MatchString,
				Values:      []any{"/secret"},
				Sensitivity: true,
			},
		},
	}, fireeye.LoadOptions{}); err != nil {
		t.Fatal(err)
	}

	result := engine.DetectWithOptions(
		map[string]string{"Path": "/different"},
		fireeye.DetectionOptions{SensitiveFieldsMatchByPresence: true},
	)
	if !result.Matched || result.RuleID != "sensitive-api" {
		t.Fatalf("explicit detection options did not match: %+v", result)
	}
}
