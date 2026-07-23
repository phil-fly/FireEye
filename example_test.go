package fireeye_test

import (
	"fmt"

	fireeye "github.com/phil-fly/FireEye"
)

func ExampleEngine_Detect() {
	engine := fireeye.NewEngine()
	err := engine.UpsertRule(fireeye.ThreatRule{
		ID:       "admin-path-probe",
		Enabled:  true,
		Priority: fireeye.PriorityHigh,
		Meta: fireeye.Meta{
			Title: "Admin path probe",
		},
		Rules: map[string]fireeye.Rule{
			"Path": {
				Type:   fireeye.MatchContains,
				Values: []any{"/admin"},
			},
		},
	}, fireeye.LoadOptions{})
	if err != nil {
		panic(err)
	}

	result := engine.Detect(map[string]string{"Path": "/admin/login"}, false)
	fmt.Println(result.Matched, result.RuleID)
	// Output: true admin-path-probe
}
