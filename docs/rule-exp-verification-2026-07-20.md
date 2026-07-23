# Rule Expression Verification Baseline

## Scope

This baseline covers the 1,514 current-format files generated in
`../truth-rule/rule-v0.1.0` on 2026-07-20. It checks configured `exp` samples
through `RawHTTPToMap`, an isolated parent-rule Engine, and the complete Engine
snapshot with sensitivity mode disabled.

It does not prove live exploit validity, server response behavior, multi-request
workflow correctness, or coverage for the 692 rules without `exp`.

The detailed JSON report is `../truth-rule/rule-v0.1.0-exp-report.json`:

```text
size:    568410 bytes
sha256:  fecb08a562a9617380d5b8a2d1147d26f6935c1a3de83216d58fb100c73133f0
```

## Results

| Metric | Result |
| --- | ---: |
| Total rules | 1,514 |
| Rules with `exp` | 822 (54.3% of all rules) |
| Total expressions | 916 |
| Parseable/testable expressions | 874 (95.4%) |
| Unsupported expressions | 7 |
| `RawHTTPToMap` parse failures | 35 |
| Self-matched expressions | 820 / 874 (93.8%) |
| Self-missed expressions | 54 / 874 (6.2%) |
| Full-snapshot matched expressions | 836 / 874 (95.7%) |
| Full snapshot selected parent | 810 / 874 (92.7%) |
| Full snapshot selected another rule | 26 / 874 (3.0%) |
| Full snapshot matched no rule | 38 / 874 (4.3%) |
| Testable rules | 787 / 822 (95.7%) |
| Rules with at least one self-match | 763 / 787 (97.0%) |
| Rules selected as parent at least once | 754 / 787 (95.8%) |

Of the 26 expressions that selected another rule, only 10 also matched their
own parent and are true overlap/priority cases: 3 selected a higher-priority
rule and 7 selected an equal-priority rule. The other 16 missed their own rule
while another rule matched.

The 35 parser failures break down into 25 invalid form bodies using raw semicolon
separators, 7 incomplete or inconsistent multipart requests, and 3 invalid URL
or request-target forms. These are parser/input failures and are not counted as
rule self-misses.

## Interpretation

The strongest current reference is the rule-level isolated result: 763 of 787
testable rules have at least one example that matches the parent rule. The 24
testable rules with no self-match should be reviewed before establishing a CI
threshold. Some are multi-step workflows where a login or setup request is not
expected to match the final exploit rule; others appear to have drifted matcher
or sample data.

The 35 parse failures should be reviewed separately. Either the source samples
need valid form/multipart framing, or `RawHTTPToMap` needs an explicit product
decision to retain raw body fields when form parsing fails. The verifier does not
silently relax production parser behavior.

Three cold-snapshot runs produced identical totals after adding the deterministic
RuleID tie-break. Runtime hotness can still change which overlapping equal-
priority rule is selected, so full-snapshot RuleID remains diagnostic rather
than a conformance assertion.

## Reproduce

```bash
go run ./tools/fireeye_rule_exp_verify \
  -input ../truth-rule/rule-v0.1.0 \
  -report ../truth-rule/rule-v0.1.0-exp-report.json \
  -force

FIREEYE_RULE_EXP_DIR="$(cd ../truth-rule/rule-v0.1.0 && pwd)" \
  go test ./tools/fireeye_rule_exp_verify -run TestExternalRuleExpressions -v
```
