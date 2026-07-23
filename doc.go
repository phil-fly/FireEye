// Package fireeye provides a detection-only rule engine for matching arbitrary
// string-valued event fields.
//
// Callers own all behavior after detection, including alerting, blocking,
// routing, and response generation. The root package owns rule preparation,
// indexing, matching, and the RuleProvider contract. Filesystem, HTTP, and
// watcher adapters live in rulefile, httpfields, and rulewatch respectively.
package fireeye
