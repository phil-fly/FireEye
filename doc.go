// Package fireeye provides a detection-only rule engine for matching arbitrary
// string-valued event fields.
//
// Callers own all behavior after detection, including alerting, blocking,
// routing, and response generation. Rules can be supplied in memory, loaded
// from a directory, or provided through the RuleProvider interface.
package fireeye
