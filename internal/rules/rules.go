// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package rules is the rule engine: the model, the compiler, the integrity
// hash, the exclusions and the signatures.
//
// A rule set is compiled once, when it is loaded, and the running daemon
// only ever evaluates what was compiled. The vocabulary is closed, so a rule
// cannot express anything the daemon will not do, and the regular
// expressions are Go's, so a rule cannot be written that hangs the daemon.
package rules

import (
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// Phase says when a rule is evaluated.
type Phase string

const (
	// PhaseClientHello is when the client's request arrives.
	PhaseClientHello Phase = "client_hello"
	// PhaseServerHello is when the server's answer arrives.
	PhaseServerHello Phase = "server_hello"
	// PhaseFlow is when the flow is finished, with everything known about it.
	PhaseFlow Phase = "flow"
)

// Phases returns the phases, in the order they happen.
func Phases() []Phase {
	return []Phase{PhaseClientHello, PhaseServerHello, PhaseFlow}
}

// ParsePhase turns an operator's word into a phase.
func ParsePhase(s string) (Phase, error) {
	switch Phase(strings.ToLower(strings.TrimSpace(s))) {
	case PhaseClientHello:
		return PhaseClientHello, nil
	case PhaseServerHello:
		return PhaseServerHello, nil
	case PhaseFlow:
		return PhaseFlow, nil
	default:
		return "", fmt.Errorf("unknown phase %q: expected client_hello, server_hello or flow", s)
	}
}

// Severity says how bad a match is.
type Severity string

const (
	// SeverityInfo records the match and nothing more.
	SeverityInfo Severity = "info"
	// SeverityLow is a small finding.
	SeverityLow Severity = "low"
	// SeverityMedium is a finding worth looking at.
	SeverityMedium Severity = "medium"
	// SeverityHigh is a finding that matters.
	SeverityHigh Severity = "high"
	// SeverityCritical is a finding that must be acted on.
	SeverityCritical Severity = "critical"
)

// Severities returns the severities, from least to most serious.
func Severities() []Severity {
	return []Severity{SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}
}

// ParseSeverity turns an operator's word into a severity.
func ParseSeverity(s string) (Severity, error) {
	switch Severity(strings.ToLower(strings.TrimSpace(s))) {
	case SeverityInfo:
		return SeverityInfo, nil
	case SeverityLow:
		return SeverityLow, nil
	case SeverityMedium:
		return SeverityMedium, nil
	case SeverityHigh:
		return SeverityHigh, nil
	case SeverityCritical:
		return SeverityCritical, nil
	default:
		return "", fmt.Errorf("unknown severity %q: expected info, low, medium, high or critical", s)
	}
}

// Action is what a match does.
type Action string

const (
	// ActionScore adds the rule's score to the flow's score.
	ActionScore Action = "score"
	// ActionAudit writes the event to the trail, whatever the zone says.
	ActionAudit Action = "audit"
	// ActionPin pins the endpoint, so that a later classical handshake to it
	// is a downgrade.
	ActionPin Action = "pin"
	// ActionDrop blocks the flow. The mode is taken into account: in audit
	// mode the flow is let through and the event says it would have been
	// blocked.
	ActionDrop Action = "drop"
	// ActionLog writes the rule's message to the trail with the rule's
	// identifier and severity.
	ActionLog Action = "log"
)

// Actions returns the actions.
func Actions() []Action {
	return []Action{ActionScore, ActionAudit, ActionPin, ActionDrop, ActionLog}
}

// ParseAction turns an operator's word into an action.
func ParseAction(s string) (Action, error) {
	switch Action(strings.ToLower(strings.TrimSpace(s))) {
	case ActionScore:
		return ActionScore, nil
	case ActionAudit:
		return ActionAudit, nil
	case ActionPin:
		return ActionPin, nil
	case ActionDrop:
		return ActionDrop, nil
	case ActionLog:
		return ActionLog, nil
	default:
		return "", fmt.Errorf("unknown action %q: expected score, audit, pin, drop or log", s)
	}
}

// Variable names one of the values the product knows about a handshake or a
// flow.
type Variable string

// The variables a rule may look at.
const (
	// VariableSNI is the server name the client asked for.
	VariableSNI Variable = "sni"
	// VariableSNISuffix is the last label of that name.
	VariableSNISuffix Variable = "sni_suffix"
	// VariableClientVersion is the protocol version the client offered.
	VariableClientVersion Variable = "client_version"
	// VariableServerVersion is the protocol version the server chose.
	VariableServerVersion Variable = "server_version"
	// VariableCipherSuite is the cipher suite the server chose.
	VariableCipherSuite Variable = "cipher_suite"
	// VariableClientGroups are the key exchange groups the client listed.
	VariableClientGroups Variable = "client_groups"
	// VariableClientKeyShare are the groups the client sent a key share for.
	VariableClientKeyShare Variable = "client_key_share"
	// VariableServerGroup is the key exchange group the server chose.
	VariableServerGroup Variable = "server_group"
	// VariableSignatureAlgorithms are the signature algorithms the client
	// offered.
	VariableSignatureAlgorithms Variable = "signature_algorithms"
	// VariableALPN are the protocol names the client offered.
	VariableALPN Variable = "alpn"
	// VariableLegacyVersion is the version in the client hello's record
	// layer.
	VariableLegacyVersion Variable = "legacy_version"
	// VariableRemoteAddress is the server's address.
	VariableRemoteAddress Variable = "remote_address"
	// VariableRemotePort is the server's port.
	VariableRemotePort Variable = "remote_port"
	// VariableLocalAddress is the local address.
	VariableLocalAddress Variable = "local_address"
	// VariableLocalPort is the local port.
	VariableLocalPort Variable = "local_port"
	// VariableProcess is the local program that opened the connection.
	VariableProcess Variable = "process"
	// VariableUnit is the service or container the connection belongs to.
	VariableUnit Variable = "unit"
	// VariableZone is the zone the flow falls in.
	VariableZone Variable = "zone"
	// VariableMode is the mode the daemon is running in.
	VariableMode Variable = "mode"
	// VariablePosture is the classification of the flow so far.
	VariablePosture Variable = "posture"
)

// Variables returns the variables, in the order the specification lists them.
func Variables() []Variable {
	return []Variable{
		VariableSNI,
		VariableSNISuffix,
		VariableClientVersion,
		VariableServerVersion,
		VariableCipherSuite,
		VariableClientGroups,
		VariableClientKeyShare,
		VariableServerGroup,
		VariableSignatureAlgorithms,
		VariableALPN,
		VariableLegacyVersion,
		VariableRemoteAddress,
		VariableRemotePort,
		VariableLocalAddress,
		VariableLocalPort,
		VariableProcess,
		VariableUnit,
		VariableZone,
		VariableMode,
		VariablePosture,
	}
}

// ParseVariable turns an operator's word into a variable.
func ParseVariable(s string) (Variable, error) {
	v := Variable(strings.ToLower(strings.TrimSpace(s)))
	for _, known := range Variables() {
		if known == v {
			return v, nil
		}
	}
	return "", fmt.Errorf("unknown variable %q", s)
}

// Operator is the comparison a rule makes.
type Operator string

// The operators. Every one of them may be negated.
const (
	// OpEquals is the value is the operand.
	OpEquals Operator = "equals"
	// OpContains is the value contains the operand.
	OpContains Operator = "contains"
	// OpBeginsWith is the value starts with the operand.
	OpBeginsWith Operator = "begins_with"
	// OpEndsWith is the value ends with the operand.
	OpEndsWith Operator = "ends_with"
	// OpMatches is the value matches the operand as a glob.
	OpMatches Operator = "matches"
	// OpMatchesRegex is the value matches the operand as a regular
	// expression.
	OpMatchesRegex Operator = "matches_regex"
	// OpInSet is the value is one of the operand's entries.
	OpInSet Operator = "in_set"
	// OpInRange is the value is between the operand's two ends.
	OpInRange Operator = "in_range"
	// OpAtLeast is the value is at least the operand.
	OpAtLeast Operator = "at_least"
	// OpAtMost is the value is at most the operand.
	OpAtMost Operator = "at_most"
	// OpAddressIn is the value is in the operand's address range.
	OpAddressIn Operator = "address_in"
	// OpHasGroup is the value's group list contains the operand.
	OpHasGroup Operator = "has_group"
	// OpIsPostQuantum is the value's group is a hybrid or pure
	// post-quantum group.
	OpIsPostQuantum Operator = "is_post_quantum"
	// OpIsClassical is the value's group is a classical group.
	OpIsClassical Operator = "is_classical"
	// OpIsWeak is the value's cipher suite or version is one that should not
	// be used.
	OpIsWeak Operator = "is_weak"
)

// Operators returns the operators, in the order the specification lists
// them.
func Operators() []Operator {
	return []Operator{
		OpEquals,
		OpContains,
		OpBeginsWith,
		OpEndsWith,
		OpMatches,
		OpMatchesRegex,
		OpInSet,
		OpInRange,
		OpAtLeast,
		OpAtMost,
		OpAddressIn,
		OpHasGroup,
		OpIsPostQuantum,
		OpIsClassical,
		OpIsWeak,
	}
}

// Transform changes a value before it is compared.
type Transform string

// The transformations.
const (
	// TransformLowercase is the value in lower case.
	TransformLowercase Transform = "lowercase"
	// TransformUppercase is the value in upper case.
	TransformUppercase Transform = "uppercase"
	// TransformTrim is the value without its leading and trailing space.
	TransformTrim Transform = "trim"
	// TransformStripPort is a server name without its port.
	TransformStripPort Transform = "strip_port"
	// TransformFirstLabel is the first label of a server name.
	TransformFirstLabel Transform = "first_label"
	// TransformLastLabel is the last label of a server name.
	TransformLastLabel Transform = "last_label"
	// TransformStripDot is a server name without its trailing dot.
	TransformStripDot Transform = "strip_dot"
	// TransformNone cancels every transformation before it.
	TransformNone Transform = "none"
)

// Transforms returns the transformations.
func Transforms() []Transform {
	return []Transform{
		TransformLowercase,
		TransformUppercase,
		TransformTrim,
		TransformStripPort,
		TransformFirstLabel,
		TransformLastLabel,
		TransformStripDot,
		TransformNone,
	}
}

// ParseTransform turns an operator's word into a transformation.
func ParseTransform(s string) (Transform, error) {
	t := Transform(strings.ToLower(strings.TrimSpace(s)))
	for _, known := range Transforms() {
		if known == t {
			return t, nil
		}
	}
	return "", fmt.Errorf("unknown transformation %q", s)
}

// Condition is one comparison a rule makes.
type Condition struct {
	// Variable is what the condition looks at.
	Variable Variable
	// Operator is how it compares.
	Operator Operator
	// Negated turns the comparison around.
	Negated bool
	// Text is the operand of the operators that take one word.
	Text string
	// Set is the operand of the operators that take a list of words.
	Set []string
	// Numbers is the operand of the operators that compare numbers: one
	// value for a threshold, two for a range.
	Numbers []int
	// Ranges is the operand of the address operator.
	Ranges []netip.Prefix
	// Transforms are applied to the value before it is compared, in the
	// order they are written.
	Transforms []Transform

	// regex is the compiled regular expression of a matches_regex condition.
	regex *regexp.Regexp
	// glob is the pattern of a matches condition.
	glob string
}

// Group is a set of conditions that must all hold.
type Group struct {
	// Conditions are the comparisons, all of which must hold.
	Conditions []Condition
}

// Rule is one rule.
type Rule struct {
	// Id is the rule's number. It says where the rule came from.
	Id int
	// Phase says when the rule is evaluated.
	Phase Phase
	// Description is what the rule is for, in one line.
	Description string
	// Severity says how bad a match is.
	Severity Severity
	// Tags are the categories the rule belongs to.
	Tags []string
	// Score is how much a match adds to the flow's score.
	Score int
	// Match is what the rule looks at. The groups are alternatives: a rule
	// matches when any one of its groups holds.
	Match []Group
	// Action is what a match does.
	Action Action
	// Message is what the action says.
	Message string
}

// Flow is what a rule set is evaluated against: the values the product knows
// about a connection, and the posture of the flow.
type Flow struct {
	SNI                 string
	SNISuffix           string
	ClientVersion       string
	ServerVersion       string
	LegacyVersion       string
	CipherSuite         string
	ClientGroups        []string
	ClientKeyShare      []string
	ServerGroup         string
	SignatureAlgorithms []string
	ALPN                []string
	RemoteAddress       string
	RemotePort          int
	LocalAddress        string
	LocalPort           int
	Process             string
	Unit                string
	Zone                string
	Mode                string
	Posture             string
}

// The postures the product classifies a flow with.
const (
	// PostureUnknown means the handshake could not be classified.
	PostureUnknown = "UNKNOWN"
	// PosturePQCNegotiated means both peers settled on a post-quantum key
	// exchange.
	PosturePQCNegotiated = "PQC_NEGOTIATED"
	// PosturePQCOffered means the client offered a post-quantum group and the
	// server has not answered yet.
	PosturePQCOffered = "PQC_OFFERED"
	// PosturePQCOfferedServerClassical means the client offered a
	// post-quantum group and the server chose a classical one.
	PosturePQCOfferedServerClassical = "PQC_OFFERED_SERVER_CLASSICAL"
	// PostureClientClassicalOnly means the client offered no post-quantum
	// group at all.
	PostureClientClassicalOnly = "CLIENT_CLASSICAL_ONLY"
	// PostureLegacyWeakTLS means the handshake used a version or a cipher
	// suite that should not be used.
	PostureLegacyWeakTLS = "LEGACY_WEAK_TLS"
	// PostureGroupNotOffered means the server named a key exchange group
	// the client never offered.
	PostureGroupNotOffered = "GROUP_NOT_OFFERED"
	// PosturePinnedDowngrade means a pinned endpoint answered classically.
	PosturePinnedDowngrade = "PINNED_DOWNGRADE"
)

// ActionRecord is one action a matched rule asked for.
type ActionRecord struct {
	// RuleId is the rule that asked for the action.
	RuleId int
	// Action is what it asked for.
	Action Action
	// Message is what it said.
	Message string
}

// Result is what a rule set made of a flow.
type Result struct {
	// Score is the total the matching rules added.
	Score int
	// Matched holds the identifiers of the rules that matched, in the order
	// they matched.
	Matched []int
	// Actions holds what each matched rule asked for.
	Actions []ActionRecord
}

// Set is a compiled rule set.
type Set struct {
	// Rules are the compiled rules, in the order they were loaded.
	Rules []*Rule
	// Exclusions are the rules that are turned off.
	Exclusions []Exclusion
	// Source is where the set came from.
	Source string
}

// Rule returns the rule with the given identifier.
func (s *Set) Rule(id int) *Rule {
	for _, r := range s.Rules {
		if r.Id == id {
			return r
		}
	}
	return nil
}

// Excluded reports whether the rule is turned off.
func (s *Set) Excluded(id int) bool {
	for _, e := range s.Exclusions {
		if e.Id == id {
			return true
		}
	}
	return false
}

// Evaluate runs the rules of the phase against a flow.
func (s *Set) Evaluate(flow Flow, phase Phase) Result {
	var out Result
	for _, r := range s.Rules {
		if r.Phase != phase {
			continue
		}
		if s.Excluded(r.Id) {
			continue
		}
		if !r.Matches(flow) {
			continue
		}
		out.Matched = append(out.Matched, r.Id)
		out.Score += r.Score
		if r.Action != "" {
			out.Actions = append(out.Actions, ActionRecord{
				RuleId:  r.Id,
				Action:  r.Action,
				Message: r.Message,
			})
		}
	}
	return out
}

// EvaluateAll runs every rule of the set against a flow, whatever the phase.
func (s *Set) EvaluateAll(flow Flow) Result {
	var out Result
	for _, phase := range Phases() {
		res := s.Evaluate(flow, phase)
		out.Matched = append(out.Matched, res.Matched...)
		out.Actions = append(out.Actions, res.Actions...)
		out.Score += res.Score
	}
	return out
}

// Matches reports whether the rule matches the flow.
//
// A rule that looks at a variable the flow does not know does not match. A
// rule never fails because the daemon could not fill something in.
func (r *Rule) Matches(flow Flow) bool {
	if len(r.Match) == 0 {
		return true
	}
	for _, g := range r.Match {
		if groupMatches(g, flow) {
			return true
		}
	}
	return false
}

// groupMatches reports whether every condition of the group holds.
func groupMatches(g Group, flow Flow) bool {
	for _, c := range g.Conditions {
		if !conditionMatches(c, flow) {
			return false
		}
	}
	return true
}

// conditionMatches evaluates one condition against the flow.
func conditionMatches(c Condition, flow Flow) bool {
	value, ok := flow.value(c.Variable)
	if !ok || value.empty() {
		return false
	}
	value = applyTransforms(value, c.Transforms)
	result := c.compare(value)
	if c.Negated {
		return !result
	}
	return result
}

// applyTransforms runs the transformation pipeline over a value. A "none"
// cancels every transformation before it, so the value goes back to the one
// the flow held.
func applyTransforms(v value, transforms []Transform) value {
	if len(transforms) == 0 {
		return v
	}
	original := v
	for _, t := range transforms {
		if t == TransformNone {
			v = original
			continue
		}
		v = v.transform(t)
	}
	return v
}

// compare applies the operator to the value.
func (c Condition) compare(v value) bool {
	switch c.Operator {
	case OpEquals:
		return v.any(func(s string) bool { return s == c.Text })
	case OpContains:
		if v.isList() {
			return v.any(func(s string) bool { return s == c.Text })
		}
		return v.any(func(s string) bool { return strings.Contains(s, c.Text) })
	case OpBeginsWith:
		return v.any(func(s string) bool { return strings.HasPrefix(s, c.Text) })
	case OpEndsWith:
		return v.any(func(s string) bool { return strings.HasSuffix(s, c.Text) })
	case OpMatches:
		return v.any(func(s string) bool { return matchGlob(c.glob, s) })
	case OpMatchesRegex:
		return v.any(func(s string) bool { return c.regex != nil && c.regex.MatchString(s) })
	case OpInSet:
		return v.any(func(s string) bool { return containsString(c.Set, s) })
	case OpInRange:
		return v.inRange(c.Numbers)
	case OpAtLeast:
		return v.atLeast(c.Numbers)
	case OpAtMost:
		return v.atMost(c.Numbers)
	case OpAddressIn:
		return v.inRanges(c.Ranges)
	case OpHasGroup:
		return v.any(func(s string) bool { return s == c.Text })
	case OpIsPostQuantum:
		return v.any(isPostQuantumGroup)
	case OpIsClassical:
		return v.classical()
	case OpIsWeak:
		return v.weak()
	}
	return false
}

// valueKind says how a variable is read.
type valueKind int

const (
	kindText valueKind = iota
	kindVersion
	kindCipher
	kindGroup
	kindGroupList
	kindList
	kindAddress
	kindNumber
)

// variableKind maps each variable to the way it is read.
var variableKind = map[Variable]valueKind{
	VariableSNI:                 kindText,
	VariableSNISuffix:           kindText,
	VariableClientVersion:       kindVersion,
	VariableServerVersion:       kindVersion,
	VariableLegacyVersion:       kindVersion,
	VariableCipherSuite:         kindCipher,
	VariableClientGroups:        kindGroupList,
	VariableClientKeyShare:      kindGroupList,
	VariableServerGroup:         kindGroup,
	VariableSignatureAlgorithms: kindList,
	VariableALPN:                kindList,
	VariableRemoteAddress:       kindAddress,
	VariableRemotePort:          kindNumber,
	VariableLocalAddress:        kindAddress,
	VariableLocalPort:           kindNumber,
	VariableProcess:             kindText,
	VariableUnit:                kindText,
	VariableZone:                kindText,
	VariableMode:                kindText,
	VariablePosture:             kindText,
}

// value is a variable's value as the flow knows it.
type value struct {
	kind   valueKind
	text   string
	list   []string
	number int
}

// empty reports whether the value is one the flow does not know.
func (v value) empty() bool {
	switch v.kind {
	case kindList, kindGroupList:
		return len(v.list) == 0
	case kindNumber:
		return v.number == 0
	default:
		return v.text == ""
	}
}

// isList reports whether the value holds a list.
func (v value) isList() bool {
	return v.kind == kindList || v.kind == kindGroupList
}

// any reports whether any element of the value satisfies the test.
func (v value) any(test func(string) bool) bool {
	switch v.kind {
	case kindList, kindGroupList:
		for _, s := range v.list {
			if test(s) {
				return true
			}
		}
		return false
	default:
		return test(v.text)
	}
}

// classical reports whether the value is a classical group.
//
// A group is classical when it is not one of the post-quantum groups. A
// list of groups is classical when it holds at least one group and none of
// them is post-quantum, so a list that offers both is neither classical nor
// post-quantum on its own.
func (v value) classical() bool {
	switch v.kind {
	case kindGroupList:
		if len(v.list) == 0 {
			return false
		}
		for _, s := range v.list {
			if isPostQuantumGroup(s) {
				return false
			}
		}
		return true
	case kindGroup:
		return v.text != "" && !isPostQuantumGroup(v.text)
	}
	return false
}

// weak reports whether the value is a cipher suite or a protocol version that
// should not be used.
func (v value) weak() bool {
	switch v.kind {
	case kindCipher:
		return weakCipherSuite(v.text)
	case kindVersion:
		order, ok := versionOrder(v.text)
		return ok && order < versionOrderTLS12
	}
	return false
}

// inRange reports whether the value is between the two ends.
func (v value) inRange(bounds []int) bool {
	if len(bounds) != 2 {
		return false
	}
	switch v.kind {
	case kindNumber:
		return v.number >= bounds[0] && v.number <= bounds[1]
	case kindVersion:
		order, ok := versionOrder(v.text)
		return ok && order >= bounds[0] && order <= bounds[1]
	}
	return false
}

// atLeast reports whether the value is at least the bound.
func (v value) atLeast(bounds []int) bool {
	if len(bounds) != 1 {
		return false
	}
	switch v.kind {
	case kindNumber:
		return v.number >= bounds[0]
	case kindVersion:
		order, ok := versionOrder(v.text)
		return ok && order >= bounds[0]
	}
	return false
}

// atMost reports whether the value is at most the bound.
func (v value) atMost(bounds []int) bool {
	if len(bounds) != 1 {
		return false
	}
	switch v.kind {
	case kindNumber:
		return v.number <= bounds[0]
	case kindVersion:
		order, ok := versionOrder(v.text)
		return ok && order <= bounds[0]
	}
	return false
}

// inRanges reports whether the value is in one of the address ranges.
func (v value) inRanges(ranges []netip.Prefix) bool {
	if v.kind != kindAddress {
		return false
	}
	addr, err := netip.ParseAddr(v.text)
	if err != nil {
		return false
	}
	for _, p := range ranges {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// transform applies one transformation to the value.
func (v value) transform(t Transform) value {
	switch v.kind {
	case kindList, kindGroupList:
		out := make([]string, len(v.list))
		for i, s := range v.list {
			out[i] = transformString(t, s)
		}
		return value{kind: v.kind, list: out}
	default:
		return value{kind: v.kind, text: transformString(t, v.text), number: v.number}
	}
}

// transformString applies one transformation to one string.
func transformString(t Transform, s string) string {
	switch t {
	case TransformLowercase:
		return strings.ToLower(s)
	case TransformUppercase:
		return strings.ToUpper(s)
	case TransformTrim:
		return strings.TrimSpace(s)
	case TransformStripPort:
		return stripPort(s)
	case TransformFirstLabel:
		if i := strings.Index(s, "."); i >= 0 {
			return s[:i]
		}
		return s
	case TransformLastLabel:
		if i := strings.LastIndex(s, "."); i >= 0 && i+1 < len(s) {
			return s[i+1:]
		}
		return s
	case TransformStripDot:
		return strings.TrimSuffix(s, ".")
	}
	return s
}

// stripPort removes a trailing port from a server name.
func stripPort(s string) string {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s
	}
	// The port is the digits after the last colon. A server name may carry one
	// as well as an address, so the digits are what counts.
	port := s[i+1:]
	if port == "" {
		return s
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return s
		}
	}
	return s[:i]
}

// value reads a variable out of the flow.
func (f Flow) value(v Variable) (value, bool) {
	kind, ok := variableKind[v]
	if !ok {
		return value{}, false
	}
	switch v {
	case VariableSNI:
		return value{kind: kind, text: f.SNI}, true
	case VariableSNISuffix:
		return value{kind: kind, text: f.SNISuffix}, true
	case VariableClientVersion:
		return value{kind: kind, text: f.ClientVersion}, true
	case VariableServerVersion:
		return value{kind: kind, text: f.ServerVersion}, true
	case VariableLegacyVersion:
		return value{kind: kind, text: f.LegacyVersion}, true
	case VariableCipherSuite:
		return value{kind: kind, text: f.CipherSuite}, true
	case VariableClientGroups:
		return value{kind: kind, list: f.ClientGroups}, true
	case VariableClientKeyShare:
		return value{kind: kind, list: f.ClientKeyShare}, true
	case VariableServerGroup:
		return value{kind: kind, text: f.ServerGroup}, true
	case VariableSignatureAlgorithms:
		return value{kind: kind, list: f.SignatureAlgorithms}, true
	case VariableALPN:
		return value{kind: kind, list: f.ALPN}, true
	case VariableRemoteAddress:
		return value{kind: kind, text: f.RemoteAddress}, true
	case VariableRemotePort:
		return value{kind: kind, number: f.RemotePort}, true
	case VariableLocalAddress:
		return value{kind: kind, text: f.LocalAddress}, true
	case VariableLocalPort:
		return value{kind: kind, number: f.LocalPort}, true
	case VariableProcess:
		return value{kind: kind, text: f.Process}, true
	case VariableUnit:
		return value{kind: kind, text: f.Unit}, true
	case VariableZone:
		return value{kind: kind, text: f.Zone}, true
	case VariableMode:
		return value{kind: kind, text: f.Mode}, true
	case VariablePosture:
		return value{kind: kind, text: f.Posture}, true
	}
	return value{}, false
}

// containsString reports whether the list holds the word.
func containsString(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// matchGlob matches a value against a glob, where * is any run of
// characters.
func matchGlob(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	// path.Match stops a * at a slash, and a program path is full of them.
	flat := func(s string) string { return strings.ReplaceAll(s, "/", "\x1f") }
	ok, err := path.Match(flat(pattern), flat(value))
	return err == nil && ok
}

// postQuantumGroups are the hybrid and pure post-quantum key exchange groups
// the product knows.
var postQuantumGroups = map[string]bool{
	"X25519MLKEM768":        true,
	"SecP256r1MLKEM768":     true,
	"X25519Kyber768Draft00": true,
	"ML-KEM-512":            true,
	"ML-KEM-768":            true,
	"ML-KEM-1024":           true,
}

// isPostQuantumGroup reports whether the group is a hybrid or pure
// post-quantum group.
func isPostQuantumGroup(name string) bool {
	return postQuantumGroups[name]
}

// weakCipherSuiteIDs are the cipher suites that must never be used: RC4, 3DES,
// DES, the null cipher and the export ciphers.

// weakCipherSuites holds the names of the cipher suites that must never be
// used, in the form the daemon reports them.
var weakCipherSuites = func() map[string]bool {
	out := map[string]bool{}
	for id := 0; id <= 0xFFFF; id++ {
		if tlsinspect.IsWeakCipher(uint16(id)) {
			out[tlsinspect.CipherSuiteName(uint16(id))] = true
		}
	}
	return out
}()

// weakCipherSuite reports whether the cipher suite should not be used.
func weakCipherSuite(name string) bool {
	return weakCipherSuites[name]
}

// The orders of the protocol versions, from oldest to newest.
const (
	versionOrderSSL30 = 0
	versionOrderTLS10 = 1
	versionOrderTLS11 = 2
	versionOrderTLS12 = 3
	versionOrderTLS13 = 4
)

// versionOrder returns the order of a protocol version name, such as
// "TLS1.3".
func versionOrder(name string) (int, bool) {
	normalised := strings.ToUpper(strings.TrimSpace(name))
	normalised = strings.TrimPrefix(normalised, "TLS")
	normalised = strings.TrimPrefix(normalised, "V")
	normalised = strings.TrimPrefix(normalised, " ")
	switch normalised {
	case "SSL3.0", "0X0300":
		return versionOrderSSL30, true
	case "1.0":
		return versionOrderTLS10, true
	case "1.1":
		return versionOrderTLS11, true
	case "1.2":
		return versionOrderTLS12, true
	case "1.3":
		return versionOrderTLS13, true
	}
	return 0, false
}

// parseDate reads a date from a rules, keys or exclusions file: either a
// full RFC 3339 time, or a calendar date, which lasts to the end of that day
// in UTC.
func parseDate(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if day, err := time.Parse(time.DateOnly, s); err == nil {
		return day.Add(24*time.Hour - time.Second), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is neither a date such as 2028-01-31 nor an RFC 3339 time", s)
	}
	return t.UTC(), nil
}

// sortedTags returns the tags in the order the canonical form uses.
func sortedTags(tags []string) []string {
	out := append([]string{}, tags...)
	sort.Strings(out)
	return out
}
