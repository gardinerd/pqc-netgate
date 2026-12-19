// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package rules

import (
	"fmt"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
)

// The identifier ranges. The numbers say where a rule came from.
const (
	// ProductRuleMin is the first identifier the product's own rules use.
	ProductRuleMin = 100000
	// ProductRuleMax is the last identifier the product's own rules use.
	ProductRuleMax = 199999
	// OperatorRuleMin is the first identifier the operator's rules use.
	OperatorRuleMin = 200000
	// OperatorRuleMax is the last identifier the operator's rules use.
	OperatorRuleMax = 299999
	// EnforcementRuleMin is the first identifier the enforcement rules use.
	EnforcementRuleMin = 900000
	// EnforcementRuleMax is the last identifier the enforcement rules use.
	EnforcementRuleMax = 999999
)

// Scope says which identifiers a source may use.
type Scope int

const (
	// ScopeAuto accepts any of the three ranges. It is what a file of
	// unknown provenance is compiled with.
	ScopeAuto Scope = iota
	// ScopeProduct accepts the product's own rules and the enforcement
	// rules.
	ScopeProduct
	// ScopeOperator accepts the operator's own rules, and refuses any
	// identifier the product uses.
	ScopeOperator
)

// String returns the name of the scope.
func (s Scope) String() string {
	switch s {
	case ScopeProduct:
		return "product"
	case ScopeOperator:
		return "operator"
	default:
		return "any"
	}
}

// Errors holds every problem found in a rule source, so that an operator
// sees all of them at once.
type Errors struct {
	// Problems are the messages, one per line.
	Problems []string
}

// Error returns the problems, one per line.
func (e *Errors) Error() string {
	return strings.Join(e.Problems, "\n")
}

// Err returns an error carrying the problems, or nil when there are none.
func (e *Errors) Err() error {
	if e == nil || len(e.Problems) == 0 {
		return nil
	}
	return e
}

// problem adds a message to the error list.
func (e *Errors) problem(format string, args ...any) {
	e.Problems = append(e.Problems, fmt.Sprintf(format, args...))
}

// ruleFile is one rule as it appears in a file.
type ruleFile struct {
	ID          int         `toml:"id"`
	Phase       string      `toml:"phase"`
	Description string      `toml:"description"`
	Severity    string      `toml:"severity"`
	Tags        []string    `toml:"tags"`
	Score       int         `toml:"score"`
	Match       any         `toml:"match"`
	Action      *actionFile `toml:"action"`
}

// actionFile is the action of a rule as it appears in a file.
type actionFile struct {
	Action  string `toml:"action"`
	Message string `toml:"message"`
}

// sourceFile is a rule file as it appears on disk.
//
// A rule file holds rules. The
// exclusions that turn rules off live in their own file.
type sourceFile struct {
	Rules []ruleFile `toml:"rules"`
	// Lists is read only so that a file which still has them gets an
	// explanation.
	Lists []map[string]any `toml:"lists"`
}

// operatorName is a spelling of an operator and what it means.
type operatorName struct {
	// Operator is the comparison.
	Operator Operator
	// Negated turns the comparison around.
	Negated bool
}

// operatorNames is the closed vocabulary of operator spellings.
//
// The list is the specification's own: each operator, the negated spellings
// it gives, and the negated form of every operator, which the specification
// allows with a "not_" prefix. The negated field in a condition says the
// same thing as a negated spelling.
var operatorNames = buildOperatorNames()

// buildOperatorNames builds the vocabulary of operator spellings.
func buildOperatorNames() map[string]operatorName {
	names := map[string]operatorName{
		"address_not_in": {OpAddressIn, true},
		"lacks_group":    {OpHasGroup, true},
	}
	for _, operator := range Operators() {
		names[string(operator)] = operatorName{Operator: operator, Negated: false}
		names["not_"+string(operator)] = operatorName{Operator: operator, Negated: true}
	}
	return names
}

// Compile compiles a rule source and returns the rule set it holds.
//
// Every problem is reported, not just the first, and each message names the
// file, the rule and the reason.
func Compile(data []byte, source string, scope Scope) (*Set, error) {
	var file sourceFile
	dec := toml.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		// The strict decoder says that a field is unknown but not which one.
		// An operator who has misspelled a field needs to be told which, so
		// the fields are looked at here and named.
		if unknown := unknownFields(data, source); len(unknown) > 0 {
			return nil, fmt.Errorf("%s: %s", source, unknown)
		}
		return nil, fmt.Errorf("%s: %w", source, err)
	}

	problems := &Errors{}
	set := &Set{Source: source}
	ruleIDs := map[int]bool{}

	for _, rf := range file.Rules {
		rule, err := compileRule(rf, source, scope, ruleIDs)
		if err != nil {
			appendProblems(problems, err)
			continue
		}
		set.Rules = append(set.Rules, rule)
	}

	if len(file.Lists) > 0 {
		problems.problem("%s: rule lists are not supported: set min_tls in the policy file for a minimum protocol version, and remove the [[lists]] tables", source)
	}

	if err := problems.Err(); err != nil {
		return nil, err
	}
	return set, nil
}

// CompileFile compiles a rule file from disk.
func CompileFile(path string, scope Scope) (*Set, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Compile(data, path, scope)
}

// appendProblems adds the problems of an error to the list.
func appendProblems(problems *Errors, err error) {
	if err == nil {
		return
	}
	var list *Errors
	if asErrors(err, &list) {
		problems.Problems = append(problems.Problems, list.Problems...)
		return
	}
	problems.problem("%s", err.Error())
}

// unknownFields names the fields in a rule file that the file format does
// not have.
func unknownFields(data []byte, source string) string {
	var raw map[string]any
	if err := toml.Unmarshal(data, &raw); err != nil {
		return ""
	}
	known := map[string]bool{
		"rules": true,
		"lists": true,
	}
	for name := range raw {
		if !known[name] {
			return fmt.Sprintf("the file has a field %q that the format does not have", name)
		}
	}
	ruleFields := map[string]bool{
		"id": true, "phase": true, "description": true, "severity": true,
		"tags": true, "score": true, "match": true, "action": true,
	}
	entries, ok := raw["rules"].([]any)
	if !ok {
		return ""
	}
	for _, entry := range entries {
		rule, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		for name := range rule {
			if !ruleFields[name] {
				return fmt.Sprintf("a rule has a field %q that the format does not have", name)
			}
		}
	}
	return ""
}

// compileRule compiles one rule.
func compileRule(rf ruleFile, source string, scope Scope, seen map[int]bool) (*Rule, error) {
	problems := &Errors{}

	if rf.ID <= 0 {
		problems.problem("%s: rule %d: the identifier must be a positive number", source, rf.ID)
	}
	if seen[rf.ID] {
		problems.problem("%s: rule %d: the identifier is used more than once", source, rf.ID)
	}
	seen[rf.ID] = true
	if err := checkIdentifier(rf.ID, source, rf.ID, scope); err != nil {
		problems.problem("%s", err.Error())
	}

	phase, err := ParsePhase(rf.Phase)
	if err != nil {
		problems.problem("%s: rule %d: %s", source, rf.ID, err.Error())
	}
	severity, err := ParseSeverity(rf.Severity)
	if err != nil {
		problems.problem("%s: rule %d: %s", source, rf.ID, err.Error())
	}

	action := Action("")
	message := ""
	if rf.Action != nil {
		parsed, err := ParseAction(rf.Action.Action)
		if err != nil {
			problems.problem("%s: rule %d: %s", source, rf.ID, err.Error())
		}
		action = parsed
		message = rf.Action.Message
	}
	if rf.Score == 0 && action == "" {
		problems.problem("%s: rule %d: the rule has neither a score nor an action", source, rf.ID)
	}

	groups, err := compileMatch(rf.Match, source, rf.ID)
	if err != nil {
		appendProblems(problems, err)
	}

	if err := problems.Err(); err != nil {
		return nil, err
	}
	return &Rule{
		Id:          rf.ID,
		Phase:       phase,
		Description: rf.Description,
		Severity:    severity,
		Tags:        rf.Tags,
		Score:       rf.Score,
		Match:       groups,
		Action:      action,
		Message:     message,
	}, nil
}

// checkIdentifier refuses an identifier the source may not use.
func checkIdentifier(id int, source string, ruleID int, scope Scope) error {
	switch scope {
	case ScopeProduct:
		if id >= ProductRuleMin && id <= ProductRuleMax {
			return nil
		}
		if id >= EnforcementRuleMin && id <= EnforcementRuleMax {
			return nil
		}
		return fmt.Errorf("%s: rule %d: the identifier is outside the range the product's rules use (%d to %d, and %d to %d for the enforcement rules)",
			source, ruleID, ProductRuleMin, ProductRuleMax, EnforcementRuleMin, EnforcementRuleMax)
	case ScopeOperator:
		if id >= OperatorRuleMin && id <= OperatorRuleMax {
			return nil
		}
		if id >= ProductRuleMin && id <= ProductRuleMax {
			return fmt.Errorf("%s: rule %d: the identifier is in the product's own range and may not be used by the operator's rules",
				source, ruleID)
		}
		return fmt.Errorf("%s: rule %d: the identifier is outside the range the operator's rules use (%d to %d)",
			source, ruleID, OperatorRuleMin, OperatorRuleMax)
	default:
		if id >= ProductRuleMin && id <= ProductRuleMax {
			return nil
		}
		if id >= OperatorRuleMin && id <= OperatorRuleMax {
			return nil
		}
		if id >= EnforcementRuleMin && id <= EnforcementRuleMax {
			return nil
		}
		return fmt.Errorf("%s: rule %d: the identifier is outside every range (%d to %d, %d to %d, and %d to %d)",
			source, ruleID, ProductRuleMin, ProductRuleMax, OperatorRuleMin, OperatorRuleMax, EnforcementRuleMin, EnforcementRuleMax)
	}
}

// compileMatch compiles the match section of a rule.
//
// The match section is a table of variables, or a list of such tables. A
// table is one group of conditions that must all hold; a list of tables is
// a set of alternatives, and the rule matches when any one of them holds.
func compileMatch(raw any, source string, ruleID int) ([]Group, error) {
	problems := &Errors{}
	if raw == nil {
		problems.problem("%s: rule %d: the rule has no conditions", source, ruleID)
		return nil, problems
	}

	var tables []map[string]any
	switch v := raw.(type) {
	case map[string]any:
		tables = []map[string]any{v}
	case []any:
		for _, item := range v {
			table, ok := item.(map[string]any)
			if !ok {
				problems.problem("%s: rule %d: a match group must be a table of variables", source, ruleID)
				continue
			}
			tables = append(tables, table)
		}
	default:
		problems.problem("%s: rule %d: the match section must be a table of variables or a list of them", source, ruleID)
		return nil, problems
	}

	if len(tables) == 0 {
		problems.problem("%s: rule %d: the rule has no conditions", source, ruleID)
		return nil, problems
	}

	groups := make([]Group, 0, len(tables))
	for _, table := range tables {
		names := make([]string, 0, len(table))
		for name := range table {
			names = append(names, name)
		}
		sort.Strings(names)

		group := Group{}
		for _, name := range names {
			conditions, err := compileCondition(name, table[name], source, ruleID)
			if err != nil {
				appendProblems(problems, err)
				continue
			}
			group.Conditions = append(group.Conditions, conditions...)
		}
		if len(group.Conditions) == 0 {
			continue
		}
		groups = append(groups, group)
	}
	if len(groups) == 0 {
		if err := problems.Err(); err != nil {
			return nil, err
		}
		problems.problem("%s: rule %d: the rule has no conditions", source, ruleID)
		return nil, problems
	}
	if err := problems.Err(); err != nil {
		return nil, err
	}
	return groups, nil
}

// compileCondition compiles the conditions a variable carries.
func compileCondition(name string, raw any, source string, ruleID int) ([]Condition, error) {
	problems := &Errors{}

	variable, err := ParseVariable(name)
	if err != nil {
		problems.problem("%s: rule %d: %s", source, ruleID, err.Error())
		return nil, problems
	}

	if variable == VariableSignatureAlgorithms {
		problems.problem("%s: rule %d: a rule cannot look at %q: the signature algorithms a client offers are not recorded", source, ruleID, name)
		return nil, problems
	}

	table, ok := raw.(map[string]any)
	if !ok {
		problems.problem("%s: rule %d: the condition on %q must be a table of operators", source, ruleID, name)
		return nil, problems
	}

	negated := false
	transforms := []Transform{}
	var spellings []string
	for key := range table {
		switch key {
		case "negated":
			value, ok := table[key].(bool)
			if !ok {
				problems.problem("%s: rule %d: the negated field on %q must be true or false", source, ruleID, name)
				continue
			}
			negated = value
		case "transforms":
			list, err := asStringList(table[key])
			if err != nil {
				problems.problem("%s: rule %d: the transformations on %q must be a list of names", source, ruleID, name)
				continue
			}
			for _, item := range list {
				transform, err := ParseTransform(item)
				if err != nil {
					problems.problem("%s: rule %d: %s", source, ruleID, err.Error())
					continue
				}
				transforms = append(transforms, transform)
			}
		default:
			spellings = append(spellings, key)
		}
	}
	sort.Strings(spellings)

	if len(spellings) == 0 {
		problems.problem("%s: rule %d: the condition on %q names no operator", source, ruleID, name)
		return nil, problems
	}

	conditions := make([]Condition, 0, len(spellings))
	for _, spelling := range spellings {
		known, ok := operatorNames[spelling]
		if !ok {
			problems.problem("%s: rule %d: unknown operator %q", source, ruleID, spelling)
			continue
		}
		// The negated field and a negated spelling mean the same thing, so
		// using both negates the condition once and cancels out.
		known.Negated = known.Negated != negated
		condition, err := buildCondition(variable, known, table[spelling], transforms, source, ruleID)
		if err != nil {
			problems.problem("%s", err.Error())
			continue
		}
		conditions = append(conditions, condition)
	}
	if err := problems.Err(); err != nil {
		return nil, err
	}
	return conditions, nil
}

// buildCondition turns an operand into a condition.
func buildCondition(variable Variable, known operatorName, operand any, transforms []Transform, source string, ruleID int) (Condition, error) {
	condition := Condition{
		Variable:   variable,
		Operator:   known.Operator,
		Negated:    known.Negated,
		Transforms: transforms,
	}
	kind := variableKind[variable]

	switch known.Operator {
	case OpEquals, OpContains, OpBeginsWith, OpEndsWith, OpMatches, OpMatchesRegex, OpHasGroup:
		text, ok := operand.(string)
		if !ok {
			return condition, fmt.Errorf("%s: rule %d: the operator %q on %q needs a word",
				source, ruleID, known.Operator, variable)
		}
		condition.Text = text
		switch known.Operator {
		case OpMatches:
			if _, err := path.Match(text, ""); err != nil {
				return condition, fmt.Errorf("%s: rule %d: the pattern %q on %q is not a valid glob",
					source, ruleID, text, variable)
			}
			condition.glob = text
		case OpMatchesRegex:
			re, err := regexp.Compile(text)
			if err != nil {
				return condition, fmt.Errorf("%s: rule %d: the regular expression %q on %q does not compile: %s",
					source, ruleID, text, variable, err.Error())
			}
			condition.regex = re
		}
	case OpInSet:
		list, err := asStringList(operand)
		if err != nil {
			return condition, fmt.Errorf("%s: rule %d: the operator %q on %q needs a list of words",
				source, ruleID, known.Operator, variable)
		}
		condition.Set = list
	case OpAtLeast, OpAtMost:
		switch kind {
		case kindNumber:
			number, ok := asInt(operand)
			if !ok {
				return condition, fmt.Errorf("%s: rule %d: the operator %q on %q needs a number",
					source, ruleID, known.Operator, variable)
			}
			condition.Numbers = []int{number}
		case kindVersion:
			order, ok := versionOrder(asString(operand))
			if !ok {
				return condition, fmt.Errorf("%s: rule %d: the operator %q on %q needs a version such as %q",
					source, ruleID, known.Operator, variable, "TLS1.3")
			}
			condition.Numbers = []int{order}
		default:
			return condition, fmt.Errorf("%s: rule %d: the operator %q does not apply to %q",
				source, ruleID, known.Operator, variable)
		}
	case OpInRange:
		switch kind {
		case kindNumber:
			list, err := asIntList(operand)
			if err != nil || len(list) != 2 {
				return condition, fmt.Errorf("%s: rule %d: the operator %q on %q needs two numbers",
					source, ruleID, known.Operator, variable)
			}
			condition.Numbers = list
		case kindVersion:
			words, err := asStringList(operand)
			if err != nil || len(words) != 2 {
				return condition, fmt.Errorf("%s: rule %d: the operator %q on %q needs two versions",
					source, ruleID, known.Operator, variable)
			}
			low, ok1 := versionOrder(words[0])
			high, ok2 := versionOrder(words[1])
			if !ok1 || !ok2 {
				return condition, fmt.Errorf("%s: rule %d: the operator %q on %q needs two versions such as %q",
					source, ruleID, known.Operator, variable, "TLS1.3")
			}
			condition.Numbers = []int{low, high}
		default:
			return condition, fmt.Errorf("%s: rule %d: the operator %q does not apply to %q",
				source, ruleID, known.Operator, variable)
		}
	case OpAddressIn:
		words, err := asStringList(operand)
		if err != nil {
			text, ok := operand.(string)
			if !ok {
				return condition, fmt.Errorf("%s: rule %d: the operator %q on %q needs an address range",
					source, ruleID, known.Operator, variable)
			}
			words = []string{text}
		}
		for _, word := range words {
			prefix, err := netip.ParsePrefix(word)
			if err != nil {
				return condition, fmt.Errorf("%s: rule %d: the address range %q on %q is not valid: %s",
					source, ruleID, word, variable, err.Error())
			}
			condition.Ranges = append(condition.Ranges, prefix.Masked())
		}
	case OpIsPostQuantum, OpIsClassical, OpIsWeak:
		if operand != nil {
			if flag, ok := operand.(bool); !ok || !flag {
				return condition, fmt.Errorf("%s: rule %d: the operator %q on %q takes no operand",
					source, ruleID, known.Operator, variable)
			}
		}
		switch known.Operator {
		case OpIsPostQuantum, OpIsClassical:
			if kind != kindGroup && kind != kindGroupList {
				return condition, fmt.Errorf("%s: rule %d: the operator %q does not apply to %q",
					source, ruleID, known.Operator, variable)
			}
		case OpIsWeak:
			if kind != kindCipher && kind != kindVersion {
				return condition, fmt.Errorf("%s: rule %d: the operator %q does not apply to %q",
					source, ruleID, known.Operator, variable)
			}
		}
	default:
		return condition, fmt.Errorf("%s: rule %d: unknown operator %q", source, ruleID, known.Operator)
	}
	return condition, nil
}

// asString returns the value as a string, or the empty string.
func asString(v any) string {
	s, _ := v.(string)
	return s
}

// asStringList returns the value as a list of words.
func asStringList(v any) ([]string, error) {
	switch value := v.(type) {
	case []string:
		return value, nil
	case []any:
		out := make([]string, 0, len(value))
		for _, item := range value {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("not a list of words")
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("not a list of words")
	}
}

// asInt returns the value as a number.
func asInt(v any) (int, bool) {
	switch value := v.(type) {
	case int:
		return value, true
	case int64:
		return int(value), true
	case float64:
		return int(value), true
	default:
		return 0, false
	}
}

// asIntList returns the value as a list of numbers.
func asIntList(v any) ([]int, error) {
	switch value := v.(type) {
	case []int:
		return value, nil
	case []any:
		out := make([]int, 0, len(value))
		for _, item := range value {
			number, ok := asInt(item)
			if !ok {
				return nil, fmt.Errorf("not a list of numbers")
			}
			out = append(out, number)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("not a list of numbers")
	}
}

// asErrors reports whether the error carries a list of problems.
func asErrors(err error, target **Errors) bool {
	if err == nil {
		return false
	}
	if e, ok := err.(*Errors); ok {
		*target = e
		return true
	}
	return false
}

// Loader loads a rule source from disk.
type Loader struct {
	// Scope says which identifiers the sources may use. The zero value
	// accepts any of the three ranges.
	Scope Scope
	// Keys are the trusted signing keys. When it is nil, the product's own
	// signing key is the only trusted key.
	Keys *KeyRing
	// Now is the time the loader judges the keys and the exclusions by.
	// The zero value means the current time.
	Now time.Time
	// RefuseOverdue turns an exclusion whose review date has passed into
	// no exclusion at all.
	RefuseOverdue bool
}

// now returns the time the loader judges by.
func (l *Loader) now() time.Time {
	if l.Now.IsZero() {
		return time.Now().UTC()
	}
	return l.Now
}

// keys returns the trusted keys.
func (l *Loader) keys() (*KeyRing, error) {
	if l.Keys != nil {
		return l.Keys, nil
	}
	key, err := ProductKey()
	if err != nil {
		return nil, err
	}
	return NewKeyRing(key), nil
}

// Loaded is a rule set that has been loaded from disk, with what is known
// about how it was signed.
type Loaded struct {
	// Set is the compiled rule set.
	Set *Set
	// Signed says whether every source carried a valid signature.
	Signed bool
	// Signers are the names of the keys that signed the sources.
	Signers []string
}

// Load compiles a rule file and checks its signature when it has one.
//
// A source with no signature file loads, and the result says so, so that
// the caller can record that the rules it was running were not signed.
func (l *Loader) Load(path string) (*Loaded, error) {
	set, err := CompileFile(path, l.Scope)
	if err != nil {
		return nil, err
	}
	canonical, err := Canonical(set)
	if err != nil {
		return nil, err
	}
	ring, err := l.keys()
	if err != nil {
		return nil, err
	}
	signer, signed, err := VerifySource(path, canonical, ring, l.now())
	if err != nil {
		return nil, err
	}
	loaded := &Loaded{Set: set, Signed: signed}
	if signed {
		loaded.Signers = []string{signer}
	}
	return loaded, nil
}

// LoadDirectory loads every rule file in a directory, in the order the file
// names give, and merges them into one rule set.
//
// The files are read in name order, so a rule in a later file sees the same
// flow as a rule in an earlier one, and the score accumulates in that order.
func (l *Loader) LoadDirectory(dir string) (*Loaded, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".toml") {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)

	ring, err := l.keys()
	if err != nil {
		return nil, err
	}

	merged := &Set{Source: dir}
	seen := map[int]bool{}
	problems := &Errors{}
	loaded := &Loaded{Set: merged}
	for _, name := range names {
		path := filepath.Join(dir, name)
		set, err := CompileFile(path, l.Scope)
		if err != nil {
			appendProblems(problems, err)
			continue
		}
		canonical, err := Canonical(set)
		if err != nil {
			problems.problem("%s", err.Error())
			continue
		}
		signer, signed, err := VerifySource(path, canonical, ring, l.now())
		if err != nil {
			problems.problem("%s", err.Error())
			continue
		}
		if !signed {
			loaded.Signed = false
		} else if !containsString(loaded.Signers, signer) {
			loaded.Signers = append(loaded.Signers, signer)
		}
		for _, rule := range set.Rules {
			if seen[rule.Id] {
				problems.problem("%s: rule %d: the identifier is used more than once", path, rule.Id)
				continue
			}
			seen[rule.Id] = true
			merged.Rules = append(merged.Rules, rule)
		}
	}
	if err := problems.Err(); err != nil {
		return nil, err
	}
	return loaded, nil
}

// Merge brings a second rule set into the first.
//
// The rules of the second set are added after the rules of the first.
func Merge(base *Set, overlay *Set) (*Set, error) {
	if base == nil {
		return overlay, nil
	}
	if overlay == nil {
		return base, nil
	}
	merged := &Set{
		Rules:      append([]*Rule{}, base.Rules...),
		Source:     base.Source,
		Exclusions: append([]Exclusion{}, base.Exclusions...),
	}

	seen := map[int]bool{}
	for _, rule := range merged.Rules {
		seen[rule.Id] = true
	}
	problems := &Errors{}
	for _, rule := range overlay.Rules {
		if seen[rule.Id] {
			problems.problem("%s: rule %d: the identifier is used more than once", overlay.Source, rule.Id)
			continue
		}
		seen[rule.Id] = true
		merged.Rules = append(merged.Rules, rule)
	}
	if err := problems.Err(); err != nil {
		return nil, err
	}
	return merged, nil
}
