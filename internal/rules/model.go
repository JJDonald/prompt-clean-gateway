package rules

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const (
	AllTarget              = "all"
	TargetSystem           = "system"
	TargetUserText         = "user_text"
	TargetAssistantText    = "assistant_text"
	TargetToolDescription  = "tool_description"
	TargetToolSchemaDesc   = "tool_schema_description"
	TargetToolResultText   = "tool_result_text"

	ProtocolAnthropic = "anthropic"
	ProtocolChat      = "chat"
	ProtocolResponses = "responses"

	ActionReplace       = "replace"
	ActionWrap          = "wrap"
	ActionPrependSystem = "prepend_system"
	ActionAppendSystem  = "append_system"

	ModeLiteral = "literal"
	ModeRegex   = "regex"

	MaxRules            = 200
	MaxPatternsPerRule  = 100
	MaxPatternLen       = 1024
	MaxTextLen          = 16384
	MaxWrapAffixLen     = 256
	MaxIDLen            = 64
	MaxNameLen          = 120
	MaxRewrittenTextLen = 4 * 1024 * 1024 // 4 MiB (in runes) hard cap per rewritten text field
	MaxExpansionSlack   = 256 * 1024      // Allow up to max(4x, +256 KiB) expansion per field
	MaxSchemaDepth      = 32
)

// ParrotConcreteTargets are the 5 targets expanded from "all" for 100% Parrot parity.
var ParrotConcreteTargets = []string{
	TargetSystem,
	TargetUserText,
	TargetAssistantText,
	TargetToolDescription,
	TargetToolResultText,
}

// AllConcreteTargets includes Parrot targets plus the gateway-specific tool_schema_description target.
var AllConcreteTargets = []string{
	TargetSystem,
	TargetUserText,
	TargetAssistantText,
	TargetToolDescription,
	TargetToolSchemaDesc,
	TargetToolResultText,
}

var validTargets = map[string]bool{
	AllTarget:             true,
	TargetSystem:          true,
	TargetUserText:        true,
	TargetAssistantText:   true,
	TargetToolDescription: true,
	TargetToolSchemaDesc:  true,
	TargetToolResultText:  true,
}

var validProtocols = map[string]bool{
	ProtocolAnthropic: true,
	ProtocolChat:      true,
	ProtocolResponses: true,
}

var validActionTypes = map[string]bool{
	ActionReplace:       true,
	ActionWrap:          true,
	ActionPrependSystem: true,
	ActionAppendSystem:  true,
}

var validModes = map[string]bool{
	ModeLiteral: true,
	ModeRegex:   true,
}

var ruleIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// ValidationError is returned when promptRules settings or a rule payload is invalid.
type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string {
	return e.Message
}

func validationErr(format string, args ...any) error {
	return &ValidationError{Message: fmt.Sprintf(format, args...)}
}

// Settings mirrors Parrot's promptRules JSON schema.
type Settings struct {
	Enabled bool   `json:"enabled"`
	Rules   []Rule `json:"rules"`
}

// DefaultSettings returns enabled=true with an empty rules slice.
func DefaultSettings() Settings {
	return Settings{
		Enabled: true,
		Rules:   []Rule{},
	}
}

// Rule mirrors Parrot's single prompt rule JSON schema.
type Rule struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Enabled     bool         `json:"enabled"`
	StopOnMatch bool         `json:"stopOnMatch"`
	Match       MatchConfig  `json:"match"`
	Targets     []string     `json:"targets"`
	Action      ActionConfig `json:"action"`
}

// MatchConfig mirrors Parrot's rule.match JSON object.
type MatchConfig struct {
	Models    []string `json:"models"`
	Channels  []string `json:"channels"`
	Providers []string `json:"providers"`
	APIKeys   []string `json:"apiKeys"`
	Protocols []string `json:"protocols"`
}

// ActionConfig mirrors Parrot's rule.action JSON object.
type ActionConfig struct {
	Type          string   `json:"type"`
	Mode          string   `json:"mode"`
	Pattern       string   `json:"pattern"`
	Patterns      []string `json:"patterns"`
	Replacement   string   `json:"replacement"`
	Prefix        string   `json:"prefix"`
	Suffix        string   `json:"suffix"`
	SkipIfWrapped bool     `json:"skipIfWrapped"`
	Text          string   `json:"text"`
	CaseSensitive bool     `json:"caseSensitive"`
}

// RuleHit records per-rule rewrite counts and affected targets.
type RuleHit struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	ActionType   string   `json:"actionType"`
	Replacements int      `json:"replacements"`
	Targets      []string `json:"targets"`
}

// RewriteReport summarizes all hits applied to a request.
type RewriteReport struct {
	Changed           bool      `json:"changed"`
	TotalReplacements int       `json:"totalReplacements"`
	Hits              []RuleHit `json:"hits"`
}

// RequestContext identifies the matching context for a request.
type RequestContext struct {
	IngressProtocol string
	RequestedModel  string
	ResolvedModel   string
	ChannelKey      string
	ChannelName     string
	Provider        string
	APIKeyName      string
}

// ApplyOptions controls optional gateway enhancements during request rewriting.
type ApplyOptions struct {
	// ToolSchemaInToolDescription makes any rule targeting "tool_description" also
	// recursively clean nested JSON Schema prose fields inside tool parameters/input_schema.
	ToolSchemaInToolDescription bool
	// CleanToolSchemaExamples additionally cleans string items inside JSON Schema "examples" arrays.
	// Off by default to avoid touching example commands or file paths unintentionally.
	CleanToolSchemaExamples bool
	// CollectDebug records bounded before/after excerpts per modified target in memory.
	CollectDebug  bool
	MaxDebugChars int
	// WarnFunc receives non-fatal warnings (e.g. expansion cap or regex timeout).
	WarnFunc func(msg string)
}

// TargetDiff holds truncated before/after snippets for debug inspection.
type TargetDiff struct {
	Target string `json:"target"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// RawRuleInput allows distinguishing omitted boolean defaults from explicit false during JSON unmarshaling.
type rawSettings struct {
	Enabled *bool             `json:"enabled"`
	Rules   []json.RawMessage `json:"rules"`
}

type rawRule struct {
	ID          *string          `json:"id"`
	Name        *string          `json:"name"`
	Enabled     *bool            `json:"enabled"`
	StopOnMatch *bool            `json:"stopOnMatch"`
	Match       *rawMatch        `json:"match"`
	Targets     *[]string        `json:"targets"`
	Action      *rawAction       `json:"action"`
}

type rawMatch struct {
	Models    []string `json:"models"`
	Channels  []string `json:"channels"`
	Providers []string `json:"providers"`
	APIKeys   []string `json:"apiKeys"`
	Protocols []string `json:"protocols"`
}

type rawAction struct {
	Type          string   `json:"type"`
	Mode          *string  `json:"mode"`
	Pattern       string   `json:"pattern"`
	Patterns      []string `json:"patterns"`
	Replacement   string   `json:"replacement"`
	Prefix        string   `json:"prefix"`
	Suffix        string   `json:"suffix"`
	SkipIfWrapped *bool    `json:"skipIfWrapped"`
	Text          string   `json:"text"`
	CaseSensitive *bool    `json:"caseSensitive"`
}

// ParseAndNormalizeSettings decodes JSON bytes into validated, canonical Settings.
func ParseAndNormalizeSettings(data []byte) (Settings, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return DefaultSettings(), nil
	}
	var raw rawSettings
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return Settings{}, validationErr("promptRules must be a valid JSON object: %v", err)
	}
	enabled := true
	if raw.Enabled != nil {
		enabled = *raw.Enabled
	}
	if len(raw.Rules) > MaxRules {
		return Settings{}, validationErr("promptRules.rules exceeds maximum of %d rules", MaxRules)
	}
	out := Settings{
		Enabled: enabled,
		Rules:   make([]Rule, 0, len(raw.Rules)),
	}
	seen := make(map[string]struct{}, len(raw.Rules))
	for idx, item := range raw.Rules {
		r, err := ParseAndNormalizeRule(item, idx)
		if err != nil {
			return Settings{}, err
		}
		if _, dup := seen[r.ID]; dup {
			return Settings{}, validationErr("Duplicate prompt rule id: %s", r.ID)
		}
		seen[r.ID] = struct{}{}
		out.Rules = append(out.Rules, r)
	}
	return out, nil
}

// ParseAndNormalizeSettingsTolerant compiles live disk config tolerantly, skipping single bad rules.
func ParseAndNormalizeSettingsTolerant(data []byte, warn func(string)) (Settings, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return DefaultSettings(), nil
	}
	var raw rawSettings
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return Settings{}, validationErr("promptRules must be a valid JSON object: %v", err)
	}
	enabled := true
	if raw.Enabled != nil {
		enabled = *raw.Enabled
	}
	limit := len(raw.Rules)
	if limit > MaxRules {
		limit = MaxRules
	}
	out := Settings{
		Enabled: enabled,
		Rules:   make([]Rule, 0, limit),
	}
	seen := make(map[string]struct{}, limit)
	for idx := 0; idx < limit; idx++ {
		r, err := ParseAndNormalizeRule(raw.Rules[idx], idx)
		if err != nil {
			if warn != nil {
				warn(fmt.Sprintf("[prompt_rules] skipping invalid rule[%d]: %v", idx, err))
			}
			continue
		}
		if _, dup := seen[r.ID]; dup {
			if warn != nil {
				warn(fmt.Sprintf("[prompt_rules] skipping duplicate rule[%d] id=%s", idx, r.ID))
			}
			continue
		}
		seen[r.ID] = struct{}{}
		out.Rules = append(out.Rules, r)
	}
	return out, nil
}

// ParseAndNormalizeRule decodes a single raw JSON rule with Parrot default semantics.
func ParseAndNormalizeRule(data []byte, index int) (Rule, error) {
	prefix := "rule"
	if index >= 0 {
		prefix = fmt.Sprintf("promptRules.rules[%d]", index)
	}
	var rr rawRule
	if err := json.Unmarshal(data, &rr); err != nil {
		return Rule{}, validationErr("%s must be a valid object: %v", prefix, err)
	}
	if rr.Action == nil {
		return Rule{}, validationErr("%s.action must be an object", prefix)
	}

	r := Rule{
		Enabled:     true,
		StopOnMatch: false,
	}
	if rr.ID != nil {
		r.ID = *rr.ID
	}
	if rr.Name != nil {
		r.Name = *rr.Name
	}
	if rr.Enabled != nil {
		r.Enabled = *rr.Enabled
	}
	if rr.StopOnMatch != nil {
		r.StopOnMatch = *rr.StopOnMatch
	}
	if rr.Match != nil {
		r.Match = MatchConfig{
			Models:    rr.Match.Models,
			Channels:  rr.Match.Channels,
			Providers: rr.Match.Providers,
			APIKeys:   rr.Match.APIKeys,
			Protocols: rr.Match.Protocols,
		}
	}
	if rr.Targets == nil {
		r.Targets = []string{AllTarget}
	} else {
		r.Targets = *rr.Targets
	}
	mode := ModeLiteral
	if rr.Action.Mode != nil && strings.TrimSpace(*rr.Action.Mode) != "" {
		mode = strings.TrimSpace(*rr.Action.Mode)
	}
	skipIfWrapped := true
	if rr.Action.SkipIfWrapped != nil {
		skipIfWrapped = *rr.Action.SkipIfWrapped
	}
	caseSensitive := false
	if rr.Action.CaseSensitive != nil {
		caseSensitive = *rr.Action.CaseSensitive
	}
	r.Action = ActionConfig{
		Type:          rr.Action.Type,
		Mode:          mode,
		Pattern:       rr.Action.Pattern,
		Patterns:      rr.Action.Patterns,
		Replacement:   rr.Action.Replacement,
		Prefix:        rr.Action.Prefix,
		Suffix:        rr.Action.Suffix,
		SkipIfWrapped: skipIfWrapped,
		Text:          rr.Action.Text,
		CaseSensitive: caseSensitive,
	}
	return NormalizeRule(r, index)
}

func cleanStrList(raw []string, fieldName string, maxItems, maxLen int, lower bool) ([]string, error) {
	if len(raw) > maxItems {
		return nil, validationErr("%s exceeds maximum of %d entries", fieldName, maxItems)
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for idx, item := range raw {
		val := strings.TrimSpace(item)
		if val == "" {
			continue
		}
		if runeLen(val) > maxLen {
			return nil, validationErr("%s[%d] exceeds %d characters", fieldName, idx, maxLen)
		}
		if lower {
			val = strings.ToLower(val)
		}
		if _, ok := seen[val]; !ok {
			seen[val] = struct{}{}
			out = append(out, val)
		}
	}
	return out, nil
}

// NormalizeRule validates and normalizes a Rule struct.
func NormalizeRule(in Rule, index int) (Rule, error) {
	prefix := "rule"
	if index >= 0 {
		prefix = fmt.Sprintf("promptRules.rules[%d]", index)
	}

	ruleID := strings.TrimSpace(in.ID)
	if ruleID == "" || len(ruleID) > MaxIDLen || !ruleIDRe.MatchString(ruleID) {
		return Rule{}, validationErr("%s.id must be 1-%d ASCII letters/digits/._- starting with a letter or digit", prefix, MaxIDLen)
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = ruleID
	}
	if runeLen(name) > MaxNameLen {
		return Rule{}, validationErr("%s.name must be at most %d characters", prefix, MaxNameLen)
	}

	models, err := cleanStrList(in.Match.Models, prefix+".match.models", 200, 256, false)
	if err != nil {
		return Rule{}, err
	}
	channels, err := cleanStrList(in.Match.Channels, prefix+".match.channels", 200, 512, false)
	if err != nil {
		return Rule{}, err
	}
	providers, err := cleanStrList(in.Match.Providers, prefix+".match.providers", 200, 256, true)
	if err != nil {
		return Rule{}, err
	}
	apiKeys, err := cleanStrList(in.Match.APIKeys, prefix+".match.apiKeys", 200, 256, false)
	if err != nil {
		return Rule{}, err
	}
	protocols, err := cleanStrList(in.Match.Protocols, prefix+".match.protocols", 200, 256, true)
	if err != nil {
		return Rule{}, err
	}
	for _, proto := range protocols {
		if !validProtocols[proto] {
			return Rule{}, validationErr("%s.match.protocols contains unsupported protocol %q", prefix, proto)
		}
	}

	var targets []string
	if in.Targets == nil {
		targets = []string{AllTarget}
	} else {
		targets, err = cleanStrList(in.Targets, prefix+".targets", 16, 32, false)
		if err != nil {
			return Rule{}, err
		}
		if len(targets) == 0 {
			return Rule{}, validationErr("%s.targets must select at least one target", prefix)
		}
		hasAll := false
		hasSchema := false
		for _, t := range targets {
			if !validTargets[t] {
				return Rule{}, validationErr("%s.targets contains unsupported target %q", prefix, t)
			}
			if t == AllTarget {
				hasAll = true
			}
			if t == TargetToolSchemaDesc {
				hasSchema = true
			}
		}
		if hasAll {
			if hasSchema {
				targets = []string{AllTarget, TargetToolSchemaDesc}
			} else {
				targets = []string{AllTarget}
			}
		}
	}

	actionType := strings.TrimSpace(in.Action.Type)
	if !validActionTypes[actionType] {
		return Rule{}, validationErr("%s.action.type must be one of [append_system prepend_system replace wrap]", prefix)
	}
	mode := strings.TrimSpace(in.Action.Mode)
	if mode == "" {
		mode = ModeLiteral
	}
	if !validModes[mode] {
		return Rule{}, validationErr("%s.action.mode must be 'literal' or 'regex'", prefix)
	}

	if runeLen(in.Action.Pattern) > MaxPatternLen {
		return Rule{}, validationErr("%s.action.pattern must be at most %d characters", prefix, MaxPatternLen)
	}
	if runeLen(in.Action.Replacement) > MaxTextLen {
		return Rule{}, validationErr("%s.action.replacement must be at most %d characters", prefix, MaxTextLen)
	}
	if runeLen(in.Action.Prefix) > MaxWrapAffixLen {
		return Rule{}, validationErr("%s.action.prefix must be at most %d characters", prefix, MaxWrapAffixLen)
	}
	if runeLen(in.Action.Suffix) > MaxWrapAffixLen {
		return Rule{}, validationErr("%s.action.suffix must be at most %d characters", prefix, MaxWrapAffixLen)
	}
	if runeLen(in.Action.Text) > MaxTextLen {
		return Rule{}, validationErr("%s.action.text must be at most %d characters", prefix, MaxTextLen)
	}

	patterns := make([]string, 0, len(in.Action.Patterns))
	if len(in.Action.Patterns) > MaxPatternsPerRule {
		return Rule{}, validationErr("%s.action.patterns must be an array of at most %d strings", prefix, MaxPatternsPerRule)
	}
	seenP := make(map[string]struct{}, len(in.Action.Patterns))
	for pIdx, pVal := range in.Action.Patterns {
		if runeLen(pVal) > MaxPatternLen {
			return Rule{}, validationErr("%s.action.patterns[%d] exceeds %d characters", prefix, pIdx, MaxPatternLen)
		}
		if pVal != "" {
			if _, ok := seenP[pVal]; !ok {
				seenP[pVal] = struct{}{}
				patterns = append(patterns, pVal)
			}
		}
	}

	if actionType == ActionReplace || actionType == ActionWrap {
		if mode == ModeRegex {
			if in.Action.Pattern == "" {
				return Rule{}, validationErr("%s.action.pattern is required for regex mode", prefix)
			}
			var replPtr *string
			if actionType == ActionReplace {
				repl := in.Action.Replacement
				replPtr = &repl
			}
			if err := ValidateRegex(in.Action.Pattern, prefix+".action.pattern", in.Action.CaseSensitive, replPtr); err != nil {
				return Rule{}, err
			}
			patterns = []string{}
		} else if in.Action.Pattern == "" && len(patterns) == 0 {
			return Rule{}, validationErr("%s.action requires pattern or patterns", prefix)
		}
		if actionType == ActionWrap && in.Action.Prefix == "" && in.Action.Suffix == "" {
			return Rule{}, validationErr("%s.action requires prefix or suffix for wrap action", prefix)
		}
	} else {
		if in.Action.Text == "" {
			return Rule{}, validationErr("%s.action.text is required for %s", prefix, actionType)
		}
		targets = []string{TargetSystem}
	}

	return Rule{
		ID:          ruleID,
		Name:        name,
		Enabled:     in.Enabled,
		StopOnMatch: in.StopOnMatch,
		Match: MatchConfig{
			Models:    models,
			Channels:  channels,
			Providers: providers,
			APIKeys:   apiKeys,
			Protocols: protocols,
		},
		Targets: targets,
		Action: ActionConfig{
			Type:          actionType,
			Mode:          mode,
			Pattern:       in.Action.Pattern,
			Patterns:      patterns,
			Replacement:   in.Action.Replacement,
			Prefix:        in.Action.Prefix,
			Suffix:        in.Action.Suffix,
			SkipIfWrapped: in.Action.SkipIfWrapped,
			Text:          in.Action.Text,
			CaseSensitive: in.Action.CaseSensitive,
		},
	}, nil
}

// NormalizeSettings validates and normalizes an entire Settings struct.
func NormalizeSettings(in Settings) (Settings, error) {
	if len(in.Rules) > MaxRules {
		return Settings{}, validationErr("promptRules.rules exceeds maximum of %d rules", MaxRules)
	}
	out := Settings{
		Enabled: in.Enabled,
		Rules:   make([]Rule, 0, len(in.Rules)),
	}
	seen := make(map[string]struct{}, len(in.Rules))
	for idx, item := range in.Rules {
		norm, err := NormalizeRule(item, idx)
		if err != nil {
			return Settings{}, err
		}
		if _, dup := seen[norm.ID]; dup {
			return Settings{}, validationErr("Duplicate prompt rule id: %s", norm.ID)
		}
		seen[norm.ID] = struct{}{}
		out.Rules = append(out.Rules, norm)
	}
	return out, nil
}

// StableRevision computes a deterministic CAS revision tag from canonical settings JSON.
func StableRevision(s Settings) string {
	b, _ := MarshalNoEscape(s)
	sum := sha256.Sum256(b)
	return "rev_" + hex.EncodeToString(sum[:8])
}

// MarshalNoEscape marshals v to compact JSON without HTML-escaping <, >, &.
func MarshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	return b, nil
}

// MarshalIndentNoEscape marshals v to pretty JSON without HTML-escaping <, >, &.
func MarshalIndentNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func runeLen(s string) int {
	return len([]rune(s))
}

func sortLongestFirst(terms []string) []string {
	out := append([]string(nil), terms...)
	sort.SliceStable(out, func(i, j int) bool {
		return runeLen(out[i]) > runeLen(out[j])
	})
	return out
}
