package toolmap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"prompt-clean-gateway/internal/rules"
)

const (
	MaxExactEntries    = 500
	MaxPrefixEntries   = 100
	MaxSearchToolRules = 20
	MaxToolNameLen     = 128
	MaxArgFieldLen     = 64
)

// Target tool names must satisfy OpenAI / Anthropic / Gemini / Antigravity naming rules.
var validTargetNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:-]{0,127}$`)

// ValidationError is returned when a toolMapping configuration is invalid.
type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string {
	return e.Message
}

func validationErr(format string, args ...any) error {
	return &ValidationError{Message: fmt.Sprintf(format, args...)}
}

// PrefixRule rewrites any tool name starting with From by replacing the prefix with To.
type PrefixRule struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// SearchToolRule enables allowlisted bidirectional rewriting of tool names inside a specific
// argument field (and corresponding historical tool results) of a meta-tool such as PI-Desktop's ToolSearch.
type SearchToolRule struct {
	ToolName string `json:"toolName"`
	ArgField string `json:"argField"`
}

// ResolvedSearchTool is a per-request search-tool matcher bound to the effective mapped name.
type ResolvedSearchTool struct {
	OriginalName string
	MappedName   string
	ArgField     string
}

// Config is the JSON schema for per-profile static bidirectional tool name mapping.
type Config struct {
	Enabled           bool              `json:"enabled"`
	RewritePromptRefs bool              `json:"rewritePromptRefs"`
	SearchTools       []SearchToolRule  `json:"searchTools,omitempty"`
	Exact             map[string]string `json:"exact"`
	Prefixes          []PrefixRule      `json:"prefixes"`
}

// DefaultConfig returns a disabled empty Config.
func DefaultConfig() Config {
	return Config{
		Enabled:           false,
		RewritePromptRefs: false,
		Exact:             map[string]string{},
		Prefixes:          []PrefixRule{},
	}
}

type rawConfig struct {
	Enabled           *bool             `json:"enabled"`
	RewritePromptRefs *bool             `json:"rewritePromptRefs"`
	SearchTools       []SearchToolRule  `json:"searchTools"`
	Exact             map[string]string `json:"exact"`
	Prefixes          []PrefixRule      `json:"prefixes"`
}

// ParseAndNormalize parses JSON bytes into a validated, canonical Config.
func ParseAndNormalize(data []byte) (Config, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return DefaultConfig(), nil
	}
	var rc rawConfig
	if err := json.Unmarshal(trimmed, &rc); err != nil {
		return Config{}, validationErr("toolMapping must be a valid JSON object: %v", err)
	}
	cfg := Config{
		Enabled:           true,
		RewritePromptRefs: false,
		SearchTools:       rc.SearchTools,
		Exact:             rc.Exact,
		Prefixes:          rc.Prefixes,
	}
	if rc.Enabled != nil {
		cfg.Enabled = *rc.Enabled
	}
	if rc.RewritePromptRefs != nil {
		cfg.RewritePromptRefs = *rc.RewritePromptRefs
	}
	return Normalize(cfg)
}

// Normalize validates and canonicalizes a Config, enforcing static bijectivity.
func Normalize(in Config) (Config, error) {
	if len(in.Exact) > MaxExactEntries {
		return Config{}, validationErr("toolMapping.exact exceeds maximum of %d entries", MaxExactEntries)
	}
	if len(in.Prefixes) > MaxPrefixEntries {
		return Config{}, validationErr("toolMapping.prefixes exceeds maximum of %d entries", MaxPrefixEntries)
	}
	if len(in.SearchTools) > MaxSearchToolRules {
		return Config{}, validationErr("toolMapping.searchTools exceeds maximum of %d entries", MaxSearchToolRules)
	}

	exact := make(map[string]string, len(in.Exact))
	usedTargets := make(map[string]string, len(in.Exact))
	keys := make([]string, 0, len(in.Exact))
	for k := range in.Exact {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, rawFrom := range keys {
		from := strings.TrimSpace(rawFrom)
		to := strings.TrimSpace(in.Exact[rawFrom])
		if from == "" || len(from) > MaxToolNameLen {
			return Config{}, validationErr("toolMapping.exact source name %q must be 1-%d characters", rawFrom, MaxToolNameLen)
		}
		if to == "" || !validTargetNameRe.MatchString(to) {
			return Config{}, validationErr("toolMapping.exact[%q] target %q must match %s", from, to, validTargetNameRe.String())
		}
		if from == to {
			continue
		}
		if prevFrom, dup := usedTargets[to]; dup {
			return Config{}, validationErr("toolMapping.exact collision: both %q and %q map to %q (must be bijective)", prevFrom, from, to)
		}
		usedTargets[to] = from
		exact[from] = to
	}

	prefixes := make([]PrefixRule, 0, len(in.Prefixes))
	seenPrefix := make(map[string]struct{}, len(in.Prefixes))
	for idx, p := range in.Prefixes {
		from := strings.TrimSpace(p.From)
		to := strings.TrimSpace(p.To)
		if from == "" || len(from) > MaxToolNameLen {
			return Config{}, validationErr("toolMapping.prefixes[%d].from must be 1-%d characters", idx, MaxToolNameLen)
		}
		if len(to) > MaxToolNameLen {
			return Config{}, validationErr("toolMapping.prefixes[%d].to exceeds %d characters", idx, MaxToolNameLen)
		}
		if to != "" && !validTargetNameRe.MatchString(to) {
			return Config{}, validationErr("toolMapping.prefixes[%d].to %q must start with [A-Za-z_] and contain only [A-Za-z0-9_.:-]", idx, to)
		}
		if from == to {
			continue
		}
		if _, dup := seenPrefix[from]; dup {
			return Config{}, validationErr("duplicate toolMapping.prefixes[].from %q", from)
		}
		seenPrefix[from] = struct{}{}
		prefixes = append(prefixes, PrefixRule{From: from, To: to})
	}

	var searchTools []SearchToolRule
	if len(in.SearchTools) > 0 {
		searchTools = make([]SearchToolRule, 0, len(in.SearchTools))
		seenSearch := make(map[string]struct{}, len(in.SearchTools))
		for idx, st := range in.SearchTools {
			tName := strings.TrimSpace(st.ToolName)
			aField := strings.TrimSpace(st.ArgField)
			if tName == "" || len(tName) > MaxToolNameLen {
				return Config{}, validationErr("toolMapping.searchTools[%d].toolName must be 1-%d characters", idx, MaxToolNameLen)
			}
			if aField == "" || len(aField) > MaxArgFieldLen {
				return Config{}, validationErr("toolMapping.searchTools[%d].argField must be 1-%d characters", idx, MaxArgFieldLen)
			}
			key := tName + "\x00" + aField
			if _, dup := seenSearch[key]; dup {
				continue
			}
			seenSearch[key] = struct{}{}
			searchTools = append(searchTools, SearchToolRule{ToolName: tName, ArgField: aField})
		}
		sort.SliceStable(searchTools, func(i, j int) bool {
			if searchTools[i].ToolName != searchTools[j].ToolName {
				return searchTools[i].ToolName < searchTools[j].ToolName
			}
			return searchTools[i].ArgField < searchTools[j].ArgField
		})
	}

	return Config{
		Enabled:           in.Enabled,
		RewritePromptRefs: in.RewritePromptRefs,
		SearchTools:       searchTools,
		Exact:             exact,
		Prefixes:          prefixes,
	}, nil
}

// StableRevision computes a deterministic CAS revision string for Config.
func StableRevision(cfg Config) string {
	b, _ := rules.MarshalNoEscape(cfg)
	sum := sha256.Sum256(b)
	return "rev_" + hex.EncodeToString(sum[:8])
}

// Mapper is an immutable, compiled static tool mapper safe for concurrent lock-free reads.
type Mapper struct {
	Config         Config
	Revision       string
	sortedPrefixes []PrefixRule // longest From first
}

// Compile validates and compiles Config into an immutable Mapper.
func Compile(cfg Config) (*Mapper, error) {
	norm, err := Normalize(cfg)
	if err != nil {
		return nil, err
	}
	sorted := make([]PrefixRule, len(norm.Prefixes))
	copy(sorted, norm.Prefixes)
	sort.SliceStable(sorted, func(i, j int) bool {
		return len(sorted[i].From) > len(sorted[j].From)
	})
	return &Mapper{
		Config:         norm,
		Revision:       StableRevision(norm),
		sortedPrefixes: sorted,
	}, nil
}

// Active reports whether the mapper is enabled and has at least one mapping rule.
func (m *Mapper) Active() bool {
	if m == nil || !m.Config.Enabled {
		return false
	}
	return len(m.Config.Exact) > 0 || len(m.sortedPrefixes) > 0
}

func (m *Mapper) propose(orig string) string {
	if orig == "" {
		return orig
	}
	if to, ok := m.Config.Exact[orig]; ok {
		return to
	}
	for _, p := range m.sortedPrefixes {
		if strings.HasPrefix(orig, p.From) {
			cand := p.To + orig[len(p.From):]
			if cand != "" && cand != orig && validTargetNameRe.MatchString(cand) {
				return cand
			}
			return orig
		}
	}
	return orig
}

// RequestMap holds the bijective forward/reverse tool-name maps for a single request/response pair.
type RequestMap struct {
	Forward     map[string]string    // original -> mapped
	Reverse     map[string]string    // mapped -> original
	SearchTools []ResolvedSearchTool // allowlisted search meta-tools active for this request
}

// HasMappings reports whether at least one tool name was renamed on this request.
func (rm *RequestMap) HasMappings() bool {
	return rm != nil && len(rm.Forward) > 0
}

// HasSearchTools reports whether allowlisted search-tool argument restoration is enabled for this request.
func (rm *RequestMap) HasSearchTools() bool {
	return rm != nil && len(rm.Forward) > 0 && len(rm.SearchTools) > 0
}

// SearchToolArgFields returns all allowlisted argFields registered for the given response tool name.
func (rm *RequestMap) SearchToolArgFields(respToolName string) []string {
	if rm == nil || len(rm.SearchTools) == 0 || respToolName == "" {
		return nil
	}
	var fields []string
	for _, st := range rm.SearchTools {
		if st.MappedName == respToolName {
			fields = append(fields, st.ArgField)
		}
	}
	return fields
}

// ResolveRequestMap builds a strictly bijective mapping for the set of tool names present in a request.
// Any candidate that would collide with another mapped target or with an unmapped original tool is skipped
// (fail-safe via warn) so response restoration is guaranteed unambiguous.
func (m *Mapper) ResolveRequestMap(toolNames []string, warn func(string)) *RequestMap {
	if !m.Active() || len(toolNames) == 0 {
		return nil
	}
	unique := make([]string, 0, len(toolNames))
	seen := make(map[string]struct{}, len(toolNames))
	for _, n := range toolNames {
		if n == "" {
			continue
		}
		if _, ok := seen[n]; !ok {
			seen[n] = struct{}{}
			unique = append(unique, n)
		}
	}
	if len(unique) == 0 {
		return nil
	}

	proposals := make(map[string]string, len(unique))
	unmapped := make(map[string]struct{}, len(unique))
	for _, orig := range unique {
		cand := m.propose(orig)
		if cand == orig {
			unmapped[orig] = struct{}{}
		} else {
			proposals[orig] = cand
		}
	}
	if len(proposals) == 0 {
		return nil
	}

	forward := make(map[string]string, len(proposals))
	reverse := make(map[string]string, len(proposals))
	for _, orig := range unique {
		cand, ok := proposals[orig]
		if !ok {
			continue
		}
		if _, existsUnmapped := unmapped[cand]; existsUnmapped {
			if warn != nil {
				warn(fmt.Sprintf("[tool_map] skipping %q -> %q: collides with existing unmapped tool in request", orig, cand))
			}
			unmapped[orig] = struct{}{}
			continue
		}
		if prevOrig, existsMapped := reverse[cand]; existsMapped {
			if warn != nil {
				warn(fmt.Sprintf("[tool_map] skipping %q -> %q: collides with %q -> %q", orig, cand, prevOrig, cand))
			}
			unmapped[orig] = struct{}{}
			continue
		}
		forward[orig] = cand
		reverse[cand] = orig
	}
	if len(forward) == 0 {
		return nil
	}
	var resolvedSearch []ResolvedSearchTool
	if len(m.Config.SearchTools) > 0 {
		resolvedSearch = make([]ResolvedSearchTool, 0, len(m.Config.SearchTools))
		for _, st := range m.Config.SearchTools {
			mappedName := st.ToolName
			if renamed, ok := forward[st.ToolName]; ok {
				mappedName = renamed
			}
			resolvedSearch = append(resolvedSearch, ResolvedSearchTool{
				OriginalName: st.ToolName,
				MappedName:   mappedName,
				ArgField:     st.ArgField,
			})
		}
	}
	return &RequestMap{
		Forward:     forward,
		Reverse:     reverse,
		SearchTools: resolvedSearch,
	}
}
