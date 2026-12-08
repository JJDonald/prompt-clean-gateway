package rules

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// CompiledRule is an immutable, precompiled rule ready for concurrent lock-free evaluation.
type CompiledRule struct {
	ID            string
	Name          string
	Enabled       bool
	Models        []string
	Channels      []string
	Providers     []string
	APIKeys       []string
	Protocols     []string
	targets       map[string]bool
	ActionType    string
	Mode          string
	Pattern       string
	Patterns      []string
	Replacement   string
	Prefix        string
	Suffix        string
	SkipIfWrapped bool
	Text          string
	CaseSensitive bool
	StopOnMatch   bool

	EngineKind        EngineKind
	matcher           *hybridMatcher
	replParts         []replPart
	literalTerms      []string
	literalLowerTerms []string
	literalCaseless   bool
	literalAllASCII   bool
}

// Engine holds a compiled immutable snapshot of Settings.
type Engine struct {
	Enabled  bool
	Rules    []*CompiledRule
	Settings Settings
	Revision string
}

// Compile compiles normalized Settings into a lock-free Engine.
func Compile(settings Settings) (*Engine, error) {
	norm, err := NormalizeSettings(settings)
	if err != nil {
		return nil, err
	}
	compiled := make([]*CompiledRule, 0, len(norm.Rules))
	for _, r := range norm.Rules {
		cr, err := compileRule(r)
		if err != nil {
			return nil, fmt.Errorf("compile rule %q: %w", r.ID, err)
		}
		compiled = append(compiled, cr)
	}
	return &Engine{
		Enabled:  norm.Enabled,
		Rules:    compiled,
		Settings: norm,
		Revision: StableRevision(norm),
	}, nil
}

func compileRule(r Rule) (*CompiledRule, error) {
	cr := &CompiledRule{
		ID:            r.ID,
		Name:          r.Name,
		Enabled:       r.Enabled,
		Models:        r.Match.Models,
		Channels:      r.Match.Channels,
		Providers:     r.Match.Providers,
		APIKeys:       r.Match.APIKeys,
		Protocols:     r.Match.Protocols,
		targets:       make(map[string]bool, 6),
		ActionType:    r.Action.Type,
		Mode:          r.Action.Mode,
		Pattern:       r.Action.Pattern,
		Patterns:      r.Action.Patterns,
		Replacement:   r.Action.Replacement,
		Prefix:        r.Action.Prefix,
		Suffix:        r.Action.Suffix,
		SkipIfWrapped: r.Action.SkipIfWrapped,
		Text:          r.Action.Text,
		CaseSensitive: r.Action.CaseSensitive,
		StopOnMatch:   r.StopOnMatch,
		EngineKind:    EngineNone,
	}

	for _, t := range r.Targets {
		if t == AllTarget {
			for _, ct := range ParrotConcreteTargets {
				cr.targets[ct] = true
			}
		} else {
			cr.targets[t] = true
		}
	}

	if r.Action.Type == ActionReplace || r.Action.Type == ActionWrap {
		if r.Action.Mode == ModeRegex {
			m, err := compileHybridRegex(r.Action.Pattern, r.Action.CaseSensitive)
			if err != nil {
				return nil, err
			}
			cr.matcher = m
			cr.EngineKind = m.kind
			if r.Action.Type == ActionReplace {
				parts, err := parsePythonReplacement(r.Action.Replacement, m)
				if err != nil {
					return nil, err
				}
				cr.replParts = parts
			}
		} else {
			terms := make([]string, 0, len(r.Action.Patterns)+1)
			seen := make(map[string]struct{}, len(r.Action.Patterns)+1)
			if r.Action.Pattern != "" {
				terms = append(terms, r.Action.Pattern)
				seen[r.Action.Pattern] = struct{}{}
			}
			for _, p := range r.Action.Patterns {
				if _, ok := seen[p]; !ok {
					seen[p] = struct{}{}
					terms = append(terms, p)
				}
			}
			terms = sortLongestFirst(terms)
			cr.literalTerms = terms
			lowerTerms := make([]string, len(terms))
			allCaseless := true
			allASCII := true
			for i, t := range terms {
				lowerTerms[i] = strings.ToLower(t)
				if !isCaselessTerm(t) {
					allCaseless = false
				}
				if !isPureASCII(lowerTerms[i]) {
					allASCII = false
				}
			}
			cr.literalLowerTerms = lowerTerms
			cr.literalCaseless = r.Action.CaseSensitive || allCaseless
			cr.literalAllASCII = allASCII

			// Build RE2 alternation for multi-term or case-insensitive or wrap literal matching.
			escaped := make([]string, len(terms))
			for i, t := range terms {
				escaped[i] = regexp.QuoteMeta(t)
			}
			pat := strings.Join(escaped, "|")
			if !cr.literalCaseless {
				pat = "(?i)" + pat
			}
			re2, err := regexp.Compile(pat)
			if err != nil {
				return nil, err
			}
			cr.matcher = &hybridMatcher{kind: EngineRE2, re2: re2}
			if cr.literalCaseless && len(terms) == 1 && r.Action.Type == ActionReplace {
				cr.EngineKind = EngineLiteralFast
			} else {
				cr.EngineKind = EngineRE2
			}
			if r.Action.Type == ActionReplace && r.Action.Replacement != "" {
				// Literal mode replacement is NEVER interpreted as a regex template.
				cr.replParts = []replPart{{kind: replLiteral, literal: r.Action.Replacement}}
			}
		}
	}

	return cr, nil
}

func patternMatches(patterns []string, candidates []string, caseInsensitive bool) bool {
	if len(patterns) == 0 {
		return true
	}
	for _, p := range patterns {
		if p == "*" {
			return true
		}
	}
	for _, pat := range patterns {
		p := pat
		if caseInsensitive {
			p = strings.ToLower(p)
		}
		for _, cand := range candidates {
			if cand == "" {
				continue
			}
			c := cand
			if caseInsensitive {
				c = strings.ToLower(c)
			}
			if fnmatchCase(c, p) {
				return true
			}
		}
	}
	return false
}

func ruleMatchesContext(rule *CompiledRule, ctx RequestContext) bool {
	if !rule.Enabled {
		return false
	}
	if !patternMatches(rule.Models, []string{ctx.RequestedModel, ctx.ResolvedModel}, true) {
		return false
	}
	if !patternMatches(rule.Channels, []string{ctx.ChannelKey, ctx.ChannelName}, false) {
		return false
	}
	if !patternMatches(rule.Providers, []string{strings.ToLower(ctx.Provider)}, true) {
		return false
	}
	if !patternMatches(rule.APIKeys, []string{ctx.APIKeyName}, false) {
		return false
	}
	if !patternMatches(rule.Protocols, []string{strings.ToLower(ctx.IngressProtocol)}, true) {
		return false
	}
	return true
}

// ApplyToJSON rewrites raw JSON request bytes in-place (preserving untouched fields via json.RawMessage).
// If no rule matches or modifies any field, the exact original raw slice is returned without re-encoding.
func (e *Engine) ApplyToJSON(raw []byte, ctx RequestContext, opts ApplyOptions) ([]byte, RewriteReport, []TargetDiff, error) {
	emptyReport := RewriteReport{Changed: false, TotalReplacements: 0, Hits: []RuleHit{}}
	if e == nil || !e.Enabled || len(e.Rules) == 0 {
		return raw, emptyReport, nil, nil
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return raw, emptyReport, nil, err
	}
	if body == nil {
		return raw, emptyReport, nil, nil
	}

	if ctx.RequestedModel == "" {
		if m, ok := decodeJSONString(body["model"]); ok {
			ctx.RequestedModel = m
		}
	}
	if ctx.APIKeyName == "" {
		if k, ok := decodeJSONString(body["_api_key_name"]); ok && k != "" {
			ctx.APIKeyName = k
		} else if k, ok := decodeJSONString(body["_parrot_api_key_name"]); ok && k != "" {
			ctx.APIKeyName = k
		}
	}

	matched := make([]*CompiledRule, 0, len(e.Rules))
	for _, r := range e.Rules {
		if ruleMatchesContext(r, ctx) {
			matched = append(matched, r)
		}
	}
	if len(matched) == 0 {
		return raw, emptyReport, nil, nil
	}

	pb := parseRequestBody(body, ctx.IngressProtocol, matched, opts)
	dc := newDiffCollector(opts.CollectDebug, opts.MaxDebugChars)
	warned := make(map[string]struct{})
	hits := make([]RuleHit, 0, 4)
	total := 0

	for _, rule := range matched {
		count, targets := pb.applyOneRule(rule, opts, warned, dc)
		if count > 0 {
			total += count
			hits = append(hits, RuleHit{
				ID:           rule.ID,
				Name:         rule.Name,
				ActionType:   rule.ActionType,
				Replacements: count,
				Targets:      targets,
			})
			if rule.StopOnMatch {
				break
			}
		}
	}

	if len(hits) == 0 {
		return raw, emptyReport, nil, nil
	}

	pb.serializeToRawMap()
	encoded, err := MarshalNoEscape(body)
	if err != nil {
		return raw, emptyReport, nil, err
	}
	return encoded, RewriteReport{
		Changed:           true,
		TotalReplacements: total,
		Hits:              hits,
	}, dc.diffs(), nil
}

// PreviewRequest mirrors Parrot's /prompt-rules/test payload (plus optional full body dry-run).
type PreviewRequest struct {
	Samples         map[string]string `json:"samples"`
	Body            json.RawMessage   `json:"body,omitempty"`
	Model           string            `json:"model"`
	ChannelKey      string            `json:"channelKey"`
	ChannelName     string            `json:"channelName"`
	Provider        string            `json:"provider"`
	APIKeyName      string            `json:"apiKeyName"`
	Protocol        string            `json:"protocol"`
	DraftRule               json.RawMessage   `json:"draftRule,omitempty"`
	IncludeToolSchema       *bool             `json:"toolSchemaInToolDescription,omitempty"`
	CleanToolSchemaExamples *bool             `json:"cleanToolSchemaExamples,omitempty"`
}

// PreviewResult mirrors Parrot's /prompt-rules/test response.
type PreviewResult struct {
	Enabled           bool              `json:"enabled"`
	Changed           bool              `json:"changed"`
	TotalReplacements int               `json:"totalReplacements"`
	MatchedRuleIDs    []string          `json:"matchedRuleIds"`
	Hits              []RuleHit         `json:"hits"`
	Before            map[string]string `json:"before,omitempty"`
	After             map[string]string `json:"after,omitempty"`
	AfterBody         json.RawMessage   `json:"afterBody,omitempty"`
}

// Preview dry-runs rules against sample text fields (or a raw request body if Body is provided).
func (e *Engine) Preview(req PreviewRequest, defaultToolSchema bool) (PreviewResult, error) {
	eng := e
	if len(req.DraftRule) > 0 && string(req.DraftRule) != "null" {
		// Ensure draft rule has a fallback ID like Parrot does.
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(req.DraftRule, &obj); err != nil {
			return PreviewResult{}, validationErr("draftRule must be an object: %v", err)
		}
		if idStr, ok := decodeJSONString(obj["id"]); !ok || strings.TrimSpace(idStr) == "" {
			obj["id"] = encodeJSONString("draft-preview")
		}
		patched, err := MarshalNoEscape(obj)
		if err != nil {
			return PreviewResult{}, err
		}
		draft, err := ParseAndNormalizeRule(patched, -1)
		if err != nil {
			return PreviewResult{}, err
		}
		eng, err = Compile(Settings{Enabled: true, Rules: []Rule{draft}})
		if err != nil {
			return PreviewResult{}, err
		}
	}

	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto == "" {
		proto = ProtocolResponses
	}
	resolved := req.Model
	ctx := RequestContext{
		IngressProtocol: proto,
		RequestedModel:  req.Model,
		ResolvedModel:   resolved,
		ChannelKey:      req.ChannelKey,
		ChannelName:     req.ChannelName,
		Provider:        req.Provider,
		APIKeyName:      req.APIKeyName,
	}

	toolSchemaOpt := defaultToolSchema
	if req.IncludeToolSchema != nil {
		toolSchemaOpt = *req.IncludeToolSchema
	}

	// Raw request JSON body preview mode.
	if len(req.Body) > 0 && string(req.Body) != "null" {
		if eng == nil || !eng.Enabled || len(eng.Rules) == 0 {
			return PreviewResult{
				Enabled:        eng != nil && eng.Enabled,
				Changed:        false,
				MatchedRuleIDs: []string{},
				Hits:           []RuleHit{},
				AfterBody:      req.Body,
			}, nil
		}
		matchedIDs := make([]string, 0, len(eng.Rules))
		for _, r := range eng.Rules {
			if ruleMatchesContext(r, ctx) {
				matchedIDs = append(matchedIDs, r.ID)
			}
		}
		cleanExamples := req.CleanToolSchemaExamples != nil && *req.CleanToolSchemaExamples
		outBytes, rep, _, err := eng.ApplyToJSON(req.Body, ctx, ApplyOptions{
			ToolSchemaInToolDescription: toolSchemaOpt,
			CleanToolSchemaExamples:     cleanExamples,
		})
		if err != nil {
			return PreviewResult{}, err
		}
		return PreviewResult{
			Enabled:           eng.Enabled,
			Changed:           rep.Changed,
			TotalReplacements: rep.TotalReplacements,
			MatchedRuleIDs:    matchedIDs,
			Hits:              rep.Hits,
			AfterBody:         json.RawMessage(outBytes),
		}, nil
	}

	// Sample fields preview mode (Parrot compatible).
	before := make(map[string]string, len(AllConcreteTargets))
	after := make(map[string]string, len(AllConcreteTargets))
	for _, t := range AllConcreteTargets {
		v := ""
		if req.Samples != nil {
			v = req.Samples[t]
		}
		before[t] = v
		after[t] = v
	}

	if eng == nil || !eng.Enabled || len(eng.Rules) == 0 {
		return PreviewResult{
			Enabled:           eng != nil && eng.Enabled,
			Changed:           false,
			TotalReplacements: 0,
			MatchedRuleIDs:    []string{},
			Hits:              []RuleHit{},
			Before:            before,
			After:             after,
		}, nil
	}

	matched := make([]*CompiledRule, 0, len(eng.Rules))
	matchedIDs := make([]string, 0, len(eng.Rules))
	for _, r := range eng.Rules {
		if ruleMatchesContext(r, ctx) {
			matched = append(matched, r)
			matchedIDs = append(matchedIDs, r.ID)
		}
	}

	hits := make([]RuleHit, 0, 4)
	total := 0
	for _, rule := range matched {
		ruleCount := 0
		var ruleTargets []string
		if rule.ActionType == ActionPrependSystem || rule.ActionType == ActionAppendSystem {
			newSys, c := applySystemAffix(after[TargetSystem], rule.Text, rule.ActionType)
			if c > 0 {
				after[TargetSystem] = newSys
				ruleCount += c
				ruleTargets = append(ruleTargets, TargetSystem)
			}
		} else {
			for _, target := range AllConcreteTargets {
				matchTarget := rule.targets[target]
				if !matchTarget && target == TargetToolSchemaDesc && toolSchemaOpt && rule.targets[TargetToolDescription] {
					matchTarget = true
				}
				if !matchTarget || after[target] == "" {
					continue
				}
				newVal, c := applyRuleToText(rule, after[target], nil, nil)
				if c > 0 {
					after[target] = newVal
					ruleCount += c
					ruleTargets = append(ruleTargets, target)
				}
			}
		}
		if ruleCount > 0 {
			total += ruleCount
			hits = append(hits, RuleHit{
				ID:           rule.ID,
				Name:         rule.Name,
				ActionType:   rule.ActionType,
				Replacements: ruleCount,
				Targets:      ruleTargets,
			})
			if rule.StopOnMatch {
				break
			}
		}
	}

	return PreviewResult{
		Enabled:           eng.Enabled,
		Changed:           len(hits) > 0,
		TotalReplacements: total,
		MatchedRuleIDs:    matchedIDs,
		Hits:              hits,
		Before:            before,
		After:             after,
	}, nil
}
