package config

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"prompt-clean-gateway/internal/rules"
	"prompt-clean-gateway/internal/toolmap"
)

var (
	ErrProfileNotFound  = errors.New("profile not found")
	ErrRuleNotFound     = errors.New("rule not found")
	ErrDuplicateRuleID  = errors.New("duplicate rule id")
	ErrRevisionConflict = errors.New("revision conflict")
	ErrPassthroughOnly  = errors.New("profile is passthrough and has no rules file")
)

// ProfileRuntime holds a profile's config, lock-free compiled engine/tool mapper, and live counters.
type ProfileRuntime struct {
	Config ProfileConfig

	engine     atomic.Pointer[rules.Engine]
	lastMod    time.Time
	lastSize   int64
	toolMapper atomic.Pointer[toolmap.Mapper]
	tmLastMod  time.Time
	tmLastSize int64
	mu         sync.Mutex // serializes disk reloads and admin mutations per profile

	RequestsTotal   atomic.Uint64
	RewrittenTotal  atomic.Uint64
	ToolMappedTotal atomic.Uint64
	FailedOpen      atomic.Uint64
	TotalHits       atomic.Uint64
}

// Engine returns the current immutable compiled engine lock-free.
func (pr *ProfileRuntime) Engine() *rules.Engine {
	return pr.engine.Load()
}

// ToolMapper returns the current immutable compiled static tool mapper lock-free.
func (pr *ProfileRuntime) ToolMapper() *toolmap.Mapper {
	return pr.toolMapper.Load()
}

// ToolMappingSnapshot is returned by the admin tool-mapping endpoint.
type ToolMappingSnapshot struct {
	Enabled           bool                     `json:"enabled"`
	RewritePromptRefs bool                     `json:"rewritePromptRefs"`
	SearchTools       []toolmap.SearchToolRule `json:"searchTools,omitempty"`
	Exact             map[string]string        `json:"exact"`
	Prefixes          []toolmap.PrefixRule     `json:"prefixes"`
	Revision          string                   `json:"revision"`
}

// ProfileSummary is a safe read-only view for admin/health endpoints.
type ProfileSummary struct {
	Name                        string `json:"name"`
	PathPrefix                  string `json:"pathPrefix"`
	StripPrefix                 bool   `json:"stripPrefix"`
	Upstream                    string `json:"upstream"`
	Provider                    string `json:"provider,omitempty"`
	Passthrough                 bool   `json:"passthrough"`
	ToolSchemaInToolDescription bool   `json:"toolSchemaInToolDescription"`
	CleanToolSchemaExamples     bool   `json:"cleanToolSchemaExamples"`
	RulesFile                   string `json:"rulesFile,omitempty"`
	ToolMappingFile             string `json:"toolMappingFile,omitempty"`
	Enabled                     bool   `json:"enabled"`
	RuleCount                   int    `json:"ruleCount"`
	Revision                    string `json:"revision"`
	ToolMappingEnabled          bool   `json:"toolMappingEnabled"`
	ToolMappingExactCount       int    `json:"toolMappingExactCount"`
	ToolMappingPrefixCount      int    `json:"toolMappingPrefixCount"`
	ToolMappingRevision         string `json:"toolMappingRevision"`
	RequestsTotal               uint64 `json:"requestsTotal"`
	RewrittenTotal              uint64 `json:"rewrittenTotal"`
	ToolMappedTotal             uint64 `json:"toolMappedTotal"`
	FailedOpenTotal             uint64 `json:"failedOpenTotal"`
	TotalHits                   uint64 `json:"totalHits"`
}

// RulesSnapshot mirrors Parrot's Management API response data.
type RulesSnapshot struct {
	Enabled  bool         `json:"enabled"`
	Rules    []rules.Rule `json:"rules"`
	Revision string       `json:"revision"`
}

// Store holds all configured profiles and coordinates hot-reload + CAS admin updates.
type Store struct {
	cfg      *GatewayConfig
	order    []string
	profiles map[string]*ProfileRuntime
	logger   *log.Logger
}

// NewStore initializes all profiles and compiles their initial rule files.
func NewStore(cfg *GatewayConfig, logger *log.Logger) (*Store, error) {
	if logger == nil {
		logger = log.Default()
	}
	s := &Store{
		cfg:      cfg,
		order:    make([]string, 0, len(cfg.Profiles)),
		profiles: make(map[string]*ProfileRuntime, len(cfg.Profiles)),
		logger:   logger,
	}
	for _, pcfg := range cfg.Profiles {
		pr := &ProfileRuntime{Config: pcfg}
		if pcfg.Passthrough || pcfg.ResolvedRulesFile == "" {
			eng, _ := rules.Compile(rules.DefaultSettings())
			pr.engine.Store(eng)
		} else {
			if err := s.loadProfileRulesLocked(pr, true); err != nil {
				return nil, fmt.Errorf("profile %q initial rules load: %w", pcfg.Name, err)
			}
		}
		if pcfg.Passthrough || pcfg.ResolvedToolMappingFile == "" {
			tm, _ := toolmap.Compile(toolmap.DefaultConfig())
			pr.toolMapper.Store(tm)
		} else {
			if err := s.loadProfileToolMappingLocked(pr, true); err != nil {
				return nil, fmt.Errorf("profile %q initial toolMapping load: %w", pcfg.Name, err)
			}
		}
		s.order = append(s.order, pcfg.Name)
		s.profiles[pcfg.Name] = pr
	}
	return s, nil
}

// Config returns the loaded GatewayConfig.
func (s *Store) Config() *GatewayConfig {
	return s.cfg
}

// Profiles returns all ProfileRuntime instances in config order.
func (s *Store) Profiles() []*ProfileRuntime {
	out := make([]*ProfileRuntime, 0, len(s.order))
	for _, name := range s.order {
		out = append(out, s.profiles[name])
	}
	return out
}

// Profile looks up a profile by name.
func (s *Store) Profile(name string) (*ProfileRuntime, bool) {
	pr, ok := s.profiles[name]
	return pr, ok
}

// Summaries returns read-only summaries for all profiles.
func (s *Store) Summaries() []ProfileSummary {
	out := make([]ProfileSummary, 0, len(s.order))
	for _, name := range s.order {
		pr := s.profiles[name]
		eng := pr.Engine()
		enabled := false
		ruleCount := 0
		rev := ""
		if eng != nil {
			enabled = eng.Enabled
			ruleCount = len(eng.Rules)
			rev = eng.Revision
		}
		tm := pr.ToolMapper()
		tmEnabled := false
		tmExact := 0
		tmPrefixes := 0
		tmRev := ""
		if tm != nil {
			tmEnabled = tm.Config.Enabled
			tmExact = len(tm.Config.Exact)
			tmPrefixes = len(tm.Config.Prefixes)
			tmRev = tm.Revision
		}
		out = append(out, ProfileSummary{
			Name:                        pr.Config.Name,
			PathPrefix:                  pr.Config.PathPrefix,
			StripPrefix:                 pr.Config.ShouldStripPrefix,
			Upstream:                    pr.Config.Upstream,
			Provider:                    pr.Config.Provider,
			Passthrough:                 pr.Config.Passthrough,
			ToolSchemaInToolDescription: pr.Config.ToolSchemaInToolDescription,
			CleanToolSchemaExamples:     pr.Config.CleanToolSchemaExamples,
			RulesFile:                   pr.Config.RulesFile,
			ToolMappingFile:             pr.Config.ToolMappingFile,
			Enabled:                     enabled,
			RuleCount:                   ruleCount,
			Revision:                    rev,
			ToolMappingEnabled:          tmEnabled,
			ToolMappingExactCount:       tmExact,
			ToolMappingPrefixCount:      tmPrefixes,
			ToolMappingRevision:         tmRev,
			RequestsTotal:               pr.RequestsTotal.Load(),
			RewrittenTotal:              pr.RewrittenTotal.Load(),
			ToolMappedTotal:             pr.ToolMappedTotal.Load(),
			FailedOpenTotal:             pr.FailedOpen.Load(),
			TotalHits:                   pr.TotalHits.Load(),
		})
	}
	return out
}

func (s *Store) loadProfileRulesLocked(pr *ProfileRuntime, initial bool) error {
	path := pr.Config.ResolvedRulesFile
	if path == "" || pr.Config.Passthrough {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			if initial {
				s.logger.Printf("[rules] profile=%s rulesFile=%s does not exist yet; starting with empty rules", pr.Config.Name, path)
				eng, _ := rules.Compile(rules.DefaultSettings())
				pr.engine.Store(eng)
				return nil
			}
			return nil
		}
		return err
	}
	if !initial && info.ModTime().Equal(pr.lastMod) && info.Size() == pr.lastSize {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	warnFn := func(msg string) { s.logger.Print(msg) }
	settings, err := rules.ParseAndNormalizeSettingsTolerant(raw, warnFn)
	if err != nil {
		return err
	}
	eng, err := rules.Compile(settings)
	if err != nil {
		return err
	}
	prev := pr.Engine()
	pr.engine.Store(eng)
	pr.lastMod = info.ModTime()
	pr.lastSize = info.Size()
	if initial || prev == nil || prev.Revision != eng.Revision {
		re2Count, rx2Count, litCount := 0, 0, 0
		for _, r := range eng.Rules {
			switch r.EngineKind {
			case rules.EngineLiteralFast:
				litCount++
			case rules.EngineRE2:
				re2Count++
			case rules.EngineRegexp2:
				rx2Count++
			}
		}
		s.logger.Printf("[rules] loaded profile=%s enabled=%v rules=%d (literal_fast=%d re2=%d regexp2=%d) rev=%s",
			pr.Config.Name, eng.Enabled, len(eng.Rules), litCount, re2Count, rx2Count, eng.Revision)
	}
	return nil
}

func (s *Store) loadProfileToolMappingLocked(pr *ProfileRuntime, initial bool) error {
	path := pr.Config.ResolvedToolMappingFile
	if path == "" || pr.Config.Passthrough {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			if initial {
				s.logger.Printf("[tool_map] profile=%s toolMappingFile=%s does not exist yet; starting disabled", pr.Config.Name, path)
				tm, _ := toolmap.Compile(toolmap.DefaultConfig())
				pr.toolMapper.Store(tm)
				return nil
			}
			return nil
		}
		return err
	}
	if !initial && info.ModTime().Equal(pr.tmLastMod) && info.Size() == pr.tmLastSize {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cfg, err := toolmap.ParseAndNormalize(raw)
	if err != nil {
		return err
	}
	tm, err := toolmap.Compile(cfg)
	if err != nil {
		return err
	}
	prev := pr.ToolMapper()
	pr.toolMapper.Store(tm)
	pr.tmLastMod = info.ModTime()
	pr.tmLastSize = info.Size()
	if initial || prev == nil || prev.Revision != tm.Revision {
		s.logger.Printf("[tool_map] loaded profile=%s enabled=%v rewritePromptRefs=%v searchTools=%d exact=%d prefixes=%d rev=%s",
			pr.Config.Name, tm.Config.Enabled, tm.Config.RewritePromptRefs, len(tm.Config.SearchTools), len(tm.Config.Exact), len(tm.Config.Prefixes), tm.Revision)
	}
	return nil
}

// ReloadAll forces checking/reloading all profile rule and tool-mapping files from disk.
func (s *Store) ReloadAll() map[string]string {
	results := make(map[string]string, len(s.order))
	for _, name := range s.order {
		pr := s.profiles[name]
		if pr.Config.Passthrough || (pr.Config.ResolvedRulesFile == "" && pr.Config.ResolvedToolMappingFile == "") {
			results[name] = "skipped"
			continue
		}
		pr.mu.Lock()
		var errs []string
		if pr.Config.ResolvedRulesFile != "" {
			pr.lastMod = time.Time{}
			if err := s.loadProfileRulesLocked(pr, false); err != nil {
				s.logger.Printf("[rules] reload profile=%s failed (keeping previous snapshot): %v", name, err)
				errs = append(errs, "rules: "+err.Error())
			}
		}
		if pr.Config.ResolvedToolMappingFile != "" {
			pr.tmLastMod = time.Time{}
			if err := s.loadProfileToolMappingLocked(pr, false); err != nil {
				s.logger.Printf("[tool_map] reload profile=%s failed (keeping previous snapshot): %v", name, err)
				errs = append(errs, "toolMapping: "+err.Error())
			}
		}
		pr.mu.Unlock()
		if len(errs) > 0 {
			results[name] = "error: " + errs[0]
		} else {
			res := pr.Engine().Revision
			if pr.Config.ResolvedToolMappingFile != "" && pr.ToolMapper() != nil {
				res += " / toolMap:" + pr.ToolMapper().Revision
			}
			results[name] = res
		}
	}
	return results
}

// Watch polls rule and tool-mapping files on disk at the configured interval for automatic hot-reload.
func (s *Store) Watch(ctx context.Context) {
	interval := time.Duration(s.cfg.ReloadIntervalSeconds) * time.Second
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, name := range s.order {
				pr := s.profiles[name]
				if pr.Config.Passthrough {
					continue
				}
				pr.mu.Lock()
				if pr.Config.ResolvedRulesFile != "" {
					if err := s.loadProfileRulesLocked(pr, false); err != nil {
						s.logger.Printf("[rules] hot-reload profile=%s failed (keeping previous snapshot): %v", name, err)
					}
				}
				if pr.Config.ResolvedToolMappingFile != "" {
					if err := s.loadProfileToolMappingLocked(pr, false); err != nil {
						s.logger.Printf("[tool_map] hot-reload profile=%s failed (keeping previous snapshot): %v", name, err)
					}
				}
				pr.mu.Unlock()
			}
		}
	}
}

// GetToolMapping returns the current ToolMappingSnapshot for a profile.
func (s *Store) GetToolMapping(profileName string) (ToolMappingSnapshot, error) {
	pr, ok := s.profiles[profileName]
	if !ok {
		return ToolMappingSnapshot{}, ErrProfileNotFound
	}
	return snapshotFromMapper(pr.ToolMapper()), nil
}

func snapshotFromMapper(tm *toolmap.Mapper) ToolMappingSnapshot {
	if tm == nil {
		def := toolmap.DefaultConfig()
		return ToolMappingSnapshot{
			Enabled:           def.Enabled,
			RewritePromptRefs: def.RewritePromptRefs,
			Exact:             def.Exact,
			Prefixes:          def.Prefixes,
			Revision:          toolmap.StableRevision(def),
		}
	}
	exactCopy := make(map[string]string, len(tm.Config.Exact))
	for k, v := range tm.Config.Exact {
		exactCopy[k] = v
	}
	prefCopy := make([]toolmap.PrefixRule, len(tm.Config.Prefixes))
	copy(prefCopy, tm.Config.Prefixes)
	var searchCopy []toolmap.SearchToolRule
	if len(tm.Config.SearchTools) > 0 {
		searchCopy = make([]toolmap.SearchToolRule, len(tm.Config.SearchTools))
		copy(searchCopy, tm.Config.SearchTools)
	}
	return ToolMappingSnapshot{
		Enabled:           tm.Config.Enabled,
		RewritePromptRefs: tm.Config.RewritePromptRefs,
		SearchTools:       searchCopy,
		Exact:             exactCopy,
		Prefixes:          prefCopy,
		Revision:          tm.Revision,
	}
}

// ReplaceToolMapping atomically validates, persists, and hot-swaps a profile's tool mapping config.
func (s *Store) ReplaceToolMapping(profileName string, next toolmap.Config, expectedRevision string) (ToolMappingSnapshot, error) {
	pr, ok := s.profiles[profileName]
	if !ok {
		return ToolMappingSnapshot{}, ErrProfileNotFound
	}
	if pr.Config.Passthrough {
		return ToolMappingSnapshot{}, ErrPassthroughOnly
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()

	cur := pr.ToolMapper()
	if expectedRevision != "" && cur != nil && expectedRevision != cur.Revision {
		return ToolMappingSnapshot{}, ErrRevisionConflict
	}
	nextMapper, err := toolmap.Compile(next)
	if err != nil {
		return ToolMappingSnapshot{}, err
	}
	if pr.Config.ResolvedToolMappingFile != "" {
		if err := atomicWriteJSON(pr.Config.ResolvedToolMappingFile, nextMapper.Config); err != nil {
			return ToolMappingSnapshot{}, fmt.Errorf("persist toolMapping file: %w", err)
		}
		if info, err := os.Stat(pr.Config.ResolvedToolMappingFile); err == nil {
			pr.tmLastMod = info.ModTime()
			pr.tmLastSize = info.Size()
		}
	}
	pr.toolMapper.Store(nextMapper)
	s.logger.Printf("[tool_map] updated profile=%s enabled=%v rewritePromptRefs=%v exact=%d prefixes=%d rev=%s",
		pr.Config.Name, nextMapper.Config.Enabled, nextMapper.Config.RewritePromptRefs, len(nextMapper.Config.Exact), len(nextMapper.Config.Prefixes), nextMapper.Revision)
	return snapshotFromMapper(nextMapper), nil
}

// GetRules returns the current RulesSnapshot for a profile.
func (s *Store) GetRules(profileName string) (RulesSnapshot, error) {
	pr, ok := s.profiles[profileName]
	if !ok {
		return RulesSnapshot{}, ErrProfileNotFound
	}
	eng := pr.Engine()
	return snapshotFromEngine(eng), nil
}

func snapshotFromEngine(eng *rules.Engine) RulesSnapshot {
	if eng == nil {
		def := rules.DefaultSettings()
		return RulesSnapshot{Enabled: def.Enabled, Rules: def.Rules, Revision: rules.StableRevision(def)}
	}
	copied := make([]rules.Rule, len(eng.Settings.Rules))
	copy(copied, eng.Settings.Rules)
	return RulesSnapshot{
		Enabled:  eng.Enabled,
		Rules:    copied,
		Revision: eng.Revision,
	}
}

func (s *Store) mutateProfile(profileName, expectedRevision string, mutate func(cur rules.Settings) (rules.Settings, error)) (RulesSnapshot, error) {
	pr, ok := s.profiles[profileName]
	if !ok {
		return RulesSnapshot{}, ErrProfileNotFound
	}
	if pr.Config.Passthrough {
		return RulesSnapshot{}, ErrPassthroughOnly
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()

	curEng := pr.Engine()
	if expectedRevision != "" && curEng != nil && expectedRevision != curEng.Revision {
		return RulesSnapshot{}, ErrRevisionConflict
	}
	var curSettings rules.Settings
	if curEng != nil {
		curSettings = rules.Settings{
			Enabled: curEng.Settings.Enabled,
			Rules:   append([]rules.Rule(nil), curEng.Settings.Rules...),
		}
	} else {
		curSettings = rules.DefaultSettings()
	}

	nextSettings, err := mutate(curSettings)
	if err != nil {
		return RulesSnapshot{}, err
	}
	nextEng, err := rules.Compile(nextSettings)
	if err != nil {
		return RulesSnapshot{}, err
	}

	if pr.Config.ResolvedRulesFile != "" {
		if err := atomicWriteJSON(pr.Config.ResolvedRulesFile, nextEng.Settings); err != nil {
			return RulesSnapshot{}, fmt.Errorf("persist rules file: %w", err)
		}
		if info, err := os.Stat(pr.Config.ResolvedRulesFile); err == nil {
			pr.lastMod = info.ModTime()
			pr.lastSize = info.Size()
		}
	}
	pr.engine.Store(nextEng)
	s.logger.Printf("[rules] updated profile=%s enabled=%v rules=%d rev=%s",
		pr.Config.Name, nextEng.Enabled, len(nextEng.Rules), nextEng.Revision)
	return snapshotFromEngine(nextEng), nil
}

// SetEnabled toggles prompt rules globally for a profile.
func (s *Store) SetEnabled(profileName string, enabled bool, expectedRevision string) (RulesSnapshot, error) {
	return s.mutateProfile(profileName, expectedRevision, func(cur rules.Settings) (rules.Settings, error) {
		cur.Enabled = enabled
		return cur, nil
	})
}

// ReplaceAll atomically replaces the entire Settings of a profile (e.g. importing a Parrot JSON export).
func (s *Store) ReplaceAll(profileName string, next rules.Settings, expectedRevision string) (RulesSnapshot, error) {
	return s.mutateProfile(profileName, expectedRevision, func(_ rules.Settings) (rules.Settings, error) {
		return next, nil
	})
}

// CreateRule appends a new rule, auto-generating rule-<8hex> if id is omitted.
func (s *Store) CreateRule(profileName string, rawRule []byte, expectedRevision string) (RulesSnapshot, error) {
	return s.mutateProfile(profileName, expectedRevision, func(cur rules.Settings) (rules.Settings, error) {
		// Check if ID is omitted or empty; if so, inject generated ID.
		r, err := parseRuleWithAutoID(rawRule, cur.Rules)
		if err != nil {
			return cur, err
		}
		for _, existing := range cur.Rules {
			if existing.ID == r.ID {
				return cur, fmt.Errorf("%w: %s", ErrDuplicateRuleID, r.ID)
			}
		}
		cur.Rules = append(cur.Rules, r)
		return cur, nil
	})
}

// UpdateRule replaces an existing rule by ruleID.
func (s *Store) UpdateRule(profileName, ruleID string, rawRule []byte, expectedRevision string) (RulesSnapshot, error) {
	return s.mutateProfile(profileName, expectedRevision, func(cur rules.Settings) (rules.Settings, error) {
		patched, err := setRuleIDInJSON(rawRule, ruleID)
		if err != nil {
			return cur, err
		}
		norm, err := rules.ParseAndNormalizeRule(patched, -1)
		if err != nil {
			return cur, err
		}
		found := false
		for i, existing := range cur.Rules {
			if existing.ID == ruleID {
				cur.Rules[i] = norm
				found = true
				break
			}
		}
		if !found {
			return cur, ErrRuleNotFound
		}
		return cur, nil
	})
}

// DeleteRule removes an existing rule by ruleID.
func (s *Store) DeleteRule(profileName, ruleID, expectedRevision string) (RulesSnapshot, error) {
	return s.mutateProfile(profileName, expectedRevision, func(cur rules.Settings) (rules.Settings, error) {
		remaining := make([]rules.Rule, 0, len(cur.Rules))
		found := false
		for _, r := range cur.Rules {
			if r.ID == ruleID {
				found = true
				continue
			}
			remaining = append(remaining, r)
		}
		if !found {
			return cur, ErrRuleNotFound
		}
		cur.Rules = remaining
		return cur, nil
	})
}

// ReorderRules reorders rules by an exact permutation of existing rule IDs.
func (s *Store) ReorderRules(profileName string, ruleIDs []string, expectedRevision string) (RulesSnapshot, error) {
	return s.mutateProfile(profileName, expectedRevision, func(cur rules.Settings) (rules.Settings, error) {
		byID := make(map[string]rules.Rule, len(cur.Rules))
		for _, r := range cur.Rules {
			byID[r.ID] = r
		}
		if len(ruleIDs) != len(byID) {
			return cur, &rules.ValidationError{Message: "ruleIds must contain every existing rule id exactly once"}
		}
		seen := make(map[string]struct{}, len(ruleIDs))
		ordered := make([]rules.Rule, 0, len(ruleIDs))
		for _, id := range ruleIDs {
			r, ok := byID[id]
			if !ok {
				return cur, &rules.ValidationError{Message: fmt.Sprintf("unknown rule id %q in ruleIds", id)}
			}
			if _, dup := seen[id]; dup {
				return cur, &rules.ValidationError{Message: fmt.Sprintf("duplicate rule id %q in ruleIds", id)}
			}
			seen[id] = struct{}{}
			ordered = append(ordered, r)
		}
		cur.Rules = ordered
		return cur, nil
	})
}

func randomRuleID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "rule-" + hex.EncodeToString(b[:])
}

func parseRuleWithAutoID(raw []byte, existing []rules.Rule) (rules.Rule, error) {
	// First check if id is present and non-empty.
	r, err := rules.ParseAndNormalizeRule(raw, -1)
	if err == nil {
		return r, nil
	}
	// If validation failed because id was omitted/blank, auto-generate one.
	existingSet := make(map[string]struct{}, len(existing))
	for _, ex := range existing {
		existingSet[ex.ID] = struct{}{}
	}
	patched, hasExplicitID, parseErr := ensureRuleIDInJSON(raw, func() string {
		for {
			cand := randomRuleID()
			if _, dup := existingSet[cand]; !dup {
				return cand
			}
		}
	})
	if parseErr != nil || hasExplicitID {
		return rules.Rule{}, err
	}
	return rules.ParseAndNormalizeRule(patched, -1)
}

func atomicWriteJSON(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := rules.MarshalIndentNoEscape(v)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".rules-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		// On Windows chmod is best-effort; ignore if unsupported.
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
