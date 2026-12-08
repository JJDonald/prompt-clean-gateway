package admin

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"prompt-clean-gateway/internal/config"
	"prompt-clean-gateway/internal/debugbuf"
	"prompt-clean-gateway/internal/rules"
	"prompt-clean-gateway/internal/toolmap"
)

// Server exposes the loopback-only Management HTTP API.
type Server struct {
	version   string
	startedAt time.Time
	store     *config.Store
	debugRing *debugbuf.Ring
	adminKey  string
	mux       *http.ServeMux
}

// NewServer constructs the admin HTTP handler.
func NewServer(version string, store *config.Store, debugRing *debugbuf.Ring) *Server {
	s := &Server{
		version:   version,
		startedAt: time.Now().UTC(),
		store:     store,
		debugRing: debugRing,
		adminKey:  strings.TrimSpace(store.Config().AdminKey),
		mux:       http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// /healthz is always accessible on loopback without bearer token for Docker healthchecks.
	if r.URL.Path == "/healthz" {
		s.mux.ServeHTTP(w, r)
		return
	}
	if s.adminKey != "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		const prefix = "Bearer "
		if !strings.HasPrefix(auth, prefix) {
			s.writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing or invalid Authorization bearer token")
			return
		}
		provided := strings.TrimSpace(auth[len(prefix):])
		if subtle.ConstantTimeCompare([]byte(provided), []byte(s.adminKey)) != 1 {
			s.writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid admin key")
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /api/v1/profiles", s.handleListProfiles)
	s.mux.HandleFunc("GET /api/v1/profiles/{profile}/rules", s.handleGetRules)
	s.mux.HandleFunc("PUT /api/v1/profiles/{profile}/rules", s.handleReplaceAllRules)
	s.mux.HandleFunc("PATCH /api/v1/profiles/{profile}/rules/settings", s.handlePatchSettings)
	s.mux.HandleFunc("POST /api/v1/profiles/{profile}/rules/items", s.handleCreateRule)
	s.mux.HandleFunc("PATCH /api/v1/profiles/{profile}/rules/items/{ruleId}", s.handleUpdateRule)
	s.mux.HandleFunc("DELETE /api/v1/profiles/{profile}/rules/items/{ruleId}", s.handleDeleteRule)
	s.mux.HandleFunc("PUT /api/v1/profiles/{profile}/rules/order", s.handleReorderRules)
	s.mux.HandleFunc("POST /api/v1/profiles/{profile}/rules/test", s.handleTestRules)
	s.mux.HandleFunc("GET /api/v1/profiles/{profile}/tool-mapping", s.handleGetToolMapping)
	s.mux.HandleFunc("PUT /api/v1/profiles/{profile}/tool-mapping", s.handleReplaceToolMapping)
	s.mux.HandleFunc("POST /api/v1/reload", s.handleReload)
	s.mux.HandleFunc("GET /api/v1/debug", s.handleGetDebug)
	s.mux.HandleFunc("PATCH /api/v1/debug", s.handlePatchDebug)
	s.mux.HandleFunc("DELETE /api/v1/debug", s.handleDeleteDebug)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	summaries := s.store.Summaries()
	s.writeData(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"version":       s.version,
		"uptimeSeconds": int64(time.Since(s.startedAt).Seconds()),
		"debugEnabled":  s.debugRing.Enabled(),
		"profiles":      summaries,
	})
}

func (s *Server) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	s.writeData(w, http.StatusOK, map[string]any{
		"profiles": s.store.Summaries(),
	})
}

func (s *Server) handleGetRules(w http.ResponseWriter, r *http.Request) {
	profile := r.PathValue("profile")
	snap, err := s.store.GetRules(profile)
	if err != nil {
		s.handleDomainError(w, err)
		return
	}
	w.Header().Set("ETag", snap.Revision)
	s.writeData(w, http.StatusOK, snap)
}

func (s *Server) handleReplaceAllRules(w http.ResponseWriter, r *http.Request) {
	profile := r.PathValue("profile")
	raw, err := readAdminBody(r, 4*1024*1024)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	settings, err := rules.ParseAndNormalizeSettings(raw)
	if err != nil {
		s.handleDomainError(w, err)
		return
	}
	snap, err := s.store.ReplaceAll(profile, settings, strings.TrimSpace(r.Header.Get("If-Match")))
	if err != nil {
		s.handleDomainError(w, err)
		return
	}
	w.Header().Set("ETag", snap.Revision)
	s.writeData(w, http.StatusOK, snap)
}

func (s *Server) handlePatchSettings(w http.ResponseWriter, r *http.Request) {
	profile := r.PathValue("profile")
	raw, err := readAdminBody(r, 64*1024)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.Enabled == nil {
		s.writeError(w, http.StatusBadRequest, "VALIDATION_FAILED", "body must be JSON with boolean 'enabled'")
		return
	}
	snap, err := s.store.SetEnabled(profile, *body.Enabled, strings.TrimSpace(r.Header.Get("If-Match")))
	if err != nil {
		s.handleDomainError(w, err)
		return
	}
	w.Header().Set("ETag", snap.Revision)
	s.writeData(w, http.StatusOK, snap)
}

func (s *Server) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	profile := r.PathValue("profile")
	raw, err := readAdminBody(r, 512*1024)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	snap, err := s.store.CreateRule(profile, raw, strings.TrimSpace(r.Header.Get("If-Match")))
	if err != nil {
		s.handleDomainError(w, err)
		return
	}
	w.Header().Set("ETag", snap.Revision)
	s.writeData(w, http.StatusCreated, snap)
}

func (s *Server) handleUpdateRule(w http.ResponseWriter, r *http.Request) {
	profile := r.PathValue("profile")
	ruleID := r.PathValue("ruleId")
	raw, err := readAdminBody(r, 512*1024)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	snap, err := s.store.UpdateRule(profile, ruleID, raw, strings.TrimSpace(r.Header.Get("If-Match")))
	if err != nil {
		s.handleDomainError(w, err)
		return
	}
	w.Header().Set("ETag", snap.Revision)
	s.writeData(w, http.StatusOK, snap)
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	profile := r.PathValue("profile")
	ruleID := r.PathValue("ruleId")
	snap, err := s.store.DeleteRule(profile, ruleID, strings.TrimSpace(r.Header.Get("If-Match")))
	if err != nil {
		s.handleDomainError(w, err)
		return
	}
	w.Header().Set("ETag", snap.Revision)
	s.writeData(w, http.StatusOK, snap)
}

func (s *Server) handleReorderRules(w http.ResponseWriter, r *http.Request) {
	profile := r.PathValue("profile")
	raw, err := readAdminBody(r, 512*1024)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var body struct {
		RuleIDs []string `json:"ruleIds"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.RuleIDs == nil {
		s.writeError(w, http.StatusBadRequest, "VALIDATION_FAILED", "body must contain string array 'ruleIds'")
		return
	}
	snap, err := s.store.ReorderRules(profile, body.RuleIDs, strings.TrimSpace(r.Header.Get("If-Match")))
	if err != nil {
		s.handleDomainError(w, err)
		return
	}
	w.Header().Set("ETag", snap.Revision)
	s.writeData(w, http.StatusOK, snap)
}

func (s *Server) handleTestRules(w http.ResponseWriter, r *http.Request) {
	profile := r.PathValue("profile")
	pr, ok := s.store.Profile(profile)
	if !ok {
		s.handleDomainError(w, config.ErrProfileNotFound)
		return
	}
	raw, err := readAdminBody(r, 4*1024*1024)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var req rules.PreviewRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "VALIDATION_FAILED", "invalid JSON body: "+err.Error())
		return
	}
	// Default provider/channel context from profile if omitted in test payload.
	if req.Provider == "" {
		req.Provider = pr.Config.Provider
	}
	if req.ChannelKey == "" {
		req.ChannelKey = pr.Config.ChannelKey
	}
	if req.ChannelName == "" {
		req.ChannelName = pr.Config.ChannelName
	}
	if req.CleanToolSchemaExamples == nil && pr.Config.CleanToolSchemaExamples {
		v := true
		req.CleanToolSchemaExamples = &v
	}
	res, err := pr.Engine().Preview(req, pr.Config.ToolSchemaInToolDescription)
	if err != nil {
		s.handleDomainError(w, err)
		return
	}
	// If testing a raw request body and the profile has an active tool mapping, apply it too for full preview.
	if len(req.Body) > 0 && string(req.Body) != "null" {
		if tm := pr.ToolMapper(); tm != nil && tm.Active() {
			proto := strings.ToLower(strings.TrimSpace(req.Protocol))
			if proto == "" {
				proto = rules.ProtocolResponses
			}
			toolSchema := pr.Config.ToolSchemaInToolDescription
			if req.IncludeToolSchema != nil {
				toolSchema = *req.IncludeToolSchema
			}
			cleanEx := req.CleanToolSchemaExamples != nil && *req.CleanToolSchemaExamples
			if mapped, rm, err := tm.ApplyToRequestJSON(res.AfterBody, proto, toolSchema, cleanEx, nil); err == nil && rm.HasMappings() {
				res.AfterBody = json.RawMessage(mapped)
				res.Changed = true
				s.writeData(w, http.StatusOK, map[string]any{
					"enabled":           res.Enabled,
					"changed":           res.Changed,
					"totalReplacements": res.TotalReplacements,
					"matchedRuleIds":    res.MatchedRuleIDs,
					"hits":              res.Hits,
					"afterBody":         res.AfterBody,
					"toolMappings":      rm.Forward,
				})
				return
			}
		}
	}
	s.writeData(w, http.StatusOK, res)
}

func (s *Server) handleGetToolMapping(w http.ResponseWriter, r *http.Request) {
	profile := r.PathValue("profile")
	snap, err := s.store.GetToolMapping(profile)
	if err != nil {
		s.handleDomainError(w, err)
		return
	}
	w.Header().Set("ETag", snap.Revision)
	s.writeData(w, http.StatusOK, snap)
}

func (s *Server) handleReplaceToolMapping(w http.ResponseWriter, r *http.Request) {
	profile := r.PathValue("profile")
	raw, err := readAdminBody(r, 1*1024*1024)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	cfg, err := toolmap.ParseAndNormalize(raw)
	if err != nil {
		s.handleDomainError(w, err)
		return
	}
	snap, err := s.store.ReplaceToolMapping(profile, cfg, strings.TrimSpace(r.Header.Get("If-Match")))
	if err != nil {
		s.handleDomainError(w, err)
		return
	}
	w.Header().Set("ETag", snap.Revision)
	s.writeData(w, http.StatusOK, snap)
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	res := s.store.ReloadAll()
	s.writeData(w, http.StatusOK, map[string]any{
		"reloaded": res,
	})
}

func (s *Server) handleGetDebug(w http.ResponseWriter, r *http.Request) {
	s.writeData(w, http.StatusOK, s.debugRing.Snapshot())
}

func (s *Server) handlePatchDebug(w http.ResponseWriter, r *http.Request) {
	raw, err := readAdminBody(r, 64*1024)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
		return
	}
	var body struct {
		Enabled         *bool `json:"enabled"`
		BufferSize      *int  `json:"bufferSize"`
		MaxSnippetChars *int  `json:"maxSnippetChars"`
		Clear           bool  `json:"clear"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		s.writeError(w, http.StatusBadRequest, "VALIDATION_FAILED", "invalid JSON body: "+err.Error())
		return
	}
	snap := s.debugRing.Configure(body.Enabled, body.BufferSize, body.MaxSnippetChars, body.Clear)
	s.writeData(w, http.StatusOK, snap)
}

func (s *Server) handleDeleteDebug(w http.ResponseWriter, r *http.Request) {
	snap := s.debugRing.Clear()
	s.writeData(w, http.StatusOK, snap)
}

func (s *Server) handleDomainError(w http.ResponseWriter, err error) {
	var valErr *rules.ValidationError
	var tmValErr *toolmap.ValidationError
	switch {
	case errors.As(err, &valErr):
		s.writeError(w, http.StatusBadRequest, "VALIDATION_FAILED", valErr.Message)
	case errors.As(err, &tmValErr):
		s.writeError(w, http.StatusBadRequest, "VALIDATION_FAILED", tmValErr.Message)
	case errors.Is(err, config.ErrProfileNotFound), errors.Is(err, config.ErrRuleNotFound):
		s.writeError(w, http.StatusNotFound, "RESOURCE_NOT_FOUND", err.Error())
	case errors.Is(err, config.ErrDuplicateRuleID):
		s.writeError(w, http.StatusConflict, "RESOURCE_CONFLICT", err.Error())
	case errors.Is(err, config.ErrRevisionConflict):
		s.writeError(w, http.StatusConflict, "REVISION_CONFLICT", "If-Match revision does not match current state")
	case errors.Is(err, config.ErrPassthroughOnly):
		s.writeError(w, http.StatusBadRequest, "PASSTHROUGH_PROFILE", err.Error())
	default:
		s.writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
	}
}

func (s *Server) writeData(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	b, _ := rules.MarshalNoEscape(map[string]any{
		"data": data,
		"meta": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		},
	})
	_, _ = w.Write(b)
}

func (s *Server) writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	b, _ := rules.MarshalNoEscape(map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
		"meta": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		},
	})
	_, _ = w.Write(b)
}

func readAdminBody(r *http.Request, maxBytes int64) ([]byte, error) {
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("request body too large")
	}
	return data, nil
}
