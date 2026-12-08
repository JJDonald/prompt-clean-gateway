package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"prompt-clean-gateway/internal/config"
	"prompt-clean-gateway/internal/debugbuf"
	"prompt-clean-gateway/internal/rules"
	"prompt-clean-gateway/internal/toolmap"
)

type restoreCtxKey struct{}

type restoreState struct {
	protocol string
	reqMap   *toolmap.RequestMap
}

// Handler is the HTTP reverse proxy with path-based prompt cleaning.
type Handler struct {
	store     *config.Store
	router    *Router
	debugRing *debugbuf.Ring
	transport *http.Transport
	proxies   map[string]*httputil.ReverseProxy
	logger    *log.Logger
}

// NewHandler creates the reverse proxy handler tuned for long-lived LLM SSE streams.
func NewHandler(store *config.Store, debugRing *debugbuf.Ring, logger *log.Logger) *Handler {
	if logger == nil {
		logger = log.Default()
	}
	cfg := store.Config()
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   time.Duration(cfg.Timeouts.DialSeconds) * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       time.Duration(cfg.Timeouts.IdleConnSeconds) * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: time.Duration(cfg.Timeouts.ResponseHeaderSeconds) * time.Second,
		// Preserve upstream response compression verbatim without buffering/re-encoding.
		DisableCompression: true,
	}

	h := &Handler{
		store:     store,
		router:    NewRouter(store),
		debugRing: debugRing,
		transport: tr,
		proxies:   make(map[string]*httputil.ReverseProxy),
		logger:    logger,
	}

	for _, pr := range store.Profiles() {
		target := pr.Config.UpstreamURL
		key := target.String()
		if _, exists := h.proxies[key]; !exists {
			h.proxies[key] = h.buildReverseProxy(target)
		}
	}
	return h
}

func (h *Handler) buildReverseProxy(target *url.URL) *httputil.ReverseProxy {
	targetBasePath := strings.TrimRight(target.Path, "/")
	rp := &httputil.ReverseProxy{
		Transport:     h.transport,
		FlushInterval: -1, // Immediate flush for SSE streaming responses
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = target.Scheme
			pr.Out.URL.Host = target.Host
			pr.Out.Host = target.Host
			if targetBasePath != "" {
				if strings.HasPrefix(pr.Out.URL.Path, "/") {
					pr.Out.URL.Path = targetBasePath + pr.Out.URL.Path
				} else {
					pr.Out.URL.Path = targetBasePath + "/" + pr.Out.URL.Path
				}
				pr.Out.URL.RawPath = ""
			}
			// Preserve client User-Agent and X-Forwarded headers cleanly.
			if ua := pr.In.Header.Get("User-Agent"); ua != "" {
				pr.Out.Header.Set("User-Agent", ua)
			}
			pr.SetXForwarded()
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp == nil || resp.Request == nil {
				return nil
			}
			st, ok := resp.Request.Context().Value(restoreCtxKey{}).(restoreState)
			if !ok || !st.reqMap.HasMappings() {
				return nil
			}
			return toolmap.RestoreHTTPResponse(
				resp,
				st.protocol,
				st.reqMap,
				h.store.Config().MaxBodyBytes,
				func(msg string) { h.logger.Print(msg) },
			)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() != nil {
				// Client canceled request (e.g. 499 disconnect); no noise needed.
				return
			}
			h.logger.Printf("[proxy] upstream error path=%s err=%v", r.URL.Path, err)
			writeJSONError(w, http.StatusBadGateway, "upstream_error", "upstream request failed")
		},
	}
	return rp
}

// CloseIdleConnections releases pooled idle upstream sockets during shutdown.
func (h *Handler) CloseIdleConnections() {
	if h.transport != nil {
		h.transport.CloseIdleConnections()
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	origPath := r.URL.Path
	match := h.router.Match(origPath)
	if match == nil {
		writeJSONError(w, http.StatusNotFound, "route_not_found", "no cleaning profile matches request path")
		return
	}

	pr := match.Profile
	pr.RequestsTotal.Add(1)
	rp := h.proxies[pr.Config.UpstreamURL.String()]

	// Prepare rewritten request URL path for upstream forwarding.
	if match.UpstreamPath != origPath {
		r = r.Clone(r.Context())
		r.URL.Path = match.UpstreamPath
		r.URL.RawPath = ""
	}

	proto, isTarget := DetectProtocol(r.Method, match.UpstreamPath)
	eng := pr.Engine()
	tm := pr.ToolMapper()
	hasRules := eng != nil && eng.Enabled && len(eng.Rules) > 0
	hasToolMap := tm != nil && tm.Active()
	if pr.Config.Passthrough || !isTarget || (!hasRules && !hasToolMap) {
		rp.ServeHTTP(w, r)
		return
	}

	// Only inspect JSON bodies (or missing content-type on LLM POST).
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if ct != "" && !strings.Contains(ct, "json") {
		rp.ServeHTTP(w, r)
		return
	}

	h.cleanAndForward(w, r, rp, pr, eng, tm, origPath, match.UpstreamPath, proto)
}

func (h *Handler) cleanAndForward(
	w http.ResponseWriter,
	r *http.Request,
	rp *httputil.ReverseProxy,
	pr *config.ProfileRuntime,
	eng *rules.Engine,
	tm *toolmap.Mapper,
	origPath, upstreamPath, proto string,
) {
	start := time.Now()
	maxBytes := h.store.Config().MaxBodyBytes

	// Read up to maxBytes+1 to detect oversized payloads and fail-open without losing stream bytes.
	limited := io.LimitReader(r.Body, maxBytes+1)
	rawBytes, readErr := io.ReadAll(limited)
	if readErr != nil {
		pr.FailedOpen.Add(1)
		h.logger.Printf("[clean] profile=%s read body failed (fail-open): %v", pr.Config.Name, readErr)
		r.Body = io.NopCloser(bytes.NewReader(rawBytes))
		rp.ServeHTTP(w, r)
		return
	}
	if int64(len(rawBytes)) > maxBytes {
		pr.FailedOpen.Add(1)
		h.logger.Printf("[clean] profile=%s body exceeds maxBodyBytes=%d (fail-open)", pr.Config.Name, maxBytes)
		origBody := r.Body
		r.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(rawBytes), origBody),
			Closer: origBody,
		}
		h.recordDebug(pr.Config.Name, proto, r.Method, origPath, upstreamPath, "", r.Header.Get("User-Agent"),
			rules.RewriteReport{}, nil, nil, true, "body_exceeds_max_bytes", time.Since(start), len(rawBytes))
		rp.ServeHTTP(w, r)
		return
	}
	_ = r.Body.Close()

	// Support gzip-encoded client request bodies cleanly.
	jsonPayload := rawBytes
	wasGzip := strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip")
	if wasGzip {
		decompressed, err := gunzipLimited(rawBytes, maxBytes)
		if err != nil {
			pr.FailedOpen.Add(1)
			h.logger.Printf("[clean] profile=%s gzip decode failed (fail-open): %v", pr.Config.Name, err)
			restoreRawBody(r, rawBytes)
			h.recordDebug(pr.Config.Name, proto, r.Method, origPath, upstreamPath, "", r.Header.Get("User-Agent"),
				rules.RewriteReport{}, nil, nil, true, "gzip_decode_failed", time.Since(start), len(rawBytes))
			rp.ServeHTTP(w, r)
			return
		}
		jsonPayload = decompressed
	}

	reqModel := extractModelField(jsonPayload)
	ctx := rules.RequestContext{
		IngressProtocol: proto,
		RequestedModel:  reqModel,
		ResolvedModel:   reqModel,
		ChannelKey:      pr.Config.ChannelKey,
		ChannelName:     pr.Config.ChannelName,
		Provider:        pr.Config.Provider,
	}
	debugEnabled := h.debugRing.Enabled()
	warnFn := func(msg string) { h.logger.Print(msg) }
	opts := rules.ApplyOptions{
		ToolSchemaInToolDescription: pr.Config.ToolSchemaInToolDescription,
		CleanToolSchemaExamples:     pr.Config.CleanToolSchemaExamples,
		CollectDebug:                debugEnabled,
		MaxDebugChars:               h.debugRing.MaxSnippetChars(),
		WarnFunc:                    warnFn,
	}

	// Stage 1: Prompt rules cleaning
	working := jsonPayload
	var report rules.RewriteReport
	var diffs []rules.TargetDiff
	if eng != nil && eng.Enabled && len(eng.Rules) > 0 {
		rewritten, rep, d, applyErr := safeApply(eng, working, ctx, opts)
		if applyErr != nil {
			pr.FailedOpen.Add(1)
			h.logger.Printf("[clean] profile=%s proto=%s apply failed (fail-open): %v", pr.Config.Name, proto, applyErr)
			restoreRawBody(r, rawBytes)
			h.recordDebug(pr.Config.Name, proto, r.Method, origPath, upstreamPath, reqModel, r.Header.Get("User-Agent"),
				rules.RewriteReport{}, nil, nil, true, "apply_error", time.Since(start), len(jsonPayload))
			rp.ServeHTTP(w, r)
			return
		}
		working = rewritten
		report = rep
		diffs = d
	}

	// Stage 2: Static bidirectional tool name mapping (fail-open on error)
	var reqMap *toolmap.RequestMap
	if tm != nil && tm.Active() {
		mappedBytes, rm, tmErr := safeApplyToolMap(tm, working, proto, pr.Config.ToolSchemaInToolDescription, pr.Config.CleanToolSchemaExamples, warnFn)
		if tmErr != nil {
			pr.FailedOpen.Add(1)
			h.logger.Printf("[tool_map] profile=%s proto=%s apply failed (fail-open): %v", pr.Config.Name, proto, tmErr)
		} else if rm.HasMappings() {
			working = mappedBytes
			reqMap = rm
		}
	}

	elapsed := time.Since(start)
	bodyModified := report.Changed || reqMap.HasMappings()
	if bodyModified {
		if report.Changed {
			pr.RewrittenTotal.Add(1)
			pr.TotalHits.Add(uint64(report.TotalReplacements))
		}
		if reqMap.HasMappings() {
			pr.ToolMappedTotal.Add(1)
			r = r.WithContext(context.WithValue(r.Context(), restoreCtxKey{}, restoreState{
				protocol: proto,
				reqMap:   reqMap,
			}))
			// Response restoration only decodes gzip/identity; request an uncompressed response so
			// br/zstd/deflate never reach the client with mapped tool names left unrestored.
			r.Header.Set("Accept-Encoding", "identity")
		}
		// Forward rewritten uncompressed JSON bytes cleanly.
		r.Body = io.NopCloser(bytes.NewReader(working))
		r.ContentLength = int64(len(working))
		r.Header.Set("Content-Length", strconv.Itoa(len(working)))
		r.Header.Del("Transfer-Encoding")
		if wasGzip {
			r.Header.Del("Content-Encoding")
		}
		if report.Changed && reqMap.HasMappings() {
			h.logger.Printf("[clean] profile=%s proto=%s model=%s %d rewrite(s) [%s] + toolMap=%d (%.2fms)",
				pr.Config.Name, proto, reqModel, report.TotalReplacements, formatHitSummary(report.Hits), len(reqMap.Forward), float64(elapsed.Microseconds())/1000.0)
		} else if report.Changed {
			h.logger.Printf("[clean] profile=%s proto=%s model=%s %d rewrite(s) [%s] (%.2fms)",
				pr.Config.Name, proto, reqModel, report.TotalReplacements, formatHitSummary(report.Hits), float64(elapsed.Microseconds())/1000.0)
		} else {
			h.logger.Printf("[tool_map] profile=%s proto=%s model=%s mapped=%d tool(s) (%.2fms)",
				pr.Config.Name, proto, reqModel, len(reqMap.Forward), float64(elapsed.Microseconds())/1000.0)
		}
	} else {
		// Unchanged: forward exact original raw bytes (zero re-encoding).
		restoreRawBody(r, rawBytes)
	}

	if debugEnabled {
		var tmCopy map[string]string
		if reqMap.HasMappings() {
			tmCopy = reqMap.Forward
		}
		h.recordDebug(pr.Config.Name, proto, r.Method, origPath, upstreamPath, reqModel, r.Header.Get("User-Agent"),
			report, diffs, tmCopy, false, "", elapsed, len(jsonPayload))
	}

	rp.ServeHTTP(w, r)
}

func safeApplyToolMap(
	tm *toolmap.Mapper,
	payload []byte,
	proto string,
	toolSchema, cleanExamples bool,
	warn func(string),
) (out []byte, rm *toolmap.RequestMap, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			out = payload
			rm = nil
			err = fmt.Errorf("panic recovered: %v", rec)
		}
	}()
	return tm.ApplyToRequestJSON(payload, proto, toolSchema, cleanExamples, warn)
}

func safeApply(
	eng *rules.Engine,
	payload []byte,
	ctx rules.RequestContext,
	opts rules.ApplyOptions,
) (out []byte, report rules.RewriteReport, diffs []rules.TargetDiff, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			out = payload
			report = rules.RewriteReport{Hits: []rules.RuleHit{}}
			diffs = nil
			err = fmt.Errorf("panic recovered: %v", rec)
		}
	}()
	return eng.ApplyToJSON(payload, ctx, opts)
}

func (h *Handler) recordDebug(
	profile, proto, method, path, upstreamPath, model, ua string,
	report rules.RewriteReport,
	diffs []rules.TargetDiff,
	toolMappings map[string]string,
	failedOpen bool,
	failReason string,
	elapsed time.Duration,
	payloadBytes int,
) {
	if !h.debugRing.Enabled() {
		return
	}
	h.debugRing.Record(debugbuf.Entry{
		Timestamp:         time.Now().UTC(),
		Profile:           profile,
		Protocol:          proto,
		Method:            method,
		Path:              path,
		UpstreamPath:      upstreamPath,
		Model:             model,
		UserAgent:         ua,
		Changed:           report.Changed || len(toolMappings) > 0,
		FailedOpen:        failedOpen,
		FailReason:        failReason,
		TotalReplacements: report.TotalReplacements,
		Hits:              report.Hits,
		DurationMs:        float64(elapsed.Microseconds()) / 1000.0,
		PayloadBytes:      payloadBytes,
		Diffs:             diffs,
		ToolMappings:      toolMappings,
	})
}

func restoreRawBody(r *http.Request, raw []byte) {
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))
	r.Header.Set("Content-Length", strconv.Itoa(len(raw)))
	r.Header.Del("Transfer-Encoding")
}

func gunzipLimited(data []byte, maxBytes int64) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	out, err := io.ReadAll(io.LimitReader(gz, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > maxBytes {
		return nil, fmt.Errorf("decompressed body exceeds maxBodyBytes=%d", maxBytes)
	}
	return out, nil
}

func extractModelField(raw []byte) string {
	var head struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return ""
	}
	return head.Model
}

func formatHitSummary(hits []rules.RuleHit) string {
	parts := make([]string, len(hits))
	for i, h := range hits {
		parts[i] = fmt.Sprintf("%s(%d)", h.ID, h.Replacements)
	}
	return strings.Join(parts, ",")
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	b, _ := rules.MarshalNoEscape(map[string]any{
		"error": map[string]any{
			"type":    code,
			"message": msg,
		},
	})
	_, _ = w.Write(b)
}
