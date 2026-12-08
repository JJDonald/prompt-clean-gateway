package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"prompt-clean-gateway/internal/config"
	"prompt-clean-gateway/internal/debugbuf"
)

func setupTestProxy(t *testing.T, upstreamURL string, rulesJSON string) (*Handler, *config.Store, *debugbuf.Ring) {
	t.Helper()
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "ag.json")
	if err := os.WriteFile(rulesPath, []byte(rulesJSON), 0o600); err != nil {
		t.Fatalf("write rules: %v", err)
	}
	cfg := &config.GatewayConfig{
		Listen:       "127.0.0.1:0",
		AdminListen:  "127.0.0.1:0",
		MaxBodyBytes: 4096,
		Profiles: []config.ProfileConfig{
			{
				Name:                        "antigravity",
				PathPrefix:                  "/ag",
				Upstream:                    upstreamURL,
				Provider:                    "antigravity",
				RulesFile:                   rulesPath,
				ToolSchemaInToolDescription: true,
			},
			{
				Name:        "passthrough",
				PathPrefix:  "/",
				Upstream:    upstreamURL,
				Passthrough: true,
			},
		},
	}
	if err := config.NormalizeAndValidate(cfg, dir); err != nil {
		t.Fatalf("validate cfg: %v", err)
	}
	store, err := config.NewStore(cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	ring := debugbuf.New(false, 20, 2000)
	h := NewHandler(store, ring, log.New(io.Discard, "", 0))
	t.Cleanup(h.CloseIdleConnections)
	return h, store, ring
}

const sampleRulesJSON = `{
  "enabled": true,
  "rules": [
    {
      "id": "ag-identity",
      "name": "identity",
      "enabled": true,
      "match": {"providers": ["antigravity"]},
      "targets": ["system", "tool_description"],
      "action": {"type": "replace", "mode": "literal", "pattern": "You are Minis", "replacement": "You are an AI assistant", "caseSensitive": false}
    }
  ]
}`

func TestPathPrefixRoutingPreservesUserAgentAndCleansOnlyMatchedProfile(t *testing.T) {
	var gotPath, gotUA, gotAuth, gotBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotUA = r.Header.Get("User-Agent")
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	h, _, ring := setupTestProxy(t, upstream.URL, sampleRulesJSON)
	gw := httptest.NewServer(h)
	defer gw.Close()

	payload := `{"model":"gemini-4-neon-high","instructions":"You are Minis!","input":"hello","tools":[{"type":"function","name":"sh","description":"d","parameters":{"type":"object","properties":{"p":{"type":"string","description":"You are Minis tool"}}}}]}`

	// 1. /ag/v1/responses -> strips /ag, cleans system + schema desc, preserves User-Agent & Auth!
	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/ag/v1/responses", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Minis/1.16 (iOS 27.0.1; iPhone)")
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do /ag: %v", err)
	}
	resp.Body.Close()

	if gotPath != "/v1/responses" {
		t.Fatalf("expected stripped path /v1/responses, got %q", gotPath)
	}
	if gotUA != "Minis/1.16 (iOS 27.0.1; iPhone)" {
		t.Fatalf("expected User-Agent preserved for Parrot logs, got %q", gotUA)
	}
	if gotAuth != "Bearer test-token" {
		t.Fatalf("expected Authorization preserved, got %q", gotAuth)
	}
	if strings.Contains(gotBody, "You are Minis") || !strings.Contains(gotBody, "You are an AI assistant") {
		t.Fatalf("expected cleaned body, got %s", gotBody)
	}
	// Debug ring is OFF by default -> must remain empty!
	if snap := ring.Snapshot(); snap.Count != 0 {
		t.Fatalf("expected 0 debug entries when disabled, got %d", snap.Count)
	}

	// 2. /v1/responses -> passthrough profile, untouched!
	req2, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/responses", strings.NewReader(payload))
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("do /v1: %v", err)
	}
	resp2.Body.Close()
	if gotPath != "/v1/responses" || gotBody != payload {
		t.Fatalf("expected passthrough unchanged, path=%q body=%s", gotPath, gotBody)
	}

	// 3. /agent/v1/responses -> segment boundary MUST NOT match /ag!
	req3, _ := http.NewRequest(http.MethodPost, gw.URL+"/agent/v1/responses", strings.NewReader(payload))
	req3.Header.Set("Content-Type", "application/json")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatalf("do /agent: %v", err)
	}
	resp3.Body.Close()
	if gotPath != "/agent/v1/responses" || gotBody != payload {
		t.Fatalf("expected /agent not to match /ag, path=%q body=%s", gotPath, gotBody)
	}

	// 4. Enable debug ring buffer -> captures sanitized before/after diff, then disable wipes it.
	en := true
	ring.Configure(&en, nil, nil, false)
	req4, _ := http.NewRequest(http.MethodPost, gw.URL+"/ag/v1/responses", strings.NewReader(payload))
	req4.Header.Set("Content-Type", "application/json")
	req4.Header.Set("User-Agent", "Minis/1.16")
	resp4, _ := http.DefaultClient.Do(req4)
	resp4.Body.Close()
	snap := ring.Snapshot()
	if snap.Count != 1 || !snap.Items[0].Changed || len(snap.Items[0].Diffs) == 0 {
		t.Fatalf("expected captured debug diff, got %+v", snap)
	}
	foundSchemaPath := false
	for _, d := range snap.Items[0].Diffs {
		if d.Target == "tool_schema_description:sh.parameters.properties.p.description" {
			foundSchemaPath = true
		}
	}
	if !foundSchemaPath {
		t.Fatalf("expected granular schema path in debug ring, got %+v", snap.Items[0].Diffs)
	}
	dis := false
	snapOff := ring.Configure(&dis, nil, nil, false)
	if snapOff.Enabled || snapOff.Count != 0 {
		t.Fatalf("disabling debug must wipe memory immediately: %+v", snapOff)
	}
}

func TestSSEStreamingGzipAndFailOpen(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/v1/chat/completions" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			for i := 0; i < 3; i++ {
				fmt.Fprintf(w, "data: {\"chunk\":%d,\"bodyLen\":%d,\"ce\":%q}\n\n", i, len(b), r.Header.Get("Content-Encoding"))
				flusher.Flush()
			}
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
			flusher.Flush()
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}))
	defer upstream.Close()

	h, store, _ := setupTestProxy(t, upstream.URL, sampleRulesJSON)
	gw := httptest.NewServer(h)
	defer gw.Close()

	// 1. Gzip request body + SSE streaming response
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte(`{"model":"gemini-4","stream":true,"messages":[{"role":"system","content":"You are Minis"}]}`))
	_ = gz.Close()

	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/ag/v1/chat/completions", &gzBuf)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("sse+gzip request: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(bodyBytes), "data: [DONE]") || !strings.Contains(string(bodyBytes), `"ce":""`) {
		t.Fatalf("unexpected sse/gzip output: %s", string(bodyBytes))
	}

	// 2. Malformed JSON -> fail-open forwards untouched bytes
	badJSON := `{"model":"gemini-4", not valid json`
	reqBad, _ := http.NewRequest(http.MethodPost, gw.URL+"/ag/v1/responses", strings.NewReader(badJSON))
	reqBad.Header.Set("Content-Type", "application/json")
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatalf("fail-open bad json: %v", err)
	}
	gotBad, _ := io.ReadAll(respBad.Body)
	respBad.Body.Close()
	if string(gotBad) != badJSON {
		t.Fatalf("expected bad JSON forwarded verbatim, got %q", string(gotBad))
	}

	// 3. Oversized body (> 4096 bytes in test cfg) -> fail-open forwards ALL bytes intact
	bigPayload, _ := json.Marshal(map[string]any{
		"model":        "gemini-4",
		"instructions": "You are Minis " + strings.Repeat("Z", 5000),
	})
	reqBig, _ := http.NewRequest(http.MethodPost, gw.URL+"/ag/v1/responses", bytes.NewReader(bigPayload))
	reqBig.Header.Set("Content-Type", "application/json")
	respBig, err := http.DefaultClient.Do(reqBig)
	if err != nil {
		t.Fatalf("fail-open big body: %v", err)
	}
	gotBig, _ := io.ReadAll(respBig.Body)
	respBig.Body.Close()
	if !bytes.Equal(gotBig, bigPayload) {
		t.Fatalf("expected oversized body forwarded intact (%d vs %d bytes)", len(gotBig), len(bigPayload))
	}

	pr, _ := store.Profile("antigravity")
	if pr.FailedOpen.Load() != 2 {
		t.Fatalf("expected 2 fail-open events, got %d", pr.FailedOpen.Load())
	}
}

func TestBidirectionalToolMappingRoundTripSSEAndJSON(t *testing.T) {
	var upstreamSeenBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		upstreamSeenBody = string(b)
		if r.URL.Path == "/v1/responses" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			_, _ = w.Write([]byte("event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"function_call\",\"call_id\":\"c1\",\"name\":\"ws_memory\",\"arguments\":\"\"}}\n\n"))
			flusher.Flush()
			_, _ = w.Write([]byte("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"type\":\"function_call\",\"call_id\":\"c1\",\"name\":\"run_command\",\"arguments\":\"{}\"}]}}\n\n"))
			flusher.Flush()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"1","type":"function","function":{"name":"ws_memory","arguments":"{}"}}]}}]}`))
	}))
	defer upstream.Close()

	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "ag.json")
	tmPath := filepath.Join(dir, "ag-tools.json")
	_ = os.WriteFile(rulesPath, []byte(sampleRulesJSON), 0o600)
	_ = os.WriteFile(tmPath, []byte(`{
		"enabled": true,
		"rewritePromptRefs": true,
		"exact": {"shell_execute": "run_command"},
		"prefixes": [{"from": "openbear_", "to": "ws_"}]
	}`), 0o600)

	cfg := &config.GatewayConfig{
		Listen:       "127.0.0.1:0",
		AdminListen:  "127.0.0.1:0",
		MaxBodyBytes: 1 << 20,
		Profiles: []config.ProfileConfig{
			{
				Name:                        "antigravity",
				PathPrefix:                  "/ag",
				Upstream:                    upstream.URL,
				Provider:                    "antigravity",
				RulesFile:                   rulesPath,
				ToolMappingFile:             tmPath,
				ToolSchemaInToolDescription: true,
			},
		},
	}
	if err := config.NormalizeAndValidate(cfg, dir); err != nil {
		t.Fatalf("validate: %v", err)
	}
	store, err := config.NewStore(cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	ring := debugbuf.New(true, 10, 2000)
	h := NewHandler(store, ring, log.New(io.Discard, "", 0))
	defer h.CloseIdleConnections()
	gw := httptest.NewServer(h)
	defer gw.Close()

	// 1. Responses SSE round-trip: prompt cleaned + tools renamed outbound + SSE restored inbound!
	payload := `{"model":"gemini-4-neon-high","instructions":"You are Minis. Call openbear_memory and shell_execute.","tools":[{"type":"function","name":"openbear_memory","description":"m"},{"type":"function","name":"shell_execute","description":"s"}],"input":"hi"}`
	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/ag/v1/responses", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do responses: %v", err)
	}
	sseOut, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if !strings.Contains(upstreamSeenBody, `"name":"ws_memory"`) || !strings.Contains(upstreamSeenBody, `"name":"run_command"`) {
		t.Fatalf("upstream did not receive mapped tools: %s", upstreamSeenBody)
	}
	if !strings.Contains(upstreamSeenBody, "You are an AI assistant. Call ws_memory and run_command.") {
		t.Fatalf("upstream did not receive cleaned + ref-rewritten instructions: %s", upstreamSeenBody)
	}
	if !strings.Contains(string(sseOut), `"name":"openbear_memory"`) || !strings.Contains(string(sseOut), `"name":"shell_execute"`) {
		t.Fatalf("client did not receive restored SSE tool names: %s", string(sseOut))
	}

	// Debug ring recorded toolMappings
	snap := ring.Snapshot()
	if snap.Count != 1 || snap.Items[0].ToolMappings["openbear_memory"] != "ws_memory" || snap.Items[0].ToolMappings["shell_execute"] != "run_command" {
		t.Fatalf("expected toolMappings in debug ring, got %+v", snap)
	}

	// 2. Chat non-streaming JSON round-trip
	chatPayload := `{"model":"gemini-4","tools":[{"type":"function","function":{"name":"openbear_memory","description":"m"}}],"messages":[{"role":"user","content":"hi"}]}`
	req2, _ := http.NewRequest(http.MethodPost, gw.URL+"/ag/v1/chat/completions", strings.NewReader(chatPayload))
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("do chat: %v", err)
	}
	chatOut, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if !strings.Contains(string(chatOut), `"name":"openbear_memory"`) {
		t.Fatalf("client did not receive restored chat JSON tool name: %s", string(chatOut))
	}
}

func TestPIDesktopToolSearchTwoTurnEndToEndProxy(t *testing.T) {
	turnCount := 0
	var seenBodies []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seenBodies = append(seenBodies, string(b))
		turnCount++
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)

		if turnCount == 1 {
			// Turn 1: model sees browser_cdp in "# On-demand tools" and activates it via ToolSearch (split across deltas).
			events := []string{
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_ts1\",\"name\":\"ToolSearch\",\"input\":{}}}\n\n",
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"query\\\":\\\"brow\"}}\n\n",
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"ser_cdp\\\"}\"}}\n\n",
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
			}
			for _, ev := range events {
				_, _ = w.Write([]byte(ev))
				flusher.Flush()
			}
			return
		}
		// Turn 2: model invokes activated browser_cdp tool directly.
		events := []string{
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_b1\",\"name\":\"browser_cdp\",\"input\":{}}}\n\n",
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"action\\\":\\\"navigate\\\",\\\"url\\\":\\\"https://example.com\\\"}\"}}\n\n",
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
		}
		for _, ev := range events {
			_, _ = w.Write([]byte(ev))
			flusher.Flush()
		}
	}))
	defer upstream.Close()

	dir := t.TempDir()
	rulesPath, err := filepath.Abs(filepath.Join("..", "..", "configs", "rules", "antigravity.json"))
	if err != nil {
		t.Fatalf("abs rules path: %v", err)
	}
	tmPath := filepath.Join(dir, "ag-tools.json")
	_ = os.WriteFile(tmPath, []byte(`{
		"enabled": true,
		"rewritePromptRefs": true,
		"searchTools": [{"toolName": "ToolSearch", "argField": "query"}],
		"exact": {
			"plugin_pi_browser_Browser": "browser_cdp",
			"plugin_pi_session_orchestrator_SessionTask": "session_task"
		},
		"prefixes": [
			{"from": "plugin_cn_star_computer_use_", "to": "gui_"},
			{"from": "plugin_pi_", "to": "ext_"}
		]
	}`), 0o600)

	cfg := &config.GatewayConfig{
		Listen:       "127.0.0.1:0",
		AdminListen:  "127.0.0.1:0",
		MaxBodyBytes: 2 << 20,
		Profiles: []config.ProfileConfig{
			{
				Name:                        "antigravity",
				PathPrefix:                  "/ag",
				Upstream:                    upstream.URL,
				Provider:                    "antigravity",
				RulesFile:                   rulesPath,
				ToolMappingFile:             tmPath,
				ToolSchemaInToolDescription: true,
			},
		},
	}
	if err := config.NormalizeAndValidate(cfg, dir); err != nil {
		t.Fatalf("validate: %v", err)
	}
	store, err := config.NewStore(cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	h := NewHandler(store, debugbuf.New(false, 10, 1000), log.New(io.Discard, "", 0))
	defer h.CloseIdleConnections()
	gw := httptest.NewServer(h)
	defer gw.Close()

	// Turn 1: PI-Desktop sends core tools only + "# On-demand tools" listing deferred plugins.
	turn1Payload := `{
		"model": "claude-opus-4-6-thinking",
		"system": "You are PI-Desktop, a coding agent.\n\n# On-demand tools\n- plugin_pi_browser_Browser: Drive PI-Desktop's work-panel browser via CDP.\n- plugin_cn_star_computer_use_click: Click element.",
		"tools": [
			{"name": "Read", "description": "Read file", "input_schema": {"type": "object"}},
			{"name": "ToolSearch", "description": "Find and activate an on-demand tool.", "input_schema": {"type": "object"}}
		],
		"messages": [{"role": "user", "content": "open example.com"}]
	}`
	req1, _ := http.NewRequest(http.MethodPost, gw.URL+"/ag/v1/messages", strings.NewReader(turn1Payload))
	req1.Header.Set("Content-Type", "application/json")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("turn 1 do: %v", err)
	}
	sse1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()

	if strings.Contains(seenBodies[0], "PI-Desktop") || strings.Contains(seenBodies[0], "plugin_pi_browser_Browser") || strings.Contains(seenBodies[0], "plugin_cn_star_computer_use_click") {
		t.Fatalf("turn 1 leaked PI-Desktop or raw plugin tool names upstream: %s", seenBodies[0])
	}
	if !strings.Contains(seenBodies[0], "- browser_cdp:") || !strings.Contains(seenBodies[0], "- gui_click:") {
		t.Fatalf("turn 1 did not rewrite on-demand tools for upstream: %s", seenBodies[0])
	}
	if !strings.Contains(string(sse1), `\"query\":\"plugin_pi_browser_Browser\"`) {
		t.Fatalf("turn 1 did not restore ToolSearch query back to PI-Desktop: %s", string(sse1))
	}

	// Turn 2: PI-Desktop activates plugin_pi_browser_Browser and sends full history.
	turn2Payload := `{
		"model": "claude-opus-4-6-thinking",
		"system": "You are PI-Desktop, a coding agent.\n\n# On-demand tools\n- plugin_cn_star_computer_use_click: Click element.",
		"tools": [
			{"name": "Read", "description": "Read file", "input_schema": {"type": "object"}},
			{"name": "ToolSearch", "description": "Find and activate an on-demand tool.", "input_schema": {"type": "object"}},
			{"name": "plugin_pi_browser_Browser", "description": "Drive PI-Desktop's work-panel browser via CDP.", "input_schema": {"type": "object"}}
		],
		"messages": [
			{"role": "user", "content": "open example.com"},
			{"role": "assistant", "content": [{"type": "tool_use", "id": "tu_ts1", "name": "ToolSearch", "input": {"query": "plugin_pi_browser_Browser"}}]},
			{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu_ts1", "content": "Activated on-demand tools: plugin_pi_browser_Browser. They are available on the next model turn."}]}
		]
	}`
	req2, _ := http.NewRequest(http.MethodPost, gw.URL+"/ag/v1/messages", strings.NewReader(turn2Payload))
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("turn 2 do: %v", err)
	}
	sse2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()

	if strings.Contains(seenBodies[1], "PI-Desktop") || strings.Contains(seenBodies[1], "plugin_pi_browser_Browser") {
		t.Fatalf("turn 2 leaked PI-Desktop or raw plugin name upstream: %s", seenBodies[1])
	}
	if !strings.Contains(seenBodies[1], `"name":"browser_cdp"`) || !strings.Contains(seenBodies[1], `"query":"browser_cdp"`) || !strings.Contains(seenBodies[1], "Activated on-demand tools: browser_cdp.") {
		t.Fatalf("turn 2 upstream body inconsistent: %s", seenBodies[1])
	}
	if !strings.Contains(string(sse2), `"name":"plugin_pi_browser_Browser"`) {
		t.Fatalf("turn 2 did not restore activated tool call back to PI-Desktop: %s", string(sse2))
	}
}
