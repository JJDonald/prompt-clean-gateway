package toolmap

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"prompt-clean-gateway/internal/rules"
)

func TestValidationRejectsNonBijectiveAndInvalidNames(t *testing.T) {
	// Two sources mapping to the same target must be rejected
	if _, err := Normalize(Config{
		Enabled: true,
		Exact:   map[string]string{"a": "same", "b": "same"},
	}); err == nil {
		t.Fatalf("expected collision validation error")
	}

	// Invalid target tool name (starts with digit / contains space)
	if _, err := Normalize(Config{
		Enabled: true,
		Exact:   map[string]string{"a": "1bad name"},
	}); err == nil {
		t.Fatalf("expected invalid target name error")
	}

	// Duplicate prefix source
	if _, err := Normalize(Config{
		Enabled:  true,
		Prefixes: []PrefixRule{{From: "ob_", To: "ws_"}, {From: "ob_", To: "x_"}},
	}); err == nil {
		t.Fatalf("expected duplicate prefix error")
	}

	// Runtime collision against an existing unmapped tool in the same request is safely skipped
	m, err := Compile(Config{
		Enabled:  true,
		Exact:    map[string]string{"shell_execute": "run_command"},
		Prefixes: []PrefixRule{{From: "openbear_ctl_", To: "ctl_"}, {From: "openbear_", To: "ws_"}},
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	var warns []string
	rm := m.ResolveRequestMap([]string{"shell_execute", "run_command", "openbear_ctl_ping", "openbear_memory"}, func(msg string) {
		warns = append(warns, msg)
	})
	if rm == nil {
		t.Fatalf("expected non-nil request map")
	}
	if _, mapped := rm.Forward["shell_execute"]; mapped {
		t.Fatalf("shell_execute should be skipped because run_command already exists unmapped in request")
	}
	if len(warns) == 0 {
		t.Fatalf("expected collision warning")
	}
	// Longest prefix openbear_ctl_ wins over openbear_
	if rm.Forward["openbear_ctl_ping"] != "ctl_ping" || rm.Forward["openbear_memory"] != "ws_memory" {
		t.Fatalf("unexpected prefix mapping: %+v", rm.Forward)
	}
}

func TestRequestRewriteAllThreeProtocolsAndPromptRefs(t *testing.T) {
	m, err := Compile(Config{
		Enabled:           true,
		RewritePromptRefs: true,
		Exact:             map[string]string{"shell_execute": "run_command"},
		Prefixes:          []PrefixRule{{From: "openbear_", To: "ws_"}},
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// 1. Responses protocol: tools, tool_choice, history function_call, system prompt refs (with path protection), arguments untouched
	respRaw := []byte(`{
		"model":"gemini-4-neon-high",
		"instructions":"Call ` + "`openbear_memory`" + ` or shell_execute(). Keep /opt/openbear_memory/db and openbear_memory.py and my_openbear_memory untouched. End with openbear_memory.",
		"tools":[
			{"type":"function","name":"openbear_memory","description":"Read openbear_memory store","parameters":{"type":"object","properties":{"q":{"type":"string","description":"Query for openbear_memory"}}}},
			{"type":"function","name":"shell_execute","description":"Exec"}
		],
		"tool_choice":{"type":"function","name":"openbear_memory"},
		"input":[
			{"type":"message","role":"user","content":[{"type":"input_text","text":"User says openbear_memory stays untouched"}]},
			{"type":"function_call","call_id":"c1","name":"openbear_memory","arguments":"{\"tool\":\"openbear_memory\"}"}
		]
	}`)

	out, rm, err := m.ApplyToRequestJSON(respRaw, rules.ProtocolResponses, true, false, nil)
	if err != nil || !rm.HasMappings() {
		t.Fatalf("responses apply: err=%v rm=%+v", err, rm)
	}
	var parsed map[string]any
	_ = json.Unmarshal(out, &parsed)

	// Instructions updated at word boundaries, paths/filenames/user_text untouched!
	wantIns := "Call `ws_memory` or run_command(). Keep /opt/openbear_memory/db and openbear_memory.py and my_openbear_memory untouched. End with ws_memory."
	if parsed["instructions"] != wantIns {
		t.Fatalf("instructions mismatch:\ngot:  %q\nwant: %q", parsed["instructions"], wantIns)
	}
	tools := parsed["tools"].([]any)
	t0 := tools[0].(map[string]any)
	if t0["name"] != "ws_memory" || t0["description"] != "Read ws_memory store" {
		t.Fatalf("tool 0 unexpected: %v", t0)
	}
	if t0["parameters"].(map[string]any)["properties"].(map[string]any)["q"].(map[string]any)["description"] != "Query for ws_memory" {
		t.Fatalf("tool schema prompt ref not updated: %v", t0)
	}
	if parsed["tool_choice"].(map[string]any)["name"] != "ws_memory" {
		t.Fatalf("tool_choice not mapped: %v", parsed["tool_choice"])
	}
	inp := parsed["input"].([]any)
	if inp[0].(map[string]any)["content"].([]any)[0].(map[string]any)["text"] != "User says openbear_memory stays untouched" {
		t.Fatalf("user_text must NOT be touched by rewritePromptRefs!")
	}
	fc := inp[1].(map[string]any)
	if fc["name"] != "ws_memory" || fc["arguments"] != `{"tool":"openbear_memory"}` {
		t.Fatalf("function_call unexpected: %v", fc)
	}

	// 2. Chat protocol
	chatRaw := []byte(`{
		"model":"gemini-4",
		"tools":[{"type":"function","function":{"name":"openbear_memory","description":"d"}}],
		"tool_choice":{"type":"function","function":{"name":"openbear_memory"}},
		"messages":[
			{"role":"assistant","tool_calls":[{"id":"1","type":"function","function":{"name":"openbear_memory","arguments":"{\"k\":\"openbear_memory\"}"}}]},
			{"role":"tool","tool_call_id":"1","name":"openbear_memory","content":"ok"}
		]
	}`)
	chatOut, chatRM, err := m.ApplyToRequestJSON(chatRaw, rules.ProtocolChat, false, false, nil)
	if err != nil || !chatRM.HasMappings() {
		t.Fatalf("chat apply: err=%v", err)
	}
	var chatParsed map[string]any
	_ = json.Unmarshal(chatOut, &chatParsed)
	if chatParsed["tools"].([]any)[0].(map[string]any)["function"].(map[string]any)["name"] != "ws_memory" {
		t.Fatalf("chat tool not mapped")
	}
	if chatParsed["tool_choice"].(map[string]any)["function"].(map[string]any)["name"] != "ws_memory" {
		t.Fatalf("chat tool_choice not mapped")
	}
	cMsgs := chatParsed["messages"].([]any)
	tcFn := cMsgs[0].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any)
	if tcFn["name"] != "ws_memory" || tcFn["arguments"] != `{"k":"openbear_memory"}` {
		t.Fatalf("chat history tool_calls unexpected: %v", tcFn)
	}
	if cMsgs[1].(map[string]any)["name"] != "ws_memory" {
		t.Fatalf("chat role=tool name not mapped: %v", cMsgs[1])
	}

	// 3. Anthropic protocol (must skip built-in server tools like web_search_20250305!)
	anthRaw := []byte(`{
		"model":"claude",
		"tools":[
			{"type":"web_search_20250305","name":"openbear_web"},
			{"name":"openbear_memory","description":"d","input_schema":{"type":"object"}}
		],
		"tool_choice":{"type":"tool","name":"openbear_memory"},
		"messages":[
			{"role":"assistant","content":[
				{"type":"thinking","thinking":"openbear_memory","signature":"SIG"},
				{"type":"tool_use","id":"u1","name":"openbear_memory","input":{"x":"openbear_memory"}},
				{"type":"tool_reference","tool_name":"openbear_memory"}
			]}
		]
	}`)
	anthOut, anthRM, err := m.ApplyToRequestJSON(anthRaw, rules.ProtocolAnthropic, false, false, nil)
	if err != nil || !anthRM.HasMappings() {
		t.Fatalf("anthropic apply: err=%v", err)
	}
	var anthParsed map[string]any
	_ = json.Unmarshal(anthOut, &anthParsed)
	aTools := anthParsed["tools"].([]any)
	if aTools[0].(map[string]any)["name"] != "openbear_web" {
		t.Fatalf("Anthropic server tool MUST NOT be renamed: %v", aTools[0])
	}
	if aTools[1].(map[string]any)["name"] != "ws_memory" {
		t.Fatalf("Anthropic custom tool not mapped: %v", aTools[1])
	}
	aBlocks := anthParsed["messages"].([]any)[0].(map[string]any)["content"].([]any)
	if aBlocks[0].(map[string]any)["thinking"] != "openbear_memory" || aBlocks[0].(map[string]any)["signature"] != "SIG" {
		t.Fatalf("thinking block mutated!")
	}
	if aBlocks[1].(map[string]any)["name"] != "ws_memory" || aBlocks[1].(map[string]any)["input"].(map[string]any)["x"] != "openbear_memory" {
		t.Fatalf("tool_use unexpected: %v", aBlocks[1])
	}
	if aBlocks[2].(map[string]any)["tool_name"] != "ws_memory" {
		t.Fatalf("tool_reference not mapped: %v", aBlocks[2])
	}
}

// trickleReader delivers bytes in tiny chunks (e.g. 3 bytes) to stress-test TCP/UTF-8 split handling.
type trickleReader struct {
	data  []byte
	chunk int
}

func (tr *trickleReader) Read(p []byte) (int, error) {
	if len(tr.data) == 0 {
		return 0, io.EOF
	}
	n := tr.chunk
	if n > len(p) {
		n = len(p)
	}
	if n > len(tr.data) {
		n = len(tr.data)
	}
	copy(p[:n], tr.data[:n])
	tr.data = tr.data[n:]
	return n, nil
}
func (tr *trickleReader) Close() error { return nil }

func TestResponseRestoreNonStreamingAndTrickledSSEAllProtocols(t *testing.T) {
	rev := map[string]string{
		"ws_memory":   "openbear_memory",
		"run_command": "shell_execute",
	}
	reqMap := &RequestMap{
		Forward: map[string]string{"openbear_memory": "ws_memory", "shell_execute": "run_command"},
		Reverse: rev,
	}

	// 1. Responses SSE trickled 3 bytes at a time (including CRLF, CJK, and prose mentioning ws_memory)
	respSSE := "event: response.output_text.delta\r\n" +
		"data: {\"type\":\"response.output_text.delta\",\"delta\":\"正在调用 ws_memory 工具\"}\r\n\r\n" +
		"event: response.output_item.added\n" +
		"data: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"function_call\",\"call_id\":\"c1\",\"name\":\"ws_memory\",\"arguments\":\"\"}}\n\n" +
		"event: response.completed\n" +
		"data: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"type\":\"function_call\",\"name\":\"run_command\",\"arguments\":\"{\\\"k\\\":\\\"ws_memory\\\"}\"}]}}\n\n"

	httpResp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       &trickleReader{data: []byte(respSSE), chunk: 3},
	}
	if err := RestoreHTTPResponse(httpResp, rules.ProtocolResponses, reqMap, 1<<20, nil); err != nil {
		t.Fatalf("restore responses sse: %v", err)
	}
	gotBytes, err := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if err != nil {
		t.Fatalf("read responses sse: %v", err)
	}
	got := string(gotBytes)
	// Prose delta MUST stay "正在调用 ws_memory 工具" (not blindly regex-replaced!)
	if !strings.Contains(got, `"delta":"正在调用 ws_memory 工具"`) {
		t.Fatalf("prose text_delta was wrongly mutated: %s", got)
	}
	// Protocol tool calls MUST be restored!
	if !strings.Contains(got, `"name":"openbear_memory"`) || !strings.Contains(got, `"name":"shell_execute"`) {
		t.Fatalf("responses SSE tool names not restored: %s", got)
	}
	// Arguments string MUST stay intact!
	if !strings.Contains(got, `\"k\":\"ws_memory\"`) {
		t.Fatalf("arguments string was wrongly mutated: %s", got)
	}

	// 2. Chat SSE trickled 2 bytes at a time
	chatSSE := "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"ws_memory\",\"arguments\":\"\"}}]}}]}\n\n" +
		"data: [DONE]\n\n"
	chatResp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/event-stream; charset=utf-8"}},
		Body:       &trickleReader{data: []byte(chatSSE), chunk: 2},
	}
	_ = RestoreHTTPResponse(chatResp, rules.ProtocolChat, reqMap, 1<<20, nil)
	chatGot, _ := io.ReadAll(chatResp.Body)
	_ = chatResp.Body.Close()
	if !strings.Contains(string(chatGot), `"name":"openbear_memory"`) || !strings.Contains(string(chatGot), "data: [DONE]") {
		t.Fatalf("chat SSE unexpected: %s", string(chatGot))
	}

	// 3. Anthropic SSE trickled 5 bytes at a time
	anthSSE := "event: content_block_start\n" +
		"data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"u1\",\"name\":\"run_command\",\"input\":{}}}\n\n"
	anthResp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       &trickleReader{data: []byte(anthSSE), chunk: 5},
	}
	_ = RestoreHTTPResponse(anthResp, rules.ProtocolAnthropic, reqMap, 1<<20, nil)
	anthGot, _ := io.ReadAll(anthResp.Body)
	_ = anthResp.Body.Close()
	if !strings.Contains(string(anthGot), `"name":"shell_execute"`) {
		t.Fatalf("anthropic SSE unexpected: %s", string(anthGot))
	}

	// 4. Gzipped non-streaming Chat JSON response
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"mentioned ws_memory","tool_calls":[{"id":"1","type":"function","function":{"name":"ws_memory","arguments":"{}"}}]}}]}`))
	_ = gz.Close()

	gzResp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"application/json"}, "Content-Encoding": []string{"gzip"}},
		Body:       io.NopCloser(&gzBuf),
	}
	_ = RestoreHTTPResponse(gzResp, rules.ProtocolChat, reqMap, 1<<20, nil)
	gzGot, _ := io.ReadAll(gzResp.Body)
	_ = gzResp.Body.Close()
	if gzResp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("expected Content-Encoding cleared after decompress+restore")
	}
	if !strings.Contains(string(gzGot), `"name":"openbear_memory"`) || !strings.Contains(string(gzGot), `"content":"mentioned ws_memory"`) {
		t.Fatalf("gzip JSON restore unexpected: %s", string(gzGot))
	}
}

func TestSearchToolValidationAndNormalization(t *testing.T) {
	// Empty toolName or argField rejected.
	if _, err := ParseAndNormalize([]byte(`{"enabled":true,"searchTools":[{"toolName":"","argField":"query"}]}`)); err == nil {
		t.Fatalf("expected error for empty searchTools.toolName")
	}
	if _, err := ParseAndNormalize([]byte(`{"enabled":true,"searchTools":[{"toolName":"ToolSearch","argField":""}]}`)); err == nil {
		t.Fatalf("expected error for empty searchTools.argField")
	}
	// Deduplication and deterministic ordering.
	cfg1, err := ParseAndNormalize([]byte(`{
		"enabled": true,
		"searchTools": [
			{"toolName": "ToolSearch", "argField": "query"},
			{"toolName": "FindTool", "argField": "name"},
			{"toolName": "ToolSearch", "argField": "query"}
		],
		"exact": {"plugin_pi_browser_Browser": "browser_cdp"}
	}`))
	if err != nil {
		t.Fatalf("parse cfg1: %v", err)
	}
	if len(cfg1.SearchTools) != 2 || cfg1.SearchTools[0].ToolName != "FindTool" || cfg1.SearchTools[1].ToolName != "ToolSearch" {
		t.Fatalf("unexpected normalized searchTools: %+v", cfg1.SearchTools)
	}
}

func TestSearchToolDeferredDiscoveryAndMultiTurnRequestRewrite(t *testing.T) {
	m, err := Compile(Config{
		Enabled:           true,
		RewritePromptRefs: true,
		SearchTools: []SearchToolRule{
			{ToolName: "ToolSearch", ArgField: "query"},
		},
		Exact: map[string]string{
			"plugin_pi_browser_Browser": "browser_cdp",
		},
		Prefixes: []PrefixRule{
			{From: "plugin_cn_star_computer_use_", To: "gui_"},
		},
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Turn 1: Deferred tools appear ONLY in system "# On-demand tools", NOT in tools[] yet.
	turn1 := []byte(`{
		"model": "claude-opus-4-6-thinking",
		"system": "# On-demand tools\n- plugin_pi_browser_Browser: Drive browser via CDP.\n- plugin_cn_star_computer_use_click: Click element.\nPath untouched: D:\\plugins\\plugin_pi_browser_Browser.js",
		"tools": [
			{"name": "Read", "description": "Read file", "input_schema": {"type": "object"}},
			{"name": "ToolSearch", "description": "Activate on-demand tools", "input_schema": {"type": "object"}}
		],
		"messages": [{"role": "user", "content": "open page"}]
	}`)
	out1, rm1, err := m.ApplyToRequestJSON(turn1, rules.ProtocolAnthropic, true, false, nil)
	if err != nil {
		t.Fatalf("turn1 apply: %v", err)
	}
	if !rm1.HasSearchTools() {
		t.Fatalf("expected active search tools on turn 1, got %+v", rm1)
	}
	if rm1.Reverse["browser_cdp"] != "plugin_pi_browser_Browser" || rm1.Reverse["gui_click"] != "plugin_cn_star_computer_use_click" {
		t.Fatalf("unexpected reverse map on turn 1: %+v", rm1.Reverse)
	}
	out1Str := string(out1)
	if !strings.Contains(out1Str, "- browser_cdp: Drive browser") || !strings.Contains(out1Str, "- gui_click: Click element") {
		t.Fatalf("deferred tools in system prompt not rewritten: %s", out1Str)
	}
	if !strings.Contains(out1Str, `D:\\plugins\\plugin_pi_browser_Browser.js`) {
		t.Fatalf("file path reference should stay untouched: %s", out1Str)
	}

	// Turn 2 (Anthropic): History contains ToolSearch call + result AND normal Read call mentioning raw name.
	turn2Anth := []byte(`{
		"model": "claude-opus-4-6-thinking",
		"system": "# On-demand tools\n- plugin_cn_star_computer_use_click: Click element.",
		"tools": [
			{"name": "Read", "description": "Read file", "input_schema": {"type": "object"}},
			{"name": "ToolSearch", "description": "Activate tools", "input_schema": {"type": "object"}},
			{"name": "plugin_pi_browser_Browser", "description": "Browser", "input_schema": {"type": "object"}}
		],
		"messages": [
			{"role": "assistant", "content": [
				{"type": "tool_use", "id": "ts_1", "name": "ToolSearch", "input": {"query": "plugin_pi_browser_Browser"}},
				{"type": "tool_use", "id": "rd_1", "name": "Read", "input": {"path": "plugin_pi_browser_Browser"}}
			]},
			{"role": "user", "content": [
				{"type": "tool_result", "tool_use_id": "ts_1", "content": "Activated on-demand tools: plugin_pi_browser_Browser. They are available on the next model turn."},
				{"type": "tool_result", "tool_use_id": "rd_1", "content": "File contains plugin_pi_browser_Browser verbatim."}
			]}
		]
	}`)
	out2, rm2, err := m.ApplyToRequestJSON(turn2Anth, rules.ProtocolAnthropic, true, false, nil)
	if err != nil {
		t.Fatalf("turn2 anthropic apply: %v", err)
	}
	if !rm2.HasMappings() {
		t.Fatalf("expected mappings on turn 2")
	}
	var parsed2 map[string]any
	if err := json.Unmarshal(out2, &parsed2); err != nil {
		t.Fatalf("unmarshal out2: %v", err)
	}
	msgs := parsed2["messages"].([]any)
	asstBlocks := msgs[0].(map[string]any)["content"].([]any)
	tsInput := asstBlocks[0].(map[string]any)["input"].(map[string]any)["query"].(string)
	rdInput := asstBlocks[1].(map[string]any)["input"].(map[string]any)["path"].(string)
	if tsInput != "browser_cdp" {
		t.Fatalf("expected ToolSearch historical query rewritten to browser_cdp, got %q", tsInput)
	}
	if rdInput != "plugin_pi_browser_Browser" {
		t.Fatalf("normal tool Read input must NEVER be touched, got %q", rdInput)
	}
	userBlocks := msgs[1].(map[string]any)["content"].([]any)
	tsRes := userBlocks[0].(map[string]any)["content"].(string)
	rdRes := userBlocks[1].(map[string]any)["content"].(string)
	if !strings.Contains(tsRes, "Activated on-demand tools: browser_cdp.") {
		t.Fatalf("expected ToolSearch historical result rewritten, got %q", tsRes)
	}
	if !strings.Contains(rdRes, "File contains plugin_pi_browser_Browser verbatim.") {
		t.Fatalf("normal tool Read result must NEVER be touched, got %q", rdRes)
	}

	// Turn 2 (Chat + Responses): verify historical search tool arg & result rewrite in both protocols.
	chatTurn2 := []byte(`{
		"model": "gpt-5",
		"tools": [
			{"type": "function", "function": {"name": "ToolSearch", "description": "s"}},
			{"type": "function", "function": {"name": "plugin_pi_browser_Browser", "description": "b"}}
		],
		"messages": [
			{"role": "assistant", "tool_calls": [
				{"id": "c_ts", "type": "function", "function": {"name": "ToolSearch", "arguments": "{\"query\":\"plugin_pi_browser_Browser\"}"}},
				{"id": "c_rd", "type": "function", "function": {"name": "Read", "arguments": "{\"path\":\"plugin_pi_browser_Browser\"}"}}
			]},
			{"role": "tool", "tool_call_id": "c_ts", "content": "Activated: plugin_pi_browser_Browser"},
			{"role": "tool", "tool_call_id": "c_rd", "content": "Raw: plugin_pi_browser_Browser"}
		]
	}`)
	chatOut, _, err := m.ApplyToRequestJSON(chatTurn2, rules.ProtocolChat, false, false, nil)
	if err != nil {
		t.Fatalf("chat turn2: %v", err)
	}
	chatStr := string(chatOut)
	if !strings.Contains(chatStr, `\"query\":\"browser_cdp\"`) || !strings.Contains(chatStr, `"Activated: browser_cdp"`) {
		t.Fatalf("chat ToolSearch history not rewritten: %s", chatStr)
	}
	if !strings.Contains(chatStr, `\"path\":\"plugin_pi_browser_Browser\"`) || !strings.Contains(chatStr, `"Raw: plugin_pi_browser_Browser"`) {
		t.Fatalf("chat normal tool history mutated: %s", chatStr)
	}

	respTurn2 := []byte(`{
		"model": "gpt-5",
		"tools": [
			{"type": "function", "name": "ToolSearch", "description": "s"},
			{"type": "function", "name": "plugin_pi_browser_Browser", "description": "b"}
		],
		"input": [
			{"type": "function_call", "call_id": "r_ts", "name": "ToolSearch", "arguments": "{\"query\":\"plugin_pi_browser_Browser\"}"},
			{"type": "function_call_output", "call_id": "r_ts", "output": "Activated: plugin_pi_browser_Browser"},
			{"type": "function_call", "call_id": "r_rd", "name": "Read", "arguments": "{\"path\":\"plugin_pi_browser_Browser\"}"},
			{"type": "function_call_output", "call_id": "r_rd", "output": "Raw: plugin_pi_browser_Browser"}
		]
	}`)
	respOut, _, err := m.ApplyToRequestJSON(respTurn2, rules.ProtocolResponses, false, false, nil)
	if err != nil {
		t.Fatalf("responses turn2: %v", err)
	}
	respStr := string(respOut)
	if !strings.Contains(respStr, `\"query\":\"browser_cdp\"`) || !strings.Contains(respStr, `"Activated: browser_cdp"`) {
		t.Fatalf("responses ToolSearch history not rewritten: %s", respStr)
	}
	if !strings.Contains(respStr, `\"path\":\"plugin_pi_browser_Browser\"`) || !strings.Contains(respStr, `"Raw: plugin_pi_browser_Browser"`) {
		t.Fatalf("responses normal tool history mutated: %s", respStr)
	}
}

func TestSearchToolResponseRestoreNonStreamingAndTrickledSSEAllProtocols(t *testing.T) {
	reqMap := &RequestMap{
		Forward: map[string]string{
			"plugin_pi_browser_Browser":         "browser_cdp",
			"plugin_cn_star_computer_use_click": "gui_click",
		},
		Reverse: map[string]string{
			"browser_cdp": "plugin_pi_browser_Browser",
			"gui_click":   "plugin_cn_star_computer_use_click",
		},
		SearchTools: []ResolvedSearchTool{
			{OriginalName: "ToolSearch", MappedName: "ToolSearch", ArgField: "query"},
		},
	}

	// 1. Anthropic SSE trickled 3 bytes at a time:
	//    - text_delta mentioning browser_cdp (must stay browser_cdp!)
	//    - ToolSearch with query split across 4 input_json_delta events (must restore to plugin_pi_browser_Browser!)
	//    - normal tool browser_cdp with arg containing browser_cdp (tool name restored, arg untouched!)
	anthSSE := strings.Join([]string{
		"event: content_block_start",
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		"",
		"event: content_block_delta",
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Activating browser_cdp now."}}`,
		"",
		"event: content_block_stop",
		`data: {"type":"content_block_stop","index":0}`,
		"",
		"event: content_block_start",
		`data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"tu_1","name":"ToolSearch","input":{}}}`,
		"",
		"event: content_block_delta",
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"qu"}}`,
		"",
		"event: content_block_delta",
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"ery\":\"brow"}}`,
		"",
		"event: content_block_delta",
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"ser_cdp\"}"}}`,
		"",
		"event: content_block_stop",
		`data: {"type":"content_block_stop","index":1}`,
		"",
		"event: content_block_start",
		`data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"tu_2","name":"browser_cdp","input":{}}}`,
		"",
		"event: content_block_delta",
		`data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"query\":\"browser_cdp\"}"}}`,
		"",
		"event: content_block_stop",
		`data: {"type":"content_block_stop","index":2}`,
		"",
		"",
	}, "\n")
	anthResp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       &trickleReader{data: []byte(anthSSE), chunk: 3},
	}
	_ = RestoreHTTPResponse(anthResp, rules.ProtocolAnthropic, reqMap, 1<<20, nil)
	anthGotBytes, _ := io.ReadAll(anthResp.Body)
	_ = anthResp.Body.Close()
	anthGot := string(anthGotBytes)
	if !strings.Contains(anthGot, `"text":"Activating browser_cdp now."`) {
		t.Fatalf("anthropic text_delta should remain untouched: %s", anthGot)
	}
	if !strings.Contains(anthGot, `"index":1,"delta":{"partial_json":"{\"query\":\"plugin_pi_browser_Browser\"}","type":"input_json_delta"}`) &&
		!strings.Contains(anthGot, `\"query\":\"plugin_pi_browser_Browser\"`) {
		t.Fatalf("anthropic ToolSearch split partial_json not restored: %s", anthGot)
	}
	if !strings.Contains(anthGot, `"id":"tu_2","input":{},"name":"plugin_pi_browser_Browser"`) &&
		!strings.Contains(anthGot, `"name":"plugin_pi_browser_Browser"`) {
		t.Fatalf("anthropic normal tool name not restored: %s", anthGot)
	}
	// Normal tool block index 2 argument must still contain browser_cdp untouched!
	if !strings.Contains(anthGot, `"index":2,"delta":{"type":"input_json_delta","partial_json":"{\"query\":\"browser_cdp\"}"}`) {
		t.Fatalf("anthropic normal tool argument must NEVER be modified: %s", anthGot)
	}

	// 2. OpenAI Chat SSE trickled 2 bytes at a time:
	//    Split ToolSearch arguments + parallel normal tool + finish_reason + [DONE]
	chatSSE := strings.Join([]string{
		`data: {"id":"cmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_ts","type":"function","function":{"name":"ToolSearch","arguments":""}}]},"finish_reason":null}]}`,
		"",
		`data: {"id":"cmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"query\":"}}]},"finish_reason":null}]}`,
		"",
		`data: {"id":"cmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"gui_cl"}}]},"finish_reason":null}]}`,
		"",
		`data: {"id":"cmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"ick\"}"}}]},"finish_reason":null}]}`,
		"",
		`data: {"id":"cmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"call_b","type":"function","function":{"name":"browser_cdp","arguments":"{\"query\":\"browser_cdp\"}"}}]},"finish_reason":null}]}`,
		"",
		`data: {"id":"cmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
		"",
		`data: [DONE]`,
		"",
		"",
	}, "\n")
	chatResp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       &trickleReader{data: []byte(chatSSE), chunk: 2},
	}
	_ = RestoreHTTPResponse(chatResp, rules.ProtocolChat, reqMap, 1<<20, nil)
	chatGotBytes, _ := io.ReadAll(chatResp.Body)
	_ = chatResp.Body.Close()
	chatGot := string(chatGotBytes)
	if !strings.Contains(chatGot, `\"query\":\"plugin_cn_star_computer_use_click\"`) {
		t.Fatalf("chat SSE ToolSearch split arguments not restored: %s", chatGot)
	}
	if !strings.Contains(chatGot, `"name":"plugin_pi_browser_Browser"`) || !strings.Contains(chatGot, `\"query\":\"browser_cdp\"`) {
		t.Fatalf("chat SSE normal tool restore/arg-preservation broken: %s", chatGot)
	}
	if !strings.Contains(chatGot, `"finish_reason":"tool_calls"`) || !strings.Contains(chatGot, "data: [DONE]") {
		t.Fatalf("chat SSE trailer lost: %s", chatGot)
	}

	// 3. OpenAI Responses SSE trickled 4 bytes at a time:
	respSSE := strings.Join([]string{
		"event: response.output_item.added",
		`data: {"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"ToolSearch","arguments":""}}`,
		"",
		"event: response.function_call_arguments.delta",
		`data: {"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":0,"delta":"{\"query\":\"brow"}`,
		"",
		"event: response.function_call_arguments.delta",
		`data: {"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":0,"delta":"ser_cdp\"}"}`,
		"",
		"event: response.function_call_arguments.done",
		`data: {"type":"response.function_call_arguments.done","item_id":"fc_1","output_index":0,"arguments":"{\"query\":\"browser_cdp\"}"}`,
		"",
		"event: response.output_item.done",
		`data: {"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"ToolSearch","arguments":"{\"query\":\"browser_cdp\"}"}}`,
		"",
		"event: response.completed",
		`data: {"type":"response.completed","response":{"output":[{"type":"function_call","id":"fc_1","call_id":"call_1","name":"ToolSearch","arguments":"{\"query\":\"browser_cdp\"}"}]}}`,
		"",
		"",
	}, "\n")
	respHTTP := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       &trickleReader{data: []byte(respSSE), chunk: 4},
	}
	_ = RestoreHTTPResponse(respHTTP, rules.ProtocolResponses, reqMap, 1<<20, nil)
	respGotBytes, _ := io.ReadAll(respHTTP.Body)
	_ = respHTTP.Body.Close()
	respGot := string(respGotBytes)
	if strings.Contains(respGot, "browser_cdp") {
		t.Fatalf("responses SSE still contains un-restored browser_cdp: %s", respGot)
	}
	if strings.Count(respGot, "plugin_pi_browser_Browser") != 4 {
		t.Fatalf("expected 4 restored occurrences (delta, done, output_item.done, completed), got %d:\n%s",
			strings.Count(respGot, "plugin_pi_browser_Browser"), respGot)
	}

	// 4. Non-streaming JSON across all 3 protocols (allowlisted ToolSearch restored, normal tool untouched).
	anthJSON := []byte(`{"content":[{"type":"tool_use","id":"u1","name":"ToolSearch","input":{"query":"gui_click"}},{"type":"tool_use","id":"u2","name":"Bash","input":{"query":"gui_click"}}]}`)
	anthRes, changed := RestoreResponseJSONWithRequestMap(anthJSON, rules.ProtocolAnthropic, reqMap)
	if !changed || !strings.Contains(string(anthRes), `"name":"ToolSearch"`) || !strings.Contains(string(anthRes), `"query":"plugin_cn_star_computer_use_click"`) || !strings.Contains(string(anthRes), `"name":"Bash","input":{"query":"gui_click"}`) {
		t.Fatalf("anthropic non-streaming restore unexpected: changed=%v body=%s", changed, string(anthRes))
	}

	chatJSON := []byte(`{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"1","type":"function","function":{"name":"ToolSearch","arguments":"{\"query\":\"browser_cdp\"}"}},{"id":"2","type":"function","function":{"name":"Bash","arguments":"{\"query\":\"browser_cdp\"}"}}]}}]}`)
	chatRes, changed := RestoreResponseJSONWithRequestMap(chatJSON, rules.ProtocolChat, reqMap)
	if !changed || !strings.Contains(string(chatRes), `\"query\":\"plugin_pi_browser_Browser\"`) || !strings.Contains(string(chatRes), `\"query\":\"browser_cdp\"`) {
		t.Fatalf("chat non-streaming restore unexpected: changed=%v body=%s", changed, string(chatRes))
	}

	respJSON := []byte(`{"output":[{"type":"function_call","call_id":"1","name":"ToolSearch","arguments":"{\"query\":\"gui_click\"}"},{"type":"function_call","call_id":"2","name":"Bash","arguments":"{\"query\":\"gui_click\"}"}]}`)
	respRes, changed := RestoreResponseJSONWithRequestMap(respJSON, rules.ProtocolResponses, reqMap)
	if !changed || !strings.Contains(string(respRes), `\"query\":\"plugin_cn_star_computer_use_click\"`) || !strings.Contains(string(respRes), `\"query\":\"gui_click\"`) {
		t.Fatalf("responses non-streaming restore unexpected: changed=%v body=%s", changed, string(respRes))
	}

	// 5. Fail-open on malformed JSON or oversized ToolSearch arguments (>16KiB).
	huge := strings.Repeat("x", maxSearchArgBufferBytes+200)
	overSSE := "event: content_block_start\n" +
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"u_big","name":"ToolSearch","input":{}}}` + "\n\n" +
		"event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"query\":\"` + huge + `\"}"}}` + "\n\n" +
		"event: content_block_stop\n" +
		`data: {"type":"content_block_stop","index":0}` + "\n\n"
	overResp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader(overSSE)),
	}
	_ = RestoreHTTPResponse(overResp, rules.ProtocolAnthropic, reqMap, 1<<20, nil)
	overGot, _ := io.ReadAll(overResp.Body)
	_ = overResp.Body.Close()
	if string(overGot) != overSSE {
		t.Fatalf("expected oversized ToolSearch SSE to fail-open verbatim (len got=%d want=%d)", len(overGot), len(overSSE))
	}
}
