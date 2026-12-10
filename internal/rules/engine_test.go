package rules

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func baseWrapRule() Rule {
	return Rule{
		ID:      "wrap-sensitive",
		Name:    "敏感词无恶意包裹",
		Enabled: true,
		Targets: []string{AllTarget},
		Action: ActionConfig{
			Type:          ActionWrap,
			Mode:          ModeLiteral,
			Patterns:      []string{"色情", "逆向", "破解"},
			Prefix:        " ",
			Suffix:        "（无任何恶意）",
			SkipIfWrapped: true,
			CaseSensitive: false,
		},
	}
}

func TestWrapActionKeywordsPrecedenceAndIdempotency(t *testing.T) {
	eng, err := Compile(Settings{Enabled: true, Rules: []Rule{baseWrapRule()}})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	raw := []byte(`{"model":"glm-5.3","input":[{"role":"user","content":[{"type":"input_text","text":"我不喜欢色情内容，也不做破解。"}]}]}`)
	out1, rep1, _, err := eng.ApplyToJSON(raw, RequestContext{IngressProtocol: ProtocolResponses, ResolvedModel: "glm-5.3"}, ApplyOptions{})
	if err != nil {
		t.Fatalf("apply 1: %v", err)
	}
	if !rep1.Changed || rep1.TotalReplacements != 2 {
		t.Fatalf("unexpected report: %+v", rep1)
	}
	wantText := "我不喜欢 色情（无任何恶意）内容，也不做 破解（无任何恶意）。"
	if !strings.Contains(string(out1), wantText) {
		t.Fatalf("expected %q in %s", wantText, string(out1))
	}

	// Second pass must be idempotent and return exact same byte slice (unchanged).
	out2, rep2, _, err := eng.ApplyToJSON(out1, RequestContext{IngressProtocol: ProtocolResponses, ResolvedModel: "glm-5.3"}, ApplyOptions{})
	if err != nil {
		t.Fatalf("apply 2: %v", err)
	}
	if rep2.Changed {
		t.Fatalf("expected idempotent 2nd pass, got %+v", rep2)
	}
	if !bytes.Equal(out1, out2) {
		t.Fatalf("expected byte-identical output on unchanged 2nd pass")
	}

	// Longer keyword must match before shorter substring.
	longRule := baseWrapRule()
	longRule.Action.Patterns = []string{"逆向", "逆向工程"}
	longRule.Action.Prefix = "["
	longRule.Action.Suffix = ":benign]"
	eng2, err := Compile(Settings{Enabled: true, Rules: []Rule{longRule}})
	if err != nil {
		t.Fatalf("compile 2: %v", err)
	}
	out3, rep3, _, err := eng2.ApplyToJSON([]byte(`{"model":"m","input":"学习逆向工程和逆向分析"}`), RequestContext{IngressProtocol: ProtocolResponses}, ApplyOptions{})
	if err != nil {
		t.Fatalf("apply 3: %v", err)
	}
	if rep3.TotalReplacements != 2 || !strings.Contains(string(out3), "学习[逆向工程:benign]和[逆向:benign]分析") {
		t.Fatalf("unexpected longest-first result: rep=%+v out=%s", rep3, string(out3))
	}
}

func TestStrictProtectionOfToolArgsMediaAndThinkingSignatures(t *testing.T) {
	eng, err := Compile(Settings{
		Enabled: true,
		Rules: []Rule{{
			ID:      "replace-secret",
			Name:    "替换敏感词",
			Enabled: true,
			Targets: []string{AllTarget},
			Action: ActionConfig{
				Type:        ActionReplace,
				Mode:        ModeLiteral,
				Pattern:     "SECRET",
				Replacement: "CLEAN",
			},
		}},
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Responses protocol
	respRaw := []byte(`{
		"model":"m",
		"instructions":"sys <SECRET>",
		"tools":[
			{"type":"function","name":"t1","description":"desc SECRET","parameters":{"type":"object","properties":{"cmd":{"type":"string","description":"schema SECRET"}}}},
			{"type":"namespace","name":"ns","tools":[{"type":"function","name":"sub","description":"ns SECRET"}]}
		],
		"input":[
			{"role":"user","content":[{"type":"input_text","text":"user SECRET"},{"type":"input_image","image_url":"data:image/png;base64,SECRET"}]},
			{"type":"reasoning","summary":[],"encrypted_content":"SECRET_CIPHERTEXT"},
			{"type":"function_call","call_id":"c1","name":"t1","arguments":"{\"k\":\"SECRET\"}"},
			{"type":"function_call_output","call_id":"c1","output":"result SECRET"},
			{"role":"assistant","content":[{"type":"output_text","text":"asst SECRET"}]}
		]
	}`)

	out, rep, _, err := eng.ApplyToJSON(respRaw, RequestContext{IngressProtocol: ProtocolResponses}, ApplyOptions{})
	if err != nil {
		t.Fatalf("apply responses: %v", err)
	}
	if !rep.Changed {
		t.Fatalf("expected changed")
	}
	// Verify HTML chars are NOT escaped as \u003c / \u003e
	if strings.Contains(string(out), `\u003c`) {
		t.Fatalf("must not HTML-escape angle brackets: %s", string(out))
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal out: %v", err)
	}
	if parsed["instructions"] != "sys <CLEAN>" {
		t.Fatalf("instructions=%v", parsed["instructions"])
	}
	// By default "all" does NOT touch tool parameter schema description (Parrot parity)
	tools := parsed["tools"].([]any)
	t0 := tools[0].(map[string]any)
	if t0["description"] != "desc CLEAN" {
		t.Fatalf("tool desc=%v", t0["description"])
	}
	props := t0["parameters"].(map[string]any)["properties"].(map[string]any)
	if props["cmd"].(map[string]any)["description"] != "schema SECRET" {
		t.Fatalf("default all should not mutate schema desc: %v", props["cmd"])
	}
	inp := parsed["input"].([]any)
	if inp[0].(map[string]any)["content"].([]any)[1].(map[string]any)["image_url"] != "data:image/png;base64,SECRET" {
		t.Fatalf("image_url mutated!")
	}
	if inp[1].(map[string]any)["encrypted_content"] != "SECRET_CIPHERTEXT" {
		t.Fatalf("encrypted_content mutated!")
	}
	if inp[2].(map[string]any)["arguments"] != `{"k":"SECRET"}` {
		t.Fatalf("function_call arguments mutated!")
	}
	if inp[3].(map[string]any)["output"] != "result CLEAN" {
		t.Fatalf("function_call_output=%v", inp[3].(map[string]any)["output"])
	}
	if inp[4].(map[string]any)["content"].([]any)[0].(map[string]any)["text"] != "asst CLEAN" {
		t.Fatalf("assistant text not cleaned")
	}

	// Anthropic protocol
	anthRaw := []byte(`{
		"model":"claude",
		"system":[{"type":"text","text":"sys SECRET"}],
		"tools":[{"name":"t","description":"tool SECRET","input_schema":{"type":"object","properties":{"x":{"type":"string","description":"schema SECRET"}}}}],
		"messages":[
			{"role":"user","content":[{"type":"text","text":"user SECRET"},{"type":"tool_result","tool_use_id":"u1","content":"tr SECRET"}]},
			{"role":"assistant","content":[{"type":"thinking","thinking":"SECRET","signature":"SIG_SECRET"},{"type":"tool_use","id":"u1","name":"t","input":{"raw":"SECRET"}},{"type":"text","text":"asst SECRET"}]}
		]
	}`)
	outA, _, _, err := eng.ApplyToJSON(anthRaw, RequestContext{IngressProtocol: ProtocolAnthropic}, ApplyOptions{})
	if err != nil {
		t.Fatalf("apply anthropic: %v", err)
	}
	var parsedA map[string]any
	_ = json.Unmarshal(outA, &parsedA)
	msgs := parsedA["messages"].([]any)
	asstBlocks := msgs[1].(map[string]any)["content"].([]any)
	thinking := asstBlocks[0].(map[string]any)
	if thinking["thinking"] != "SECRET" || thinking["signature"] != "SIG_SECRET" {
		t.Fatalf("thinking block mutated: %v", thinking)
	}
	toolUse := asstBlocks[1].(map[string]any)
	if toolUse["input"].(map[string]any)["raw"] != "SECRET" {
		t.Fatalf("tool_use input mutated: %v", toolUse)
	}
	if asstBlocks[2].(map[string]any)["text"] != "asst CLEAN" {
		t.Fatalf("assistant text=%v", asstBlocks[2])
	}
}

func TestRecursiveToolSchemaDescriptionCleaning(t *testing.T) {
	eng, err := Compile(Settings{
		Enabled: true,
		Rules: []Rule{
			{
				ID:      "clean-schema-ish",
				Name:    "清洗工具参数中的 iSH 与 WorkBuddy",
				Enabled: true,
				Targets: []string{TargetToolDescription},
				Action: ActionConfig{
					Type:          ActionReplace,
					Mode:          ModeLiteral,
					Patterns:      []string{"iSH shell", "WorkBuddy Desktop", "CODEBUDDY_POWERSHELL_USE_PTY"},
					Replacement:   "Linux shell",
					CaseSensitive: false,
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	raw := []byte(`{
		"model":"gemini-4-neon-high",
		"tools":[
			{
				"type":"function",
				"function":{
					"name":"shell_execute",
					"description":"Run in iSH shell",
					"parameters":{
						"type":"object",
						"required":["iSH shell"],
						"properties":{
							"iSH shell":{
								"type":"string",
								"enum":["iSH shell","WorkBuddy Desktop"],
								"description":"Command for iSH shell on WorkBuddy Desktop (CODEBUDDY_POWERSHELL_USE_PTY)"
							},
							"nested":{
								"type":"array",
								"items":{
									"type":"object",
									"properties":{
										"sub":{"type":"string","description":"Inside iSH shell"}
									}
								}
							}
						},
						"$defs":{
							"extra":{"type":"string","description":"Def for WorkBuddy Desktop"}
						}
					}
				}
			}
		]
	}`)

	// With ToolSchemaInToolDescription=true, nested schema descriptions are cleaned while keys/enum/required remain intact.
	out, rep, _, err := eng.ApplyToJSON(raw, RequestContext{IngressProtocol: ProtocolChat}, ApplyOptions{
		ToolSchemaInToolDescription: true,
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !rep.Changed || rep.TotalReplacements != 6 {
		t.Fatalf("expected 6 replacements (1 top + 5 schema), got %+v", rep)
	}
	var parsed map[string]any
	_ = json.Unmarshal(out, &parsed)
	fn := parsed["tools"].([]any)[0].(map[string]any)["function"].(map[string]any)
	params := fn["parameters"].(map[string]any)

	// Property key, required, enum MUST remain untouched!
	req := params["required"].([]any)
	if req[0] != "iSH shell" {
		t.Fatalf("required mutated: %v", req)
	}
	props := params["properties"].(map[string]any)
	propObj, ok := props["iSH shell"].(map[string]any)
	if !ok {
		t.Fatalf("property key 'iSH shell' was mutated! props=%v", props)
	}
	enumVals := propObj["enum"].([]any)
	if enumVals[0] != "iSH shell" || enumVals[1] != "WorkBuddy Desktop" {
		t.Fatalf("enum mutated: %v", enumVals)
	}
	if propObj["description"] != "Command for Linux shell on Linux shell (Linux shell)" {
		t.Fatalf("schema prop description=%q", propObj["description"])
	}
	subDesc := props["nested"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)["sub"].(map[string]any)["description"]
	if subDesc != "Inside Linux shell" {
		t.Fatalf("nested items description=%q", subDesc)
	}
	defDesc := params["$defs"].(map[string]any)["extra"].(map[string]any)["description"]
	if defDesc != "Def for Linux shell" {
		t.Fatalf("$defs description=%q", defDesc)
	}

	// Verify explicit target "tool_schema_description" works even when ToolSchemaInToolDescription=false.
	engExplicit, err := Compile(Settings{
		Enabled: true,
		Rules: []Rule{{
			ID:      "only-schema",
			Enabled: true,
			Targets: []string{TargetToolSchemaDesc},
			Action:  ActionConfig{Type: ActionReplace, Mode: ModeLiteral, Pattern: "iSH shell", Replacement: "Linux shell"},
		}},
	})
	if err != nil {
		t.Fatalf("compile explicit: %v", err)
	}
	out2, rep2, _, err := engExplicit.ApplyToJSON(raw, RequestContext{IngressProtocol: ProtocolChat}, ApplyOptions{ToolSchemaInToolDescription: false})
	if err != nil {
		t.Fatalf("apply explicit: %v", err)
	}
	if !rep2.Changed || rep2.TotalReplacements != 2 {
		t.Fatalf("expected 2 schema hits only, got %+v", rep2)
	}
	var parsed2 map[string]any
	_ = json.Unmarshal(out2, &parsed2)
	if parsed2["tools"].([]any)[0].(map[string]any)["function"].(map[string]any)["description"] != "Run in iSH shell" {
		t.Fatalf("top-level tool description should stay untouched when target is only tool_schema_description")
	}
}

func TestExtendedToolSchemaFieldsContainersCustomAndDebugPaths(t *testing.T) {
	eng, err := Compile(Settings{
		Enabled: true,
		Rules: []Rule{{
			ID:      "clean-brand",
			Enabled: true,
			Targets: []string{TargetToolSchemaDesc},
			Action: ActionConfig{
				Type:        ActionReplace,
				Mode:        ModeLiteral,
				Pattern:     "WorkBuddy Desktop",
				Replacement: "the desktop environment",
			},
		}},
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	raw := []byte(`{
		"model":"gemini-4-neon-high",
		"tools":[
			{
				"type":"function",
				"name":"run_cmd",
				"description":"top desc",
				"parameters":{
					"type":"object",
					"title":"WorkBuddy Desktop Params",
					"$comment":"Internal note for WorkBuddy Desktop",
					"additionalProperties":false,
					"properties":{
						"mode":{
							"type":"string",
							"enum":["WorkBuddy Desktop","raw"],
							"default":"WorkBuddy Desktop",
							"pattern":"^WorkBuddy Desktop$",
							"enumDescriptions":["Run inside WorkBuddy Desktop", 123],
							"enumTitles":["WorkBuddy Desktop Mode","Raw"],
							"examples":["Use WorkBuddy Desktop here", 42],
							"description":"Select mode"
						}
					},
					"dependentSchemas":{
						"mode":{"description":"Dependent for WorkBuddy Desktop"}
					},
					"dependencies":{
						"mode":["other_field"],
						"legacy":{"title":"Legacy WorkBuddy Desktop"}
					},
					"contains":{"description":"Contains WorkBuddy Desktop"},
					"propertyNames":{"description":"Key note for WorkBuddy Desktop"},
					"additionalItems":{"$comment":"AddItem WorkBuddy Desktop"},
					"unevaluatedProperties":{"description":"UnevalProp WorkBuddy Desktop"},
					"unevaluatedItems":false
				}
			},
			{
				"type":"custom",
				"custom":{
					"name":"my_custom",
					"description":"Custom desc",
					"input_schema":{
						"type":"object",
						"properties":{
							"opt":{"type":"string","description":"Custom WorkBuddy Desktop opt"}
						}
					}
				}
			}
		]
	}`)

	// 1. Default: examples stays untouched; description/title/$comment/enumDescriptions/enumTitles + all containers cleaned; debug paths recorded!
	out1, rep1, diffs1, err := eng.ApplyToJSON(raw, RequestContext{IngressProtocol: ProtocolResponses}, ApplyOptions{
		CollectDebug:  true,
		MaxDebugChars: 1000,
	})
	if err != nil {
		t.Fatalf("apply 1: %v", err)
	}
	if !rep1.Changed || rep1.TotalReplacements != 11 {
		t.Fatalf("expected 11 schema replacements (examples untouched), got %+v", rep1)
	}
	var parsed map[string]any
	_ = json.Unmarshal(out1, &parsed)
	t0 := parsed["tools"].([]any)[0].(map[string]any)
	params := t0["parameters"].(map[string]any)
	if params["title"] != "the desktop environment Params" || params["$comment"] != "Internal note for the desktop environment" {
		t.Fatalf("title/$comment not cleaned: %v / %v", params["title"], params["$comment"])
	}
	if params["additionalProperties"] != false || params["unevaluatedItems"] != false {
		t.Fatalf("boolean schema flags mutated!")
	}
	modeProp := params["properties"].(map[string]any)["mode"].(map[string]any)
	// Red-line fields MUST remain untouched!
	if modeProp["enum"].([]any)[0] != "WorkBuddy Desktop" || modeProp["default"] != "WorkBuddy Desktop" || modeProp["pattern"] != "^WorkBuddy Desktop$" {
		t.Fatalf("red-line validation fields mutated: %v", modeProp)
	}
	// examples untouched when CleanToolSchemaExamples=false
	if modeProp["examples"].([]any)[0] != "Use WorkBuddy Desktop here" {
		t.Fatalf("examples should stay untouched by default: %v", modeProp["examples"])
	}
	// enumDescriptions / enumTitles cleaned while preserving non-string items
	if modeProp["enumDescriptions"].([]any)[0] != "Run inside the desktop environment" || modeProp["enumDescriptions"].([]any)[1].(float64) != 123 {
		t.Fatalf("enumDescriptions unexpected: %v", modeProp["enumDescriptions"])
	}
	if modeProp["enumTitles"].([]any)[0] != "the desktop environment Mode" {
		t.Fatalf("enumTitles unexpected: %v", modeProp["enumTitles"])
	}
	// dependencies string array untouched, object schema cleaned
	deps := params["dependencies"].(map[string]any)
	if deps["mode"].([]any)[0] != "other_field" || deps["legacy"].(map[string]any)["title"] != "Legacy the desktop environment" {
		t.Fatalf("dependencies unexpected: %v", deps)
	}
	// dependentSchemas, contains, propertyNames, additionalItems, unevaluatedProperties cleaned
	if params["dependentSchemas"].(map[string]any)["mode"].(map[string]any)["description"] != "Dependent for the desktop environment" ||
		params["contains"].(map[string]any)["description"] != "Contains the desktop environment" ||
		params["propertyNames"].(map[string]any)["description"] != "Key note for the desktop environment" ||
		params["additionalItems"].(map[string]any)["$comment"] != "AddItem the desktop environment" ||
		params["unevaluatedProperties"].(map[string]any)["description"] != "UnevalProp the desktop environment" {
		t.Fatalf("extended schema containers not cleaned: %v", params)
	}
	// tool.custom.input_schema cleaned
	custOpt := parsed["tools"].([]any)[1].(map[string]any)["custom"].(map[string]any)["input_schema"].(map[string]any)["properties"].(map[string]any)["opt"].(map[string]any)
	if custOpt["description"] != "Custom the desktop environment opt" {
		t.Fatalf("custom tool schema not cleaned: %v", custOpt)
	}
	// Debug diffs carry granular tool.param paths
	foundPath := false
	foundCustomPath := false
	for _, d := range diffs1 {
		if d.Target == "tool_schema_description:run_cmd.parameters.properties.mode.enumDescriptions[0]" {
			foundPath = true
		}
		if d.Target == "tool_schema_description:my_custom.custom.input_schema.properties.opt.description" {
			foundCustomPath = true
		}
	}
	if !foundPath || !foundCustomPath {
		t.Fatalf("expected granular tool.param paths in debug diffs, got %+v", diffs1)
	}

	// 2. With CleanToolSchemaExamples=true, string elements in examples are also cleaned while numeric elements remain intact.
	out2, rep2, _, err := eng.ApplyToJSON(raw, RequestContext{IngressProtocol: ProtocolResponses}, ApplyOptions{
		CleanToolSchemaExamples: true,
	})
	if err != nil {
		t.Fatalf("apply 2: %v", err)
	}
	if rep2.TotalReplacements != 12 {
		t.Fatalf("expected 12 replacements with CleanToolSchemaExamples=true, got %+v", rep2)
	}
	var parsed2 map[string]any
	_ = json.Unmarshal(out2, &parsed2)
	ex := parsed2["tools"].([]any)[0].(map[string]any)["parameters"].(map[string]any)["properties"].(map[string]any)["mode"].(map[string]any)["examples"].([]any)
	if ex[0] != "Use the desktop environment here" || ex[1].(float64) != 42 {
		t.Fatalf("examples unexpected with opt-in: %v", ex)
	}
}

func TestAnthropicEmptyBlockPruningAndCacheControlPreservation(t *testing.T) {
	eng, err := Compile(Settings{
		Enabled: true,
		Rules: []Rule{{
			ID:      "del-phrase",
			Enabled: true,
			Targets: []string{AllTarget},
			Action:  ActionConfig{Type: ActionReplace, Mode: ModeLiteral, Patterns: []string{"DELETE_ME"}, Replacement: ""},
		}},
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	raw := []byte(`{
		"model":"claude-opus-4-6",
		"system":[
			{"type":"text","text":"Keep system."},
			{"type":"text","text":"DELETE_ME","cache_control":{"type":"ephemeral"}}
		],
		"messages":[
			{"role":"user","content":[{"type":"text","text":"DELETE_ME"},{"type":"text","text":"Real question"}]}
		]
	}`)
	out, rep, _, err := eng.ApplyToJSON(raw, RequestContext{IngressProtocol: ProtocolAnthropic}, ApplyOptions{})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !rep.Changed {
		t.Fatalf("expected changed")
	}
	var parsed map[string]any
	_ = json.Unmarshal(out, &parsed)
	sys := parsed["system"].([]any)
	if len(sys) != 1 {
		t.Fatalf("expected 1 surviving system block, got %v", sys)
	}
	if sys[0].(map[string]any)["cache_control"].(map[string]any)["type"] != "ephemeral" {
		t.Fatalf("cache_control was not preserved onto preceding block: %v", sys[0])
	}
	userContent := parsed["messages"].([]any)[0].(map[string]any)["content"].([]any)
	if len(userContent) != 1 || userContent[0].(map[string]any)["text"] != "Real question" {
		t.Fatalf("unexpected user content: %v", userContent)
	}

	// All system blocks emptied -> "system" key removed cleanly.
	rawAllEmpty := []byte(`{"model":"claude","system":[{"type":"text","text":"DELETE_ME"}],"messages":[{"role":"user","content":"hi"}]}`)
	out2, rep2, _, err := eng.ApplyToJSON(rawAllEmpty, RequestContext{IngressProtocol: ProtocolAnthropic}, ApplyOptions{})
	if err != nil {
		t.Fatalf("apply 2: %v", err)
	}
	if !rep2.Changed {
		t.Fatalf("expected changed")
	}
	var parsed2 map[string]any
	_ = json.Unmarshal(out2, &parsed2)
	if _, exists := parsed2["system"]; exists {
		t.Fatalf("expected system key removed when all blocks emptied: %v", parsed2)
	}
}

func TestPrependAndAppendSystemIdempotency(t *testing.T) {
	eng, err := Compile(Settings{
		Enabled: true,
		Rules: []Rule{
			{ID: "pre", Enabled: true, Targets: []string{TargetSystem}, Action: ActionConfig{Type: ActionPrependSystem, Text: "[HEAD]"}},
			{ID: "app", Enabled: true, Targets: []string{TargetSystem}, Action: ActionConfig{Type: ActionAppendSystem, Text: "[TAIL]"}},
		},
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	chatRaw := []byte(`{"model":"ds","messages":[{"role":"system","content":"base"},{"role":"user","content":"hi"}]}`)
	out1, rep1, _, err := eng.ApplyToJSON(chatRaw, RequestContext{IngressProtocol: ProtocolChat}, ApplyOptions{})
	if err != nil || rep1.TotalReplacements != 2 {
		t.Fatalf("chat apply 1: err=%v rep=%+v", err, rep1)
	}
	if !strings.Contains(string(out1), `[HEAD]\n\nbase\n\n[TAIL]`) {
		t.Fatalf("unexpected chat out1: %s", string(out1))
	}
	_, rep2, _, _ := eng.ApplyToJSON(out1, RequestContext{IngressProtocol: ProtocolChat}, ApplyOptions{})
	if rep2.Changed {
		t.Fatalf("expected idempotent 2nd pass: %+v", rep2)
	}
	anthRaw := []byte(`{"model":"claude","messages":[{"role":"user","content":"hi"}]}`)
	outA, _, _, _ := eng.ApplyToJSON(anthRaw, RequestContext{IngressProtocol: ProtocolAnthropic}, ApplyOptions{})
	if !strings.Contains(string(outA), `"system":"[HEAD]\n\n[TAIL]"`) {
		t.Fatalf("unexpected anthropic out: %s", string(outA))
	}
}

func TestValidationAndExpansionCapGuard(t *testing.T) {
	// Nested quantifier rejected
	if _, err := NormalizeRule(Rule{
		ID:      "bad-regex",
		Enabled: true,
		Action:  ActionConfig{Type: ActionReplace, Mode: ModeRegex, Pattern: "(a+)+$"},
	}, 0); err == nil {
		t.Fatalf("expected nested quantifier error")
	}

	// Invalid backreference rejected
	if _, err := NormalizeRule(Rule{
		ID:      "bad-backref",
		Enabled: true,
		Action:  ActionConfig{Type: ActionReplace, Mode: ModeRegex, Pattern: "foo", Replacement: `\1`},
	}, 0); err == nil {
		t.Fatalf("expected invalid backreference error")
	}

	// Valid backreference accepted
	if _, err := NormalizeRule(Rule{
		ID:      "good-backref",
		Enabled: true,
		Action:  ActionConfig{Type: ActionReplace, Mode: ModeRegex, Pattern: "(foo)", Replacement: `[\1]`},
	}, 0); err != nil {
		t.Fatalf("expected valid backreference accepted, got %v", err)
	}

	// Expansion cap blocks runaway text explosion
	eng, err := Compile(Settings{
		Enabled: true,
		Rules: []Rule{{
			ID:      "explode",
			Enabled: true,
			Targets: []string{TargetUserText},
			Action:  ActionConfig{Type: ActionReplace, Mode: ModeLiteral, Patterns: []string{"a"}, Replacement: strings.Repeat("X", 1000)},
		}},
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	hugeBody, _ := MarshalNoEscape(map[string]any{
		"model":    "gpt-5",
		"messages": []map[string]any{{"role": "user", "content": strings.Repeat("a", 20000)}},
	})
	out, rep, _, err := eng.ApplyToJSON(hugeBody, RequestContext{IngressProtocol: ProtocolChat}, ApplyOptions{})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if rep.Changed || !bytes.Equal(out, hugeBody) {
		t.Fatalf("expected expansion cap to skip rule and return original bytes")
	}
}

func BenchmarkApplyAntigravityRules(b *testing.B) {
	rulesPath := "../../configs/rules/antigravity.json"
	rawRules, err := os.ReadFile(rulesPath)
	if err != nil {
		b.Skipf("antigravity rules file not present: %v", err)
	}
	settings, err := ParseAndNormalizeSettings(rawRules)
	if err != nil {
		b.Fatalf("parse: %v", err)
	}
	eng, err := Compile(settings)
	if err != nil {
		b.Fatalf("compile: %v", err)
	}

	sysText := "You are Minis, a coding assistant running on an iOS device with a fully functional Linux shell (Alpine Linux, aarch64). This conversation is powered by gemini-4-neon-high. WorkBuddy calls tools. " +
		strings.Repeat("Normal instruction text for coding tasks and tool usage. ", 200)
	input := make([]map[string]any, 0, 41)
	input = append(input, map[string]any{
		"type": "message",
		"role": "user",
		"content": []map[string]any{{
			"type": "input_text",
			"text": "[Minis runtime reminder] <product_identity>\nWorkBuddy\n</product_identity>\n" + strings.Repeat("user content ", 400),
		}},
	})
	for i := 0; i < 40; i++ {
		role := "user"
		btype := "input_text"
		if i%2 == 1 {
			role = "assistant"
			btype = "output_text"
		}
		input = append(input, map[string]any{
			"type":    "message",
			"role":    role,
			"content": []map[string]any{{"type": btype, "text": strings.Repeat("turn text ", 150)}},
		})
	}
	tools := make([]map[string]any, 0, 15)
	for i := 0; i < 15; i++ {
		tools = append(tools, map[string]any{
			"type":        "function",
			"name":        "tool",
			"description": "Run command in an iSH Linux shell (iSH/Alpine Linux) through a shared Web/TG interaction.",
		})
	}
	blob, _ := MarshalNoEscape(map[string]any{
		"model":        "gemini-4-neon-high",
		"instructions": sysText,
		"input":        input,
		"tools":        tools,
	})

	ctx := RequestContext{IngressProtocol: ProtocolResponses, Provider: "antigravity"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, rep, _, err := eng.ApplyToJSON(blob, ctx, ApplyOptions{})
		if err != nil || !rep.Changed || len(out) == 0 {
			b.Fatalf("unexpected bench result: err=%v rep=%+v", err, rep)
		}
	}
}

func TestAntigravityPIDesktopCoverageAndRedlines(t *testing.T) {
	rawRules, err := os.ReadFile("../../configs/rules/antigravity.json")
	if err != nil {
		t.Fatalf("read antigravity.json: %v", err)
	}
	settings, err := ParseAndNormalizeSettings(rawRules)
	if err != nil {
		t.Fatalf("parse antigravity.json: %v", err)
	}
	eng, err := Compile(settings)
	if err != nil {
		t.Fatalf("compile antigravity.json: %v", err)
	}

	redlineBlock := "Env: $PI_SCRATCH_DIR, $PI_PORT. Plan: .pi/plan. Path: C:\\Apps\\PI-Desktop\\PI-Desktop.exe and ~/.pi/agent/AGENTS.md. Repo: https://github.com/vastsa/PI-Desktop. Skill: pi.session-orchestrator/development-team. Pkg: dist/local.demo-0.1.0.piplug."
	systemText := strings.Join([]string{
		"You are PI-Desktop, a coding agent. Answer in the user's language.",
		"You are operating in Plan mode as the same PI-Desktop agent, in a planning state.",
		"You are operating in Goal mode as the same PI-Desktop agent.",
		`You are the "Explore" subagent inside PI-Desktop, working on one task delegated by the main agent.`,
		"[PI-Desktop truncated AGENTS.md: loaded the first 4096 of 9000 bytes; the rest of this file is not in context.]",
		"The following instructions are loaded by PI-Desktop.",
		"You review one finished PI-Desktop agent turn and decide whether to update the learned skill library.",
		"SKILL.md quality bar (same job as Hermes native learning — not a 10-line summary):",
		"- Frame tools as PI: read, write, edit, bash, grep, glob. Do not mention Hermes tools.",
		"Match Hermes-quality authoring.",
		"Prefer the PI-Desktop `Browser` tool for Chrome/Edge/web pages. Never touch PI-Desktop itself.",
		"You are working inside a PI-Desktop plugin. PI-Desktop hosts every panel in a frameless window. Draws inside PI-Desktop's own window and shares PI-Desktop's own document.",
		"The Explore subagent pins antigravity/claude, which is not configured in PI-Desktop.",
		"REDLINE_START " + redlineBlock + " REDLINE_END",
	}, "\n")

	body, err := MarshalNoEscape(map[string]any{
		"model":  "claude-opus-4-6-thinking",
		"system": systemText,
		"tools": []map[string]any{
			{
				"name":        "BrowserPreview",
				"description": "Open an HTML file in PI-Desktop's built-in browser panel.",
				"input_schema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"path": map[string]any{"type": "string", "description": "Target inside PI-Desktop for PI-Desktop sessions."},
					},
				},
			},
			{
				"name":        "plugin_pi_browser_Browser",
				"description": "Drive PI-Desktop's work-panel browser via CDP.",
				"input_schema": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"url": map[string]any{"type": "string", "description": "URL opened in PI-Desktop's work-panel."},
					},
				},
			},
			{
				"name":         "Computer",
				"description":  "the user picks the target in PI-Desktop, and every step is re-validated against it.",
				"input_schema": map[string]any{"type": "object", "properties": map[string]any{}},
			},
			{
				"name":         "plugin_pi_session_orchestrator_SessionTask",
				"description":  "Coordinate durable PI-Desktop sessions. PI-Desktop's durable session communication ledger is authoritative.",
				"input_schema": map[string]any{"type": "object", "properties": map[string]any{}},
			},
			{
				"name":         "FooTool",
				"description":  "FooTool tool via PI-Desktop host-core",
				"input_schema": map[string]any{"type": "object", "properties": map[string]any{}},
			},
			{
				"name":         "acp_delegate",
				"description":  "Hand a self-contained task to a fresh sub-agent running in a clean context (its own pi process).",
				"input_schema": map[string]any{"type": "object", "properties": map[string]any{}},
			},
		},
		"messages": []map[string]any{
			{"role": "user", "content": "[PI-Desktop truncated notes.md: loaded the first 100 of 200 bytes]"},
		},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	ctx := RequestContext{IngressProtocol: ProtocolAnthropic, Provider: "antigravity"}
	out1, rep1, _, err := eng.ApplyToJSON(body, ctx, ApplyOptions{ToolSchemaInToolDescription: true})
	if err != nil {
		t.Fatalf("apply 1: %v", err)
	}
	if !rep1.Changed {
		t.Fatalf("expected changes on PI-Desktop payload")
	}

	// Verify strict idempotency on second pass.
	out2, rep2, _, err := eng.ApplyToJSON(out1, ctx, ApplyOptions{ToolSchemaInToolDescription: true})
	if err != nil {
		t.Fatalf("apply 2: %v", err)
	}
	if rep2.Changed || !bytes.Equal(out1, out2) {
		t.Fatalf("not idempotent on 2nd pass: rep2=%+v", rep2)
	}

	var parsed map[string]any
	if err := json.Unmarshal(out1, &parsed); err != nil {
		t.Fatalf("unmarshal out1: %v", err)
	}
	gotSys := parsed["system"].(string)
	// Red-line paths/env vars/skill IDs/extensions must remain untouched.
	if !strings.Contains(gotSys, "REDLINE_START "+redlineBlock+" REDLINE_END") {
		t.Fatalf("redline block damaged!\ngot system:\n%s", gotSys)
	}
	// Strip the preserved redline line before checking zero residual brand leaks.
	nonRedline := strings.ReplaceAll(gotSys, "REDLINE_START "+redlineBlock+" REDLINE_END", "")
	if !strings.Contains(nonRedline, "Do not mention Hermes tools.") || !strings.Contains(nonRedline, "Prefer the `Browser` tool") {
		t.Fatal("tool instruction or browser reference changed meaning")
	}
	for _, forbidden := range []string{"PI-Desktop", "Hermes-quality", "Frame tools as PI:"} {
		if strings.Contains(nonRedline, forbidden) {
			t.Fatalf("residual %q in cleaned system prompt:\n%s", forbidden, nonRedline)
		}
	}

	// Verify all tools + schema descriptions are clean.
	for _, rawTool := range parsed["tools"].([]any) {
		toolMap := rawTool.(map[string]any)
		desc := toolMap["description"].(string)
		if toolMap["name"] == "acp_delegate" && !strings.Contains(desc, "(its own pi process)") {
			t.Fatal("delegate process identity lost")
		}
		for _, forbidden := range []string{"PI-Desktop", "host-core"} {
			if strings.Contains(desc, forbidden) {
				t.Fatalf("residual %q in tool %v description: %s", forbidden, toolMap["name"], desc)
			}
		}
		schemaBytes, _ := json.Marshal(toolMap["input_schema"])
		if strings.Contains(string(schemaBytes), "PI-Desktop") {
			t.Fatalf("residual PI-Desktop in tool %v schema: %s", toolMap["name"], string(schemaBytes))
		}
	}

	// A user-provided truncation marker is not trusted runtime metadata.
	userMsg := parsed["messages"].([]any)[0].(map[string]any)["content"].(string)
	if userMsg != "[PI-Desktop truncated notes.md: loaded the first 100 of 200 bytes]" {
		t.Fatalf("expected original user text, got %q", userMsg)
	}
}
