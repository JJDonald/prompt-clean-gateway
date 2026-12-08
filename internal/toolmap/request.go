package toolmap

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"prompt-clean-gateway/internal/rules"
)

// ApplyToRequestJSON rewrites tool declarations, tool_choice, historical tool calls,
// and (when Config.RewritePromptRefs is enabled) word-boundary references in system/tool descriptions.
// If no tool names are mapped, the exact original raw slice is returned untouched.
func (m *Mapper) ApplyToRequestJSON(
	raw []byte,
	protocol string,
	toolSchemaInDesc bool,
	cleanSchemaExamples bool,
	warn func(string),
) ([]byte, *RequestMap, error) {
	if !m.Active() {
		return raw, nil, nil
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil || body == nil {
		return raw, nil, err
	}

	// 1. Collect all tool names present in declarations, tool_choice, and history.
	names := collectRequestToolNames(body, protocol)
	// When prompt reference rewriting is enabled, also discover deferred on-demand tools
	// referenced in system prompts (e.g. PI-Desktop's "# On-demand tools") so they are
	// renamed on turn 1 before activation and restored when ToolSearch activates them.
	if m.Config.RewritePromptRefs {
		names = append(names, discoverPromptDeferredToolNames(body, protocol, m)...)
	}
	reqMap := m.ResolveRequestMap(names, warn)
	if !reqMap.HasMappings() {
		return raw, nil, nil
	}

	// 2. Rewrite protocol tool-name fields strictly (plus allowlisted search-tool args/results).
	changed := rewriteRequestToolNames(body, protocol, reqMap.Forward, m.Config.SearchTools)
	out := raw
	if changed {
		enc, err := rules.MarshalNoEscape(body)
		if err != nil {
			return raw, nil, err
		}
		out = enc
	}

	// 3. Optionally rewrite prompt/tool-description references to renamed tools using rules.Engine.
	promptChanged := false
	if m.Config.RewritePromptRefs {
		refEng, err := buildPromptRefEngine(reqMap.Forward)
		if err == nil && refEng != nil {
			rewritten, rep, _, applyErr := refEng.ApplyToJSON(out, rules.RequestContext{
				IngressProtocol: protocol,
			}, rules.ApplyOptions{
				ToolSchemaInToolDescription: toolSchemaInDesc,
				CleanToolSchemaExamples:     cleanSchemaExamples,
				WarnFunc:                    warn,
			})
			if applyErr == nil && rep.Changed {
				out = rewritten
				promptChanged = true
			}
		}
	}

	if !changed && !promptChanged {
		return raw, nil, nil
	}
	return out, reqMap, nil
}

// buildPromptRefEngine constructs a temporary rules.Engine that replaces renamed tool references
// in system, tool_description, and tool_schema_description while avoiding paths and filenames.
func buildPromptRefEngine(forward map[string]string) (*rules.Engine, error) {
	// Sort longest source tool name first so shorter names don't split longer ones.
	origs := make([]string, 0, len(forward))
	for orig := range forward {
		origs = append(origs, orig)
	}
	sort.SliceStable(origs, func(i, j int) bool {
		if len(origs[i]) != len(origs[j]) {
			return len(origs[i]) > len(origs[j])
		}
		return origs[i] < origs[j]
	})

	ruleList := make([]rules.Rule, 0, len(origs))
	for idx, orig := range origs {
		target := forward[orig]
		// Boundary guard: do not match inside file paths (/foo, \foo), identifiers (x_foo, foo_x),
		// or filenames (foo.py), while matching `foo`, foo(...), "foo", and sentence-end "foo.".
		pat := `(?<![/\\A-Za-z0-9_-])` + regexp.QuoteMeta(orig) + `(?![/\\A-Za-z0-9_-]|\.[A-Za-z0-9_])`
		ruleList = append(ruleList, rules.Rule{
			ID:      "toolref-" + itoa(idx),
			Name:    "tool-ref:" + orig,
			Enabled: true,
			Targets: []string{rules.TargetSystem, rules.TargetToolDescription, rules.TargetToolSchemaDesc},
			Action: rules.ActionConfig{
				Type:          rules.ActionReplace,
				Mode:          rules.ModeRegex,
				Pattern:       pat,
				Replacement:   escapePythonReplacement(target),
				CaseSensitive: true,
			},
		})
	}
	return rules.Compile(rules.Settings{Enabled: true, Rules: ruleList})
}

func escapePythonReplacement(s string) string {
	return strings.ReplaceAll(s, `\`, `\\`)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func decodeStr(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

func encodeStr(s string) json.RawMessage {
	b, _ := rules.MarshalNoEscape(s)
	return json.RawMessage(b)
}

func isArray(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '['
}

func isObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

// isAnthropicServerTool skips Anthropic built-in server tools (e.g. web_search_20250305, bash_20250124).
func isAnthropicServerTool(obj map[string]json.RawMessage) bool {
	typ, ok := decodeStr(obj["type"])
	if !ok || typ == "" || typ == "custom" {
		return false
	}
	return true
}

func collectRequestToolNames(body map[string]json.RawMessage, protocol string) []string {
	var names []string
	add := func(n string) {
		if n != "" {
			names = append(names, n)
		}
	}

	// 1. tools[]
	if toolsRaw, ok := body["tools"]; ok && isArray(toolsRaw) {
		collectFromTools(toolsRaw, protocol, add)
	}

	// 2. tool_choice
	if tcRaw, ok := body["tool_choice"]; ok && isObject(tcRaw) {
		var tc map[string]json.RawMessage
		if err := json.Unmarshal(tcRaw, &tc); err == nil {
			if n, ok := decodeStr(tc["name"]); ok {
				add(n)
			}
			if fnRaw, ok := tc["function"]; ok && isObject(fnRaw) {
				var fn map[string]json.RawMessage
				if err := json.Unmarshal(fnRaw, &fn); err == nil {
					if n, ok := decodeStr(fn["name"]); ok {
						add(n)
					}
				}
			}
		}
	}

	// 3. Historical tool calls
	switch protocol {
	case rules.ProtocolChat:
		if msgsRaw, ok := body["messages"]; ok && isArray(msgsRaw) {
			var msgs []json.RawMessage
			if err := json.Unmarshal(msgsRaw, &msgs); err == nil {
				for _, rm := range msgs {
					if !isObject(rm) {
						continue
					}
					var msg map[string]json.RawMessage
					if err := json.Unmarshal(rm, &msg); err != nil {
						continue
					}
					role, _ := decodeStr(msg["role"])
					if role == "assistant" {
						if tcsRaw, ok := msg["tool_calls"]; ok && isArray(tcsRaw) {
							var tcs []json.RawMessage
							if err := json.Unmarshal(tcsRaw, &tcs); err == nil {
								for _, rtc := range tcs {
									var tc map[string]json.RawMessage
									if err := json.Unmarshal(rtc, &tc); err == nil {
										if fnRaw, ok := tc["function"]; ok && isObject(fnRaw) {
											var fn map[string]json.RawMessage
											if err := json.Unmarshal(fnRaw, &fn); err == nil {
												if n, ok := decodeStr(fn["name"]); ok {
													add(n)
												}
											}
										}
									}
								}
							}
						}
						if fcRaw, ok := msg["function_call"]; ok && isObject(fcRaw) {
							var fc map[string]json.RawMessage
							if err := json.Unmarshal(fcRaw, &fc); err == nil {
								if n, ok := decodeStr(fc["name"]); ok {
									add(n)
								}
							}
						}
					} else if role == "tool" {
						if n, ok := decodeStr(msg["name"]); ok {
							add(n)
						}
					}
				}
			}
		}

	case rules.ProtocolAnthropic:
		if msgsRaw, ok := body["messages"]; ok && isArray(msgsRaw) {
			var msgs []json.RawMessage
			if err := json.Unmarshal(msgsRaw, &msgs); err == nil {
				for _, rm := range msgs {
					var msg map[string]json.RawMessage
					if err := json.Unmarshal(rm, &msg); err != nil {
						continue
					}
					cRaw, ok := msg["content"]
					if !ok || !isArray(cRaw) {
						continue
					}
					var blocks []json.RawMessage
					if err := json.Unmarshal(cRaw, &blocks); err != nil {
						continue
					}
					for _, rb := range blocks {
						var blk map[string]json.RawMessage
						if err := json.Unmarshal(rb, &blk); err != nil {
							continue
						}
						btype, _ := decodeStr(blk["type"])
						switch btype {
						case "tool_use", "server_tool_use":
							if n, ok := decodeStr(blk["name"]); ok {
								add(n)
							}
						case "tool_reference":
							if n, ok := decodeStr(blk["tool_name"]); ok {
								add(n)
							}
						}
					}
				}
			}
		}

	default: // responses
		if inpRaw, ok := body["input"]; ok && isArray(inpRaw) {
			var items []json.RawMessage
			if err := json.Unmarshal(inpRaw, &items); err == nil {
				for _, ri := range items {
					var item map[string]json.RawMessage
					if err := json.Unmarshal(ri, &item); err != nil {
						continue
					}
					typ, _ := decodeStr(item["type"])
					if typ == "function_call" || typ == "custom_tool_call" {
						if n, ok := decodeStr(item["name"]); ok {
							add(n)
						}
					}
				}
			}
		}
	}

	return names
}

func collectFromTools(toolsRaw json.RawMessage, protocol string, add func(string)) {
	var tools []json.RawMessage
	if err := json.Unmarshal(toolsRaw, &tools); err != nil {
		return
	}
	for _, rt := range tools {
		if !isObject(rt) {
			continue
		}
		var tool map[string]json.RawMessage
		if err := json.Unmarshal(rt, &tool); err != nil {
			continue
		}
		if protocol == rules.ProtocolAnthropic && isAnthropicServerTool(tool) {
			continue
		}
		typ, _ := decodeStr(tool["type"])
		if typ == "namespace" {
			if childTools, ok := tool["tools"]; ok && isArray(childTools) {
				collectFromTools(childTools, protocol, add)
			}
			continue
		}
		if n, ok := decodeStr(tool["name"]); ok {
			add(n)
		}
		if fnRaw, ok := tool["function"]; ok && isObject(fnRaw) {
			var fn map[string]json.RawMessage
			if err := json.Unmarshal(fnRaw, &fn); err == nil {
				if n, ok := decodeStr(fn["name"]); ok {
					add(n)
				}
			}
		}
		if custRaw, ok := tool["custom"]; ok && isObject(custRaw) {
			var cust map[string]json.RawMessage
			if err := json.Unmarshal(custRaw, &cust); err == nil {
				if n, ok := decodeStr(cust["name"]); ok {
					add(n)
				}
			}
		}
	}
}

func searchToolFieldsByOrigName(searchTools []SearchToolRule) map[string][]string {
	if len(searchTools) == 0 {
		return nil
	}
	m := make(map[string][]string, len(searchTools))
	for _, st := range searchTools {
		m[st.ToolName] = append(m[st.ToolName], st.ArgField)
	}
	return m
}

func rewriteRequestToolNames(body map[string]json.RawMessage, protocol string, fwd map[string]string, searchTools []SearchToolRule) bool {
	changed := false
	searchFields := searchToolFieldsByOrigName(searchTools)

	// 1. tools[]
	if toolsRaw, ok := body["tools"]; ok && isArray(toolsRaw) {
		if newTools, ok := rewriteToolsArray(toolsRaw, protocol, fwd); ok {
			body["tools"] = newTools
			changed = true
		}
	}

	// 2. tool_choice
	if tcRaw, ok := body["tool_choice"]; ok && isObject(tcRaw) {
		var tc map[string]json.RawMessage
		if err := json.Unmarshal(tcRaw, &tc); err == nil {
			tcChanged := false
			if n, ok := decodeStr(tc["name"]); ok {
				if mapped, ok := fwd[n]; ok {
					tc["name"] = encodeStr(mapped)
					tcChanged = true
				}
			}
			if fnRaw, ok := tc["function"]; ok && isObject(fnRaw) {
				var fn map[string]json.RawMessage
				if err := json.Unmarshal(fnRaw, &fn); err == nil {
					if n, ok := decodeStr(fn["name"]); ok {
						if mapped, ok := fwd[n]; ok {
							fn["name"] = encodeStr(mapped)
							if encFn, err := rules.MarshalNoEscape(fn); err == nil {
								tc["function"] = json.RawMessage(encFn)
								tcChanged = true
							}
						}
					}
				}
			}
			if tcChanged {
				if encTC, err := rules.MarshalNoEscape(tc); err == nil {
					body["tool_choice"] = json.RawMessage(encTC)
					changed = true
				}
			}
		}
	}

	// 3. History
	switch protocol {
	case rules.ProtocolChat:
		if msgsRaw, ok := body["messages"]; ok && isArray(msgsRaw) {
			var msgs []json.RawMessage
			if err := json.Unmarshal(msgsRaw, &msgs); err == nil {
				msgsChanged := false
				searchCallIDs := make(map[string]struct{})
				for i, rm := range msgs {
					if !isObject(rm) {
						continue
					}
					var msg map[string]json.RawMessage
					if err := json.Unmarshal(rm, &msg); err != nil {
						continue
					}
					role, _ := decodeStr(msg["role"])
					msgChanged := false
					if role == "assistant" {
						if tcsRaw, ok := msg["tool_calls"]; ok && isArray(tcsRaw) {
							var tcs []json.RawMessage
							if err := json.Unmarshal(tcsRaw, &tcs); err == nil {
								tcsChanged := false
								for j, rtc := range tcs {
									var tc map[string]json.RawMessage
									if err := json.Unmarshal(rtc, &tc); err != nil {
										continue
									}
									if fnRaw, ok := tc["function"]; ok && isObject(fnRaw) {
										var fn map[string]json.RawMessage
										if err := json.Unmarshal(fnRaw, &fn); err == nil {
											fnChanged := false
											origName, hasName := decodeStr(fn["name"])
											if hasName {
												if fields := searchFields[origName]; len(fields) > 0 {
													if callID, ok := decodeStr(tc["id"]); ok && callID != "" {
														searchCallIDs[callID] = struct{}{}
													}
													if argsStr, ok := decodeStr(fn["arguments"]); ok {
														if nextArgs, mod := rewriteJSONArgString(argsStr, fields, fwd); mod {
															fn["arguments"] = encodeStr(nextArgs)
															fnChanged = true
														}
													}
												}
												if mapped, ok := fwd[origName]; ok {
													fn["name"] = encodeStr(mapped)
													fnChanged = true
												}
											}
											if fnChanged {
												if encFn, err := rules.MarshalNoEscape(fn); err == nil {
													tc["function"] = json.RawMessage(encFn)
													if encTC, err := rules.MarshalNoEscape(tc); err == nil {
														tcs[j] = json.RawMessage(encTC)
														tcsChanged = true
													}
												}
											}
										}
									}
								}
								if tcsChanged {
									if encTcs, err := rules.MarshalNoEscape(tcs); err == nil {
										msg["tool_calls"] = json.RawMessage(encTcs)
										msgChanged = true
									}
								}
							}
						}
						if fcRaw, ok := msg["function_call"]; ok && isObject(fcRaw) {
							var fc map[string]json.RawMessage
							if err := json.Unmarshal(fcRaw, &fc); err == nil {
								fcChanged := false
								origName, hasName := decodeStr(fc["name"])
								if hasName {
									if fields := searchFields[origName]; len(fields) > 0 {
										if argsStr, ok := decodeStr(fc["arguments"]); ok {
											if nextArgs, mod := rewriteJSONArgString(argsStr, fields, fwd); mod {
												fc["arguments"] = encodeStr(nextArgs)
												fcChanged = true
											}
										}
									}
									if mapped, ok := fwd[origName]; ok {
										fc["name"] = encodeStr(mapped)
										fcChanged = true
									}
								}
								if fcChanged {
									if encFC, err := rules.MarshalNoEscape(fc); err == nil {
										msg["function_call"] = json.RawMessage(encFC)
										msgChanged = true
									}
								}
							}
						}
					} else if role == "tool" {
						isSearchResult := false
						if callID, ok := decodeStr(msg["tool_call_id"]); ok {
							if _, hit := searchCallIDs[callID]; hit {
								isSearchResult = true
							}
						}
						if n, ok := decodeStr(msg["name"]); ok {
							if len(searchFields[n]) > 0 {
								isSearchResult = true
							}
							if mapped, ok := fwd[n]; ok {
								msg["name"] = encodeStr(mapped)
								msgChanged = true
							}
						}
						if isSearchResult {
							if cRaw, ok := msg["content"]; ok {
								if nextC, mod := rewriteSearchToolResultContent(cRaw, fwd); mod {
									msg["content"] = nextC
									msgChanged = true
								}
							}
						}
					}
					if msgChanged {
						if encM, err := rules.MarshalNoEscape(msg); err == nil {
							msgs[i] = json.RawMessage(encM)
							msgsChanged = true
						}
					}
				}
				if msgsChanged {
					if encMsgs, err := rules.MarshalNoEscape(msgs); err == nil {
						body["messages"] = json.RawMessage(encMsgs)
						changed = true
					}
				}
			}
		}

	case rules.ProtocolAnthropic:
		if msgsRaw, ok := body["messages"]; ok && isArray(msgsRaw) {
			var msgs []json.RawMessage
			if err := json.Unmarshal(msgsRaw, &msgs); err == nil {
				msgsChanged := false
				searchCallIDs := make(map[string]struct{})
				for i, rm := range msgs {
					var msg map[string]json.RawMessage
					if err := json.Unmarshal(rm, &msg); err != nil {
						continue
					}
					cRaw, ok := msg["content"]
					if !ok || !isArray(cRaw) {
						continue
					}
					var blocks []json.RawMessage
					if err := json.Unmarshal(cRaw, &blocks); err != nil {
						continue
					}
					blocksChanged := false
					for j, rb := range blocks {
						var blk map[string]json.RawMessage
						if err := json.Unmarshal(rb, &blk); err != nil {
							continue
						}
						btype, _ := decodeStr(blk["type"])
						blkChanged := false
						switch btype {
						case "tool_use", "server_tool_use":
							if n, ok := decodeStr(blk["name"]); ok {
								if btype == "tool_use" {
									if fields := searchFields[n]; len(fields) > 0 {
										if callID, ok := decodeStr(blk["id"]); ok && callID != "" {
											searchCallIDs[callID] = struct{}{}
										}
										if inpRaw, ok := blk["input"]; ok && isObject(inpRaw) {
											if nextInp, mod := rewriteJSONArgObject(inpRaw, fields, fwd); mod {
												blk["input"] = nextInp
												blkChanged = true
											}
										}
									}
								}
								if mapped, ok := fwd[n]; ok {
									blk["name"] = encodeStr(mapped)
									blkChanged = true
								}
							}
						case "tool_result":
							if len(searchCallIDs) > 0 {
								if callID, ok := decodeStr(blk["tool_use_id"]); ok {
									if _, hit := searchCallIDs[callID]; hit {
										if resRaw, ok := blk["content"]; ok {
											if nextRes, mod := rewriteSearchToolResultContent(resRaw, fwd); mod {
												blk["content"] = nextRes
												blkChanged = true
											}
										}
									}
								}
							}
						case "tool_reference":
							if n, ok := decodeStr(blk["tool_name"]); ok {
								if mapped, ok := fwd[n]; ok {
									blk["tool_name"] = encodeStr(mapped)
									blkChanged = true
								}
							}
						}
						if blkChanged {
							if encB, err := rules.MarshalNoEscape(blk); err == nil {
								blocks[j] = json.RawMessage(encB)
								blocksChanged = true
							}
						}
					}
					if blocksChanged {
						if encBlocks, err := rules.MarshalNoEscape(blocks); err == nil {
							msg["content"] = json.RawMessage(encBlocks)
							if encM, err := rules.MarshalNoEscape(msg); err == nil {
								msgs[i] = json.RawMessage(encM)
								msgsChanged = true
							}
						}
					}
				}
				if msgsChanged {
					if encMsgs, err := rules.MarshalNoEscape(msgs); err == nil {
						body["messages"] = json.RawMessage(encMsgs)
						changed = true
					}
				}
			}
		}

	default: // responses
		if inpRaw, ok := body["input"]; ok && isArray(inpRaw) {
			var items []json.RawMessage
			if err := json.Unmarshal(inpRaw, &items); err == nil {
				itemsChanged := false
				searchCallIDs := make(map[string]struct{})
				for i, ri := range items {
					var item map[string]json.RawMessage
					if err := json.Unmarshal(ri, &item); err != nil {
						continue
					}
					typ, _ := decodeStr(item["type"])
					itemChanged := false
					switch typ {
					case "function_call", "custom_tool_call":
						if n, ok := decodeStr(item["name"]); ok {
							if fields := searchFields[n]; len(fields) > 0 {
								if callID, ok := decodeStr(item["call_id"]); ok && callID != "" {
									searchCallIDs[callID] = struct{}{}
								}
								argKey := "arguments"
								if typ == "custom_tool_call" {
									if _, hasInput := item["input"]; hasInput {
										argKey = "input"
									}
								}
								if argsStr, ok := decodeStr(item[argKey]); ok {
									if nextArgs, mod := rewriteJSONArgString(argsStr, fields, fwd); mod {
										item[argKey] = encodeStr(nextArgs)
										itemChanged = true
									}
								}
							}
							if mapped, ok := fwd[n]; ok {
								item["name"] = encodeStr(mapped)
								itemChanged = true
							}
						}
					case "function_call_output", "custom_tool_call_output":
						if len(searchCallIDs) > 0 {
							if callID, ok := decodeStr(item["call_id"]); ok {
								if _, hit := searchCallIDs[callID]; hit {
									if outRaw, ok := item["output"]; ok {
										if nextOut, mod := rewriteSearchToolResultContent(outRaw, fwd); mod {
											item["output"] = nextOut
											itemChanged = true
										}
									}
								}
							}
						}
					}
					if itemChanged {
						if encI, err := rules.MarshalNoEscape(item); err == nil {
							items[i] = json.RawMessage(encI)
							itemsChanged = true
						}
					}
				}
				if itemsChanged {
					if encItems, err := rules.MarshalNoEscape(items); err == nil {
						body["input"] = json.RawMessage(encItems)
						changed = true
					}
				}
			}
		}
	}

	return changed
}

func rewriteToolsArray(toolsRaw json.RawMessage, protocol string, fwd map[string]string) (json.RawMessage, bool) {
	var tools []json.RawMessage
	if err := json.Unmarshal(toolsRaw, &tools); err != nil {
		return toolsRaw, false
	}
	anyChanged := false
	for i, rt := range tools {
		if !isObject(rt) {
			continue
		}
		var tool map[string]json.RawMessage
		if err := json.Unmarshal(rt, &tool); err != nil {
			continue
		}
		if protocol == rules.ProtocolAnthropic && isAnthropicServerTool(tool) {
			continue
		}
		toolChanged := false
		typ, _ := decodeStr(tool["type"])
		if typ == "namespace" {
			if childRaw, ok := tool["tools"]; ok && isArray(childRaw) {
				if newChildren, ok := rewriteToolsArray(childRaw, protocol, fwd); ok {
					tool["tools"] = newChildren
					toolChanged = true
				}
			}
		} else {
			if n, ok := decodeStr(tool["name"]); ok {
				if mapped, ok := fwd[n]; ok {
					tool["name"] = encodeStr(mapped)
					toolChanged = true
				}
			}
			if fnRaw, ok := tool["function"]; ok && isObject(fnRaw) {
				var fn map[string]json.RawMessage
				if err := json.Unmarshal(fnRaw, &fn); err == nil {
					if n, ok := decodeStr(fn["name"]); ok {
						if mapped, ok := fwd[n]; ok {
							fn["name"] = encodeStr(mapped)
							if encFn, err := rules.MarshalNoEscape(fn); err == nil {
								tool["function"] = json.RawMessage(encFn)
								toolChanged = true
							}
						}
					}
				}
			}
			if custRaw, ok := tool["custom"]; ok && isObject(custRaw) {
				var cust map[string]json.RawMessage
				if err := json.Unmarshal(custRaw, &cust); err == nil {
					if n, ok := decodeStr(cust["name"]); ok {
						if mapped, ok := fwd[n]; ok {
							cust["name"] = encodeStr(mapped)
							if encC, err := rules.MarshalNoEscape(cust); err == nil {
								tool["custom"] = json.RawMessage(encC)
								toolChanged = true
							}
						}
					}
				}
			}
		}
		if toolChanged {
			if encT, err := rules.MarshalNoEscape(tool); err == nil {
				tools[i] = json.RawMessage(encT)
				anyChanged = true
			}
		}
	}
	if !anyChanged {
		return toolsRaw, false
	}
	enc, err := rules.MarshalNoEscape(tools)
	if err != nil {
		return toolsRaw, false
	}
	return json.RawMessage(enc), true
}
