package toolmap

import (
	"encoding/json"
	"sort"
	"strings"

	"prompt-clean-gateway/internal/rules"
)

func isIdentOrPathByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '_' || b == '-' || b == '/' || b == '\\'
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '_'
}

func isLeftToolBoundary(s string, pos int) bool {
	if pos <= 0 {
		return true
	}
	return !isIdentOrPathByte(s[pos-1])
}

func isRightToolBoundary(s string, end int) bool {
	if end >= len(s) {
		return true
	}
	b := s[end]
	if isIdentOrPathByte(b) {
		return false
	}
	// Do not match filename stems like "browser_cdp.py" or "plugin_pi_foo.js",
	// while still matching sentence-end "browser_cdp." or JSON "browser_cdp\".
	if b == '.' && end+1 < len(s) && isWordByte(s[end+1]) {
		return false
	}
	return true
}

// replaceToolTokens replaces standalone tool-name occurrences in text using a single left-to-right
// longest-key-first pass (no chained double-replacements, no regex overhead, zero-alloc on miss).
func replaceToolTokens(text string, table map[string]string) (string, bool) {
	if text == "" || len(table) == 0 {
		return text, false
	}
	// Fast pre-check: collect only keys actually present in text.
	var present []string
	for k := range table {
		if k != "" && strings.Contains(text, k) {
			present = append(present, k)
		}
	}
	if len(present) == 0 {
		return text, false
	}
	sort.SliceStable(present, func(i, j int) bool {
		if len(present[i]) != len(present[j]) {
			return len(present[i]) > len(present[j])
		}
		return present[i] < present[j]
	})

	var sb strings.Builder
	last := 0
	changed := false
	for i := 0; i < len(text); {
		if !isLeftToolBoundary(text, i) {
			i++
			continue
		}
		matchedKey := ""
		for _, k := range present {
			if i+len(k) <= len(text) && text[i:i+len(k)] == k && isRightToolBoundary(text, i+len(k)) {
				matchedKey = k
				break
			}
		}
		if matchedKey != "" {
			if !changed {
				sb.Grow(len(text) + 32)
			}
			sb.WriteString(text[last:i])
			sb.WriteString(table[matchedKey])
			i += len(matchedKey)
			last = i
			changed = true
			continue
		}
		i++
	}
	if !changed {
		return text, false
	}
	sb.WriteString(text[last:])
	return sb.String(), true
}

// rewriteJSONArgString parses a JSON object encoded as a string (Chat/Responses arguments),
// rewrites allowlisted string fields with table, and re-encodes only when changed.
func rewriteJSONArgString(argsJSON string, argFields []string, table map[string]string) (string, bool) {
	if argsJSON == "" || len(argFields) == 0 || len(table) == 0 {
		return argsJSON, false
	}
	// Fast reject before JSON parse.
	hasKey := false
	for k := range table {
		if strings.Contains(argsJSON, k) {
			hasKey = true
			break
		}
	}
	if !hasKey {
		return argsJSON, false
	}
	trimmed := strings.TrimSpace(argsJSON)
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return argsJSON, false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
		return argsJSON, false
	}
	changed := false
	for _, field := range argFields {
		rawVal, ok := obj[field]
		if !ok {
			continue
		}
		val, ok := decodeStr(rawVal)
		if !ok || val == "" {
			continue
		}
		if nextVal, mod := replaceToolTokens(val, table); mod {
			obj[field] = encodeStr(nextVal)
			changed = true
		}
	}
	if !changed {
		return argsJSON, false
	}
	enc, err := rules.MarshalNoEscape(obj)
	if err != nil {
		return argsJSON, false
	}
	return string(enc), true
}

// rewriteJSONArgObject rewrites allowlisted string fields inside an Anthropic tool_use.input object.
func rewriteJSONArgObject(inputRaw json.RawMessage, argFields []string, table map[string]string) (json.RawMessage, bool) {
	if !isObject(inputRaw) || len(argFields) == 0 || len(table) == 0 {
		return inputRaw, false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(inputRaw, &obj); err != nil || obj == nil {
		return inputRaw, false
	}
	changed := false
	for _, field := range argFields {
		rawVal, ok := obj[field]
		if !ok {
			continue
		}
		val, ok := decodeStr(rawVal)
		if !ok || val == "" {
			continue
		}
		if nextVal, mod := replaceToolTokens(val, table); mod {
			obj[field] = encodeStr(nextVal)
			changed = true
		}
	}
	if !changed {
		return inputRaw, false
	}
	enc, err := rules.MarshalNoEscape(obj)
	if err != nil {
		return inputRaw, false
	}
	return json.RawMessage(enc), true
}

// rewriteSearchToolResultContent rewrites tool-name tokens inside historical search-tool result content
// (string or array of text/input_text/output_text blocks).
func rewriteSearchToolResultContent(raw json.RawMessage, table map[string]string) (json.RawMessage, bool) {
	if len(raw) == 0 || len(table) == 0 {
		return raw, false
	}
	if s, ok := decodeStr(raw); ok {
		if next, mod := replaceToolTokens(s, table); mod {
			return encodeStr(next), true
		}
		return raw, false
	}
	if !isArray(raw) {
		return raw, false
	}
	var blocks []json.RawMessage
	if err := json.Unmarshal(raw, &blocks); err != nil {
		return raw, false
	}
	anyChanged := false
	for i, rb := range blocks {
		if !isObject(rb) {
			continue
		}
		var blk map[string]json.RawMessage
		if err := json.Unmarshal(rb, &blk); err != nil {
			continue
		}
		btype, _ := decodeStr(blk["type"])
		if btype != "text" && btype != "input_text" && btype != "output_text" {
			continue
		}
		txt, ok := decodeStr(blk["text"])
		if !ok {
			continue
		}
		if next, mod := replaceToolTokens(txt, table); mod {
			blk["text"] = encodeStr(next)
			if encB, err := rules.MarshalNoEscape(blk); err == nil {
				blocks[i] = json.RawMessage(encB)
				anyChanged = true
			}
		}
	}
	if !anyChanged {
		return raw, false
	}
	enc, err := rules.MarshalNoEscape(blocks)
	if err != nil {
		return raw, false
	}
	return json.RawMessage(enc), true
}

// discoverPromptDeferredToolNames scans system prompt text (such as PI-Desktop's "# On-demand tools")
// for standalone tool names matching Exact keys or PrefixRule.From prefixes so deferred tools not yet
// declared in tools[] can be mapped on turn 1 and restored when ToolSearch activates them.
func discoverPromptDeferredToolNames(body map[string]json.RawMessage, protocol string, m *Mapper) []string {
	if m == nil || !m.Active() {
		return nil
	}
	texts := extractSystemTexts(body, protocol)
	if len(texts) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	add := func(cand string) {
		if cand == "" || len(cand) > MaxToolNameLen {
			return
		}
		if _, ok := seen[cand]; ok {
			return
		}
		seen[cand] = struct{}{}
		out = append(out, cand)
	}

	// Sort exact keys for deterministic ordering.
	exactKeys := make([]string, 0, len(m.Config.Exact))
	for k := range m.Config.Exact {
		exactKeys = append(exactKeys, k)
	}
	sort.Strings(exactKeys)

	for _, txt := range texts {
		if txt == "" {
			continue
		}
		// 1. Exact matches in system prompt
		for _, k := range exactKeys {
			if !strings.Contains(txt, k) {
				continue
			}
			for off := 0; off < len(txt); {
				idx := strings.Index(txt[off:], k)
				if idx < 0 {
					break
				}
				pos := off + idx
				end := pos + len(k)
				if isLeftToolBoundary(txt, pos) && isRightToolBoundary(txt, end) {
					add(k)
					break
				}
				off = pos + 1
			}
		}
		// 2. Prefix matches in system prompt
		for _, p := range m.sortedPrefixes {
			if p.From == "" || !strings.Contains(txt, p.From) {
				continue
			}
			allowDotColon := strings.ContainsAny(p.From, ".:")
			for off := 0; off < len(txt); {
				idx := strings.Index(txt[off:], p.From)
				if idx < 0 {
					break
				}
				pos := off + idx
				off = pos + len(p.From)
				if !isLeftToolBoundary(txt, pos) {
					continue
				}
				end := pos + len(p.From)
				for end < len(txt) && end-pos < MaxToolNameLen {
					b := txt[end]
					if isWordByte(b) || b == '-' {
						end++
						continue
					}
					if allowDotColon && (b == '.' || b == ':') {
						end++
						continue
					}
					break
				}
				// Strip trailing punctuation like "-" or "." or ":".
				for end > pos+len(p.From) {
					last := txt[end-1]
					if last == '-' || last == '.' || last == ':' {
						end--
						continue
					}
					break
				}
				if end > pos && isRightToolBoundary(txt, end) {
					cand := txt[pos:end]
					if m.propose(cand) != cand {
						add(cand)
					}
				}
			}
		}
	}
	return out
}

func extractSystemTexts(body map[string]json.RawMessage, protocol string) []string {
	var texts []string
	collectContent := func(raw json.RawMessage) {
		if s, ok := decodeStr(raw); ok {
			if s != "" {
				texts = append(texts, s)
			}
			return
		}
		if !isArray(raw) {
			return
		}
		var blocks []json.RawMessage
		if err := json.Unmarshal(raw, &blocks); err != nil {
			return
		}
		for _, rb := range blocks {
			if !isObject(rb) {
				continue
			}
			var blk map[string]json.RawMessage
			if err := json.Unmarshal(rb, &blk); err != nil {
				continue
			}
			if s, ok := decodeStr(blk["text"]); ok && s != "" {
				texts = append(texts, s)
			}
		}
	}

	switch protocol {
	case rules.ProtocolChat:
		if msgsRaw, ok := body["messages"]; ok && isArray(msgsRaw) {
			var msgs []json.RawMessage
			if err := json.Unmarshal(msgsRaw, &msgs); err == nil {
				for _, rm := range msgs {
					var msg map[string]json.RawMessage
					if err := json.Unmarshal(rm, &msg); err != nil {
						continue
					}
					role, _ := decodeStr(msg["role"])
					if role == "system" || role == "developer" {
						collectContent(msg["content"])
					}
				}
			}
		}
	case rules.ProtocolAnthropic:
		if sysRaw, ok := body["system"]; ok {
			collectContent(sysRaw)
		}
	default: // responses
		if instRaw, ok := body["instructions"]; ok {
			if s, ok := decodeStr(instRaw); ok && s != "" {
				texts = append(texts, s)
			}
		}
		if inpRaw, ok := body["input"]; ok && isArray(inpRaw) {
			var items []json.RawMessage
			if err := json.Unmarshal(inpRaw, &items); err == nil {
				for _, ri := range items {
					var item map[string]json.RawMessage
					if err := json.Unmarshal(ri, &item); err != nil {
						continue
					}
					role, _ := decodeStr(item["role"])
					if role == "system" || role == "developer" {
						collectContent(item["content"])
					}
				}
			}
		}
	}
	return texts
}
