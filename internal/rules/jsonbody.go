package rules

import (
	"bytes"
	"encoding/json"
	"strings"
)

var (
	textOnlyTypes      = map[string]bool{"text": true}
	respUserTypes      = map[string]bool{"input_text": true, "text": true}
	respAssistantTypes = map[string]bool{"output_text": true, "text": true}
	respToolTypes      = map[string]bool{"input_text": true, "output_text": true, "text": true}
	roleToTarget       = map[string]string{
		"system":    TargetSystem,
		"developer": TargetSystem,
		"user":      TargetUserText,
		"assistant": TargetAssistantText,
		"tool":      TargetToolResultText,
	}
)

type diffCollector struct {
	enabled  bool
	maxChars int
	order    []string
	byTarget map[string]*TargetDiff
}

func newDiffCollector(enabled bool, maxChars int) *diffCollector {
	if !enabled {
		return nil
	}
	if maxChars <= 0 {
		maxChars = 4000
	}
	return &diffCollector{
		enabled:  true,
		maxChars: maxChars,
		byTarget: make(map[string]*TargetDiff),
	}
}

func (dc *diffCollector) record(target, before, after string) {
	if dc == nil || !dc.enabled || before == after {
		return
	}
	existing, ok := dc.byTarget[target]
	if !ok {
		dc.order = append(dc.order, target)
		dc.byTarget[target] = &TargetDiff{
			Target: target,
			Before: truncateRunes(before, dc.maxChars),
			After:  truncateRunes(after, dc.maxChars),
		}
		return
	}
	if len([]rune(existing.After)) < dc.maxChars {
		existing.Before = truncateRunes(existing.Before+"\n---\n"+before, dc.maxChars)
		existing.After = truncateRunes(existing.After+"\n---\n"+after, dc.maxChars)
	}
}

func (dc *diffCollector) diffs() []TargetDiff {
	if dc == nil || len(dc.order) == 0 {
		return nil
	}
	out := make([]TargetDiff, 0, len(dc.order))
	for _, t := range dc.order {
		out = append(out, *dc.byTarget[t])
	}
	return out
}

func decodeJSONString(raw json.RawMessage) (string, bool) {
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

func encodeJSONString(s string) json.RawMessage {
	b, _ := MarshalNoEscape(s)
	return json.RawMessage(b)
}

func isJSONArray(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '['
}

func isJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

// --- Parse-once, mutate-in-memory, serialize-dirty-once JSON document ---

type contentKind uint8

const (
	contentOpaque contentKind = iota
	contentString
	contentArray
)

type parsedBlock struct {
	raw          json.RawMessage
	isString     bool
	strVal       string
	isObj        bool
	fields       map[string]json.RawMessage
	btype        string
	hasText      bool
	text         string
	isToolResult bool
	trContent    *parsedContent
	dirty        bool
}

func (b *parsedBlock) serialize() json.RawMessage {
	if !b.dirty {
		return b.raw
	}
	if b.isString {
		return encodeJSONString(b.strVal)
	}
	if b.isObj {
		if b.hasText {
			b.fields["text"] = encodeJSONString(b.text)
		}
		if b.isToolResult && b.trContent != nil && b.trContent.dirty {
			b.fields["content"] = b.trContent.serialize()
		}
		if enc, err := MarshalNoEscape(b.fields); err == nil {
			return json.RawMessage(enc)
		}
	}
	return b.raw
}

type parsedContent struct {
	raw    json.RawMessage
	kind   contentKind
	strVal string
	blocks []parsedBlock
	dirty  bool
}

func parseContent(raw json.RawMessage, allowedTypes map[string]bool, parseToolResults bool) *parsedContent {
	if s, ok := decodeJSONString(raw); ok {
		return &parsedContent{raw: raw, kind: contentString, strVal: s}
	}
	if !isJSONArray(raw) {
		return &parsedContent{raw: raw, kind: contentOpaque}
	}
	var rawBlocks []json.RawMessage
	if err := json.Unmarshal(raw, &rawBlocks); err != nil {
		return &parsedContent{raw: raw, kind: contentOpaque}
	}
	blocks := make([]parsedBlock, len(rawBlocks))
	for i, rb := range rawBlocks {
		if s, ok := decodeJSONString(rb); ok {
			blocks[i] = parsedBlock{raw: rb, isString: true, strVal: s}
			continue
		}
		if !isJSONObject(rb) {
			blocks[i] = parsedBlock{raw: rb}
			continue
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(rb, &obj); err != nil {
			blocks[i] = parsedBlock{raw: rb}
			continue
		}
		btype, _ := decodeJSONString(obj["type"])
		if allowedTypes[btype] {
			if txt, ok := decodeJSONString(obj["text"]); ok {
				blocks[i] = parsedBlock{
					raw:     rb,
					isObj:   true,
					fields:  obj,
					btype:   btype,
					hasText: true,
					text:    txt,
				}
				continue
			}
		}
		if parseToolResults && btype == "tool_result" {
			if trRaw, ok := obj["content"]; ok {
				blocks[i] = parsedBlock{
					raw:          rb,
					isObj:        true,
					fields:       obj,
					btype:        btype,
					isToolResult: true,
					trContent:    parseContent(trRaw, textOnlyTypes, false),
				}
				continue
			}
		}
		// Untouched block types (thinking, tool_use, image, etc.): keep raw bytes only.
		blocks[i] = parsedBlock{raw: rb}
	}
	return &parsedContent{raw: raw, kind: contentArray, blocks: blocks}
}

func (c *parsedContent) serialize() json.RawMessage {
	if !c.dirty {
		return c.raw
	}
	switch c.kind {
	case contentString:
		return encodeJSONString(c.strVal)
	case contentArray:
		out := make([]json.RawMessage, len(c.blocks))
		for i := range c.blocks {
			out[i] = c.blocks[i].serialize()
		}
		if enc, err := MarshalNoEscape(out); err == nil {
			return json.RawMessage(enc)
		}
	}
	return c.raw
}

func (c *parsedContent) applyRule(
	rule *CompiledRule,
	target string,
	allowedTypes map[string]bool,
	warned map[string]struct{},
	warn func(string),
	pruneEmptied bool,
	allowEmptyList bool,
	dc *diffCollector,
) int {
	if c == nil {
		return 0
	}
	switch c.kind {
	case contentString:
		newText, count := applyRuleToText(rule, c.strVal, warned, warn)
		if count > 0 {
			dc.record(target, c.strVal, newText)
			c.strVal = newText
			c.dirty = true
		}
		return count
	case contentArray:
		total := 0
		var emptied map[int]bool
		for i := range c.blocks {
			b := &c.blocks[i]
			if b.isString {
				newText, count := applyRuleToText(rule, b.strVal, warned, warn)
				if count > 0 {
					dc.record(target, b.strVal, newText)
					b.strVal = newText
					b.dirty = true
					c.dirty = true
					total += count
				}
				continue
			}
			if b.isObj && b.hasText && allowedTypes[b.btype] {
				oldText := b.text
				newText, count := applyRuleToText(rule, oldText, warned, warn)
				if count > 0 {
					dc.record(target, oldText, newText)
					b.text = newText
					b.dirty = true
					c.dirty = true
					if pruneEmptied && strings.TrimSpace(oldText) != "" && strings.TrimSpace(newText) == "" {
						if emptied == nil {
							emptied = make(map[int]bool)
						}
						emptied[i] = true
					}
					total += count
				}
			}
		}
		if len(emptied) > 0 {
			c.pruneEmptiedBlocks(emptied, allowEmptyList)
		}
		return total
	default:
		return 0
	}
}

func (c *parsedContent) pruneEmptiedBlocks(emptied map[int]bool, allowEmptyList bool) {
	surviving := len(c.blocks) - len(emptied)
	if surviving == 0 && !allowEmptyList {
		return
	}
	if surviving == 0 {
		c.blocks = c.blocks[:0]
		c.dirty = true
		return
	}
	out := make([]parsedBlock, 0, surviving)
	for i := range c.blocks {
		if emptied[i] {
			// Transfer cache_control to preceding surviving block if needed.
			if c.blocks[i].isObj && len(out) > 0 && out[len(out)-1].isObj {
				if cc, hasCC := c.blocks[i].fields["cache_control"]; hasCC && len(bytes.TrimSpace(cc)) > 0 && !bytes.Equal(bytes.TrimSpace(cc), []byte("null")) {
					prev := &out[len(out)-1]
					if _, prevHas := prev.fields["cache_control"]; !prevHas {
						prev.fields["cache_control"] = cc
						prev.dirty = true
					}
				}
			}
			continue
		}
		out = append(out, c.blocks[i])
	}
	c.blocks = out
	c.dirty = true
}

func (c *parsedContent) applyAffix(affix, pos string, allowedTypes map[string]bool, dc *diffCollector) (int, bool) {
	if c == nil {
		return 0, false
	}
	if c.kind == contentString {
		newText, count := applySystemAffix(c.strVal, affix, pos)
		if count > 0 {
			dc.record(TargetSystem, c.strVal, newText)
			c.strVal = newText
			c.dirty = true
		}
		return count, true
	}
	if c.kind == contentArray {
		var textIndices []int
		for i := range c.blocks {
			if c.blocks[i].isObj && c.blocks[i].hasText && allowedTypes[c.blocks[i].btype] {
				textIndices = append(textIndices, i)
			}
		}
		if len(textIndices) == 0 {
			return 0, false
		}
		bi := textIndices[len(textIndices)-1]
		if pos == ActionPrependSystem {
			bi = textIndices[0]
		}
		oldText := c.blocks[bi].text
		newText, count := applySystemAffix(oldText, affix, pos)
		if count > 0 {
			dc.record(TargetSystem, oldText, newText)
			c.blocks[bi].text = newText
			c.blocks[bi].dirty = true
			c.dirty = true
		}
		return count, true
	}
	return 0, false
}

type parsedMessage struct {
	raw        json.RawMessage
	fields     map[string]json.RawMessage
	role       string
	typ        string
	target     string
	isToolOut  bool
	contentKey string
	content    *parsedContent
	dirty      bool
}

func (m *parsedMessage) serialize() json.RawMessage {
	if !m.dirty && (m.content == nil || !m.content.dirty) {
		return m.raw
	}
	if m.content != nil && m.content.dirty {
		m.fields[m.contentKey] = m.content.serialize()
	}
	if enc, err := MarshalNoEscape(m.fields); err == nil {
		return json.RawMessage(enc)
	}
	return m.raw
}

// --- Recursive JSON Schema node ---

var (
	schemaStringFields   = []string{"description", "title", "$comment"}
	schemaStrArrayFields = []string{"enumDescriptions", "enumTitles"}
	schemaMapContainers  = []string{"properties", "patternProperties", "$defs", "definitions", "dependentSchemas", "dependencies"}
	schemaArrContainers  = []string{"prefixItems", "anyOf", "oneOf", "allOf"}
	schemaSingleFields   = []string{"additionalProperties", "additionalItems", "unevaluatedProperties", "unevaluatedItems", "contains", "propertyNames", "not", "if", "then", "else"}
)

type parsedStrElem struct {
	raw   json.RawMessage
	isStr bool
	val   string
	dirty bool
}

type parsedSchema struct {
	raw            json.RawMessage
	fields         map[string]json.RawMessage
	strFields      map[string]string
	strFieldsDirty map[string]bool
	strArrFields   map[string][]parsedStrElem
	strArrDirty    map[string]bool
	mapChildren    map[string]map[string]*parsedSchema
	arrChildren    map[string][]*parsedSchema
	singleChildren map[string]*parsedSchema
	dirty          bool
}

func parseSchema(raw json.RawMessage, depth int, parseExamples bool) *parsedSchema {
	if depth > MaxSchemaDepth || !isJSONObject(raw) {
		return &parsedSchema{raw: raw}
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return &parsedSchema{raw: raw}
	}
	ps := &parsedSchema{raw: raw, fields: obj}

	for _, fk := range schemaStringFields {
		if rawVal, ok := obj[fk]; ok {
			if s, isStr := decodeJSONString(rawVal); isStr {
				if ps.strFields == nil {
					ps.strFields = make(map[string]string, 2)
				}
				ps.strFields[fk] = s
			}
		}
	}

	arrFieldKeys := schemaStrArrayFields
	if parseExamples {
		arrFieldKeys = append(append([]string(nil), schemaStrArrayFields...), "examples")
	}
	for _, ak := range arrFieldKeys {
		rawVal, ok := obj[ak]
		if !ok || !isJSONArray(rawVal) {
			continue
		}
		var rawItems []json.RawMessage
		if err := json.Unmarshal(rawVal, &rawItems); err != nil {
			continue
		}
		elems := make([]parsedStrElem, len(rawItems))
		hasAnyStr := false
		for i, ri := range rawItems {
			if s, isStr := decodeJSONString(ri); isStr {
				elems[i] = parsedStrElem{raw: ri, isStr: true, val: s}
				hasAnyStr = true
			} else {
				elems[i] = parsedStrElem{raw: ri}
			}
		}
		if hasAnyStr {
			if ps.strArrFields == nil {
				ps.strArrFields = make(map[string][]parsedStrElem, 1)
			}
			ps.strArrFields[ak] = elems
		}
	}

	// Map-of-schemas containers: keys are NEVER mutated; non-object entries (e.g. Draft-07 dependencies arrays) stay opaque.
	for _, mapKey := range schemaMapContainers {
		subRaw, ok := obj[mapKey]
		if !ok || !isJSONObject(subRaw) {
			continue
		}
		var subMap map[string]json.RawMessage
		if err := json.Unmarshal(subRaw, &subMap); err != nil {
			continue
		}
		parsedMap := make(map[string]*parsedSchema, len(subMap))
		for k, v := range subMap {
			parsedMap[k] = parseSchema(v, depth+1, parseExamples)
		}
		if ps.mapChildren == nil {
			ps.mapChildren = make(map[string]map[string]*parsedSchema)
		}
		ps.mapChildren[mapKey] = parsedMap
	}

	if itemsRaw, ok := obj["items"]; ok {
		if isJSONObject(itemsRaw) {
			if ps.singleChildren == nil {
				ps.singleChildren = make(map[string]*parsedSchema)
			}
			ps.singleChildren["items"] = parseSchema(itemsRaw, depth+1, parseExamples)
		} else if isJSONArray(itemsRaw) {
			var arr []json.RawMessage
			if err := json.Unmarshal(itemsRaw, &arr); err == nil {
				children := make([]*parsedSchema, len(arr))
				for i, item := range arr {
					children[i] = parseSchema(item, depth+1, parseExamples)
				}
				if ps.arrChildren == nil {
					ps.arrChildren = make(map[string][]*parsedSchema)
				}
				ps.arrChildren["items"] = children
			}
		}
	}

	for _, arrKey := range schemaArrContainers {
		arrRaw, ok := obj[arrKey]
		if !ok || !isJSONArray(arrRaw) {
			continue
		}
		var arr []json.RawMessage
		if err := json.Unmarshal(arrRaw, &arr); err != nil {
			continue
		}
		children := make([]*parsedSchema, len(arr))
		for i, item := range arr {
			children[i] = parseSchema(item, depth+1, parseExamples)
		}
		if ps.arrChildren == nil {
			ps.arrChildren = make(map[string][]*parsedSchema)
		}
		ps.arrChildren[arrKey] = children
	}

	// Single-schema containers (skip boolean schemas like additionalProperties: false).
	for _, singleKey := range schemaSingleFields {
		singleRaw, ok := obj[singleKey]
		if !ok || !isJSONObject(singleRaw) {
			continue
		}
		if ps.singleChildren == nil {
			ps.singleChildren = make(map[string]*parsedSchema)
		}
		ps.singleChildren[singleKey] = parseSchema(singleRaw, depth+1, parseExamples)
	}
	return ps
}

func schemaDebugTarget(pathPrefix, field string) string {
	if pathPrefix == "" {
		return TargetToolSchemaDesc + ":" + field
	}
	return TargetToolSchemaDesc + ":" + pathPrefix + "." + field
}

func (ps *parsedSchema) applyRule(rule *CompiledRule, pathPrefix string, warned map[string]struct{}, warn func(string), dc *diffCollector) int {
	if ps == nil || ps.fields == nil {
		return 0
	}
	total := 0
	collectPath := dc != nil && dc.enabled

	// Deterministic field order across description, title, $comment
	for _, fk := range schemaStringFields {
		oldVal, ok := ps.strFields[fk]
		if !ok {
			continue
		}
		newVal, c := applyRuleToText(rule, oldVal, warned, warn)
		if c > 0 {
			if collectPath {
				dc.record(schemaDebugTarget(pathPrefix, fk), oldVal, newVal)
			}
			ps.strFields[fk] = newVal
			if ps.strFieldsDirty == nil {
				ps.strFieldsDirty = make(map[string]bool, 1)
			}
			ps.strFieldsDirty[fk] = true
			ps.dirty = true
			total += c
		}
	}

	for _, ak := range []string{"enumDescriptions", "enumTitles", "examples"} {
		elems, ok := ps.strArrFields[ak]
		if !ok {
			continue
		}
		for i := range elems {
			if !elems[i].isStr {
				continue
			}
			newVal, c := applyRuleToText(rule, elems[i].val, warned, warn)
			if c > 0 {
				if collectPath {
					dc.record(schemaDebugTarget(pathPrefix, ak+"["+itoaSmall(i)+"]"), elems[i].val, newVal)
				}
				elems[i].val = newVal
				elems[i].dirty = true
				if ps.strArrDirty == nil {
					ps.strArrDirty = make(map[string]bool, 1)
				}
				ps.strArrDirty[ak] = true
				ps.dirty = true
				total += c
			}
		}
	}

	for _, mapKey := range schemaMapContainers {
		subMap, ok := ps.mapChildren[mapKey]
		if !ok {
			continue
		}
		for k, child := range subMap {
			childPath := ""
			if collectPath {
				childPath = pathPrefix + "." + mapKey + "." + k
			}
			if c := child.applyRule(rule, childPath, warned, warn, dc); c > 0 {
				ps.dirty = true
				total += c
			}
		}
	}

	for _, arrKey := range []string{"items", "prefixItems", "anyOf", "oneOf", "allOf"} {
		children, ok := ps.arrChildren[arrKey]
		if !ok {
			continue
		}
		for i, child := range children {
			childPath := ""
			if collectPath {
				childPath = pathPrefix + "." + arrKey + "[" + itoaSmall(i) + "]"
			}
			if c := child.applyRule(rule, childPath, warned, warn, dc); c > 0 {
				ps.dirty = true
				total += c
			}
		}
	}

	for _, singleKey := range append([]string{"items"}, schemaSingleFields...) {
		child, ok := ps.singleChildren[singleKey]
		if !ok {
			continue
		}
		childPath := ""
		if collectPath {
			childPath = pathPrefix + "." + singleKey
		}
		if c := child.applyRule(rule, childPath, warned, warn, dc); c > 0 {
			ps.dirty = true
			total += c
		}
	}
	return total
}

func (ps *parsedSchema) serialize() json.RawMessage {
	if !ps.dirty {
		return ps.raw
	}
	for fk := range ps.strFieldsDirty {
		ps.fields[fk] = encodeJSONString(ps.strFields[fk])
	}
	for ak := range ps.strArrDirty {
		elems := ps.strArrFields[ak]
		encArr := make([]json.RawMessage, len(elems))
		for i := range elems {
			if elems[i].dirty {
				encArr[i] = encodeJSONString(elems[i].val)
			} else {
				encArr[i] = elems[i].raw
			}
		}
		if enc, err := MarshalNoEscape(encArr); err == nil {
			ps.fields[ak] = json.RawMessage(enc)
		}
	}
	for mapKey, subMap := range ps.mapChildren {
		anyChildDirty := false
		for _, child := range subMap {
			if child.dirty {
				anyChildDirty = true
				break
			}
		}
		if anyChildDirty {
			encMap := make(map[string]json.RawMessage, len(subMap))
			for k, child := range subMap {
				encMap[k] = child.serialize()
			}
			if enc, err := MarshalNoEscape(encMap); err == nil {
				ps.fields[mapKey] = json.RawMessage(enc)
			}
		}
	}
	for arrKey, children := range ps.arrChildren {
		anyChildDirty := false
		for _, child := range children {
			if child.dirty {
				anyChildDirty = true
				break
			}
		}
		if anyChildDirty {
			encArr := make([]json.RawMessage, len(children))
			for i, child := range children {
				encArr[i] = child.serialize()
			}
			if enc, err := MarshalNoEscape(encArr); err == nil {
				ps.fields[arrKey] = json.RawMessage(enc)
			}
		}
	}
	for singleKey, child := range ps.singleChildren {
		if child.dirty {
			ps.fields[singleKey] = child.serialize()
		}
	}
	if enc, err := MarshalNoEscape(ps.fields); err == nil {
		return json.RawMessage(enc)
	}
	return ps.raw
}

func itoaSmall(n int) string {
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

// --- Parsed Tool ---

type parsedTool struct {
	raw          json.RawMessage
	fields       map[string]json.RawMessage
	name         string
	hasDesc      bool
	desc         string
	schemas      map[string]*parsedSchema // top-level "parameters", "input_schema"
	hasFn        bool
	fnFields     map[string]json.RawMessage
	hasFnDesc    bool
	fnDesc       string
	fnSchema     *parsedSchema
	fnDirty      bool
	hasCustom    bool
	customFields map[string]json.RawMessage
	hasCustDesc  bool
	custDesc     string
	custSchemas  map[string]*parsedSchema
	custDirty    bool
	children     []*parsedTool
	childDirty   bool
	dirty        bool
}

func parseTools(raw json.RawMessage, parseSchemas, parseExamples bool, nsPrefix string) ([]*parsedTool, bool) {
	if !isJSONArray(raw) {
		return nil, false
	}
	var rawTools []json.RawMessage
	if err := json.Unmarshal(raw, &rawTools); err != nil {
		return nil, false
	}
	out := make([]*parsedTool, len(rawTools))
	for i, rt := range rawTools {
		pt := &parsedTool{raw: rt}
		if isJSONObject(rt) {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(rt, &obj); err == nil {
				pt.fields = obj
				toolName, _ := decodeJSONString(obj["name"])
				if dRaw, ok := obj["description"]; ok {
					if d, isStr := decodeJSONString(dRaw); isStr {
						pt.hasDesc = true
						pt.desc = d
					}
				}
				if parseSchemas {
					for _, sk := range []string{"parameters", "input_schema"} {
						if sRaw, ok := obj[sk]; ok && isJSONObject(sRaw) {
							if pt.schemas == nil {
								pt.schemas = make(map[string]*parsedSchema, 1)
							}
							pt.schemas[sk] = parseSchema(sRaw, 0, parseExamples)
						}
					}
				}
				if fnRaw, ok := obj["function"]; ok && isJSONObject(fnRaw) {
					var fn map[string]json.RawMessage
					if err := json.Unmarshal(fnRaw, &fn); err == nil {
						pt.hasFn = true
						pt.fnFields = fn
						if toolName == "" {
							toolName, _ = decodeJSONString(fn["name"])
						}
						if dRaw, ok := fn["description"]; ok {
							if d, isStr := decodeJSONString(dRaw); isStr {
								pt.hasFnDesc = true
								pt.fnDesc = d
							}
						}
						if parseSchemas {
							if sRaw, ok := fn["parameters"]; ok && isJSONObject(sRaw) {
								pt.fnSchema = parseSchema(sRaw, 0, parseExamples)
							}
						}
					}
				}
				if custRaw, ok := obj["custom"]; ok && isJSONObject(custRaw) {
					var cust map[string]json.RawMessage
					if err := json.Unmarshal(custRaw, &cust); err == nil {
						pt.hasCustom = true
						pt.customFields = cust
						if toolName == "" {
							toolName, _ = decodeJSONString(cust["name"])
						}
						if dRaw, ok := cust["description"]; ok {
							if d, isStr := decodeJSONString(dRaw); isStr {
								pt.hasCustDesc = true
								pt.custDesc = d
							}
						}
						if parseSchemas {
							for _, sk := range []string{"parameters", "input_schema"} {
								if sRaw, ok := cust[sk]; ok && isJSONObject(sRaw) {
									if pt.custSchemas == nil {
										pt.custSchemas = make(map[string]*parsedSchema, 1)
									}
									pt.custSchemas[sk] = parseSchema(sRaw, 0, parseExamples)
								}
							}
						}
					}
				}
				if toolName == "" {
					toolName = "tools[" + itoaSmall(i) + "]"
				}
				if nsPrefix != "" {
					pt.name = nsPrefix + "." + toolName
				} else {
					pt.name = toolName
				}
				if typ, _ := decodeJSONString(obj["type"]); typ == "namespace" {
					if childRaw, ok := obj["tools"]; ok {
						if children, ok := parseTools(childRaw, parseSchemas, parseExamples, pt.name); ok {
							pt.children = children
						}
					}
				}
			}
		}
		out[i] = pt
	}
	return out, true
}

func applyRuleToTools(
	tools []*parsedTool,
	rule *CompiledRule,
	wantDesc, wantSchema bool,
	warned map[string]struct{},
	warn func(string),
	dc *diffCollector,
) (int, int) {
	descTotal, schemaTotal := 0, 0
	collectPath := dc != nil && dc.enabled
	for _, pt := range tools {
		if pt.fields == nil {
			continue
		}
		if wantDesc && pt.hasDesc {
			newDesc, c := applyRuleToText(rule, pt.desc, warned, warn)
			if c > 0 {
				if collectPath {
					dc.record(TargetToolDescription+":"+pt.name+".description", pt.desc, newDesc)
				}
				pt.desc = newDesc
				pt.dirty = true
				descTotal += c
			}
		}
		if wantSchema {
			for _, sk := range []string{"parameters", "input_schema"} {
				ps, ok := pt.schemas[sk]
				if !ok {
					continue
				}
				path := ""
				if collectPath {
					path = pt.name + "." + sk
				}
				if c := ps.applyRule(rule, path, warned, warn, dc); c > 0 {
					pt.dirty = true
					schemaTotal += c
				}
			}
		}
		if pt.hasFn {
			if wantDesc && pt.hasFnDesc {
				newDesc, c := applyRuleToText(rule, pt.fnDesc, warned, warn)
				if c > 0 {
					if collectPath {
						dc.record(TargetToolDescription+":"+pt.name+".function.description", pt.fnDesc, newDesc)
					}
					pt.fnDesc = newDesc
					pt.fnDirty = true
					pt.dirty = true
					descTotal += c
				}
			}
			if wantSchema && pt.fnSchema != nil {
				path := ""
				if collectPath {
					path = pt.name + ".function.parameters"
				}
				if c := pt.fnSchema.applyRule(rule, path, warned, warn, dc); c > 0 {
					pt.fnDirty = true
					pt.dirty = true
					schemaTotal += c
				}
			}
		}
		if pt.hasCustom {
			if wantDesc && pt.hasCustDesc {
				newDesc, c := applyRuleToText(rule, pt.custDesc, warned, warn)
				if c > 0 {
					if collectPath {
						dc.record(TargetToolDescription+":"+pt.name+".custom.description", pt.custDesc, newDesc)
					}
					pt.custDesc = newDesc
					pt.custDirty = true
					pt.dirty = true
					descTotal += c
				}
			}
			if wantSchema {
				for _, sk := range []string{"parameters", "input_schema"} {
					ps, ok := pt.custSchemas[sk]
					if !ok {
						continue
					}
					path := ""
					if collectPath {
						path = pt.name + ".custom." + sk
					}
					if c := ps.applyRule(rule, path, warned, warn, dc); c > 0 {
						pt.custDirty = true
						pt.dirty = true
						schemaTotal += c
					}
				}
			}
		}
		if len(pt.children) > 0 {
			dcCount, scCount := applyRuleToTools(pt.children, rule, wantDesc, wantSchema, warned, warn, dc)
			if dcCount > 0 || scCount > 0 {
				pt.childDirty = true
				pt.dirty = true
				descTotal += dcCount
				schemaTotal += scCount
			}
		}
	}
	return descTotal, schemaTotal
}

func serializeTools(tools []*parsedTool) json.RawMessage {
	raws := make([]json.RawMessage, len(tools))
	for i, pt := range tools {
		if !pt.dirty {
			raws[i] = pt.raw
			continue
		}
		if pt.hasDesc {
			pt.fields["description"] = encodeJSONString(pt.desc)
		}
		for sk, ps := range pt.schemas {
			if ps.dirty {
				pt.fields[sk] = ps.serialize()
			}
		}
		if pt.hasFn && pt.fnDirty {
			if pt.hasFnDesc {
				pt.fnFields["description"] = encodeJSONString(pt.fnDesc)
			}
			if pt.fnSchema != nil && pt.fnSchema.dirty {
				pt.fnFields["parameters"] = pt.fnSchema.serialize()
			}
			if enc, err := MarshalNoEscape(pt.fnFields); err == nil {
				pt.fields["function"] = json.RawMessage(enc)
			}
		}
		if pt.hasCustom && pt.custDirty {
			if pt.hasCustDesc {
				pt.customFields["description"] = encodeJSONString(pt.custDesc)
			}
			for sk, ps := range pt.custSchemas {
				if ps.dirty {
					pt.customFields[sk] = ps.serialize()
				}
			}
			if enc, err := MarshalNoEscape(pt.customFields); err == nil {
				pt.fields["custom"] = json.RawMessage(enc)
			}
		}
		if pt.childDirty {
			pt.fields["tools"] = serializeTools(pt.children)
		}
		if enc, err := MarshalNoEscape(pt.fields); err == nil {
			raws[i] = json.RawMessage(enc)
		} else {
			raws[i] = pt.raw
		}
	}
	enc, _ := MarshalNoEscape(raws)
	return json.RawMessage(enc)
}

// --- Top-level parsedBody ---

type parsedBody struct {
	protocol string
	rawMap   map[string]json.RawMessage

	// Anthropic system
	hasAnthSystem     bool
	anthSystem        *parsedContent
	anthSystemDeleted bool
	anthSystemDirty   bool

	// Responses instructions
	hasInstructions   bool
	instructions      string
	instructionsDirty bool

	// Responses string input
	hasInputString   bool
	inputString      string
	inputStringDirty bool

	// Messages / Input array (parsed once, untouched entries kept as raw bytes)
	hasMessages   bool
	messagesKey   string // "messages" or "input"
	messages      []parsedMessage
	messagesDirty bool

	// Tools (parsed once only if any rule wants tool_description or tool_schema_description)
	hasTools   bool
	tools      []*parsedTool
	toolsDirty bool
}

func parseRequestBody(
	rawMap map[string]json.RawMessage,
	protocol string,
	matched []*CompiledRule,
	opts ApplyOptions,
) *parsedBody {
	pb := &parsedBody{
		protocol: protocol,
		rawMap:   rawMap,
	}

	needSystem := false
	needUser := false
	needAsst := false
	needToolRes := false
	needToolDesc := false
	needToolSchema := false
	needSysInsert := false

	for _, r := range matched {
		if r.ActionType == ActionPrependSystem || r.ActionType == ActionAppendSystem {
			needSysInsert = true
			needSystem = true
			continue
		}
		if r.targets[TargetSystem] {
			needSystem = true
		}
		if r.targets[TargetUserText] {
			needUser = true
		}
		if r.targets[TargetAssistantText] {
			needAsst = true
		}
		if r.targets[TargetToolResultText] {
			needToolRes = true
		}
		if r.targets[TargetToolDescription] {
			needToolDesc = true
			if opts.ToolSchemaInToolDescription {
				needToolSchema = true
			}
		}
		if r.targets[TargetToolSchemaDesc] {
			needToolSchema = true
		}
	}

	switch protocol {
	case ProtocolAnthropic:
		if needSystem || needSysInsert {
			if sysRaw, ok := rawMap["system"]; ok {
				pb.hasAnthSystem = true
				pb.anthSystem = parseContent(sysRaw, textOnlyTypes, false)
			}
		}
		if needUser || needAsst || needToolRes {
			if msgsRaw, ok := rawMap["messages"]; ok && isJSONArray(msgsRaw) {
				var rawMsgs []json.RawMessage
				if err := json.Unmarshal(msgsRaw, &rawMsgs); err == nil {
					pb.hasMessages = true
					pb.messagesKey = "messages"
					pb.messages = make([]parsedMessage, len(rawMsgs))
					for i, rm := range rawMsgs {
						pm := parsedMessage{raw: rm}
						if isJSONObject(rm) {
							var obj map[string]json.RawMessage
							if err := json.Unmarshal(rm, &obj); err == nil {
								role, _ := decodeJSONString(obj["role"])
								if cRaw, hasC := obj["content"]; hasC {
									if role == "user" && (needUser || needToolRes) {
										pm.fields = obj
										pm.role = role
										pm.target = TargetUserText
										pm.contentKey = "content"
										pm.content = parseContent(cRaw, textOnlyTypes, needToolRes)
									} else if role == "assistant" && needAsst {
										pm.fields = obj
										pm.role = role
										pm.target = TargetAssistantText
										pm.contentKey = "content"
										pm.content = parseContent(cRaw, textOnlyTypes, false)
									}
								}
							}
						}
						pb.messages[i] = pm
					}
				}
			}
		}

	case ProtocolChat:
		if needSystem || needSysInsert || needUser || needAsst || needToolRes {
			if msgsRaw, ok := rawMap["messages"]; ok && isJSONArray(msgsRaw) {
				var rawMsgs []json.RawMessage
				if err := json.Unmarshal(msgsRaw, &rawMsgs); err == nil {
					pb.hasMessages = true
					pb.messagesKey = "messages"
					pb.messages = make([]parsedMessage, len(rawMsgs))
					for i, rm := range rawMsgs {
						pm := parsedMessage{raw: rm}
						if isJSONObject(rm) {
							var obj map[string]json.RawMessage
							if err := json.Unmarshal(rm, &obj); err == nil {
								role, _ := decodeJSONString(obj["role"])
								target := roleToTarget[role]
								want := (target == TargetSystem && (needSystem || needSysInsert)) ||
									(target == TargetUserText && needUser) ||
									(target == TargetAssistantText && needAsst) ||
									(target == TargetToolResultText && needToolRes)
								if want {
									if cRaw, hasC := obj["content"]; hasC {
										pm.fields = obj
										pm.role = role
										pm.target = target
										pm.contentKey = "content"
										pm.content = parseContent(cRaw, textOnlyTypes, false)
									}
								}
							}
						}
						pb.messages[i] = pm
					}
				}
			}
		}

	default: // responses
		if needSystem || needSysInsert {
			if insRaw, ok := rawMap["instructions"]; ok {
				if s, isStr := decodeJSONString(insRaw); isStr {
					pb.hasInstructions = true
					pb.instructions = s
				}
			}
		}
		if inpRaw, ok := rawMap["input"]; ok {
			if s, isStr := decodeJSONString(inpRaw); isStr {
				if needUser {
					pb.hasInputString = true
					pb.inputString = s
				}
			} else if isJSONArray(inpRaw) && (needSystem || needSysInsert || needUser || needAsst || needToolRes) {
				var rawItems []json.RawMessage
				if err := json.Unmarshal(inpRaw, &rawItems); err == nil {
					pb.hasMessages = true
					pb.messagesKey = "input"
					pb.messages = make([]parsedMessage, len(rawItems))
					for i, ri := range rawItems {
						pm := parsedMessage{raw: ri}
						if isJSONObject(ri) {
							var obj map[string]json.RawMessage
							if err := json.Unmarshal(ri, &obj); err == nil {
								typ, _ := decodeJSONString(obj["type"])
								role, _ := decodeJSONString(obj["role"])
								if typ == "function_call_output" || typ == "custom_tool_call_output" {
									if needToolRes {
										if outRaw, hasOut := obj["output"]; hasOut {
											pm.fields = obj
											pm.typ = typ
											pm.target = TargetToolResultText
											pm.isToolOut = true
											pm.contentKey = "output"
											pm.content = parseContent(outRaw, respToolTypes, false)
										}
									}
								} else if (typ == "" || typ == "message") && role != "tool" {
									target := roleToTarget[role]
									want := (target == TargetSystem && (needSystem || needSysInsert)) ||
										(target == TargetUserText && needUser) ||
										(target == TargetAssistantText && needAsst)
									if want {
										if cRaw, hasC := obj["content"]; hasC {
											allowed := respUserTypes
											if target == TargetAssistantText {
												allowed = respAssistantTypes
											}
											pm.fields = obj
											pm.role = role
											pm.typ = typ
											pm.target = target
											pm.contentKey = "content"
											pm.content = parseContent(cRaw, allowed, false)
										}
									}
								}
							}
						}
						pb.messages[i] = pm
					}
				}
			}
		}
	}

	if (needToolDesc || needToolSchema) && rawMap["tools"] != nil {
		if tools, ok := parseTools(rawMap["tools"], needToolSchema, opts.CleanToolSchemaExamples, ""); ok {
			pb.hasTools = true
			pb.tools = tools
		}
	}

	return pb
}

func (pb *parsedBody) applySystemInsert(rule *CompiledRule, dc *diffCollector) int {
	affix, pos := rule.Text, rule.ActionType
	switch pb.protocol {
	case ProtocolAnthropic:
		if pb.hasAnthSystem && !pb.anthSystemDeleted && pb.anthSystem != nil {
			if pb.anthSystem.kind == contentString {
				c, _ := pb.anthSystem.applyAffix(affix, pos, textOnlyTypes, dc)
				if c > 0 {
					pb.anthSystemDirty = true
				}
				return c
			}
			if pb.anthSystem.kind == contentArray {
				c, found := pb.anthSystem.applyAffix(affix, pos, textOnlyTypes, dc)
				if found {
					if c > 0 {
						pb.anthSystemDirty = true
					}
					return c
				}
				// No text block in existing system array: insert/append one.
				nb := parsedBlock{
					isObj:   true,
					fields:  map[string]json.RawMessage{"type": encodeJSONString("text"), "text": encodeJSONString(affix)},
					btype:   "text",
					hasText: true,
					text:    affix,
					dirty:   true,
				}
				if pos == ActionPrependSystem {
					pb.anthSystem.blocks = append([]parsedBlock{nb}, pb.anthSystem.blocks...)
				} else {
					pb.anthSystem.blocks = append(pb.anthSystem.blocks, nb)
				}
				pb.anthSystem.dirty = true
				pb.anthSystemDirty = true
				dc.record(TargetSystem, "", affix)
				return 1
			}
		}
		pb.hasAnthSystem = true
		pb.anthSystemDeleted = false
		pb.anthSystem = &parsedContent{kind: contentString, strVal: affix, dirty: true}
		pb.anthSystemDirty = true
		dc.record(TargetSystem, "", affix)
		return 1

	case ProtocolChat:
		if !pb.hasMessages {
			return 0
		}
		var sysIndices []int
		for i := range pb.messages {
			if pb.messages[i].target == TargetSystem {
				sysIndices = append(sysIndices, i)
			}
		}
		if len(sysIndices) > 0 {
			idx := sysIndices[len(sysIndices)-1]
			if pos == ActionPrependSystem {
				idx = sysIndices[0]
			}
			c, handled := pb.messages[idx].content.applyAffix(affix, pos, textOnlyTypes, dc)
			if handled {
				if c > 0 {
					pb.messages[idx].dirty = true
					pb.messagesDirty = true
				}
				return c
			}
		}
		newMsg := parsedMessage{
			fields:     map[string]json.RawMessage{"role": encodeJSONString("system"), "content": encodeJSONString(affix)},
			role:       "system",
			target:     TargetSystem,
			contentKey: "content",
			content:    &parsedContent{kind: contentString, strVal: affix, dirty: true},
			dirty:      true,
		}
		pb.messages = append([]parsedMessage{newMsg}, pb.messages...)
		pb.messagesDirty = true
		dc.record(TargetSystem, "", affix)
		return 1

	default: // responses
		if pb.hasInstructions {
			newText, c := applySystemAffix(pb.instructions, affix, pos)
			if c > 0 {
				dc.record(TargetSystem, pb.instructions, newText)
				pb.instructions = newText
				pb.instructionsDirty = true
			}
			return c
		}
		if pb.hasMessages {
			var sysIndices []int
			for i := range pb.messages {
				if pb.messages[i].target == TargetSystem {
					sysIndices = append(sysIndices, i)
				}
			}
			if len(sysIndices) > 0 {
				idx := sysIndices[len(sysIndices)-1]
				if pos == ActionPrependSystem {
					idx = sysIndices[0]
				}
				c, handled := pb.messages[idx].content.applyAffix(affix, pos, respUserTypes, dc)
				if handled {
					if c > 0 {
						pb.messages[idx].dirty = true
						pb.messagesDirty = true
					}
					return c
				}
			}
		}
		pb.hasInstructions = true
		pb.instructions = affix
		pb.instructionsDirty = true
		dc.record(TargetSystem, "", affix)
		return 1
	}
}

func (pb *parsedBody) applyOneRule(
	rule *CompiledRule,
	opts ApplyOptions,
	warned map[string]struct{},
	dc *diffCollector,
) (int, []string) {
	if rule.ActionType == ActionPrependSystem || rule.ActionType == ActionAppendSystem {
		count := pb.applySystemInsert(rule, dc)
		if count > 0 {
			return count, []string{TargetSystem}
		}
		return 0, nil
	}

	total := 0
	var hitTargets []string
	record := func(target string, count int) {
		if count <= 0 {
			return
		}
		total += count
		for _, existing := range hitTargets {
			if existing == target {
				return
			}
		}
		hitTargets = append(hitTargets, target)
	}

	switch pb.protocol {
	case ProtocolAnthropic:
		if rule.targets[TargetSystem] && pb.hasAnthSystem && !pb.anthSystemDeleted {
			c := pb.anthSystem.applyRule(rule, TargetSystem, textOnlyTypes, warned, opts.WarnFunc, true, true, dc)
			if c > 0 {
				pb.anthSystemDirty = true
				if pb.anthSystem.kind == contentArray && len(pb.anthSystem.blocks) == 0 {
					pb.anthSystemDeleted = true
				}
				record(TargetSystem, c)
			}
		}
		if pb.hasMessages && (rule.targets[TargetUserText] || rule.targets[TargetAssistantText] || rule.targets[TargetToolResultText]) {
			for i := range pb.messages {
				m := &pb.messages[i]
				if m.content == nil {
					continue
				}
				switch m.role {
				case "user":
					if rule.targets[TargetUserText] {
						if c := m.content.applyRule(rule, TargetUserText, textOnlyTypes, warned, opts.WarnFunc, true, false, dc); c > 0 {
							m.dirty = true
							pb.messagesDirty = true
							record(TargetUserText, c)
						}
					}
					if rule.targets[TargetToolResultText] && m.content.kind == contentArray {
						for bIdx := range m.content.blocks {
							blk := &m.content.blocks[bIdx]
							if !blk.isToolResult || blk.trContent == nil {
								continue
							}
							if c := blk.trContent.applyRule(rule, TargetToolResultText, textOnlyTypes, warned, opts.WarnFunc, true, true, dc); c > 0 {
								blk.dirty = true
								m.content.dirty = true
								m.dirty = true
								pb.messagesDirty = true
								record(TargetToolResultText, c)
							}
						}
					}
				case "assistant":
					if rule.targets[TargetAssistantText] {
						if c := m.content.applyRule(rule, TargetAssistantText, textOnlyTypes, warned, opts.WarnFunc, true, false, dc); c > 0 {
							m.dirty = true
							pb.messagesDirty = true
							record(TargetAssistantText, c)
						}
					}
				}
			}
		}

	case ProtocolChat:
		if pb.hasMessages && (rule.targets[TargetSystem] || rule.targets[TargetUserText] || rule.targets[TargetAssistantText] || rule.targets[TargetToolResultText]) {
			for i := range pb.messages {
				m := &pb.messages[i]
				if m.content == nil || !rule.targets[m.target] {
					continue
				}
				if c := m.content.applyRule(rule, m.target, textOnlyTypes, warned, opts.WarnFunc, false, false, dc); c > 0 {
					m.dirty = true
					pb.messagesDirty = true
					record(m.target, c)
				}
			}
		}

	default: // responses
		if rule.targets[TargetSystem] && pb.hasInstructions {
			newIns, c := applyRuleToText(rule, pb.instructions, warned, opts.WarnFunc)
			if c > 0 {
				dc.record(TargetSystem, pb.instructions, newIns)
				pb.instructions = newIns
				pb.instructionsDirty = true
				record(TargetSystem, c)
			}
		}
		if rule.targets[TargetUserText] && pb.hasInputString {
			newInp, c := applyRuleToText(rule, pb.inputString, warned, opts.WarnFunc)
			if c > 0 {
				dc.record(TargetUserText, pb.inputString, newInp)
				pb.inputString = newInp
				pb.inputStringDirty = true
				record(TargetUserText, c)
			}
		}
		if pb.hasMessages && (rule.targets[TargetSystem] || rule.targets[TargetUserText] || rule.targets[TargetAssistantText] || rule.targets[TargetToolResultText]) {
			for i := range pb.messages {
				m := &pb.messages[i]
				if m.content == nil || !rule.targets[m.target] {
					continue
				}
				var allowed map[string]bool
				if m.isToolOut {
					allowed = respToolTypes
				} else if m.target == TargetAssistantText {
					allowed = respAssistantTypes
				} else {
					allowed = respUserTypes
				}
				if c := m.content.applyRule(rule, m.target, allowed, warned, opts.WarnFunc, false, false, dc); c > 0 {
					m.dirty = true
					pb.messagesDirty = true
					record(m.target, c)
				}
			}
		}
	}

	wantToolDesc := rule.targets[TargetToolDescription]
	wantToolSchema := rule.targets[TargetToolSchemaDesc] || (opts.ToolSchemaInToolDescription && wantToolDesc)
	if (wantToolDesc || wantToolSchema) && pb.hasTools {
		descCount, schemaCount := applyRuleToTools(pb.tools, rule, wantToolDesc, wantToolSchema, warned, opts.WarnFunc, dc)
		if descCount > 0 || schemaCount > 0 {
			pb.toolsDirty = true
			if descCount > 0 {
				record(TargetToolDescription, descCount)
			}
			if schemaCount > 0 {
				record(TargetToolSchemaDesc, schemaCount)
			}
		}
	}

	return total, hitTargets
}

func (pb *parsedBody) serializeToRawMap() {
	if pb.anthSystemDirty {
		if pb.anthSystemDeleted {
			delete(pb.rawMap, "system")
		} else if pb.anthSystem != nil {
			pb.rawMap["system"] = pb.anthSystem.serialize()
		}
	}
	if pb.instructionsDirty {
		pb.rawMap["instructions"] = encodeJSONString(pb.instructions)
	}
	if pb.inputStringDirty {
		pb.rawMap["input"] = encodeJSONString(pb.inputString)
	}
	if pb.messagesDirty {
		out := make([]json.RawMessage, len(pb.messages))
		for i := range pb.messages {
			out[i] = pb.messages[i].serialize()
		}
		if enc, err := MarshalNoEscape(out); err == nil {
			pb.rawMap[pb.messagesKey] = json.RawMessage(enc)
		}
	}
	if pb.toolsDirty {
		pb.rawMap["tools"] = serializeTools(pb.tools)
	}
}
