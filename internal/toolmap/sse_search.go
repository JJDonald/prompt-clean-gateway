package toolmap

import (
	"bytes"
	"encoding/json"
	"strings"

	"prompt-clean-gateway/internal/rules"
)

const maxSearchArgBufferBytes = 16 * 1024

type rawSSEFrame struct {
	body []byte
	sep  []byte
}

type sseSearchState struct {
	protocol     string
	reqMap       *RequestMap
	rev          map[string]string
	searchFields map[string][]string // response tool name -> argFields
	searchBytes  [][]byte            // response tool name bytes for fast reject

	anth *anthropicSearchBuf
	resp map[string]*respSearchItem
	chat *chatSearchBuf
}

func newSSESearchState(protocol string, reqMap *RequestMap) *sseSearchState {
	if !reqMap.HasSearchTools() {
		return nil
	}
	fields := searchToolFieldsByMappedName(reqMap.SearchTools)
	if len(fields) == 0 {
		return nil
	}
	sBytes := make([][]byte, 0, len(fields))
	for name := range fields {
		sBytes = append(sBytes, []byte(name))
	}
	return &sseSearchState{
		protocol:     protocol,
		reqMap:       reqMap,
		rev:          reqMap.Reverse,
		searchFields: fields,
		searchBytes:  sBytes,
	}
}

func searchToolFieldsByMappedName(searchTools []ResolvedSearchTool) map[string][]string {
	if len(searchTools) == 0 {
		return nil
	}
	m := make(map[string][]string, len(searchTools))
	for _, st := range searchTools {
		if st.MappedName != "" && st.ArgField != "" {
			m[st.MappedName] = append(m[st.MappedName], st.ArgField)
		}
	}
	return m
}

func (s *sseSearchState) mayContainSearchTool(event []byte) bool {
	for _, b := range s.searchBytes {
		if bytes.Contains(event, b) {
			return true
		}
	}
	return false
}

func (s *sseSearchState) hasActiveBuffer() bool {
	if s == nil {
		return false
	}
	if s.anth != nil && s.anth.active {
		return true
	}
	if s.chat != nil {
		return true
	}
	for _, item := range s.resp {
		if !item.deltasDone {
			return true
		}
	}
	return false
}

func (s *sseSearchState) flushAll(emit func(body, sep []byte)) {
	if s == nil {
		return
	}
	if s.anth != nil && s.anth.active {
		s.flushAnthropic(emit)
	}
	if s.chat != nil {
		s.flushChat(emit)
	}
	if len(s.resp) > 0 {
		seen := make(map[*respSearchItem]struct{}, len(s.resp))
		for _, item := range s.resp {
			if _, ok := seen[item]; ok {
				continue
			}
			seen[item] = struct{}{}
			if !item.deltasDone && len(item.rawDeltas) > 0 {
				s.flushRespItem(item, "", emit)
			}
		}
	}
}

// processEvent handles one complete SSE event when search-tool argument restoration is enabled.
func (s *sseSearchState) processEvent(eventBody, sep []byte, mayHaveFake bool, emit func(body, sep []byte)) {
	if !s.hasActiveBuffer() && !mayHaveFake && !s.mayContainSearchTool(eventBody) {
		emit(eventBody, sep)
		return
	}

	lineSep, headerLines, dataPayload, hasData := splitSSEEvent(eventBody)
	if !hasData {
		if s.hasActiveBuffer() && bytes.Contains(eventBody, []byte("[DONE]")) {
			s.flushAll(emit)
		}
		emit(eventBody, sep)
		return
	}
	trimmed := bytes.TrimSpace(dataPayload)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("[DONE]")) || trimmed[0] != '{' {
		if bytes.Equal(trimmed, []byte("[DONE]")) {
			s.flushAll(emit)
		}
		emit(eventBody, sep)
		return
	}

	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		emit(eventBody, sep)
		return
	}

	switch s.protocol {
	case rules.ProtocolAnthropic:
		s.handleAnthropicEvent(eventBody, sep, lineSep, headerLines, trimmed, obj, emit)
	case rules.ProtocolChat:
		s.handleChatEvent(eventBody, sep, lineSep, headerLines, trimmed, obj, emit)
	default: // responses
		s.handleResponsesEvent(eventBody, sep, lineSep, headerLines, trimmed, obj, emit)
	}
}

func (s *sseSearchState) emitStandardRestored(eventBody, sep, lineSep []byte, headerLines [][]byte, dataJSON []byte, emit func(body, sep []byte)) {
	restored, changed := RestoreResponseJSONWithRequestMap(dataJSON, s.protocol, s.reqMap)
	if !changed {
		emit(eventBody, sep)
		return
	}
	emit(rebuildSSEEvent(lineSep, headerLines, restored), sep)
}

// --- Anthropic SSE state machine ---

type anthropicSearchBuf struct {
	active       bool
	index        int
	argFields    []string
	deltaHeaders [][]byte
	deltaLineSep []byte
	deltaSep     []byte
	rawEvents    []rawSSEFrame
	partialJSON  strings.Builder
	totalBytes   int
}

func (s *sseSearchState) handleAnthropicEvent(
	eventBody, sep, lineSep []byte,
	headerLines [][]byte,
	dataJSON []byte,
	obj map[string]json.RawMessage,
	emit func(body, sep []byte),
) {
	evType, _ := decodeStr(obj["type"])
	switch evType {
	case "content_block_start":
		if s.anth != nil && s.anth.active {
			s.flushAnthropic(emit)
		}
		if cbRaw, ok := obj["content_block"]; ok && isObject(cbRaw) {
			var cb map[string]json.RawMessage
			if err := json.Unmarshal(cbRaw, &cb); err == nil {
				if bt, _ := decodeStr(cb["type"]); bt == "tool_use" {
					if name, ok := decodeStr(cb["name"]); ok {
						if fields := s.searchFields[name]; len(fields) > 0 {
							idx := decodeInt(obj["index"], -1)
							s.anth = &anthropicSearchBuf{
								active:    true,
								index:     idx,
								argFields: fields,
							}
							// Emit the start event immediately (with name + any inline input restored).
							s.emitStandardRestored(eventBody, sep, lineSep, headerLines, dataJSON, emit)
							return
						}
					}
				}
			}
		}
		s.emitStandardRestored(eventBody, sep, lineSep, headerLines, dataJSON, emit)

	case "content_block_delta":
		if s.anth != nil && s.anth.active && decodeInt(obj["index"], -2) == s.anth.index {
			if dRaw, ok := obj["delta"]; ok && isObject(dRaw) {
				var delta map[string]json.RawMessage
				if err := json.Unmarshal(dRaw, &delta); err == nil {
					if dt, _ := decodeStr(delta["type"]); dt == "input_json_delta" {
						if pj, ok := decodeStr(delta["partial_json"]); ok {
							if len(s.anth.rawEvents) == 0 {
								s.anth.deltaHeaders = cloneByteSlices(headerLines)
								s.anth.deltaLineSep = cloneBytes(lineSep)
								s.anth.deltaSep = cloneBytes(sep)
							}
							s.anth.partialJSON.WriteString(pj)
							s.anth.rawEvents = append(s.anth.rawEvents, rawSSEFrame{
								body: cloneBytes(eventBody),
								sep:  cloneBytes(sep),
							})
							s.anth.totalBytes += len(eventBody)
							if s.anth.totalBytes > maxSearchArgBufferBytes {
								// Fail-open: replay buffered raw frames verbatim and stop buffering.
								s.replayAnthropicRaw(emit)
							}
							return
						}
					}
				}
			}
		}
		s.emitStandardRestored(eventBody, sep, lineSep, headerLines, dataJSON, emit)

	case "content_block_stop":
		if s.anth != nil && s.anth.active && decodeInt(obj["index"], -2) == s.anth.index {
			s.flushAnthropic(emit)
		}
		s.emitStandardRestored(eventBody, sep, lineSep, headerLines, dataJSON, emit)

	default:
		if s.anth != nil && s.anth.active {
			s.flushAnthropic(emit)
		}
		s.emitStandardRestored(eventBody, sep, lineSep, headerLines, dataJSON, emit)
	}
}

func (s *sseSearchState) replayAnthropicRaw(emit func(body, sep []byte)) {
	if s.anth == nil {
		return
	}
	for _, fr := range s.anth.rawEvents {
		emit(fr.body, fr.sep)
	}
	s.anth = nil
}

func (s *sseSearchState) flushAnthropic(emit func(body, sep []byte)) {
	if s.anth == nil || !s.anth.active {
		return
	}
	buf := s.anth
	s.anth = nil
	if len(buf.rawEvents) == 0 {
		return
	}
	restoredJSON, changed := rewriteJSONArgString(buf.partialJSON.String(), buf.argFields, s.rev)
	if !changed {
		for _, fr := range buf.rawEvents {
			emit(fr.body, fr.sep)
		}
		return
	}
	payloadObj := map[string]any{
		"type":  "content_block_delta",
		"index": buf.index,
		"delta": map[string]any{
			"type":         "input_json_delta",
			"partial_json": restoredJSON,
		},
	}
	enc, err := rules.MarshalNoEscape(payloadObj)
	if err != nil {
		for _, fr := range buf.rawEvents {
			emit(fr.body, fr.sep)
		}
		return
	}
	emit(rebuildSSEEvent(buf.deltaLineSep, buf.deltaHeaders, enc), buf.deltaSep)
}

// --- Responses SSE state machine ---

type respSearchItem struct {
	itemID       string
	outputIndex  int
	hasOutIdx    bool
	argFields    []string
	deltaType    string
	deltaHeaders [][]byte
	deltaLineSep []byte
	deltaSep     []byte
	rawDeltas    []rawSSEFrame
	argBuf       strings.Builder
	totalBytes   int
	deltasDone   bool
}

func (s *sseSearchState) lookupRespItem(obj map[string]json.RawMessage) *respSearchItem {
	if len(s.resp) == 0 {
		return nil
	}
	if itemID, ok := decodeStr(obj["item_id"]); ok && itemID != "" {
		if it, hit := s.resp["id:"+itemID]; hit {
			return it
		}
	}
	if idx := decodeInt(obj["output_index"], -1); idx >= 0 {
		if it, hit := s.resp["idx:"+itoa(idx)]; hit {
			return it
		}
	}
	return nil
}

func (s *sseSearchState) handleResponsesEvent(
	eventBody, sep, lineSep []byte,
	headerLines [][]byte,
	dataJSON []byte,
	obj map[string]json.RawMessage,
	emit func(body, sep []byte),
) {
	evType, _ := decodeStr(obj["type"])
	switch evType {
	case "response.output_item.added":
		if itemRaw, ok := obj["item"]; ok && isObject(itemRaw) {
			var item map[string]json.RawMessage
			if err := json.Unmarshal(itemRaw, &item); err == nil {
				itType, _ := decodeStr(item["type"])
				if itType == "function_call" || itType == "custom_tool_call" {
					if name, ok := decodeStr(item["name"]); ok {
						if fields := s.searchFields[name]; len(fields) > 0 {
							if s.resp == nil {
								s.resp = make(map[string]*respSearchItem)
							}
							itemID, _ := decodeStr(item["id"])
							outIdx := decodeInt(obj["output_index"], -1)
							rec := &respSearchItem{
								itemID:      itemID,
								outputIndex: outIdx,
								hasOutIdx:   outIdx >= 0,
								argFields:   fields,
							}
							if itemID != "" {
								s.resp["id:"+itemID] = rec
							}
							if outIdx >= 0 {
								s.resp["idx:"+itoa(outIdx)] = rec
							}
						}
					}
				}
			}
		}
		s.emitStandardRestored(eventBody, sep, lineSep, headerLines, dataJSON, emit)

	case "response.function_call_arguments.delta", "response.custom_tool_call_input.delta":
		if rec := s.lookupRespItem(obj); rec != nil && !rec.deltasDone {
			if deltaStr, ok := decodeStr(obj["delta"]); ok {
				if len(rec.rawDeltas) == 0 {
					rec.deltaType = evType
					rec.deltaHeaders = cloneByteSlices(headerLines)
					rec.deltaLineSep = cloneBytes(lineSep)
					rec.deltaSep = cloneBytes(sep)
				}
				rec.argBuf.WriteString(deltaStr)
				rec.rawDeltas = append(rec.rawDeltas, rawSSEFrame{
					body: cloneBytes(eventBody),
					sep:  cloneBytes(sep),
				})
				rec.totalBytes += len(eventBody)
				if rec.totalBytes > maxSearchArgBufferBytes {
					for _, fr := range rec.rawDeltas {
						emit(fr.body, fr.sep)
					}
					rec.rawDeltas = nil
					rec.deltasDone = true
				}
				return
			}
		}
		s.emitStandardRestored(eventBody, sep, lineSep, headerLines, dataJSON, emit)

	case "response.function_call_arguments.done", "response.custom_tool_call_input.done":
		if rec := s.lookupRespItem(obj); rec != nil {
			argKey := "arguments"
			if evType == "response.custom_tool_call_input.done" {
				argKey = "input"
			}
			fullArgs, hasArgs := decodeStr(obj[argKey])
			if !hasArgs {
				fullArgs = rec.argBuf.String()
			}
			restoredArgs, changed := rewriteJSONArgString(fullArgs, rec.argFields, s.rev)
			if !rec.deltasDone && len(rec.rawDeltas) > 0 {
				if changed {
					s.flushRespItem(rec, restoredArgs, emit)
				} else {
					for _, fr := range rec.rawDeltas {
						emit(fr.body, fr.sep)
					}
					rec.rawDeltas = nil
					rec.deltasDone = true
				}
			} else {
				rec.deltasDone = true
			}
			if changed && hasArgs {
				obj[argKey] = encodeStr(restoredArgs)
				if enc, err := rules.MarshalNoEscape(obj); err == nil {
					emit(rebuildSSEEvent(lineSep, headerLines, enc), sep)
					return
				}
			}
		}
		s.emitStandardRestored(eventBody, sep, lineSep, headerLines, dataJSON, emit)

	case "response.output_item.done":
		if rec := s.lookupRespItem(obj); rec != nil && !rec.deltasDone && len(rec.rawDeltas) > 0 {
			s.flushRespItem(rec, "", emit)
		}
		s.emitStandardRestored(eventBody, sep, lineSep, headerLines, dataJSON, emit)

	case "response.completed", "response.incomplete", "response.failed":
		s.flushAll(emit)
		s.emitStandardRestored(eventBody, sep, lineSep, headerLines, dataJSON, emit)

	default:
		s.emitStandardRestored(eventBody, sep, lineSep, headerLines, dataJSON, emit)
	}
}

func (s *sseSearchState) flushRespItem(rec *respSearchItem, knownRestored string, emit func(body, sep []byte)) {
	rec.deltasDone = true
	if len(rec.rawDeltas) == 0 {
		return
	}
	rawFrames := rec.rawDeltas
	rec.rawDeltas = nil

	restored := knownRestored
	changed := knownRestored != ""
	if !changed {
		restored, changed = rewriteJSONArgString(rec.argBuf.String(), rec.argFields, s.rev)
	}
	if !changed {
		for _, fr := range rawFrames {
			emit(fr.body, fr.sep)
		}
		return
	}
	evType := rec.deltaType
	if evType == "" {
		evType = "response.function_call_arguments.delta"
	}
	payload := map[string]any{
		"type":  evType,
		"delta": restored,
	}
	if rec.itemID != "" {
		payload["item_id"] = rec.itemID
	}
	if rec.hasOutIdx {
		payload["output_index"] = rec.outputIndex
	}
	enc, err := rules.MarshalNoEscape(payload)
	if err != nil {
		for _, fr := range rawFrames {
			emit(fr.body, fr.sep)
		}
		return
	}
	emit(rebuildSSEEvent(rec.deltaLineSep, rec.deltaHeaders, enc), rec.deltaSep)
}

// --- OpenAI Chat Completions SSE state machine ---

type chatSearchBuf struct {
	choiceIdx  int
	tcIdx      int
	argFields  []string
	firstObj   map[string]json.RawMessage
	firstCh    map[string]json.RawMessage
	firstDelta map[string]json.RawMessage
	firstTC    map[string]json.RawMessage
	firstFn    map[string]json.RawMessage
	headers    [][]byte
	lineSep    []byte
	sep        []byte
	rawEvents  []rawSSEFrame
	argBuf     strings.Builder
	totalBytes int
}

func (s *sseSearchState) handleChatEvent(
	eventBody, sep, lineSep []byte,
	headerLines [][]byte,
	dataJSON []byte,
	obj map[string]json.RawMessage,
	emit func(body, sep []byte),
) {
	// Check if this chunk is a pure single-tool-call delta chunk (no finish_reason, no content, no usage).
	choiceIdx, tcIdx, ch, delta, tc, fn, ok := parsePureChatToolCallDelta(obj)
	if !ok {
		if s.chat != nil {
			s.flushChat(emit)
		}
		s.emitStandardRestored(eventBody, sep, lineSep, headerLines, dataJSON, emit)
		return
	}

	fnName, hasName := decodeStr(fn["name"])
	fnArgs, _ := decodeStr(fn["arguments"])

	// Case 1: New search tool call opens.
	if hasName && fnName != "" {
		if s.chat != nil {
			s.flushChat(emit)
		}
		if fields := s.searchFields[fnName]; len(fields) > 0 {
			if origName, renamed := s.rev[fnName]; renamed {
				fn["name"] = encodeStr(origName)
			}
			buf := &chatSearchBuf{
				choiceIdx:  choiceIdx,
				tcIdx:      tcIdx,
				argFields:  fields,
				firstObj:   obj,
				firstCh:    ch,
				firstDelta: delta,
				firstTC:    tc,
				firstFn:    fn,
				headers:    cloneByteSlices(headerLines),
				lineSep:    cloneBytes(lineSep),
				sep:        cloneBytes(sep),
				rawEvents:  []rawSSEFrame{{body: cloneBytes(eventBody), sep: cloneBytes(sep)}},
				totalBytes: len(eventBody),
			}
			buf.argBuf.WriteString(fnArgs)
			s.chat = buf
			return
		}
		s.emitStandardRestored(eventBody, sep, lineSep, headerLines, dataJSON, emit)
		return
	}

	// Case 2: Continuation arguments delta for currently buffered search tool call.
	if s.chat != nil && s.chat.choiceIdx == choiceIdx && s.chat.tcIdx == tcIdx {
		s.chat.argBuf.WriteString(fnArgs)
		s.chat.rawEvents = append(s.chat.rawEvents, rawSSEFrame{
			body: cloneBytes(eventBody),
			sep:  cloneBytes(sep),
		})
		s.chat.totalBytes += len(eventBody)
		if s.chat.totalBytes > maxSearchArgBufferBytes {
			for _, fr := range s.chat.rawEvents {
				emit(fr.body, fr.sep)
			}
			s.chat = nil
		}
		return
	}

	// Case 3: Different tool call continuation — flush any open search buffer first.
	if s.chat != nil {
		s.flushChat(emit)
	}
	s.emitStandardRestored(eventBody, sep, lineSep, headerLines, dataJSON, emit)
}

func parsePureChatToolCallDelta(obj map[string]json.RawMessage) (
	choiceIdx int,
	tcIdx int,
	ch map[string]json.RawMessage,
	delta map[string]json.RawMessage,
	tc map[string]json.RawMessage,
	fn map[string]json.RawMessage,
	ok bool,
) {
	if uRaw, hasUsage := obj["usage"]; hasUsage && !isNullRaw(uRaw) {
		return 0, 0, nil, nil, nil, nil, false
	}
	choicesRaw, exists := obj["choices"]
	if !exists || !isArray(choicesRaw) {
		return 0, 0, nil, nil, nil, nil, false
	}
	var choices []json.RawMessage
	if err := json.Unmarshal(choicesRaw, &choices); err != nil || len(choices) != 1 || !isObject(choices[0]) {
		return 0, 0, nil, nil, nil, nil, false
	}
	if err := json.Unmarshal(choices[0], &ch); err != nil {
		return 0, 0, nil, nil, nil, nil, false
	}
	if frRaw, hasFR := ch["finish_reason"]; hasFR && !isNullRaw(frRaw) {
		if frStr, isStr := decodeStr(frRaw); !isStr || frStr != "" {
			return 0, 0, nil, nil, nil, nil, false
		}
	}
	deltaRaw, hasDelta := ch["delta"]
	if !hasDelta || !isObject(deltaRaw) {
		return 0, 0, nil, nil, nil, nil, false
	}
	if err := json.Unmarshal(deltaRaw, &delta); err != nil {
		return 0, 0, nil, nil, nil, nil, false
	}
	for _, nonToolKey := range []string{"content", "reasoning_content", "refusal"} {
		if v, has := delta[nonToolKey]; has && !isNullRaw(v) {
			if s, isStr := decodeStr(v); !isStr || s != "" {
				return 0, 0, nil, nil, nil, nil, false
			}
		}
	}
	tcsRaw, hasTCs := delta["tool_calls"]
	if !hasTCs || !isArray(tcsRaw) {
		return 0, 0, nil, nil, nil, nil, false
	}
	var tcs []json.RawMessage
	if err := json.Unmarshal(tcsRaw, &tcs); err != nil || len(tcs) != 1 || !isObject(tcs[0]) {
		return 0, 0, nil, nil, nil, nil, false
	}
	if err := json.Unmarshal(tcs[0], &tc); err != nil {
		return 0, 0, nil, nil, nil, nil, false
	}
	fnRaw, hasFn := tc["function"]
	if !hasFn || !isObject(fnRaw) {
		return 0, 0, nil, nil, nil, nil, false
	}
	if err := json.Unmarshal(fnRaw, &fn); err != nil {
		return 0, 0, nil, nil, nil, nil, false
	}
	return decodeInt(ch["index"], 0), decodeInt(tc["index"], 0), ch, delta, tc, fn, true
}

func (s *sseSearchState) flushChat(emit func(body, sep []byte)) {
	if s.chat == nil {
		return
	}
	buf := s.chat
	s.chat = nil

	restoredArgs, changed := rewriteJSONArgString(buf.argBuf.String(), buf.argFields, s.rev)
	if !changed {
		// Still ensure the first frame's function name is restored if the search tool itself was mapped.
		for i, fr := range buf.rawEvents {
			if i == 0 {
				lineSep, hdrs, dataPayload, hasData := splitSSEEvent(fr.body)
				if hasData {
					s.emitStandardRestored(fr.body, fr.sep, lineSep, hdrs, bytes.TrimSpace(dataPayload), emit)
					continue
				}
			}
			emit(fr.body, fr.sep)
		}
		return
	}

	buf.firstFn["arguments"] = encodeStr(restoredArgs)
	encFn, err1 := rules.MarshalNoEscape(buf.firstFn)
	if err1 == nil {
		buf.firstTC["function"] = json.RawMessage(encFn)
	}
	encTC, err2 := rules.MarshalNoEscape(buf.firstTC)
	if err2 == nil {
		buf.firstDelta["tool_calls"] = json.RawMessage(append(append([]byte("["), encTC...), ']'))
	}
	encDelta, err3 := rules.MarshalNoEscape(buf.firstDelta)
	if err3 == nil {
		buf.firstCh["delta"] = json.RawMessage(encDelta)
	}
	encCh, err4 := rules.MarshalNoEscape(buf.firstCh)
	if err4 == nil {
		buf.firstObj["choices"] = json.RawMessage(append(append([]byte("["), encCh...), ']'))
	}
	encObj, err5 := rules.MarshalNoEscape(buf.firstObj)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil {
		for _, fr := range buf.rawEvents {
			emit(fr.body, fr.sep)
		}
		return
	}
	emit(rebuildSSEEvent(buf.lineSep, buf.headers, encObj), buf.sep)
}

// --- SSE framing helpers ---

func splitSSEEvent(event []byte) (lineSep []byte, headerLines [][]byte, dataPayload []byte, hasData bool) {
	lineSep = []byte("\n")
	if bytes.Contains(event, []byte("\r\n")) {
		lineSep = []byte("\r\n")
	}
	lines := bytes.Split(event, lineSep)
	var dataVals [][]byte
	for _, line := range lines {
		if bytes.Equal(line, []byte("data")) {
			dataVals = append(dataVals, nil)
			hasData = true
		} else if bytes.HasPrefix(line, []byte("data:")) {
			val := line[5:]
			if len(val) > 0 && val[0] == ' ' {
				val = val[1:]
			}
			dataVals = append(dataVals, val)
			hasData = true
		} else {
			headerLines = append(headerLines, line)
		}
	}
	if hasData {
		dataPayload = bytes.Join(dataVals, []byte("\n"))
	}
	return lineSep, headerLines, dataPayload, hasData
}

func rebuildSSEEvent(lineSep []byte, headerLines [][]byte, dataJSON []byte) []byte {
	if len(lineSep) == 0 {
		lineSep = []byte("\n")
	}
	outLines := make([][]byte, 0, len(headerLines)+1)
	outLines = append(outLines, headerLines...)
	prefixed := make([]byte, 0, 6+len(dataJSON))
	prefixed = append(prefixed, "data: "...)
	prefixed = append(prefixed, dataJSON...)
	outLines = append(outLines, prefixed)
	return bytes.Join(outLines, lineSep)
}

func decodeInt(raw json.RawMessage, fallback int) int {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fallback
	}
	var n int
	if err := json.Unmarshal(trimmed, &n); err != nil {
		return fallback
	}
	return n
}

func isNullRaw(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

func cloneBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp
}

func cloneByteSlices(ss [][]byte) [][]byte {
	if len(ss) == 0 {
		return nil
	}
	out := make([][]byte, len(ss))
	for i, b := range ss {
		out[i] = cloneBytes(b)
	}
	return out
}
