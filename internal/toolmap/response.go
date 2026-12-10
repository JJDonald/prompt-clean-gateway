package toolmap

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"prompt-clean-gateway/internal/rules"
)

// RestoreHTTPResponse wraps or rewrites an upstream HTTP response to restore mapped tool names
// for both non-streaming JSON and SSE text/event-stream responses.
// If reqMap has no mappings, this is a strict no-op.
func RestoreHTTPResponse(resp *http.Response, protocol string, reqMap *RequestMap, maxJSONBytes int64, warn func(string)) error {
	if resp == nil || resp.Body == nil || !reqMap.HasMappings() {
		return nil
	}
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	ce := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))

	// Only touch JSON or SSE streams; leave binary/HTML/other responses completely untouched.
	isSSE := strings.Contains(ct, "text/event-stream")
	isJSON := strings.Contains(ct, "json")
	if !isSSE && !isJSON {
		return nil
	}

	// Handle gzip encoding transparently; fail-open on exotic encodings (br/zstd).
	if ce != "" && ce != "gzip" && ce != "identity" {
		if warn != nil {
			warn("[tool_map] unsupported response Content-Encoding=" + ce + ", skipping tool restoration")
		}
		return nil
	}

	if isSSE {
		src := resp.Body
		if ce == "gzip" {
			gz, err := gzip.NewReader(src)
			if err != nil {
				return err
			}
			src = &gzipReadCloser{gz: gz, raw: src}
			resp.Header.Del("Content-Encoding")
		}
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
		resp.Body = newSSERestoreReader(src, protocol, reqMap)
		return nil
	}

	// Non-streaming JSON response
	if maxJSONBytes <= 0 {
		maxJSONBytes = 32 * 1024 * 1024
	}
	src := resp.Body
	rawBody, err := io.ReadAll(io.LimitReader(src, maxJSONBytes+1))
	if err != nil {
		// The body is incomplete; let ReverseProxy close it and report an upstream error
		// instead of forwarding a truncated body under the original Content-Length.
		return err
	}
	if int64(len(rawBody)) > maxJSONBytes {
		// Oversized: fail-open by streaming the already-read prefix followed by the unread remainder.
		resp.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(rawBody), src),
			Closer: src,
		}
		return nil
	}
	_ = src.Close()

	jsonBytes := rawBody
	wasGzip := ce == "gzip"
	if wasGzip {
		gz, err := gzip.NewReader(bytes.NewReader(rawBody))
		if err != nil {
			resp.Body = io.NopCloser(bytes.NewReader(rawBody))
			return nil
		}
		dec, err := io.ReadAll(io.LimitReader(gz, maxJSONBytes+1))
		_ = gz.Close()
		if err != nil || int64(len(dec)) > maxJSONBytes {
			resp.Body = io.NopCloser(bytes.NewReader(rawBody))
			return nil
		}
		jsonBytes = dec
	}

	restored, changed := RestoreResponseJSONWithRequestMap(jsonBytes, protocol, reqMap)
	if !changed {
		resp.Body = io.NopCloser(bytes.NewReader(rawBody))
		return nil
	}

	resp.Body = io.NopCloser(bytes.NewReader(restored))
	resp.ContentLength = int64(len(restored))
	resp.Header.Set("Content-Length", strconv.Itoa(len(restored)))
	resp.Header.Del("Transfer-Encoding")
	if wasGzip {
		resp.Header.Del("Content-Encoding")
	}
	return nil
}

type gzipReadCloser struct {
	gz  *gzip.Reader
	raw io.ReadCloser
}

func (g *gzipReadCloser) Read(p []byte) (int, error) { return g.gz.Read(p) }
func (g *gzipReadCloser) Close() error {
	err1 := g.gz.Close()
	err2 := g.raw.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

// RestoreResponseJSON restores mapped tool names inside a non-streaming JSON response or SSE data JSON payload.
// Strictly modifies only protocol tool-call name fields and returns (original, false) when nothing changes.
func RestoreResponseJSON(data []byte, protocol string, rev map[string]string) ([]byte, bool) {
	return restoreResponseJSON(data, protocol, rev, nil)
}

// RestoreResponseJSONWithRequestMap restores mapped tool names and allowlisted search-tool argument fields
// (e.g. PI-Desktop's ToolSearch({ query })) inside a JSON response payload.
func RestoreResponseJSONWithRequestMap(data []byte, protocol string, reqMap *RequestMap) ([]byte, bool) {
	if !reqMap.HasMappings() {
		return data, false
	}
	return restoreResponseJSON(data, protocol, reqMap.Reverse, reqMap.SearchTools)
}

func restoreResponseJSON(data []byte, protocol string, rev map[string]string, searchTools []ResolvedSearchTool) ([]byte, bool) {
	if len(data) == 0 || len(rev) == 0 {
		return data, false
	}
	if !containsAnyMappedBytes(data, rev) {
		return data, false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
		return data, false
	}

	searchFields := searchToolFieldsByMappedName(searchTools)
	changed := false
	switch protocol {
	case rules.ProtocolChat:
		changed = restoreChatResponseObj(obj, rev, searchFields)
	case rules.ProtocolAnthropic:
		changed = restoreAnthropicResponseObj(obj, rev, searchFields)
	default: // responses
		changed = restoreResponsesObj(obj, rev, searchFields)
	}
	if !changed {
		return data, false
	}
	enc, err := rules.MarshalNoEscape(obj)
	if err != nil {
		return data, false
	}
	return enc, true
}

func containsAnyMappedBytes(data []byte, rev map[string]string) bool {
	for mapped := range rev {
		if bytes.Contains(data, []byte(mapped)) {
			return true
		}
	}
	return false
}

// --- Chat (non-streaming + SSE delta) ---

func restoreChatResponseObj(obj map[string]json.RawMessage, rev map[string]string, searchFields map[string][]string) bool {
	choicesRaw, ok := obj["choices"]
	if !ok || !isArray(choicesRaw) {
		return false
	}
	var choices []json.RawMessage
	if err := json.Unmarshal(choicesRaw, &choices); err != nil {
		return false
	}
	anyChanged := false
	for i, rc := range choices {
		if !isObject(rc) {
			continue
		}
		var ch map[string]json.RawMessage
		if err := json.Unmarshal(rc, &ch); err != nil {
			continue
		}
		chChanged := false
		for _, field := range []string{"delta", "message"} {
			subRaw, ok := ch[field]
			if !ok || !isObject(subRaw) {
				continue
			}
			if newSub, ok := restoreChatMessageLike(subRaw, rev, searchFields); ok {
				ch[field] = newSub
				chChanged = true
			}
		}
		if chChanged {
			if encC, err := rules.MarshalNoEscape(ch); err == nil {
				choices[i] = json.RawMessage(encC)
				anyChanged = true
			}
		}
	}
	if !anyChanged {
		return false
	}
	if encChoices, err := rules.MarshalNoEscape(choices); err == nil {
		obj["choices"] = json.RawMessage(encChoices)
		return true
	}
	return false
}

func restoreChatMessageLike(raw json.RawMessage, rev map[string]string, searchFields map[string][]string) (json.RawMessage, bool) {
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return raw, false
	}
	changed := false
	if tcsRaw, ok := msg["tool_calls"]; ok && isArray(tcsRaw) {
		var tcs []json.RawMessage
		if err := json.Unmarshal(tcsRaw, &tcs); err == nil {
			tcsChanged := false
			for i, rtc := range tcs {
				var tc map[string]json.RawMessage
				if err := json.Unmarshal(rtc, &tc); err != nil {
					continue
				}
				if fnRaw, ok := tc["function"]; ok && isObject(fnRaw) {
					var fn map[string]json.RawMessage
					if err := json.Unmarshal(fnRaw, &fn); err == nil {
						fnChanged := false
						if n, ok := decodeStr(fn["name"]); ok {
							if fields := searchFields[n]; len(fields) > 0 {
								if argsStr, ok := decodeStr(fn["arguments"]); ok {
									if nextArgs, mod := rewriteJSONArgString(argsStr, fields, rev); mod {
										fn["arguments"] = encodeStr(nextArgs)
										fnChanged = true
									}
								}
							}
							if orig, ok := rev[n]; ok {
								fn["name"] = encodeStr(orig)
								fnChanged = true
							}
						}
						if fnChanged {
							if encFn, err := rules.MarshalNoEscape(fn); err == nil {
								tc["function"] = json.RawMessage(encFn)
								if encTC, err := rules.MarshalNoEscape(tc); err == nil {
									tcs[i] = json.RawMessage(encTC)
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
					changed = true
				}
			}
		}
	}
	if fcRaw, ok := msg["function_call"]; ok && isObject(fcRaw) {
		var fc map[string]json.RawMessage
		if err := json.Unmarshal(fcRaw, &fc); err == nil {
			fcChanged := false
			if n, ok := decodeStr(fc["name"]); ok {
				if fields := searchFields[n]; len(fields) > 0 {
					if argsStr, ok := decodeStr(fc["arguments"]); ok {
						if nextArgs, mod := rewriteJSONArgString(argsStr, fields, rev); mod {
							fc["arguments"] = encodeStr(nextArgs)
							fcChanged = true
						}
					}
				}
				if orig, ok := rev[n]; ok {
					fc["name"] = encodeStr(orig)
					fcChanged = true
				}
			}
			if fcChanged {
				if encFC, err := rules.MarshalNoEscape(fc); err == nil {
					msg["function_call"] = json.RawMessage(encFC)
					changed = true
				}
			}
		}
	}
	if !changed {
		return raw, false
	}
	enc, err := rules.MarshalNoEscape(msg)
	if err != nil {
		return raw, false
	}
	return json.RawMessage(enc), true
}

// --- Responses (non-streaming + SSE events) ---

func restoreResponsesObj(obj map[string]json.RawMessage, rev map[string]string, searchFields map[string][]string) bool {
	changed := false
	// Non-streaming top-level output[]
	if outRaw, ok := obj["output"]; ok && isArray(outRaw) {
		if newOut, ok := restoreResponsesOutputList(outRaw, rev, searchFields); ok {
			obj["output"] = newOut
			changed = true
		}
	}
	// SSE response.output_item.added / response.output_item.done -> top-level item
	if itemRaw, ok := obj["item"]; ok && isObject(itemRaw) {
		if newItem, ok := restoreResponsesItem(itemRaw, rev, searchFields); ok {
			obj["item"] = newItem
			changed = true
		}
	}
	// SSE response.completed / response.incomplete / response.in_progress -> top-level response.output[]
	if respRaw, ok := obj["response"]; ok && isObject(respRaw) {
		var respObj map[string]json.RawMessage
		if err := json.Unmarshal(respRaw, &respObj); err == nil {
			if outRaw, ok := respObj["output"]; ok && isArray(outRaw) {
				if newOut, ok := restoreResponsesOutputList(outRaw, rev, searchFields); ok {
					respObj["output"] = newOut
					if encResp, err := rules.MarshalNoEscape(respObj); err == nil {
						obj["response"] = json.RawMessage(encResp)
						changed = true
					}
				}
			}
		}
	}
	return changed
}

func restoreResponsesOutputList(raw json.RawMessage, rev map[string]string, searchFields map[string][]string) (json.RawMessage, bool) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return raw, false
	}
	anyChanged := false
	for i, ri := range items {
		if newItem, ok := restoreResponsesItem(ri, rev, searchFields); ok {
			items[i] = newItem
			anyChanged = true
		}
	}
	if !anyChanged {
		return raw, false
	}
	enc, err := rules.MarshalNoEscape(items)
	if err != nil {
		return raw, false
	}
	return json.RawMessage(enc), true
}

func restoreResponsesItem(raw json.RawMessage, rev map[string]string, searchFields map[string][]string) (json.RawMessage, bool) {
	if !isObject(raw) {
		return raw, false
	}
	var item map[string]json.RawMessage
	if err := json.Unmarshal(raw, &item); err != nil {
		return raw, false
	}
	typ, _ := decodeStr(item["type"])
	if typ != "function_call" && typ != "custom_tool_call" {
		return raw, false
	}
	n, ok := decodeStr(item["name"])
	if !ok {
		return raw, false
	}
	changed := false
	if fields := searchFields[n]; len(fields) > 0 {
		argKey := "arguments"
		if typ == "custom_tool_call" {
			if _, hasInput := item["input"]; hasInput {
				argKey = "input"
			}
		}
		if argsStr, ok := decodeStr(item[argKey]); ok {
			if nextArgs, mod := rewriteJSONArgString(argsStr, fields, rev); mod {
				item[argKey] = encodeStr(nextArgs)
				changed = true
			}
		}
	}
	if orig, ok := rev[n]; ok {
		item["name"] = encodeStr(orig)
		changed = true
	}
	if !changed {
		return raw, false
	}
	enc, err := rules.MarshalNoEscape(item)
	if err != nil {
		return raw, false
	}
	return json.RawMessage(enc), true
}

// --- Anthropic (non-streaming + SSE events) ---

func restoreAnthropicResponseObj(obj map[string]json.RawMessage, rev map[string]string, searchFields map[string][]string) bool {
	changed := false
	// Non-streaming top-level content[]
	if cRaw, ok := obj["content"]; ok && isArray(cRaw) {
		if newC, ok := restoreAnthropicBlocks(cRaw, rev, searchFields); ok {
			obj["content"] = newC
			changed = true
		}
	}
	// SSE content_block_start -> top-level content_block
	if cbRaw, ok := obj["content_block"]; ok && isObject(cbRaw) {
		if newCB, ok := restoreAnthropicBlock(cbRaw, rev, searchFields); ok {
			obj["content_block"] = newCB
			changed = true
		}
	}
	// SSE message_start -> top-level message.content[]
	if msgRaw, ok := obj["message"]; ok && isObject(msgRaw) {
		var msgObj map[string]json.RawMessage
		if err := json.Unmarshal(msgRaw, &msgObj); err == nil {
			if cRaw, ok := msgObj["content"]; ok && isArray(cRaw) {
				if newC, ok := restoreAnthropicBlocks(cRaw, rev, searchFields); ok {
					msgObj["content"] = newC
					if encM, err := rules.MarshalNoEscape(msgObj); err == nil {
						obj["message"] = json.RawMessage(encM)
						changed = true
					}
				}
			}
		}
	}
	return changed
}

func restoreAnthropicBlocks(raw json.RawMessage, rev map[string]string, searchFields map[string][]string) (json.RawMessage, bool) {
	var blocks []json.RawMessage
	if err := json.Unmarshal(raw, &blocks); err != nil {
		return raw, false
	}
	anyChanged := false
	for i, rb := range blocks {
		if newB, ok := restoreAnthropicBlock(rb, rev, searchFields); ok {
			blocks[i] = newB
			anyChanged = true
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

func restoreAnthropicBlock(raw json.RawMessage, rev map[string]string, searchFields map[string][]string) (json.RawMessage, bool) {
	if !isObject(raw) {
		return raw, false
	}
	var blk map[string]json.RawMessage
	if err := json.Unmarshal(raw, &blk); err != nil {
		return raw, false
	}
	btype, _ := decodeStr(blk["type"])
	switch btype {
	case "tool_use", "server_tool_use":
		if n, ok := decodeStr(blk["name"]); ok {
			blkChanged := false
			if btype == "tool_use" {
				if fields := searchFields[n]; len(fields) > 0 {
					if inpRaw, ok := blk["input"]; ok && isObject(inpRaw) {
						if nextInp, mod := rewriteJSONArgObject(inpRaw, fields, rev); mod {
							blk["input"] = nextInp
							blkChanged = true
						}
					}
				}
			}
			if orig, ok := rev[n]; ok {
				blk["name"] = encodeStr(orig)
				blkChanged = true
			}
			if blkChanged {
				if enc, err := rules.MarshalNoEscape(blk); err == nil {
					return json.RawMessage(enc), true
				}
			}
		}
	case "tool_reference":
		if n, ok := decodeStr(blk["tool_name"]); ok {
			if orig, ok := rev[n]; ok {
				blk["tool_name"] = encodeStr(orig)
				if enc, err := rules.MarshalNoEscape(blk); err == nil {
					return json.RawMessage(enc), true
				}
			}
		}
	case "tool_addition":
		if tRaw, ok := blk["tool"]; ok && isObject(tRaw) {
			var toolObj map[string]json.RawMessage
			if err := json.Unmarshal(tRaw, &toolObj); err == nil {
				if dRaw, ok := toolObj["definition"]; ok && isObject(dRaw) {
					var defObj map[string]json.RawMessage
					if err := json.Unmarshal(dRaw, &defObj); err == nil {
						if n, ok := decodeStr(defObj["name"]); ok {
							if orig, ok := rev[n]; ok {
								defObj["name"] = encodeStr(orig)
								if encDef, err := rules.MarshalNoEscape(defObj); err == nil {
									toolObj["definition"] = json.RawMessage(encDef)
									if encTool, err := rules.MarshalNoEscape(toolObj); err == nil {
										blk["tool"] = json.RawMessage(encTool)
										if encB, err := rules.MarshalNoEscape(blk); err == nil {
											return json.RawMessage(encB), true
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
	return raw, false
}

// --- TCP-split-safe SSE streaming reader ---

const maxSSEFrameBytes = 1024 * 1024 // includes event delimiter

var errSSEFrameTooLarge = errors.New("upstream SSE frame exceeds 1 MiB")

type sseRestoreReader struct {
	src       io.ReadCloser
	protocol  string
	rev       map[string]string
	fakeBytes [][]byte
	search    *sseSearchState

	pending []byte
	ready   []byte
	eof     bool
	err     error // upstream read error, surfaced after buffered events are delivered
	readBuf []byte
}

func newSSERestoreReader(src io.ReadCloser, protocol string, reqMap *RequestMap) *sseRestoreReader {
	rev := reqMap.Reverse
	fakes := make([][]byte, 0, len(rev))
	for fake := range rev {
		fakes = append(fakes, []byte(fake))
	}
	return &sseRestoreReader{
		src:       src,
		protocol:  protocol,
		rev:       rev,
		fakeBytes: fakes,
		search:    newSSESearchState(protocol, reqMap),
		readBuf:   make([]byte, 8192),
	}
}

func (r *sseRestoreReader) Close() error {
	return r.src.Close()
}

func (r *sseRestoreReader) emitFrame(body, sep []byte) {
	r.ready = append(r.ready, body...)
	if len(sep) > 0 {
		r.ready = append(r.ready, sep...)
	}
}

func (r *sseRestoreReader) processSSEEvent(eventBody, sep []byte) {
	if r.search != nil {
		r.search.processEvent(eventBody, sep, r.mayContainFake(eventBody), r.emitFrame)
		return
	}
	r.emitFrame(r.restoreSingleSSEEvent(eventBody), sep)
}

func (r *sseRestoreReader) Read(p []byte) (int, error) {
	for len(r.ready) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		if r.eof {
			return 0, io.EOF
		}
		n, err := r.src.Read(r.readBuf)
		if n > 0 {
			// A delimiter split across reads can start up to three bytes back.
			scanFrom := max(0, len(r.pending)-3)
			r.pending = append(r.pending, r.readBuf[:n]...)
			if frameErr := r.drainCompleteEvents(scanFrom); frameErr != nil {
				r.err = frameErr
				continue
			}
		}
		if err != nil {
			if err == io.EOF {
				r.eof = true
				if len(r.pending) > 0 {
					// Flush any trailing incomplete or delimiter-less event cleanly on EOF.
					r.processSSEEvent(r.pending, nil)
					r.pending = nil
				}
				if r.search != nil {
					r.search.flushAll(r.emitFrame)
				}
				if len(r.ready) == 0 {
					return 0, io.EOF
				}
			} else {
				if r.search != nil {
					r.search.flushAll(r.emitFrame)
				}
				r.err = err
				if len(r.ready) > 0 {
					// Deliver already-buffered clean events before surfacing error on next Read.
					break
				}
				return 0, err
			}
		}
	}

	copied := copy(p, r.ready)
	if copied == len(r.ready) {
		r.ready = r.ready[:0]
	} else {
		r.ready = r.ready[copied:]
	}
	return copied, nil
}

func (r *sseRestoreReader) drainCompleteEvents(scanFrom int) error {
	for {
		idx, sepLen := findSSEEventBoundary(r.pending[scanFrom:])
		if idx < 0 {
			if len(r.pending) > maxSSEFrameBytes {
				return errSSEFrameTooLarge
			}
			return nil
		}
		idx += scanFrom
		scanFrom = 0
		if idx+sepLen > maxSSEFrameBytes {
			return errSSEFrameTooLarge
		}
		eventBody := r.pending[:idx]
		sep := r.pending[idx : idx+sepLen]
		r.processSSEEvent(eventBody, sep)
		remaining := r.pending[idx+sepLen:]
		if len(remaining) == 0 {
			r.pending = r.pending[:0]
			return nil
		}
		r.pending = remaining
	}
}

// findSSEEventBoundary locates the earliest "\n\n" or "\r\n\r\n" boundary.
func findSSEEventBoundary(buf []byte) (idx int, sepLen int) {
	iLF := bytes.Index(buf, []byte("\n\n"))
	iCRLF := bytes.Index(buf, []byte("\r\n\r\n"))
	if iLF < 0 && iCRLF < 0 {
		return -1, 0
	}
	if iLF >= 0 && (iCRLF < 0 || iLF < iCRLF) {
		return iLF, 2
	}
	return iCRLF, 4
}

func (r *sseRestoreReader) mayContainFake(event []byte) bool {
	for _, f := range r.fakeBytes {
		if bytes.Contains(event, f) {
			return true
		}
	}
	return false
}

func (r *sseRestoreReader) restoreSingleSSEEvent(event []byte) []byte {
	// Zero-JSON-parse fast path for 99%+ of SSE chunks (text_delta, thinking_delta, ping, [DONE]).
	if !r.mayContainFake(event) {
		return event
	}
	lineSep := []byte("\n")
	if bytes.Contains(event, []byte("\r\n")) {
		lineSep = []byte("\r\n")
	}
	lines := bytes.Split(event, lineSep)
	var dataIndices []int
	var dataVals [][]byte
	for i, line := range lines {
		if bytes.Equal(line, []byte("data")) {
			dataIndices = append(dataIndices, i)
			dataVals = append(dataVals, nil)
		} else if bytes.HasPrefix(line, []byte("data:")) {
			dataIndices = append(dataIndices, i)
			val := line[5:]
			if len(val) > 0 && val[0] == ' ' {
				val = val[1:]
			}
			dataVals = append(dataVals, val)
		}
	}
	if len(dataIndices) == 0 {
		return event
	}
	joined := bytes.Join(dataVals, []byte("\n"))
	restored, changed := RestoreResponseJSON(joined, r.protocol, r.rev)
	if !changed {
		return event
	}

	outLines := make([][]byte, 0, len(lines)-len(dataIndices)+1)
	firstDataIdx := dataIndices[0]
	skipSet := make(map[int]struct{}, len(dataIndices)-1)
	for _, idx := range dataIndices[1:] {
		skipSet[idx] = struct{}{}
	}
	for i, line := range lines {
		if i == firstDataIdx {
			prefixed := make([]byte, 0, 6+len(restored))
			prefixed = append(prefixed, "data: "...)
			prefixed = append(prefixed, restored...)
			outLines = append(outLines, prefixed)
			continue
		}
		if _, skip := skipSet[i]; skip {
			continue
		}
		outLines = append(outLines, line)
	}
	return bytes.Join(outLines, lineSep)
}
