package rules

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dlclark/regexp2"
)

const regexp2MatchTimeout = 200 * time.Millisecond

// Matches Parrot's _NESTED_QUANTIFIER_RE to reject obvious catastrophic backtracking shapes.
var nestedQuantifierRe = regexp.MustCompile(`\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\d*\})`)

// Detect Unicode escapes (\uXXXX) or lookarounds / backrefs that Go RE2 cannot handle directly.
var unicodeEscapeRe = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

// EngineKind tracks which compiled backend a rule uses (useful for diagnostics/tests).
type EngineKind string

const (
	EngineNone           EngineKind = "none"
	EngineLiteralFast    EngineKind = "literal_fast"
	EngineRE2            EngineKind = "re2"
	EngineRegexp2        EngineKind = "regexp2"
)

type replPartKind uint8

const (
	replLiteral replPartKind = iota
	replGroupIndex
	replGroupName
)

type replPart struct {
	kind      replPartKind
	literal   string
	groupIdx  int
	groupName string
}

// hybridMatcher wraps either Go stdlib RE2 (linear time) or regexp2 (PCRE lookaround fallback).
type hybridMatcher struct {
	kind    EngineKind
	re2     *regexp.Regexp
	re2Sub  map[string]int
	rx2     *regexp2.Regexp
	numSubs int

	// Sound pre-screen literals: every match MUST contain at least one of these substrings.
	// If empty, pre-screening is skipped and the regex runs unconditionally.
	reqAnyOf       []string
	reqCaseSens    bool
	reqAllASCII    bool
}

// ValidateRegex validates regex syntax, rejects nested quantifiers, and checks Python replacement template.
func ValidateRegex(pattern, fieldName string, caseSensitive bool, replacement *string) error {
	if pattern == "" {
		return validationErr("%s cannot be empty", fieldName)
	}
	if nestedQuantifierRe.MatchString(pattern) {
		return validationErr("%s contains unsafe nested quantifiers", fieldName)
	}
	m, err := compileHybridRegex(pattern, caseSensitive)
	if err != nil {
		return validationErr("%s is not a valid regex: %v", fieldName, err)
	}
	if replacement != nil {
		if _, err := parsePythonReplacement(*replacement, m); err != nil {
			return validationErr("%s replacement template is invalid: %v", fieldName, err)
		}
	}
	return nil
}

// needsRegexp2 returns true for regex features where Go RE2 either rejects the syntax
// (lookarounds, pattern backreferences) or diverges from Python 3 Unicode semantics
// (\b, \B, \w, \W treat CJK/Unicode letters as word characters in Python 3, whereas RE2 is ASCII-only).
func needsRegexp2(pattern string) bool {
	if strings.Contains(pattern, "(?=") ||
		strings.Contains(pattern, "(?!") ||
		strings.Contains(pattern, "(?<=") ||
		strings.Contains(pattern, "(?<!") ||
		strings.Contains(pattern, "(?P=") {
		return true
	}
	for i := 0; i < len(pattern)-1; i++ {
		if pattern[i] == '\\' {
			next := pattern[i+1]
			if (next >= '1' && next <= '9') || next == 'b' || next == 'B' || next == 'w' || next == 'W' {
				return true
			}
			i++
		}
	}
	return false
}

func compileHybridRegex(pattern string, caseSensitive bool) (*hybridMatcher, error) {
	// Convert Python (?P<name>...) named groups to standard syntax when compiling with regexp2.
	if !needsRegexp2(pattern) {
		re2Pat := pattern
		// Convert \uXXXX to RE2 \x{XXXX} if present.
		re2Pat = unicodeEscapeRe.ReplaceAllString(re2Pat, `\x{$1}`)
		if !caseSensitive {
			re2Pat = "(?i)" + re2Pat
		}
		if compiled, err := regexp.Compile(re2Pat); err == nil {
			subMap := make(map[string]int)
			for idx, name := range compiled.SubexpNames() {
				if idx > 0 && name != "" {
					subMap[name] = idx
				}
			}
			m := &hybridMatcher{
				kind:    EngineRE2,
				re2:     compiled,
				re2Sub:  subMap,
				numSubs: compiled.NumSubexp(),
			}
			m.initPrefilter(re2Pat, caseSensitive)
			return m, nil
		}
	}

	// Fallback to regexp2 (.NET/PCRE flavor, Unicode-aware by default).
	opts := regexp2.RegexOptions(regexp2.None)
	if !caseSensitive {
		opts |= regexp2.IgnoreCase
	}
	rx2Pat := convertPythonNamedGroupsForRegexp2(pattern)
	rx2, err := regexp2.Compile(rx2Pat, opts)
	if err != nil {
		return nil, err
	}
	rx2.MatchTimeout = regexp2MatchTimeout

	numSubs := 0
	for _, n := range rx2.GetGroupNumbers() {
		if n > numSubs {
			numSubs = n
		}
	}
	m := &hybridMatcher{
		kind:    EngineRegexp2,
		rx2:     rx2,
		numSubs: numSubs,
	}
	// Relax zero-width lookarounds to empty before extracting sound required literals.
	relaxed := stripLookaroundsForPrefilter(pattern)
	relaxed = unicodeEscapeRe.ReplaceAllString(relaxed, `\x{$1}`)
	if !caseSensitive {
		relaxed = "(?i)" + relaxed
	}
	m.initPrefilter(relaxed, caseSensitive)
	return m, nil
}

// initPrefilter extracts a mathematically sound disjunction of required literal substrings
// from a Perl regex AST. Removing lookarounds only widens the matched language, so any
// required literal of the relaxed AST is guaranteed to be present in every true match.
func (m *hybridMatcher) initPrefilter(re2Pat string, caseSensitive bool) {
	ast, err := syntax.Parse(re2Pat, syntax.Perl)
	if err != nil {
		return
	}
	ast = ast.Simplify()
	reqs := extractRequiredAnyOf(ast)
	if len(reqs) == 0 || len(reqs) > 8 {
		return
	}
	// Deduplicate and check whether case-insensitive fold + pure ASCII fast path applies.
	allCaseSens := caseSensitive
	seen := make(map[string]struct{}, len(reqs))
	cleaned := make([]string, 0, len(reqs))
	allASCII := true
	for _, req := range reqs {
		if req.foldCase {
			allCaseSens = false
		}
		lit := req.lit
		if len(lit) < 2 {
			// Skip 1-byte needles (too low selectivity).
			return
		}
		if !allCaseSens {
			lit = strings.ToLower(lit)
		}
		if !isPureASCII(lit) {
			allASCII = false
		}
		if _, ok := seen[lit]; !ok {
			seen[lit] = struct{}{}
			cleaned = append(cleaned, lit)
		}
	}
	if len(cleaned) == 0 {
		return
	}
	if !allCaseSens {
		// Re-normalize all to lower if an earlier item was added before foldCase became true.
		allASCII = true
		for i, s := range cleaned {
			cleaned[i] = strings.ToLower(s)
			if !isPureASCII(cleaned[i]) {
				allASCII = false
			}
		}
	}
	m.reqAnyOf = cleaned
	m.reqCaseSens = allCaseSens
	m.reqAllASCII = allASCII
}

type reqLiteral struct {
	lit      string
	foldCase bool
}

func extractRequiredAnyOf(re *syntax.Regexp) []reqLiteral {
	if re == nil {
		return nil
	}
	switch re.Op {
	case syntax.OpLiteral:
		if len(re.Rune) == 0 {
			return nil
		}
		s := string(re.Rune)
		// Only fold if FoldCase flag is set AND string actually has case variants.
		fold := (re.Flags&syntax.FoldCase) != 0 && !isCaselessTerm(s)
		return []reqLiteral{{lit: s, foldCase: fold}}
	case syntax.OpCapture:
		if len(re.Sub) == 1 {
			return extractRequiredAnyOf(re.Sub[0])
		}
		return nil
	case syntax.OpPlus:
		if len(re.Sub) == 1 {
			return extractRequiredAnyOf(re.Sub[0])
		}
		return nil
	case syntax.OpRepeat:
		if re.Min >= 1 && len(re.Sub) == 1 {
			return extractRequiredAnyOf(re.Sub[0])
		}
		return nil
	case syntax.OpConcat:
		// Every child in concat is required; pick the single most selective requirement
		// (fewest branches, longest minimum literal length).
		var best []reqLiteral
		bestScore := -1
		for _, sub := range re.Sub {
			cand := extractRequiredAnyOf(sub)
			if len(cand) == 0 {
				continue
			}
			minLen := len(cand[0].lit)
			for _, c := range cand[1:] {
				if len(c.lit) < minLen {
					minLen = len(c.lit)
				}
			}
			score := minLen*100 - len(cand)*10
			if best == nil || score > bestScore {
				best = cand
				bestScore = score
			}
		}
		return best
	case syntax.OpAlternate:
		if len(re.Sub) == 0 || len(re.Sub) > 8 {
			return nil
		}
		var combined []reqLiteral
		for _, sub := range re.Sub {
			cand := extractRequiredAnyOf(sub)
			if len(cand) == 0 {
				// One branch requires no fixed literal -> whole alternation cannot require one.
				return nil
			}
			combined = append(combined, cand...)
			if len(combined) > 8 {
				return nil
			}
		}
		return combined
	default:
		return nil
	}
}

// stripLookaroundsForPrefilter removes zero-width lookaround groups (?=...), (?!...), (?<=...), (?<!...)
// while respecting escapes and character classes [...].
func stripLookaroundsForPrefilter(pat string) string {
	var b strings.Builder
	b.Grow(len(pat))
	inClass := false
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		if c == '\\' && i+1 < len(pat) {
			b.WriteByte(c)
			b.WriteByte(pat[i+1])
			i++
			continue
		}
		if c == '[' && !inClass {
			inClass = true
			b.WriteByte(c)
			continue
		}
		if c == ']' && inClass {
			inClass = false
			b.WriteByte(c)
			continue
		}
		if !inClass && c == '(' && (strings.HasPrefix(pat[i:], "(?=") ||
			strings.HasPrefix(pat[i:], "(?!") ||
			strings.HasPrefix(pat[i:], "(?<=") ||
			strings.HasPrefix(pat[i:], "(?<!")) {
			// Skip balanced parentheses for this lookaround group.
			depth := 1
			j := i + 1
			subClass := false
			for j < len(pat) && depth > 0 {
				ch := pat[j]
				if ch == '\\' && j+1 < len(pat) {
					j += 2
					continue
				}
				if ch == '[' && !subClass {
					subClass = true
				} else if ch == ']' && subClass {
					subClass = false
				} else if !subClass {
					if ch == '(' {
						depth++
					} else if ch == ')' {
						depth--
					}
				}
				j++
			}
			if depth != 0 {
				return ""
			}
			i = j - 1
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func (m *hybridMatcher) mayMatch(text string) bool {
	if len(m.reqAnyOf) == 0 {
		return true
	}
	if m.reqCaseSens {
		for _, needle := range m.reqAnyOf {
			if strings.Contains(text, needle) {
				return true
			}
		}
		return false
	}
	if m.reqAllASCII {
		for _, lowerNeedle := range m.reqAnyOf {
			if containsFoldASCII(text, lowerNeedle) {
				return true
			}
		}
		return false
	}
	lower := strings.ToLower(text)
	for _, lowerNeedle := range m.reqAnyOf {
		if strings.Contains(lower, lowerNeedle) {
			return true
		}
	}
	return false
}

func isPureASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// containsFoldASCII checks case-insensitive containment of an already-lowercased pure ASCII needle
// in haystack with zero heap allocations. Safe for UTF-8 because ASCII bytes (<0x80) never appear
// inside multi-byte UTF-8 continuation/leading bytes (>=0x80).
func containsFoldASCII(haystack, lowerNeedle string) bool {
	nLen := len(lowerNeedle)
	hLen := len(haystack)
	if nLen == 0 {
		return true
	}
	if nLen > hLen {
		return false
	}
	first := lowerNeedle[0]
	firstUpper := first
	if first >= 'a' && first <= 'z' {
		firstUpper = first - 32
	}
	limit := hLen - nLen
	for i := 0; i <= limit; i++ {
		c := haystack[i]
		if c != first && c != firstUpper {
			continue
		}
		match := true
		for j := 1; j < nLen; j++ {
			hc := haystack[i+j]
			if hc >= 'A' && hc <= 'Z' {
				hc += 32
			}
			if hc != lowerNeedle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func partsNeedGroups(parts []replPart) bool {
	for _, p := range parts {
		if p.kind != replLiteral {
			return true
		}
	}
	return false
}

func joinLiteralParts(parts []replPart) string {
	if len(parts) == 0 {
		return ""
	}
	if len(parts) == 1 && parts[0].kind == replLiteral {
		return parts[0].literal
	}
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.literal)
	}
	return b.String()
}

var _ = unicode.ToLower // keep unicode import used if needed

// convertPythonNamedGroupsForRegexp2 converts (?P<name>...) -> (?<name>...) and (?P=name) -> \k<name>.
func convertPythonNamedGroupsForRegexp2(pattern string) string {
	if !strings.Contains(pattern, "(?P") {
		return pattern
	}
	var b strings.Builder
	b.Grow(len(pattern))
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '\\' && i+1 < len(pattern) {
			b.WriteByte(pattern[i])
			b.WriteByte(pattern[i+1])
			i++
			continue
		}
		if strings.HasPrefix(pattern[i:], "(?P<") {
			b.WriteString("(?<")
			i += 3
			continue
		}
		if strings.HasPrefix(pattern[i:], "(?P=") {
			end := strings.IndexByte(pattern[i+4:], ')')
			if end > 0 {
				name := pattern[i+4 : i+4+end]
				b.WriteString(`\k<`)
				b.WriteString(name)
				b.WriteByte('>')
				i += 4 + end
				continue
			}
		}
		b.WriteByte(pattern[i])
	}
	return b.String()
}

// parsePythonReplacement parses a Python re.sub replacement template into structured parts
// and validates group indices/names against the compiled matcher.
func parsePythonReplacement(tpl string, m *hybridMatcher) ([]replPart, error) {
	if !strings.ContainsRune(tpl, '\\') {
		if tpl == "" {
			return nil, nil
		}
		return []replPart{{kind: replLiteral, literal: tpl}}, nil
	}

	var parts []replPart
	var lit strings.Builder
	flushLit := func() {
		if lit.Len() > 0 {
			parts = append(parts, replPart{kind: replLiteral, literal: lit.String()})
			lit.Reset()
		}
	}

	for i := 0; i < len(tpl); i++ {
		if tpl[i] != '\\' {
			lit.WriteByte(tpl[i])
			continue
		}
		if i+1 >= len(tpl) {
			return nil, fmt.Errorf("bad escape (end of pattern)")
		}
		next := tpl[i+1]
		switch next {
		case '\\':
			lit.WriteByte('\\')
			i++
		case 'n':
			lit.WriteByte('\n')
			i++
		case 'r':
			lit.WriteByte('\r')
			i++
		case 't':
			lit.WriteByte('\t')
			i++
		case 'f':
			lit.WriteByte('\f')
			i++
		case 'v':
			lit.WriteByte('\v')
			i++
		case 'a':
			lit.WriteByte('\a')
			i++
		case 'b':
			lit.WriteByte('\b')
			i++
		case 'g':
			// \g<num> or \g<name>
			if i+2 >= len(tpl) || tpl[i+2] != '<' {
				return nil, fmt.Errorf("missing < after \\g")
			}
			closeIdx := strings.IndexByte(tpl[i+3:], '>')
			if closeIdx < 0 {
				return nil, fmt.Errorf("unterminated group name in \\g<...>")
			}
			ref := tpl[i+3 : i+3+closeIdx]
			if ref == "" {
				return nil, fmt.Errorf("empty group reference \\g<>")
			}
			i = i + 3 + closeIdx
			flushLit()
			if idx, err := strconv.Atoi(ref); err == nil {
				if idx < 0 || idx > m.numSubs {
					return nil, fmt.Errorf("invalid group reference %d", idx)
				}
				parts = append(parts, replPart{kind: replGroupIndex, groupIdx: idx})
			} else {
				if !m.hasNamedGroup(ref) {
					return nil, fmt.Errorf("unknown group name %q", ref)
				}
				parts = append(parts, replPart{kind: replGroupName, groupName: ref})
			}
		default:
			if next >= '1' && next <= '9' {
				// Parse 1- or 2-digit group reference like Python re (\1 .. \99),
				// matching Python's rule: 3-digit octal if valid, otherwise up to 2 decimal digits.
				j := i + 1
				digits := 0
				for j < len(tpl) && tpl[j] >= '0' && tpl[j] <= '9' && digits < 2 {
					j++
					digits++
				}
				idx, err := strconv.Atoi(tpl[i+1 : j])
				if err != nil || idx < 1 || idx > m.numSubs {
					return nil, fmt.Errorf("invalid group reference %d", idx)
				}
				flushLit()
				parts = append(parts, replPart{kind: replGroupIndex, groupIdx: idx})
				i = j - 1
			} else if (next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') {
				return nil, fmt.Errorf("bad escape \\%c", next)
			} else {
				// Non-ASCII-letter escape (e.g. \., \$) renders literally in Python re.sub.
				lit.WriteByte(next)
				i++
			}
		}
	}
	flushLit()
	return parts, nil
}

func (m *hybridMatcher) hasNamedGroup(name string) bool {
	if m.kind == EngineRE2 {
		_, ok := m.re2Sub[name]
		return ok
	}
	if m.kind == EngineRegexp2 {
		return m.rx2.GroupNumberFromName(name) >= 0
	}
	return false
}

// replaceAll applies compiled replacement parts to text, returning (newText, count, exceededCap, err).
func (m *hybridMatcher) replaceAll(text string, parts []replPart, maxRunes int) (string, int, bool, error) {
	if !m.mayMatch(text) {
		return text, 0, false, nil
	}
	if m.kind == EngineRE2 {
		if !partsNeedGroups(parts) {
			matches := m.re2.FindAllStringIndex(text, -1)
			if len(matches) == 0 {
				return text, 0, false, nil
			}
			lit := joinLiteralParts(parts)
			litRunes := utf8.RuneCountInString(lit)
			var b strings.Builder
			b.Grow(len(text))
			last := 0
			outRunes := 0
			for _, loc := range matches {
				seg := text[last:loc[0]]
				outRunes += utf8.RuneCountInString(seg) + litRunes
				if outRunes > maxRunes {
					return text, 0, true, nil
				}
				b.WriteString(seg)
				b.WriteString(lit)
				last = loc[1]
			}
			tail := text[last:]
			outRunes += utf8.RuneCountInString(tail)
			if outRunes > maxRunes {
				return text, 0, true, nil
			}
			b.WriteString(tail)
			return b.String(), len(matches), false, nil
		}

		matches := m.re2.FindAllStringSubmatchIndex(text, -1)
		if len(matches) == 0 {
			return text, 0, false, nil
		}
		var b strings.Builder
		b.Grow(len(text))
		last := 0
		outRunes := 0
		for _, loc := range matches {
			seg := text[last:loc[0]]
			outRunes += utf8.RuneCountInString(seg)
			if outRunes > maxRunes {
				return text, 0, true, nil
			}
			b.WriteString(seg)
			for _, p := range parts {
				var val string
				switch p.kind {
				case replLiteral:
					val = p.literal
				case replGroupIndex:
					s, e := loc[2*p.groupIdx], loc[2*p.groupIdx+1]
					if s >= 0 && e >= 0 {
						val = text[s:e]
					}
				case replGroupName:
					if idx, ok := m.re2Sub[p.groupName]; ok {
						s, e := loc[2*idx], loc[2*idx+1]
						if s >= 0 && e >= 0 {
							val = text[s:e]
						}
					}
				}
				outRunes += utf8.RuneCountInString(val)
				if outRunes > maxRunes {
					return text, 0, true, nil
				}
				b.WriteString(val)
			}
			last = loc[1]
		}
		tail := text[last:]
		outRunes += utf8.RuneCountInString(tail)
		if outRunes > maxRunes {
			return text, 0, true, nil
		}
		b.WriteString(tail)
		return b.String(), len(matches), false, nil
	}

	// regexp2 path (rune-indexed matches)
	match, err := m.rx2.FindStringMatch(text)
	if err != nil {
		return text, 0, false, err
	}
	if match == nil {
		return text, 0, false, nil
	}
	runes := []rune(text)
	var b strings.Builder
	b.Grow(len(text))
	lastRune := 0
	outRunes := 0
	count := 0
	for match != nil {
		count++
		seg := runes[lastRune:match.Index]
		outRunes += len(seg)
		if outRunes > maxRunes {
			return text, 0, true, nil
		}
		b.WriteString(string(seg))
		for _, p := range parts {
			var val string
			switch p.kind {
			case replLiteral:
				val = p.literal
			case replGroupIndex:
				if g := match.GroupByNumber(p.groupIdx); g != nil {
					val = g.String()
				}
			case replGroupName:
				if g := match.GroupByName(p.groupName); g != nil {
					val = g.String()
				}
			}
			outRunes += utf8.RuneCountInString(val)
			if outRunes > maxRunes {
				return text, 0, true, nil
			}
			b.WriteString(val)
		}
		lastRune = match.Index + match.Length
		match, err = m.rx2.FindNextMatch(match)
		if err != nil {
			return text, 0, false, err
		}
	}
	tail := runes[lastRune:]
	outRunes += len(tail)
	if outRunes > maxRunes {
		return text, 0, true, nil
	}
	b.WriteString(string(tail))
	return b.String(), count, false, nil
}

// wrapAll wraps each non-empty match with prefix/suffix, honoring skipIfWrapped.
func (m *hybridMatcher) wrapAll(text, prefix, suffix string, skipIfWrapped bool, maxRunes int) (string, int, bool, error) {
	if !m.mayMatch(text) {
		return text, 0, false, nil
	}
	if m.kind == EngineRE2 {
		matches := m.re2.FindAllStringIndex(text, -1)
		if len(matches) == 0 {
			return text, 0, false, nil
		}
		var b strings.Builder
		b.Grow(len(text) + len(matches)*(len(prefix)+len(suffix)))
		last := 0
		outRunes := 0
		count := 0
		for _, loc := range matches {
			start, end := loc[0], loc[1]
			seg := text[last:start]
			matched := text[start:end]
			outRunes += utf8.RuneCountInString(seg)
			b.WriteString(seg)
			if matched == "" {
				last = end
				continue
			}
			alreadyWrapped := skipIfWrapped &&
				(prefix == "" || strings.HasSuffix(text[:start], prefix)) &&
				(suffix == "" || strings.HasPrefix(text[end:], suffix))
			if alreadyWrapped {
				outRunes += utf8.RuneCountInString(matched)
				if outRunes > maxRunes {
					return text, 0, true, nil
				}
				b.WriteString(matched)
			} else {
				count++
				outRunes += utf8.RuneCountInString(prefix) + utf8.RuneCountInString(matched) + utf8.RuneCountInString(suffix)
				if outRunes > maxRunes {
					return text, 0, true, nil
				}
				b.WriteString(prefix)
				b.WriteString(matched)
				b.WriteString(suffix)
			}
			last = end
		}
		if count == 0 {
			return text, 0, false, nil
		}
		tail := text[last:]
		outRunes += utf8.RuneCountInString(tail)
		if outRunes > maxRunes {
			return text, 0, true, nil
		}
		b.WriteString(tail)
		return b.String(), count, false, nil
	}

	// regexp2 path (rune-indexed)
	match, err := m.rx2.FindStringMatch(text)
	if err != nil {
		return text, 0, false, err
	}
	if match == nil {
		return text, 0, false, nil
	}
	runes := []rune(text)
	prefixRunes := []rune(prefix)
	suffixRunes := []rune(suffix)
	var b strings.Builder
	b.Grow(len(text))
	lastRune := 0
	outRunes := 0
	count := 0
	for match != nil {
		start, end := match.Index, match.Index+match.Length
		seg := runes[lastRune:start]
		outRunes += len(seg)
		b.WriteString(string(seg))
		if match.Length == 0 {
			lastRune = end
			match, err = m.rx2.FindNextMatch(match)
			if err != nil {
				return text, 0, false, err
			}
			continue
		}
		matched := runes[start:end]
		alreadyWrapped := skipIfWrapped &&
			(len(prefixRunes) == 0 || hasRuneSuffix(runes[:start], prefixRunes)) &&
			(len(suffixRunes) == 0 || hasRunePrefix(runes[end:], suffixRunes))
		if alreadyWrapped {
			outRunes += len(matched)
			if outRunes > maxRunes {
				return text, 0, true, nil
			}
			b.WriteString(string(matched))
		} else {
			count++
			outRunes += len(prefixRunes) + len(matched) + len(suffixRunes)
			if outRunes > maxRunes {
				return text, 0, true, nil
			}
			b.WriteString(prefix)
			b.WriteString(string(matched))
			b.WriteString(suffix)
		}
		lastRune = end
		match, err = m.rx2.FindNextMatch(match)
		if err != nil {
			return text, 0, false, err
		}
	}
	if count == 0 {
		return text, 0, false, nil
	}
	tail := runes[lastRune:]
	outRunes += len(tail)
	if outRunes > maxRunes {
		return text, 0, true, nil
	}
	b.WriteString(string(tail))
	return b.String(), count, false, nil
}

func hasRuneSuffix(s, suffix []rune) bool {
	if len(s) < len(suffix) {
		return false
	}
	off := len(s) - len(suffix)
	for i := range suffix {
		if s[off+i] != suffix[i] {
			return false
		}
	}
	return true
}

func hasRunePrefix(s, prefix []rune) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := range prefix {
		if s[i] != prefix[i] {
			return false
		}
	}
	return true
}
