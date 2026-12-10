package rules

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

func effectiveMaxRunes(origRunes int) int {
	capVal := origRunes * 4
	if origRunes+MaxExpansionSlack > capVal {
		capVal = origRunes + MaxExpansionSlack
	}
	if capVal > MaxRewrittenTextLen {
		capVal = MaxRewrittenTextLen
	}
	if origRunes > capVal {
		return origRunes
	}
	return capVal
}

func isCaselessTerm(s string) bool {
	for _, r := range s {
		if unicode.ToLower(r) != r || unicode.ToUpper(r) != r || unicode.SimpleFold(r) != r {
			return false
		}
	}
	return true
}

func warnOnce(warned map[string]struct{}, ruleID string, warn func(string), msg string) {
	if warn == nil {
		return
	}
	if warned != nil {
		if _, exists := warned[ruleID]; exists {
			return
		}
		warned[ruleID] = struct{}{}
	}
	warn(msg)
}

func applyRuleToText(rule *CompiledRule, text string, warned map[string]struct{}, warn func(string)) (string, int) {
	if text == "" {
		return text, 0
	}
	origRunes := utf8.RuneCountInString(text)
	maxRunes := effectiveMaxRunes(origRunes)

	if rule.Mode == ModeLiteral {
		if rule.literalCaseless {
			if len(rule.literalTerms) == 1 {
				term := rule.literalTerms[0]
				if !strings.Contains(text, term) {
					return text, 0
				}
				if rule.ActionType == ActionReplace {
					count := strings.Count(text, term)
					if count == 0 {
						return text, 0
					}
					newRunes := origRunes + count*(utf8.RuneCountInString(rule.Replacement)-utf8.RuneCountInString(term))
					if newRunes > maxRunes {
						warnOnce(warned, rule.ID, warn, fmt.Sprintf("[prompt_rules] rule %q expansion cap exceeded (%d -> %d), skipped", rule.ID, origRunes, newRunes))
						return text, 0
					}
					return strings.ReplaceAll(text, term, rule.Replacement), count
				}
			} else {
				found := false
				for _, t := range rule.literalTerms {
					if strings.Contains(text, t) {
						found = true
						break
					}
				}
				if !found {
					return text, 0
				}
			}
		} else if rule.literalAllASCII {
			found := false
			for _, t := range rule.literalLowerTerms {
				if containsFoldASCII(text, t) {
					found = true
					break
				}
			}
			if !found {
				return text, 0
			}
		} else {
			lower := strings.ToLower(text)
			found := false
			for _, t := range rule.literalLowerTerms {
				if strings.Contains(lower, t) {
					found = true
					break
				}
			}
			if !found {
				return text, 0
			}
		}
	}

	if rule.matcher == nil {
		return text, 0
	}

	switch rule.ActionType {
	case ActionReplace:
		newText, count, exceeded, err := rule.matcher.replaceAll(text, rule.replParts, maxRunes)
		if err != nil {
			warnOnce(warned, rule.ID, warn, fmt.Sprintf("[prompt_rules] rule %q regex match failed, skipped (input_runes=%d)", rule.ID, origRunes))
			return text, 0
		}
		if exceeded {
			warnOnce(warned, rule.ID, warn, fmt.Sprintf("[prompt_rules] rule %q expansion cap exceeded, skipped", rule.ID))
			return text, 0
		}
		return newText, count
	case ActionWrap:
		newText, count, exceeded, err := rule.matcher.wrapAll(text, rule.Prefix, rule.Suffix, rule.SkipIfWrapped, maxRunes)
		if err != nil {
			warnOnce(warned, rule.ID, warn, fmt.Sprintf("[prompt_rules] rule %q regex match failed, skipped (input_runes=%d)", rule.ID, origRunes))
			return text, 0
		}
		if exceeded {
			warnOnce(warned, rule.ID, warn, fmt.Sprintf("[prompt_rules] rule %q expansion cap exceeded, skipped", rule.ID))
			return text, 0
		}
		return newText, count
	default:
		return text, 0
	}
}

func applySystemAffix(text, affix, position string) (string, int) {
	if affix == "" {
		return text, 0
	}
	if position == ActionPrependSystem {
		if strings.HasPrefix(text, affix) {
			return text, 0
		}
		sep := ""
		if text != "" && !strings.HasSuffix(affix, "\n") && !strings.HasPrefix(text, "\n") {
			sep = "\n\n"
		}
		return affix + sep + text, 1
	}
	if strings.HasSuffix(text, affix) {
		return text, 0
	}
	sep := ""
	if text != "" && !strings.HasSuffix(text, "\n") && !strings.HasPrefix(affix, "\n") {
		sep = "\n\n"
	}
	return text + sep + affix, 1
}

// fnmatchCase implements Python's fnmatch.fnmatchcase (*, ?, [seq], [!seq]) on runes.
func fnmatchCase(s, pattern string) bool {
	return matchRunes([]rune(s), []rune(pattern))
}

func matchRunes(s, p []rune) bool {
	si, pi := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(p) && p[pi] == '?' {
			si++
			pi++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if pi < len(p) && p[pi] == '[' {
			matched, nextPi, ok := matchCharClass(s[si], p, pi)
			if ok {
				if matched {
					si++
					pi = nextPi
					continue
				}
			} else if p[pi] == s[si] {
				si++
				pi++
				continue
			}
			if starIdx != -1 {
				pi = starIdx + 1
				matchIdx++
				si = matchIdx
			} else {
				return false
			}
		} else if pi < len(p) && p[pi] == s[si] {
			si++
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func matchCharClass(ch rune, p []rune, start int) (matched bool, nextIdx int, valid bool) {
	i := start + 1
	if i >= len(p) {
		return false, 0, false
	}
	negate := false
	if p[i] == '!' || p[i] == '^' {
		negate = true
		i++
	}
	first := i
	found := false
	for i < len(p) {
		if p[i] == ']' && i > first {
			if negate {
				return !found, i + 1, true
			}
			return found, i + 1, true
		}
		if i+2 < len(p) && p[i+1] == '-' && p[i+2] != ']' {
			lo, hi := p[i], p[i+2]
			if lo > hi {
				lo, hi = hi, lo
			}
			if ch >= lo && ch <= hi {
				found = true
			}
			i += 3
			continue
		}
		if ch == p[i] {
			found = true
		}
		i++
	}
	return false, 0, false
}

func truncateRunes(s string, maxChars int) string {
	if maxChars <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= maxChars {
		return s
	}
	return string(r[:maxChars]) + "...(truncated)"
}
