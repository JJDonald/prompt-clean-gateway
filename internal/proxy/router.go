package proxy

import (
	"net/http"
	"sort"
	"strings"

	"prompt-clean-gateway/internal/config"
	"prompt-clean-gateway/internal/rules"
)

// MatchResult holds the matched profile and the rewritten upstream path.
type MatchResult struct {
	Profile      *config.ProfileRuntime
	UpstreamPath string
}

// Router resolves incoming HTTP paths to configured profiles using longest-prefix segment matching.
type Router struct {
	routes []*config.ProfileRuntime
}

// NewRouter builds a longest-prefix path router from all profiles in Store.
func NewRouter(store *config.Store) *Router {
	profiles := store.Profiles()
	sorted := make([]*config.ProfileRuntime, len(profiles))
	copy(sorted, profiles)
	sort.SliceStable(sorted, func(i, j int) bool {
		pi := sorted[i].Config.PathPrefix
		pj := sorted[j].Config.PathPrefix
		if pi == "/" && pj != "/" {
			return false
		}
		if pj == "/" && pi != "/" {
			return true
		}
		return len(pi) > len(pj)
	})
	return &Router{routes: sorted}
}

// Match returns the matching profile and upstream path, or nil if no route matches.
func (rt *Router) Match(reqPath string) *MatchResult {
	if reqPath == "" {
		reqPath = "/"
	}
	for _, pr := range rt.routes {
		prefix := pr.Config.PathPrefix
		if prefix == "/" {
			return &MatchResult{
				Profile:      pr,
				UpstreamPath: reqPath,
			}
		}
		if reqPath == prefix || strings.HasPrefix(reqPath, prefix+"/") {
			upPath := reqPath
			if pr.Config.ShouldStripPrefix {
				upPath = strings.TrimPrefix(reqPath, prefix)
				if upPath == "" {
					upPath = "/"
				}
			}
			return &MatchResult{
				Profile:      pr,
				UpstreamPath: upPath,
			}
		}
	}
	return nil
}

// DetectProtocol identifies supported LLM JSON request endpoints (POST only).
func DetectProtocol(method, upstreamPath string) (string, bool) {
	if method != http.MethodPost {
		return "", false
	}
	p := strings.TrimRight(upstreamPath, "/")
	switch p {
	case "/v1/chat/completions", "/chat/completions":
		return rules.ProtocolChat, true
	case "/v1/responses", "/responses":
		return rules.ProtocolResponses, true
	case "/v1/messages", "/messages":
		return rules.ProtocolAnthropic, true
	default:
		return "", false
	}
}
