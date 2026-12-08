package debugbuf

import (
	"sync"
	"sync/atomic"
	"time"

	"prompt-clean-gateway/internal/rules"
)

// Entry captures a single in-memory debug record (never persisted to disk, never contains credentials).
type Entry struct {
	Seq               uint64             `json:"seq"`
	Timestamp         time.Time          `json:"timestamp"`
	Profile           string             `json:"profile"`
	Protocol          string             `json:"protocol"`
	Method            string             `json:"method"`
	Path              string             `json:"path"`
	UpstreamPath      string             `json:"upstreamPath"`
	Model             string             `json:"model,omitempty"`
	UserAgent         string             `json:"userAgent,omitempty"`
	Changed           bool               `json:"changed"`
	FailedOpen        bool               `json:"failedOpen,omitempty"`
	FailReason        string             `json:"failReason,omitempty"`
	TotalReplacements int                `json:"totalReplacements"`
	Hits              []rules.RuleHit    `json:"hits"`
	DurationMs        float64            `json:"durationMs"`
	PayloadBytes      int                `json:"payloadBytes"`
	Diffs             []rules.TargetDiff `json:"diffs,omitempty"`
	ToolMappings      map[string]string  `json:"toolMappings,omitempty"`
}

// Snapshot is returned by the admin debug endpoint.
type Snapshot struct {
	Enabled         bool    `json:"enabled"`
	BufferSize      int     `json:"bufferSize"`
	MaxSnippetChars int     `json:"maxSnippetChars"`
	Count           int     `json:"count"`
	Items           []Entry `json:"items"`
}

// Ring is an off-by-default, thread-safe, bounded in-memory ring buffer.
type Ring struct {
	enabled         atomic.Bool
	maxSnippetChars atomic.Int64

	mu    sync.RWMutex
	cap   int
	items []Entry
	head  int // next write position
	count int
	seq   uint64
}

// New creates a new in-memory debug ring buffer.
func New(enabled bool, bufferSize, maxSnippetChars int) *Ring {
	if bufferSize <= 0 {
		bufferSize = 50
	}
	if bufferSize > 1000 {
		bufferSize = 1000
	}
	if maxSnippetChars <= 0 {
		maxSnippetChars = 4000
	}
	if maxSnippetChars > 65536 {
		maxSnippetChars = 65536
	}
	r := &Ring{
		cap:   bufferSize,
		items: make([]Entry, bufferSize),
	}
	r.enabled.Store(enabled)
	r.maxSnippetChars.Store(int64(maxSnippetChars))
	return r
}

// Enabled is a lock-free fast check used on the hot request path.
func (r *Ring) Enabled() bool {
	if r == nil {
		return false
	}
	return r.enabled.Load()
}

// MaxSnippetChars returns the configured snippet length cap.
func (r *Ring) MaxSnippetChars() int {
	if r == nil {
		return 4000
	}
	return int(r.maxSnippetChars.Load())
}

// Record stores an entry when debug capture is enabled.
func (r *Ring) Record(e Entry) {
	if r == nil || !r.enabled.Load() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.enabled.Load() {
		return
	}
	r.seq++
	e.Seq = r.seq
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	if e.Hits == nil {
		e.Hits = []rules.RuleHit{}
	}
	r.items[r.head] = e
	r.head = (r.head + 1) % r.cap
	if r.count < r.cap {
		r.count++
	}
}

// Snapshot returns entries ordered newest-first.
func (r *Ring) Snapshot() Snapshot {
	if r == nil {
		return Snapshot{Items: []Entry{}}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Entry, 0, r.count)
	for i := 0; i < r.count; i++ {
		idx := (r.head - 1 - i + r.cap) % r.cap
		out = append(out, r.items[idx])
	}
	return Snapshot{
		Enabled:         r.enabled.Load(),
		BufferSize:      r.cap,
		MaxSnippetChars: int(r.maxSnippetChars.Load()),
		Count:           len(out),
		Items:           out,
	}
}

// Configure updates runtime debug settings and optionally clears buffered entries.
func (r *Ring) Configure(enabled *bool, bufferSize, maxSnippetChars *int, clear bool) Snapshot {
	r.mu.Lock()
	if enabled != nil {
		r.enabled.Store(*enabled)
		// Automatically wipe in-memory samples when disabling debug capture.
		if !*enabled {
			clear = true
		}
	}
	if maxSnippetChars != nil && *maxSnippetChars > 0 {
		v := *maxSnippetChars
		if v > 65536 {
			v = 65536
		}
		r.maxSnippetChars.Store(int64(v))
	}
	if bufferSize != nil && *bufferSize > 0 {
		newCap := *bufferSize
		if newCap > 1000 {
			newCap = 1000
		}
		if newCap != r.cap {
			// Retain most recent entries up to newCap unless clearing.
			var kept []Entry
			if !clear && r.count > 0 {
				n := r.count
				if n > newCap {
					n = newCap
				}
				kept = make([]Entry, 0, n)
				start := (r.head - n + r.cap) % r.cap
				for i := 0; i < n; i++ {
					kept = append(kept, r.items[(start+i)%r.cap])
				}
			}
			r.cap = newCap
			r.items = make([]Entry, newCap)
			r.head = 0
			r.count = 0
			for _, item := range kept {
				r.items[r.head] = item
				r.head = (r.head + 1) % r.cap
				r.count++
			}
		}
	}
	if clear {
		for i := range r.items {
			r.items[i] = Entry{}
		}
		r.head = 0
		r.count = 0
	}
	r.mu.Unlock()
	return r.Snapshot()
}

// Clear wipes all entries in memory immediately.
func (r *Ring) Clear() Snapshot {
	return r.Configure(nil, nil, nil, true)
}
