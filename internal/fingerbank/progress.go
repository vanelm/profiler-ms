package fingerbank

import (
	"sync"
	"time"
)

// Progress tracks the state of a long-running sync operation (download + ingestion).
// All methods are safe for concurrent use.
type Progress struct {
	mu        sync.RWMutex
	phase     string // idle, downloading, ingesting:devices, ingesting:oui, ingesting:fingerprints, done, error
	current   int64
	total     int64
	startedAt time.Time
	updatedAt time.Time
	message   string // human-readable detail (e.g. error text)
}

// Snapshot is a point-in-time copy of progress state, suitable for JSON serialisation.
type Snapshot struct {
	Phase     string  `json:"phase"`
	Current   int64   `json:"current"`
	Total     int64   `json:"total"`
	Percent   float64 `json:"percent"`
	StartedAt string  `json:"started_at,omitempty"`
	Elapsed   string  `json:"elapsed,omitempty"`
	Message   string  `json:"message,omitempty"`
}

func (p *Progress) begin(phase string, total int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.phase = phase
	p.current = 0
	p.total = total
	p.message = ""
	now := time.Now()
	p.updatedAt = now
	if p.startedAt.IsZero() {
		p.startedAt = now
	}
}

func (p *Progress) set(current int64) {
	p.mu.Lock()
	p.current = current
	p.updatedAt = time.Now()
	p.mu.Unlock()
}

func (p *Progress) finish(msg string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.phase = "done"
	p.message = msg
	p.updatedAt = time.Now()
}

func (p *Progress) fail(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.phase = "error"
	p.message = err.Error()
	p.updatedAt = time.Now()
}

func (p *Progress) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.phase = "idle"
	p.current = 0
	p.total = 0
	p.startedAt = time.Time{}
	p.updatedAt = time.Time{}
	p.message = ""
}

// Snapshot returns a point-in-time copy of the progress state.
func (p *Progress) Snapshot() Snapshot {
	p.mu.RLock()
	defer p.mu.RUnlock()

	s := Snapshot{
		Phase:   p.phase,
		Current: p.current,
		Total:   p.total,
	}
	if p.total > 0 {
		s.Percent = float64(p.current) / float64(p.total) * 100
		// Clamp to 2 decimal places worth of precision
		s.Percent = float64(int(s.Percent*100)) / 100
	}
	if !p.startedAt.IsZero() {
		s.StartedAt = p.startedAt.UTC().Format(time.RFC3339)
		s.Elapsed = time.Since(p.startedAt).Truncate(time.Second).String()
	}
	if p.message != "" {
		s.Message = p.message
	}
	return s
}
