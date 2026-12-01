package internal

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

// Bounds for how often a polled folder is re-read. Between them the interval
// is ten times the folder's last scan, so a large folder on a slow mount is
// read less often instead of keeping the mount busy.
const (
	minPollInterval = 500 * time.Millisecond
	maxPollInterval = 10 * time.Second
)

// pollInterval is the wait before the next scan of a folder whose last scan
// took scan.
func pollInterval(scan, lo, hi time.Duration) time.Duration {
	return min(max(10*scan, lo), hi)
}

// pollSource is an EventSource that finds changes by re-reading each folder
// and comparing the entries' size, modification time and type. It is for
// filesystems that do not deliver change notifications, such as WSL's
// mounts of Windows drives and network shares. A rename shows up as a
// removal and a creation, or as a write when it replaces an existing name.
type pollSource struct {
	lo, hi time.Duration
	events chan fsnotify.Event
	errs   chan error

	ctx  context.Context
	stop context.CancelFunc

	mu   sync.Mutex
	dirs map[string]context.CancelFunc
}

// entryState is what a scan records about one folder entry.
type entryState struct {
	size int64
	mod  int64 // modification time, Unix nanoseconds
	mode fs.FileMode
}

type snapshot map[string]entryState

func newPollSource(lo, hi time.Duration) *pollSource {
	ctx, stop := context.WithCancel(context.Background())
	return &pollSource{
		lo:     lo,
		hi:     hi,
		events: make(chan fsnotify.Event),
		errs:   make(chan error),
		ctx:    ctx,
		stop:   stop,
		dirs:   make(map[string]context.CancelFunc),
	}
}

func (p *pollSource) Events() <-chan fsnotify.Event { return p.events }
func (p *pollSource) Errors() <-chan error          { return p.errs }

// Close stops polling every folder.
func (p *pollSource) Close() { p.stop() }

// Add reads dir once as the baseline, then polls it until Remove. Adding a
// folder that is already polled does nothing.
func (p *pollSource) Add(dir string) error {
	dir = filepath.Clean(dir)
	p.mu.Lock()
	_, watched := p.dirs[dir]
	p.mu.Unlock()
	if watched {
		return nil
	}

	start := time.Now()
	base, err := scanFolder(dir)
	if err != nil {
		return err
	}
	scan := time.Since(start)

	p.mu.Lock()
	defer p.mu.Unlock()
	if _, watched := p.dirs[dir]; watched {
		return nil
	}
	ctx, cancel := context.WithCancel(p.ctx)
	p.dirs[dir] = cancel
	go p.poll(ctx, dir, base, scan)
	return nil
}

// Remove stops polling dir.
func (p *pollSource) Remove(dir string) error {
	dir = filepath.Clean(dir)
	p.mu.Lock()
	defer p.mu.Unlock()
	if cancel, ok := p.dirs[dir]; ok {
		cancel()
		delete(p.dirs, dir)
	}
	return nil
}

func (p *pollSource) poll(ctx context.Context, dir string, prev snapshot, scan time.Duration) {
	timer := time.NewTimer(pollInterval(scan, p.lo, p.hi))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		start := time.Now()
		next, err := scanFolder(dir)
		scan = time.Since(start)
		if err != nil {
			// The folder may be gone for a moment, for example while it is
			// replaced. Report it and keep the last baseline.
			select {
			case p.errs <- err:
			case <-ctx.Done():
				return
			}
		} else {
			for _, ev := range diffSnapshots(dir, prev, next) {
				select {
				case p.events <- ev:
				case <-ctx.Done():
					return
				}
			}
			prev = next
		}
		timer.Reset(pollInterval(scan, p.lo, p.hi))
	}
}

func scanFolder(dir string) (snapshot, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	snap := make(snapshot, len(entries))
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue // removed since ReadDir; the next scan settles it
		}
		snap[e.Name()] = entryState{size: info.Size(), mod: info.ModTime().UnixNano(), mode: info.Mode().Type()}
	}
	return snap, nil
}

// diffSnapshots returns one event per entry that was created, removed or
// changed between prev and next.
func diffSnapshots(dir string, prev, next snapshot) []fsnotify.Event {
	var events []fsnotify.Event
	for name, now := range next {
		path := filepath.Join(dir, name)
		was, existed := prev[name]
		switch {
		case !existed:
			events = append(events, fsnotify.Event{Name: path, Op: fsnotify.Create})
		case now != was:
			events = append(events, fsnotify.Event{Name: path, Op: fsnotify.Write})
		}
	}
	for name := range prev {
		if _, ok := next[name]; !ok {
			events = append(events, fsnotify.Event{Name: filepath.Join(dir, name), Op: fsnotify.Remove})
		}
	}
	return events
}
