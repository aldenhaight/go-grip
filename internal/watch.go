package internal

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"

	"github.com/fsnotify/fsnotify"
)

// WatchMode selects how live reload notices file changes.
type WatchMode string

const (
	// WatchAuto uses change notifications, and polls folders on
	// filesystems that do not deliver them.
	WatchAuto WatchMode = "auto"
	// WatchNotify uses change notifications only.
	WatchNotify WatchMode = "notify"
	// WatchPoll polls every folder.
	WatchPoll WatchMode = "poll"
)

// WatchModes lists the accepted --watch values.
func WatchModes() []string {
	return []string{string(WatchAuto), string(WatchNotify), string(WatchPoll)}
}

// ParseWatchMode parses a --watch value, case-insensitively. Empty means
// auto.
func ParseWatchMode(s string) (WatchMode, error) {
	switch m := WatchMode(strings.ToLower(s)); m {
	case "":
		return WatchAuto, nil
	case WatchAuto, WatchNotify, WatchPoll:
		return m, nil
	}
	return "", fmt.Errorf("unknown watch mode %q, want one of %s", s, strings.Join(WatchModes(), ", "))
}

// newWatchSource returns the EventSource for mode. In auto mode, if change
// notifications cannot be set up at all, every folder is polled instead.
func newWatchSource(mode WatchMode, logger *slog.Logger) (EventSource, error) {
	logger = orDiscard(logger)
	switch mode {
	case WatchPoll:
		return newPollSource(minPollInterval, maxPollInterval), nil
	case WatchNotify:
		return newFsnotifySource()
	case WatchAuto, "":
	default:
		return nil, fmt.Errorf("unknown watch mode %q", mode)
	}
	notify, err := newFsnotifySource()
	if err != nil {
		logger.Warn("❌ change notifications unavailable, polling every folder", "err", err)
		return newPollSource(minPollInterval, maxPollInterval), nil
	}
	poll := newPollSource(minPollInterval, maxPollInterval)
	return newRoutedSource(notify, poll, lacksChangeNotifications, logger), nil
}

// routedSource sends each folder to the notification watcher, or to the
// poller when usePoll reports that the folder's filesystem does not deliver
// change notifications. Events from both arrive on one channel.
type routedSource struct {
	notify, poll EventSource
	usePoll      func(dir string) bool
	log          *slog.Logger
	events       chan fsnotify.Event
	errs         chan error

	// ctx is cancelled by Close, which stops the forwarders.
	ctx        context.Context
	stop       context.CancelFunc
	forwarding sync.WaitGroup
	closeOnce  sync.Once

	mu     sync.Mutex
	routes map[string]EventSource
}

func newRoutedSource(notify, poll EventSource, usePoll func(string) bool, logger *slog.Logger) *routedSource {
	ctx, stop := context.WithCancel(context.Background())
	r := &routedSource{
		ctx:     ctx,
		stop:    stop,
		notify:  notify,
		poll:    poll,
		usePoll: usePoll,
		log:     orDiscard(logger),
		events:  make(chan fsnotify.Event),
		errs:    make(chan error),
		routes:  make(map[string]EventSource),
	}
	for _, src := range []EventSource{notify, poll} {
		r.forwarding.Add(1)
		go r.forward(src)
	}
	return r
}

// Close closes both watchers, then r's channels. Further calls do nothing.
func (r *routedSource) Close() error {
	var err error
	r.closeOnce.Do(func() {
		r.stop()
		err = errors.Join(r.notify.Close(), r.poll.Close())
		r.forwarding.Wait()
		close(r.events)
		close(r.errs)
	})
	return err
}

// forward copies src's events and errors to r's channels until both of
// src's channels are closed or r is closed.
func (r *routedSource) forward(src EventSource) {
	defer r.forwarding.Done()
	events, errs := src.Events(), src.Errors()
	for events != nil || errs != nil {
		select {
		case <-r.ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				events = nil
				continue
			}
			if !send(r.ctx, r.events, ev) {
				return
			}
		case err, ok := <-errs:
			if !ok {
				errs = nil
				continue
			}
			if !send(r.ctx, r.errs, err) {
				return
			}
		}
	}
}

func (r *routedSource) Events() <-chan fsnotify.Event { return r.events }
func (r *routedSource) Errors() <-chan error          { return r.errs }

func (r *routedSource) Add(dir string) error {
	dir = filepath.Clean(dir)
	src := r.notify
	if r.usePoll(dir) {
		src = r.poll
		r.log.Debug("watch polling", "dir", dir, "reason", "filesystem has no change notifications")
	}
	if err := src.Add(dir); err != nil {
		return err
	}
	r.mu.Lock()
	r.routes[dir] = src
	r.mu.Unlock()
	return nil
}

func (r *routedSource) Remove(dir string) error {
	dir = filepath.Clean(dir)
	r.mu.Lock()
	src, ok := r.routes[dir]
	delete(r.routes, dir)
	r.mu.Unlock()
	if !ok {
		return fmt.Errorf("not watched: %s", dir)
	}
	return src.Remove(dir)
}
