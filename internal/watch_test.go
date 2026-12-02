package internal

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
)

func TestParseWatchMode(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		in   string
		want WatchMode
	}{
		{"auto", WatchAuto},
		{"", WatchAuto},
		{"notify", WatchNotify},
		{"POLL", WatchPoll},
	} {
		got, err := ParseWatchMode(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("ParseWatchMode(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}
	if _, err := ParseWatchMode("inotify"); err == nil {
		t.Error("expected an unknown mode to be an error")
	}
}

func TestRoutedSourceSendsEachFolderToOneWatcher(t *testing.T) {
	t.Parallel()

	notify, poll := newFakeSource(), newFakeSource()
	slow := osPath("mnt", "c", "docs")
	fast := osPath("home", "me", "docs")
	src := newRoutedSource(notify, poll, func(dir string) bool { return dir == slow }, nil)

	for _, d := range []string{slow, fast} {
		if err := src.Add(d); err != nil {
			t.Fatalf("add %s: %v", d, err)
		}
	}
	if err := src.Remove(slow); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := src.Remove(fast); err != nil {
		t.Fatalf("remove: %v", err)
	}

	nAdded, nRemoved := notify.calls()
	pAdded, pRemoved := poll.calls()
	if len(nAdded) != 1 || nAdded[0] != fast || len(nRemoved) != 1 || nRemoved[0] != fast {
		t.Fatalf("notify watcher: added %q removed %q, want only %s", nAdded, nRemoved, fast)
	}
	if len(pAdded) != 1 || pAdded[0] != slow || len(pRemoved) != 1 || pRemoved[0] != slow {
		t.Fatalf("poll watcher: added %q removed %q, want only %s", pAdded, pRemoved, slow)
	}
}

func TestRoutedSourceMergesEvents(t *testing.T) {
	t.Parallel()

	notify, poll := newFakeSource(), newFakeSource()
	src := newRoutedSource(notify, poll, func(string) bool { return false }, nil)

	a := fsnotify.Event{Name: filepath.Join(osPath("home"), "a.md"), Op: fsnotify.Write}
	b := fsnotify.Event{Name: filepath.Join(osPath("mnt", "c"), "b.md"), Op: fsnotify.Create}
	go func() { notify.events <- a }()
	if ev := nextEvent(t, src); ev != a {
		t.Fatalf("got %v, want %v", ev, a)
	}
	go func() { poll.events <- b }()
	if ev := nextEvent(t, src); ev != b {
		t.Fatalf("got %v, want %v", ev, b)
	}
}

func TestNewWatchSourceModes(t *testing.T) {
	t.Parallel()

	poll, err := newWatchSource(WatchPoll, nil)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if _, ok := poll.(*pollSource); !ok {
		t.Fatalf("poll mode: got %T, want *pollSource", poll)
	}

	notify, err := newWatchSource(WatchNotify, nil)
	if err != nil {
		t.Fatalf("notify: %v", err)
	}
	if _, ok := notify.(*fsnotifySource); !ok {
		t.Fatalf("notify mode: got %T, want *fsnotifySource", notify)
	}

	auto, err := newWatchSource(WatchAuto, nil)
	if err != nil {
		t.Fatalf("auto: %v", err)
	}
	if _, ok := auto.(*routedSource); !ok {
		t.Fatalf("auto mode: got %T, want *routedSource", auto)
	}

	for _, src := range []EventSource{poll, notify, auto} {
		if err := src.Close(); err != nil {
			t.Fatalf("close %T: %v", src, err)
		}
	}

	if _, err := newWatchSource("inotify", nil); err == nil {
		t.Fatal("expected an unknown mode to be an error")
	}
}

func TestRoutedSourceCloseClosesEverything(t *testing.T) {
	t.Parallel()

	notify, poll := newPollSource(testPoll, 50*testPoll), newPollSource(testPoll, 50*testPoll)
	src := newRoutedSource(notify, poll, func(string) bool { return true }, nil)
	dir := t.TempDir()
	if err := src.Add(dir); err != nil {
		t.Fatalf("add: %v", err)
	}
	// Nobody reads, so a forwarder may be blocked sending; Close must not hang.
	replaceFile(t, filepath.Join(dir, "a.md"), "# A\n")
	time.Sleep(5 * testPoll)

	done := make(chan error, 1)
	go func() { done <- src.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return")
	}
	for _, ch := range []<-chan fsnotify.Event{src.Events(), notify.Events(), poll.Events()} {
		if _, ok := <-ch; ok {
			t.Fatal("expected every events channel to be closed")
		}
	}
	if err := src.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

// A temp folder is on a local filesystem, which delivers notifications.
func TestLocalFolderIsNotPolled(t *testing.T) {
	t.Parallel()

	if lacksChangeNotifications(t.TempDir()) {
		t.Fatal("expected the test temp folder to support change notifications")
	}
}
