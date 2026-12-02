package internal

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
)

const testPoll = 10 * time.Millisecond

func newTestPollSource(t *testing.T) *pollSource {
	t.Helper()
	src := newPollSource(testPoll, 50*testPoll)
	t.Cleanup(func() { _ = src.Close() })
	return src
}

// nextEvent waits for one event from src.
func nextEvent(t *testing.T, src EventSource) fsnotify.Event {
	t.Helper()
	select {
	case ev := <-src.Events():
		return ev
	case err := <-src.Errors():
		t.Fatalf("unexpected error: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for an event")
	}
	return fsnotify.Event{}
}

// noEvent checks src stays quiet for several poll intervals.
func noEvent(t *testing.T, src EventSource) {
	t.Helper()
	select {
	case ev := <-src.Events():
		t.Fatalf("unexpected event %v", ev)
	case err := <-src.Errors():
		t.Fatalf("unexpected error %v", err)
	case <-time.After(10 * testPoll):
	}
}

// replaceFile gives path new content in one step, by renaming a file
// written elsewhere over it, so a poll can never see it half written.
func replaceFile(t *testing.T, path, content string) {
	t.Helper()
	tmp := filepath.Join(t.TempDir(), filepath.Base(path))
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatalf("rename onto %s: %v", path, err)
	}
}

func TestPollSourceReportsChanges(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	a := filepath.Join(dir, "a.md")
	replaceFile(t, a, "# A\n")
	src := newTestPollSource(t)
	if err := src.Add(dir); err != nil {
		t.Fatalf("add: %v", err)
	}
	// What was there when the folder was added is not a change.
	noEvent(t, src)

	replaceFile(t, a, "# A, longer\n")
	if ev := nextEvent(t, src); ev.Name != a || ev.Op != fsnotify.Write {
		t.Fatalf("expected a write to %s, got %v", a, ev)
	}

	b := filepath.Join(dir, "b.md")
	replaceFile(t, b, "# B\n")
	if ev := nextEvent(t, src); ev.Name != b || ev.Op != fsnotify.Create {
		t.Fatalf("expected %s to be created, got %v", b, ev)
	}

	if err := os.Remove(b); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if ev := nextEvent(t, src); ev.Name != b || ev.Op != fsnotify.Remove {
		t.Fatalf("expected %s to be removed, got %v", b, ev)
	}
	noEvent(t, src)
}

func TestPollSourceSeesSameSizeRewrite(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	a := filepath.Join(dir, "a.md")
	replaceFile(t, a, "# A\n")
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(a, old, old); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	src := newTestPollSource(t)
	if err := src.Add(dir); err != nil {
		t.Fatalf("add: %v", err)
	}

	replaceFile(t, a, "# B\n") // same length, new modification time
	if ev := nextEvent(t, src); ev.Name != a || ev.Op != fsnotify.Write {
		t.Fatalf("expected a write to %s, got %v", a, ev)
	}
}

func TestPollSourceSeesEditorStyleSave(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	a := filepath.Join(dir, "a.md")
	replaceFile(t, a, "# A\n")
	src := newTestPollSource(t)
	if err := src.Add(dir); err != nil {
		t.Fatalf("add: %v", err)
	}

	// Write a temp file in the folder and rename it over the original, as
	// editors do. A poll in between may also see the temp file come and go.
	tmp := filepath.Join(dir, "a.md.tmp")
	if err := os.WriteFile(tmp, []byte("# A, saved\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.Rename(tmp, a); err != nil {
		t.Fatalf("rename: %v", err)
	}
	for {
		ev := nextEvent(t, src)
		if ev.Name == a {
			break
		}
		if ev.Name != tmp {
			t.Fatalf("unexpected event %v", ev)
		}
	}
}

// A subfolder's modification time changes when its contents do; that is
// not a change to the polled folder, which inotify would not report either.
func TestPollSourceIgnoresChangesInsideSubfolders(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	src := newTestPollSource(t)
	if err := src.Add(dir); err != nil {
		t.Fatalf("add: %v", err)
	}
	replaceFile(t, filepath.Join(sub, "inner.md"), "# inner\n")
	noEvent(t, src)

	if err := os.Remove(filepath.Join(sub, "inner.md")); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := os.Remove(sub); err != nil {
		t.Fatalf("remove sub: %v", err)
	}
	if ev := nextEvent(t, src); ev.Name != sub || ev.Op != fsnotify.Remove {
		t.Fatalf("expected %s to be removed, got %v", sub, ev)
	}
}

func TestPollSourceRemoveStopsEvents(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	a := filepath.Join(dir, "a.md")
	replaceFile(t, a, "# A\n")
	src := newTestPollSource(t)
	if err := src.Add(dir); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := src.Remove(dir); err != nil {
		t.Fatalf("remove: %v", err)
	}
	replaceFile(t, a, "# A, changed\n")
	noEvent(t, src)

	// Adding it again starts from the folder as it is now.
	if err := src.Add(dir); err != nil {
		t.Fatalf("add again: %v", err)
	}
	noEvent(t, src)
	replaceFile(t, a, "# A, changed again\n")
	if ev := nextEvent(t, src); ev.Name != a {
		t.Fatalf("expected a write to %s, got %v", a, ev)
	}
}

func TestPollSourceAddMissingFolderFails(t *testing.T) {
	t.Parallel()

	src := newTestPollSource(t)
	if err := src.Add(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected adding a missing folder to fail")
	}
}

func TestPollSourceAddTwiceKeepsOneWatch(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	a := filepath.Join(dir, "a.md")
	replaceFile(t, a, "# A\n")
	src := newTestPollSource(t)
	for range 2 {
		if err := src.Add(dir); err != nil {
			t.Fatalf("add: %v", err)
		}
	}
	replaceFile(t, a, "# A, changed\n")
	nextEvent(t, src)
	noEvent(t, src) // one watch, so one event
}

// A folder that disappears is reported once, not on every poll.
func TestPollSourceReportsVanishedFolderOnce(t *testing.T) {
	t.Parallel()

	parent := t.TempDir()
	dir := filepath.Join(parent, "docs")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	src := newTestPollSource(t)
	if err := src.Add(dir); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatalf("remove: %v", err)
	}
	select {
	case err := <-src.Errors():
		if err == nil {
			t.Fatal("expected a scan error, got nil")
		}
	case ev := <-src.Events():
		t.Fatalf("unexpected event %v", ev)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the error")
	}
	select {
	case err := <-src.Errors():
		t.Fatalf("expected one error, got another: %v", err)
	case <-time.After(20 * testPoll):
	}

	// The folder comes back: polling resumes from the last baseline.
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("mkdir again: %v", err)
	}
	replaceFile(t, filepath.Join(dir, "a.md"), "# A\n")
	if ev := nextEvent(t, src); ev.Op != fsnotify.Create {
		t.Fatalf("expected a create, got %v", ev)
	}
}

func TestPollSourceCloseClosesChannels(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	src := newPollSource(testPoll, 50*testPoll)
	if err := src.Add(dir); err != nil {
		t.Fatalf("add: %v", err)
	}
	// Nobody reads, so a poller may be blocked sending; Close must not hang.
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
	if _, ok := <-src.Events(); ok {
		t.Fatal("expected the events channel to be closed")
	}
	if _, ok := <-src.Errors(); ok {
		t.Fatal("expected the errors channel to be closed")
	}
	if err := src.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if err := src.Add(dir); err == nil {
		t.Fatal("expected Add after Close to fail")
	}
}

func TestPollInterval(t *testing.T) {
	t.Parallel()

	const lo, hi = 500 * time.Millisecond, 10 * time.Second
	tests := []struct {
		scan time.Duration
		want time.Duration
	}{
		{0, lo},
		{9 * time.Millisecond, lo}, // a small folder on C:
		{350 * time.Millisecond, 3500 * time.Millisecond}, // a 550-entry folder on C:
		{5 * time.Second, hi},
	}
	for _, tt := range tests {
		if got := pollInterval(tt.scan, lo, hi); got != tt.want {
			t.Errorf("pollInterval(%v) = %v, want %v", tt.scan, got, tt.want)
		}
	}
}
