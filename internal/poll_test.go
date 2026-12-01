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
	t.Cleanup(src.Close)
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
	case <-time.After(10 * testPoll):
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestPollSourceReportsChanges(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	a := filepath.Join(dir, "a.md")
	writeFile(t, a, "# A\n")
	src := newTestPollSource(t)
	if err := src.Add(dir); err != nil {
		t.Fatalf("add: %v", err)
	}
	// What was there when the folder was added is not a change.
	noEvent(t, src)

	writeFile(t, a, "# A, longer\n")
	if ev := nextEvent(t, src); ev.Name != a || ev.Op != fsnotify.Write {
		t.Fatalf("expected a write to %s, got %v", a, ev)
	}

	b := filepath.Join(dir, "b.md")
	writeFile(t, b, "# B\n")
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
	writeFile(t, a, "# A\n")
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(a, old, old); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	src := newTestPollSource(t)
	if err := src.Add(dir); err != nil {
		t.Fatalf("add: %v", err)
	}

	writeFile(t, a, "# B\n") // same length, new modification time
	if ev := nextEvent(t, src); ev.Name != a || ev.Op != fsnotify.Write {
		t.Fatalf("expected a write to %s, got %v", a, ev)
	}
}

func TestPollSourceSeesEditorStyleSave(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	a := filepath.Join(dir, "a.md")
	writeFile(t, a, "# A\n")
	src := newTestPollSource(t)
	if err := src.Add(dir); err != nil {
		t.Fatalf("add: %v", err)
	}

	// Write a temp file and rename it over the original, as editors do.
	// Between two polls this looks like the original was written.
	tmp := filepath.Join(dir, "a.md.tmp")
	writeFile(t, tmp, "# A, saved\n")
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

func TestPollSourceRemoveStopsEvents(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	a := filepath.Join(dir, "a.md")
	writeFile(t, a, "# A\n")
	src := newTestPollSource(t)
	if err := src.Add(dir); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := src.Remove(dir); err != nil {
		t.Fatalf("remove: %v", err)
	}
	writeFile(t, a, "# A, changed\n")
	noEvent(t, src)

	// Adding it again starts from the folder as it is now.
	if err := src.Add(dir); err != nil {
		t.Fatalf("add again: %v", err)
	}
	noEvent(t, src)
	writeFile(t, a, "# A, changed again\n")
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
	writeFile(t, a, "# A\n")
	src := newTestPollSource(t)
	for range 2 {
		if err := src.Add(dir); err != nil {
			t.Fatalf("add: %v", err)
		}
	}
	writeFile(t, a, "# A, changed\n")
	nextEvent(t, src)
	noEvent(t, src) // one watch, so one event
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
