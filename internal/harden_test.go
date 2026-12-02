package internal

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hardenedHandler serves files from a new temp folder.
func hardenedHandler(t *testing.T, files map[string]string) (http.Handler, string) {
	t.Helper()
	dir := writeTree(t, files)
	server := NewServer("localhost", 6419, false, false, false, NewParser(nil), nil)
	return server.newHandler(http.Dir(dir)), dir
}

func get(t *testing.T, h http.Handler, target string, header map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Host = "localhost:6419"
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestPagesSendScriptPolicy(t *testing.T) {
	t.Parallel()

	h, _ := hardenedHandler(t, map[string]string{"README.md": "# Hi\n", "docs/a.md": "# A\n"})
	for _, p := range []string{"/README.md", "/", "/docs/"} {
		rec := get(t, h, p, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d", p, rec.Code)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		for _, want := range []string{
			"script-src http://localhost:6419/static/",
			"object-src 'none'",
			"base-uri 'none'",
		} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s: policy %q lacks %q", p, csp, want)
			}
		}
		if strings.Contains(csp, "unsafe") {
			t.Errorf("%s: policy %q allows unsafe sources", p, csp)
		}
	}
}

func TestPageScriptPolicyHost(t *testing.T) {
	t.Parallel()

	tests := []struct{ host, want string }{
		{"localhost:6419", "script-src http://localhost:6419/static/;"},
		{"127.0.0.1:6420", "script-src http://127.0.0.1:6420/static/;"},
		{"my-box.local", "script-src http://my-box.local/static/;"},
		// CSP host sources cannot name an IPv6 literal.
		{"[::1]:6419", "script-src 'self';"},
		{"a;script-src *", "script-src 'self';"},
		{"", "script-src 'self';"},
	}
	for _, tt := range tests {
		if got := pagePolicy(tt.host); !strings.HasPrefix(got, tt.want) {
			t.Errorf("pagePolicy(%q) = %q, want prefix %q", tt.host, got, tt.want)
		}
	}
}

func TestRawFilesAreSandboxed(t *testing.T) {
	t.Parallel()

	h, _ := hardenedHandler(t, map[string]string{
		"page.html":  "<script>alert(1)</script>",
		"pic.svg":    "<svg xmlns='http://www.w3.org/2000/svg'/>",
		"report.pdf": "%PDF-1.4\n",
	})
	for _, p := range []string{"/page.html", "/pic.svg"} {
		rec := get(t, h, p, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d", p, rec.Code)
		}
		if got := rec.Header().Get("Content-Security-Policy"); got != "sandbox" {
			t.Errorf("%s: Content-Security-Policy = %q, want sandbox", p, got)
		}
	}
	// Browsers refuse to show a PDF in a sandbox; a PDF runs no page script.
	if got := get(t, h, "/report.pdf", nil).Header().Get("Content-Security-Policy"); got != "" {
		t.Errorf("PDF: Content-Security-Policy = %q, want none", got)
	}
}

func TestResponsesRefuseCrossOriginEmbedding(t *testing.T) {
	t.Parallel()

	h, _ := hardenedHandler(t, map[string]string{"README.md": "# Hi\n", "data.json": "{}"})
	for _, p := range []string{"/README.md", "/", "/data.json", "/static/js/theme-switch.js", "/missing"} {
		rec := get(t, h, p, nil)
		if got := rec.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
			t.Errorf("%s: Cross-Origin-Resource-Policy = %q", p, got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options = %q", p, got)
		}
	}
}

// The script policy allows /static/ only, but browsers drop the path part
// after a redirect, so no request may redirect from /static/ elsewhere, and a
// served file is never handed to a page as a script.
func TestServedFilesNeverRunAsScripts(t *testing.T) {
	t.Parallel()

	h, _ := hardenedHandler(t, map[string]string{"evil.js": "alert(1)"})
	script := map[string]string{"Sec-Fetch-Dest": "script"}

	if rec := get(t, h, "/evil.js", script); rec.Code != http.StatusForbidden {
		t.Errorf("served file as script: status %d, want 403", rec.Code)
	}
	if rec := get(t, h, "/evil.js", map[string]string{"Sec-Fetch-Dest": "worker"}); rec.Code != http.StatusForbidden {
		t.Errorf("served file as worker: status %d, want 403", rec.Code)
	}
	if rec := get(t, h, "/static/js/theme-switch.js", script); rec.Code != http.StatusOK {
		t.Errorf("go-grip script: status %d, want 200", rec.Code)
	}
	if rec := get(t, h, "/evil.js", map[string]string{"Sec-Fetch-Dest": "document"}); rec.Code != http.StatusOK {
		t.Errorf("served file opened as a page: status %d, want 200", rec.Code)
	}
	for _, p := range []string{"/static/..%2fevil.js", "/static/js/..%2f..%2fevil.js", "/static/%2e%2e/evil.js"} {
		rec := get(t, h, p, script)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d (Location %q), want 404", p, rec.Code, rec.Header().Get("Location"))
		}
	}
}

func TestHiddenPathsServeOnlyPagesAndImages(t *testing.T) {
	t.Parallel()

	h, _ := hardenedHandler(t, map[string]string{
		".env":                   "TOKEN=x",
		"sub/.git/config":        "[core]",
		".config/app/settings":   "x",
		".github/docs/logo.png":  "png",
		".github/workflows/a.md": "# CI\n",
		".claude/plan.md":        "# Plan\n",
	})
	for _, p := range []string{"/.env", "/sub/.git/config", "/.config/app/settings"} {
		if rec := get(t, h, p, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", p, rec.Code)
		}
	}
	for _, p := range []string{"/.github/docs/logo.png", "/.claude/plan.md", "/.claude/", "/.github/workflows/a.md"} {
		if rec := get(t, h, p, nil); rec.Code != http.StatusOK {
			t.Errorf("%s: status %d, want 200", p, rec.Code)
		}
	}
}

func TestSymlinksStayInsideRoot(t *testing.T) {
	t.Parallel()

	parent := t.TempDir()
	outside := filepath.Join(parent, "outside")
	real := filepath.Join(parent, "real")
	for _, d := range []string{outside, real} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
	mustWrite := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	mustWrite(filepath.Join(outside, "secret.md"), "outside secret\n")
	mustWrite(filepath.Join(outside, "secret.txt"), "outside secret\n")
	mustWrite(filepath.Join(real, "inside.md"), "# Inside\n")
	links := map[string]string{
		filepath.Join(real, "out-dir"):   outside,
		filepath.Join(real, "out.md"):    filepath.Join(outside, "secret.md"),
		filepath.Join(real, "out.txt"):   filepath.Join(outside, "secret.txt"),
		filepath.Join(real, "alias.md"):  filepath.Join(real, "inside.md"),
		filepath.Join(parent, "rootlnk"): real, // the served folder itself
	}
	for link, target := range links {
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}

	server := NewServer("localhost", 6419, false, false, false, NewParser(nil), nil)
	h := server.newHandler(http.Dir(filepath.Join(parent, "rootlnk")))

	for _, p := range []string{"/out-dir/", "/out-dir/secret.md", "/out.md", "/out.txt", "/inside.md/x"} {
		rec := get(t, h, p, nil)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", p, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "outside secret") || strings.Contains(rec.Body.String(), "secret.md") {
			t.Errorf("%s: leaked content outside the root", p)
		}
	}
	for _, p := range []string{"/", "/inside.md", "/alias.md"} {
		if rec := get(t, h, p, nil); rec.Code != http.StatusOK {
			t.Errorf("%s: status %d, want 200", p, rec.Code)
		}
	}
}
