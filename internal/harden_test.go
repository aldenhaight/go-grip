package internal

import (
	"bytes"
	"log/slog"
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
		if got := rec.Header().Get("Content-Security-Policy"); got != "sandbox allow-same-origin" {
			t.Errorf("%s: Content-Security-Policy = %q, want a sandbox", p, got)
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

// A served HTML file keeps its own stylesheets and images: its sandbox
// keeps the origin, so same-origin resource checks pass, but runs no script.
func TestRawFileSandboxKeepsOrigin(t *testing.T) {
	t.Parallel()

	h, _ := hardenedHandler(t, map[string]string{"site/index.html": "<link rel=stylesheet href=a.css>"})
	got := get(t, h, "/site/index.html", nil).Header().Get("Content-Security-Policy")
	if got != "sandbox allow-same-origin" {
		t.Fatalf("Content-Security-Policy = %q, want sandbox allow-same-origin", got)
	}
}

// go-grip's own scripts must keep a script type under nosniff, even where
// the system MIME table (the Windows registry) maps .js to text/plain.
func TestStaticAssetsHaveFixedTypes(t *testing.T) {
	t.Parallel()

	h, _ := hardenedHandler(t, nil)
	for p, want := range map[string]string{
		"/static/js/theme-switch.js":   "text/javascript; charset=utf-8",
		"/static/css/theme-switch.css": "text/css; charset=utf-8",
	} {
		if got := get(t, h, p, nil).Header().Get("Content-Type"); got != want {
			t.Errorf("%s: Content-Type = %q, want %q", p, got, want)
		}
	}
	if got := staticType("x.js", "text/plain"); got != "text/javascript; charset=utf-8" {
		t.Errorf("staticType ignored a wrong system type for .js: %q", got)
	}
}

// A visible name linked to a hidden file is as hidden as the file.
func TestSymlinkToHiddenFileIsHidden(t *testing.T) {
	t.Parallel()

	h, dir := hardenedHandler(t, map[string]string{".env": "TOKEN=x", ".git/config": "[core]", ".github/a.md": "# A\n"})
	for link, target := range map[string]string{"env.txt": ".env", "repo": ".git", "gh": ".github"} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	for _, p := range []string{"/env.txt", "/repo/config"} {
		if rec := get(t, h, p, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", p, rec.Code)
		}
	}
	if rec := get(t, h, "/gh/a.md", nil); rec.Code != http.StatusOK {
		t.Errorf("Markdown through a link to a hidden folder: status %d, want 200", rec.Code)
	}
}

// A Markdown name, or a folder's README, linked to a hidden file does not
// render it. One linked to hidden Markdown does, as that Markdown would.
func TestMarkdownLinkToHiddenFileIsHidden(t *testing.T) {
	t.Parallel()

	h, dir := hardenedHandler(t, map[string]string{".env": "TOKEN=x", ".claude/plan.md": "# Plan\n", "docs/.keep": ""})
	for link, target := range map[string]string{"x.md": ".env", "plan.md": ".claude/plan.md", "docs/README.md": "../.env"} {
		if err := os.Symlink(target, filepath.Join(dir, filepath.FromSlash(link))); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	if rec := get(t, h, "/x.md", nil); rec.Code != http.StatusNotFound {
		t.Errorf("/x.md: status %d, want 404", rec.Code)
	}
	if rec := get(t, h, "/plan.md", nil); rec.Code != http.StatusOK {
		t.Errorf("/plan.md: status %d, want 200", rec.Code)
	}
	rec := get(t, h, "/docs/", nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "TOKEN") {
		t.Errorf("/docs/: status %d, README rendered a hidden file: %v", rec.Code, strings.Contains(rec.Body.String(), "TOKEN"))
	}
}

// Browsers normalise dot segments before sending, so a request that still
// has one, or an empty segment under /static/, is not from a page. It must
// not be redirected: a script policy path does not survive a redirect.
func TestUncleanPathsAreNotRedirected(t *testing.T) {
	t.Parallel()

	h, _ := hardenedHandler(t, map[string]string{"evil.js": "alert(1)", "a.md": "# A\n"})
	for _, p := range []string{"/static/../evil.js", "/static//..//evil.js", "/static/js/./theme-switch.js", "/static//js/theme-switch.js", "/./a.md"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.URL.Path = p
		req.Host = "localhost:6419"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d (Location %q), want 404", p, rec.Code, rec.Header().Get("Location"))
		}
	}
}

func TestPagePolicyRefusesForms(t *testing.T) {
	t.Parallel()

	if got := pagePolicy("localhost:6419"); !strings.Contains(got, "form-action 'none'") {
		t.Fatalf("policy %q lacks form-action 'none'", got)
	}
}

func TestContainedDirLogsRefusedSymlink(t *testing.T) {
	t.Parallel()

	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(parent, filepath.Join(root, "up")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	var buf bytes.Buffer
	server := NewServer("localhost", 6419, false, false, false, NewParser(nil), NewLogger(&buf, slog.LevelDebug))
	h := server.newHandler(http.Dir(root))
	if rec := get(t, h, "/up/", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404", rec.Code)
	}
	if !strings.Contains(buf.String(), "symlink leads outside the served folder") {
		t.Fatalf("expected a debug line for the refused symlink, got %q", buf.String())
	}
}
