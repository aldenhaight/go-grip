package internal

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// localRequest is httptest.NewRequest addressed to localhost. The default
// Host, example.com, is refused by rejectForeignHost.
func localRequest(method, target string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, target, body)
	req.Host = "localhost:6419"
	return req
}

func TestHostAllowed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		listen   string
		hostname string
		host     string
		want     bool
	}{
		{"localhost", "localhost", "", "localhost:6419", true},
		{"localhost without port", "localhost", "", "localhost", true},
		{"localhost any case", "localhost", "", "LocalHost:6419", true},
		{"localhost trailing dot", "localhost", "", "localhost.:6419", true},
		{"subdomain of localhost", "localhost", "", "docs.localhost:6419", true},
		{"ipv4 loopback", "localhost", "", "127.0.0.1:6419", true},
		{"ipv6 loopback", "localhost", "", "[::1]:6419", true},
		{"lan ip literal", "0.0.0.0", "", "192.168.1.20:6419", true},
		{"configured host name", "notes.lan", "", "notes.lan:6419", true},
		{"machine name on wildcard", "0.0.0.0", "workstation", "workstation:6419", true},
		{"machine name with .local on wildcard", "", "workstation", "workstation.local:6419", true},
		{"foreign name", "localhost", "", "attacker.example:6419", false},
		{"foreign name on wildcard", "0.0.0.0", "workstation", "attacker.example:6419", false},
		{"machine name not listening on wildcard", "localhost", "workstation", "workstation:6419", false},
		{"lookalike of localhost", "localhost", "", "localhost.attacker.example:6419", false},
		{"empty host", "localhost", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := hostAllowed(tt.host, tt.listen, tt.hostname); got != tt.want {
				t.Fatalf("hostAllowed(%q, listen %q, hostname %q) = %v, want %v",
					tt.host, tt.listen, tt.hostname, got, tt.want)
			}
		})
	}
}

// A page in the browser on another site can point its own domain name at
// 127.0.0.1 (DNS rebinding) and read the server's responses. Every response
// that is not to a local or configured name is refused, including plain
// files next to the Markdown.
func TestForeignHostRefused(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{"a.md": "# A\n", "secret.env": "TOKEN=x\n"})
	for _, reload := range []bool{false, true} {
		server := NewServer("localhost", 6419, false, false, reload, NewParser(nil), nil)
		if reload {
			server, _ = reloadServer(t)
		}
		handler := server.newHandler(http.Dir(dir))
		for _, path := range []string{"/a.md", "/secret.env", "/", "/static/js/live-reload.js", eventsPath + "?path=/a.md"} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Host = "attacker.example:6419"
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("reload=%v %s: status %d, want %d", reload, path, rec.Code, http.StatusForbidden)
			}
		}
		req := httptest.NewRequest(http.MethodGet, "/a.md", nil)
		req.Host = "localhost:6419"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("reload=%v: localhost status %d, want %d", reload, rec.Code, http.StatusOK)
		}
	}
}
