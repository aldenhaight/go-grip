package internal

import (
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// Markdown is rendered with raw HTML allowed, and the served folder may hold
// files from anywhere, such as a cloned repository. These limits keep such
// content from running script in go-grip's origin, where it could read every
// other file served, and keep other sites from embedding served files.

// cspHost matches a Host header a CSP host source can name: a name or IPv4
// address with an optional port. IPv6 literals cannot be named.
var cspHost = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]+)?$`)

// pagePolicy is the Content-Security-Policy of a rendered page requested
// with Host host. Scripts load only from go-grip's own /static/ files, so
// script in Markdown never runs. Where the host cannot be named it falls
// back to 'self', and serveScriptGuard keeps served files from loading as
// scripts.
func pagePolicy(host string) string {
	src := "'self'"
	if cspHost.MatchString(host) {
		src = "http://" + host + "/static/"
	}
	return "script-src " + src + "; object-src 'none'; base-uri 'none'"
}

// setPagePolicy marks a response as a rendered page.
func setPagePolicy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", pagePolicy(r.Host))
}

// setRawFilePolicy marks a response as a served file. Opened on its own, an
// HTML or SVG file then runs in a sandbox with no script, no forms and no
// popups. It keeps its origin, which without script reads nothing, so its own
// stylesheets and images pass Cross-Origin-Resource-Policy. Browsers will not
// show a PDF in a sandbox, and a PDF runs no page script.
func setRawFilePolicy(w http.ResponseWriter, urlPath string) {
	if strings.EqualFold(path.Ext(urlPath), ".pdf") {
		return
	}
	w.Header().Set("Content-Security-Policy", "sandbox allow-same-origin")
}

// staticTypes fixes the types of go-grip's own scripts and stylesheets. Go
// takes types from the system MIME table, which on Windows is the registry
// and may map .js to text/plain; under nosniff the browser would then refuse
// to run the page scripts.
var staticTypes = map[string]string{
	".css": "text/css; charset=utf-8",
	".js":  "text/javascript; charset=utf-8",
	".mjs": "text/javascript; charset=utf-8",
}

// staticType returns the Content-Type for the static file name, given the
// type the system table reports.
func staticType(name, system string) string {
	if t, ok := staticTypes[strings.ToLower(path.Ext(name))]; ok {
		return t
	}
	return system
}

// serveStatic serves go-grip's embedded files with fixed script and
// stylesheet types.
func serveStatic(fsys http.FileSystem) http.Handler {
	files := http.FileServer(fsys)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if t := staticType(r.URL.Path, ""); t != "" {
			w.Header().Set("Content-Type", t)
		}
		files.ServeHTTP(w, r)
	})
}

// scriptDestinations are the Sec-Fetch-Dest values of requests whose
// response runs as script.
var scriptDestinations = map[string]bool{
	"script":        true,
	"worker":        true,
	"sharedworker":  true,
	"serviceworker": true,
	"audioworklet":  true,
	"paintworklet":  true,
}

// hardenResponses adds the headers every response carries, and refuses to
// hand anything but go-grip's own /static/ files to a page as a script.
func hardenResponses(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("X-Content-Type-Options", "nosniff")
		if scriptDestinations[r.Header.Get("Sec-Fetch-Dest")] && !strings.HasPrefix(r.URL.Path, "/static/") {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// imageExts are the file types served from hidden folders, so a README can
// show images kept in .github/ or similar.
var imageExts = map[string]bool{
	".apng": true, ".avif": true, ".bmp": true, ".gif": true, ".ico": true,
	".jpeg": true, ".jpg": true, ".png": true, ".svg": true, ".webp": true,
}

// hiddenRawFile reports whether urlPath is a file go-grip does not serve
// raw: one inside a hidden folder or itself hidden (.env, .git/config),
// unless it is an image. Markdown and folder pages are served anywhere.
func hiddenRawFile(urlPath string) bool {
	if imageExts[strings.ToLower(path.Ext(urlPath))] {
		return false
	}
	for _, seg := range strings.Split(urlPath, "/") {
		if strings.HasPrefix(seg, ".") {
			return true
		}
	}
	return false
}

// containedDir is an http.Dir that refuses any path resolving, through
// symlinks, to somewhere outside the served folder. It opens the resolved
// path, so the final link is not re-read after the check; a local user who
// can swap folders inside the served one mid-request is out of scope.
type containedDir struct {
	root string // absolute, symlinks resolved
	log  *slog.Logger
}

// newContainedDir wraps dir. If dir cannot be resolved, every Open fails.
func newContainedDir(dir http.Dir, logger *slog.Logger) containedDir {
	abs, err := filepath.Abs(string(dir))
	if err == nil {
		abs, err = filepath.EvalSymlinks(abs)
	}
	if err != nil {
		return containedDir{log: orDiscard(logger)}
	}
	return containedDir{root: abs, log: orDiscard(logger)}
}

func (c containedDir) Open(name string) (http.File, error) {
	if c.root == "" {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	if filepath.Separator != '/' && strings.ContainsRune(name, filepath.Separator) {
		return nil, errors.New("http: invalid character in file path")
	}
	full := filepath.Join(c.root, filepath.FromSlash(path.Clean("/"+name)))
	resolved, err := filepath.EvalSymlinks(full)
	if errors.Is(err, syscall.ENOTDIR) {
		// A path through a file, as http.Dir reports it.
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(c.root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		c.log.Debug("symlink leads outside the served folder", "path", name, "target", resolved)
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	f, err := os.Open(resolved) //nolint:gosec // resolved is checked to be inside root
	if err != nil {
		return nil, err
	}
	return f, nil
}
