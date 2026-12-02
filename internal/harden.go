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
// back to 'self', and hardenResponses keeps served files from loading as
// scripts in browsers that send Sec-Fetch-Dest. Pages submit no forms.
func pagePolicy(host string) string {
	src := "'self'"
	if cspHost.MatchString(host) {
		src = "http://" + host + "/static/"
	}
	return "script-src " + src + "; object-src 'none'; base-uri 'none'; form-action 'none'"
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
		if uncleanPath(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		if scriptDestinations[r.Header.Get("Sec-Fetch-Dest")] && !strings.HasPrefix(r.URL.Path, "/static/") {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// uncleanPath reports a path with a "." or ".." segment, or an empty one
// under /static/. Browsers remove dot segments before sending, and the mux
// would redirect such a path to its clean form; a script policy's path does
// not survive a redirect, so /static/../x.js would load x.js as a script.
func uncleanPath(urlPath string) bool {
	segs := strings.Split(urlPath, "/")
	static := strings.HasPrefix(urlPath, "/static/")
	for i, seg := range segs {
		if seg == "." || seg == ".." {
			return true
		}
		if static && seg == "" && i > 0 && i < len(segs)-1 {
			return true
		}
	}
	return false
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
// symlinks, to somewhere outside the served folder. Files are opened through
// an os.Root, which refuses such paths as it walks them, so a link swapped
// between a check and the open cannot lead outside either.
type containedDir struct {
	dir  string   // absolute, symlinks resolved
	root *os.Root // nil if the folder could not be opened
	log  *slog.Logger
}

// newContainedDir wraps dir. If dir cannot be opened, every Open fails.
func newContainedDir(dir http.Dir, logger *slog.Logger) containedDir {
	c := containedDir{log: orDiscard(logger)}
	abs, err := filepath.Abs(string(dir))
	if err == nil {
		abs, err = filepath.EvalSymlinks(abs)
	}
	if err != nil {
		c.log.Error("❌ cannot resolve the served folder", "dir", string(dir), "err", err)
		return c
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		c.log.Error("❌ cannot open the served folder", "dir", abs, "err", err)
		return c
	}
	c.dir, c.root = abs, root
	return c
}

func notExist(name string) error {
	return &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
}

// rel returns name relative to the served folder, as an OS path.
func (c containedDir) rel(name string) (string, error) {
	if filepath.Separator != '/' && strings.ContainsRune(name, filepath.Separator) {
		return "", errors.New("http: invalid character in file path")
	}
	rel := strings.TrimPrefix(path.Clean("/"+name), "/")
	if rel == "" {
		rel = "."
	}
	return filepath.FromSlash(rel), nil
}

// resolve returns the URL path name leads to inside the served folder once
// symlinks are followed, or false if it leads outside or does not exist.
func (c containedDir) resolve(name string) (string, bool) {
	if c.root == nil {
		return "", false
	}
	rel, err := c.rel(name)
	if err != nil {
		return "", false
	}
	resolved, err := filepath.EvalSymlinks(filepath.Join(c.dir, rel))
	if err != nil {
		return "", false
	}
	inside, err := filepath.Rel(c.dir, resolved)
	if err != nil || inside == ".." || strings.HasPrefix(inside, ".."+string(filepath.Separator)) {
		c.log.Debug("symlink leads outside the served folder", "path", name, "target", resolved)
		return "", false
	}
	return "/" + filepath.ToSlash(inside), true
}

func (c containedDir) Open(name string) (http.File, error) {
	if c.root == nil {
		return nil, notExist(name)
	}
	rel, err := c.rel(name)
	if err != nil {
		return nil, err
	}
	f, err := c.root.Open(rel)
	if err == nil {
		return f, nil
	}
	if isOpenError(err) {
		return nil, mapOpenError(name, err)
	}
	// os.Root refuses a link that leads outside the folder, and also any
	// absolute link. One whose target is inside is opened by its target's
	// path, which has no links left to follow, still through the Root.
	resolved, ok := c.resolve(name)
	if !ok {
		return nil, notExist(name)
	}
	if rel, err = c.rel(resolved); err != nil {
		return nil, notExist(name)
	}
	f, err = c.root.Open(rel)
	if err == nil {
		return f, nil
	}
	if isOpenError(err) {
		return nil, mapOpenError(name, err)
	}
	return nil, notExist(name)
}

// isOpenError reports an error opening an existing path or a missing one,
// as opposed to os.Root refusing to follow a link.
func isOpenError(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, fs.ErrPermission)
}

// mapOpenError reports an open error as http.Dir does: a path through a
// file (ENOTDIR) does not exist.
func mapOpenError(name string, err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return err
	}
	return notExist(name)
}

// linksToHiddenFile reports whether urlPath reaches, through a symlink, a
// hidden file go-grip serves under its own name neither raw nor rendered:
// one hiddenRawFile refuses that is not Markdown.
func linksToHiddenFile(fsys http.FileSystem, urlPath string) bool {
	c, ok := fsys.(containedDir)
	if !ok {
		return false
	}
	resolved, ok := c.resolve(urlPath)
	return ok && hiddenRawFile(resolved) && !isMarkdownName(resolved)
}
