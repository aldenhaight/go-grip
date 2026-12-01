package internal

import (
	"net"
	"net/http"
	"os"
	"strings"
)

// hostAllowed reports whether a request's Host header names this server.
//
// The server reads any file under its folder, and a page on another site can
// point a domain name it controls at 127.0.0.1 (DNS rebinding) to read those
// responses from the browser. Such a request carries the other site's name
// in Host, so only these are allowed:
//
//   - an IP literal, which a rebinding page cannot make the browser send;
//   - localhost and its subdomains, which browsers resolve to loopback;
//   - the --host value, when it is a name;
//   - this machine's name (and name.local), when listening on every
//     interface, since other devices may then reach it by that name.
func hostAllowed(host, listen, machine string) bool {
	name := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		name = h
	}
	name = strings.TrimSuffix(strings.Trim(name, "[]"), ".")
	if name == "" {
		return false
	}
	if net.ParseIP(name) != nil {
		return true
	}
	name = strings.ToLower(name)
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return true
	}
	if !isUnspecifiedHost(listen) {
		return name == strings.ToLower(strings.TrimSuffix(listen, "."))
	}
	machine = strings.ToLower(machine)
	return machine != "" && (name == machine || name == machine+".local")
}

// rejectForeignHost refuses, with 403, any request whose Host does not name
// this server. See hostAllowed.
func (s *Server) rejectForeignHost(next http.Handler) http.Handler {
	machine, _ := os.Hostname()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hostAllowed(r.Host, s.host, machine) {
			s.log.Warn("request refused, Host does not name this server", "host", r.Host, "path", r.URL.Path)
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
