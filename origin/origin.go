// Package origin derives the target origins a task's goal/description declares
// (scheme + host + port) and decides whether a target host:port is outside
// them. It is the single definition used by the target gate (origin lock), the
// egress policy (port-aware scope, slice C) and the task outcome warnings.
package origin

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Origin is one declared origin: scheme://host[:port] with the port resolved
// to its scheme default when the URL omitted it.
type Origin struct {
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
}

// String renders the origin the way the goal URL would be written: the default
// port of the scheme is omitted.
func (o Origin) String() string {
	host := o.Host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if (o.Scheme == "http" && o.Port == 80) || (o.Scheme == "https" && o.Port == 443) {
		return o.Scheme + "://" + host
	}
	return o.Scheme + "://" + host + ":" + strconv.Itoa(o.Port)
}

// urlRe mirrors the server's goal-URL extraction: http(s) URLs in free text,
// stopping at whitespace, quotes and the usual trailing punctuation.
var urlRe = regexp.MustCompile(`(?i)https?://[^\s"'<>\\)\]]+`)

const maxOrigins = 16

// ParseDeclared returns the distinct origins named by http(s) URLs in text.
// Trailing punctuation is trimmed and the scheme default port fills in when
// the URL has no explicit port. Only http and https URLs are declared targets.
func ParseDeclared(text string) []Origin {
	matches := urlRe.FindAllString(text, maxOrigins*4)
	if len(matches) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]Origin, 0, 4)
	for _, raw := range matches {
		raw = strings.TrimRight(raw, `.,;:'")]`)
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			continue
		}
		host := CanonHost(u.Hostname())
		if host == "" {
			continue
		}
		port := 0
		if p := u.Port(); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil || n <= 0 || n > 65535 {
				continue
			}
			port = n
		} else if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
		key := scheme + "|" + host + "|" + strconv.Itoa(port)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Origin{Scheme: scheme, Host: host, Port: port})
		if len(out) >= maxOrigins {
			break
		}
	}
	return out
}

// CanonHost normalizes a host for comparison: lower case, no trailing dot.
func CanonHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	return h
}

// PortsForHost returns the declared ports of host, sorted in declaration order.
func PortsForHost(origins []Origin, host string) []int {
	host = CanonHost(host)
	var ports []int
	for _, o := range origins {
		if o.Host != host {
			continue
		}
		found := false
		for _, p := range ports {
			if p == o.Port {
				found = true
				break
			}
		}
		if !found {
			ports = append(ports, o.Port)
		}
	}
	return ports
}

// Drift reports whether host:port is an out-of-origin target: the host is one
// the task goal declares, but the port is not one declared for it. The match
// is on host and port: the scheme only resolves a default port when the URL
// omitted it (the target gate has no scheme, so both layers must agree). A
// port of 0 means "not declared" and is never treated as drift. A host the
// goal never mentions is not drift either (normal scope/pin rules apply).
func Drift(origins []Origin, host string, port int) bool {
	if len(origins) == 0 || port <= 0 {
		return false
	}
	ports := PortsForHost(origins, host)
	if len(ports) == 0 {
		return false
	}
	for _, p := range ports {
		if p == port {
			return false
		}
	}
	return true
}

// Hosts returns the distinct declared hosts, in declaration order.
func Hosts(origins []Origin) []string {
	var out []string
	seen := map[string]bool{}
	for _, o := range origins {
		if !seen[o.Host] {
			seen[o.Host] = true
			out = append(out, o.Host)
		}
	}
	return out
}

// List renders the origins as a comma-separated list for prompts and warnings.
func List(origins []Origin) string {
	parts := make([]string, 0, len(origins))
	for _, o := range origins {
		parts = append(parts, o.String())
	}
	return strings.Join(parts, ", ")
}
