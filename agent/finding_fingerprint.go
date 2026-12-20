package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
)

// findingFingerprintMatch is a deterministic duplicate hit against an already
// registered finding (#473), complementing the advisory LLM triage pass.
type findingFingerprintMatch struct {
	FindingID   int64
	NodeID      int64
	Fingerprint string
}

var (
	fpURLRe        = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>\]\)]+`)
	fpMethodPathRe = regexp.MustCompile(`(?i)\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s"'<>\]\)]+)`)
	fpBarePathRe   = regexp.MustCompile(`(?:^|[\s(\["'])(/[a-zA-Z0-9._~/%{}:-]+(?:\?[a-zA-Z0-9._~=&%-]+)?)`)
	fpParamRe      = regexp.MustCompile(`(?i)\b(?:param(?:eter)?|field|query\s+param(?:eter)?)\s*(?:=|:|\s+)\s*["'\x60]?([a-zA-Z_][a-zA-Z0-9_.-]{0,63})["'\x60]?`)
	fpNonAlnumRe   = regexp.MustCompile(`[^a-z0-9]+`)
	fpScanRunRe    = regexp.MustCompile(`(?i)\brun[_-]?id\b["']?\s*[:=]?\s*["']?([a-z0-9][a-z0-9._:-]{5,})`)
	fpScanTmplRe   = regexp.MustCompile(`(?mi)^\s*\[(?:critical|high|medium|low|info|unknown)\s*\]\s*([a-z0-9][a-z0-9._-]+)\s+`)
)

// FindingScanKey groups findings from the same scanner run against the same
// target with the same template set. It is intentionally separate from
// FindingFingerprint: a Nuclei run can emit one finding per template, but all
// hits from the same run/target/template set are one reportable finding group.
func FindingScanKey(in db.RecordFindingInput) string {
	corpus := strings.Join([]string{in.Name, in.Summary, in.Evidence}, "\n")
	run := fpScanRunRe.FindStringSubmatch(corpus)
	if len(run) < 2 {
		return ""
	}
	target := canonicalFindingAssetKey(in.AssetIDs, corpus)
	endpoint := canonicalFindingEndpointKey(corpus)
	if target == "" && endpoint == "" {
		return ""
	}
	tmpl := map[string]struct{}{}
	for _, m := range fpScanTmplRe.FindAllStringSubmatch(corpus, -1) {
		tmpl[strings.ToLower(m[1])] = struct{}{}
	}
	if len(tmpl) == 0 {
		return ""
	}
	templates := make([]string, 0, len(tmpl))
	for t := range tmpl {
		templates = append(templates, t)
	}
	sort.Strings(templates)
	return "scan:" + strings.ToLower(run[1]) + "|" + target + "|" + endpoint + "|" + strings.Join(templates, ",")
}

// FindingScanRunKey groups INFO-only findings from one scanner run against one
// target. It deliberately ignores the matched template IDs: a technologies
// scan is one reportable observation group, not one finding per template.
// Medium/high findings are never grouped by run, so distinct vulnerabilities
// found by the same scan stay separate.
func FindingScanRunKey(in db.RecordFindingInput) string {
	sev := strings.ToLower(strings.TrimSpace(in.Severity))
	if sev != "info" && sev != "informational" {
		return ""
	}
	corpus := strings.Join([]string{in.Name, in.Summary, in.Evidence, in.ScanID}, "\n")
	run := strings.TrimSpace(in.ScanID)
	if run == "" {
		if m := fpScanRunRe.FindStringSubmatch(corpus); len(m) >= 2 {
			run = m[1]
		}
	}
	if run == "" {
		return ""
	}
	target := canonicalFindingAssetKey(in.AssetIDs, corpus)
	endpoint := canonicalFindingEndpointKey(corpus)
	if target == "" && endpoint == "" {
		return ""
	}
	return "scan-run:" + strings.ToLower(run) + "|" + target + "|" + endpoint
}

// FindingScanGroupKey ignores the scanner run id and groups repeated scans of
// the same target with the same matched template set. One target/template set
// is one reportable finding, even across several runs.
func FindingScanGroupKey(in db.RecordFindingInput) string {
	corpus := strings.Join([]string{in.Name, in.Summary, in.Evidence}, "\n")
	target := canonicalFindingAssetKey(in.AssetIDs, corpus)
	endpoint := canonicalFindingEndpointKey(corpus)
	if target == "" && endpoint == "" {
		return ""
	}
	tmpl := map[string]struct{}{}
	for _, m := range fpScanTmplRe.FindAllStringSubmatch(corpus, -1) {
		tmpl[strings.ToLower(m[1])] = struct{}{}
	}
	if len(tmpl) == 0 {
		return ""
	}
	templates := make([]string, 0, len(tmpl))
	for t := range tmpl {
		templates = append(templates, t)
	}
	sort.Strings(templates)
	return "scan-group:" + target + "|" + endpoint + "|" + strings.Join(templates, ",")
}

// findingActivityReason refuses records that describe execution/verification
// activity rather than a vulnerability. The finding skill says the same; this
// is the server-side backstop.
func findingActivityReason(name, vulnClass, summary, severity string) string {
	sev := strings.ToLower(strings.TrimSpace(severity))
	if sev != "info" && sev != "informational" {
		return ""
	}
	hay := strings.ToLower(name + " " + vulnClass + " " + summary)
	for _, phrase := range []string{
		"task completion", "task completed", "scan execution", "scan completed",
		"scan completion", "execution verification", "verification via trace",
		"trace verification", "trace evidence", "run verification",
		"scan verification", "evidence retrieval", "tool execution",
		"scan results", "scan summary", "scan complete", "scan group",
		"re-aggregation", "aggregated scan", "scan run", "scan report",
	} {
		if strings.Contains(hay, phrase) {
			return "This is an activity/verification record, not a security finding. It was not registered. Use record_fact for an observation and leave scan/task status in the activity trace; report_finding is only for a confirmed vulnerability."
		}
	}
	return ""
}

// FindingFingerprint returns a deterministic SHA-256 fingerprint for a finding
// from three required axes (#473):
//  1. normalized vulnerability class / CWE,
//  2. canonical asset IDs (sorted/deduplicated) or URL host,
//  3. normalized affected endpoint path and/or parameter name.
//
// If any of the three axes cannot be extracted unambiguously, it returns "" so
// callers fall through to LLM triage / normal registration without false
// collisions.
func FindingFingerprint(in db.RecordFindingInput) string {
	vulnClass := findingClassFamily(in.VulnClass)
	if vulnClass == "" {
		return ""
	}
	corpus := strings.Join([]string{in.Name, in.Summary, in.Evidence}, "\n")
	assetKey := canonicalFindingAssetKey(in.AssetIDs, corpus)
	if assetKey == "" {
		return ""
	}
	endpointKey := canonicalFindingEndpointKey(corpus)
	if endpointKey == "" {
		return ""
	}
	h := sha256.Sum256([]byte(vulnClass + "\x00" + assetKey + "\x00" + endpointKey))
	return "fp:" + hex.EncodeToString(h[:16])
}

// findingClassFamily folds free-text vulnerability-class labels into a small
// canonical family, so spelling variants and closely related labels ("SQLi" /
// "SQL Injection", "xss" / "Stored XSS", "IDOR" / "BOLA") dedupe against each
// other (S4). Only clear synonyms are folded; anything unrecognised keeps its
// normalized label as its own family.
func findingClassFamily(vulnClass string) string {
	raw := strings.ToLower(strings.TrimSpace(vulnClass))
	if raw == "" {
		return ""
	}
	var b strings.Builder
	prevSpace := true
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevSpace = false
		} else if !prevSpace {
			b.WriteByte(' ')
			prevSpace = true
		}
	}
	s := " " + strings.TrimSpace(b.String()) + " "
	has := func(subs ...string) bool {
		for _, x := range subs {
			if strings.Contains(s, x) {
				return true
			}
		}
		return false
	}
	switch {
	// CWE-style labels ("CWE-287: Improper Authentication") seen in runs 12/13
	// are folded into the same families as their plain-English counterparts.
	case has("sqli", "sql injection", "blind sql", "cwe 89"):
		return "sqli"
	case has("xss", "cross site scripting", "cwe 79"):
		return "xss"
	case has("csrf", "cross site request forgery"):
		return "csrf"
	case has("ssrf", "server side request forgery"):
		return "ssrf"
	case has("xxe", "xml external entity"):
		return "xxe"
	case has("ssti", "template injection"):
		return "ssti"
	case has("nosql"):
		return "nosql"
	case has("deserializ"):
		return "deserialization"
	case has("idor", "bola", "insecure direct object reference", "broken object level authorization", "object level authorization"):
		return "idor"
	case has("mass assignment"):
		return "mass_assignment"
	case has("path traversal", "directory traversal", "file traversal"):
		return "path_traversal"
	case has("file upload", "unrestricted upload"):
		return "file_upload"
	case has("jwt", "json web token"):
		return "jwt"
	case has("information disclosure", "information leak", "data exposure", "information exposure", "sensitive data leak"):
		return "information_disclosure"
	case has("misconfiguration", "security configuration", "cwe 942", "cross domain policy",
		"permissive cross domain", "cwe 693", "protection mechanism failure",
		"content security policy", "missing csp", "missing hsts", "hsts header"):
		return "misconfiguration"
	case has("broken authentication", "authentication bypass", "auth bypass", "account takeover",
		"improper authentication", "cwe 287", "cwe287", "authn bypass"):
		return "authentication"
	case has("access control", "authorization bypass", "missing authorization"):
		return "access_control"
	case has("business logic", "cwe 841", "behavioral workflow"):
		return "business_logic"
	case has("weak password", "weak credential", "weak credentials"):
		return "weak_credentials"
	case has("open redirect"):
		return "open_redirect"
	}
	return normalizeFingerprintToken(vulnClass)
}

// FindingFamilyKey is the loose, family-level dedupe key (S4): class family +
// asset + canonical endpoint PATH, without parameter names. Two reports of the
// same defect that differ only in class wording, an added query parameter, or
// an endpoint written with/without its query string collide here. It returns
// "" when the family, asset or path is missing, so a loose match can never
// happen without all three axes.
func FindingFamilyKey(in db.RecordFindingInput) string {
	fam := findingClassFamily(in.VulnClass)
	if fam == "" {
		return ""
	}
	corpus := strings.Join([]string{in.Name, in.Summary, in.Evidence}, "\n")
	assetKey := canonicalFindingAssetKey(in.AssetIDs, corpus)
	if assetKey == "" {
		return ""
	}
	path := canonicalFindingPathKey(corpus)
	if path == "" {
		return ""
	}
	h := sha256.Sum256([]byte(fam + "\x00" + assetKey + "\x00" + path))
	return "fam:" + hex.EncodeToString(h[:16])
}

// findingLooseIdentity is the host- and name-normalized view used by the S4
// follow-up dedupe tiers: workers report the same target under different asset
// id lists ([] vs ip id vs service id) and some classes carry no endpoint path.
type findingLooseIdentity struct {
	family string
	host   string
	path   string
	name   string
}

// findingLooseIdentityOf derives family/host/path/name from a finding report.
// The host comes from the first URL in the corpus, else from asset ids resolved
// through assetHosts (ip and service assets on the same host share a name).
func findingLooseIdentityOf(in db.RecordFindingInput, assetHosts map[int64]string) findingLooseIdentity {
	corpus := strings.Join([]string{in.Name, in.Summary, in.Evidence}, "\n")
	id := findingLooseIdentity{
		family: findingClassFamily(in.VulnClass),
		path:   canonicalFindingPathKey(corpus),
		name:   normalizedFindingName(in.Name),
	}
	for _, raw := range fpURLRe.FindAllString(corpus, 4) {
		raw = strings.TrimRight(raw, ".,;:!?)")
		u, err := url.Parse(raw)
		if err == nil && u.Hostname() != "" {
			id.host = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
			break
		}
	}
	if id.host == "" {
		for _, aid := range in.AssetIDs {
			if h := strings.TrimSpace(assetHosts[aid]); h != "" {
				id.host = strings.ToLower(strings.TrimSuffix(h, "."))
				break
			}
		}
	}
	return id
}

// normalizedFindingName folds a title to lowercase alphanumeric words.
func normalizedFindingName(s string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return unicode.ToLower(r)
		}
		return ' '
	}, s)), " ")
}

// looseFamilyFingerprint matches two findings by class family plus normalized
// host/path/name when the strict family key could not (asset-id lists differ,
// or a class has no endpoint path). It returns a short "famh:" key on a match.
//
// Tiers, strongest first:
//   - same host + same path (host-normalized family endpoint key);
//   - same host + same title when either side has no path (e.g. CORS);
//   - same path + same family when either side has no host (asset_ids empty);
//   - same title + same family (pathless, hostless reports, e.g. a JWT finding
//     whose text mentions no URL).
func looseFamilyFingerprint(cand, existing findingLooseIdentity) (string, bool) {
	if cand.family == "" || !familyCompatible(cand.family, existing.family) {
		return "", false
	}
	hostEqual := cand.host != "" && cand.host == existing.host
	pathEqual := cand.path != "" && cand.path == existing.path
	sameTitle := cand.name != "" && cand.name == existing.name
	hostsCompat := hostEqual || cand.host == "" || existing.host == ""
	pathsCompat := pathEqual || cand.path == "" || existing.path == ""
	short := func(parts ...string) string {
		h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
		return "famh:" + hex.EncodeToString(h[:8])
	}
	switch {
	case hostEqual && pathEqual:
		return short("hp", cand.family, cand.host, cand.path), true
	// Pathless class on one host (CORS): only a distinctive identical title is
	// enough signal; short fixture-like titles ("reasoning fixture") never are.
	case hostEqual && (cand.path == "" || existing.path == "") && sameTitle && distinctiveFindingName(cand.name):
		return short("hn", cand.family, cand.host, cand.name), true
	case pathEqual && (cand.host == "" || existing.host == ""):
		return short("p", cand.family, cand.path), true
	// Both host and path missing on one side (e.g. a JWT report whose text has
	// no URL): a distinctive identical title is the only available signal.
	case (cand.host == "" || existing.host == "") && (cand.path == "" || existing.path == "") && sameTitle && distinctiveFindingName(cand.name):
		return short("n", cand.family, cand.name), true
	// Title-similarity fallback for wording variants of one bug ("Wildcard CORS
	// configuration ..." vs "Wildcard CORS misconfiguration", "JWT Authentication
	// Bypass via alg:none" vs "JWT Algorithm Confusion - alg:none ..."): same
	// class family, compatible host/path, and distinctive titles with enough
	// shared tokens. Different concrete paths never reach this (pathsCompat).
	case hostsCompat && pathsCompat && titlesSimilar(cand.name, existing.name):
		return short("ts", cand.family, cand.host, cand.path, cand.name), true
	}
	return "", false
}

// familyCompatible says two class families describe the same defect class. JWT
// and authentication are one family for loose dedupe: JWT alg:none is an
// authentication bypass and workers label it both ways (runs 12/13).
func familyCompatible(a, b string) bool {
	if a == b {
		return true
	}
	auth := func(f string) bool { return f == "authentication" || f == "jwt" }
	return auth(a) && auth(b)
}

// titlesSimilar compares normalized finding titles by Dice overlap of their
// significant tokens (stopwords dropped). Both titles must be long enough
// (>= 24 chars) to be distinctive so generic fixtures never qualify.
func titlesSimilar(a, b string) bool {
	if len(a) < 24 || len(b) < 24 {
		return false
	}
	ta, tb := findingTitleTokens(a), findingTitleTokens(b)
	if len(ta) == 0 || len(tb) == 0 {
		return false
	}
	common := 0
	for tok := range ta {
		if tb[tok] {
			common++
		}
	}
	// Dice coefficient 2*common/(|A|+|B|) >= 0.5
	return 4*common >= len(ta)+len(tb)
}

var findingTitleStopwords = map[string]bool{
	"a": true, "an": true, "and": true, "all": true, "at": true, "be": true, "by": true,
	"for": true, "from": true, "in": true, "is": true, "of": true, "on": true, "or": true,
	"that": true, "the": true, "this": true, "to": true, "via": true, "with": true,
}

func findingTitleTokens(name string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(normalizedFindingName(name)) {
		if len(w) < 2 || findingTitleStopwords[w] {
			continue
		}
		out[w] = true
	}
	return out
}

// distinctiveFindingName guards the title-only tiers: a title must be long and
// specific enough (>= 24 chars, >= 4 words) that two reports sharing it are
// almost certainly the same bug rather than a generic test fixture.
func distinctiveFindingName(n string) bool {
	return len(n) >= 24 && len(strings.Fields(n)) >= 4
}

// canonicalFindingPathKey is the endpoint path alone (no parameter names) from
// canonicalFindingEndpointKey's "path:...|params:..." form.
func canonicalFindingPathKey(corpus string) string {
	ep := canonicalFindingEndpointKey(corpus)
	if !strings.HasPrefix(ep, "path:") {
		return ""
	}
	p, _, _ := strings.Cut(ep, "|params:")
	return strings.TrimPrefix(p, "path:")
}

func normalizeFingerprintToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	s = fpNonAlnumRe.ReplaceAllString(s, "_")
	return strings.Trim(s, "_")
}

func canonicalFindingAssetKey(assetIDs []int64, corpus string) string {
	if len(assetIDs) > 0 {
		seen := make(map[int64]struct{}, len(assetIDs))
		ids := make([]int64, 0, len(assetIDs))
		for _, id := range assetIDs {
			if id > 0 {
				if _, ok := seen[id]; !ok {
					seen[id] = struct{}{}
					ids = append(ids, id)
				}
			}
		}
		if len(ids) > 0 {
			slices.Sort(ids)
			parts := make([]string, len(ids))
			for i, id := range ids {
				parts[i] = strconv.FormatInt(id, 10)
			}
			return "ids:" + strings.Join(parts, ",")
		}
	}
	for _, raw := range fpURLRe.FindAllString(corpus, 4) {
		raw = strings.TrimRight(raw, ".,;:!?)")
		u, err := url.Parse(raw)
		if err != nil || strings.TrimSpace(u.Host) == "" {
			continue
		}
		return "host:" + strings.ToLower(strings.TrimSuffix(u.Host, "."))
	}
	return ""
}

func canonicalFindingEndpointKey(corpus string) string {
	var pathSig string
	var paramNames []string

	// Prefer explicit URLs first so scheme/host are stripped cleanly.
	for _, raw := range fpURLRe.FindAllString(corpus, 4) {
		raw = strings.TrimRight(raw, ".,;:!?)")
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		p := normalizeEndpointPath(u.Path)
		if p != "" {
			pathSig = p
			paramNames = append(paramNames, sortedQueryParamNames(u.RawQuery)...)
			break
		}
	}
	if pathSig == "" {
		if m := fpMethodPathRe.FindStringSubmatch(corpus); len(m) == 2 {
			pathSig, paramNames = splitPathAndQuery(m[1])
		}
	}
	if pathSig == "" {
		for _, m := range fpBarePathRe.FindAllStringSubmatch(corpus, 8) {
			if len(m) != 2 {
				continue
			}
			candidate := strings.TrimRight(m[1], ".,;:!?)")
			// Ignore common filesystem/OS paths unless nothing else; require
			// at least one route character after '/'.
			if len(candidate) <= 1 || strings.HasPrefix(candidate, "//") {
				continue
			}
			pathSig, paramNames = splitPathAndQuery(candidate)
			if pathSig != "" {
				break
			}
		}
	}
	for _, m := range fpParamRe.FindAllStringSubmatch(corpus, 4) {
		if len(m) == 2 {
			if name := strings.ToLower(strings.TrimSpace(m[1])); name != "" {
				paramNames = append(paramNames, name)
			}
		}
	}
	paramNames = dedupSortedStrings(paramNames)
	if pathSig == "" && len(paramNames) == 0 {
		return ""
	}
	if len(paramNames) == 0 {
		return "path:" + pathSig
	}
	return "path:" + pathSig + "|params:" + strings.Join(paramNames, ",")
}

func splitPathAndQuery(raw string) (string, []string) {
	raw = strings.TrimRight(strings.TrimSpace(raw), ".,;:!?)")
	pathPart, queryPart, _ := strings.Cut(raw, "?")
	return normalizeEndpointPath(pathPart), sortedQueryParamNames(queryPart)
}

func normalizeEndpointPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return ""
	}
	p = strings.ToLower(p)
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return ""
	}
	// Template concrete ids so "/api/Users/1", "/api/Users/27" and
	// "/api/Users/{id}" all describe the same endpoint for dedupe (run 13:
	// the 253 "/api/Users/{id}" summary and the 260 "GET /api/Users/1"
	// evidence were the same bug but hashed to different paths).
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		if isNumericPathSegment(seg) || isUUIDPathSegment(seg) {
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

// isNumericPathSegment reports whether a path segment is a bare integer id.
func isNumericPathSegment(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// isUUIDPathSegment reports whether a path segment looks like a UUID.
func isUUIDPathSegment(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
				return false
			}
		}
	}
	return true
}

func sortedQueryParamNames(rawQuery string) []string {
	if strings.TrimSpace(rawQuery) == "" {
		return nil
	}
	var names []string
	for pair := range strings.SplitSeq(rawQuery, "&") {
		if pair == "" {
			continue
		}
		k, _, _ := strings.Cut(pair, "=")
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			names = append(names, k)
		}
	}
	return dedupSortedStrings(names)
}

func dedupSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func isDismissedFindingStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "false_positive", "ignored", "duplicate":
		return true
	default:
		return false
	}
}

// fingerprintDuplicate checks already registered active findings in this task,
// its directly related tasks, and tasks sharing the same assets for an exact
// deterministic fingerprint match (#473).
func (t *ToolSet) fingerprintDuplicate(in db.RecordFindingInput) (findingFingerprintMatch, bool) {
	if t.ts == nil {
		return findingFingerprintMatch{}, false
	}
	candFP := FindingFingerprint(in)
	candFam := FindingFamilyKey(in)
	candScan := FindingScanKey(in)
	candGroup := FindingScanGroupKey(in)
	candRun := FindingScanRunKey(in)
	// The loose identity may be all we have: a pathless class (CORS) gives an
	// empty fingerprint/family key, yet its normalized title + host can still
	// match. Host is re-derived after asset hosts are resolved below.
	candIdent := findingLooseIdentityOf(in, nil)
	if candFP == "" && candFam == "" && candScan == "" && candGroup == "" && candRun == "" && candIdent.family == "" {
		return findingFingerprintMatch{}, false
	}
	nodes, err := t.ts.ListByKindWithSources(db.KindFinding, 500)
	if err != nil {
		slog.Warn("[dedup] fingerprint lookup skipped: failed to list findings", "err", err)
		return findingFingerprintMatch{}, false
	}
	if len(in.AssetIDs) > 0 {
		if cross, err := t.ts.FindingsSharingAssets(in.AssetIDs, t.taskID, 100); err == nil {
			seen := make(map[int64]bool, len(nodes))
			for _, n := range nodes {
				if n != nil {
					seen[n.ID] = true
				}
			}
			for _, n := range cross {
				if n != nil && !seen[n.ID] {
					nodes = append(nodes, n)
				}
			}
		}
	}
	if len(nodes) == 0 {
		return findingFingerprintMatch{}, false
	}
	if err := t.ts.PopulateFindingTrafficIDs(nodes); err != nil {
		slog.Warn("[dedup] fingerprint lookup skipped: populate finding ids failed", "err", err)
		return findingFingerprintMatch{}, false
	}
	findingIDs := make([]int64, 0, len(nodes))
	for _, n := range nodes {
		if n != nil && n.FindingID > 0 {
			findingIDs = append(findingIDs, n.FindingID)
		}
	}
	if len(findingIDs) == 0 {
		return findingFingerprintMatch{}, false
	}
	meta, err := t.ts.FindingDedupMetadata(findingIDs)
	if err != nil {
		slog.Warn("[dedup] fingerprint lookup skipped: load finding metadata failed", "err", err)
		return findingFingerprintMatch{}, false
	}
	// S4 follow-up: workers pick different asset ids for the same target
	// (ip id, service id, both, or none). Resolve ids to host names so the
	// host-normalized family tiers below can compare like with like.
	var assetHosts map[int64]string
	{
		ids := append([]int64(nil), in.AssetIDs...)
		for _, m := range meta {
			ids = append(ids, m.AssetIDs...)
		}
		if len(ids) > 0 {
			if hosts, herr := t.ts.AssetHostsByIDs(ids); herr == nil {
				assetHosts = hosts
			}
		}
	}
	candIdent = findingLooseIdentityOf(in, assetHosts)
	// Check newest first for deterministic match selection.
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].ID > nodes[j].ID })
	for _, n := range nodes {
		if n == nil || n.FindingID <= 0 {
			continue
		}
		m := meta[n.FindingID]
		if isDismissedFindingStatus(m.Status) {
			continue
		}
		var payload struct {
			VulnClass string `json:"vulnclass"`
			Name      string `json:"name"`
			Summary   string `json:"summary"`
			Severity  string `json:"severity"`
			Status    string `json:"status"`
			Evidence  struct {
				PoC string `json:"poc"`
			} `json:"evidence"`
		}
		if json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		if isDismissedFindingStatus(payload.Status) {
			continue
		}
		existingIn := db.RecordFindingInput{
			VulnClass: payload.VulnClass,
			Name:      payload.Name,
			Summary:   payload.Summary,
			Evidence:  payload.Evidence.PoC,
			AssetIDs:  m.AssetIDs,
			Severity:  payload.Severity,
		}
		if candRun != "" && candRun == FindingScanRunKey(existingIn) {
			slog.Info("[dedup] INFO scan run matched existing finding",
				"finding_id", n.FindingID, "node_id", n.ID, "scan_run", candRun)
			return findingFingerprintMatch{
				FindingID:   n.FindingID,
				NodeID:      n.ID,
				Fingerprint: candRun,
			}, true
		}
		if candGroup != "" && candGroup == FindingScanGroupKey(existingIn) {
			slog.Info("[dedup] scan template group matched existing finding",
				"finding_id", n.FindingID, "node_id", n.ID, "scan_group", candGroup)
			return findingFingerprintMatch{
				FindingID:   n.FindingID,
				NodeID:      n.ID,
				Fingerprint: candGroup,
			}, true
		}
		if candScan != "" && candScan == FindingScanKey(existingIn) {
			slog.Info("[dedup] scan group matched existing finding",
				"finding_id", n.FindingID, "node_id", n.ID, "scan_key", candScan)
			return findingFingerprintMatch{
				FindingID:   n.FindingID,
				NodeID:      n.ID,
				Fingerprint: candScan,
			}, true
		}
		existingFP := FindingFingerprint(existingIn)
		if existingFP != "" && existingFP == candFP {
			slog.Info("[dedup] deterministic fingerprint matched existing finding",
				"finding_id", n.FindingID, "node_id", n.ID, "fingerprint", candFP)
			return findingFingerprintMatch{
				FindingID:   n.FindingID,
				NodeID:      n.ID,
				Fingerprint: candFP,
			}, true
		}
		// Loose family key (S4): same class family and canonical endpoint path
		// on the same asset, even when the class label, query string or the set
		// of parameter names differs. force_register stays the escape.
		if candFam != "" {
			if existingFam := FindingFamilyKey(existingIn); existingFam == candFam {
				slog.Info("[dedup] class-family endpoint matched existing finding",
					"finding_id", n.FindingID, "node_id", n.ID, "family_key", candFam)
				return findingFingerprintMatch{
					FindingID:   n.FindingID,
					NodeID:      n.ID,
					Fingerprint: candFam,
				}, true
			}
		}
		// S4 follow-up: host-normalized family tiers — same class family and host,
		// tolerant of asset-id lists that differ (ip vs service vs empty) or of a
		// pathless class (CORS), using the normalized title as the extra signal.
		if fp, ok := looseFamilyFingerprint(candIdent, findingLooseIdentityOf(existingIn, assetHosts)); ok {
			slog.Info("[dedup] host-normalized family matched existing finding",
				"finding_id", n.FindingID, "node_id", n.ID, "family_key", fp)
			return findingFingerprintMatch{
				FindingID:   n.FindingID,
				NodeID:      n.ID,
				Fingerprint: fp,
			}, true
		}
	}
	return findingFingerprintMatch{}, false
}
