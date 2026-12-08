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
	vulnClass := normalizeFingerprintToken(in.VulnClass)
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
	return p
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
	candScan := FindingScanKey(in)
	candGroup := FindingScanGroupKey(in)
	candRun := FindingScanRunKey(in)
	if candFP == "" && candScan == "" && candGroup == "" && candRun == "" {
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
	}
	return findingFingerprintMatch{}, false
}
