// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) and confirmed scanner
// observations (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Input bundles what the report needs.
type Input struct {
	Title        string
	Goal         string
	GeneratedAt  time.Time
	AssetCounts  map[string]int
	Findings     []*db.Node
	Observations []*db.Node
	Coverage     *db.CoverageLedger // nil when the task's coverage feature is off

	// Quality carries the standalone findings-row data (poe level, verification
	// state, the two attestations, both evidence versions and the reporter-written
	// body) keyed by finding node id, from the report's single quality lookup. The
	// exploration node payload has none of it; without this map every finding would
	// render as an unqualified claim.
	//
	// Three states, deliberately distinct: an empty but non-nil map means the task
	// has no standalone rows (nothing was assessed); a nil map means the lookup
	// failed, which says nothing about the findings themselves; an entry means the
	// row exists. Collapsing failure into absence would turn a database error into a
	// statement about the finding.
	Quality map[int64]db.FindingQuality
}

// reportMaxGaps caps the coverage gap list of the report; the rest is counted.
const reportMaxGaps = 200

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
	Status    string  // triage label mirrored onto the node ("" when never triaged)
	Q         Quality // proof-strength fields grafted from the standalone row
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Status    string `json:"status"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity, Summary: p.Summary, PoC: p.Evidence.PoC, Status: p.Status}
}

type observationView struct {
	Summary  string
	Detail   string
	Evidence string
	Source   string
	RunID    string
	GroupKey string
	NodeID   int64
}

var (
	scanRunIDRe = regexp.MustCompile(`(?i)\brun[_-]?id\b["']?\s*[:=]?\s*["']?([a-z0-9][a-z0-9._:-]{5,})`)
	scanURLRe   = regexp.MustCompile(`(?i)https?://[^\s"'<>)]+`)
	scanHostRe  = regexp.MustCompile(`(?i)\b(?:https?://)?([a-z0-9][a-z0-9.-]*\.[a-z]{2,})(?::\d+)?`)
)

// scanObservationClaimsNoFindings detects a scan fact that asserts a final
// zero-findings result. When a finding exists, that claim is stale: the fact
// may predate report_finding. The report flags it instead of silently showing
// a contradiction.
// internalScanHost identifies infrastructure URLs that appear in scan facts
// (the task recorder/egress proxy). They must never become the report's
// observation group key: two facts about the same target would otherwise be
// split between the target host and a proxy hostname.
func internalScanHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" || h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	for _, marker := range []string{"artex-mcp-recorder", "artex-egress", "nuclei-mcp", "nuclei-templates"} {
		if strings.Contains(h, marker) {
			return true
		}
	}
	return false
}

func scanObservationHost(corpus string) string {
	for _, raw := range scanURLRe.FindAllString(corpus, -1) {
		u, err := url.Parse(strings.TrimRight(raw, ".,;:)"))
		if err != nil {
			continue
		}
		h := strings.ToLower(u.Hostname())
		if !internalScanHost(h) {
			return h
		}
	}
	for _, m := range scanHostRe.FindAllStringSubmatch(corpus, -1) {
		h := strings.ToLower(strings.Trim(m[1], "."))
		if internalScanHost(h) || isScanEvidenceFilename(h) {
			continue
		}
		return h
	}
	return ""
}

var staleFindingClaimRe = regexp.MustCompile(`(?i)\b(?:0|zero)\s+findings?\b|\bno\s+(?:real\s+)?(?:vulnerabilities|findings?)\b(?:\s+confirmed)?|\bno\s+vulnerabilities\s+confirmed\b`)

// rewriteStaleFindingClaims replaces a pre-finding "0 findings" conclusion in
// the rendered observation. The raw fact and evidence remain untouched; the
// correction is explicit in the report.
func rewriteStaleFindingClaims(s string, findings int) string {
	return staleFindingClaimRe.ReplaceAllString(s, fmt.Sprintf("%d finding(s) now registered", findings))
}

func scanObservationClaimsNoFindings(o observationView) bool {
	low := strings.ToLower(o.Summary + " " + o.Detail + " " + o.Evidence)
	for _, phrase := range []string{
		"0 findings", "zero findings", "no findings", "no real vulnerabilities",
		"no vulnerabilities confirmed", "0 real vulnerabilities",
	} {
		if strings.Contains(low, phrase) {
			return true
		}
	}
	return false
}

// scanObservation keeps confirmed tool-output facts that describe a scanner
// run. INFO scanner hits are observations, not vulnerabilities; they still
// belong in the deliverable, under Observations instead of Findings.
func scanObservation(n *db.Node) (observationView, bool) {
	if n == nil || n.Kind != db.KindFact || n.State != "confirmed" {
		return observationView{}, false
	}
	var p struct {
		Summary  string `json:"summary"`
		Detail   string `json:"detail"`
		Evidence string `json:"evidence"`
		Source   string `json:"source"`
	}
	if json.Unmarshal(n.Payload, &p) != nil {
		return observationView{}, false
	}
	lower := strings.ToLower(p.Summary + " " + p.Detail + " " + p.Evidence)
	if p.Source != "tool_output" && p.Source != "inference" {
		return observationView{}, false
	}
	if !strings.Contains(lower, "run_id") && !strings.Contains(lower, "nuclei scan") && !strings.Contains(lower, "nuclei run") {
		return observationView{}, false
	}
	corpus := p.Summary + " " + p.Detail + " " + p.Evidence
	runID := ""
	if m := scanRunIDRe.FindStringSubmatch(corpus); len(m) >= 2 {
		runID = strings.ToLower(m[1])
	}
	host := scanObservationHost(corpus)
	group := host
	if group == "" {
		group = runID
	}
	if group == "" {
		group = p.Summary
	}
	return observationView{Summary: p.Summary, Detail: p.Detail, Evidence: p.Evidence, Source: p.Source, RunID: runID, GroupKey: group, NodeID: n.ID}, true
}

func isScanEvidenceFilename(h string) bool {
	for _, ext := range []string{".jsonl", ".json", ".yaml", ".yml", ".txt", ".log", ".csv", ".xml", ".md", ".png", ".svg", ".html", ".htm", ".gz", ".zip"} {
		if strings.HasSuffix(h, ext) {
			return true
		}
	}
	return false
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

// severityRank orders a severity for the report and the exports: critical
// first, then high, medium and low. Anything else (empty, "info", a free-text
// label the model wrote) goes after low, as the findings list orders it in SQL.
func severityRank(s string) int {
	if r, ok := sevRank[strings.ToLower(strings.TrimSpace(s))]; ok {
		return r
	}
	return len(sevRank)
}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration Test Report — %s\n\n", nz(in.Title, "Unnamed task"))
	fmt.Fprintf(&b, "- **Task goal**: %s\n", nz(in.Goal, "(unspecified)"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// A finding triaged as false positive, duplicate or ignored is not a
	// vulnerability of this task (the same rule as findings_total and goal
	// proof), so the deliverable neither counts nor lists it.
	fs := make([]findingView, 0, len(in.Findings))
	excluded := 0
	for _, n := range in.Findings {
		v := parseFinding(n)
		v.Q = qualityFromRows(n.ID, in.Quality)
		status := v.Status
		// getReport reads the standalone rows after the nodes. A triage edit
		// between those reads leaves the node snapshot's status out of date.
		if row, ok := in.Quality[n.ID]; ok && strings.TrimSpace(row.Status) != "" {
			status = row.Status
		}
		if db.FindingStatusInvalidatesGoal(status) {
			excluded++
			continue
		}
		fs = append(fs, v)
	}

	// summary
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "- Confirmed findings: **%d**\n", len(fs))
	obs := make([]observationView, 0, len(in.Observations))
	seen := map[string]int{}
	for _, n := range in.Observations {
		if v, ok := scanObservation(n); ok {
			key := v.GroupKey
			if i, ok := seen[key]; ok {
				// One observation per target/template set; keep the newest run,
				// preferring raw tool output when the run ids tie.
				if v.NodeID > obs[i].NodeID || (v.NodeID == obs[i].NodeID && obs[i].Source != "tool_output" && v.Source == "tool_output") {
					obs[i] = v
				}
				continue
			}
			seen[key] = len(obs)
			obs = append(obs, v)
		}
	}
	if len(obs) > 0 {
		fmt.Fprintf(&b, "- Scanner observations: **%d**\n", len(obs))
	}
	if excluded > 0 {
		fmt.Fprintf(&b, "- Left out after triage (false positive, duplicate or ignored): %d\n", excluded)
	}
	fmt.Fprintf(&b, "- Assets: ")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## Findings\n\n")
	if len(fs) == 0 {
		b.WriteString("_No vulnerabilities confirmed this time._\n\n")
	} else {
		sort.SliceStable(fs, func(i, j int) bool { return severityRank(fs[i].Severity) < severityRank(fs[j].Severity) })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Uncategorized")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			b.WriteString(qualityBullets(f.Q, true)) // honest proof strength, including its gaps
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / Evidence:**\n\n%s\n", fencedBlock(f.PoC))
			}
			b.WriteString(qualityNarrative(f.Q)) // why it holds / what failed, only when written
			// The same warning, from the same helper, that the findings export prints: a
			// report written against older evidence is stale on both surfaces or on neither.
			b.WriteString(staleReportNotice(f.Q.ReportStale()))
			b.WriteString(detailedReport(f.Q.Report, "**Detailed report:**"))
		}
	}

	if len(obs) > 0 {
		fmt.Fprintf(&b, "## Observations\n\n")
		for i, o := range obs {
			fmt.Fprintf(&b, "### %d. Scanner observation\n\n", i+1)
			source := nz(o.Source, "tool_output")
			if source == "inference" {
				source = "inference (scan output; provenance not raw tool output)"
			}
			fmt.Fprintf(&b, "**Source:** %s\n\n", source)
			if len(fs) > 0 && scanObservationClaimsNoFindings(o) {
				fmt.Fprintf(&b, "> **Correction:** this observation predates the registered finding(s). Stale \"no findings\" statements below are superseded; %d finding(s) are now registered and the Findings section is authoritative.\n\n", len(fs))
				o.Summary = rewriteStaleFindingClaims(o.Summary, len(fs))
				o.Detail = rewriteStaleFindingClaims(o.Detail, len(fs))
			}
			fmt.Fprintf(&b, "%s\n\n", nz(o.Summary, "Observed scanner output."))
			if o.Evidence != "" {
				fmt.Fprintf(&b, "**Evidence:**\n\n%s\n", fencedBlock(o.Evidence))
			}
			if o.Detail != "" && o.Detail != o.Summary {
				fmt.Fprintf(&b, "**Detail:**\n\n%s\n", o.Detail)
			}
		}
	}

	if c := in.Coverage; c != nil {
		fmt.Fprintf(&b, "## Coverage gaps\n\n")
		if c.Completeness != nil {
			fmt.Fprintf(&b, "- **Completeness**: %s. %s\n", c.Completeness.State, c.Completeness.Caveat)
		}
		fmt.Fprintf(&b, "- Ledger entries: %d, open gaps: %d\n", len(c.Entries), len(c.Gaps))
		for i, g := range c.Gaps {
			if i == reportMaxGaps {
				fmt.Fprintf(&b, "- and %d more (see the coverage API)\n", len(c.Gaps)-reportMaxGaps)
				break
			}
			fmt.Fprintf(&b, "- %s\n", g)
		}
		b.WriteString("\n")
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
