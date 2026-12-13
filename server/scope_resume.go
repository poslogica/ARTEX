package server

import (
	"fmt"
	"log"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// maxResumeOnScopeGrant bounds how many paused intents one operator grant may
// resume. A grant normally unblocks the worker that hit the denial; anything
// beyond a couple of intents is a different situation (a whole run parked), and
// resuming them all at once would spend the task's budget without the operator
// asking for that.
const maxResumeOnScopeGrant = 3

// resumeIntentsAfterScopeGrant resumes the task's paused intents when the
// operator has just approved the very host their worker was refused on.
//
// Why it exists: worker egress is deny-by-default, so the first request of a task
// whose target was not yet approved is refused by the per-task proxy. The worker
// correctly stops retrying, records the refusal and pauses for operator input. The
// operator then approves the scope in the banner - and, until now, nothing resumed
// the parked worker: the approval opened egress "on the task's next command", but a
// task whose only intent is paused issues no further command, so it sat idle until
// somebody typed into it.
//
// It deliberately resumes only when the audit log shows the denial, and only for
// that host: approving a scope that unblocks nothing must not disturb a worker that
// is paused for a different reason (an open question, a failure loop, a value sweep).
func (s *Server) resumeIntentsAfterScopeGrant(t *Task, kind, value string) {
	if s == nil || s.engine == nil || s.m == nil || t == nil {
		return
	}
	lifecycle := t.lifecycleSnapshot()
	switch {
	case lifecycle.Paused, s.engine.IsPaused(t.ID), lifecycle.Queued, isTerminalStatus(lifecycle.Status),
		s.engine.IsDeleting(t.ID), s.engine.isSettling(t.ID):
		return
	}
	tid, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || tid <= 0 {
		return
	}
	grant := db.ScopeEgress{Kind: kind, Value: value}
	if !s.taskDeniedForGrant(tid, grant) {
		return
	}
	intents, err := t.Store.PausedIntents(maxResumeOnScopeGrant)
	if err != nil {
		log.Printf("[scope] task %s: list paused intents: %v", t.ID, err)
		return
	}
	if len(intents) == 0 {
		return
	}
	message := fmt.Sprintf(
		"Scope approved: %s is now allowed through the egress proxy. The earlier refusal was the sandbox policy, not the target. Retry the request that was denied and continue this intent.",
		value,
	)
	for _, iid := range intents {
		requestID := fmt.Sprintf("scope-grant-%s-%d", t.ID, iid)
		if err := s.engine.runDetachedIntent(s.ctx, t, iid, requestID, message, message); err != nil {
			log.Printf("[scope] task %s: resume paused intent %d after granting %s: %v", t.ID, iid, value, err)
			continue
		}
		log.Printf("[scope] task %s: resumed paused intent %d after granting %s=%s", t.ID, iid, kind, value)
	}
}

// taskDeniedForGrant reports whether the task's egress audit ends in a refusal for
// a host that the given grant covers. Only then does a grant unblock the worker.
func (s *Server) taskDeniedForGrant(taskID int64, grant db.ScopeEgress) bool {
	written, _, _, entries, _ := tailEgressLogN(s.m.dir, strconv.FormatInt(taskID, 10), egressDenialScanEntries)
	if !written {
		return false
	}
	return deniedByGrant(entries, grant)
}

// deniedByGrant reports whether the audit's newest decision for some host is a
// refusal and that host is covered by the grant. A host denied and later allowed by
// a narrower rule is not a denial this grant would unblock.
func deniedByGrant(entries []sandbox.EgressLogEntry, grant db.ScopeEgress) bool {
	last := map[string]sandbox.EgressLogEntry{}
	order := make([]string, 0, len(entries))
	for _, e := range entries {
		host := strings.ToLower(strings.TrimSpace(e.Host))
		if host == "" {
			continue
		}
		if _, seen := last[host]; !seen {
			order = append(order, host)
		}
		last[host] = e
	}
	for _, host := range order {
		e := last[host]
		if e.Decision != "deny" && e.Decision != "resolve_failed" {
			continue
		}
		if grantCoversHost(grant, host, e.ResolvedIP) {
			return true
		}
	}
	return false
}

// grantCoversHost reports whether a scope grant covers the audited destination.
// A cidr/ip/ip_range grant covers the resolved address; a domain-family grant
// covers the host itself and its subdomains, which is how the sandbox policy reads
// them (sandbox.NewEgressPolicy).
func grantCoversHost(grant db.ScopeEgress, host, resolvedIP string) bool {
	value := strings.ToLower(strings.TrimSpace(grant.Value))
	if value == "" {
		return false
	}
	ipText := strings.TrimSpace(strings.ToLower(resolvedIP))
	switch grant.Kind {
	case "cidr", "ip", "ip_range":
		if prefix, err := netip.ParsePrefix(value); err == nil {
			addr, err := netip.ParseAddr(ipText)
			return err == nil && prefix.Contains(addr)
		}
		addr, err := netip.ParseAddr(value)
		return err == nil && ipText != "" && addr.String() == ipText
	case "domain", "root_domain", "subdomain":
		value = strings.TrimPrefix(strings.TrimPrefix(value, "*."), ".")
		return host == value || strings.HasSuffix(host, "."+value)
	}
	return false
}
