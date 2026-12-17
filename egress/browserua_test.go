package egress

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func TestTargetBrowserUserAgentPoolFromEnv(t *testing.T) {
	t.Setenv(TargetBrowserUserAgentsEnv, "")
	if got := TargetBrowserUserAgents(); got != nil {
		t.Fatalf("unset: pool = %q, want nil", got)
	}
	t.Setenv(TargetBrowserUserAgentsEnv, "off")
	if got := TargetBrowserUserAgents(); got != nil {
		t.Fatalf("off: pool = %q, want nil", got)
	}
	t.Setenv(TargetBrowserUserAgentsEnv, "default")
	if got := TargetBrowserUserAgents(); len(got) != len(defaultTargetBrowserUserAgents) || len(got) == 0 {
		t.Fatalf("default: pool = %q, want the built-in set", got)
	}
	// A custom list accepts | or newline separators, trims, and drops invalid
	// entries (control characters and values over the same 256-byte bound).
	t.Setenv(TargetBrowserUserAgentsEnv, "  UA-one/1 | UA-two/2\nUA-three/3|bad\x01ua|"+strings.Repeat("x", 257))
	got := TargetBrowserUserAgents()
	want := []string{"UA-one/1", "UA-two/2", "UA-three/3"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("custom pool = %q, want %q", got, want)
	}
}

func TestTargetBrowserUserAgentForTaskStable(t *testing.T) {
	t.Setenv(TargetBrowserUserAgentsEnv, "UA-one/1|UA-two/2|UA-three/3")
	pool := TargetBrowserUserAgents()
	seen := map[string]bool{}
	for i := 1; i <= 64; i++ {
		id := strconv.Itoa(i)
		first := TargetBrowserUserAgentForTask(id)
		if first == "" || !strings.Contains("|"+strings.Join(pool, "|")+"|", "|"+first+"|") {
			t.Fatalf("task %s: UA %q is not in the pool", id, first)
		}
		if again := TargetBrowserUserAgentForTask(id); again != first {
			t.Fatalf("task %s: UA changed from %q to %q", id, first, again)
		}
		seen[first] = true
	}
	if len(seen) < 2 {
		t.Fatalf("64 tasks all got %v; want them to rotate through the pool", seen)
	}
	if got := TargetBrowserUserAgentForTask(""); got != "" {
		t.Fatalf("empty task id: UA = %q, want empty", got)
	}
	t.Setenv(TargetBrowserUserAgentsEnv, "")
	if got := TargetBrowserUserAgentForTask("7"); got != "" {
		t.Fatalf("disabled pool: UA = %q, want empty", got)
	}
}

func TestTargetBrowserUserAgentPoolOnRequests(t *testing.T) {
	const pool = "UA-one/1|UA-two/2|UA-three/3"
	t.Setenv(TargetBrowserUserAgentsEnv, pool)
	s := newServer(t, 0, func(_ int64, w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.UserAgent())
	})
	p := open
	p.UserAgent = "global-fallback/1"
	g := New(p)

	want := TargetBrowserUserAgentForTask("7")
	if code, body := do(t, g, task("7"), "GET", s.URL); code != http.StatusOK || body != want {
		t.Fatalf("task request: status %d UA %q, want %q", code, body, want)
	}
	if _, body := do(t, g, task("7"), "GET", s.URL); body != want {
		t.Fatalf("repeat task request: UA %q, want stable %q", body, want)
	}
	differs := false
	for id := 8; id < 20; id++ {
		if _, body := do(t, g, task(strconv.Itoa(id)), "GET", s.URL); body != want {
			differs = true
			break
		}
	}
	if !differs {
		t.Fatalf("tasks 8..19 all got %q; want the pool to rotate across tasks", want)
	}

	// An explicitly configured User-Agent on the request still wins.
	req, _ := http.NewRequestWithContext(task("7"), "GET", s.URL, nil)
	req.Header.Set("User-Agent", "explicit/1")
	resp, err := (&http.Client{Transport: g.Transport("test", nil)}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "explicit/1" {
		t.Fatalf("explicit request header: UA %q, want explicit/1", body)
	}

	// A request without a task context keeps the single global fallback.
	if _, body := do(t, g, t.Context(), "GET", s.URL); body != "global-fallback/1" {
		t.Fatalf("no task context: UA %q, want the global fallback", body)
	}

	// The pool is independent of pacing: an off noise profile still applies it.
	off := New(Profile{Name: "off"})
	if code, body := do(t, off, task("7"), "GET", s.URL); code != http.StatusOK || body != want {
		t.Fatalf("off profile task request: status %d UA %q, want %q", code, body, want)
	}
}
