package traffic

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/origin"
)

// proxyStatus sends one raw proxy request (a CONNECT authority or an absolute
// URL GET) and returns the response status and body. The caller closes the conn.
func proxyStatus(t *testing.T, proxyURL, request string) (int, string) {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(proxyURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, request); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	if strings.HasPrefix(request, "CONNECT ") && resp.StatusCode == http.StatusOK {
		return resp.StatusCode, "" // a tunnel: no body to read
	}
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// TestRecorderOriginGuardDeniesWithReason is the S3 e2e follow-up: with a
// declared origin, the recorder answers a CONNECT to another port of that host
// with 403 and the declared-origin reason, instead of go-mitmproxy's empty 502
// after the egress proxy refuses the upstream CONNECT. The declared port is
// still passed through.
func TestRecorderOriginGuardDeniesWithReason(t *testing.T) {
	app := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer app.Close()
	u, _ := url.Parse(app.URL)
	declaredPort := u.Port()

	tr, _, proxyURL := startProxy(t)
	tr.SetOriginGuard(origin.ParseDeclared(app.URL + "/"))

	// Declared origin port: the guard lets the CONNECT proceed (200).
	status, _ := proxyStatus(t, proxyURL, "CONNECT "+u.Host+" HTTP/1.1\r\nHost: "+u.Host+"\r\n\r\n")
	if status != http.StatusOK {
		t.Fatalf("CONNECT to declared origin port = %d, want 200", status)
	}

	// Another port of the declared host: explicit 403 with the reason.
	other := "127.0.0.1:1"
	status, body := proxyStatus(t, proxyURL, "CONNECT "+other+" HTTP/1.1\r\nHost: "+other+"\r\n\r\n")
	if status != http.StatusForbidden {
		t.Fatalf("CONNECT to other port of declared host = %d, want 403 (body %q)", status, body)
	}
	if !strings.Contains(body, "out of the task's declared origin(s)") || !strings.Contains(body, "127.0.0.1:"+declaredPort) {
		t.Fatalf("403 body %q does not carry the declared-origin reason", body)
	}

	// A plain absolute-URL proxy request to another port gets the same 403.
	status, body = proxyStatus(t, proxyURL, "GET http://"+other+"/ HTTP/1.1\r\nHost: "+other+"\r\n\r\n")
	if status != http.StatusForbidden || !strings.Contains(body, "out of the task's declared origin(s)") {
		t.Fatalf("GET other port = %d %q, want 403 with the origin reason", status, body)
	}
}

// Without a declared origin guard the recorder behaves as before (no 403 from
// the guard): the request reaches the upstream/dial stage.
func TestRecorderNoOriginGuardUnchanged(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	tr.SetOriginGuard(nil)
	status, body := proxyStatus(t, proxyURL, "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n")
	if status == http.StatusForbidden && strings.Contains(body, "declared origin") {
		t.Fatalf("no guard configured but got origin denial: %d %q", status, body)
	}
}
