package tool

import "net/http"

// HTTPTransportWrapper, when set by the embedding application, decorates every
// outbound HTTP transport created by this package (WebFetch and web search).
// It lets the application add process-wide request headers without threading a
// transport through every tool constructor. Nil leaves the transport unchanged.
var HTTPTransportWrapper func(http.RoundTripper) http.RoundTripper

// wrapHTTPClient installs the embedding application's transport wrapper. A nil
// client transport means http.DefaultTransport, so pass the current default to
// the wrapper instead of leaving the client to bypass it.
func wrapHTTPClient(c *http.Client) *http.Client {
	if HTTPTransportWrapper == nil {
		return c
	}
	base := c.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	c.Transport = HTTPTransportWrapper(base)
	return c
}
