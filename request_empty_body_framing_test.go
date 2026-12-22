package statute

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func http2FrontForOrigin(t *testing.T, origin http.HandlerFunc, middleware ...Middleware) *httptest.Server {
	t.Helper()
	backend := httptest.NewServer(origin)
	t.Cleanup(backend.Close)
	srv, err := newServer(mustResolve(t, Config{
		Listeners: Listeners{HTTP("127.0.0.1:0")},
		Upstreams: Upstreams{"origin": Pool{Backends: []Backend{{Address: backend.URL}}}},
		Routes:    Routes{Match("/*").ProxyTo("origin").With(middleware...)},
	}))
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewUnstartedServer(srv.listeners[0].Handler)
	front.EnableHTTP2 = true
	front.StartTLS()
	t.Cleanup(front.Close)
	return front
}

func TestHTTP2EmptyRequestReachesHTTP1UpstreamWithoutBodyFraming(t *testing.T) {
	t.Parallel()
	for name, middleware := range map[string][]Middleware{
		"plain":             nil,
		"retry":             {Retry(2)},
		"request buffer":    {RequestBuffer("4KiB")},
		"timeout and etag":  {Timeout("5s"), ETag()},
		"body limit":        {BodyLimit("4KiB")},
		"redact error body": {RedactErrorBody("secret", "hidden")},
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodDelete, http.MethodOptions, http.MethodPost} {
			t.Run(name+"/"+method, func(t *testing.T) {
				t.Parallel()
				front := http2FrontForOrigin(t, func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("X-Framing", fmt.Sprintf("%v %d", r.TransferEncoding, r.ContentLength))
				}, middleware...)
				req, err := http.NewRequestWithContext(t.Context(), method, front.URL, http.NoBody)
				if err != nil {
					t.Fatal(err)
				}
				res, err := front.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				if framing := res.Header.Get("X-Framing"); res.ProtoMajor != 2 || framing != "[] 0" {
					t.Fatalf("%s request reached the upstream with framing %q", res.Proto, framing)
				}
			})
		}
	}
}

func TestHTTP2StreamedRequestKeepsBodyAndTrailers(t *testing.T) {
	t.Parallel()
	for _, payload := range []string{"", "ab"} {
		t.Run(fmt.Sprintf("body=%q", payload), func(t *testing.T) {
			t.Parallel()
			front := http2FrontForOrigin(t, func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				w.Header().Set("X-Received", fmt.Sprintf("%s:%s", body, r.Trailer.Get("X-Selection")))
			})
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, front.URL, io.NopCloser(strings.NewReader(payload)))
			if err != nil {
				t.Fatal(err)
			}
			req.ContentLength = -1
			req.Trailer = http.Header{"X-Selection": {"selection"}}
			res, err := front.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if received := res.Header.Get("X-Received"); res.ProtoMajor != 2 || received != payload+":selection" {
				t.Fatalf("upstream received %q over %s", received, res.Proto)
			}
		})
	}
}
