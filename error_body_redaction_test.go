package statute

import (
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"statute.kjanat.dev/resolved"
)

const rateLimitError = `{"message":"API rate limit exceeded for 203.0.113.7. Authenticate."}`

func addressRedaction() Middleware {
	return RedactErrorBody(`(API rate limit exceeded for )[0-9a-f.:]*[0-9a-f]`, "${1}this proxy")
}

func redactionServer(t *testing.T, upstream http.HandlerFunc, mws ...Middleware) *httptest.Server {
	t.Helper()
	backend := httptest.NewServer(upstream)
	t.Cleanup(backend.Close)
	cfg := mustResolve(t, Config{
		Listeners: Listeners{HTTP(":0")},
		Upstreams: Upstreams{"api": Pool{Backends: []Backend{{Address: backend.URL}}}},
		Routes:    Routes{Match("/*").ProxyTo("api").With(mws...)},
		Defaults:  Defaults{ReadHeaderTimeout: "5s"},
	})
	srv, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(srv.buildListenerHandler(cfg.Listeners[0], srv.buildRouter(), nil, nil))
	t.Cleanup(front.Close)
	return front
}

func fetchRedacted(t *testing.T, method, url string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept-Encoding", "gzip, br")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(body)
}

func gzipWhenAccepted(w http.ResponseWriter, r *http.Request, status int, body string) {
	if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
		return
	}
	w.Header().Set("Content-Encoding", "gzip")
	w.WriteHeader(status)
	z := gzip.NewWriter(w)
	_, _ = io.WriteString(z, body)
	_ = z.Close()
}

func TestRedactErrorBody_ProxiedErrors(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests, http.StatusBadGateway} {
		front := redactionServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("ETag", `"original"`)
			w.Header().Set("Digest", "sha-256=original")
			w.Header().Set("Content-Type", "application/json")
			gzipWhenAccepted(w, r, status, rateLimitError)
		}, addressRedaction())
		res, body := fetchRedacted(t, http.MethodGet, front.URL)
		if res.StatusCode != status || body != `{"message":"API rate limit exceeded for this proxy. Authenticate."}` {
			t.Fatalf("got %d %q", res.StatusCode, body)
		}
		if res.ContentLength != int64(len(body)) {
			t.Errorf("Content-Length: got %d, want %d", res.ContentLength, len(body))
		}
		assertHeader(t, res.Header, "Content-Type", "application/json")
		for _, name := range []string{"ETag", "Digest", "Content-Encoding"} {
			assertNoHeader(t, res.Header, name)
		}
	}
}

func TestRedactErrorBody_UnmatchedErrorKeepsMetadata(t *testing.T) {
	t.Parallel()
	front := redactionServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"original"`)
		w.Header().Set("Trailer", "X-Late")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "missing")
		w.Header().Set("X-Late", "kept")
	}, addressRedaction())
	res, body := fetchRedacted(t, http.MethodGet, front.URL)
	if res.StatusCode != http.StatusNotFound || body != "missing" || res.Trailer.Get("X-Late") != "kept" {
		t.Fatalf("got %d %q trailers %v", res.StatusCode, body, res.Trailer)
	}
	assertHeader(t, res.Header, "ETag", `"original"`)
}

func TestRedactErrorBody_RedactionDropsTrailers(t *testing.T) {
	t.Parallel()
	front := redactionServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Trailer", "X-Checksum")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, rateLimitError)
		w.Header().Set("X-Checksum", "original")
	}, addressRedaction())
	res, body := fetchRedacted(t, http.MethodGet, front.URL)
	if strings.Contains(body, "203.0.113.7") || len(res.Trailer) != 0 || res.Header.Get("X-Checksum") != "" {
		t.Fatalf("got %q headers %v trailers %v", body, res.Header, res.Trailer)
	}
}

func TestRedactErrorBody_SuccessStreamsUnchanged(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	front := redactionServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, rateLimitError)
		_ = http.NewResponseController(w).Flush()
		<-release
	}, addressRedaction())
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, front.URL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	first := make([]byte, len(rateLimitError))
	_, err = io.ReadFull(res.Body, first)
	close(release)
	if err != nil || string(first) != rateLimitError {
		t.Fatalf("got %q, %v before the upstream finished", first, err)
	}
}

func TestRedactErrorBody_HeadHidesOriginalLength(t *testing.T) {
	t.Parallel()
	front := redactionServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(rateLimitError)))
		w.Header().Set("ETag", `"original"`)
		w.WriteHeader(http.StatusForbidden)
	}, addressRedaction())
	res, _ := fetchRedacted(t, http.MethodHead, front.URL)
	if res.StatusCode != http.StatusForbidden || res.ContentLength == int64(len(rateLimitError)) {
		t.Fatalf("got %d length %d", res.StatusCode, res.ContentLength)
	}
	assertNoHeader(t, res.Header, "ETag")
}

func TestRedactErrorBody_UninspectableBodiesFailClosed(t *testing.T) {
	t.Parallel()
	for name, upstream := range map[string]http.HandlerFunc{
		"encoded": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "br")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, rateLimitError)
		},
		"oversized": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, rateLimitError+strings.Repeat("x", int(defaultMaxResponseBodyBytes)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			res, body := fetchRedacted(t, http.MethodGet, redactionServer(t, upstream, addressRedaction()).URL)
			if res.StatusCode != http.StatusBadGateway || body != "" {
				t.Fatalf("got %d with %d body bytes", res.StatusCode, len(body))
			}
			assertNoHeader(t, res.Header, "Content-Encoding")
		})
	}
}

func TestRedactErrorBody_ExhaustedBudgetFailsClosed(t *testing.T) {
	t.Parallel()
	mw := mustResolveMW(t, addressRedaction())
	mw.ResponseBufferBudgetBytes = 16
	h := redactErrorBodyHandler(mw, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, rateLimitError)
	}))
	rec := runRequest(t, h, httptest.NewRequest(http.MethodGet, "/", http.NoBody))
	if rec.Code != http.StatusServiceUnavailable || rec.Body.Len() != 0 {
		t.Fatalf("got %d %q", rec.Code, rec.Body)
	}
}

func TestRedactErrorBody_ComposesWithBufferingMiddleware(t *testing.T) {
	t.Parallel()
	for name, mws := range map[string][]Middleware{
		"outside retry": {addressRedaction(), Retry(2, OnStatus(http.StatusBadGateway))},
		"inside retry":  {Retry(2, OnStatus(http.StatusBadGateway)), addressRedaction()},
		"compressed":    {Compress(Gzip), addressRedaction()},
		"cached":        {Cache("1m"), addressRedaction()},
		"etag":          {ETag(), addressRedaction()},
		"timeout":       {Timeout("5s"), addressRedaction()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			front := redactionServer(t, func(w http.ResponseWriter, r *http.Request) {
				gzipWhenAccepted(w, r, http.StatusBadGateway, rateLimitError)
			}, mws...)
			res, body := fetchRedacted(t, http.MethodGet, front.URL)
			if res.Header.Get("Content-Encoding") == "gzip" {
				z, err := gzip.NewReader(strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				plain, err := io.ReadAll(z)
				if err != nil {
					t.Fatal(err)
				}
				body = string(plain)
			}
			if res.StatusCode != http.StatusBadGateway || !strings.Contains(body, "for this proxy.") || strings.Contains(body, "203.0.113.7") {
				t.Fatalf("got %d %q", res.StatusCode, body)
			}
		})
	}
}

func TestRedactErrorBody_UpstreamAbortPropagates(t *testing.T) {
	t.Parallel()
	h := redactErrorBodyHandler(mustResolveMW(t, addressRedaction()), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, rateLimitError)
		panic(http.ErrAbortHandler)
	}))
	rec := httptest.NewRecorder()
	defer func() {
		err, _ := recover().(error)
		if !errors.Is(err, http.ErrAbortHandler) || rec.Body.Len() != 0 {
			t.Errorf("abort was swallowed or leaked %q", rec.Body)
		}
	}()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", http.NoBody))
}

func TestRedactErrorBody_RejectsUnusablePatterns(t *testing.T) {
	t.Parallel()
	for _, pattern := range []string{"", "(", "x*"} {
		_, err := Resolve(Config{
			Listeners: Listeners{HTTP(":0")},
			Routes:    Routes{Match("/*").Handle(http.NotFoundHandler()).With(RedactErrorBody(pattern, ""))},
			Defaults:  Defaults{ReadHeaderTimeout: "5s"},
		})
		if err == nil || !strings.Contains(err.Error(), "redact_error_body") {
			t.Errorf("pattern %q: got %v", pattern, err)
		}
	}
	mw := mustResolveMW(t, addressRedaction())
	if mw.Type != resolved.MWRedactErrorBody || mw.ErrorBodyPattern == "" || mw.ErrorBodyReplacement != "${1}this proxy" {
		t.Errorf("resolved model: %+v", mw)
	}
}
