package statute

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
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
		"too many matches": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, strings.Repeat(rateLimitError, maxErrorBodyMatches+1))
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

func TestRedactErrorBody_ReplacementOutputIsBounded(t *testing.T) {
	t.Parallel()
	const matchIndexBytes = maxErrorBodyMatches * (64 + 16*2)
	for name, tc := range map[string]struct {
		limit, budget int64
		status        int
	}{
		"exceeds body limit":          {1024, defaultResponseBufferBudgetBytes, http.StatusBadGateway},
		"match index exhausts budget": {1 << 20, 1024, http.StatusServiceUnavailable},
		"replacement exhausts budget": {1 << 20, matchIndexBytes + 1024, http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mw := mustResolveMW(t, RedactErrorBody(`(a+)`, strings.Repeat("$1 ", 5000)))
			mw.MaxResponseBodyBytes, mw.ResponseBufferBudgetBytes = tc.limit, tc.budget
			rec := runRequest(t, redactErrorBodyHandler(mw, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, strings.Repeat("a", 100))
			})), httptest.NewRequest(http.MethodGet, "/", http.NoBody))
			if rec.Code != tc.status || rec.Body.Len() != 0 {
				t.Fatalf("got %d with %d body bytes, want empty %d", rec.Code, rec.Body.Len(), tc.status)
			}
		})
	}
}

func TestRedactErrorBody_SharedCaptureNameIsBounded(t *testing.T) {
	t.Parallel()
	mw := mustResolveMW(t, RedactErrorBody(`(?P<x>a)|(?P<x>b+)`, "${x}${x}${x}${x}"))
	mw.MaxResponseBodyBytes = 8
	rec := runRequest(t, redactErrorBodyHandler(mw, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "bbbb")
	})), httptest.NewRequest(http.MethodGet, "/", http.NoBody))
	if rec.Code != http.StatusBadGateway || rec.Body.Len() != 0 {
		t.Fatalf("got %d %q, want empty 502", rec.Code, rec.Body)
	}
}

func TestErrorBodyRedactor_MatchesReplaceAllAndReleasesBudget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ pattern, replacement, body string }{
		{`(limit for )[0-9.]+`, "${1}this proxy", "limit for 203.0.113.7 and limit for 192.0.2.1!"},
		{`(?P<user>\w+)@(\w+)`, "$user at $2, $$ $missing", "é kaj@example ü root@host"},
		{`(a)|(b)`, "[$1|$2|$0]", "abcab"},
		{`\b`, "|", "two words"},
		{`(?P<x>a)|(?P<x>b+)`, "${x}${x}${x}${x}", "bbbb a bb"},
		{`(?P<x>a)?(?P<x>b+)(?P<x>c)?`, "$x-$1-$2-$3-$x", "abbc bb bbbc"},
		{`(?m)^x`, "", "x\nxx\nx"},
	} {
		pattern := regexp.MustCompile(tc.pattern)
		budget := newResponseBufferBudget(0)
		got, reserved, failure := newErrorBodyRedactor(pattern, []byte(tc.replacement)).redact([]byte(tc.body), 1<<20, budget)
		want := pattern.ReplaceAll([]byte(tc.body), []byte(tc.replacement))
		if failure != 0 || !bytes.Equal(got, want) || reserved != int64(len(want)) || cap(got) < len(want) || budget.used != reserved {
			t.Errorf("%q: got %q reserved %d used %d failure %d, want %q", tc.pattern, got, reserved, budget.used, failure, want)
		}
	}
}

func TestRedactErrorBody_DiscardedAttemptInvalidatesCache(t *testing.T) {
	t.Parallel()
	calls := 0
	h := chain(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Cache-Control", "max-age=60")
		if calls%2 == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Header().Del("Cache-Control")
			return
		}
		_, _ = io.WriteString(w, "body")
	}), Cache("1h"), Retry(2, OnStatus(http.StatusServiceUnavailable)), addressRedaction())
	for range 2 {
		if got := runRequest(t, h, httptest.NewRequest(http.MethodGet, "/", http.NoBody)); got.Code != http.StatusOK || got.Body.String() != "body" {
			t.Fatalf("got %d %q", got.Code, got.Body)
		}
	}
	if calls != 4 {
		t.Fatalf("unsafe discarded attempt allowed retention: calls=%d", calls)
	}
}

func TestRedactErrorBody_ImplicitSuccessAndRepeatedStatus(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		produce func(http.ResponseWriter)
		status  int
		body    string
	}{
		"flush first": {func(w http.ResponseWriter) {
			_ = http.NewResponseController(w).Flush()
			_, _ = io.WriteString(w, rateLimitError)
		}, http.StatusOK, rateLimitError},
		"read from": {func(w http.ResponseWriter) {
			_, _ = w.(io.ReaderFrom).ReadFrom(strings.NewReader(rateLimitError))
		}, http.StatusOK, rateLimitError},
		"error read from": {func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusForbidden)
			_ = http.NewResponseController(w).Flush()
			w.WriteHeader(http.StatusOK)
			_, _ = w.(io.ReaderFrom).ReadFrom(strings.NewReader("missing"))
		}, http.StatusForbidden, "missing"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := redactErrorBodyHandler(mustResolveMW(t, addressRedaction()), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				tc.produce(w)
			}))
			rec := runRequest(t, h, httptest.NewRequest(http.MethodGet, "/", http.NoBody))
			if rec.Code != tc.status || rec.Body.String() != tc.body {
				t.Fatalf("got %d %q", rec.Code, rec.Body)
			}
		})
	}
}

func TestRedactErrorBody_ApplicationPanicPropagates(t *testing.T) {
	t.Parallel()
	h := redactErrorBodyHandler(mustResolveMW(t, addressRedaction()), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("application failure")
	}))
	defer func() {
		if value := recover(); value != "application failure" {
			t.Errorf("got panic %v", value)
		}
	}()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", http.NoBody))
}

func TestRedactErrorBody_UpgradeKeepsConnection(t *testing.T) {
	t.Parallel()
	front := redactionServer(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, stream, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = stream.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		_ = stream.Flush()
		_, _ = io.CopyN(conn, stream, int64(len(rateLimitError)))
	}, addressRedaction())
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, front.URL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "echo")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	stream, ok := res.Body.(io.ReadWriter)
	if res.StatusCode != http.StatusSwitchingProtocols || !ok {
		t.Fatalf("got %d, writable %t", res.StatusCode, ok)
	}
	if _, err := io.WriteString(stream, rateLimitError); err != nil {
		t.Fatal(err)
	}
	echoed := make([]byte, len(rateLimitError))
	if _, err := io.ReadFull(stream, echoed); err != nil || string(echoed) != rateLimitError {
		t.Fatalf("got %q, %v", echoed, err)
	}
}

func TestRedactErrorBody_HeadOmitsLengthOfWrittenBody(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{"matching": rateLimitError, "unmatched": "missing"} {
		for _, h2 := range []bool{false, true} {
			t.Run(name+"/h2="+strconv.FormatBool(h2), func(t *testing.T) {
				t.Parallel()
				front := httptest.NewUnstartedServer(redactErrorBodyHandler(mustResolveMW(t, addressRedaction()), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("ETag", `"original"`)
					http.Error(w, body, http.StatusForbidden)
				})))
				front.EnableHTTP2 = h2
				front.StartTLS()
				t.Cleanup(front.Close)
				res, err := front.Client().Head(front.URL)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				if res.StatusCode != http.StatusForbidden || res.ContentLength != -1 {
					t.Fatalf("got %d length %d", res.StatusCode, res.ContentLength)
				}
				assertNoHeader(t, res.Header, "Content-Length")
				assertNoHeader(t, res.Header, "ETag")
			})
		}
	}
}

func TestRedactErrorBody_HeadInsideETagMatchesRedactedGet(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		body   string
		length int64
	}{
		"matching":  {rateLimitError, int64(len(strings.Replace(rateLimitError, "203.0.113.7", "this proxy", 1)))},
		"unmatched": {"missing", int64(len("missing"))},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			front := httptest.NewServer(chain(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Date", "Tue, 22 Dec 2026 12:00:00 GMT")
				w.Header().Set("ETag", `"original"`)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, tc.body)
			}), ETag(), addressRedaction()))
			t.Cleanup(front.Close)
			get, _ := fetchRedacted(t, http.MethodGet, front.URL)
			head, _ := fetchRedacted(t, http.MethodHead, front.URL)
			if get.ContentLength != tc.length || head.StatusCode != get.StatusCode || !maps.EqualFunc(head.Header, get.Header, slices.Equal) {
				t.Fatalf("HEAD %d %v, GET %d %v", head.StatusCode, head.Header, get.StatusCode, get.Header)
			}
		})
	}
}
