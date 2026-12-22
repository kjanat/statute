package statute

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"statute.kjanat.dev/resolved"
)

type redactErrorBodyMW struct{ pattern, replacement string }

func (*redactErrorBodyMW) statuteMiddleware() {}

// RedactErrorBody replaces every match of an RE2 pattern in 4xx and 5xx
// response bodies. The replacement expands "$1" and "${name}" to captures.
// Other responses stream unchanged.
//
//	statute.RedactErrorBody(`(rate limit exceeded for )[0-9a-f.:]+`, "${1}this proxy")
//
// Inner handlers receive no Accept-Encoding. An error body that still arrives
// encoded or exceeds 8 MiB becomes an empty 502.
func RedactErrorBody(pattern, replacement string) *redactErrorBodyMW {
	return &redactErrorBodyMW{pattern: pattern, replacement: replacement}
}

func (m *redactErrorBodyMW) resolve() (resolved.Middleware, error) {
	pattern, err := regexp.Compile(m.pattern)
	if err != nil {
		return resolved.Middleware{}, fmt.Errorf("redact_error_body: %w", err)
	}
	if pattern.MatchString("") {
		return resolved.Middleware{}, errors.New("redact_error_body: pattern must not match empty text")
	}
	return resolved.Middleware{
		Type:                      resolved.MWRedactErrorBody,
		ErrorBodyPattern:          pattern.String(),
		ErrorBodyReplacement:      m.replacement,
		MaxResponseBodyBytes:      defaultMaxResponseBodyBytes,
		ResponseBufferBudgetBytes: defaultResponseBufferBudgetBytes,
	}, nil
}

func redactErrorBodyHandler(m resolved.Middleware, next http.Handler) http.Handler {
	pattern := regexp.MustCompile(m.ErrorBodyPattern)
	replacement := []byte(m.ErrorBodyReplacement)
	budget := newResponseBufferBudget(m.ResponseBufferBudgetBytes)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner := r.WithContext(r.Context())
		inner.Header = r.Header.Clone()
		deleteHeaderFold(inner.Header, "Accept-Encoding")
		capture := &errorBodyWriter{ResponseWriter: w, body: newLimitedResponseBuffer(m.MaxResponseBodyBytes)}
		capture.body.budget = budget
		defer capture.body.release()
		serveUntilBufferLimit(next, capture, inner)
		if !capture.capturing {
			return
		}
		if capture.body.overLimit {
			refuseErrorBody(w, capture.body.failureStatus)
			return
		}
		if capture.body.body.Len() > 0 && encodedResponse(w.Header()) {
			refuseErrorBody(w, http.StatusBadGateway)
			return
		}
		capture.replayRedacted(r.Method, pattern, replacement)
	})
}

func serveUntilBufferLimit(next http.Handler, w *errorBodyWriter, r *http.Request) {
	defer func() {
		if value := recover(); value != nil {
			err, ok := value.(error)
			if !w.body.overLimit || !ok || !errors.Is(err, http.ErrAbortHandler) {
				panic(value)
			}
		}
	}()
	next.ServeHTTP(w, r)
}

func refuseErrorBody(w http.ResponseWriter, status int) {
	stripUnacceptableRepresentation(w.Header())
	writeResponseLimitFailure(w, status)
}

func encodedResponse(h http.Header) bool {
	codings, _ := cacheHeaderValues(h, "Content-Encoding")
	for _, coding := range codings {
		if coding = strings.TrimSpace(coding); coding != "" && !strings.EqualFold(coding, "identity") {
			return true
		}
	}
	return false
}

// errorBodyWriter holds back an error response and passes any other through.
type errorBodyWriter struct {
	http.ResponseWriter
	body        *responseBuffer
	wroteHeader bool
	capturing   bool
}

func (w *errorBodyWriter) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	if status >= http.StatusBadRequest {
		w.wroteHeader, w.capturing = true, true
		w.body.WriteHeader(status)
		return
	}
	w.wroteHeader = status >= http.StatusOK || status == http.StatusSwitchingProtocols
	w.ResponseWriter.WriteHeader(status)
}

func (w *errorBodyWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.capturing {
		return w.body.Write(p)
	}
	return w.ResponseWriter.Write(p)
}

func (w *errorBodyWriter) ReadFrom(src io.Reader) (int64, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.capturing {
		return io.Copy(w.body, src)
	}
	return io.Copy(w.ResponseWriter, src)
}

func (w *errorBodyWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if !w.capturing {
		_ = http.NewResponseController(w.ResponseWriter).Flush()
	}
}

func (w *errorBodyWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *errorBodyWriter) replayRedacted(method string, pattern *regexp.Regexp, replacement []byte) {
	header := w.Header()
	original := w.body.body.Bytes()
	matched := pattern.Match(original)
	if matched || method == http.MethodHead {
		stripResponseTrailers(header)
		for _, name := range []string{headerContentLength, headerETag, headerContentMD5, headerDigest, headerContentDigest, headerReprDigest} {
			deleteHeaderFold(header, name)
		}
	}
	w.body.header = header.Clone()
	if !matched {
		w.body.replay(w.ResponseWriter)
		return
	}
	redacted := pattern.ReplaceAll(original, replacement)
	header.Set(headerContentLength, strconv.Itoa(len(redacted)))
	w.ResponseWriter.WriteHeader(w.body.status)
	_, _ = w.ResponseWriter.Write(redacted)
}
