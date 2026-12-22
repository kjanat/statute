package statute

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"statute.kjanat.dev/resolved"
)

const maxErrorBodyMatches = 4096

type redactErrorBodyMW struct{ pattern, replacement string }

func (*redactErrorBodyMW) statuteMiddleware() {}

// RedactErrorBody replaces every match of an RE2 pattern in 4xx and 5xx
// response bodies. The replacement expands "$1" and "${name}" to captures.
// Other responses stream unchanged.
//
//	statute.RedactErrorBody(`(rate limit exceeded for )[0-9a-f.:]+`, "${1}this proxy")
//
// Inner handlers receive no Accept-Encoding. An error body that still arrives
// encoded, exceeds 8 MiB before or after redaction, or has more than 4096
// matches becomes an empty 502.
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
	redactor := newErrorBodyRedactor(regexp.MustCompile(m.ErrorBodyPattern), []byte(m.ErrorBodyReplacement))
	budget := newResponseBufferBudget(m.ResponseBufferBudgetBytes)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner := r.WithContext(r.Context())
		inner.Header = r.Header.Clone()
		deleteHeaderFold(inner.Header, "Accept-Encoding")
		capture := newErrorBodyWriter(w, r, m.MaxResponseBodyBytes, budget)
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
		capture.replayRedacted(r.Method, redactor)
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
	if w.capturing && w.observer != nil {
		w.observer.finish()
	}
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
	observer    *cacheCommitObserver
	wroteHeader bool
	capturing   bool
}

func newErrorBodyWriter(w http.ResponseWriter, r *http.Request, limit int64, budget *responseBufferBudget) *errorBodyWriter {
	body := newLimitedResponseBuffer(limit)
	body.budget = budget
	body.multiplexed = r.ProtoMajor >= 2
	capture := &errorBodyWriter{ResponseWriter: w, body: body}
	if observation := cacheObservationFrom(r.Context()); observation != nil {
		capture.observer = &cacheCommitObserver{ResponseWriter: w, observation: observation}
	}
	return capture
}

func (w *errorBodyWriter) WriteHeader(status int) {
	if w.wroteHeader || (status == http.StatusSwitchingProtocols && w.body.multiplexed) {
		return
	}
	if status >= http.StatusBadRequest {
		w.wroteHeader, w.capturing = true, true
		if w.observer != nil {
			w.observer.capture()
		}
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

func (w *errorBodyWriter) replayRedacted(method string, redactor *errorBodyRedactor) {
	header := w.Header()
	if method == http.MethodHead {
		// net/http derives Content-Length from body bytes written during HEAD.
		stripErrorBodyMetadata(header)
		w.ResponseWriter.WriteHeader(w.body.status)
		return
	}
	original := w.body.body.Bytes()
	if !redactor.pattern.Match(original) {
		w.body.header = header.Clone()
		w.body.replay(w.ResponseWriter)
		return
	}
	redacted, reserved, failureStatus := redactor.redact(original, w.body.maxBodyBytes, w.body.budget)
	defer w.body.budget.release(reserved)
	if failureStatus != 0 {
		refuseErrorBody(w.ResponseWriter, failureStatus)
		return
	}
	stripErrorBodyMetadata(header)
	header.Set(headerContentLength, strconv.Itoa(len(redacted)))
	w.ResponseWriter.WriteHeader(w.body.status)
	_, _ = w.ResponseWriter.Write(redacted)
}

func stripErrorBodyMetadata(header http.Header) {
	stripResponseTrailers(header)
	for _, name := range []string{headerContentLength, headerETag, headerContentMD5, headerDigest, headerContentDigest, headerReprDigest} {
		deleteHeaderFold(header, name)
	}
}

// errorBodyRedactor knows the exact expansion size of its replacement, so the
// output is measured and reserved before it is allocated. A name shared by
// several groups expands to the first one that participates in the match.
type errorBodyRedactor struct {
	pattern      *regexp.Regexp
	replacement  []byte
	literalBytes int64
	captures     []replacementCapture
}

type replacementCapture struct {
	numberedUses, namedUses int64
	previousSameName        int
}

func newErrorBodyRedactor(pattern *regexp.Regexp, replacement []byte) *errorBodyRedactor {
	unnamed := regexp.MustCompile(strings.Repeat("()", pattern.NumSubexp()))
	match := slices.Repeat([]int{-1}, 2*(pattern.NumSubexp()+1))
	expandedBytes := func(names *regexp.Regexp) int64 {
		return int64(len(names.Expand(nil, replacement, []byte("x"), match)))
	}
	r := &errorBodyRedactor{pattern: pattern, replacement: replacement, literalBytes: expandedBytes(pattern)}
	latest := make(map[string]int)
	for group, name := range pattern.SubexpNames() {
		match[2*group], match[2*group+1] = 0, 1
		numbered := expandedBytes(unnamed) - r.literalBytes
		capture := replacementCapture{numberedUses: numbered, namedUses: expandedBytes(pattern) - r.literalBytes - numbered, previousSameName: -1}
		match[2*group], match[2*group+1] = -1, -1
		if previous, ok := latest[name]; ok && name != "" {
			capture.previousSameName = previous
		}
		latest[name] = group
		r.captures = append(r.captures, capture)
	}
	return r
}

// redact returns the redacted body and the bytes that the caller must release.
// A nonzero failure status replaces the body.
func (r *errorBodyRedactor) redact(original []byte, limit int64, budget *responseBufferBudget) (redacted []byte, reserved int64, failureStatus int) {
	matchBytes := maxErrorBodyMatches * int64(64+16*len(r.captures))
	if !budget.reserve(matchBytes) {
		return nil, 0, http.StatusServiceUnavailable
	}
	defer budget.release(matchBytes)
	matches := r.pattern.FindAllSubmatchIndex(original, maxErrorBodyMatches+1)
	size := r.redactedSize(len(original), matches)
	if len(matches) > maxErrorBodyMatches || size > limit {
		return nil, 0, http.StatusBadGateway
	}
	if !budget.reserve(size) {
		return nil, 0, http.StatusServiceUnavailable
	}
	redacted = make([]byte, 0, size)
	end := 0
	for _, match := range matches {
		redacted = append(redacted, original[end:match[0]]...)
		redacted = r.pattern.Expand(redacted, r.replacement, original, match)
		end = match[1]
	}
	return append(redacted, original[end:]...), size, 0
}

func (r *errorBodyRedactor) redactedSize(originalBytes int, matches [][]int) int64 {
	size := int64(originalBytes)
	for _, match := range matches {
		size += r.literalBytes - int64(match[1]-match[0])
		for group, capture := range r.captures {
			uses := capture.numberedUses
			if !r.earlierNamesakeParticipates(group, match) {
				uses += capture.namedUses
			}
			size += uses * int64(match[2*group+1]-match[2*group])
		}
	}
	return size
}

func (r *errorBodyRedactor) earlierNamesakeParticipates(group int, match []int) bool {
	for previous := r.captures[group].previousSameName; previous >= 0; previous = r.captures[previous].previousSameName {
		if match[2*previous] >= 0 {
			return true
		}
	}
	return false
}
