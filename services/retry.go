package services

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/time/rate"
)

const (
	defaultInitialBackoff = 200 * time.Millisecond
	defaultMaxBackoff     = 10 * time.Second
	maxRequestBodyBytes   = 10 * 1024 * 1024 // 10 MB
	maxBackoffShift       = 10
	jitterDivisor         = 4
)

// RetryTransport wraps an http.RoundTripper with rate limiting, timeouts, and bounded retries with backoff.
//
// GET, HEAD, OPTIONS, TRACE and PUT are retried on transient network errors
// and on 429, 502, 503 and 504. A POST, PATCH or DELETE is sent again only
// when it was not processed: the dial or the proxy connection failed, or the
// server answered 429. Any other failure of such a request (a TLS handshake
// failure with the appliance, a timeout, EOF, a reset, 502, 503, 504) is
// returned without a replay, because a replay after the appliance committed
// a create reports an error for an allocation that succeeded, or allocates a
// second object, and a replay after it committed a delete reports a failure
// for an object that is gone.
type RetryTransport struct {
	Base           http.RoundTripper
	MaxRetries     int
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
	Limiter        *rate.Limiter
}

func isRetryableStatusCode(code int) bool {
	switch code {
	case http.StatusTooManyRequests,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

// replayableAfterSend reports whether a request may be sent again after it
// may have reached the appliance. GET, HEAD, OPTIONS, TRACE and PUT can: a
// second send leaves the same state and the same answer. DELETE is idempotent
// by RFC 9110 section 9.2.2 but is left out: when the first send committed and
// only the response was lost, the second send fails because the object is
// gone, and the caller sees a failure for a delete that succeeded.
func replayableAfterSend(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace,
		http.MethodPut:
		return true
	default:
		return false
	}
}

// requestNeverSent reports whether err shows the request did not reach the
// server: the dial or the proxy connection failed. net/http wraps a failed
// connection to a proxy in an outer OpError with Op "proxyconnect"
// (net/http/transport.go:1874 in go1.27.5).
func requestNeverSent(err error) bool {
	if opErr, ok := errors.AsType[*net.OpError](err); ok && (opErr.Op == "dial" || opErr.Op == "proxyconnect") {
		return true
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

// mayRetryError reports whether a request that failed with err may be sent
// again.
func mayRetryError(method string, err error) bool {
	if !isRetryableNetworkError(err) {
		return false
	}
	return replayableAfterSend(method) || requestNeverSent(err)
}

// mayRetryStatus reports whether a request answered with code may be sent
// again. A 429 means the server refused the request without processing it,
// so it is safe to replay for any method.
func mayRetryStatus(method string, code int) bool {
	if !isRetryableStatusCode(code) {
		return false
	}
	return replayableAfterSend(method) || code == http.StatusTooManyRequests
}

func isRetryableNetworkError(err error) bool {
	if err == nil {
		return false
	}
	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return true
	}
	if errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EPIPE) {
		return true
	}
	errStr := strings.ToLower(err.Error())
	return strings.Contains(errStr, "connection reset") ||
		strings.Contains(errStr, "connection refused") ||
		strings.Contains(errStr, "broken pipe") ||
		strings.Contains(errStr, "temporary failure")
}

func parseRetryAfter(header string) time.Duration {
	if header == "" {
		return 0
	}
	if secs, err := strconv.Atoi(header); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(header); err == nil {
		d := time.Until(t)
		if d > 0 {
			return d
		}
	}
	return 0
}

func calculateBackoff(attempt int, resp *http.Response, initialBackoff, maxBackoff time.Duration) time.Duration {
	var backoff time.Duration
	if resp != nil && (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) {
		backoff = parseRetryAfter(resp.Header.Get("Retry-After"))
	}
	if backoff <= 0 {
		shift := max(0, min(attempt-1, maxBackoffShift))
		multiplier := 1 << shift
		backoff = initialBackoff * time.Duration(multiplier)
		backoff = min(backoff, maxBackoff)
		jitterBound := max(1, int64(backoff/jitterDivisor))
		jitter := time.Duration(rand.Int64N(jitterBound))
		backoff += jitter
	}
	return min(backoff, maxBackoff)
}

func (t *RetryTransport) readBody(req *http.Request) ([]byte, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(req.Body, maxRequestBodyBytes+1))
	_ = req.Body.Close()
	if err != nil {
		return nil, err
	}
	if n > maxRequestBodyBytes {
		return nil, fmt.Errorf("request body exceeds maximum allowed size of %d bytes", maxRequestBodyBytes)
	}
	return buf.Bytes(), nil
}

func cloneRequest(req *http.Request, bodyBytes []byte) *http.Request {
	reqAttempt := req.Clone(req.Context())
	if bodyBytes != nil {
		reqAttempt.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		reqAttempt.ContentLength = int64(len(bodyBytes))
		reqAttempt.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bodyBytes)), nil
		}
	}
	return reqAttempt
}

func waitRetry(ctx context.Context, attempt int, resp *http.Response, initialBackoff, maxBackoff time.Duration) error {
	if attempt == 0 {
		return nil
	}
	backoff := calculateBackoff(attempt, resp, initialBackoff, maxBackoff)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	timer := time.NewTimer(backoff)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type retryOptions struct {
	base           http.RoundTripper
	initialBackoff time.Duration
	maxBackoff     time.Duration
	maxAttempts    int
}

func (t *RetryTransport) resolveOptions() retryOptions {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	initialBackoff := t.InitialBackoff
	if initialBackoff <= 0 {
		initialBackoff = defaultInitialBackoff
	}
	maxBackoff := t.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultMaxBackoff
	}
	return retryOptions{
		base:           base,
		initialBackoff: initialBackoff,
		maxBackoff:     maxBackoff,
		maxAttempts:    max(1, t.MaxRetries+1),
	}
}

// RoundTrip executes a single HTTP transaction with rate limiting and retry handling.
func (t *RetryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	opts := t.resolveOptions()
	bodyBytes, err := t.readBody(req)
	if err != nil {
		return nil, err
	}

	var lastErr error
	var resp *http.Response

	for attempt := range opts.maxAttempts {
		if err := waitRetry(req.Context(), attempt, resp, opts.initialBackoff, opts.maxBackoff); err != nil {
			return nil, err
		}

		if t.Limiter != nil {
			if err := t.Limiter.Wait(req.Context()); err != nil {
				return nil, err
			}
		}

		resp, lastErr = opts.base.RoundTrip(cloneRequest(req, bodyBytes))
		if lastErr != nil {
			if !mayRetryError(req.Method, lastErr) || attempt == opts.maxAttempts-1 {
				return nil, lastErr
			}
			continue
		}

		if !mayRetryStatus(req.Method, resp.StatusCode) || attempt == opts.maxAttempts-1 {
			return resp, nil
		}
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return resp, nil
}
