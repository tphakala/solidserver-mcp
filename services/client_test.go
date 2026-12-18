package services

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/efficientip-labs/solidserver-go-client/sdsclient"
	"golang.org/x/time/rate"
)

func TestNewSolidServerClient_MissingCredentials(t *testing.T) {
	_, err := NewSolidServerClient("", "id", "secret", false)
	if err == nil {
		t.Error("expected error when host is missing")
	}

	_, err = NewSolidServerClient("host", "", "secret", false)
	if err == nil {
		t.Error("expected error when token id is missing")
	}

	_, err = NewSolidServerClient("host", "id", "", false)
	if err == nil {
		t.Error("expected error when token secret is missing")
	}
}

func TestNewSolidServerClient_Success(t *testing.T) {
	client, err := NewSolidServerClient("sds.local", "id", "secret", false)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if client == nil {
		t.Fatal("expected client to be non-nil")
	}
	if client.Host() != "sds.local" {
		t.Errorf("expected Host sds.local, got %s", client.Host())
	}
	if client.SSLVerify() {
		t.Errorf("expected SSLVerify false, got %v", client.SSLVerify())
	}
}

func TestNewSolidServerClientWithOptions(t *testing.T) {
	client, err := NewSolidServerClientWithOptions(ClientOptions{
		Host:        "sds.corp",
		TokenID:     "tok-id",
		TokenSecret: "tok-secret",
		SSLVerify:   true,
		HTTPTimeout: 10 * time.Second,
		MaxRetries:  2,
		RateLimit:   10,
	})
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if client == nil {
		t.Fatal("expected client to be non-nil")
	}
	if client.Host() != "sds.corp" {
		t.Errorf("expected Host sds.corp, got %s", client.Host())
	}
	if !client.SSLVerify() {
		t.Errorf("expected SSLVerify true, got %v", client.SSLVerify())
	}
}

func TestAuthContext(t *testing.T) {
	client, err := NewSolidServerClient("sds.local", "testid", "testsecret", false)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	ctx := client.AuthContext(t.Context())
	val := ctx.Value(sdsclient.ContextEipApiTokenAuth)

	auth, ok := val.(sdsclient.EipApiTokenAuth)
	if !ok {
		t.Fatalf("expected context to contain EipApiTokenAuth, got %T", val)
	}

	if auth.Token != "testid" {
		t.Errorf("expected Token testid, got %q", auth.Token)
	}
	if auth.Secret != "testsecret" {
		t.Errorf("expected Secret testsecret, got %q", auth.Secret)
	}
}

func TestRetryTransport_Success(t *testing.T) {
	var attempts int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	rt := &RetryTransport{
		Base:           http.DefaultTransport,
		MaxRetries:     3,
		InitialBackoff: 10 * time.Millisecond,
	}
	client := &http.Client{Transport: rt}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
	if atomic.LoadInt32(&attempts) != 1 {
		t.Errorf("expected 1 attempt, got %d", attempts)
	}
}

func TestRetryTransport_RetriesOn503ThenSucceeds(t *testing.T) {
	var attempts int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		att := atomic.AddInt32(&attempts, 1)
		if att < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("recovered"))
	}))
	defer server.Close()

	rt := &RetryTransport{
		Base:           http.DefaultTransport,
		MaxRetries:     3,
		InitialBackoff: 10 * time.Millisecond,
	}
	client := &http.Client{Transport: rt}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
	if atomic.LoadInt32(&attempts) != 3 {
		t.Errorf("expected 3 attempts, got %d", attempts)
	}
}

func TestRetryTransport_NonRetryable400(t *testing.T) {
	var attempts int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	rt := &RetryTransport{
		Base:           http.DefaultTransport,
		MaxRetries:     3,
		InitialBackoff: 10 * time.Millisecond,
	}
	client := &http.Client{Transport: rt}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
	if atomic.LoadInt32(&attempts) != 1 {
		t.Errorf("expected 1 attempt, got %d", attempts)
	}
}

func TestRetryTransport_RateLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	limiter := rate.NewLimiter(rate.Limit(50), 2)
	rt := &RetryTransport{
		Base:    http.DefaultTransport,
		Limiter: limiter,
	}
	client := &http.Client{Transport: rt}

	start := time.Now()
	for i := range 6 {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		_ = resp.Body.Close()
	}
	elapsed := time.Since(start)
	if elapsed < 50*time.Millisecond {
		t.Errorf("expected rate limiting delay for 6 requests at 50/s with burst 2, took %v", elapsed)
	}
}

func TestParseRetryAfter(t *testing.T) {
	cases := []struct {
		header   string
		expected time.Duration
	}{
		{"", 0},
		{"-1", 0},
		{"0", 0},
		{"invalid", 0},
		{"5", 5 * time.Second},
		{"Fri, 31 Dec 1999 23:59:59 GMT", 0},
	}
	for _, tc := range cases {
		if d := parseRetryAfter(tc.header); d != tc.expected {
			t.Errorf("parseRetryAfter(%q) = %v, expected %v", tc.header, d, tc.expected)
		}
	}
	futureTime := time.Now().Add(10 * time.Second).UTC().Format(http.TimeFormat)
	if d := parseRetryAfter(futureTime); d <= 0 || d > 11*time.Second {
		t.Errorf("expected ~10s for date, got %v", d)
	}
}

func TestDoctor_FailedHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	result := RunDoctor(ctx, nil, "127.0.0.1:1", true)
	if result.Healthy {
		t.Errorf("expected Healthy false for invalid host")
	}
	if len(result.Checks) == 0 {
		t.Errorf("expected at least 1 check result")
	}
	var hasFail bool
	for _, c := range result.Checks {
		if c.Status == StatusFail {
			hasFail = true
			break
		}
	}
	if !hasFail {
		t.Errorf("expected at least one check with StatusFail")
	}
}

func TestRetryTransport_RetriesOn429WithRetryAfter(t *testing.T) {
	var attempts int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		att := atomic.AddInt32(&attempts, 1)
		if att == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	rt := &RetryTransport{
		Base:           http.DefaultTransport,
		MaxRetries:     2,
		InitialBackoff: 5 * time.Millisecond,
	}
	client := &http.Client{Transport: rt}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected status 200, got %d", resp.StatusCode)
	}
	if atomic.LoadInt32(&attempts) != 2 {
		t.Errorf("expected 2 attempts, got %d", attempts)
	}
}

func TestRetryTransport_ContextCancelledDuringBackoff(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	rt := &RetryTransport{
		Base:           http.DefaultTransport,
		MaxRetries:     3,
		InitialBackoff: 5 * time.Second, // Long backoff to test cancellation
	}
	client := &http.Client{Transport: rt}

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	resp, err := client.Do(req)
	if err == nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		t.Fatal("expected error due to cancelled context, got nil")
	}
}

func TestRetryTransport_ExhaustsRetries(t *testing.T) {
	var attempts int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	rt := &RetryTransport{
		Base:           http.DefaultTransport,
		MaxRetries:     2,
		InitialBackoff: 5 * time.Millisecond,
	}
	client := &http.Client{Transport: rt}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("expected response with 503, got error: %v", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("expected status 503, got %d", resp.StatusCode)
	}
	if atomic.LoadInt32(&attempts) != 3 {
		t.Errorf("expected 3 total attempts (1 initial + 2 retries), got %d", attempts)
	}
}

// TestRetryTransport_RequestBodyReplay pins that a replayed POST carries its
// original body. A 429 is used because the appliance refused the request
// without processing it, so a POST may be replayed after it.
func TestRetryTransport_RequestBodyReplay(t *testing.T) {
	var attempts int32
	var lastReceivedBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		att := atomic.AddInt32(&attempts, 1)
		body, _ := io.ReadAll(r.Body)
		lastReceivedBody = string(body)
		if att == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	rt := &RetryTransport{
		Base:           http.DefaultTransport,
		MaxRetries:     2,
		InitialBackoff: 5 * time.Millisecond,
	}
	client := &http.Client{Transport: rt}

	payload := `{"key": "test_payload"}`
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, strings.NewReader(payload))
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected status 200, got %d", resp.StatusCode)
	}
	if atomic.LoadInt32(&attempts) != 2 {
		t.Errorf("expected 2 attempts, got %d", attempts)
	}
	if lastReceivedBody != payload {
		t.Errorf("expected replayed body %q, got %q", payload, lastReceivedBody)
	}
}

// TestSDKSignsRequestQueryString pins the one behavior that separates the
// solidserver-go-client version we depend on from the broken one. SOLIDserver's
// EIP API token auth signs the full request URL including the query string, so
// the SHA3 signature must change when query parameters change. Upstream commit
// 02483f95 ("GenerateSignature was not including parameters in the Signature")
// fixed a version that signed only scheme+host+path; that fix is what the
// v1.8.4-1..-3 tags carry, and it is why go.mod pins v1.8.4-3 rather than the
// plain v1.8.4 tag (an older October 2024 commit with the bug). In semver the
// plain v1.8.4 tag sorts newer than the v1.8.4-3 prerelease, so `go get -u` (and
// any contributor running it) will silently "upgrade" to the broken tag; the
// dependabot ignore only blocks dependabot's own PRs, not a manual bump. This
// test fails loudly in CI if that regression ever lands, because the buggy
// signature would ignore the query string and every filtered SOLIDserver
// request (WHERE=..., limit=..., offset=...) would fail authentication.
func TestSDKSignsRequestQueryString(t *testing.T) {
	auth := sdsclient.EipApiTokenAuth{Token: "token-id", Secret: "token-secret"}
	const ts = int64(1728463268)

	sign := func(rawURL string) [32]byte {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, http.NoBody)
		if err != nil {
			t.Fatalf("building request for %q: %v", rawURL, err)
		}
		return auth.GenerateSignature(req, ts)
	}

	withQuery := sign("https://sds.example.com/rest/ip_address_list?limit=10&offset=0")
	withoutQuery := sign("https://sds.example.com/rest/ip_address_list")

	if withQuery == withoutQuery {
		t.Fatal("SDK signature ignores the URL query string: this is the broken plain-v1.8.4 behavior. " +
			"Keep github.com/efficientip-labs/solidserver-go-client pinned at v1.8.4-3 (see upstream commit 02483f95); " +
			"do not `go get -u` it to v1.8.4.")
	}
}

// roundTripperFunc adapts a function to http.RoundTripper for driving
// RetryTransport with transport-level errors.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// replayCase is one row of TestRetryTransport_ReplayAfterSend. When err is
// set the base transport returns it; otherwise a test server answers status.
type replayCase struct {
	name         string
	method       string
	status       int
	err          error
	wantAttempts int32
}

func (tc replayCase) run(t *testing.T) {
	t.Helper()
	var attempts int32
	rt := &RetryTransport{MaxRetries: 2, InitialBackoff: time.Millisecond, MaxBackoff: time.Millisecond}
	url := "http://appliance.invalid/api"
	if tc.err != nil {
		rt.Base = roundTripperFunc(func(*http.Request) (*http.Response, error) {
			atomic.AddInt32(&attempts, 1)
			return nil, tc.err
		})
	} else {
		rt.Base = http.DefaultTransport
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&attempts, 1)
			w.WriteHeader(tc.status)
		}))
		t.Cleanup(srv.Close)
		url = srv.URL
	}
	req, err := http.NewRequestWithContext(t.Context(), tc.method, url, strings.NewReader(`{"k":"v"}`))
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	switch {
	case tc.err != nil && !errors.Is(err, tc.err):
		t.Errorf("error = %v, want %v", err, tc.err)
	case tc.err == nil && (err != nil || resp == nil || resp.StatusCode != tc.status):
		t.Errorf("got resp %v, err %v; want status %d", resp, err, tc.status)
	}
	if got := atomic.LoadInt32(&attempts); got != tc.wantAttempts {
		t.Errorf("attempts = %d, want %d", got, tc.wantAttempts)
	}
}

// TestRetryTransport_ReplayAfterSend pins when a request is sent again.
// A POST, PATCH or DELETE that may have reached the appliance is never
// re-sent: replaying a create after the appliance committed it would report an
// error for an allocation that succeeded, or allocate twice, and replaying a
// delete after the appliance committed it would report a failure for an object
// that is gone. Such a request whose dial or proxy connection failed, or that
// was answered 429, was not processed and keeps its retries, as do GET, HEAD,
// OPTIONS, TRACE and PUT.
func TestRetryTransport_ReplayAfterSend(t *testing.T) {
	readReset := &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
	dialRefused := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	errNotTransient := errors.New("tls: failed to verify certificate")
	dialTimeout := &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
	proxyConnectTimeout := &net.OpError{Op: "proxyconnect", Net: "tcp", Err: dialTimeout}
	readTimeout := &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}
	cases := []replayCase{
		{"POST is not re-sent after a 503", http.MethodPost, http.StatusServiceUnavailable, nil, 1},
		{"POST is not re-sent after a 502", http.MethodPost, http.StatusBadGateway, nil, 1},
		{"POST is not re-sent after a 504", http.MethodPost, http.StatusGatewayTimeout, nil, 1},
		{"POST is not re-sent after a connection reset", http.MethodPost, 0, readReset, 1},
		{"POST is not re-sent after an unexpected EOF", http.MethodPost, 0, io.ErrUnexpectedEOF, 1},
		{"POST is re-sent after a 429", http.MethodPost, http.StatusTooManyRequests, nil, 3},
		{"POST is re-sent when the dial was refused", http.MethodPost, 0, dialRefused, 3},
		{"POST is re-sent after a dial timeout", http.MethodPost, 0, dialTimeout, 3},
		{"POST is re-sent when the proxy connection failed", http.MethodPost, 0, proxyConnectTimeout, 3},
		{"POST is re-sent on a refused connection without a dial error", http.MethodPost, 0, syscall.ECONNREFUSED, 3},
		{"POST is not re-sent after a read timeout", http.MethodPost, 0, readTimeout, 1},
		{"PATCH is not re-sent after a 503", http.MethodPatch, http.StatusServiceUnavailable, nil, 1},
		{"PUT is re-sent after a 503", http.MethodPut, http.StatusServiceUnavailable, nil, 3},
		{"OPTIONS is re-sent after a 503", http.MethodOptions, http.StatusServiceUnavailable, nil, 3},
		{"OPTIONS is re-sent after a connection reset", http.MethodOptions, 0, readReset, 3},
		{"TRACE is re-sent after a 503", http.MethodTrace, http.StatusServiceUnavailable, nil, 3},
		{"TRACE is re-sent after a connection reset", http.MethodTrace, 0, readReset, 3},
		{"HEAD is re-sent after a 503", http.MethodHead, http.StatusServiceUnavailable, nil, 3},
		{"PUT is re-sent after a connection reset", http.MethodPut, 0, readReset, 3},
		{"DELETE is not re-sent after a connection reset", http.MethodDelete, 0, readReset, 1},
		{"DELETE is not re-sent after an unexpected EOF", http.MethodDelete, 0, io.ErrUnexpectedEOF, 1},
		{"DELETE is not re-sent after a read timeout", http.MethodDelete, 0, readTimeout, 1},
		{"DELETE is not re-sent after a 502", http.MethodDelete, http.StatusBadGateway, nil, 1},
		{"DELETE is not re-sent after a 503", http.MethodDelete, http.StatusServiceUnavailable, nil, 1},
		{"DELETE is not re-sent after a 504", http.MethodDelete, http.StatusGatewayTimeout, nil, 1},
		{"DELETE is re-sent after a 429", http.MethodDelete, http.StatusTooManyRequests, nil, 3},
		{"DELETE is re-sent when the dial was refused", http.MethodDelete, 0, dialRefused, 3},
		{"DELETE is re-sent when the proxy connection failed", http.MethodDelete, 0, proxyConnectTimeout, 3},
		{"GET is not re-sent after a non-transient error", http.MethodGet, 0, errNotTransient, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, tc.run)
	}
}

// TestRetryTransport_DeleteLostResponseIsNotReplayed pins the scenario of a
// delete the appliance committed before the response was lost: the base
// transport fails the first DELETE after the request was sent and would answer
// 404 (object gone) to a second one. The transport must surface the first
// failure and never send the second request.
func TestRetryTransport_DeleteLostResponseIsNotReplayed(t *testing.T) {
	lostResponses := map[string]func() (*http.Response, error){
		"connection reset": func() (*http.Response, error) {
			return nil, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
		},
		"504 from a proxy": func() (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusGatewayTimeout, Body: http.NoBody}, nil
		},
	}
	for name, first := range lostResponses {
		t.Run(name, func(t *testing.T) {
			var attempts int32
			rt := &RetryTransport{
				MaxRetries: 2, InitialBackoff: time.Millisecond, MaxBackoff: time.Millisecond,
				Base: roundTripperFunc(func(*http.Request) (*http.Response, error) {
					if atomic.AddInt32(&attempts, 1) == 1 {
						return first()
					}
					return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
				}),
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, "http://appliance.invalid/api", http.NoBody)
			if err != nil {
				t.Fatalf("NewRequestWithContext: %v", err)
			}
			resp, err := rt.RoundTrip(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if got := atomic.LoadInt32(&attempts); got != 1 {
				t.Errorf("attempts = %d, want 1 (the second answer is a 404; got resp %v, err %v)", got, resp, err)
			}
		})
	}
}
