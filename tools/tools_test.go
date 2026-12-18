package tools

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tphakala/ruori/fence"
)

// TestErrorResults pins the contract the fence middleware depends on: the
// server's own refusals are recorded as a fence.Refuse error so they reach the
// client unfenced.
func TestErrorResults(t *testing.T) {
	tests := []struct {
		name string
		res  *mcp.CallToolResult
		want string
	}{
		{"errorResult", errorResult("something failed: %v", errors.New("boom")), "something failed: boom"},
		{"validationErrorResult", validationErrorResult(errors.New("bad input")), "invalid parameter: bad input"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !tt.res.IsError {
				t.Error("expected IsError to be true")
			}
			if got := resultText(tt.res); got != tt.want {
				t.Errorf("text = %q, want %q", got, tt.want)
			}
			if _, ok := errors.AsType[*fence.RefusalError](tt.res.GetError()); !ok {
				t.Errorf("recorded error is %T, want a fence refusal so the middleware leaves the text unfenced", tt.res.GetError())
			}
		})
	}
}

func TestAPIErrorDetailsStruct(t *testing.T) {
	client, _ := newFakeAppliance(t, http.StatusNotFound, `{"errno":"6001","errmsg":"IP subnet not found"}`)
	authCtx := client.AuthContext(t.Context())
	_, httpResp, apiErr := client.IpamAPI.IpamNetworkInfo(authCtx).NetworkId(999).Execute()
	closeBody(httpResp)

	details := apiErrorDetails(apiErr, httpResp)
	if details.Status != http.StatusNotFound {
		t.Errorf("expected status 404, got %d", details.Status)
	}
	if details.Errno != "6001" {
		t.Errorf("expected errno 6001, got %q", details.Errno)
	}
	if details.Errmsg != "IP subnet not found" {
		t.Errorf("expected errmsg 'IP subnet not found', got %q", details.Errmsg)
	}
	// Pin the exact 404 remediation hint so the unit test is self-contained
	// rather than relying on another test to verify the hint text indirectly.
	const want404Hint = "(verify target space, zone, or resource exists)"
	if details.Hint != want404Hint {
		t.Errorf("expected 404 remediation hint %q, got %q", want404Hint, details.Hint)
	}
	if !strings.Contains(details.Message, "errno 6001") || !strings.Contains(details.Message, "status 404") {
		t.Errorf("expected human message to carry status and errno, got %q", details.Message)
	}

	// A generic error with only an HTTP response still carries status and hint.
	generic := apiErrorDetails(errors.New("unauthorized"), &http.Response{StatusCode: http.StatusUnauthorized})
	if !strings.Contains(generic.Message, "status 401") || !strings.Contains(generic.Message, "check API token") {
		t.Errorf("expected status and hint in error message, got %q", generic.Message)
	}

	// Nil error must yield the zero value.
	if empty := apiErrorDetails(nil, nil); empty != (APIError{}) {
		t.Errorf("expected zero APIError for nil error, got %+v", empty)
	}
}

func TestListOutputPaginationSignal(t *testing.T) {
	type testItem struct {
		Name string `json:"name"`
	}

	// A full page (returned count == requested limit) signals possibly-more with
	// a next offset.
	fullPage := func(ctx context.Context, where string, limit, offset int32) ([]testItem, *http.Response, error) {
		items := make([]testItem, limit)
		return items, &http.Response{StatusCode: http.StatusOK}, nil
	}
	res, _, err := commonListHandler(t.Context(), ListOptions{Limit: 3, Offset: 6}, slog.Default(), "test_tool", fullPage)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := decodeFenced[ListOutput[testItem]](t, res)
	if !out.HasMore {
		t.Error("expected HasMore=true when the page filled the limit")
	}
	if out.NextOffset != 9 {
		t.Errorf("expected NextOffset=9 (offset 6 + 3 items), got %d", out.NextOffset)
	}

	// A short page (fewer than the limit) is the last page.
	shortPage := func(ctx context.Context, where string, limit, offset int32) ([]testItem, *http.Response, error) {
		return []testItem{{Name: "only"}}, &http.Response{StatusCode: http.StatusOK}, nil
	}
	res2, _, err := commonListHandler(t.Context(), ListOptions{Limit: 3, Offset: 6}, slog.Default(), "test_tool", shortPage)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out2 := decodeFenced[ListOutput[testItem]](t, res2)
	if out2.HasMore {
		t.Error("expected HasMore=false for a short final page")
	}
	if out2.NextOffset != 0 {
		t.Errorf("expected NextOffset=0 when there is no next page, got %d", out2.NextOffset)
	}

	// If the appliance ignores the limit and returns MORE than requested, the
	// >= heuristic must still report has_more so records are not silently hidden.
	overLimit := func(ctx context.Context, where string, limit, offset int32) ([]testItem, *http.Response, error) {
		return make([]testItem, limit+2), &http.Response{StatusCode: http.StatusOK}, nil
	}
	res3, _, err := commonListHandler(t.Context(), ListOptions{Limit: 2, Offset: 0}, slog.Default(), "test_tool", overLimit)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out3 := decodeFenced[ListOutput[testItem]](t, res3)
	if !out3.HasMore {
		t.Error("expected HasMore=true when the appliance returned more than the limit")
	}

	// An offset near the int32 ceiling must not wrap NextOffset negative: the
	// guard leaves it unset (0) even though has_more is true.
	res4, _, err := commonListHandler(t.Context(), ListOptions{Limit: 3, Offset: math.MaxInt32 - 1}, slog.Default(), "test_tool", fullPage)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out4 := decodeFenced[ListOutput[testItem]](t, res4)
	if !out4.HasMore {
		t.Error("expected HasMore=true for a full page at a large offset")
	}
	if out4.NextOffset != 0 {
		t.Errorf("expected NextOffset=0 (overflow guard leaves it unset), got %d", out4.NextOffset)
	}
}

func TestApiErrorResultIsFenced(t *testing.T) {
	res := apiErrorResult(errors.New("boom"), &http.Response{StatusCode: http.StatusInternalServerError})
	if !res.IsError {
		t.Error("expected IsError to be true")
	}
	if len(res.Content) != 1 {
		t.Fatalf("expected 1 content item, got %d", len(res.Content))
	}
	// The fenced body must be the structured APIError JSON, parseable by a client.
	apiErr := decodeFenced[APIError](t, res)
	if apiErr.Status != http.StatusInternalServerError {
		t.Errorf("expected structured Status=500, got %d", apiErr.Status)
	}
}

func TestCommonListHandler(t *testing.T) {
	type testItem struct {
		Name string `json:"name"`
	}

	// Test success case
	mockExecuteSuccess := func(ctx context.Context, where string, limit, offset int32) ([]testItem, *http.Response, error) {
		if limit != 10 {
			t.Errorf("expected limit 10, got %d", limit)
		}
		if offset != 5 {
			t.Errorf("expected offset 5, got %d", offset)
		}
		if where != "name='test'" {
			t.Errorf("expected where name='test', got %q", where)
		}
		return []testItem{{Name: "ok"}}, &http.Response{StatusCode: http.StatusOK}, nil
	}

	res, _, err := commonListHandler(t.Context(), ListOptions{Where: "name='test'", Limit: 10, Offset: 5}, slog.Default(), "test_tool", mockExecuteSuccess)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if res.IsError {
		t.Errorf("expected IsError to be false")
	}
	out := decodeFenced[ListOutput[testItem]](t, res)
	if out.Count != 1 || len(out.Data) != 1 || out.Data[0].Name != "ok" {
		t.Errorf("unexpected out: %+v", out)
	}

	// Test default limit
	mockExecuteDefaultLimit := func(ctx context.Context, where string, limit, offset int32) ([]testItem, *http.Response, error) {
		if limit != 50 {
			t.Errorf("expected default limit 50, got %d", limit)
		}
		return nil, &http.Response{StatusCode: http.StatusOK}, nil
	}

	resDef, _, _ := commonListHandler(t.Context(), ListOptions{Limit: 0}, slog.Default(), "test_tool", mockExecuteDefaultLimit)
	outDef := decodeFenced[ListOutput[testItem]](t, resDef)
	if outDef.Limit != 50 {
		t.Errorf("expected default limit 50 in output, got %d", outDef.Limit)
	}
	if !strings.Contains(resultText(resDef), `"data":[]`) {
		t.Errorf("expected an empty data array for a nil result, got %s", resultText(resDef))
	}

	// Test error case
	mockExecuteError := func(ctx context.Context, where string, limit, offset int32) ([]testItem, *http.Response, error) {
		return nil, &http.Response{StatusCode: http.StatusInternalServerError}, errors.New("API failure")
	}

	resErr, _, err := commonListHandler(t.Context(), ListOptions{}, slog.Default(), "test_tool", mockExecuteError)
	if err != nil {
		t.Fatalf("expected error to be handled and returned in CallToolResult, but got actual error: %v", err)
	}
	if !resErr.IsError {
		t.Errorf("expected IsError to be true on API failure")
	}
}

func TestCombineWhereClause(t *testing.T) {
	tests := []struct {
		fixed    string
		user     string
		expected string
	}{
		{"", "", ""},
		{"space='corp'", "", "space='corp'"},
		{"", "name='server1'", "name='server1'"},
		{"space='corp'", "name='server1'", "(space='corp') AND (name='server1')"},
	}

	for _, tt := range tests {
		got := CombineWhereClause(tt.fixed, tt.user)
		if got != tt.expected {
			t.Errorf("CombineWhereClause(%q, %q) = %q, want %q", tt.fixed, tt.user, got, tt.expected)
		}
	}
}
