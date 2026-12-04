package llm

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// serve answers the i-th request with statuses[i] (the last one repeats) and records the
// waits between attempts instead of sleeping through them.
func serve(t *testing.T, retries int, body string, statuses ...int) (c *httpClient, url string, calls *int, waits *[]time.Duration) {
	calls, waits = new(int), new([]time.Duration)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status := statuses[min(*calls, len(statuses)-1)]
		*calls++
		if got, _ := io.ReadAll(r.Body); string(got) != `{"q":1}` {
			t.Errorf("attempt %d body = %q", *calls, got)
		}
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "45")
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	c = newHTTPClient(Options{MaxRetries: retries}, time.Second)
	c.sleep = func(_ context.Context, d time.Duration) error { *waits = append(*waits, d); return nil }
	return c, srv.URL, calls, waits
}

func post(c *httpClient, url string) error {
	var out map[string]any
	return c.postJSON(context.Background(), url, nil, map[string]int{"q": 1}, &out)
}

func TestRetriesTransientFailures(t *testing.T) {
	c, url, calls, waits := serve(t, 4, `{}`, 429, 503, 200)
	if err := post(c, url); err != nil {
		t.Fatal(err)
	}
	if *calls != 3 || (*waits)[0] != 45*time.Second || (*waits)[1] > 2*time.Second {
		t.Errorf("calls = %d, waits = %v", *calls, *waits)
	}
}

func TestGivesUp(t *testing.T) {
	for _, tc := range []struct {
		name, body   string
		status, want int
	}{
		{"retries exhausted", `{}`, 500, 3},
		{"client error", `{"error":"bad key"}`, 401, 1},
		{"quota exhausted", `{"error":{"code":"insufficient_quota"}}`, 429, 1},
		{"undecodable success", `not json`, 200, 1},
	} {
		c, url, calls, _ := serve(t, 2, tc.body, tc.status)
		err := post(c, url)
		if err == nil || *calls != tc.want {
			t.Errorf("%s: calls = %d, err = %v", tc.name, *calls, err)
		}
		if tc.status != 200 && !strings.Contains(err.Error(), http.StatusText(tc.status)) {
			t.Errorf("%s: error lacks the status: %v", tc.name, err)
		}
	}
}

func TestTimeoutIsRetried(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	c := newHTTPClient(Options{Timeout: 20 * time.Millisecond, MaxRetries: 1}, time.Minute)
	c.sleep = func(context.Context, time.Duration) error { return nil }
	if err := post(c, srv.URL); err == nil || !strings.Contains(err.Error(), "after 2 attempts") {
		t.Errorf("err = %v", err)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for value, want := range map[string]time.Duration{
		"": 0, "7": 7 * time.Second, "-1": 0, "soon": 0,
		now.Add(time.Minute).Format(http.TimeFormat): time.Minute,
	} {
		if got := parseRetryAfter(value, now); got != want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestReplyWithoutVerdictIsAnError(t *testing.T) {
	for _, raw := range []string{`{}`, `{"reasoning":"unsure"}`, `nonsense`} {
		if _, err := parseAssessment(raw); err == nil {
			t.Errorf("parseAssessment(%q) succeeded", raw)
		}
	}
	a, err := parseAssessment("```json\n{\"is_true_positive\": false, \"confidence_score\": 0.8}\n```")
	if err != nil || a.IsTruePositive || a.ConfidenceScore != 0.8 {
		t.Errorf("a = %+v, err = %v", a, err)
	}
}
