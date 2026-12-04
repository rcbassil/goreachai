package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Options configures how providers talk to their backend. A zero Timeout or MaxConns means
// the default; a zero MaxRetries means no retries.
type Options struct {
	Timeout    time.Duration // per attempt
	MaxRetries int           // extra attempts after the first, for transient failures
	MaxConns   int           // idle connections kept per host; set it to the request concurrency
}

const (
	// DefaultTimeout bounds one attempt against a hosted API.
	DefaultTimeout = 2 * time.Minute
	// DefaultOllamaTimeout is longer: a local model may have to load before it answers.
	DefaultOllamaTimeout = 10 * time.Minute
	// DefaultMaxRetries is the CLI's default number of retries.
	DefaultMaxRetries = 4

	baseBackoff      = time.Second
	maxBackoff       = 30 * time.Second
	maxRetryAfter    = 2 * time.Minute
	maxResponseBytes = 10 << 20
	maxErrorBody     = 500
)

// httpClient posts JSON with a per-attempt timeout and retries transient failures. It is
// safe for concurrent use.
type httpClient struct {
	client     *http.Client
	maxRetries int
	sleep      func(context.Context, time.Duration) error // replaced in tests
}

func newHTTPClient(opts Options, defaultTimeout time.Duration) *httpClient {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if opts.MaxConns > transport.MaxIdleConnsPerHost {
		transport.MaxIdleConnsPerHost = opts.MaxConns
	}
	return &httpClient{
		client:     &http.Client{Timeout: timeout, Transport: transport},
		maxRetries: max(opts.MaxRetries, 0),
		sleep:      sleepContext,
	}
}

// requestError is one failed attempt.
type requestError struct {
	err        error
	retryable  bool
	retryAfter time.Duration // what the server asked for; 0 if it did not say
}

// postJSON sends payload to url and decodes a 2xx response into out. Network errors,
// timeouts, 408, 429 and 5xx responses are retried with exponential backoff, waiting at
// least as long as a Retry-After header asks.
func (c *httpClient) postJSON(ctx context.Context, url string, headers map[string]string, payload, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	for attempt := 0; ; attempt++ {
		failure := c.attempt(ctx, url, headers, body, out)
		if failure == nil {
			return nil
		}
		if !failure.retryable || attempt >= c.maxRetries || failure.retryAfter > maxRetryAfter {
			if attempt > 0 {
				return fmt.Errorf("after %d attempts: %w", attempt+1, failure.err)
			}
			return failure.err
		}
		if err := c.sleep(ctx, max(backoff(attempt), failure.retryAfter)); err != nil {
			return errors.Join(err, failure.err)
		}
	}
}

func (c *httpClient) attempt(ctx context.Context, url string, headers map[string]string, body []byte, out any) *requestError {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return &requestError{err: fmt.Errorf("failed to create request: %w", err)}
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return &requestError{err: err, retryable: ctx.Err() == nil}
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return &requestError{err: fmt.Errorf("failed to read response: %w", err), retryable: ctx.Err() == nil}
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		text := strings.TrimSpace(string(data))
		// An exhausted quota is reported as 429 but will not recover by waiting.
		quotaExhausted := strings.Contains(text, "insufficient_quota")
		if len(text) > maxErrorBody {
			text = text[:maxErrorBody] + "..."
		}
		return &requestError{
			err:        fmt.Errorf("HTTP %s: %s", resp.Status, text),
			retryable:  retryableStatus(resp.StatusCode) && !quotaExhausted,
			retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
		}
	}

	if err := json.Unmarshal(data, out); err != nil {
		return &requestError{err: fmt.Errorf("failed to decode response: %w", err)}
	}
	return nil
}

func retryableStatus(code int) bool {
	return code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= 500 && code != http.StatusNotImplemented
}

// backoff doubles from baseBackoff up to maxBackoff, with jitter so that concurrent
// requests rejected together do not all retry at the same instant.
func backoff(attempt int) time.Duration {
	d := maxBackoff
	if attempt < 5 {
		d = baseBackoff << attempt
	}
	return d/2 + rand.N(d/2+1)
}

// parseRetryAfter reads a Retry-After header: a number of seconds or an HTTP date.
func parseRetryAfter(value string, now time.Time) time.Duration {
	if secs, err := strconv.Atoi(value); err == nil {
		return time.Duration(max(secs, 0)) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		return max(at.Sub(now), 0)
	}
	return 0
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
