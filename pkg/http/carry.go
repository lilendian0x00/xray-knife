package http

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The carry check downloads a real payload through the tunnel. A header-only
// probe (generate_204, a trace) passes exits whose flows freeze after a few
// kilobytes: DNS and tiny requests work, yet no page loads. Moving a payload
// of a set size within a set time tells the two apart.

const (
	DefaultCarryKB      = 256  // payload in KB (1000 B), like SpeedtestKbAmount
	DefaultCarryTimeout = 5000 // ms, per URL, dial included
)

// DefaultCarryURLs are tried in order. {n} becomes the payload size in bytes;
// a URL without it is read with "Range: bytes=0-(n-1)".
var DefaultCarryURLs = []string{
	"https://speed.cloudflare.com/__down?bytes={n}",
	"https://fsn1-speed.hetzner.com/100MB.bin",
}

// CarryResult is the outcome of a carry check.
type CarryResult struct {
	Bytes   int64         // bytes that arrived within the budget
	Want    int64         // bytes asked for
	Elapsed time.Duration // request sent → last byte, or → budget's end
	URL     string        // the attempt reported
	Err     string        // why each URL fell short, "; "-joined; "" when it carried
}

// Carried reports whether the whole payload arrived.
func (c CarryResult) Carried() bool { return c.Want > 0 && c.Bytes >= c.Want }

// CheckCarry downloads want bytes through client from the first URL that
// delivers them, each URL getting its own budget for dial, TLS and body. When
// none carries, it reports the attempt that moved the most bytes, with every
// URL's reason. The client should have no Timeout of its own.
func CheckCarry(ctx context.Context, client *http.Client, urls []string, want int64, budget time.Duration) CarryResult {
	if len(urls) == 0 {
		return CarryResult{Want: want, Err: "no carry URLs"}
	}
	var best CarryResult
	reasons := make([]string, 0, len(urls))
	for i, raw := range urls {
		res := carryOnce(ctx, client, raw, want, budget)
		if res.Carried() || ctx.Err() != nil {
			return res
		}
		reasons = append(reasons, endpointLabel(res.URL)+": "+res.Err)
		if i == 0 || res.Bytes > best.Bytes {
			best = res
		}
	}
	best.Err = strings.Join(reasons, "; ")
	return best
}

// carryOnce is one carry attempt against one URL.
func carryOnce(ctx context.Context, client *http.Client, rawURL string, want int64, budget time.Duration) CarryResult {
	target := carryTarget(rawURL, want)
	res := CarryResult{Want: want, URL: target}

	// The budget covers dial and TLS too: a frozen exit can stall at any step.
	reqCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	if !strings.Contains(rawURL, "{n}") {
		req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", want-1))
	}
	// Go's transport otherwise asks for gzip and inflates silently, so a
	// compressible payload could pass while barely moving bytes on the wire.
	req.Header.Set("Accept-Encoding", "identity")
	// fsn1-speed.hetzner.com closes the connection when the User-Agent is Go's
	// default, "Mozilla/5.0" or missing.
	req.Header.Set("User-Agent", "xray-knife")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		res.Elapsed = time.Since(start)
		res.Err = carryShortfall(reqCtx, ctx, 0, err)
		return res
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		res.Elapsed = time.Since(start)
		res.Err = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}

	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, want))
	res.Elapsed = time.Since(start)
	res.Bytes = n
	if n < want {
		res.Err = carryShortfall(reqCtx, ctx, n, err)
	}
	return res
}

// carryShortfall says why an attempt stopped n bytes into the payload.
func carryShortfall(reqCtx, parent context.Context, n int64, err error) string {
	expired := budgetExpired(reqCtx, parent)
	switch {
	case parent.Err() != nil:
		return "canceled"
	case expired && n > 0:
		return "stalled at " + formatCarryBytes(n)
	case expired, n == 0 && err == nil:
		return "nothing arrived"
	case err == nil:
		return "body ended at " + formatCarryBytes(n)
	case n == 0:
		// Failed before a response: the error itself says the most.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err.Error()
	}
	return classifyError(err) + " at " + formatCarryBytes(n)
}

// carryTarget substitutes the payload size into a carry URL.
func carryTarget(rawURL string, want int64) string {
	return strings.ReplaceAll(rawURL, "{n}", strconv.FormatInt(want, 10))
}

// checkCarryURL accepts an http(s) URL with a host once {n} is substituted.
func checkCarryURL(rawURL string) error {
	u, err := url.Parse(carryTarget(strings.TrimSpace(rawURL), 1))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid carry URL %q: want http(s)://host/...", rawURL)
	}
	return nil
}

// formatCarryBytes renders a byte count in KB of 1000 bytes, rounded down so a
// short transfer never reads as the full payload.
func formatCarryBytes(n int64) string {
	if n < 1000 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%d KB", n/1000)
}
