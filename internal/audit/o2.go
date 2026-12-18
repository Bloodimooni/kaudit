package audit

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type O2Options struct {
	CAFile   string
	From, To time.Time
}

type o2Search struct {
	client         *http.Client
	endpoint, sql  string
	user, password string
}

// Parse the URL before showing a source name in the UI or on stderr.
func parseO2(spec string) (*url.URL, string, error) {
	u, err := url.Parse(spec)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, "", fmt.Errorf("want o2s://HOST/ORG/STREAM without credentials, query, or fragment")
	}
	org, stream, ok := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
	if !ok || org == "" || org == "." || org == ".." || stream == "" || strings.Contains(stream, "/") {
		return nil, "", fmt.Errorf("expected an OpenObserve organization and stream")
	}
	if u.Scheme == "o2s" {
		u.Scheme = "https"
	} else {
		u.Scheme = "http"
	}
	u.Path, u.RawPath, u.RawQuery = "/api/"+org+"/_search", "", "type=logs"
	return u, stream, nil
}

func ValidateO2Spec(spec string) error {
	_, _, err := parseO2(spec)
	return err
}

func openO2(ctx context.Context, spec string, opt SourceOptions) (*Source, error) {
	u, stream, err := parseO2(spec)
	if err != nil {
		return nil, err
	}
	user, file := os.Getenv("KAUDIT_O2_USER"), os.Getenv("KAUDIT_O2_PASSWORD_FILE")
	if user == "" || file == "" {
		return nil, fmt.Errorf("set KAUDIT_O2_USER and KAUDIT_O2_PASSWORD_FILE")
	}
	pw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	password := strings.TrimSuffix(strings.TrimSuffix(string(pw), "\n"), "\r")
	if password == "" {
		return nil, fmt.Errorf("OpenObserve password file is empty")
	}
	client := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if ca := opt.O2.CAFile; ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, err
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no PEM certificates in %s", ca)
		}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}
		client.Transport = tr
	}
	search := o2Search{client: client, endpoint: u.String(), user: user, password: password,
		sql: `SELECT * FROM "` + strings.ReplaceAll(stream, `"`, `""`) + `" ORDER BY _timestamp ASC`}
	ctx, cancel := context.WithCancel(ctx)
	r, w := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		stop := context.AfterFunc(ctx, func() { r.CloseWithError(ctx.Err()) })
		defer stop()
		if client.Transport != nil {
			defer client.CloseIdleConnections()
		}
		w.CloseWithError(search.stream(ctx, w, opt, 10*time.Second))
	}()
	return &Source{Reader: r, Name: spec, cancel: cancel, wait: func() error { <-done; return nil }}, nil
}

type o2Page struct {
	Hits  []map[string]json.RawMessage `json:"hits"`
	Total int                          `json:"total"`
}

const pageSize = 1000

func (s *o2Search) page(ctx context.Context, start, end int64, offset int) (o2Page, error) {
	query := map[string]any{"sql": s.sql, "start_time": start, "end_time": end, "from": offset, "size": pageSize}
	body, err := json.Marshal(map[string]any{"query": query})
	if err != nil {
		return o2Page{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(body))
	if err != nil {
		return o2Page{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(s.user, s.password)
	resp, err := s.client.Do(req)
	if err != nil {
		return o2Page{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return o2Page{}, fmt.Errorf("OpenObserve search: %s", resp.Status)
	}
	var page o2Page
	err = json.NewDecoder(resp.Body).Decode(&page)
	if err == nil && page.Hits == nil {
		err = fmt.Errorf("OpenObserve search response missing hits array")
	}
	return page, err
}

func (s *o2Search) stream(ctx context.Context, w io.Writer, opt SourceOptions, poll time.Duration) error {
	end := opt.O2.To
	if end.IsZero() {
		end = time.Now()
	}
	start := opt.O2.From
	if start.IsZero() {
		start = end.Add(-time.Hour)
	}
	cursor := start.UnixMicro()
	seen := make(map[[2]string]bool)
	for {
		// Freeze both bounds while paging. Revisit the final microsecond on
		// the next poll so a later arrival at the same timestamp is included.
		lower := cursor
		for offset := 0; ; {
			page, err := s.page(ctx, lower, end.UnixMicro(), offset)
			if err != nil {
				return err
			}
			for _, hit := range page.Hits {
				line := o2Line(hit)
				if opt.Follow {
					var ts int64
					if err := json.Unmarshal(hit["_timestamp"], &ts); err != nil {
						return fmt.Errorf("OpenObserve _timestamp: %w", err)
					}
					cursor = max(cursor, ts)
					var key struct{ AuditID, Stage string }
					if json.Unmarshal(line, &key) == nil && key.AuditID != "" {
						id := [2]string{key.AuditID, key.Stage}
						if seen[id] {
							continue
						}
						seen[id] = true
					}
				}
				if _, err := w.Write(append(line, '\n')); err != nil {
					return err
				}
			}
			offset += len(page.Hits)
			if len(page.Hits) == 0 || (len(page.Hits) < pageSize && offset >= page.Total) {
				break
			}
		}
		if !opt.Follow {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case end = <-time.After(poll):
		}
	}
}
