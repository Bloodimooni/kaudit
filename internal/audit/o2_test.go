package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func o2Credentials(t *testing.T) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(file, []byte(" pass word \r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KAUDIT_O2_USER", "reader")
	t.Setenv("KAUDIT_O2_PASSWORD_FILE", file)
}

func TestO2Search(t *testing.T) {
	o2Credentials(t)
	const body = `{"auditID":"a","verb":"watch","objectRef":{"resource":"pods"},"stage":"RequestReceived"}`
	const flat = `{"_timestamp":200,"body":null,"auditID":"b","stage":"ResponseComplete","level":"Metadata","requestURI":"/pods","verb":"get","user_username":"alice","user_groups":["dev"],"sourceIPs":"[\"10.0.0.1\"]","userAgent":"kubectl","objectRef_resource":"pods","objectRef_subresource":"status","objectRef_namespace":"prod","objectRef_name":"example","objectRef_uid":"uid","objectRef_apiGroup":"core","responseStatus_code":403,"annotations_authorization_k8s_io_decision":"forbid","requestReceivedTimestamp":"2026-01-01T00:00:00Z","stageTimestamp":"2026-01-01T00:00:02Z"}`
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pw, ok := r.BasicAuth()
		if !ok || user != "reader" || pw != " pass word " {
			t.Error("incorrect basic auth")
		}
		if r.Method != "POST" || r.URL.RequestURI() != "/api/platform/_search?type=logs" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		var payload struct {
			Query struct {
				SQL        string
				From, Size int
				Start      int64 `json:"start_time"`
				End        int64 `json:"end_time"`
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			return
		}
		q := payload.Query
		if q.Start != 100 || q.End != 300 || q.Size != 1000 || q.SQL != `SELECT * FROM "k8s_audit" ORDER BY _timestamp ASC` {
			t.Errorf("unexpected query %+v", q)
		}
		switch q.From {
		case 0:
			hits := make([]map[string]any, 1000)
			for i := range hits {
				hits[i] = map[string]any{"body": body, "_timestamp": 100}
			}
			json.NewEncoder(w).Encode(map[string]any{"hits": hits, "total": 1001})
		case 1000:
			fmt.Fprintf(w, `{"hits":[%s],"total":1001}`, flat)
		default:
			t.Errorf("unexpected offset %d", q.From)
			http.Error(w, "offset", 400)
		}
	}))
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	spec := strings.Replace(server.URL, "https://", "o2s://", 1) + "/platform/k8s_audit"
	opt := LoadOptions{SourceOptions: SourceOptions{O2: O2Options{CAFile: ca, From: time.UnixMicro(100), To: time.UnixMicro(300)}}}
	res, err := LoadFiles([]string{spec}, opt)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1001 || string(res.Events[0].Raw) != body {
		t.Fatalf("body or pagination mismatch (%d events)", len(res.Events))
	}
	e := res.Events[1000]
	if e.AuditID != "b" || e.Stage != "ResponseComplete" || e.User != "alice" || e.SourceIP != "10.0.0.1" || e.Verb != "get" || e.Resource != "pods/status" || e.Name != "example" || e.Namespace != "prod" || e.APIGroup != "core" || e.URI != "/pods" || e.UserAgent != "kubectl" || e.Code != 403 || e.Latency != 2*time.Second || e.Decision != "forbid" {
		t.Fatalf("flat event: %+v", e)
	}
	for _, field := range []string{`"groups":["dev"]`, `"uid":"uid"`, `"level":"Metadata"`} {
		if !bytes.Contains(e.Raw, []byte(field)) {
			t.Errorf("missing %s in %s", field, e.Raw)
		}
	}
}

func TestO2Follow(t *testing.T) {
	// End the stream with a search error after observing the second poll.
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// SQL is a string; decode only the cursor here.
		var payload struct {
			Query struct {
				Start int64 `json:"start_time"`
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			return
		}
		calls++
		switch calls {
		case 1:
			if payload.Query.Start != 1 {
				t.Errorf("initial start %d", payload.Query.Start)
			}
			fmt.Fprint(w, `{"hits":[{"auditID":"a","stage":"RequestReceived","_timestamp":25}]}`)
		case 2:
			if payload.Query.Start != 25 {
				t.Errorf("poll start %d", payload.Query.Start)
			}
			fmt.Fprint(w, `{"hits":[{"auditID":"a","stage":"RequestReceived","_timestamp":25},{"auditID":"b","stage":"RequestReceived","_timestamp":25},{"auditID":"a","stage":"ResponseComplete","_timestamp":26}]}`)
		default:
			http.Error(w, "unavailable", 503)
		}
	}))
	defer server.Close()
	s := o2Search{client: server.Client(), endpoint: server.URL}
	var buf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := s.stream(ctx, &buf, SourceOptions{Follow: true, O2: O2Options{From: time.UnixMicro(1)}}, time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("stream error: %v", err)
	}
	var res LoadResult
	if err := Read(&buf, LoadOptions{}, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 3 || res.Events[1].AuditID != "b" || res.Events[2].Stage != "ResponseComplete" {
		t.Fatalf("events: %+v", res.Events)
	}
}

func TestO2SearchError(t *testing.T) {
	o2Credentials(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "denied", 401) }))
	defer server.Close()
	spec := "o2" + strings.TrimPrefix(server.URL, "http") + "/platform/audit"
	if _, err := LoadFiles([]string{spec}, LoadOptions{}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("search error: %v", err)
	}
	if err := ValidateO2Spec("o2s://user:secret@example.com/platform/audit"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("userinfo: %v", err)
	}
}
