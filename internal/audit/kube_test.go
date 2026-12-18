package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadKube(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("KUBECONFIG", "env-config")
	t.Setenv("ARGS", filepath.Join(dir, "args"))
	script := `#!/bin/sh
printf '%s\n' "$KUBECONFIG" "$@" > "$ARGS"
echo '{"auditID":"from-kubelet"}'
`
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ spec, config, args string }{
		{"kube://cp-1", "", "get\n--raw\n/api/v1/nodes/cp-1/proxy/logs/kubernetes/audit/audit.log"},
		{"kube://cp-1/custom/a%20b.log", "my config", "--kubeconfig\nmy config\nget\n--raw\n/api/v1/nodes/cp-1/proxy/logs/custom/a%20b.log"},
	} {
		res, err := LoadFiles([]string{tc.spec}, LoadOptions{SourceOptions: SourceOptions{Kubeconfig: tc.config}})
		if err != nil || len(res.Events) != 1 || res.Events[0].AuditID != "from-kubelet" {
			t.Fatalf("load %s: %v, %v", tc.spec, res, err)
		}
		args, err := os.ReadFile(os.Getenv("ARGS"))
		if err != nil || string(args) != "env-config\n"+tc.args+"\n" {
			t.Fatalf("kubectl args: %q, %v", args, err)
		}
	}
	_, err := OpenSource(context.Background(), "kube://cp-1", SourceOptions{Follow: true})
	if err == nil || !strings.Contains(err.Error(), "--follow") {
		t.Fatalf("follow: %v", err)
	}
}
