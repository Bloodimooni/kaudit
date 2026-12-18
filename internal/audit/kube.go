package audit

import (
	"context"
	"fmt"
	"io/fs"
	"net/url"
	"strings"
)

func openKube(ctx context.Context, spec string, opt SourceOptions) (*Source, error) {
	if opt.Follow {
		return nil, fmt.Errorf("kube:// sources do not support --follow")
	}
	u, err := url.Parse(spec)
	if err != nil || u.Host == "" || u.Host == "." || u.Host == ".." || u.Host != u.Hostname() || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("want kube://NODE[/path-under-var-log]")
	}
	path := strings.TrimPrefix(u.Path, "/")
	if path == "" {
		path = strings.TrimPrefix(DefaultRemoteLog, "/var/log/")
	}
	if path == "." || !fs.ValidPath(path) {
		return nil, fmt.Errorf("expected a file path under /var/log")
	}
	raw := url.URL{Path: "/api/v1/nodes/" + u.Host + "/proxy/logs/" + path}
	var args []string
	if opt.Kubeconfig != "" {
		args = append(args, "--kubeconfig", opt.Kubeconfig)
	}
	return run(ctx, spec, nil, "kubectl", append(args, "get", "--raw", raw.EscapedPath())...)
}
