# kaudit-tui

Interactive terminal explorer for Kubernetes API server audit logs (`audit.k8s.io/v1` Event, JSON lines).

- **Groups similar requests.** The default key is user + verb + resource + namespace + status class, and object names are ignored. Each group reads as one sentence, e.g. `sa:kube-system/coredns watched endpointslices in all namespaces`.
- **Shows a histogram of requests over time** in the terminal. You can move a cursor across it and zoom into a spike.
- **Drill down** from groups to the individual requests and then to the full JSON. Filter, pivot on a user/resource/namespace/verb/IP, mark events, and export them as JSONL for `jq`.

## Build / run

```sh
git clone git@github.com:Bloodimooni/kaudit-tui.git && cd kaudit-tui
go build -o kaudit .

./kaudit -f --sudo master-1 master-2 master-3     # live view of the masters' audit logs
./kaudit /var/log/kubernetes/audit/audit.log      # local file
./kaudit audit-*.log.gz                           # gzip detected automatically
kubectl logs ... | ./kaudit -                     # stdin
./kaudit --filter 'code:>=400' audit.log
./kaudit --summary --top 30 audit.log             # non-interactive: histogram + top groups
```

### Files, stdin, and SSH

A source can be a local file, `-` for stdin, `ssh://[user@]host[:port]/path`, or just a host name. A bare host (`[user@]host[:port]`, no `/`, not an existing local file) or an `ssh://host` without a path reads `/var/log/kubernetes/audit/audit.log` on that host; change it with `--remote-log`. Without `user@`, ssh logs in as your local user (or the `User` from `~/.ssh/config`). Several sources are merged into one timeline. `-f` / `--follow` keeps streaming new events into the open UI (`tail -F`, so log rotation is handled):

```sh
# live view across all three control-plane nodes
./kaudit -f --sudo master-1 master-2 master-3

./kaudit ssh://master-1/var/log/kubernetes/audit/audit-2026-11-14.log.gz   # one-shot remote read
```

- ssh runs with `BatchMode=yes`, so it never prompts for a password. Use keys or an agent. Host aliases from `~/.ssh/config` work.
- `--sudo` reads the remote log via sudo, because audit logs on the masters are usually root-only. Before the UI starts, kaudit checks sudo and read access on every host. If a host needs a password, it asks once (`sudo password for the remote hosts:`), checks it on all hosts, and passes it to `sudo -S` over the ssh connection. The password never appears in a command line. Hosts with passwordless sudo are never prompted.
- **History:** for every ssh source kaudit also reads the rotated logs next to the log (`audit-2026-11-19T13-36-10.525.log`, `.gz` too, oldest first), so you can go back in time across rotations. `--history N` reads only the newest N rotated files per host, `--history 0` turns it off. Big rotated logs take a while to load and use memory: limit them when you only need the recent past.
- `--backlog N` (default 10000): lines of existing log each file or SSH source reads before following. `-1` reads the whole file. While history is on, the live log is read whole by default, so there is no gap between the rotated files and the live log. Pass `--backlog` to override.
- While streaming, the header shows `● live`. If a source dies (unreachable host, permission denied), the footer shows ssh's error and the other sources keep running.
- The histogram range grows with new events. Zooming in pins the window.

### OpenObserve

Use `o2s://HOST[:PORT]/ORG/STREAM` for TLS. Supply the Basic Auth username in `KAUDIT_O2_USER` and the path to a password file in `KAUDIT_O2_PASSWORD_FILE`. kaudit reads the password only from that file, which can contain a trailing newline. Keep the file readable only by the account running kaudit. For a private CA, pass `--o2-ca FILE` with its PEM certificate.

```sh
export KAUDIT_O2_USER='audit-reader'
export KAUDIT_O2_PASSWORD_FILE="$HOME/.config/kaudit/o2-password"
./kaudit -f --since 30m o2s://observe.example.org/platform/k8s_audit
```

The initial search covers the last hour by default. Choose a different lookback with `--since DURATION`, or supply both `--from` and `--to` as RFC3339 timestamps for a fixed window. With `-f`, kaudit loads that window and then polls every 10 seconds, counting each audit ID and stage once per source. Use TLS by default. The explicit `o2://` scheme sends credentials and logs over plain HTTP and is intended for local tests.

### Kubelet through the API server

Use `kube://NODE` to read `/var/log/kubernetes/audit/audit.log` on a control-plane node, or `kube://NODE/PATH` for a file relative to `/var/log`. kaudit runs `kubectl` from PATH using the current context. It respects `KUBECONFIG` and accepts an explicit `--kubeconfig FILE`. The kubelet must serve the log and your identity needs permission to get `nodes/proxy`. This source supports one-shot reads only.

```sh
./kaudit --summary kube://control-plane-1
```

### Other flags

- `-f` / `--follow`, `--backlog N`, `--sudo`, `--history N`: see above
- `--remote-log PATH`: log path for sources given as a bare host, default `/var/log/kubernetes/audit/audit.log`
- `--group-by similar|user|resource|verb|namespace|sourceIP|userAgent|status|none`
- `--stage`: default `ResponseComplete`. This avoids counting each request twice. Use `--stage ''` for all stages.
- `--filter`, `--summary`, `--top`, `--width`

Try it with the bundled synthetic log, which has an incident spike at 09:42: `./kaudit testdata/sample.jsonl`.
Regenerate it with `go run ./internal/gen > testdata/sample.jsonl`.

## Keys

| key | action |
|---|---|
| ↑↓ / j k, pgup/pgdn, g/G | move |
| enter / esc | open / back. In the groups view, esc clears the filter, then the zoom |
| `/` | filter (see below) |
| `b` / `B` | cycle group-by |
| `s` | cycle sort. Groups: count, latest, errors. Events: time ↑, time ↓, latency, code. The active sort is the highlighted tab in the toolbar and is marked ▼/▲ in the column header |
| `H` | histogram shows all matching events or only the selected group |
| `t` | time mode: ←/→ move (H/L ×10), `p` jumps to the peak, `[` marks the start, `]`/enter zooms in. `0` resets |
| `T` | **go to time**: type a date and/or time and zoom to it, also in live mode (the window stays pinned while new events stream in). `13:36` or `2026-11-19 13:36:10` shows ±15m around it, `2026-11-19` the whole day, `13:36 ±10m` / `13:36 +1h` set the span, `13:30-13:45` or `A .. B` a range, `-30m` the last 30 minutes. Times are in the log's zone (UTC). A time without a date is its latest occurrence. `0` resets |
| `U R N V I` | **pivot**: filter to everything sharing the selected row's user / resource / namespace / verb / IP. Use it to jump from one suspicious request to all related ones |
| space | mark an event, or a whole group. `M` clears all marks |
| `w` | export marked events as `./kaudit-export-<ts>.jsonl`. With nothing marked, it exports the current event, group, or filtered set |
| `n` / `N` | next / previous event in the detail view |
| `?` / `:q` | help / quit |

## Layout scaling

The UI adapts to the terminal size and re-layouts live on resize:
- **Chart:** its height is about ¼ of the terminal (2–16 rows), and buckets are stretched to fill the full width.
- **Group table:** columns are added as width allows: SHARE (bar + %) from 100 columns, STATUS CODES from 125, and a per-group ACTIVITY sparkline from 150. At narrower widths they are dropped so the group text keeps its room.
- **Event table:** USER, SOURCE IP and AGENT columns appear at 100 / 130 / 155 columns.
- **Footer:** hints are dropped by priority. The pivot explanation stays and only gets shorter.

## Filter syntax

Terms are separated by spaces and combined with AND. Values are case-insensitive substrings.

```
user:alice  verb:delete  res:secrets  ns:prod  name:foo  ip:10.0.  agent:kubectl
code:403  code:>=400  code:5xx  stage:ResponseComplete  uri:/apis  group:apps
-verb:watch      negate any term
anything-else    matched against the raw JSON line
```

## Layout

- `internal/audit`: parsing, filtering, grouping, and the human-readable text
- `internal/hist`: time bucketing and the bar chart
- `internal/ui`: the Bubble Tea TUI
