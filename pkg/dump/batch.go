/*
Copyright 2026 The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package dump

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Framed streaming protocol (v1) sent over a single SSH session per node.
//
// Command output sizes are unknown until completion, so each item is framed
// without writing temporary files on the node. The stream starts with
// batchMagic followed by NUL-terminated headers:
//
//   - R<path>\0<mark><bytes><mark>  unbuffered command output
//   - Z<path>\0<gzip-member>        gzip-compressed file output
//   - W<path>\0<gzip-member>        gzip-compressed /var/log file (collision-safe)
//   - F<path>\0<base64-payload>!    base64-encoded file output
//   - V<path>\0<base64-payload>!    base64-encoded /var/log file (collision-safe)
//   - E<message>\0                  non-zero command exit diagnostic
//   - D\0                           clean end-of-batch sentinel
//
// Commands may stall after emitting just a few bytes. Send them directly to
// SSH instead of through an encoder that may buffer until EOF. Each mark is
// NUL followed by a random 130-bit base32 token chosen for this script.
//
// Each gzip frame is a single self-delimiting gzip member decoded with
// Multistream(false), which verifies CRC32/ISIZE and leaves the reader at the
// exact next header byte. Missing D\0 distinguishes a mid-batch transport drop
// from a completed run.
const (
	batchMagic         = "kops-dump-v1\x00"
	batchTokenSize     = 26
	maxBatchErrors     = 64
	batchReaderSize    = 32 << 10
	maxDrainFrameBytes = 64 << 20
)

const batchRoot = `
if (( EUID == 0 )); then
  run_root() { "$@"; }
elif command -v sudo >/dev/null 2>&1; then
  run_root() { sudo -n "$@"; }
else
  run_root() { "$@"; }
fi
`

const batchStart = `
printf 'kops-dump-v1\0'
# The login PATH may omit sbin directories present in sudo's secure_path.
has_tool() {
  command -v "$1" >/dev/null 2>&1 ||
    run_root /bin/sh -c 'command -v "$1"' sh "$1" </dev/null >/dev/null 2>&1
}
run_tool() {
  if command -v "$1" >/dev/null 2>&1; then
    "$@"
  else
    run_root "$@"
  fi
}
if printf '' | gzip -1 >/dev/null 2>&1; then
  encode_mode=gzip1
elif printf '' | gzip >/dev/null 2>&1; then
  encode_mode=gzip
else
  encode_mode=base64
fi
status() {
  if (( $1 != 0 )); then
    printf 'E%s: exit %s\0' "$2" "$1"
  fi
}
capture() {
  local path=$1
  shift
  printf 'R%s\0\0%s' "$path" "$boundary"
  "$@" </dev/null 2>&1
  local code=$?
  printf '\0%s' "$boundary"
  status "$code" "$*"
}
capture_file() {
  local kind=$1 path=$2
  shift 2
  local encoder=(gzip)
  if [[ $encode_mode == gzip1 ]]; then
    encoder=(gzip -1)
  elif [[ $encode_mode == base64 ]]; then
    encoder=(base64)
    if [[ $kind == W ]]; then
      kind=V
    else
      kind=F
    fi
  fi
  printf '%s%s\0' "$kind" "$path"
  "$@" </dev/null | "${encoder[@]}"
  local codes=("${PIPESTATUS[@]}")
  if [[ $encode_mode == base64 ]]; then
    printf '!'
  fi
  status "${codes[0]}" "$*"
  status "${codes[1]}" "${encoder[0]} encoding $*"
}

if has_tool journalctl; then
  capture kern.log run_root journalctl --output=short-precise -k
  capture journal.log run_root journalctl --output=short-precise
  if has_tool systemctl; then
    run_root systemctl list-units -t service --plain --no-pager --no-legend --all |
    while read -r unit _; do
      case "$unit" in
        node-problem-detector.service|kubelet.service|containerd.service|docker.service|kops-configuration.service)
          capture "${unit%.service}.log" run_root journalctl --output=cat -u "$unit" ;;
      esac
    done
    status "${PIPESTATUS[0]}" 'systemctl list-units'
  fi
fi

if has_tool iptables; then
  capture iptables-nat.log run_root iptables -t nat --list-rules
  capture iptables-filter.log run_root iptables -t filter --list-rules
fi
if has_tool nft; then
  capture nftables-ruleset.log run_root nft list ruleset
fi
if has_tool ip; then
  capture ip-routes.log run_tool ip route show table all
  capture ip-rules.log run_tool ip rule list
  capture ip-link.log run_tool ip -s link
fi
if has_tool ss; then
  capture netstat.log run_tool ss -s
fi
`

// Calico's BIRD process shares host networking, but birdcl and the confd
// configuration live inside the container's mount namespace. VXLAN runs no BIRD.
const batchBGP = `
if has_tool pgrep && has_tool nsenter; then
  pid=$(run_tool pgrep -xo bird 2>/dev/null)
  if [[ -n $pid ]]; then
    capture bgp-protocols.log run_root nsenter -t "$pid" -m -- birdcl -s /var/run/calico/bird.ctl show protocols all
    capture_file Z bird.cfg run_root nsenter -t "$pid" -m -- cat /etc/calico/confd/config/bird.cfg
  fi
fi
if has_tool ss; then
  capture bgp-sockets.log run_root ss -tanp state all '( sport = :179 or dport = :179 )'
fi
if has_tool conntrack; then
  capture bgp-conntrack.log run_root conntrack -L -p tcp --dport 179
elif run_root test -r /proc/net/nf_conntrack; then
  bgp_table() { run_root grep -E 'sport=179|dport=179' /proc/net/nf_conntrack 2>/dev/null || true; }
  capture bgp-conntrack.log bgp_table
fi
`

const batchEnd = `
if run_root test -d /var/log; then
  run_root find /var/log -type f -print0 |
  while IFS= read -r -d '' file; do
    name=${file#/var/log/}
    case "$name" in
      kops-controller.log*|kube-apiserver.log*|kube-scheduler.log*|rescheduler.log*|kube-controller-manager.log*|\
      etcd.log*|etcd-events.log*|etcd-cilium.log*|etcd-leases.log*|glbc.log*|cluster-autoscaler.log*|\
      kube-addon-manager.log*|fluentd.log*|kube-proxy.log*|node-problem-detector.log*|cloud-init-output.log*|\
      startupscript.log*|kern.log*|docker.log*|aws-routed-eni/ipamd.log*|aws-routed-eni/plugin.log*)
        capture_file W "$name" run_root cat "$file" ;;
    esac
  done
  status "${PIPESTATUS[0]}" 'find /var/log'
fi

if command -v kubectl >/dev/null 2>&1 && { [[ -n ${KUBECONFIG:-} ]] || [[ -r ${HOME:-}/.kube/config ]]; }; then
  for app in external-dns dns-controller kops-channels; do
    capture "$app.log" kubectl logs -n kube-system --all-containers -l "k8s-app=$app"
  done
fi
if test -r /etc/hosts; then
  capture_file Z etchosts cat /etc/hosts
fi
if has_tool sysctl; then
  capture sysctls run_root sysctl -a
fi
if run_root test -r /var/lib/kubelet/kubelet.conf; then
  capture_file Z kubelet.conf run_root cat /var/lib/kubelet/kubelet.conf
fi
if test -r /proc/modules; then
  capture_file Z modules cat /proc/modules
fi

if run_root test -d /etc/containerd; then
  run_root find /etc/containerd -type f -print0 |
  while IFS= read -r -d '' file; do
    case "$file" in
      *.toml|*.template)
        capture_file Z "${file#/etc/}" run_root cat "$file" ;;
    esac
  done
  status "${PIPESTATUS[0]}" 'find /etc/containerd'
fi
printf 'D\0'
`

func nodeBatch(includeBGP bool) string {
	var bgp string
	if includeBGP {
		bgp = batchBGP
	}
	return "boundary=" + rand.Text()[:batchTokenSize] + batchRoot + batchStart + bgp + batchEnd
}

// delimitedFrame leaves the delimiter in r. A transport error before the
// delimiter ends the frame only after we have returned all buffered bytes.
type delimitedFrame struct {
	r   *bufio.Reader
	end []byte
	err error
}

func (b *delimitedFrame) Read(p []byte) (int, error) {
	if b.err == nil {
		_, b.err = b.r.Peek(len(b.end))
	}
	if b.err != nil {
		if b.r.Buffered() == 0 {
			return 0, b.err
		}
		return b.r.Read(p[:min(len(p), b.r.Buffered())])
	}

	// Keep enough lookahead to recognize a delimiter split across reads.
	n := min(len(p), b.r.Buffered()-len(b.end)+1)
	chunk, _ := b.r.Peek(n + len(b.end) - 1)
	if idx := bytes.Index(chunk, b.end); idx >= 0 {
		if idx == 0 {
			return 0, io.EOF
		}
		n = idx
	}
	return b.r.Read(p[:n])
}

// readBatch decodes a v1 framed node log stream into artifacts under dir. It
// reports whether the remote node started executing the batch (used to
// distinguish a refused bastion hop from a reached host).
func readBatch(src io.Reader, artifacts *Artifacts, dir string) (bool, error) {
	r := bufio.NewReaderSize(src, batchReaderSize)
	magic, err := r.ReadSlice(0)
	if err != nil {
		return false, fmt.Errorf("reading node batch header: %w", err)
	}
	if string(magic) != batchMagic {
		return false, errors.New("invalid node batch header")
	}

	written := make(map[string]bool)
	var failures []error
	var gz *gzip.Reader

	appendFailure := func(err error) {
		if err == nil {
			return
		}
		if len(failures) < maxBatchErrors {
			failures = append(failures, err)
		} else if len(failures) == maxBatchErrors {
			failures = append(failures, errors.New("further node batch errors omitted"))
		}
	}

	for {
		header, err := r.ReadSlice(0)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			appendFailure(fmt.Errorf("reading node batch: %w", err))
			return true, errors.Join(failures...)
		}
		if string(header) == "D\x00" {
			return true, errors.Join(failures...)
		}
		if len(header) < 3 {
			appendFailure(errors.New("invalid node batch record"))
			return true, errors.Join(failures...)
		}

		kind := header[0]
		name := string(header[1 : len(header)-1])
		switch kind {
		case 'E':
			appendFailure(fmt.Errorf("node command failed: %s", sanitizeText(name)))

		case 'R', 'F', 'V':
			body := &delimitedFrame{r: r}
			var payload io.Reader = body
			if kind == 'R' {
				body.end = make([]byte, 1+batchTokenSize)
				if _, err := io.ReadFull(r, body.end); err != nil {
					if errors.Is(err, io.EOF) {
						err = io.ErrUnexpectedEOF
					}
					appendFailure(fmt.Errorf("reading command boundary %q: %w", name, err))
					return true, errors.Join(failures...)
				}
			} else {
				body.end = []byte("!")
				payload = base64.NewDecoder(base64.StdEncoding, body)
			}
			frameErr := writeFrame(artifacts, dir, name, kind == 'V', written, payload)
			appendFailure(frameErr)
			if frameErr != nil {
				// Drain unread payload so a rejected path or local write error
				// does not desynchronize subsequent frames.
				n, _ := io.Copy(io.Discard, io.LimitReader(body, maxDrainFrameBytes+1))
				if n > maxDrainFrameBytes {
					appendFailure(fmt.Errorf("frame %q exceeded drain limit of %d bytes", name, maxDrainFrameBytes))
					return true, errors.Join(failures...)
				}
			}
			if body.err != nil {
				if errors.Is(body.err, io.EOF) {
					body.err = io.ErrUnexpectedEOF
				}
				appendFailure(fmt.Errorf("reading frame %q: %w", name, body.err))
				return true, errors.Join(failures...)
			}
			_, _ = r.Discard(len(body.end))

		case 'Z', 'W':
			if gz == nil {
				gz, err = gzip.NewReader(r)
			} else {
				err = gz.Reset(r)
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					err = io.ErrUnexpectedEOF
				}
				appendFailure(fmt.Errorf("reading compressed frame %q: %w", name, err))
				return true, errors.Join(failures...)
			}
			gz.Multistream(false)

			frameErr := writeFrame(artifacts, dir, name, kind == 'W', written, gz)
			// Always drain unread bytes of the current gzip member (bounded
			// against decompression bombs) so r aligns to the next header.
			drained, drainErr := io.Copy(io.Discard, io.LimitReader(gz, maxDrainFrameBytes+1))
			appendFailure(frameErr)
			if drainErr != nil {
				appendFailure(fmt.Errorf("reading compressed frame %q: %w", name, drainErr))
				return true, errors.Join(failures...)
			}
			if drained > maxDrainFrameBytes {
				appendFailure(fmt.Errorf("compressed frame %q exceeded drain limit of %d bytes", name, maxDrainFrameBytes))
				return true, errors.Join(failures...)
			}

		default:
			appendFailure(fmt.Errorf("unknown node batch record %q", kind))
			return true, errors.Join(failures...)
		}
	}
}

func writeFrame(artifacts *Artifacts, dir, name string, fromVarLog bool, written map[string]bool, payload io.Reader) error {
	if !validArtifactPath(name) {
		return fmt.Errorf("unsafe node log path %q", name)
	}
	if fromVarLog {
		name = strings.ReplaceAll(name, "/", "_")
		if written[name] {
			name = "var-log-" + name
		}
	}
	if written[name] {
		return fmt.Errorf("duplicate node log path %q", name)
	}
	wrote, err := artifacts.writeLog(dir+"/"+name, payload)
	if wrote {
		written[name] = true
	}
	if err != nil {
		return fmt.Errorf("writing node log %q: %w", name, err)
	}
	return nil
}
