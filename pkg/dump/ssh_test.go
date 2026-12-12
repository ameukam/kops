/*
Copyright The Kubernetes Authors.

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
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	v1 "k8s.io/api/core/v1"
	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/pkg/resources"
)

func testSSHConfig(t *testing.T) (*ssh.ServerConfig, *ssh.ClientConfig) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	srv := &ssh.ServerConfig{NoClientAuth: true}
	srv.AddHostKey(signer)
	cfg := &ssh.ClientConfig{
		User:            "default",
		HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()),
	}
	return srv, cfg
}

// serveSSH handles channels concurrently so multiplexed tunnels genuinely overlap.
func serveSSH(t *testing.T, config *ssh.ServerConfig, handle func(*ssh.ServerConn, ssh.NewChannel)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = l.Close()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer func() { _ = raw.Close() }()
				stop := context.AfterFunc(t.Context(), func() { _ = raw.Close() })
				defer stop()
				conn, channels, requests, err := ssh.NewServerConn(raw, config)
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				wg.Go(func() { ssh.DiscardRequests(requests) })
				for channel := range channels {
					wg.Go(func() { handle(conn, channel) })
				}
			})
		}
	})
	return l.Addr().String()
}

func serveBatch(t *testing.T, channel ssh.NewChannel, run func(ssh.Channel, string, bool) uint32) {
	t.Helper()
	if channel.ChannelType() != "session" {
		t.Errorf("channel type = %q, want session", channel.ChannelType())
		_ = channel.Reject(ssh.UnknownChannelType, "not a session")
		return
	}
	ch, requests, err := channel.Accept()
	if err != nil {
		t.Error(err)
		return
	}
	defer func() { _ = ch.Close() }()

	forwarded := false
	for req := range requests {
		switch req.Type {
		case "auth-agent-req@openssh.com":
			forwarded = true
			_ = req.Reply(true, nil)
		case "exec":
			var execReq struct{ Command string }
			if err := ssh.Unmarshal(req.Payload, &execReq); err != nil {
				t.Error(err)
				return
			}
			_ = req.Reply(true, nil)
			if _, err := io.Copy(io.Discard, ch); err != nil {
				t.Error(err)
				return
			}
			status := run(ch, execReq.Command, forwarded)
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
			return
		default:
			_ = req.Reply(false, nil)
		}
	}
}

// forwardSSH only dials the local listeners explicitly mapped by the test.
func forwardSSH(t *testing.T, conn *ssh.ServerConn, channel ssh.NewChannel, user string, routes map[string]string) {
	t.Helper()
	if conn.User() != user || channel.ChannelType() != "direct-tcpip" {
		t.Errorf("bastion received %s as %q, want direct-tcpip as %q", channel.ChannelType(), conn.User(), user)
		_ = channel.Reject(ssh.Prohibited, "unexpected channel")
		return
	}
	var dst struct {
		Host       string
		Port       uint32
		Origin     string
		OriginPort uint32
	}
	if err := ssh.Unmarshal(channel.ExtraData(), &dst); err != nil {
		t.Error(err)
		_ = channel.Reject(ssh.ConnectionFailed, "bad payload")
		return
	}
	target := routes[net.JoinHostPort(dst.Host, strconv.Itoa(int(dst.Port)))]
	if target == "" {
		t.Errorf("unexpected tunnel destination %s:%d", dst.Host, dst.Port)
		_ = channel.Reject(ssh.ConnectionFailed, "invalid target")
		return
	}
	var dialer net.Dialer
	upstream, err := dialer.DialContext(t.Context(), "tcp", target)
	if err != nil {
		t.Error(err)
		_ = channel.Reject(ssh.ConnectionFailed, "dial failed")
		return
	}
	defer func() { _ = upstream.Close() }()
	ch, requests, err := channel.Accept()
	if err != nil {
		t.Error(err)
		return
	}
	defer func() { _ = ch.Close() }()
	go ssh.DiscardRequests(requests)

	var copyBack sync.WaitGroup
	copyBack.Go(func() {
		_, _ = io.Copy(ch, upstream)
		_ = ch.CloseWrite()
	})
	_, _ = io.Copy(upstream, ch)
	_ = upstream.Close()
	copyBack.Wait()
}

// Include the endpoint and the authenticated SSH user in the collected log.
func serveSSHNode(t *testing.T, srv *ssh.ServerConfig, name string) string {
	t.Helper()
	return serveSSH(t, srv, func(conn *ssh.ServerConn, channel ssh.NewChannel) {
		serveBatch(t, channel, func(ch ssh.Channel, _ string, _ bool) uint32 {
			_, _ = io.WriteString(ch, batchMagic+logFrame("journal.log", conn.User()+"@"+name)+"D\x00")
			return 0
		})
	})
}

func checkSSHDump(t *testing.T, a *Artifacts, root string, want int) {
	t.Helper()
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	s := readSummary(t, root)
	if s.NodeCounts["dumped"] != want || len(s.Nodes) != want || len(s.Errors) != 0 {
		t.Errorf("want %d successful node dumps, got nodes %v, errors %v", want, s.Nodes, s.Errors)
	}
	if c := s.NodeCoverage; c.Discovered != want || c.Attempted != want || c.Authenticated != want || c.Skipped != 0 || c.Failed != 0 {
		t.Errorf("expected all %d targets to authenticate, got %+v", want, c)
	}
}

func TestDumpAllNodesMixedSSHWithoutKubernetesAPI(t *testing.T) {
	a, root := nodeArtifacts(t)
	srv, cfg := testSSHConfig(t)
	cfg.User = ""

	routes := map[string]string{
		"10.0.0.1:22": serveSSHNode(t, srv, "control"),
		"10.0.0.2:22": serveSSHNode(t, srv, "worker"),
	}
	bastion := serveSSH(t, srv, func(conn *ssh.ServerConn, channel ssh.NewChannel) {
		forwardSSH(t, conn, channel, "ubuntu", routes)
	})

	cloud := &resources.Dump{
		LoadBalancers: []*resources.LoadBalancer{{Name: "bastion-lb", DNSName: bastion}},
		Instances: []*resources.Instance{
			{Name: "i-control", Roles: []string{"ControlPlane"}, PrivateAddresses: []string{"10.0.0.1"}, SSHUser: "core"},
		},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	a.DumpAllNodes(ctx, nil, cloud, NodeOptions{
		SSHConfig: cfg, Provider: kops.CloudProviderAWS, MaxNodes: 2,
		GroupImages: map[string]string{"workers": "amazon/al2023-ami", "jump": "ubuntu/ubuntu-24.04"},
		Groups: []CloudInstanceGroupDump{
			{InstanceGroup: "workers", Instances: []CloudInstanceDump{{ID: "i-worker", PrivateIP: "10.0.0.2"}}},
			{InstanceGroup: "jump", Instances: []CloudInstanceDump{{ID: "i-jump", Roles: []string{"Bastion"}}}},
		},
	})

	checkSSHDump(t, a, root, 2)
	checkNodeFile(t, root, "10.0.0.1/journal.log", "core@control")
	checkNodeFile(t, root, "10.0.0.2/journal.log", "ec2-user@worker")
}

func TestNodeCollectorMixedSSHWithoutCloudInventory(t *testing.T) {
	a, root := nodeArtifacts(t)
	srv, cfg := testSSHConfig(t)
	cfg.User = ""

	nodes := []v1.Node{
		testNode("control", "gce://p/z/control", "10.0.0.1"),
		testNode("debian", "gce://p/z/debian", "10.0.0.2"),
		testNode("hardened", "gce://p/z/hardened", "10.0.0.3"),
	}
	nodes[0].Labels = map[string]string{"node-role.kubernetes.io/control-plane": ""}
	nodes[0].Status.NodeInfo.OSImage = "Ubuntu 24.04 LTS"
	nodes[1].Status.NodeInfo.OSImage = "Debian GNU/Linux 12 (bookworm)"
	// GCE registered the SSH key for the custom image, not its Ubuntu base.
	nodes[2].Labels = map[string]string{kops.NodeLabelInstanceGroup: "custom"}
	nodes[2].Status.NodeInfo.OSImage = "Ubuntu 24.04 LTS"
	opts := NodeOptions{
		SSHConfig: cfg, Provider: kops.CloudProviderGCE, MaxNodes: len(nodes), Timeout: 5 * time.Second,
		GroupImages: map[string]string{"custom": "company-hardened-v3"},
	}
	plan := opts.planNodes(nodes, nil)
	endpoints := map[string]string{
		"10.0.0.1": serveSSHNode(t, srv, "control"),
		"10.0.0.2": serveSSHNode(t, srv, "debian"),
		"10.0.0.3": serveSSHNode(t, srv, "hardened"),
	}
	ctx, cancel := context.WithTimeout(t.Context(), opts.Timeout)
	defer cancel()
	sshClient := newSSHCollector(ctx, "", "", cfg, nil, false)
	defer func() { _ = sshClient.Close() }()
	collector := nodeCollector{
		artifacts: a,
		options:   opts,
		// Node addresses must be bare IPs. Translate them only at the SSH boundary.
		collect: func(ctx context.Context, host, user string, viaBastion bool, a *Artifacts, dir string) (bool, error) {
			addr := endpoints[host]
			if viaBastion || addr == "" {
				return false, fmt.Errorf("unexpected route to %s (via bastion: %t)", host, viaBastion)
			}
			return sshClient.Collect(ctx, addr, user, viaBastion, a, dir)
		},
	}
	collector.run(ctx, plan)

	checkSSHDump(t, a, root, len(nodes))
	checkNodeFile(t, root, "control/journal.log", "ubuntu@control")
	checkNodeFile(t, root, "debian/journal.log", "admin@debian")
	checkNodeFile(t, root, "hardened/journal.log", "admin@hardened")
}

func TestSSHCollectorMultiplexesNodes(t *testing.T) {
	a, root := nodeArtifacts(t)
	srv, cfg := testSSHConfig(t)

	var sessions atomic.Int32
	node := serveSSH(t, srv, func(conn *ssh.ServerConn, channel ssh.NewChannel) {
		serveBatch(t, channel, func(ch ssh.Channel, _ string, forwarded bool) uint32 {
			sessions.Add(1)
			if forwarded {
				t.Error("unexpected agent forwarding on direct/tunneled node connection")
			}
			_, _ = io.WriteString(ch, batchMagic+logFrame("journal.log", conn.User())+"D\x00")
			return 0
		})
	})

	routes := map[string]string{node: node}
	var hops sync.Map
	bastion := serveSSH(t, srv, func(conn *ssh.ServerConn, channel ssh.NewChannel) {
		hops.Store(conn.RemoteAddr().String(), true)
		forwardSSH(t, conn, channel, "jump", routes)
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	c := newSSHCollector(ctx, bastion, "jump", cfg, nil, false)
	defer func() { _ = c.Close() }()

	const workers = 5
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			user := fmt.Sprintf("node-%d", i)
			if reached, err := c.Collect(ctx, node, user, i != 0, a, user); !reached || err != nil {
				t.Errorf("Collect(%s) = (reached=%t, err=%v), want (true, nil)", user, reached, err)
				return
			}
			checkNodeFile(t, root, user+"/journal.log", user)
		})
	}
	wg.Wait()

	connections := 0
	hops.Range(func(_, _ any) bool {
		connections++
		return true
	})
	if connections != 1 || sessions.Load() != workers {
		t.Errorf("got %d bastion connections and %d sessions, want 1 and %d", connections, sessions.Load(), workers)
	}
}

// TestSSHCollectorBlackholeNodeKeepsBastionAlive verifies that a hanging
// direct-tcpip dial to one dead node times out via its per-node context without
// tearing down the shared bastion connection for healthy sibling workers.
func TestSSHCollectorBlackholeNodeKeepsBastionAlive(t *testing.T) {
	a, root := nodeArtifacts(t)
	srv, cfg := testSSHConfig(t)

	node := serveSSH(t, srv, func(_ *ssh.ServerConn, channel ssh.NewChannel) {
		serveBatch(t, channel, func(ch ssh.Channel, _ string, _ bool) uint32 {
			_, _ = io.WriteString(ch, batchMagic+logFrame("journal.log", "healthy")+"D\x00")
			return 0
		})
	})

	var bastionConns atomic.Int32
	bastion := serveSSH(t, srv, func(conn *ssh.ServerConn, channel ssh.NewChannel) {
		var dst struct {
			Host       string
			Port       uint32
			Origin     string
			OriginPort uint32
		}
		if err := ssh.Unmarshal(channel.ExtraData(), &dst); err != nil {
			_ = channel.Reject(ssh.ConnectionFailed, "bad payload")
			return
		}
		target := net.JoinHostPort(dst.Host, strconv.Itoa(int(dst.Port)))
		if dst.Host == "192.0.2.1" {
			// Simulate a blackhole node: never answer channel open until bastion closes.
			_ = conn.Wait()
			return
		}
		bastionConns.Add(1)
		upstream, err := net.Dial("tcp", target)
		if err != nil {
			_ = channel.Reject(ssh.ConnectionFailed, "dial failed")
			return
		}
		defer func() { _ = upstream.Close() }()
		ch, requests, err := channel.Accept()
		if err != nil {
			return
		}
		defer func() { _ = ch.Close() }()
		go ssh.DiscardRequests(requests)
		var copyBack sync.WaitGroup
		copyBack.Go(func() {
			_, _ = io.Copy(ch, upstream)
			_ = ch.CloseWrite()
		})
		_, _ = io.Copy(upstream, ch)
		_ = upstream.Close()
		copyBack.Wait()
	})

	parentCtx, parentCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer parentCancel()

	c := newSSHCollector(parentCtx, bastion, "jump", cfg, nil, false)
	defer func() { _ = c.Close() }()

	// Warm up shared bastion with one healthy node.
	if reached, err := c.Collect(parentCtx, node, "u1", true, a, "n1"); !reached || err != nil {
		t.Fatalf("first healthy node failed: reached=%t err=%v", reached, err)
	}

	// Dead node times out quickly; shared bastion must stay open for n2.
	deadCtx, deadCancel := context.WithTimeout(parentCtx, 150*time.Millisecond)
	defer deadCancel()
	if reached, err := c.Collect(deadCtx, "192.0.2.1", "dead", true, a, "dead"); reached || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dead node = (reached=%t, err=%v), want (false, DeadlineExceeded)", reached, err)
	}

	// Shared bastion pointer should still be cached and reusable.
	c.mu.Lock()
	stillCached := c.shared != nil
	c.mu.Unlock()
	if !stillCached {
		t.Fatal("blackhole node dial tore down the shared bastion connection")
	}

	if reached, err := c.Collect(parentCtx, node, "u2", true, a, "n2"); !reached || err != nil {
		t.Fatalf("second healthy node failed after blackhole timeout: reached=%t err=%v", reached, err)
	}
	checkNodeFile(t, root, "n2/journal.log", "healthy")
}

func TestSSHCollectorAgentFallback(t *testing.T) {
	a, root := nodeArtifacts(t)
	srv, cfg := testSSHConfig(t)

	ring := agent.NewKeyring()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
		t.Fatal(err)
	}

	bastion := serveSSH(t, srv, func(conn *ssh.ServerConn, channel ssh.NewChannel) {
		if channel.ChannelType() == "direct-tcpip" {
			_ = channel.Reject(ssh.Prohibited, "forwarding disabled")
			return
		}
		serveBatch(t, channel, func(ch ssh.Channel, cmd string, forwarded bool) uint32 {
			if !forwarded || conn.User() != "jump" {
				t.Errorf("agent forwarding = %t, bastion user = %q", forwarded, conn.User())
			}
			agentCh, requests, err := conn.OpenChannel("auth-agent@openssh.com", nil)
			if err != nil {
				t.Error(err)
				return 255
			}
			defer func() { _ = agentCh.Close() }()
			go ssh.DiscardRequests(requests)
			if keys, err := agent.NewClient(agentCh).List(); err != nil || len(keys) != 1 {
				t.Errorf("forwarded agent keys = %d, err = %v", len(keys), err)
			}
			if strings.Contains(cmd, "first-user") && strings.Contains(cmd, "10.0.0.1") {
				_, _ = io.WriteString(ch, batchMagic+logFrame("kern.log", "kernel")+"Ejournalctl: exit 1\x00D\x00")
				return 0
			}
			if !strings.Contains(cmd, "second-user") || !strings.Contains(cmd, "10.0.0.2") {
				t.Errorf("unexpected fallback command %q", cmd)
			}
			_, _ = io.WriteString(ch.Stderr(), "\x1b[31mPermission denied.\x1b[0m\nAuthorization: Bearer private-token\n"+strings.Repeat("x", 100000))
			return 255
		})
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	c := newSSHCollector(ctx, bastion, "jump", cfg, ring, false)
	defer func() { _ = c.Close() }()

	reached, err := c.Collect(ctx, "10.0.0.1", "first-user", true, a, "first")
	if !reached || err == nil || !strings.Contains(err.Error(), "journalctl") {
		t.Fatalf("Collect(first) = (reached=%t, err=%v), want reached with journalctl error", reached, err)
	}
	checkNodeFile(t, root, "first/kern.log", "kernel")

	reached, err = c.Collect(ctx, "10.0.0.2", "second-user", true, a, "second")
	var exitErr *ssh.ExitError
	if reached || !errors.As(err, &exitErr) || exitErr.ExitStatus() != 255 {
		t.Fatalf("Collect(second) = (reached=%t, err=%v), want exit 255", reached, err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "Permission denied.") || strings.Contains(msg, "private-token") || strings.Contains(msg, "\x1b") || len(msg) > 16384 {
		t.Errorf("expected bounded sanitized stderr, got %d bytes: %.128q", len(msg), msg)
	}
}

func TestSSHCollectorConcurrentAgentFallback(t *testing.T) {
	a, root := nodeArtifacts(t)
	srv, cfg := testSSHConfig(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	const workers = 2
	var active sync.Map
	var started atomic.Int32
	bothRunning := make(chan struct{})
	disconnected := make(chan struct{}, workers)
	bastion := serveSSH(t, srv, func(conn *ssh.ServerConn, channel ssh.NewChannel) {
		if channel.ChannelType() == "direct-tcpip" {
			_ = channel.Reject(ssh.Prohibited, "forwarding disabled")
			return
		}
		if _, busy := active.LoadOrStore(conn, true); busy {
			_ = channel.Reject(ssh.ResourceShortage, "MaxSessions 1")
			return
		}
		serveBatch(t, channel, func(ch ssh.Channel, _ string, forwarded bool) uint32 {
			if !forwarded {
				t.Error("missing agent forwarding on fallback session")
			}
			// Neither command can finish until the other has started.
			if started.Add(1) == workers {
				close(bothRunning)
			}
			select {
			case <-bothRunning:
			case <-ctx.Done():
				return 1
			}
			_, _ = io.WriteString(ch, batchMagic+logFrame("journal.log", "healthy")+"D\x00")
			return 0
		})
		active.Delete(conn)
		_ = conn.Wait()
		disconnected <- struct{}{}
	})

	c := newSSHCollector(ctx, bastion, "jump", cfg, agent.NewKeyring(), false)
	defer func() { _ = c.Close() }()

	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			host := fmt.Sprintf("10.0.0.%d", i+1)
			if reached, err := c.Collect(ctx, host, "node", true, a, host); !reached || err != nil {
				cancel()
				t.Errorf("Collect(%s) = (reached=%t, err=%v), want (true, nil)", host, reached, err)
				return
			}
			checkNodeFile(t, root, host+"/journal.log", "healthy")
		})
	}
	wg.Wait()

	// Agent access should end with each command, not with collector shutdown.
	for range workers {
		select {
		case <-disconnected:
		case <-ctx.Done():
			t.Fatalf("waiting for fallback clients to disconnect: %v", ctx.Err())
		}
	}
}

func TestSSHCollectorCanceledHandshake(t *testing.T) {
	a, _ := nodeArtifacts(t)
	_, cfg := testSSHConfig(t)

	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if err := l.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	c := newSSHCollector(ctx, "", "", cfg, nil, false)
	defer func() { _ = c.Close() }()

	result := make(chan error, 1)
	go func() {
		_, err := c.Collect(ctx, l.Addr().String(), "node", false, a, "node")
		result <- err
	}()

	raw, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	if err := raw.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// Read client banner byte without sending a server banner.
	if _, err := io.ReadFull(raw, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	cancel()

	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Collect() err = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation did not interrupt SSH handshake")
	}
}

func TestSSHCollectorCancellation(t *testing.T) {
	for _, stage := range []string{"channel open", "tunneled handshake", "node command", "fallback session open"} {
		t.Run(stage, func(t *testing.T) {
			a, _ := nodeArtifacts(t)
			srv, cfg := testSSHConfig(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			addr := serveSSH(t, srv, func(conn *ssh.ServerConn, channel ssh.NewChannel) {
				switch stage {
				case "channel open", "fallback session open":
					if stage == "fallback session open" && channel.ChannelType() == "direct-tcpip" {
						_ = channel.Reject(ssh.Prohibited, "forwarding disabled")
						return
					}
					cancel()
					_ = conn.Wait()
				case "tunneled handshake":
					ch, requests, err := channel.Accept()
					if err != nil {
						t.Error(err)
						return
					}
					defer func() { _ = ch.Close() }()
					go ssh.DiscardRequests(requests)
					_, _ = io.ReadFull(ch, make([]byte, 1))
					cancel()
					_ = conn.Wait()
				case "node command":
					serveBatch(t, channel, func(_ ssh.Channel, _ string, _ bool) uint32 {
						cancel()
						_ = conn.Wait()
						return 0
					})
				}
			})

			// Only the worker is canceled; the collector's context stays live.
			c := newSSHCollector(t.Context(), addr, "jump", cfg, agent.NewKeyring(), false)
			defer func() { _ = c.Close() }()

			result := make(chan error, 1)
			go func() {
				reached, err := c.Collect(ctx, addr, "node", stage != "node command", a, "node")
				if reached != (stage == "node command") {
					err = fmt.Errorf("reached = %t, want %t: %w", reached, stage == "node command", err)
				}
				result <- err
			}()

			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("Collect() err = %v, want context.Canceled", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("SSH operation remained blocked after cancellation")
			}
		})
	}
}
