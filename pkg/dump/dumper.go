/*
Copyright 2017 The Kubernetes Authors.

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
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	v1 "k8s.io/api/core/v1"
	"k8s.io/klog/v2"
	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/pkg/resources"
)

const (
	defaultNodeDumpTimeout = time.Minute
	nodeConcurrency        = 8
	consoleOutputTimeout   = 30 * time.Second
	maxConsoleOutputs      = 5
)

// NodeOptions configures SSH and serial-console collection for a single dump
// run. A nil SSHConfig disables SSH while still permitting serial console
// capture for unreachable or unregistered instances.
type NodeOptions struct {
	// SSHConfig supplies authentication and host-key settings. User is the
	// configured provider account when the instance doesn't report one.
	SSHConfig *ssh.ClientConfig
	// KeyRing provides keys for SSH agent forwarding when a bastion disallows
	// direct-tcpip tunneling.
	KeyRing agent.Agent
	// SSHUser overrides per-instance usernames (and the bastion username) when
	// non-empty.
	SSHUser string
	// Provider and GroupImages supply login conventions when cloud inventory
	// doesn't identify the SSH user. Images are keyed by kOps instance group.
	Provider    kops.CloudProviderID
	GroupImages map[string]string
	// MaxNodes caps the number of successfully reached nodes dumped over SSH.
	// Control-plane nodes are always attempted regardless of MaxNodes.
	MaxNodes int
	// Timeout bounds the time spent connecting to and dumping a single node.
	Timeout time.Duration
	// DumpBGP enables Calico BIRD diagnostics on each node.
	DumpBGP bool
	// Groups supplies cloud instance-group metadata used to supplement missing
	// or partial cloud inventory entries.
	Groups []CloudInstanceGroupDump
	// GrantSSHAccess optionally authorizes short-lived SSH access (such as AWS
	// EC2 Instance Connect for Karpenter nodes) before dialing an instance.
	GrantSSHAccess func(ctx context.Context, instanceID, user string) error
	// ConsoleOutput optionally fetches an instance's serial console output.
	ConsoleOutput func(ctx context.Context, instanceID string) ([]byte, error)
}

type nodeCollector struct {
	artifacts *Artifacts
	options   NodeOptions
	collect   func(ctx context.Context, host, user string, viaBastion bool, artifacts *Artifacts, dir string) (bool, error)
}

// DumpAllNodes collects per-node SSH diagnostics and serial console output in
// priority order (control plane, unregistered cloud instances, regular workers)
// using bounded worker pools.
func (a *Artifacts) DumpAllNodes(ctx context.Context, nodes []v1.Node, cloud *resources.Dump, options NodeOptions) {
	if options.Timeout <= 0 {
		options.Timeout = defaultNodeDumpTimeout
	}
	plan := options.planNodes(nodes, cloud)
	collector := nodeCollector{
		artifacts: a,
		options:   options,
	}
	if options.SSHConfig != nil {
		sshClient := newSSHCollector(
			ctx,
			plan.bastion.address,
			plan.bastion.login.user,
			options.SSHConfig,
			options.KeyRing,
			options.DumpBGP,
		)
		defer func() {
			a.RecordError(sshClient.Close())
		}()
		collector.collect = sshClient.Collect
	}
	collector.run(ctx, plan)
	a.mu.Lock()
	coverage := a.summary.NodeCoverage
	a.mu.Unlock()
	klog.Infof("Node SSH coverage: discovered=%d attempted=%d skipped=%d authenticated=%d partial=%d failed=%d (see %s)",
		coverage.Discovered, coverage.Attempted, coverage.Skipped, coverage.Authenticated, coverage.Partial, coverage.Failed, SummaryFileName)
}

type nodeResult struct {
	target      nodeTarget
	dir         string
	skipReason  string
	attempted   bool
	reached     bool
	unreachable bool
	err         error
}

func (c *nodeCollector) dumpNode(ctx context.Context, r *nodeResult, bastion jumpHost) {
	t := r.target
	if t.host == "" {
		r.skipReason = "no-address"
		r.err = errors.New("no known IP address")
		return
	}
	if t.login.user == "" {
		r.skipReason = "unknown-user"
		r.err = errors.New("cannot determine SSH user; specify --ssh-user")
		return
	}
	viaBastion := t.private && bastion.address != ""
	if viaBastion && bastion.login.user == "" {
		r.skipReason = "unknown-bastion-user"
		r.err = fmt.Errorf("cannot determine SSH user for bastion %s; specify --ssh-user", bastion.address)
		return
	}
	nodeCtx, cancel := context.WithTimeout(ctx, c.options.Timeout)
	defer cancel()

	if c.options.GrantSSHAccess != nil && t.id != "" {
		// Short-lived access grants are best effort because launch-template
		// nodes may already trust the cluster key pair.
		if err := c.options.GrantSSHAccess(nodeCtx, t.id, t.login.user); err != nil {
			c.artifacts.RecordError(fmt.Errorf("granting SSH access to %s: %w", t.id, err))
		}
	}
	if nodeCtx.Err() != nil {
		r.skipReason = "canceled"
		if ctx.Err() == nil {
			r.skipReason = "timeout-before-ssh"
		}
		r.err = nodeCtx.Err()
		return
	}
	r.attempted = true
	r.reached, r.err = c.collect(nodeCtx, t.host, t.login.user, viaBastion, c.artifacts, r.dir)
	// A per-node timeout is a failed attempt; canceling the dump is not.
	r.unreachable = !r.reached && ctx.Err() == nil
}

// run executes the prioritized node plan. Only successfully reached nodes
// consume MaxNodes slots; control-plane nodes are always attempted even when
// MaxNodes is 0.
func (c *nodeCollector) run(ctx context.Context, plan nodePlan) {
	if plan.bastion.address != "" {
		c.artifacts.setBastion(plan.bastion)
	}
	remaining := max(0, c.options.MaxNodes)
	consolesLeft := maxConsoleOutputs
	seenDirs := make(map[string]bool)
	var consoleJobs []*nodeResult

	priorities := [][]nodeTarget{plan.special, plan.missing, plan.regular}
	for priority, targets := range priorities {
		for len(targets) > 0 {
			limit := len(targets)
			pastLimit := priority != 0 && remaining <= 0
			var skipReason string
			switch {
			case ctx.Err() != nil:
				skipReason = "canceled"
			case c.collect == nil:
				skipReason = "ssh-disabled"
			case pastLimit:
				skipReason = "max-nodes"
			case priority != 0:
				limit = min(limit, remaining)
			}

			if skipReason != "" {
				// Past MaxNodes, only unregistered instances get a console.
				if ctx.Err() != nil || (pastLimit && priority != 1) || consolesLeft == 0 || c.options.ConsoleOutput == nil {
					for _, t := range targets {
						c.record(&nodeResult{target: t, skipReason: skipReason}, false)
					}
					break
				}
				limit = min(limit, consolesLeft)
			}

			batch := make([]nodeResult, 0, limit)
			for _, t := range targets[:limit] {
				dir := t.name
				if !pastLimit && !t.registered && t.host != "" {
					dir = t.host
				}
				if !isValidNodeDir(dir) || seenDirs[dir] {
					reason := "unsafe-directory"
					if seenDirs[dir] {
						reason = "duplicate-directory"
					}
					c.artifacts.RecordError(fmt.Errorf("unsafe or duplicate node directory %q", dir))
					c.record(&nodeResult{target: t, skipReason: reason}, false)
					continue
				}
				seenDirs[dir] = true
				batch = append(batch, nodeResult{target: t, dir: dir, skipReason: skipReason})
			}
			targets = targets[limit:]

			if skipReason == "" && len(batch) > 0 {
				_ = parallel(ctx, min(nodeConcurrency, len(batch)), pointers(batch), func(r *nodeResult) error {
					c.dumpNode(ctx, r, plan.bastion)
					return nil
				})
			}

			// Allocate capped console attempts in deterministic discovery order
			// rather than worker completion order. Unregistered nodes reached
			// over SSH are uncapped because they are bounded by MaxNodes.
			for i := range batch {
				r := &batch[i]
				if !r.attempted && r.skipReason == "" {
					// Cancellation stopped parallel before this job started.
					r.skipReason = "canceled"
				}
				if r.err != nil {
					c.artifacts.RecordError(fmt.Errorf("dumping node %s: %w", r.target.name, r.err))
				}
				if r.reached {
					remaining--
				}
				wantsConsole := c.options.ConsoleOutput != nil && r.target.id != "" &&
					((!r.reached && consolesLeft > 0) || (r.reached && !r.target.registered))
				if wantsConsole {
					if !r.reached {
						consolesLeft--
					}
					consoleJobs = append(consoleJobs, r)
				} else {
					c.record(r, false)
				}
			}
		}
	}

	if len(consoleJobs) == 0 {
		return
	}

	// Fetch serial consoles with a fresh timeout: a failed SSH dial may have
	// consumed nodeDumpTimeout. Always record every attempted node even if ctx
	// is canceled mid-way through console collection.
	consoleWritten := make([]bool, len(consoleJobs))
	jobIndices := func(yield func(int) bool) {
		for i := range consoleJobs {
			if !yield(i) {
				return
			}
		}
	}
	err := parallel(ctx, min(nodeConcurrency, len(consoleJobs)), jobIndices, func(i int) error {
		r := consoleJobs[i]
		fetchCtx, cancel := context.WithTimeout(ctx, consoleOutputTimeout)
		defer cancel()

		output, err := c.options.ConsoleOutput(fetchCtx, r.target.id)
		if len(output) != 0 {
			wrote, writeErr := c.artifacts.writeLog(r.dir+"/console-output.log", bytes.NewReader(output))
			consoleWritten[i] = wrote
			err = errors.Join(err, writeErr)
		}
		if err != nil {
			return fmt.Errorf("console output of %s: %w", r.target.id, err)
		}
		return nil
	})
	c.artifacts.RecordError(err)

	for i, r := range consoleJobs {
		c.record(r, consoleWritten[i])
	}
}

func isValidNodeDir(dir string) bool {
	if !safeComponent(dir) {
		return false
	}
	switch dir {
	case "cluster-info", SummaryFileName, CloudInstanceGroupsFileName:
		return false
	}
	return true
}

func (c *nodeCollector) record(r *nodeResult, wroteConsole bool) {
	entry := nodeSummary{
		Name:     r.target.name,
		Instance: r.target.id,
		SSH: sshSummary{
			loginSummary:  r.target.login.summary(),
			Attempted:     r.attempted,
			Authenticated: r.reached,
			SkipReason:    r.skipReason,
		},
	}
	if r.reached || wroteConsole {
		entry.Directory = r.dir
	}
	switch {
	case r.reached && r.err != nil:
		entry.Status = "partial"
	case r.reached:
		entry.Status = "dumped"
	case wroteConsole:
		entry.Status = "console-only"
	case r.unreachable:
		entry.Status = "unreachable"
	case r.attempted:
		entry.Status = "canceled"
	default:
		entry.Status = "skipped"
	}
	c.artifacts.addNode(entry)
}
