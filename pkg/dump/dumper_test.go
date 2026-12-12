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
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/pkg/resources"
)

func testNode(name, providerID, internalIP string) v1.Node {
	n := v1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       v1.NodeSpec{ProviderID: providerID},
	}
	if internalIP != "" {
		n.Status.Addresses = []v1.NodeAddress{
			{Type: v1.NodeInternalIP, Address: internalIP},
		}
	}
	return n
}

func TestPlanNodes(t *testing.T) {
	tests := []struct {
		provider string
		id       string
		instance string
	}{
		{provider: "aws", id: "aws:///eu-west-1b/i-123", instance: "i-123"},
		{provider: "gce", id: "gce://project/zone/vm-name", instance: "vm-name"},
		{provider: "azure vmss", id: "azure:///subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachineScaleSets/vmss/virtualMachines/2", instance: "VMSS_2"},
		{provider: "azure single", id: "azure:///subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/A", instance: "a"},
		{provider: "openstack", id: "openstack:///2ee80e6b-8456-4373-b5b8-8bd1d9a8f58f", instance: "2ee80e6b-8456-4373-b5b8-8bd1d9a8f58f"},
		{provider: "digitalocean", id: "digitalocean://12345678", instance: "12345678"},
		{provider: "hetzner", id: "hcloud://12345678", instance: "12345678"},
		{provider: "linode", id: "linode://12345678", instance: "12345678"},
		{provider: "scaleway", id: "scaleway://fr-par-1/vm-id", instance: "vm-id"},
		{provider: "metal", id: "", instance: "registered"},
		{provider: "name fallback", id: "unknown:///other", instance: "registered"},
	}

	for _, tc := range tests {
		t.Run(tc.provider, func(t *testing.T) {
			cloud := &resources.Dump{
				Instances: []*resources.Instance{
					nil,
					{
						Name:             tc.instance,
						SSHUser:          "image",
						PrivateAddresses: []string{"", "10.0.0.2"},
					},
				},
			}
			var opts NodeOptions
			plan := opts.planNodes([]v1.Node{testNode("registered", tc.id, "")}, cloud)
			if len(plan.regular) != 1 || len(plan.missing) != 0 {
				t.Fatalf("planNodes() = %+v, want 1 regular and 0 missing", plan)
			}
			got := plan.regular[0]
			if got.id != tc.instance || got.login.user != "image" || got.host != "10.0.0.2" || !got.private || got.name != "registered" {
				t.Errorf("matched target = %+v, want id=%q user=image host=10.0.0.2 private=true name=registered", got, tc.instance)
			}
		})
	}
}

func TestPlanNodesIncompleteMetadata(t *testing.T) {
	nodes := []v1.Node{
		testNode("stale", "", "10.0.0.1"),
		testNode("new", "gce://project/zone/vm", ""),
		testNode("by-ip", "", "2001:db8::1"),
		testNode("kubernetes-only", "aws:///zone/i-new", "10.0.0.4"),
	}
	nodes[1].Labels = map[string]string{"node-role.kubernetes.io/api-server": ""}

	cloud := &resources.Dump{
		Instances: []*resources.Instance{
			{Name: "vm", PrivateAddresses: []string{"10.0.0.1"}},
			{Name: "id-ip", PrivateAddresses: []string{"2001:db8:0::1"}, PublicAddresses: []string{"203.0.113.1"}},
			{Name: "unregistered"},
			{Name: "jump", Roles: []string{"Bastion"}},
		},
	}

	var opts NodeOptions
	plan := opts.planNodes(nodes, cloud)
	if len(plan.special) != 1 || plan.special[0].id != "vm" {
		t.Fatalf("special = %+v, want single api-server matched to vm", plan.special)
	}
	if len(plan.missing) != 1 || plan.missing[0].id != "unregistered" {
		t.Fatalf("missing = %+v, want single unregistered instance", plan.missing)
	}
	if len(plan.regular) != 3 {
		t.Fatalf("len(regular) = %d, want 3", len(plan.regular))
	}
	if plan.regular[0].id == "vm" || plan.regular[0].host != "" {
		t.Errorf("stale node targets replacement instance vm: %+v", plan.regular[0])
	}
	if plan.regular[1].id != "id-ip" || plan.regular[1].host != "203.0.113.1" || plan.regular[1].private {
		t.Errorf("IP fallback target = %+v, want id-ip with public address", plan.regular[1])
	}
	if plan.regular[2].id != "i-new" {
		t.Errorf("ProviderID fallback target = %+v, want i-new", plan.regular[2])
	}

	k8sOnlyPlan := opts.planNodes(nodes, nil)
	if len(k8sOnlyPlan.special) != 1 || len(k8sOnlyPlan.regular) != 3 {
		t.Fatalf("planNodes(nil cloud) = %+v, want 1 special and 3 regular", k8sOnlyPlan)
	}

	groups := []CloudInstanceGroupDump{
		{
			Instances: []CloudInstanceDump{
				{ID: "unregistered", PrivateIP: "10.1.1.1"},
				{ID: "group-only", ExternalIP: "203.0.113.3"},
			},
		},
	}
	opts.Groups = groups
	missing := opts.planNodes(nodes, cloud).missing
	if len(missing) != 2 || missing[0].host != "10.1.1.1" || missing[1].host != "203.0.113.3" {
		t.Fatalf("withGroupInstances() missing = %+v, want addresses for both instances", missing)
	}
	if len(cloud.Instances[2].PrivateAddresses) != 0 {
		t.Fatal("withGroupInstances() mutated input cloud dump")
	}
}

func TestDumpGCEGroupSelfLink(t *testing.T) {
	a, dir := nodeArtifacts(t)
	cloud := &resources.Dump{Instances: []*resources.Instance{{Name: "vm"}}}
	groups := []CloudInstanceGroupDump{{InstanceGroup: "workers", Instances: []CloudInstanceDump{{
		ID:        "https://www.googleapis.com/compute/v1/projects/p/zones/z/instances/vm",
		PrivateIP: "10.0.0.1",
	}}}}
	nodes := []v1.Node{testNode("registered", "gce://p/z/vm", "")}
	collector := nodeCollector{
		artifacts: a,
		options: NodeOptions{
			MaxNodes: 1, Timeout: time.Second, Groups: groups, Provider: kops.CloudProviderGCE,
			GroupImages: map[string]string{"workers": "projects/rocky-linux-cloud/global/images/rocky-linux-9"},
		},
		collect: func(_ context.Context, host, user string, _ bool, a *Artifacts, folder string) (bool, error) {
			_, err := a.writeLog(folder+"/journal.log", strings.NewReader(user+"@"+host))
			return true, err
		},
	}
	collector.run(t.Context(), collector.options.planNodes(nodes, cloud))
	checkNodeFile(t, dir, "registered/journal.log", "admin@10.0.0.1")
}

func TestDumpReplacementKeepsUnregisteredConsole(t *testing.T) {
	a, dir := nodeArtifacts(t)
	nodes := []v1.Node{testNode("stale", "aws:///zone/i-old", "10.0.0.1")}
	cloud := &resources.Dump{Instances: []*resources.Instance{{
		Name: "i-new", PrivateAddresses: []string{"10.0.0.1"},
	}}}
	a.DumpAllNodes(t.Context(), nodes, cloud, NodeOptions{
		MaxNodes: 0,
		ConsoleOutput: func(_ context.Context, id string) ([]byte, error) {
			return []byte(id), nil
		},
	})
	checkNodeFile(t, dir, "i-new/console-output.log", "i-new")
}

func TestDumpControlPlaneWithoutAPI(t *testing.T) {
	a, dir := nodeArtifacts(t)
	cloud := &resources.Dump{Instances: []*resources.Instance{
		{Name: "worker", PrivateAddresses: []string{"10.0.0.1"}},
		{Name: "cp", Roles: []string{"control-plane"}, PrivateAddresses: []string{"10.0.0.2"}},
		{Name: "api", Roles: []string{"APIServer"}, PrivateAddresses: []string{"10.0.0.3"}},
	}}
	collector := nodeCollector{
		artifacts: a,
		options:   NodeOptions{MaxNodes: 0, Timeout: time.Second, SSHUser: "admin"},
		collect: func(_ context.Context, host, _ string, _ bool, a *Artifacts, folder string) (bool, error) {
			if host == "10.0.0.1" {
				t.Error("attempted worker despite zero node limit")
			}
			_, err := a.writeLog(folder+"/journal.log", strings.NewReader(host))
			return true, err
		},
	}
	collector.run(t.Context(), collector.options.planNodes(nil, cloud))
	for _, host := range []string{"10.0.0.2", "10.0.0.3"} {
		checkNodeFile(t, dir, host+"/journal.log", host)
	}
}

func TestDumpMixedDistributionUsers(t *testing.T) {
	a, root := nodeArtifacts(t)
	nodes := []v1.Node{
		testNode("control", "aws:///zone/i-cp", "10.0.0.1"),
		testNode("debian", "aws:///zone/i-deb", "10.0.0.2"),
		testNode("flatcar", "aws:///zone/i-flat", "10.0.0.3"),
		testNode("rocky", "aws:///zone/i-rocky", "10.0.0.4"),
	}
	nodes[0].Status.NodeInfo.OSImage = "Ubuntu 24.04 LTS"
	nodes[1].Status.NodeInfo.OSImage = "Debian GNU/Linux 13 (trixie)"
	nodes[2].Status.NodeInfo.OSImage = "Flatcar Container Linux by Kinvolk"
	nodes[3].Labels = map[string]string{kops.NodeLabelInstanceGroup: "rocky"}
	cloud := &resources.Dump{Instances: []*resources.Instance{
		{Name: "i-cp", Roles: []string{"control-plane"}, SSHUser: "custom", SSHUserSource: resources.SSHUserInstanceMetadata},
		{Name: "i-deb"},
	}}
	collector := nodeCollector{
		artifacts: a,
		options: NodeOptions{
			Provider: kops.CloudProviderAWS, Timeout: time.Second, MaxNodes: 5,
			GroupImages: map[string]string{"new-image": "amazon/al2023-ami", "rocky": "rockylinux/custom", "jump": "ubuntu/image"},
			Groups: []CloudInstanceGroupDump{
				{InstanceGroup: "new-image", Instances: []CloudInstanceDump{{ID: "i-deb"}, {ID: "i-new", PrivateIP: "10.0.0.5"}}},
				{InstanceGroup: "jump", Instances: []CloudInstanceDump{{ID: "i-jump", Roles: []string{"Bastion"}, ExternalIP: "203.0.113.1"}}},
			},
		},
		collect: func(_ context.Context, host, user string, via bool, a *Artifacts, dir string) (bool, error) {
			if !via {
				t.Errorf("expected %s to use the bastion", host)
			}
			_, err := a.writeLog(dir+"/journal.log", strings.NewReader(user+"@"+host))
			return true, err
		},
	}
	plan := collector.options.planNodes(nodes, cloud)
	if plan.bastion != (jumpHost{"203.0.113.1", sshLogin{"ubuntu", "group-image"}}) {
		t.Fatalf("bastion = %+v, want Ubuntu jump host", plan.bastion)
	}
	collector.run(t.Context(), plan)
	checkNodeFile(t, root, "control/journal.log", "custom@10.0.0.1")
	checkNodeFile(t, root, "debian/journal.log", "admin@10.0.0.2")
	checkNodeFile(t, root, "flatcar/journal.log", "core@10.0.0.3")
	checkNodeFile(t, root, "rocky/journal.log", "rocky@10.0.0.4")
	checkNodeFile(t, root, "10.0.0.5/journal.log", "ec2-user@10.0.0.5")
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	s := readSummary(t, root)
	if s.Bastion == nil || s.Bastion.User != "ubuntu" || s.Bastion.Source != "group-image" || s.Bastion.Confidence != "low" {
		t.Errorf("unexpected bastion login: %+v", s.Bastion)
	}
	want := map[string]loginSummary{
		"control": {User: "custom", Source: "instance-metadata", Confidence: "high"},
		"debian":  {User: "admin", Source: "node-os", Confidence: "low"},
		"flatcar": {User: "core", Source: "node-os", Confidence: "low"},
		"rocky":   {User: "rocky", Source: "group-image", Confidence: "low"},
		"i-new":   {User: "ec2-user", Source: "group-image", Confidence: "low"},
	}
	for _, node := range s.Nodes {
		if node.SSH.loginSummary != want[node.Name] || !node.SSH.Authenticated {
			t.Errorf("%s SSH = %+v, want authenticated with %+v", node.Name, node.SSH, want[node.Name])
		}
		delete(want, node.Name)
	}
	if len(want) != 0 {
		t.Errorf("missing node logins %v", want)
	}
}

func TestNodeSSHUserWithoutInventory(t *testing.T) {
	for _, tc := range []struct {
		provider           kops.CloudProviderID
		image, admin, want string
	}{
		{kops.CloudProviderAWS, "Ubuntu 24.04.1 LTS", "", "ubuntu"},
		{kops.CloudProviderAWS, "Red Hat Enterprise Linux 9.1 (Plow)", "", "ec2-user"},
		{kops.CloudProviderAWS, "Amazon Linux 2027.0.20260903", "", "ec2-user"},
		{kops.CloudProviderAWS, "CentOS Stream 10", "", "centos"},
		{kops.CloudProviderAWS, "Rocky Linux 9.4 (Blue Onyx)", "", "rocky"},
		{kops.CloudProviderGCE, "Ubuntu 24.04 LTS", "", "ubuntu"},
		{kops.CloudProviderGCE, "Rocky Linux 9.4 (Blue Onyx)", "", "admin"},
		{kops.CloudProviderGCE, "", "", ""},
		{kops.CloudProviderAzure, "Ubuntu 24.04 LTS", "azure-admin", "azure-admin"},
		{kops.CloudProviderDO, "Ubuntu 24.04 LTS", "", "root"},
		{kops.CloudProviderOpenstack, "Debian GNU/Linux 12 (bookworm)", "", "debian"},
		{kops.CloudProviderOpenstack, "Red Hat Enterprise Linux 9.1 (Plow)", "", "cloud-user"},
	} {
		opts := NodeOptions{Provider: tc.provider, SSHConfig: &ssh.ClientConfig{User: tc.admin}}
		node := testNode("vm", "", "10.0.0.1")
		node.Status.NodeInfo.OSImage = tc.image
		plan := opts.planNodes([]v1.Node{node}, nil)
		if got := plan.regular[0].login.user; got != tc.want {
			t.Errorf("%s %q: user = %q, want %q", tc.provider, tc.image, got, tc.want)
		}
	}
}

func TestDumpUnknownSSHUser(t *testing.T) {
	for _, bastion := range []bool{false, true} {
		t.Run(fmt.Sprintf("bastion=%t", bastion), func(t *testing.T) {
			a, dir := nodeArtifacts(t)
			cloud := &resources.Dump{Instances: []*resources.Instance{{Name: "i-node", PrivateAddresses: []string{"10.0.0.1"}}}}
			want := "cannot determine SSH user; specify --ssh-user"
			if bastion {
				cloud.Instances[0].SSHUser = "core"
				cloud.Instances = append(cloud.Instances, &resources.Instance{Name: "bastion", PublicAddresses: []string{"203.0.113.1"}})
				want = "cannot determine SSH user for bastion 203.0.113.1; specify --ssh-user"
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a.DumpAllNodes(ctx, nil, cloud, NodeOptions{
				SSHConfig: &ssh.ClientConfig{}, MaxNodes: 1, Timeout: time.Second,
				GrantSSHAccess: func(_ context.Context, id, user string) error {
					cancel()
					t.Errorf("unexpected access grant to %s for %q", id, user)
					return nil
				},
				ConsoleOutput: func(context.Context, string) ([]byte, error) {
					return []byte("boot"), nil
				},
			})
			if err := a.Close(); err != nil {
				t.Fatal(err)
			}
			s := readSummary(t, dir)
			if !strings.Contains(strings.Join(s.Errors, "\n"), want) || s.NodeCounts["console-only"] != 1 {
				t.Errorf("expected actionable error and console-only result, got %+v", s)
			}
			reason := "unknown-user"
			if bastion {
				reason = "unknown-bastion-user"
			}
			if c := s.NodeCoverage; c.Discovered != 1 || c.SkippedByReason[reason] != 1 || c.Attempted != 0 || c.Failed != 0 {
				t.Errorf("missing SSH account should skip, not fail: %+v", c)
			}
			if len(s.Nodes) != 1 || s.Nodes[0].SSH.SkipReason != reason || s.Nodes[0].SSH.Attempted {
				t.Errorf("missing skip details for console-only node: %+v", s.Nodes)
			}
			checkNodeFile(t, dir, "10.0.0.1/console-output.log", "boot")
		})
	}
}

func TestBastionSelection(t *testing.T) {
	cloud := &resources.Dump{
		Instances: []*resources.Instance{
			nil,
			{Name: "i-cp-private", Roles: []string{"ControlPlane"}, SSHUser: "wrong"},
			{Name: "i-cp-public", Roles: []string{"ControlPlane"}, PublicAddresses: []string{"203.0.113.1"}, SSHUser: "admin"},
			{Name: "no-address-bastion"},
		},
	}

	var opts NodeOptions
	check := func(wantAddr, wantUser string) {
		t.Helper()
		got := opts.planNodes(nil, cloud).bastion
		if got.address != wantAddr || got.login.user != wantUser {
			t.Errorf("bastion = %+v, want (%q, %q)", got, wantAddr, wantUser)
		}
	}

	// Falls back to the first publicly reachable control-plane node.
	check("203.0.113.1", "admin")

	// Never use a different instance's login for a public bastion.
	cloud.Instances = append(cloud.Instances,
		&resources.Instance{Name: "i-bastion-1", Roles: []string{"bastion"}, PublicAddresses: []string{"203.0.113.2"}},
		&resources.Instance{Name: "i-bastion-2", Roles: []string{"bastion"}, SSHUser: "jump"},
	)
	check("203.0.113.2", "")
	cloud.Instances[5].PublicAddresses = []string{"203.0.113.4"}
	check("203.0.113.4", "jump")

	// A load balancer requires a common login across its backends.
	cloud.LoadBalancers = []*resources.LoadBalancer{
		nil,
		{Name: "Bastion-lb", DNSName: "lb.example"},
	}
	check("lb.example", "")
	cloud.Instances[3].SSHUser = "jump"
	cloud.Instances[4].SSHUser = "jump"
	check("lb.example", "jump")
	cloud.Instances[4].SSHUser = "admin"
	check("lb.example", "")
	opts.SSHUser = "ubuntu"
	check("lb.example", "ubuntu")
	opts.SSHUser = ""

	// Name-based bastion discovery works when role labels are absent.
	cloud.LoadBalancers = nil
	cloud.Instances = cloud.Instances[:4]
	cloud.Instances[3].PublicAddresses = []string{"203.0.113.3"}
	check("203.0.113.3", "jump")
}

func TestDumpAllNodesPriorityUsersAndPartialResults(t *testing.T) {
	for _, override := range []string{"", "ubuntu", "custom"} {
		t.Run("override="+override, func(t *testing.T) {
			dir := t.TempDir()
			a, err := NewArtifacts(dir)
			if err != nil {
				t.Fatal(err)
			}

			collector := nodeCollector{
				artifacts: a,
				options: NodeOptions{
					MaxNodes: 2,
					Timeout:  time.Second,
					SSHUser:  override,
				},
			}

			var attempts, grants []string
			collector.options.GrantSSHAccess = func(_ context.Context, id, user string) error {
				grants = append(grants, id+":"+user)
				return errors.New("EIC unavailable")
			}
			collector.collect = func(_ context.Context, host, user string, via bool, a *Artifacts, nodeDir string) (bool, error) {
				attempts = append(attempts, host+":"+user)
				if via != strings.HasPrefix(host, "10.") {
					t.Errorf("viaBastion(%s) = %t, want %t", host, via, strings.HasPrefix(host, "10."))
				}
				if host == "10.0.0.2" {
					return false, errors.New("connection refused")
				}
				_, err := a.writeLog(nodeDir+"/journal.log", strings.NewReader("journal"))
				if host == "10.0.0.3" {
					return true, errors.New("interrupted")
				}
				return true, err
			}
			collector.options.ConsoleOutput = func(_ context.Context, _ string) ([]byte, error) {
				return []byte("\x1b[31mboot\x1b[m\x00\nAWS_SECRET_ACCESS_KEY=hidden"), nil
			}

			nodes := []v1.Node{
				testNode("worker", "", "10.0.0.4"),
				testNode("cp", "aws:///zone/i-cp", "10.0.0.1"),
			}
			nodes[1].Labels = map[string]string{"node-role.kubernetes.io/master": ""}

			cloud := &resources.Dump{
				Instances: []*resources.Instance{
					{Name: "i-cp", SSHUser: "admin", PublicAddresses: []string{"203.0.113.1"}},
					{Name: "i-bad", SSHUser: "ec2-user", PrivateAddresses: []string{"10.0.0.2"}},
					{Name: "i-partial", SSHUser: "core", PrivateAddresses: []string{"10.0.0.3"}},
					{Name: "i-overflow", PrivateAddresses: []string{"10.0.0.5"}},
				},
			}

			collector.run(t.Context(), collector.options.planNodes(nodes, cloud))
			if err := a.Close(); err != nil {
				t.Fatal(err)
			}

			users := []string{"admin", "ec2-user", "core"}
			if override != "" {
				users = []string{override, override, override}
			}
			wantAttempts := []string{"203.0.113.1:" + users[0], "10.0.0.2:" + users[1], "10.0.0.3:" + users[2]}
			wantGrants := []string{"i-cp:" + users[0], "i-bad:" + users[1], "i-partial:" + users[2]}
			if !slices.Equal(attempts, wantAttempts) {
				t.Fatalf("SSH attempts = %v, want %v", attempts, wantAttempts)
			}
			if !slices.Equal(grants, wantGrants) {
				t.Fatalf("SSH access grants = %v, want %v", grants, wantGrants)
			}

			s := readSummary(t, dir)
			if s.NodeCounts["dumped"] != 1 || s.NodeCounts["partial"] != 1 || s.NodeCounts["console-only"] != 2 {
				t.Fatalf("NodeCounts = %v, want dumped=1 partial=1 console-only=2", s.NodeCounts)
			}
			c := s.NodeCoverage
			if c.Discovered != 5 || c.Attempted != 3 || c.Authenticated != 2 || c.Partial != 1 || c.Failed != 1 || c.Skipped != 2 || c.SkippedByReason["max-nodes"] != 2 {
				t.Errorf("SSH coverage = %+v, want 2 authenticated (1 partial), 1 failed, 2 skipped", c)
			}
			for _, node := range s.Nodes {
				if override != "" && (node.SSH.User != override || node.SSH.Source != "override" || node.SSH.Confidence != "high") {
					t.Errorf("lost explicit override on %q: %+v", node.Name, node.SSH)
				}
				switch node.Name {
				case "i-bad":
					if node.Status != "console-only" || !node.SSH.Attempted || node.SSH.Authenticated || node.SSH.SkipReason != "" {
						t.Errorf("failed SSH hidden by console output: %+v", node)
					}
				case "worker", "i-overflow":
					if node.SSH.SkipReason != "max-nodes" || node.SSH.Attempted {
						t.Errorf("missing node limit reason: %+v", node)
					}
				}
			}
			for _, folder := range []string{"10.0.0.2", "10.0.0.3", "i-overflow"} {
				checkNodeFile(t, dir, folder+"/console-output.log", "boot\nAWS_SECRET_ACCESS_KEY=[REDACTED]")
			}
			if _, err := os.Stat(filepath.Join(dir, "cp", "console-output.log")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected console output for healthy registered node: stat err = %v", err)
			}
		})
	}
}

func TestDumpAllNodesConsoleLimits(t *testing.T) {
	tests := []struct {
		name       string
		limit      int
		sshOK      bool
		fetchError bool
		wantCount  int
	}{
		{name: "unreachable", limit: 500, sshOK: false, wantCount: 5},
		{name: "healthy", limit: 500, sshOK: true, wantCount: 10},
		{name: "failed fetch counts", limit: 500, sshOK: false, fetchError: true, wantCount: 5},
		{name: "past limit", limit: 1, sshOK: true, wantCount: 6},
		{name: "zero", limit: 0, sshOK: true, wantCount: 5},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, root := nodeArtifacts(t)
			collector := nodeCollector{
				artifacts: a,
				options:   NodeOptions{MaxNodes: tc.limit, Timeout: time.Second, SSHUser: "admin"},
			}

			var mu sync.Mutex
			var fetched []string
			collector.options.ConsoleOutput = func(ctx context.Context, id string) ([]byte, error) {
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > consoleOutputTimeout {
					t.Errorf("console context missing timeout within %v", consoleOutputTimeout)
				}
				mu.Lock()
				fetched = append(fetched, id)
				mu.Unlock()
				if tc.fetchError {
					return nil, errors.New("denied")
				}
				return []byte(id), nil
			}
			collector.collect = func(context.Context, string, string, bool, *Artifacts, string) (bool, error) {
				if !tc.sshOK {
					return false, errors.New("failed to dial")
				}
				return true, nil
			}

			var cloud resources.Dump
			var ids []string
			for i := range 10 {
				id := fmt.Sprintf("vm-%d", i)
				ids = append(ids, id)
				cloud.Instances = append(cloud.Instances, &resources.Instance{
					Name:            id,
					PublicAddresses: []string{fmt.Sprintf("203.0.113.%d", i+1)},
				})
			}

			collector.run(t.Context(), collector.options.planNodes(nil, &cloud))
			slices.Sort(fetched)
			if !slices.Equal(fetched, ids[:tc.wantCount]) {
				t.Fatalf("fetched consoles = %v, want %v", fetched, ids[:tc.wantCount])
			}
			if tc.fetchError {
				if files, err := os.ReadDir(root); err != nil || len(files) != 0 {
					t.Fatalf("failed console fetches created artifacts: files=%v err=%v", files, err)
				}
			}
		})
	}
}

func TestDumpAllNodesConsoleWithoutSSH(t *testing.T) {
	a, dir := nodeArtifacts(t)
	opts := NodeOptions{
		MaxNodes: 10,
		ConsoleOutput: func(_ context.Context, id string) ([]byte, error) {
			if id == "empty" {
				return nil, nil
			}
			return []byte("boot"), nil
		},
	}
	cloud := &resources.Dump{
		Instances: []*resources.Instance{
			{Name: "no-address"},
			{Name: "empty"},
			{Name: "../unsafe"},
		},
	}
	a.DumpAllNodes(t.Context(), []v1.Node{testNode("registered", "aws:///zone/id", "10.0.0.1")}, cloud, opts)

	checkNodeFile(t, dir, "no-address/console-output.log", "boot")
	checkNodeFile(t, dir, "registered/console-output.log", "boot")
	if files, err := os.ReadDir(dir); err != nil || len(files) != 2 {
		t.Fatalf("artifacts dir entries = %v (err=%v), want 2 node directories", files, err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	s := readSummary(t, dir)
	if len(s.Nodes) != 4 || s.NodeCounts["console-only"] != 2 || s.NodeCounts["skipped"] != 2 {
		t.Errorf("disabled SSH should distinguish saved consoles from skipped nodes: %+v", s.Nodes)
	}
	if c := s.NodeCoverage; c.Skipped != 4 || c.SkippedByReason["ssh-disabled"] != 3 || c.SkippedByReason["unsafe-directory"] != 1 {
		t.Errorf("disabled SSH coverage: %+v", c)
	}
}

// TestDumpAllNodesRecordsNodesOnConsoleCancel verifies that canceling ctx during
// console collection still records every already-attempted node in summary.
func TestDumpAllNodesRecordsNodesOnConsoleCancel(t *testing.T) {
	dir := t.TempDir()
	a, err := NewArtifacts(dir)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	collector := nodeCollector{
		artifacts: a,
		options: NodeOptions{
			MaxNodes: 10,
			SSHUser:  "admin",
			Timeout:  time.Second,
			ConsoleOutput: func(ctx context.Context, _ string) ([]byte, error) {
				cancel()
				return nil, ctx.Err()
			},
		},
		collect: func(_ context.Context, host, _ string, _ bool, _ *Artifacts, _ string) (bool, error) {
			return host == "203.0.113.1", nil
		},
	}

	cloud := &resources.Dump{
		Instances: []*resources.Instance{
			{Name: "vm-1", PublicAddresses: []string{"203.0.113.1"}},
			{Name: "vm-2", PublicAddresses: []string{"203.0.113.2"}},
			{Name: "vm-3", PublicAddresses: []string{"203.0.113.3"}},
		},
	}
	collector.run(ctx, collector.options.planNodes(nil, cloud))
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}

	s := readSummary(t, dir)
	if len(s.Nodes) != 3 {
		t.Fatalf("len(Nodes) = %d, want 3 recorded nodes: %+v", len(s.Nodes), s.Nodes)
	}
	if s.NodeCounts["dumped"] != 1 || s.NodeCounts["unreachable"] != 2 {
		t.Fatalf("NodeCounts = %v, want dumped=1 unreachable=2", s.NodeCounts)
	}
}

func TestNodeWorkersCancelAndBound(t *testing.T) {
	a, dir := nodeArtifacts(t)
	collector := nodeCollector{
		artifacts: a,
		options:   NodeOptions{MaxNodes: 0, Timeout: time.Second},
	}

	var started atomic.Int32
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	collector.collect = func(ctx context.Context, _, _ string, _ bool, _ *Artifacts, _ string) (bool, error) {
		if started.Add(1) == nodeConcurrency {
			cancel()
		}
		<-ctx.Done()
		return false, ctx.Err()
	}

	var plan nodePlan
	for i := range 20 {
		plan.special = append(plan.special, nodeTarget{
			name:       fmt.Sprint(i),
			host:       "10.0.0.1",
			login:      sshLogin{"admin", "override"},
			registered: true,
		})
	}
	collector.run(ctx, plan)
	if got := started.Load(); got != nodeConcurrency {
		t.Fatalf("started workers = %d, want %d", got, nodeConcurrency)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	s := readSummary(t, dir)
	if s.NodeCounts["unreachable"] != 0 || s.NodeCounts["canceled"] != nodeConcurrency {
		t.Errorf("canceled and unscheduled nodes reported incorrectly: %v", s.NodeCounts)
	}
	if c := s.NodeCoverage; c.Discovered != 20 || c.Attempted != nodeConcurrency || c.Failed != nodeConcurrency || c.SkippedByReason["canceled"] != 20-nodeConcurrency {
		t.Errorf("canceled SSH coverage: %+v", c)
	}
}

func TestDumpSkippedNodesHaveDistinctReasons(t *testing.T) {
	a, dir := nodeArtifacts(t)
	// A stale control plane Node and the replacement VM have the same
	// name but distinct provider IDs. Neither has a usable address.
	stale := testNode("vm", "gce://p/z/old", "")
	stale.Labels = map[string]string{"node-role.kubernetes.io/control-plane": ""}
	cloud := &resources.Dump{Instances: []*resources.Instance{{Name: "vm"}}}
	a.DumpAllNodes(t.Context(), []v1.Node{stale}, cloud, NodeOptions{SSHConfig: &ssh.ClientConfig{}, SSHUser: "ops", MaxNodes: 2})
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	s := readSummary(t, dir)
	if len(s.Nodes) != 2 || s.NodeCoverage.Skipped != 2 || s.NodeCoverage.Attempted != 0 {
		t.Fatalf("same-name nodes should each have a result: %+v", s)
	}
	want := map[string]string{"old": "no-address", "vm": "duplicate-directory"}
	for _, n := range s.Nodes {
		if n.SSH.SkipReason != want[n.Instance] || n.Directory != "" || n.Status != "skipped" {
			t.Errorf("got %+v, want skipped with reason %q and no directory", n, want[n.Instance])
		}
	}
}

func BenchmarkNodeMatching(b *testing.B) {
	var nodes []v1.Node
	cloud := &resources.Dump{}
	for i := range 100 {
		name := fmt.Sprintf("worker-%04d", i)
		nodes = append(nodes, testNode(name, "", fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)))
		cloud.Instances = append(cloud.Instances, &resources.Instance{Name: name})
	}

	b.Run("legacy-name-scan", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			var matched []*v1.Node
			for _, vm := range cloud.Instances {
				for _, n := range nodes {
					if n.Name == vm.Name {
						matched = append(matched, &n)
					}
				}
			}
			if len(matched) != len(nodes) {
				b.Fatal("missing matches")
			}
		}
	})

	b.Run("indexed-plan", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			var opts NodeOptions
			if got := opts.planNodes(nodes, cloud); len(got.regular) != len(nodes) {
				b.Fatal("missing matches")
			}
		}
	})
}
