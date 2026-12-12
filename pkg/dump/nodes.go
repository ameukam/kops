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
	"cmp"
	"net/netip"
	"slices"
	"strings"

	v1 "k8s.io/api/core/v1"
	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/pkg/resources"
	"k8s.io/kops/upup/pkg/fi/cloudup/awsup/ami"
	"k8s.io/kops/upup/pkg/fi/cloudup/gce"
	"k8s.io/kops/util/pkg/distributions"
)

// providerInstance extracts the cloud instance identifier from a Kubernetes
// Node.Spec.ProviderID across all cloud providers supported by kOps. For Azure
// VM Scale Sets, the trailing ordinal is only unique within its scale set, so
// it returns "<vmssName>_<instanceID>" matching resources.Instance.Name.
func providerInstance(id string) string {
	id = strings.TrimRight(id, "/")
	if id == "" || strings.HasSuffix(id, ":") {
		return ""
	}
	tail := id[strings.LastIndexByte(id, '/')+1:]
	if strings.HasPrefix(strings.ToLower(id), "azure://") {
		parts := strings.Split(id, "/")
		n := len(parts)
		if n >= 4 &&
			strings.EqualFold(parts[n-4], "virtualMachineScaleSets") &&
			strings.EqualFold(parts[n-2], "virtualMachines") {
			return parts[n-3] + "_" + tail
		}
	}
	return tail
}

// withGroupInstances enriches cloud with instances or missing IP/role metadata
// reported by CloudInstanceGroups without mutating cloud or changing its stdout
// representation. Keep the desired group image separate from observed data.
func (o *NodeOptions) withGroupInstances(cloud *resources.Dump) (*resources.Dump, map[string]string) {
	groups := o.Groups
	if len(groups) == 0 {
		return cloud, nil
	}

	var out resources.Dump
	if cloud != nil {
		out = *cloud
		out.Instances = slices.Clone(cloud.Instances)
	}

	indices := make(map[string]int, len(out.Instances))
	for i, instance := range out.Instances {
		if instance != nil && instance.Name != "" {
			indices[strings.ToLower(instance.Name)] = i
		}
	}

	var images map[string]string
	for i := range groups {
		image := o.GroupImages[groups[i].InstanceGroup]
		if image != "" && images == nil {
			images = make(map[string]string)
		}
		for j := range groups[i].Instances {
			m := &groups[i].Instances[j]
			// GCE reports a Compute self-link in the group and the short
			// VM name in the inventory. Keep the report's ID unchanged.
			name := m.ID
			if _, vm, ok := strings.Cut(name, "/instances/"); ok {
				name = vm
			}
			if name == "" {
				continue
			}
			key := strings.ToLower(name)
			if image != "" {
				images[key] = image
			}
			index, found := indices[key]
			if found {
				current := out.Instances[index]
				if (m.PrivateIP == "" || len(current.PrivateAddresses) > 0) &&
					(m.ExternalIP == "" || len(current.PublicAddresses) > 0) &&
					(len(m.Roles) == 0 || len(current.Roles) > 0) {
					continue
				}
			}

			instance := resources.Instance{Name: name}
			if found {
				instance = *out.Instances[index]
			}
			if len(instance.PrivateAddresses) == 0 && m.PrivateIP != "" {
				instance.PrivateAddresses = []string{m.PrivateIP}
			}
			if len(instance.PublicAddresses) == 0 && m.ExternalIP != "" {
				instance.PublicAddresses = []string{m.ExternalIP}
			}
			if len(instance.Roles) == 0 {
				instance.Roles = m.Roles
			}

			if found {
				out.Instances[index] = &instance
			} else {
				indices[key] = len(out.Instances)
				out.Instances = append(out.Instances, &instance)
			}
		}
	}
	return &out, images
}

func firstAddress(addrs []string) string {
	for _, addr := range addrs {
		if ip, err := netip.ParseAddr(addr); err == nil && !ip.IsUnspecified() {
			return addr
		}
	}
	return ""
}

func isControlPlaneOrAPIServer(n *v1.Node, instance *resources.Instance) bool {
	if n != nil {
		for _, role := range []string{"master", "control-plane", "api-server"} {
			if _, ok := n.Labels["node-role.kubernetes.io/"+role]; ok {
				return true
			}
		}
	}
	if instance != nil {
		for _, role := range instance.Roles {
			switch strings.ToLower(role) {
			case "master", "controlplane", "control-plane", "apiserver", "api-server":
				return true
			}
		}
	}
	return false
}

func isBastion(instance *resources.Instance) bool {
	for _, role := range instance.Roles {
		if strings.EqualFold(role, "bastion") {
			return true
		}
	}
	return strings.Contains(strings.ToLower(instance.Name), "bastion")
}

type sshLogin struct {
	user   string
	source string
}

// resolveLogin keeps the selected account and its evidence together, including
// when a public control plane is used as the jump host for other nodes.
func (o *NodeOptions) resolveLogin(n *v1.Node, instance *resources.Instance, images map[string]string) sshLogin {
	if o.SSHUser != "" {
		return sshLogin{o.SSHUser, "override"}
	}
	if instance != nil && instance.SSHUser != "" {
		return sshLogin{instance.SSHUser, cmp.Or(instance.SSHUserSource, "inventory")}
	}
	if o.SSHConfig != nil && o.SSHConfig.User != "" {
		return sshLogin{o.SSHConfig.User, "provider-config"}
	}
	switch o.Provider {
	case kops.CloudProviderAzure:
		// Azure provisions an administrator independently of the distro.
		return sshLogin{}
	case kops.CloudProviderDO, kops.CloudProviderHetzner, kops.CloudProviderLinode, kops.CloudProviderScaleway:
		return sshLogin{"root", resources.SSHUserProviderDefault}
	}

	var image, osImage string
	if instance != nil && len(images) != 0 {
		image = images[strings.ToLower(instance.Name)]
	}
	if n != nil {
		osImage = n.Status.NodeInfo.OSImage
		if image == "" {
			image = o.GroupImages[n.Labels[kops.NodeLabelInstanceGroup]]
		}
	}
	if o.Provider == kops.CloudProviderGCE {
		// The template registers keys by image name, not guest OS. A custom
		// Ubuntu-based image can register "admin" rather than "ubuntu".
		if image != "" {
			return sshLogin{gce.SSHUsernameForImage(image), "group-image"}
		}
		if osImage != "" {
			return sshLogin{gce.SSHUsernameForImage(osImage), "node-os"}
		}
		return sshLogin{}
	}

	// Elsewhere the running distribution is a better hint than the desired
	// image, which may have changed during a rolling update.
	source := "node-os"
	user := distributions.DefaultSSHUser(osImage)
	if user == "" && image != "" {
		source = "group-image"
		if owner, name, ok := strings.Cut(image, "/"); ok && o.Provider == kops.CloudProviderAWS {
			user = ami.SSHUser(owner, name)
		} else {
			user = distributions.DefaultSSHUser(image)
		}
	}
	if user == "" {
		return sshLogin{}
	}
	if o.Provider == kops.CloudProviderOpenstack {
		switch user {
		case "admin":
			user = "debian"
		case "ec2-user":
			user = "cloud-user"
		}
	}
	return sshLogin{user, source}
}

type jumpHost struct {
	address string
	login   sshLogin
}

// Prefer a host with a known login, keeping its address and user together.
func (h *jumpHost) consider(address string, login sshLogin) {
	if address != "" && (h.address == "" || (h.login.user == "" && login.user != "")) {
		*h = jumpHost{address: address, login: login}
	}
}

// findBastion prefers a load balancer to a public bastion instance. A load
// balancer can route to any backend, so they must agree on the login.
func (o *NodeOptions) findBastion(cloud *resources.Dump, images map[string]string) jumpHost {
	var lb, direct jumpHost
	for _, balancer := range cloud.LoadBalancers {
		if balancer == nil || balancer.DNSName == "" || !strings.Contains(strings.ToLower(balancer.Name), "bastion") {
			continue
		}
		if lb.address == "" || balancer.DNSName < lb.address {
			lb.address = balancer.DNSName
		}
	}
	for _, instance := range cloud.Instances {
		if instance == nil || !isBastion(instance) {
			continue
		}
		login := o.resolveLogin(nil, instance, images)
		if lb.address == "" {
			direct.consider(firstAddress(instance.PublicAddresses), login)
			continue
		}
		if login.user == "" || (lb.login.user != "" && login.user != lb.login.user) {
			return jumpHost{address: lb.address}
		}
		if lb.login.user != "" && lb.login.source != login.source {
			login.source = "mixed-backends"
		}
		lb.login = login
	}
	if lb.address == "" {
		return direct
	}
	if lb.login.user == "" {
		lb.login = o.resolveLogin(nil, nil, nil)
	}
	return lb
}

type nodeTarget struct {
	name       string
	id         string
	host       string
	login      sshLogin
	private    bool
	registered bool
}

func buildNodeTarget(n *v1.Node, instance *resources.Instance, byIP map[netip.Addr]*resources.Instance) nodeTarget {
	var t nodeTarget
	var external, internal string
	if n != nil {
		t.registered = true
		t.name = n.Name
		t.id = providerInstance(n.Spec.ProviderID)
		for _, addr := range n.Status.Addresses {
			ip, err := netip.ParseAddr(addr.Address)
			if err != nil || ip.IsUnspecified() {
				continue
			}
			// A stale Node can still advertise the address of a replacement.
			if owner := byIP[ip.Unmap()]; owner != nil && owner != instance {
				continue
			}
			switch addr.Type {
			case v1.NodeExternalIP:
				external = cmp.Or(external, addr.Address)
			case v1.NodeInternalIP:
				internal = cmp.Or(internal, addr.Address)
			}
		}
	}
	if instance != nil {
		t.id = cmp.Or(instance.Name, t.id)
		if external == "" {
			external = firstAddress(instance.PublicAddresses)
		}
		if internal == "" {
			internal = firstAddress(instance.PrivateAddresses)
		}
	}
	t.host = cmp.Or(external, internal)
	t.private = external == ""
	t.name = cmp.Or(t.name, t.id, t.host)
	return t
}

type nodePlan struct {
	bastion jumpHost
	special []nodeTarget
	missing []nodeTarget
	regular []nodeTarget
}

// planNodes matches Kubernetes nodes to cloud instances in three decreasingly
// specific passes (ProviderID, instance name, unique IP address) so a stale
// Node object cannot steal the reused IP of a replacement VM, and classifies
// targets in dump priority order: control plane, unregistered, then regular.
func (o *NodeOptions) planNodes(nodes []v1.Node, cloud *resources.Dump) nodePlan {
	cloud, images := o.withGroupInstances(cloud)
	var instances []*resources.Instance
	var plan nodePlan
	if cloud != nil {
		instances = cloud.Instances
		plan.bastion = o.findBastion(cloud, images)
	}

	byName := make(map[string]*resources.Instance, len(instances))
	byIP := make(map[netip.Addr]*resources.Instance, len(instances))
	for _, instance := range instances {
		if instance == nil || isBastion(instance) {
			continue
		}
		if instance.Name != "" {
			byName[strings.ToLower(instance.Name)] = instance
		}
		for _, addrs := range [][]string{instance.PrivateAddresses, instance.PublicAddresses} {
			for _, addr := range addrs {
				ip, err := netip.ParseAddr(addr)
				if err != nil || ip.IsUnspecified() {
					continue
				}
				ip = ip.Unmap()
				// Mark shared/duplicate IPs ambiguous so they never mis-match.
				if prior, found := byIP[ip]; found && prior != instance {
					byIP[ip] = nil
				} else {
					byIP[ip] = instance
				}
			}
		}
	}

	matched := make([]*resources.Instance, len(nodes))
	used := make(map[*resources.Instance]bool, len(instances))
	assign := func(i int, instance *resources.Instance) {
		if instance != nil && !used[instance] {
			matched[i] = instance
			used[instance] = true
		}
	}

	// Pass 1: ProviderID (full string or parsed cloud instance identifier).
	for i := range nodes {
		id := strings.ToLower(nodes[i].Spec.ProviderID)
		if id != "" {
			assign(i, cmp.Or(byName[id], byName[providerInstance(id)]))
		}
	}

	// A miss on a known cloud identifier is not permission to assign a
	// different VM by name or IP. Unknown schemes still need both fallbacks.
	canFallback := func(i int) bool {
		if matched[i] != nil {
			return false
		}
		id := nodes[i].Spec.ProviderID
		scheme, _, _ := strings.Cut(id, "://")
		switch strings.ToLower(scheme) {
		case "aws", "gce", "azure", "openstack", "digitalocean", "hcloud", "linode", "scaleway":
			return providerInstance(id) == ""
		}
		return true
	}

	// Pass 2: Kubernetes Node name.
	for i := range nodes {
		if canFallback(i) {
			assign(i, byName[strings.ToLower(nodes[i].Name)])
		}
	}

	// A public control plane can serve as the jump host if there is no
	// dedicated bastion. Use the same login as for its own diagnostics.
	useControlPlane := plan.bastion.address == ""
	add := func(n *v1.Node, instance *resources.Instance) {
		t := buildNodeTarget(n, instance, byIP)
		t.login = o.resolveLogin(n, instance, images)
		special := isControlPlaneOrAPIServer(n, instance)
		if useControlPlane && instance != nil && len(instance.PublicAddresses) != 0 {
			name := strings.ToLower(instance.Name)
			if special || strings.Contains(name, "control-plane") || strings.Contains(name, "master") {
				plan.bastion.consider(firstAddress(instance.PublicAddresses), t.login)
			}
		}
		switch {
		case special:
			plan.special = append(plan.special, t)
		case n == nil:
			plan.missing = append(plan.missing, t)
		default:
			plan.regular = append(plan.regular, t)
		}
	}

	// Pass 3: Unique IP address.
	for i := range nodes {
		n := &nodes[i]
		if canFallback(i) {
			for _, addr := range n.Status.Addresses {
				ip, err := netip.ParseAddr(addr.Address)
				if err != nil {
					continue
				}
				assign(i, byIP[ip.Unmap()])
				if matched[i] != nil {
					break
				}
			}
		}
		add(n, matched[i])
	}

	// Unmatched cloud instances are unregistered nodes.
	for _, instance := range instances {
		if instance == nil || used[instance] || isBastion(instance) {
			continue
		}
		if instance.Name != "" && byName[strings.ToLower(instance.Name)] != instance {
			continue
		}
		add(nil, instance)
	}
	return plan
}
