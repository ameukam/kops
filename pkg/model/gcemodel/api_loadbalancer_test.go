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

package gcemodel

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/pkg/model"
	"k8s.io/kops/pkg/model/iam"
	"k8s.io/kops/pkg/testutils"
	"k8s.io/kops/pkg/wellknownports"
	"k8s.io/kops/pkg/wellknownservices"
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/upup/pkg/fi/cloudup/gce"
	"k8s.io/kops/upup/pkg/fi/cloudup/gcetasks"
)

// buildInternalLBWhenUpdatingOnlyNodes builds the internal API load balancer of a cluster
// with the given instance groups, when only the nodes are being updated.
func buildInternalLBWhenUpdatingOnlyNodes(t *testing.T, instanceGroups ...*kops.InstanceGroup) (*APILoadBalancerBuilder, *fi.CloudupModelBuilderContext) {
	cluster := testutils.BuildMinimalClusterGCE("minimal-gce.example.com", "testproject")
	cluster.Spec.API.LoadBalancer = &kops.LoadBalancerAccessSpec{Type: kops.LoadBalancerTypeInternal}
	cluster.Spec.EtcdClusters = []kops.EtcdClusterSpec{
		{Name: "main", Members: etcdMembersForIGs(instanceGroups...)},
		{Name: "events", Members: etcdMembersForIGs(instanceGroups...)},
	}

	nodes := newInstanceGroup("nodes", kops.InstanceGroupRoleNode)
	b := &APILoadBalancerBuilder{
		GCEModelContext: &GCEModelContext{
			KopsModelContext: &model.KopsModelContext{
				IAMModelContext:   iam.IAMModelContext{Cluster: cluster},
				AllInstanceGroups: append(instanceGroups, nodes),
				InstanceGroups:    []*kops.InstanceGroup{nodes},
			},
		},
		Lifecycle: fi.LifecycleSync,
	}
	c := &fi.CloudupModelBuilderContext{
		Tasks: make(map[string]fi.CloudupTask),
		// The MIGs of the instance groups not being updated must not change, whatever the overrides.
		LifecycleOverrides: map[string]fi.Lifecycle{"InstanceGroupManager": fi.LifecycleSync},
	}
	if err := b.Build(c); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return b, c
}

func newInstanceGroup(name string, role kops.InstanceGroupRole) *kops.InstanceGroup {
	return &kops.InstanceGroup{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: kops.InstanceGroupSpec{
			Role:    role,
			Subnets: []string{"us-test1-a"},
			Zones:   []string{"us-test1-a"},
		},
	}
}

// assertLinksIgnoredMIGs checks that a backend service links to the MIGs of the given instance
// groups, which are not being updated, and that these MIGs are never changed.
func assertLinksIgnoredMIGs(t *testing.T, b *APILoadBalancerBuilder, c *fi.CloudupModelBuilderContext, backendService string, instanceGroups ...*kops.InstanceGroup) {
	task, ok := c.Tasks["BackendService/"+b.NameForBackendService(backendService)].(*gcetasks.BackendService)
	if !ok {
		t.Fatalf("backend service %q not found", backendService)
	}
	var linked []string
	for _, igm := range task.InstanceGroupManagers {
		linked = append(linked, fi.ValueOf(igm.Name))
	}
	if len(linked) != len(instanceGroups) {
		t.Fatalf("backend service %q links to %v, expected the MIGs of %d instance groups", backendService, linked, len(instanceGroups))
	}
	for i, ig := range instanceGroups {
		name := gce.NameForInstanceGroupManager(b.Cluster.ObjectMeta.Name, ig.ObjectMeta.Name, "us-test1-a")
		if linked[i] != name {
			t.Errorf("backend service %q links to %q, expected %q", backendService, linked[i], name)
		}
		igm, ok := c.Tasks["InstanceGroupManager/"+name].(*gcetasks.InstanceGroupManager)
		if !ok {
			t.Errorf("MIG %q not found", name)
		} else if igm.Lifecycle != fi.LifecycleIgnore {
			t.Errorf("MIG %q has lifecycle %q, expected %q", name, igm.Lifecycle, fi.LifecycleIgnore)
		}
	}
}

func TestInternalLoadBalancerWhenUpdatingOnlyNodes(t *testing.T) {
	controlPlane := newInstanceGroup("master-us-test1-a", kops.InstanceGroupRoleControlPlane)
	b, c := buildInternalLBWhenUpdatingOnlyNodes(t, controlPlane)

	assertLinksIgnoredMIGs(t, b, c, "api", controlPlane)
	if c.Tasks["ForwardingRule/"+b.NameForForwardingRule("api-us-test1-a")] == nil {
		t.Errorf("forwarding rule of the API not found")
	}
}

func TestEtcdLoadBalancerWhenUpdatingOnlyNodes(t *testing.T) {
	controlPlane := newInstanceGroup("master-us-test1-a", kops.InstanceGroupRoleControlPlane)
	etcd := newInstanceGroup("etcd-us-test1-a", kops.InstanceGroupRoleEtcd)
	b, c := buildInternalLBWhenUpdatingOnlyNodes(t, controlPlane, etcd)

	// kops-controller gets its own backend service, because etcd does not run on all the MIGs of the API.
	assertLinksIgnoredMIGs(t, b, c, "kops-controller", controlPlane)
	assertLinksIgnoredMIGs(t, b, c, "etcd", controlPlane, etcd)
	if c.Tasks["ForwardingRule/"+b.NameForForwardingRule("etcd-us-test1-a")] == nil {
		t.Errorf("forwarding rule of etcd not found")
	}
}

func TestInternalLoadBalancerMultiRegionGlobalAccess(t *testing.T) {
	cluster := testutils.BuildMinimalClusterGCE("minimal-gce.example.com", "testproject")
	cluster.Spec.API.LoadBalancer = &kops.LoadBalancerAccessSpec{Type: kops.LoadBalancerTypeInternal}
	cluster.Spec.Networking.Subnets = append(cluster.Spec.Networking.Subnets, kops.ClusterSubnetSpec{
		Name:   "us-east1",
		Region: "us-east1",
		Type:   kops.SubnetTypePrivate,
	})

	controlPlane := newInstanceGroup("master-us-test1-a", kops.InstanceGroupRoleControlPlane)
	b := &APILoadBalancerBuilder{
		GCEModelContext: &GCEModelContext{
			KopsModelContext: &model.KopsModelContext{
				IAMModelContext:   iam.IAMModelContext{Cluster: cluster},
				AllInstanceGroups: []*kops.InstanceGroup{controlPlane},
				InstanceGroups:    []*kops.InstanceGroup{controlPlane},
			},
		},
		Lifecycle: fi.LifecycleSync,
	}
	c := &fi.CloudupModelBuilderContext{
		Tasks: make(map[string]fi.CloudupTask),
	}
	if err := b.Build(c); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	apiFR, ok := c.Tasks["ForwardingRule/"+b.NameForForwardingRule("api-us-test1-a")].(*gcetasks.ForwardingRule)
	if !ok {
		t.Fatalf("api forwarding rule not found")
	}
	if !fi.ValueOf(apiFR.AllowGlobalAccess) {
		t.Errorf("api forwarding rule AllowGlobalAccess = %v, want true", apiFR.AllowGlobalAccess)
	}
}

func newZonalInstanceGroup(name string, role kops.InstanceGroupRole, subnet, zone string) *kops.InstanceGroup {
	return &kops.InstanceGroup{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: kops.InstanceGroupSpec{
			Role:    role,
			Subnets: []string{subnet},
			Zones:   []string{zone},
		},
	}
}

func etcdMembersForIGs(igs ...*kops.InstanceGroup) []kops.EtcdMemberSpec {
	members := make([]kops.EtcdMemberSpec, 0, len(igs))
	for i, ig := range igs {
		members = append(members, kops.EtcdMemberSpec{
			Name:          string(rune('a' + i)),
			InstanceGroup: new(ig.Name),
		})
	}
	return members
}

func assertBackendServiceMIGs(t *testing.T, b *APILoadBalancerBuilder, c *fi.CloudupModelBuilderContext, backendService string, expectedHC string, wantIGs []*kops.InstanceGroup) {
	t.Helper()
	task, ok := c.Tasks["BackendService/"+b.NameForBackendService(backendService)].(*gcetasks.BackendService)
	if !ok {
		t.Fatalf("backend service %q not found", backendService)
	}
	if len(task.HealthChecks) != 1 || fi.ValueOf(task.HealthChecks[0].Name) != b.NameForHealthCheck(expectedHC) {
		t.Errorf("backend service %q health checks = %v, want [%q]", backendService, task.HealthChecks, b.NameForHealthCheck(expectedHC))
	}
	var got []string
	for _, igm := range task.InstanceGroupManagers {
		got = append(got, fi.ValueOf(igm.Name))
	}
	var want []string
	for _, ig := range wantIGs {
		want = append(want, gce.NameForInstanceGroupManager(b.Cluster.ObjectMeta.Name, ig.ObjectMeta.Name, ig.Spec.Zones[0]))
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("backend service %q MIGs = %v, want %v", backendService, got, want)
	}
}

func TestSplitEtcdLoadBalancerMainAndEventsLeases(t *testing.T) {
	cluster := testutils.BuildMinimalClusterGCE("split-etcd.example.com", "testproject")
	cluster.Spec.API.LoadBalancer = &kops.LoadBalancerAccessSpec{
		Type:              kops.LoadBalancerTypePublic,
		UseForInternalAPI: true,
	}
	cluster.Spec.Networking.Topology = &kops.TopologySpec{DNS: kops.DNSTypeNone}
	cluster.Spec.Networking.Subnets = []kops.ClusterSubnetSpec{
		{Name: "us-central1", Region: "us-central1", CIDR: "10.0.0.0/20", Type: kops.SubnetTypePrivate},
		// Second regional subnet triggers AllowGlobalAccess on API/kops-controller, never on etcd.
		{Name: "us-east1", Region: "us-east1", CIDR: "10.1.0.0/20", Type: kops.SubnetTypePrivate},
	}

	mainIGs := []*kops.InstanceGroup{
		newZonalInstanceGroup("etcd-main-1", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-a"),
		newZonalInstanceGroup("etcd-main-2", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-b"),
		newZonalInstanceGroup("etcd-main-3", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-c"),
		newZonalInstanceGroup("etcd-main-4", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-a"),
		newZonalInstanceGroup("etcd-main-5", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-b"),
	}
	auxIGs := []*kops.InstanceGroup{
		newZonalInstanceGroup("etcd-aux-1", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-a"),
		newZonalInstanceGroup("etcd-aux-2", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-b"),
		newZonalInstanceGroup("etcd-aux-3", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-c"),
	}
	apiInternal := newZonalInstanceGroup("apiserver-internal", kops.InstanceGroupRoleAPIServer, "us-central1", "us-central1-a")
	apiInternal.Spec.Services = []kops.WellKnownService{
		kops.WellKnownServiceKubeAPIServerInternal,
		kops.WellKnownServiceKopsController,
	}
	scheduler := newZonalInstanceGroup("scheduler", "APIServer,Scheduler", "us-central1", "us-central1-a")
	nodes := newZonalInstanceGroup("nodes-east", kops.InstanceGroupRoleNode, "us-east1", "us-east1-b")

	cluster.Spec.EtcdClusters = []kops.EtcdClusterSpec{
		{Name: "main", Members: etcdMembersForIGs(mainIGs...)},
		{Name: "events", Members: etcdMembersForIGs(auxIGs...)},
		{Name: "leases", Members: etcdMembersForIGs(auxIGs...)},
	}

	allIGs := append([]*kops.InstanceGroup{apiInternal, scheduler, nodes}, mainIGs...)
	allIGs = append(allIGs, auxIGs...)

	b := &APILoadBalancerBuilder{
		GCEModelContext: &GCEModelContext{
			KopsModelContext: &model.KopsModelContext{
				IAMModelContext:   iam.IAMModelContext{Cluster: cluster},
				AllInstanceGroups: allIGs,
				// Simulate a partial update of only nodes to verify ignored MIG linking too.
				InstanceGroups: []*kops.InstanceGroup{nodes},
			},
		},
		Lifecycle: fi.LifecycleSync,
	}
	c := &fi.CloudupModelBuilderContext{
		Tasks:              make(map[string]fi.CloudupTask),
		LifecycleOverrides: map[string]fi.Lifecycle{"InstanceGroupManager": fi.LifecycleSync},
	}
	if err := b.Build(c); err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	// Legacy unified etcd resources must not be created when stores have different backend sets.
	if c.Tasks["BackendService/"+b.NameForBackendService("etcd")] != nil {
		t.Errorf("unexpected legacy unified etcd BackendService")
	}
	if c.Tasks["ForwardingRule/"+b.NameForForwardingRule("etcd-us-central1")] != nil {
		t.Errorf("unexpected legacy unified etcd ForwardingRule")
	}

	// API and kops-controller keep global access for multi-region workers.
	for _, name := range []string{"api-us-central1", "kops-controller-us-central1"} {
		fr, ok := c.Tasks["ForwardingRule/"+b.NameForForwardingRule(name)].(*gcetasks.ForwardingRule)
		if !ok {
			t.Fatalf("forwarding rule %q not found", name)
		}
		if !fi.ValueOf(fr.AllowGlobalAccess) {
			t.Errorf("forwarding rule %q AllowGlobalAccess = %v, want true", name, fr.AllowGlobalAccess)
		}
	}

	wantStores := []struct {
		store   string
		port    int64
		portStr string
		service wellknownservices.WellKnownService
		igs     []*kops.InstanceGroup
	}{
		{"etcd-main", wellknownports.EtcdMainClientPort, "4001", wellknownservices.EtcdMain, mainIGs},
		{"etcd-events", wellknownports.EtcdEventsClientPort, "4002", wellknownservices.EtcdEvents, auxIGs},
		{"etcd-leases", wellknownports.EtcdLeasesClientPort, "4004", wellknownservices.EtcdLeases, auxIGs},
	}

	for _, want := range wantStores {
		hc, ok := c.Tasks["HealthCheck/"+b.NameForHealthCheck(want.store)].(*gcetasks.HealthCheck)
		if !ok {
			t.Fatalf("health check %q not found", want.store)
		}
		if hc.Port != want.port || hc.Protocol != gcetasks.HealthCheckProtocolTCP {
			t.Errorf("health check %q = (%d, %q), want (%d, %q)", want.store, hc.Port, hc.Protocol, want.port, gcetasks.HealthCheckProtocolTCP)
		}

		assertBackendServiceMIGs(t, b, c, want.store, want.store, want.igs)
		for _, ig := range want.igs {
			migName := gce.NameForInstanceGroupManager(cluster.Name, ig.Name, ig.Spec.Zones[0])
			igm, ok := c.Tasks["InstanceGroupManager/"+migName].(*gcetasks.InstanceGroupManager)
			if !ok || igm.Lifecycle != fi.LifecycleIgnore {
				t.Errorf("MIG %q lifecycle = %v, want Ignore", migName, igm)
			}
		}

		endpointName := want.store + "-us-central1"
		addr, ok := c.Tasks["Address/"+b.NameForIPAddress(endpointName)].(*gcetasks.Address)
		if !ok {
			t.Fatalf("address %q not found", endpointName)
		}
		if !reflect.DeepEqual(addr.WellKnownServices, []wellknownservices.WellKnownService{want.service}) {
			t.Errorf("address %q WellKnownServices = %v, want [%q]", endpointName, addr.WellKnownServices, want.service)
		}

		fr, ok := c.Tasks["ForwardingRule/"+b.NameForForwardingRule(endpointName)].(*gcetasks.ForwardingRule)
		if !ok {
			t.Fatalf("forwarding rule %q not found", endpointName)
		}
		if !reflect.DeepEqual(fr.Ports, []string{want.portStr}) {
			t.Errorf("forwarding rule %q ports = %v, want [%q]", endpointName, fr.Ports, want.portStr)
		}
		if fr.AllowGlobalAccess != nil && *fr.AllowGlobalAccess {
			t.Errorf("forwarding rule %q must not enable AllowGlobalAccess, got true", endpointName)
		}
		if fi.ValueOf(fr.BackendService.Name) != b.NameForBackendService(want.store) {
			t.Errorf("forwarding rule %q backend = %q, want %q", endpointName, fi.ValueOf(fr.BackendService.Name), b.NameForBackendService(want.store))
		}
		if fi.ValueOf(fr.IPAddress.Name) != b.NameForIPAddress(endpointName) {
			t.Errorf("forwarding rule %q address = %q, want %q", endpointName, fi.ValueOf(fr.IPAddress.Name), b.NameForIPAddress(endpointName))
		}

		// Worker-only region subnet must not receive etcd forwarding rules or addresses.
		if c.Tasks["ForwardingRule/"+b.NameForForwardingRule(want.store+"-us-east1")] != nil {
			t.Errorf("unexpected etcd forwarding rule in worker-only subnet us-east1 for %q", want.store)
		}
	}
}

func TestSplitEtcdLoadBalancerDisjointStoresAndServiceOptOut(t *testing.T) {
	cluster := testutils.BuildMinimalClusterGCE("disjoint-etcd.example.com", "testproject")
	cluster.Spec.API.LoadBalancer = &kops.LoadBalancerAccessSpec{Type: kops.LoadBalancerTypeInternal}
	cluster.Spec.Networking.Topology = &kops.TopologySpec{DNS: kops.DNSTypeNone}
	cluster.Spec.Networking.Subnets = []kops.ClusterSubnetSpec{
		{Name: "us-central1", Region: "us-central1", CIDR: "10.0.0.0/20", Type: kops.SubnetTypePrivate},
	}

	mainIGs := []*kops.InstanceGroup{
		newZonalInstanceGroup("etcd-main-a", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-a"),
		newZonalInstanceGroup("etcd-main-b", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-b"),
		newZonalInstanceGroup("etcd-main-c", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-c"),
	}
	eventsIGs := []*kops.InstanceGroup{
		newZonalInstanceGroup("etcd-events-a", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-a"),
		newZonalInstanceGroup("etcd-events-b", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-b"),
		newZonalInstanceGroup("etcd-events-c", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-c"),
	}
	leasesIGs := []*kops.InstanceGroup{
		newZonalInstanceGroup("etcd-leases-a", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-a"),
		newZonalInstanceGroup("etcd-leases-b", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-b"),
		newZonalInstanceGroup("etcd-leases-c", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-c"),
	}
	// Opt one leases group out via spec.services to confirm existing service filtering is respected.
	leasesIGs[2].Spec.Services = []kops.WellKnownService{}

	apiserver := newZonalInstanceGroup("apiserver", kops.InstanceGroupRoleAPIServer, "us-central1", "us-central1-a")

	cluster.Spec.EtcdClusters = []kops.EtcdClusterSpec{
		{Name: "main", Members: etcdMembersForIGs(mainIGs...)},
		{Name: "events", Members: etcdMembersForIGs(eventsIGs...)},
		{Name: "leases", Members: etcdMembersForIGs(leasesIGs...)},
	}

	allIGs := []*kops.InstanceGroup{apiserver}
	allIGs = append(allIGs, mainIGs...)
	allIGs = append(allIGs, eventsIGs...)
	allIGs = append(allIGs, leasesIGs...)

	b := &APILoadBalancerBuilder{
		GCEModelContext: &GCEModelContext{
			KopsModelContext: &model.KopsModelContext{
				IAMModelContext:   iam.IAMModelContext{Cluster: cluster},
				AllInstanceGroups: allIGs,
				InstanceGroups:    allIGs,
			},
		},
		Lifecycle: fi.LifecycleSync,
	}
	c := &fi.CloudupModelBuilderContext{Tasks: make(map[string]fi.CloudupTask)}
	if err := b.Build(c); err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	assertBackendServiceMIGs(t, b, c, "etcd-main", "etcd-main", mainIGs)
	assertBackendServiceMIGs(t, b, c, "etcd-events", "etcd-events", eventsIGs)
	assertBackendServiceMIGs(t, b, c, "etcd-leases", "etcd-leases", leasesIGs[:2])
}

func TestSplitEtcdLoadBalancerRejectsMissingBackend(t *testing.T) {
	cluster := testutils.BuildMinimalClusterGCE("unroutable.example.com", "testproject")
	cluster.Spec.API.LoadBalancer = &kops.LoadBalancerAccessSpec{Type: kops.LoadBalancerTypeInternal}
	etcd := newInstanceGroup("etcd", kops.InstanceGroupRoleEtcd)
	groups := []*kops.InstanceGroup{newInstanceGroup("api", kops.InstanceGroupRoleAPIServer), etcd}
	cluster.Spec.EtcdClusters = []kops.EtcdClusterSpec{
		{Name: "main", Members: etcdMembersForIGs(etcd)},
		{Name: "leases", Members: []kops.EtcdMemberSpec{{InstanceGroup: new("absent")}}},
	}
	b := &APILoadBalancerBuilder{GCEModelContext: &GCEModelContext{
		KopsModelContext: &model.KopsModelContext{
			IAMModelContext:   iam.IAMModelContext{Cluster: cluster},
			AllInstanceGroups: groups,
			InstanceGroups:    groups,
		},
	}}
	if err := b.Build(&fi.CloudupModelBuilderContext{Tasks: make(map[string]fi.CloudupTask)}); err == nil || !strings.Contains(err.Error(), `"leases"`) {
		t.Errorf("expected a missing leases backend error, got %v", err)
	}
}

func TestUnifiedEtcdLoadBalancerPreservesLegacyNamesAndConfiguredPorts(t *testing.T) {
	for _, tc := range []struct {
		name      string
		stores    []string
		wantPorts []string
	}{
		{
			name:      "main and events",
			stores:    []string{"main", "events"},
			wantPorts: []string{"4001", "4002"},
		},
		{
			name:      "main events and leases on same hosts",
			stores:    []string{"main", "events", "leases"},
			wantPorts: []string{"4001", "4002", "4004"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cluster := testutils.BuildMinimalClusterGCE("unified-etcd.example.com", "testproject")
			cluster.Spec.API.LoadBalancer = &kops.LoadBalancerAccessSpec{Type: kops.LoadBalancerTypeInternal}
			cluster.Spec.Networking.Topology = &kops.TopologySpec{DNS: kops.DNSTypeNone}
			cluster.Spec.Networking.Subnets = []kops.ClusterSubnetSpec{
				{Name: "us-central1", Region: "us-central1", CIDR: "10.0.0.0/20", Type: kops.SubnetTypePrivate},
				{Name: "us-east1", Region: "us-east1", CIDR: "10.1.0.0/20", Type: kops.SubnetTypePrivate},
			}

			etcdIG := newZonalInstanceGroup("etcd-a", kops.InstanceGroupRoleEtcd, "us-central1", "us-central1-a")
			apiIG := newZonalInstanceGroup("apiserver-a", kops.InstanceGroupRoleAPIServer, "us-central1", "us-central1-a")

			cluster.Spec.EtcdClusters = nil
			for _, store := range tc.stores {
				cluster.Spec.EtcdClusters = append(cluster.Spec.EtcdClusters, kops.EtcdClusterSpec{
					Name:    store,
					Members: etcdMembersForIGs(etcdIG),
				})
			}

			allIGs := []*kops.InstanceGroup{apiIG, etcdIG}
			b := &APILoadBalancerBuilder{
				GCEModelContext: &GCEModelContext{
					KopsModelContext: &model.KopsModelContext{
						IAMModelContext:   iam.IAMModelContext{Cluster: cluster},
						AllInstanceGroups: allIGs,
						InstanceGroups:    allIGs,
					},
				},
				Lifecycle: fi.LifecycleSync,
			}
			c := &fi.CloudupModelBuilderContext{Tasks: make(map[string]fi.CloudupTask)}
			if err := b.Build(c); err != nil {
				t.Fatalf("Build failed: %v", err)
			}

			assertBackendServiceMIGs(t, b, c, "etcd", "etcd-main", []*kops.InstanceGroup{etcdIG})
			fr, ok := c.Tasks["ForwardingRule/"+b.NameForForwardingRule("etcd-us-central1")].(*gcetasks.ForwardingRule)
			if !ok {
				t.Fatalf("unified etcd forwarding rule not found")
			}
			if !slices.Equal(fr.Ports, tc.wantPorts) {
				t.Errorf("unified etcd forwarding rule ports = %v, want %v", fr.Ports, tc.wantPorts)
			}
			if fr.AllowGlobalAccess != nil && *fr.AllowGlobalAccess {
				t.Errorf("unified etcd forwarding rule must not enable AllowGlobalAccess")
			}
			if c.Tasks["BackendService/"+b.NameForBackendService("etcd-events")] != nil {
				t.Errorf("unexpected split etcd-events BackendService for unified topology")
			}
		})
	}
}

func TestInternalLoadBalancerExternalWorkerGlobalAccess(t *testing.T) {
	build := func(t *testing.T, primaryRegion string, allIGs, updatingIGs []*kops.InstanceGroup) (*APILoadBalancerBuilder, *fi.CloudupModelBuilderContext) {
		t.Helper()
		cluster := testutils.BuildMinimalClusterGCE("minimal-gce.example.com", "testproject")
		cluster.Spec.API.LoadBalancer = &kops.LoadBalancerAccessSpec{Type: kops.LoadBalancerTypeInternal}
		cluster.Spec.Networking.Topology = &kops.TopologySpec{DNS: kops.DNSTypeNone}
		cluster.Spec.EtcdClusters = []kops.EtcdClusterSpec{
			{Name: "main", Members: []kops.EtcdMemberSpec{{InstanceGroup: new("etcd-us-test1-a")}}},
		}

		b := &APILoadBalancerBuilder{
			GCEModelContext: &GCEModelContext{
				KopsModelContext: &model.KopsModelContext{
					IAMModelContext:   iam.IAMModelContext{Cluster: cluster},
					Region:            primaryRegion,
					AllInstanceGroups: allIGs,
					InstanceGroups:    updatingIGs,
				},
			},
			Lifecycle: fi.LifecycleSync,
		}
		c := &fi.CloudupModelBuilderContext{
			Tasks: make(map[string]fi.CloudupTask),
		}
		if err := b.Build(c); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return b, c
	}

	controlPlane := newInstanceGroup("master-us-test1-a", kops.InstanceGroupRoleControlPlane)
	etcd := newInstanceGroup("etcd-us-test1-a", kops.InstanceGroupRoleEtcd)
	nativeNodes := newInstanceGroup("nodes", kops.InstanceGroupRoleNode)

	t.Run("single region without external groups keeps AllowGlobalAccess unset", func(t *testing.T) {
		b, c := build(t, "us-test1", []*kops.InstanceGroup{controlPlane, etcd, nativeNodes}, []*kops.InstanceGroup{controlPlane})

		apiFR := c.Tasks["ForwardingRule/"+b.NameForForwardingRule("api-us-test1-a")].(*gcetasks.ForwardingRule)
		if apiFR.AllowGlobalAccess != nil {
			t.Errorf("api forwarding rule AllowGlobalAccess = %v, want nil", *apiFR.AllowGlobalAccess)
		}
		kcFR := c.Tasks["ForwardingRule/"+b.NameForForwardingRule("kops-controller-us-test1-a")].(*gcetasks.ForwardingRule)
		if kcFR.AllowGlobalAccess != nil {
			t.Errorf("kops-controller forwarding rule AllowGlobalAccess = %v, want nil", *kcFR.AllowGlobalAccess)
		}
		etcdFR := c.Tasks["ForwardingRule/"+b.NameForForwardingRule("etcd-us-test1-a")].(*gcetasks.ForwardingRule)
		if etcdFR.AllowGlobalAccess != nil {
			t.Errorf("etcd forwarding rule AllowGlobalAccess = %v, want nil", *etcdFR.AllowGlobalAccess)
		}
	})

	t.Run("external IG in same region keeps AllowGlobalAccess unset", func(t *testing.T) {
		extSameRegion := &kops.InstanceGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "ext-local"},
			Spec: kops.InstanceGroupSpec{
				Manager: kops.InstanceManagerExternal,
				Role:    kops.InstanceGroupRoleNode,
				Zones:   []string{"us-test1-b"},
			},
		}
		b, c := build(t, "us-test1", []*kops.InstanceGroup{controlPlane, etcd, extSameRegion}, []*kops.InstanceGroup{controlPlane})

		apiFR := c.Tasks["ForwardingRule/"+b.NameForForwardingRule("api-us-test1-a")].(*gcetasks.ForwardingRule)
		if apiFR.AllowGlobalAccess != nil {
			t.Errorf("api forwarding rule AllowGlobalAccess = %v, want nil", *apiFR.AllowGlobalAccess)
		}
		kcFR := c.Tasks["ForwardingRule/"+b.NameForForwardingRule("kops-controller-us-test1-a")].(*gcetasks.ForwardingRule)
		if kcFR.AllowGlobalAccess != nil {
			t.Errorf("kops-controller forwarding rule AllowGlobalAccess = %v, want nil", *kcFR.AllowGlobalAccess)
		}
	})

	t.Run("external IG in remote region enables AllowGlobalAccess on api and kops-controller but not etcd even when updating subset", func(t *testing.T) {
		extRemote := &kops.InstanceGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "ext-east"},
			Spec: kops.InstanceGroupSpec{
				Manager: kops.InstanceManagerExternal,
				Role:    kops.InstanceGroupRoleNode,
				Zones:   []string{"us-east1-b"},
			},
		}
		// Only nativeNodes is being updated; extRemote is only in AllInstanceGroups.
		b, c := build(t, "us-test1", []*kops.InstanceGroup{controlPlane, etcd, nativeNodes, extRemote}, []*kops.InstanceGroup{nativeNodes})

		apiFR := c.Tasks["ForwardingRule/"+b.NameForForwardingRule("api-us-test1-a")].(*gcetasks.ForwardingRule)
		if !fi.ValueOf(apiFR.AllowGlobalAccess) {
			t.Errorf("api forwarding rule AllowGlobalAccess = %v, want true", apiFR.AllowGlobalAccess)
		}
		kcFR := c.Tasks["ForwardingRule/"+b.NameForForwardingRule("kops-controller-us-test1-a")].(*gcetasks.ForwardingRule)
		if !fi.ValueOf(kcFR.AllowGlobalAccess) {
			t.Errorf("kops-controller forwarding rule AllowGlobalAccess = %v, want true", kcFR.AllowGlobalAccess)
		}
		etcdFR := c.Tasks["ForwardingRule/"+b.NameForForwardingRule("etcd-us-test1-a")].(*gcetasks.ForwardingRule)
		if etcdFR.AllowGlobalAccess != nil {
			t.Errorf("etcd forwarding rule AllowGlobalAccess = %v, want nil", *etcdFR.AllowGlobalAccess)
		}
	})
}
