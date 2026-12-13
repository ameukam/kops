/*
Copyright 2019 The Kubernetes Authors.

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
	"fmt"
	"slices"
	"strconv"

	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/pkg/apis/kops/model"
	"k8s.io/kops/pkg/collections"
	"k8s.io/kops/pkg/wellknownports"
	"k8s.io/kops/pkg/wellknownservices"
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/upup/pkg/fi/cloudup/gce"
	"k8s.io/kops/upup/pkg/fi/cloudup/gcetasks"
)

// APILoadBalancerBuilder builds a LoadBalancer for accessing the API
type APILoadBalancerBuilder struct {
	*GCEModelContext
	Lifecycle fi.Lifecycle
}

var _ fi.CloudupModelBuilder = &APILoadBalancerBuilder{}

// createPublicLB validates the existence of a target pool with the given name,
// and creates an IP address and forwarding rule pointing to that target pool.
func (b *APILoadBalancerBuilder) createPublicLB(c *fi.CloudupModelBuilderContext) error {
	healthCheck := &gcetasks.HTTPHealthcheck{
		Name:        new(b.NameForHealthcheck("api")),
		Port:        new(int64(wellknownports.KubeAPIServerHealthCheck)),
		RequestPath: new("/healthz"),
		Lifecycle:   b.Lifecycle,
	}
	c.AddTask(healthCheck)

	// TODO: point target pool to instance group managers, as done in internal LB.
	targetPool := &gcetasks.TargetPool{
		Name:        new(b.NameForTargetPool("api")),
		HealthCheck: healthCheck,
		Lifecycle:   b.Lifecycle,
	}
	c.AddTask(targetPool)

	poolHealthCheck := &gcetasks.PoolHealthCheck{
		Name:        new(b.NameForPoolHealthcheck("api")),
		Healthcheck: healthCheck,
		Pool:        targetPool,
		Lifecycle:   b.Lifecycle,
	}
	c.AddTask(poolHealthCheck)

	ipAddress := &gcetasks.Address{
		Name: new(b.NameForIPAddress("api")),

		Lifecycle:         b.Lifecycle,
		WellKnownServices: []wellknownservices.WellKnownService{wellknownservices.KubeAPIServer},
	}
	c.AddTask(ipAddress)

	clusterLabel := gce.LabelForCluster(b.ClusterName())

	c.AddTask(&gcetasks.ForwardingRule{
		Name:                new(b.NameForForwardingRule("api")),
		Lifecycle:           b.Lifecycle,
		PortRange:           new(strconv.Itoa(wellknownports.KubeAPIServer) + "-" + strconv.Itoa(wellknownports.KubeAPIServer)),
		TargetPool:          targetPool,
		IPAddress:           ipAddress,
		IPProtocol:          "TCP",
		LoadBalancingScheme: new("EXTERNAL"),
		Labels: map[string]string{
			clusterLabel.Key: clusterLabel.Value,
			"name":           "api",
		},
	})

	return nil
}

func (b *APILoadBalancerBuilder) addFirewallRules(c *fi.CloudupModelBuilderContext) error {
	// Allow traffic into the API from KubernetesAPIAccess CIDRs
	{
		network, err := b.LinkToNetwork()
		if err != nil {
			return err
		}
		b.AddFirewallRulesTasks(c, "https-api", &gcetasks.FirewallRule{
			Lifecycle:    b.Lifecycle,
			Network:      network,
			SourceRanges: sets.New(b.Cluster.Spec.API.Access...),
			TargetTags:   sets.New(b.GCETagsForAPIServerTargets()...),
			Allowed:      sets.New("tcp:" + strconv.Itoa(wellknownports.KubeAPIServer)),
		})

		if b.NetworkingIsIPAlias() {
			c.AddTask(&gcetasks.FirewallRule{
				Name:         new(b.NameForFirewallRule("pod-cidrs-to-https-api")),
				Lifecycle:    b.Lifecycle,
				Network:      network,
				Family:       gcetasks.AddressFamilyIPv4, // ip alias is always ipv4
				SourceRanges: sets.New(b.Cluster.Spec.Networking.PodCIDR),
				TargetTags:   sets.New(b.GCETagsForAPIServerTargets()...),
				Allowed:      sets.New("tcp:" + strconv.Itoa(wellknownports.KubeAPIServer)),
			})
		}

		if b.Cluster.UsesLoadBalancerForKopsController() {
			b.AddFirewallRulesTasks(c, "kops-controller", &gcetasks.FirewallRule{
				Lifecycle:    b.Lifecycle,
				Network:      network,
				SourceRanges: sets.New(b.Cluster.Spec.API.Access...),
				TargetTags:   sets.New(b.GCETagForRole(kops.InstanceGroupRoleControlPlane)),
				Allowed:      sets.New("tcp:" + strconv.Itoa(wellknownports.KopsControllerPort)),
			})
		}

		if model.UseCiliumEtcd(b.Cluster) {
			b.AddFirewallRulesTasks(c, "cilium-etcd", &gcetasks.FirewallRule{
				Lifecycle:    b.Lifecycle,
				Network:      network,
				SourceRanges: sets.New(b.Cluster.Spec.API.Access...),
				TargetTags:   sets.New(b.GCETagForRole(kops.InstanceGroupRoleControlPlane)),
				Allowed:      sets.New("tcp:" + strconv.Itoa(wellknownports.EtcdCiliumClientPort)),
			})
		}
	}
	return nil

}

// createInternalLB creates an internal load balancer for the cluster.  In
// GCP this entails creating a health check, backend service, and one forwarding rule
// per specified subnet pointing to that backend service.
func (b *APILoadBalancerBuilder) createInternalLB(c *fi.CloudupModelBuilderContext) error {
	clusterLabel := gce.LabelForCluster(b.ClusterName())

	hc := &gcetasks.HealthCheck{
		Name:      new(b.NameForHealthCheck("api")),
		Port:      wellknownports.KubeAPIServer,
		Protocol:  gcetasks.HealthCheckProtocolTCP,
		Lifecycle: b.Lifecycle,
	}
	c.AddTask(hc)

	// Each backend service gets the MIGs of the instance groups that serve its endpoint. An
	// instance group's roles say what it runs; spec.services says what traffic
	// should reach it, which is what decides load balancer membership.
	var apiIGMs []*gcetasks.InstanceGroupManager
	var etcdIGMs []*gcetasks.InstanceGroupManager
	etcdIGMsByIG := make(map[string]*gcetasks.InstanceGroupManager)
	var kopsControllerIGMs []*gcetasks.InstanceGroupManager
	requireEtcdLB := false
	for _, ig := range b.AllInstanceGroups {
		servesAPI := b.ServesWellKnownService(ig, kops.WellKnownServiceKubeAPIServerInternal)
		servesKopsController := b.ServesWellKnownService(ig, kops.WellKnownServiceKopsController)
		servesEtcd := b.ServesWellKnownService(ig, kops.WellKnownServiceEtcdMain)

		// Groups that run an API server still need the etcd load balancer decision below, even
		// when nothing is routed to them.
		if !servesAPI && !servesKopsController && !servesEtcd && !ig.RunsAPIServer() {
			continue
		}
		if len(ig.Spec.Zones) > 1 {
			return fmt.Errorf("instance group %q has %d zones, which is not yet supported for GCP", ig.GetName(), len(ig.Spec.Zones))
		}
		if len(ig.Spec.Zones) == 0 {
			return fmt.Errorf("instance group %q must specify exactly one zone", ig.GetName())
		}
		zone := ig.Spec.Zones[0]
		igm := b.linkToInstanceGroupManager(c, ig, zone)
		if servesAPI {
			apiIGMs = append(apiIGMs, igm)
		}
		if servesEtcd {
			etcdIGMs = append(etcdIGMs, igm)
			etcdIGMsByIG[ig.Name] = igm
		}
		if servesKopsController {
			kopsControllerIGMs = append(kopsControllerIGMs, igm)
		}
		// An API server that does not host etcd locally has to reach it over the network. With
		// DNS it can use the etcd DNS name; with dns=none it needs a load balancer address.
		// Accumulate, rather than assign: with several instance groups the last one examined
		// would otherwise decide for the whole cluster.
		if ig.RunsAPIServer() && b.Cluster.UsesNoneDNS() {
			for _, store := range b.Cluster.Spec.EtcdClusters {
				if _, _, ok := etcdStorePortAndService(store.Name); ok && !slices.ContainsFunc(store.Members, func(m kops.EtcdMemberSpec) bool {
					return fi.ValueOf(m.InstanceGroup) == ig.Name
				}) {
					requireEtcdLB = true
					break
				}
			}
		}
		if ig.RunsEtcd() && !ig.RunsAPIServer() {
			requireEtcdLB = true
		}
	}
	backendService := &gcetasks.BackendService{
		Name:                  new(b.NameForBackendService("api")),
		Protocol:              new("TCP"),
		HealthChecks:          []*gcetasks.HealthCheck{hc},
		Lifecycle:             b.Lifecycle,
		LoadBalancingScheme:   new("INTERNAL"),
		InstanceGroupManagers: apiIGMs,
	}
	c.AddTask(backendService)

	// kopsControllerBS is a backend service that targets ControlPlane or MIGs.
	kopsControllerBS := backendService
	if b.HasAPIServerInstanceGroups() || b.HasDedicatedEtcdInstanceGroups() {
		controlPlaneHC := &gcetasks.HealthCheck{
			Name:      new(b.NameForHealthCheck("kops-controller")),
			Port:      wellknownports.KopsControllerPort,
			Protocol:  gcetasks.HealthCheckProtocolSSL,
			Lifecycle: b.Lifecycle,
		}
		c.AddTask(controlPlaneHC)
		kopsControllerBS = &gcetasks.BackendService{
			Name:                  new(b.NameForBackendService("kops-controller")),
			Protocol:              new("TCP"),
			HealthChecks:          []*gcetasks.HealthCheck{controlPlaneHC},
			Lifecycle:             b.Lifecycle,
			LoadBalancingScheme:   new("INTERNAL"),
			InstanceGroupManagers: kopsControllerIGMs,
		}
		c.AddTask(kopsControllerBS)
	}

	network, err := b.LinkToNetwork()
	if err != nil {
		return err
	}

	regions, err := gce.ClusterRegions(b.Region, b.Cluster, b.AllInstanceGroups)
	if err != nil {
		return err
	}
	var allowGlobalAccess *bool
	if len(regions) > 1 {
		allowGlobalAccess = new(true)
	}

	for _, sn := range b.Cluster.Spec.Networking.Subnets {
		var subnet *gcetasks.Subnet
		for _, ig := range b.AllInstanceGroups {
			if b.ServesWellKnownService(ig, kops.WellKnownServiceKubeAPIServerInternal) &&
				slices.Contains(ig.Spec.Subnets, sn.Name) {
				subnet = b.LinkToSubnet(&sn)
				break
			}
		}
		if subnet == nil {
			continue
		}

		ipAddress := &gcetasks.Address{
			Name:          new(b.NameForIPAddress("api-" + sn.Name)),
			IPAddressType: new("INTERNAL"),
			Purpose:       new("SHARED_LOADBALANCER_VIP"),
			Subnetwork:    subnet,

			WellKnownServices: []wellknownservices.WellKnownService{wellknownservices.KubeAPIServer},
			Lifecycle:         b.Lifecycle,
		}
		c.AddTask(ipAddress)

		c.AddTask(&gcetasks.ForwardingRule{
			Name:                new(b.NameForForwardingRule("api-" + sn.Name)),
			Lifecycle:           b.Lifecycle,
			BackendService:      backendService,
			Ports:               []string{strconv.Itoa(wellknownports.KubeAPIServer)},
			IPAddress:           ipAddress,
			IPProtocol:          "TCP",
			LoadBalancingScheme: new("INTERNAL"),
			AllowGlobalAccess:   allowGlobalAccess,
			Network:             network,
			Subnetwork:          subnet,
			Labels: map[string]string{
				clusterLabel.Key: clusterLabel.Value,
				"name":           "api-" + sn.Name,
			},
		})
		if b.Cluster.UsesLoadBalancerForKopsController() {
			ipAddress.WellKnownServices = append(ipAddress.WellKnownServices, wellknownservices.KopsController)

			fr := &gcetasks.ForwardingRule{
				Name:                new(b.NameForForwardingRule("kops-controller-" + sn.Name)),
				Lifecycle:           b.Lifecycle,
				BackendService:      kopsControllerBS,
				Ports:               []string{strconv.Itoa(wellknownports.KopsControllerPort)},
				IPAddress:           ipAddress,
				IPProtocol:          "TCP",
				LoadBalancingScheme: new("INTERNAL"),
				AllowGlobalAccess:   allowGlobalAccess,
				Network:             network,
				Subnetwork:          subnet,
				Labels: map[string]string{
					clusterLabel.Key: clusterLabel.Value,
					"name":           "kops-controller-" + sn.Name,
				},
			}
			// We previously created a forwarding rule which was external; prune it
			fr.PruneForwardingRulesWithName(b.NameForForwardingRule("kops-controller")) // , "Removing legacy external load balancer for kops-controller")

			c.AddTask(fr)
		}

		if model.UseCiliumEtcd(b.Cluster) {
			etcdBS := kopsControllerBS
			if b.HasDedicatedEtcdInstanceGroups() {
				etcdBS = &gcetasks.BackendService{
					Name:                  new(b.NameForBackendService("cilium-etcd")),
					Protocol:              new("TCP"),
					HealthChecks:          []*gcetasks.HealthCheck{hc},
					Lifecycle:             b.Lifecycle,
					LoadBalancingScheme:   new("INTERNAL"),
					InstanceGroupManagers: etcdIGMs,
				}
				c.AddTask(etcdBS)
			}
			c.AddTask(&gcetasks.ForwardingRule{
				Name:                new(b.NameForForwardingRule("cilium-etcd-" + sn.Name)),
				Lifecycle:           b.Lifecycle,
				BackendService:      etcdBS,
				Ports:               []string{strconv.Itoa(wellknownports.EtcdCiliumClientPort)},
				IPAddress:           ipAddress,
				IPProtocol:          "TCP",
				LoadBalancingScheme: new("INTERNAL"),
				AllowGlobalAccess:   allowGlobalAccess,
				Network:             network,
				Subnetwork:          subnet,
				Labels: map[string]string{
					clusterLabel.Key: clusterLabel.Value,
					"name":           "cilium-etcd-" + sn.Name,
				},
			})
		}
	}

	if requireEtcdLB {
		if err := b.createEtcdInternalLB(c, etcdIGMsByIG); err != nil {
			return err
		}
	}

	return nil
}

// linkToInstanceGroupManager returns a link to the MIG of an instance group in a zone. The MIGs of
// the instance groups not being updated are not built, so they are added with the Ignore lifecycle,
// like the tasks of the other phases, to be linked to without being changed.
func (b *APILoadBalancerBuilder) linkToInstanceGroupManager(c *fi.CloudupModelBuilderContext, ig *kops.InstanceGroup, zone string) *gcetasks.InstanceGroupManager {
	igm := &gcetasks.InstanceGroupManager{
		Name: new(gce.NameForInstanceGroupManager(b.Cluster.ObjectMeta.Name, ig.ObjectMeta.Name, zone)),
		Zone: new(zone),
	}
	if !slices.ContainsFunc(b.InstanceGroups, func(updating *kops.InstanceGroup) bool { return updating.Name == ig.Name }) {
		c.AddTask(igm)
		// AddTask applies the lifecycle overrides, but this task only names the MIG and must never run.
		igm.Lifecycle = fi.LifecycleIgnore
	}
	return igm
}

type etcdStoreTarget struct {
	name    string
	port    int
	service wellknownservices.WellKnownService
	igms    []*gcetasks.InstanceGroupManager
}

func etcdStorePortAndService(name string) (int, wellknownservices.WellKnownService, bool) {
	switch name {
	case "main":
		return wellknownports.EtcdMainClientPort, wellknownservices.EtcdMain, true
	case "events":
		return wellknownports.EtcdEventsClientPort, wellknownservices.EtcdEvents, true
	case "leases":
		return wellknownports.EtcdLeasesClientPort, wellknownservices.EtcdLeases, true
	default:
		return 0, "", false
	}
}

func (b *APILoadBalancerBuilder) resolveEtcdStores(etcdIGMsByIG map[string]*gcetasks.InstanceGroupManager) ([]etcdStoreTarget, error) {
	var stores []etcdStoreTarget
	for _, cluster := range b.Cluster.Spec.EtcdClusters {
		port, service, ok := etcdStorePortAndService(cluster.Name)
		if !ok {
			continue
		}
		target := etcdStoreTarget{name: cluster.Name, port: port, service: service}
		members := collections.NewSet[string]()
		for _, member := range cluster.Members {
			members.Insert(fi.ValueOf(member.InstanceGroup))
		}
		// Use a stable group order even if the stores list their members in different orders.
		for _, ig := range b.AllInstanceGroups {
			if igm := etcdIGMsByIG[ig.Name]; igm != nil && members.Has(ig.Name) {
				target.igms = append(target.igms, igm)
			}
		}
		if len(target.igms) == 0 {
			return nil, fmt.Errorf("no member of etcd cluster %q serves the internal etcd endpoint", cluster.Name)
		}
		stores = append(stores, target)
	}
	if len(stores) == 0 {
		return nil, fmt.Errorf("no Kubernetes etcd stores configured for the internal load balancer")
	}
	return stores, nil
}

func (b *APILoadBalancerBuilder) createEtcdInternalLB(c *fi.CloudupModelBuilderContext, etcdIGMsByIG map[string]*gcetasks.InstanceGroupManager) error {
	clusterLabel := gce.LabelForCluster(b.ClusterName())
	network, err := b.LinkToNetwork()
	if err != nil {
		return err
	}

	var apiSubnets []kops.ClusterSubnetSpec
	for _, sn := range b.Cluster.Spec.Networking.Subnets {
		for _, ig := range b.AllInstanceGroups {
			if ig.RunsAPIServer() && slices.Contains(ig.Spec.Subnets, sn.Name) {
				apiSubnets = append(apiSubnets, sn)
				break
			}
		}
	}

	stores, err := b.resolveEtcdStores(etcdIGMsByIG)
	if err != nil {
		return err
	}
	// The pointers come from the same IG-to-MIG map. Reuse the original shared
	// VIP and resource names only if every store can serve on every backend.
	split := slices.ContainsFunc(stores[1:], func(store etcdStoreTarget) bool {
		return !slices.Equal(store.igms, stores[0].igms)
	})
	for _, store := range stores {
		storeID := "etcd-" + store.name
		healthCheckID := storeID
		ports := []string{strconv.Itoa(store.port)}
		if !split {
			storeID = "etcd"
			healthCheckID = "etcd-main"
			store.service = wellknownservices.EtcdMain
			ports = ports[:0]
			for _, s := range stores {
				ports = append(ports, strconv.Itoa(s.port))
				if s.name == "main" {
					store.port = s.port
				}
			}
		}
		hc := &gcetasks.HealthCheck{
			Name:      new(b.NameForHealthCheck(healthCheckID)),
			Port:      int64(store.port),
			Protocol:  gcetasks.HealthCheckProtocolTCP,
			Lifecycle: b.Lifecycle,
		}
		c.AddTask(hc)

		bs := &gcetasks.BackendService{
			Name:                  new(b.NameForBackendService(storeID)),
			Protocol:              new("TCP"),
			HealthChecks:          []*gcetasks.HealthCheck{hc},
			Lifecycle:             b.Lifecycle,
			LoadBalancingScheme:   new("INTERNAL"),
			InstanceGroupManagers: store.igms,
		}
		c.AddTask(bs)

		for _, sn := range apiSubnets {
			subnet := b.LinkToSubnet(&sn)
			endpointName := storeID + "-" + sn.Name
			ipAddress := &gcetasks.Address{
				Name:              new(b.NameForIPAddress(endpointName)),
				IPAddressType:     new("INTERNAL"),
				Purpose:           new("SHARED_LOADBALANCER_VIP"),
				Subnetwork:        subnet,
				WellKnownServices: []wellknownservices.WellKnownService{store.service},
				Lifecycle:         b.Lifecycle,
			}
			c.AddTask(ipAddress)
			// Etcd forwarding rules never enable AllowGlobalAccess: etcd stays regional to
			// the control-plane subnet and unreachable from external regional workers.
			c.AddTask(&gcetasks.ForwardingRule{
				Name:                new(b.NameForForwardingRule(endpointName)),
				Lifecycle:           b.Lifecycle,
				BackendService:      bs,
				Ports:               ports,
				IPAddress:           ipAddress,
				IPProtocol:          "TCP",
				LoadBalancingScheme: new("INTERNAL"),
				Network:             network,
				Subnetwork:          subnet,
				Labels: map[string]string{
					clusterLabel.Key: clusterLabel.Value,
					"name":           endpointName,
				},
			})
		}
		if !split {
			break
		}
	}

	return nil
}

func (b *APILoadBalancerBuilder) Build(c *fi.CloudupModelBuilderContext) error {
	if !b.UseLoadBalancerForAPI() {
		return nil
	}

	lbSpec := b.Cluster.Spec.API.LoadBalancer
	if lbSpec == nil {
		// Skipping API LB creation; not requested in Spec
		return nil
	}

	switch lbSpec.Type {
	case kops.LoadBalancerTypePublic:
		if err := b.createPublicLB(c); err != nil {
			return err
		}
		// We always create the internal load balancer also;
		// it allows us to restrict access to only the nodes.
		if err := b.createInternalLB(c); err != nil {
			return err
		}

		return b.addFirewallRules(c)

	case kops.LoadBalancerTypeInternal:
		if err := b.createInternalLB(c); err != nil {
			return err
		}

		return b.addFirewallRules(c)

	default:
		return fmt.Errorf("unhandled LoadBalancer type %q", lbSpec.Type)
	}
}
