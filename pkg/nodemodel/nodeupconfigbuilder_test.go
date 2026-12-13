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

package nodemodel

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"reflect"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/pkg/apis/nodeup"
	"k8s.io/kops/pkg/assets"
	"k8s.io/kops/pkg/model"
	"k8s.io/kops/pkg/pki"
	"k8s.io/kops/pkg/testutils"
	"k8s.io/kops/pkg/wellknownservices"
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/util/pkg/architectures"
	"k8s.io/kops/util/pkg/vfs"
)

func TestSelectControlPlaneIPs(t *testing.T) {
	// The addresses of an API load balancer, as FindAddresses returns them: the DNS name,
	// then the ENI addresses sorted as strings, which puts IPv4 ahead of IPv6.
	addresses := []string{
		"api-abc123.elb.us-test-1.amazonaws.com",
		"172.20.6.26",
		"2001:db8:0:113::a",
	}

	grid := []struct {
		name              string
		nonMasqueradeCIDR string
		addresses         []string
		want              []string
	}{
		{
			name:              "ipv4 cluster keeps the private IPv4 address",
			nonMasqueradeCIDR: "100.64.0.0/10",
			addresses:         addresses,
			want:              []string{"172.20.6.26", "2001:db8:0:113::a"},
		},
		{
			// Nodes in an IPv6-only cluster have no IPv4 address at all, so 172.20.6.26 is
			// unroutable from them even though it is inside the network CIDR.
			name:              "ipv6-only cluster drops the IPv4 address",
			nonMasqueradeCIDR: "::/0",
			addresses:         addresses,
			want:              []string{"2001:db8:0:113::a"},
		},
		{
			name:              "public IPv4 addresses are excluded",
			nonMasqueradeCIDR: "100.64.0.0/10",
			addresses:         []string{"203.0.113.7"},
			want:              nil,
		},
	}

	for _, g := range grid {
		t.Run(g.name, func(t *testing.T) {
			cluster := &kops.Cluster{
				Spec: kops.ClusterSpec{
					CloudProvider: kops.CloudProviderSpec{AWS: &kops.AWSSpec{}},
					Networking: kops.NetworkingSpec{
						NetworkCIDR:       "172.20.0.0/16",
						NonMasqueradeCIDR: g.nonMasqueradeCIDR,
					},
				},
			}

			got, err := selectControlPlaneIPs(cluster, g.addresses)
			if err != nil {
				t.Fatalf("selectControlPlaneIPs failed: %v", err)
			}
			if !reflect.DeepEqual(got, g.want) {
				t.Errorf("selectControlPlaneIPs = %v, want %v", got, g.want)
			}
		})
	}
}

func TestBuildConfigServerOptionsUsesTLSServerNameForIPServers(t *testing.T) {
	options := buildConfigServerOptions("cluster.k8s.local", "ca-data", []string{"10.0.1.2"})

	if got, want := options.TLSServerName, "kops-controller.internal.cluster.k8s.local"; got != want {
		t.Fatalf("TLSServerName = %q, want %q", got, want)
	}
	if got, want := options.Servers, []string{"https://10.0.1.2:3988/"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Servers = %v, want %v", got, want)
	}
}

func TestBuildConfigServerOptionsUsesDNSNameByDefault(t *testing.T) {
	options := buildConfigServerOptions("cluster.k8s.local", "ca-data", nil)

	if options.TLSServerName != "" {
		t.Fatalf("TLSServerName = %q, want empty", options.TLSServerName)
	}
	if got, want := options.Servers, []string{"https://kops-controller.internal.cluster.k8s.local:3988/"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Servers = %v, want %v", got, want)
	}
}

// TestImagesForRoleUnionsCompositeRoles checks that an instance group carrying several roles
// preloads the images of each of them, and the images they share only once. The image lists
// are computed per individual role, so a composite role has no entry of its own.
func TestImagesForRoleUnionsCompositeRoles(t *testing.T) {
	kubeProxy := &nodeup.Image{Sources: []string{"https://example.com/kube-proxy.tar"}, Hash: "proxy"}
	apiserver := &nodeup.Image{Sources: []string{"https://example.com/kube-apiserver.tar"}, Hash: "apiserver"}
	scheduler := &nodeup.Image{Sources: []string{"https://example.com/kube-scheduler.tar"}, Hash: "scheduler"}

	n := &nodeUpConfigBuilder{
		images: map[kops.InstanceGroupRole]map[architectures.Architecture][]*nodeup.Image{
			kops.InstanceGroupRoleAPIServer: {architectures.ArchitectureAmd64: {kubeProxy, apiserver}},
			kops.InstanceGroupRoleScheduler: {architectures.ArchitectureAmd64: {kubeProxy, scheduler}},
		},
	}

	single := n.imagesForRole(kops.InstanceGroupRoleAPIServer)
	if want := []*nodeup.Image{kubeProxy, apiserver}; !reflect.DeepEqual(single[architectures.ArchitectureAmd64], want) {
		t.Errorf("single role: got %v, want %v", single[architectures.ArchitectureAmd64], want)
	}

	composite := n.imagesForRole("Scheduler,APIServer")
	if want := []*nodeup.Image{kubeProxy, apiserver, scheduler}; !reflect.DeepEqual(composite[architectures.ArchitectureAmd64], want) {
		t.Errorf("composite role: got %v, want %v", composite[architectures.ArchitectureAmd64], want)
	}
}

func makeTestKeyset(t *testing.T, cn string) *fi.Keyset {
	t.Helper()
	rawKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rawKey.PublicKey, rawKey)
	if err != nil {
		t.Fatalf("creating cert: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing cert: %v", err)
	}
	ks, err := fi.NewKeyset(&pki.Certificate{Certificate: parsed, PublicKey: &rawKey.PublicKey}, &pki.PrivateKey{Key: rawKey})
	if err != nil {
		t.Fatalf("creating keyset: %v", err)
	}
	return ks
}

func TestBuildConfigSplitEtcd(t *testing.T) {
	cluster := testutils.BuildMinimalClusterGCE("split-etcd.example.com", "testproject")
	cluster.Spec.KubernetesVersion = "1.32.0"
	cluster.Spec.API.LoadBalancer = &kops.LoadBalancerAccessSpec{
		Type:              kops.LoadBalancerTypePublic,
		UseForInternalAPI: true,
	}
	cluster.Spec.Networking.Topology = &kops.TopologySpec{DNS: kops.DNSTypeNone}
	cluster.Spec.Networking.Subnets = []kops.ClusterSubnetSpec{
		{Name: "us-central1", Region: "us-central1", CIDR: "10.0.0.0/20", Type: kops.SubnetTypePrivate},
	}
	cluster.Spec.Containerd = &kops.ContainerdConfig{
		Version: new("2.3.6"),
		Runc:    &kops.Runc{Version: new("1.5.1")},
	}
	cluster.Spec.KubeAPIServer = &kops.KubeAPIServerConfig{}
	cluster.Spec.KubeControllerManager = &kops.KubeControllerManagerConfig{}
	cluster.Spec.KubeScheduler = &kops.KubeSchedulerConfig{}
	cluster.Spec.EtcdClusters = []kops.EtcdClusterSpec{
		{
			Name: "main",
			Members: []kops.EtcdMemberSpec{
				{Name: "a", InstanceGroup: new("etcd-main-1")},
				{Name: "b", InstanceGroup: new("etcd-main-2")},
				{Name: "c", InstanceGroup: new("etcd-main-3")},
				{Name: "d", InstanceGroup: new("etcd-main-4")},
				{Name: "e", InstanceGroup: new("etcd-main-5")},
			},
		},
		{
			Name: "events",
			Members: []kops.EtcdMemberSpec{
				{Name: "a", InstanceGroup: new("etcd-aux-1")},
				{Name: "b", InstanceGroup: new("etcd-aux-2")},
				{Name: "c", InstanceGroup: new("etcd-aux-3")},
			},
		},
		{
			Name: "leases",
			Members: []kops.EtcdMemberSpec{
				{Name: "a", InstanceGroup: new("etcd-aux-1")},
				{Name: "b", InstanceGroup: new("etcd-aux-2")},
				{Name: "c", InstanceGroup: new("etcd-aux-3")},
			},
		},
	}

	etcdMainIG := &kops.InstanceGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "etcd-main-1"},
		Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleEtcd, Subnets: []string{"us-central1"}},
	}
	etcdAuxIG := &kops.InstanceGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "etcd-aux-1"},
		Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleEtcd, Subnets: []string{"us-central1"}},
	}
	apiIG := &kops.InstanceGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "apiserver-1"},
		Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleAPIServer, Subnets: []string{"us-central1"}},
	}
	schedulerIG := &kops.InstanceGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "scheduler-1"},
		Spec:       kops.InstanceGroupSpec{Role: "APIServer,Scheduler", Subnets: []string{"us-central1"}},
	}

	vfs.Context.ResetMemfsContext(true)
	assetBuilder := assets.NewAssetBuilder(vfs.Context, cluster.Spec.Assets, false)
	builder, err := NewNodeUpConfigBuilder(cluster, []*kops.InstanceGroup{etcdMainIG, etcdAuxIG, apiIG, schedulerIG}, assetBuilder, "")
	if err != nil {
		t.Fatalf("NewNodeUpConfigBuilder failed: %v", err)
	}

	allKeysets := map[string]*fi.Keyset{
		fi.CertificateIDCA:        makeTestKeyset(t, "kubernetes-ca"),
		"apiserver-aggregator-ca": makeTestKeyset(t, "apiserver-aggregator-ca"),
		"service-account":         makeTestKeyset(t, "service-account"),
		"etcd-clients-ca":         makeTestKeyset(t, "etcd-clients-ca"),
		"etcd-manager-ca-main":    makeTestKeyset(t, "etcd-manager-ca-main"),
		"etcd-peers-ca-main":      makeTestKeyset(t, "etcd-peers-ca-main"),
		"etcd-manager-ca-events":  makeTestKeyset(t, "etcd-manager-ca-events"),
		"etcd-peers-ca-events":    makeTestKeyset(t, "etcd-peers-ca-events"),
		"etcd-manager-ca-leases":  makeTestKeyset(t, "etcd-manager-ca-leases"),
		"etcd-peers-ca-leases":    makeTestKeyset(t, "etcd-peers-ca-leases"),
	}
	keysetsForIG := func(ig *kops.InstanceGroup) map[string]*fi.Keyset {
		out := map[string]*fi.Keyset{}
		for _, name := range model.KeypairNamesForInstanceGroup(cluster, ig) {
			out[name] = allKeysets[name]
		}
		return out
	}

	splitAddrs := model.WellKnownAddresses{
		wellknownservices.KubeAPIServer: {"10.0.0.10"},
		wellknownservices.EtcdMain:      {"10.0.0.11"},
		wellknownservices.EtcdEvents:    {"10.0.0.12"},
		wellknownservices.EtcdLeases:    {"10.0.0.13"},
	}

	t.Run("main-only etcd IG gets only main certs and manifests", func(t *testing.T) {
		cfg, bootCfg, err := builder.BuildConfig(etcdMainIG, splitAddrs, keysetsForIG(etcdMainIG))
		if err != nil {
			t.Fatalf("BuildConfig failed: %v", err)
		}
		if !reflect.DeepEqual(cfg.EtcdClusterNames, []string{"main"}) {
			t.Errorf("EtcdClusterNames = %v, want [main]", cfg.EtcdClusterNames)
		}
		if want := []string{"memfs://unittest-bucket/split-etcd.example.com/manifests/etcd/main-etcd-main-1.yaml"}; !reflect.DeepEqual(cfg.EtcdManifests, want) {
			t.Errorf("EtcdManifests = %v, want %v", cfg.EtcdManifests, want)
		}
		if _, ok := cfg.CAs["etcd-manager-ca-events"]; ok {
			t.Errorf("main-only etcd IG must not receive etcd-manager-ca-events")
		}
		if _, ok := cfg.CAs["etcd-manager-ca-leases"]; ok {
			t.Errorf("main-only etcd IG must not receive etcd-manager-ca-leases")
		}
		if _, ok := cfg.CAs["etcd-clients-ca"]; !ok {
			t.Errorf("main-only etcd IG missing shared etcd-clients-ca")
		}
		if len(bootCfg.EtcdIPs) != 0 || len(bootCfg.EtcdClusterIPs) != 0 {
			t.Errorf("etcd IG should not receive remote etcd LB IPs, got EtcdIPs=%v EtcdClusterIPs=%v", bootCfg.EtcdIPs, bootCfg.EtcdClusterIPs)
		}
	})

	t.Run("events+leases etcd IG gets only events and leases certs and manifests", func(t *testing.T) {
		cfg, _, err := builder.BuildConfig(etcdAuxIG, splitAddrs, keysetsForIG(etcdAuxIG))
		if err != nil {
			t.Fatalf("BuildConfig failed: %v", err)
		}
		if !reflect.DeepEqual(cfg.EtcdClusterNames, []string{"events", "leases"}) {
			t.Errorf("EtcdClusterNames = %v, want [events leases]", cfg.EtcdClusterNames)
		}
		if want := []string{
			"memfs://unittest-bucket/split-etcd.example.com/manifests/etcd/events-etcd-aux-1.yaml",
			"memfs://unittest-bucket/split-etcd.example.com/manifests/etcd/leases-etcd-aux-1.yaml",
		}; !reflect.DeepEqual(cfg.EtcdManifests, want) {
			t.Errorf("EtcdManifests = %v, want %v", cfg.EtcdManifests, want)
		}
		if _, ok := cfg.CAs["etcd-manager-ca-main"]; ok {
			t.Errorf("aux etcd IG must not receive etcd-manager-ca-main")
		}
		for _, wantCA := range []string{"etcd-clients-ca", "etcd-manager-ca-events", "etcd-peers-ca-events", "etcd-manager-ca-leases", "etcd-peers-ca-leases"} {
			if _, ok := cfg.CAs[wantCA]; !ok {
				t.Errorf("aux etcd IG missing CA %q", wantCA)
			}
		}
	})

	t.Run("dedicated apiserver and local-only apiserver get per-store EtcdClusterIPs", func(t *testing.T) {
		for _, ig := range []*kops.InstanceGroup{apiIG, schedulerIG} {
			_, bootCfg, err := builder.BuildConfig(ig, splitAddrs, keysetsForIG(ig))
			if err != nil {
				t.Fatalf("BuildConfig(%s) failed: %v", ig.Name, err)
			}
			want := map[string][]string{
				"main":   {"10.0.0.11"},
				"events": {"10.0.0.12"},
				"leases": {"10.0.0.13"},
			}
			if !reflect.DeepEqual(bootCfg.EtcdClusterIPs, want) {
				t.Errorf("%s EtcdClusterIPs = %v, want %v", ig.Name, bootCfg.EtcdClusterIPs, want)
			}
			if len(bootCfg.EtcdIPs) != 0 {
				t.Errorf("%s EtcdIPs = %v, want empty when EtcdClusterIPs is populated", ig.Name, bootCfg.EtcdIPs)
			}
		}
	})

	t.Run("unified etcd address keeps legacy BootConfig.EtcdIPs only", func(t *testing.T) {
		unifiedAddrs := model.WellKnownAddresses{
			wellknownservices.KubeAPIServer: {"10.0.0.10"},
			wellknownservices.EtcdMain:      {"10.0.0.11"},
		}
		_, bootCfg, err := builder.BuildConfig(apiIG, unifiedAddrs, keysetsForIG(apiIG))
		if err != nil {
			t.Fatalf("BuildConfig failed: %v", err)
		}
		if !reflect.DeepEqual(bootCfg.EtcdIPs, []string{"10.0.0.11"}) {
			t.Errorf("EtcdIPs = %v, want [10.0.0.11]", bootCfg.EtcdIPs)
		}
		if len(bootCfg.EtcdClusterIPs) != 0 {
			t.Errorf("EtcdClusterIPs = %v, want empty for unified etcd LB", bootCfg.EtcdClusterIPs)
		}
	})

	t.Run("multiple IPs for a split store returns error", func(t *testing.T) {
		badAddrs := model.WellKnownAddresses{
			wellknownservices.EtcdMain:   {"10.0.0.11"},
			wellknownservices.EtcdEvents: {"10.0.0.12", "10.0.0.22"},
		}
		if _, _, err := builder.BuildConfig(apiIG, badAddrs, keysetsForIG(apiIG)); err == nil {
			t.Fatalf("expected error for multiple EtcdEvents IPs, got nil")
		}
	})
}
