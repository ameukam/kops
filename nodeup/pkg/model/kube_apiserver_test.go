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

package model

import (
	"slices"
	"testing"

	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/pkg/apis/nodeup"
	"k8s.io/kops/pkg/flagbuilder"
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/util/pkg/architectures"
	"k8s.io/utils/pointer"
)

func Test_KubeAPIServer_BuildFlags(t *testing.T) {
	grid := []struct {
		config   kops.KubeAPIServerConfig
		expected string
	}{
		{
			kops.KubeAPIServerConfig{},
			"--secure-port=0",
		},
		{
			kops.KubeAPIServerConfig{
				SecurePort: 443,
			},
			"--secure-port=443",
		},
		{
			kops.KubeAPIServerConfig{
				MaxRequestsInflight: 1000,
			},
			"--max-requests-inflight=1000 --secure-port=0",
		},
		{
			kops.KubeAPIServerConfig{
				MaxMutatingRequestsInflight: 900,
			},
			"--max-mutating-requests-inflight=900 --secure-port=0",
		},
		{
			kops.KubeAPIServerConfig{
				SecurePort: 443,
			},
			"--secure-port=443",
		},
		{
			kops.KubeAPIServerConfig{
				SecurePort:          443,
				MaxRequestsInflight: 1000,
			},
			"--max-requests-inflight=1000 --secure-port=443",
		},
		{
			kops.KubeAPIServerConfig{
				SecurePort:                  443,
				MaxMutatingRequestsInflight: 900,
			},
			"--max-mutating-requests-inflight=900 --secure-port=443",
		},
		{
			kops.KubeAPIServerConfig{
				ServiceNodePortRange: "30000-33000",
			},
			"--secure-port=0 --service-node-port-range=30000-33000",
		},
		{
			kops.KubeAPIServerConfig{
				ExperimentalEncryptionProviderConfig: new("/srv/kubernetes/encryptionconfig.yaml"),
			},
			"--experimental-encryption-provider-config=/srv/kubernetes/encryptionconfig.yaml --secure-port=0",
		},
		{
			kops.KubeAPIServerConfig{
				EncryptionProviderConfig: new("/srv/kubernetes/encryptionconfig.yaml"),
			},
			"--encryption-provider-config=/srv/kubernetes/encryptionconfig.yaml --secure-port=0",
		},
		{
			kops.KubeAPIServerConfig{
				WatchCache: pointer.Bool(false),
			},
			"--secure-port=0 --watch-cache=false",
		},
		{
			kops.KubeAPIServerConfig{
				WatchCacheSizes: []string{"secrets#0", "pods#0"},
			},
			"--secure-port=0 --watch-cache-sizes=secrets#0,pods#0",
		},
		{
			kops.KubeAPIServerConfig{
				AuditDynamicConfiguration: &[]bool{true}[0],
				ServiceAccountKeyFile:     []string{"/srv/kubernetes/server.key", "/srv/kubernetes/service-account.key"},
			},
			"--audit-dynamic-configuration=true --secure-port=0 --service-account-key-file=/srv/kubernetes/server.key --service-account-key-file=/srv/kubernetes/service-account.key",
		},
		{
			kops.KubeAPIServerConfig{
				AuditDynamicConfiguration: &[]bool{false}[0],
			},
			"--audit-dynamic-configuration=false --secure-port=0",
		},
		{
			kops.KubeAPIServerConfig{
				AuditDynamicConfiguration: &[]bool{true}[0],
			},
			"--audit-dynamic-configuration=true --secure-port=0",
		},
		{
			kops.KubeAPIServerConfig{
				EnableProfiling: &[]bool{false}[0],
			},
			"--profiling=false --secure-port=0",
		},
		{
			kops.KubeAPIServerConfig{
				ClientCAFile: "client-ca.crt",
			},
			"--client-ca-file=client-ca.crt --secure-port=0",
		},
		{
			kops.KubeAPIServerConfig{
				DeleteCollectionWorkers: 1,
			},
			"--delete-collection-workers=1 --secure-port=0",
		},
	}

	for _, g := range grid {
		actual, err := flagbuilder.BuildFlags(&g.config)
		if err != nil {
			t.Errorf("error building flags for %v: %v", g.config, err)
			continue
		}
		if actual != g.expected {
			t.Errorf("flags did not match.  actual=%q expected=%q", actual, g.expected)
		}
	}
}

func TestKubeAPIServerBuilder(t *testing.T) {
	RunGoldenTest(t, "tests/golden/minimal", "kube-apiserver", func(nodeupModelContext *NodeupModelContext, target *fi.NodeupModelBuilderContext) error {
		builder := KubeAPIServerBuilder{NodeupModelContext: nodeupModelContext}
		return builder.Build(target)
	})
}

func TestAuditConfigAPIServerBuilder(t *testing.T) {
	RunGoldenTest(t, "tests/golden/audit", "kube-apiserver", func(nodeupModelContext *NodeupModelContext, target *fi.NodeupModelBuilderContext) error {
		builder := KubeAPIServerBuilder{NodeupModelContext: nodeupModelContext}
		return builder.Build(target)
	})
}

func TestOIDCConfigAPIServerBuilder(t *testing.T) {
	RunGoldenTest(t, "tests/golden/oidc", "kube-apiserver", func(nodeupModelContext *NodeupModelContext, target *fi.NodeupModelBuilderContext) error {
		builder := KubeAPIServerBuilder{NodeupModelContext: nodeupModelContext}
		return builder.Build(target)
	})
}

func TestDeddicatedAPIServerBuilder(t *testing.T) {
	RunGoldenTest(t, "tests/golden/dedicated-apiserver", "kube-apiserver", func(nodeupModelContext *NodeupModelContext, target *fi.NodeupModelBuilderContext) error {
		builder := KubeAPIServerBuilder{NodeupModelContext: nodeupModelContext}
		return builder.Build(target)
	})
}

// TestLocalOnlyAPIServerBuilder covers an API server that only serves the kube-scheduler beside
// it. It must not add itself to the endpoints of the in-cluster "kubernetes" Service, which pods
// use to reach the API, because nothing off the instance can reach it.
func TestLocalOnlyAPIServerBuilder(t *testing.T) {
	RunGoldenTest(t, "tests/golden/local-only-apiserver", "kube-apiserver", func(nodeupModelContext *NodeupModelContext, target *fi.NodeupModelBuilderContext) error {
		builder := KubeAPIServerBuilder{NodeupModelContext: nodeupModelContext}
		return builder.Build(target)
	})
}

func TestWithoutEtcdEventsAPIServerBuilder(t *testing.T) {
	RunGoldenTest(t, "tests/golden/without-etcd-events", "kube-apiserver", func(nodeupModelContext *NodeupModelContext, target *fi.NodeupModelBuilderContext) error {
		builder := KubeAPIServerBuilder{NodeupModelContext: nodeupModelContext}
		return builder.Build(target)
	})
}

func TestAwsIamAuthenticator(t *testing.T) {
	RunGoldenTest(t, "tests/golden/awsiam", "kube-apiserver", func(nodeupModelContext *NodeupModelContext, target *fi.NodeupModelBuilderContext) error {
		builder := KubeAPIServerBuilder{NodeupModelContext: nodeupModelContext}
		return builder.Build(target)
	})
}

func TestKubeAPIServerBuilderAMD64(t *testing.T) {
	RunGoldenTest(t, "tests/golden/side-loading", "kube-apiserver-amd64", func(nodeupModelContext *NodeupModelContext, target *fi.NodeupModelBuilderContext) error {
		builder := KubeAPIServerBuilder{NodeupModelContext: nodeupModelContext}
		return builder.Build(target)
	})
}

func TestKubeAPIServerBuilderARM64(t *testing.T) {
	RunGoldenTest(t, "tests/golden/side-loading", "kube-apiserver-arm64", func(nodeupModelContext *NodeupModelContext, target *fi.NodeupModelBuilderContext) error {
		builder := KubeAPIServerBuilder{NodeupModelContext: nodeupModelContext}
		builder.Architecture = architectures.ArchitectureArm64
		return builder.Build(target)
	})
}

func TestKubeAPIServerEnvBuilder(t *testing.T) {
	RunGoldenTest(t, "tests/golden/envvars", "kube-apiserver", func(nodeupModelContext *NodeupModelContext, target *fi.NodeupModelBuilderContext) error {
		builder := KubeAPIServerBuilder{NodeupModelContext: nodeupModelContext}
		return builder.Build(target)
	})
}

func TestKubeAPIServerBuilderSplitEtcdURLs(t *testing.T) {
	cases := []struct {
		name             string
		role             kops.InstanceGroupRole
		etcdManifests    []string
		etcdClusterNames []string
		wantEtcdServers  string
		wantOverrides    string
	}{
		{
			name:            "dedicated apiserver rewrites main events and leases to internal DNS names",
			role:            kops.InstanceGroupRoleAPIServer,
			wantEtcdServers: "--etcd-servers=https://main.etcd.internal.split.example.com:4001",
			wantOverrides:   "--etcd-servers-overrides=/events#https://events.etcd.internal.split.example.com:4002,coordination.k8s.io/leases#https://leases.etcd.internal.split.example.com:4004",
		},
		{
			name:             "hybrid apiserver hosting main locally rewrites only events and leases",
			role:             "APIServer,Etcd",
			etcdManifests:    []string{"manifests/etcd/main-hybrid-a.yaml"},
			etcdClusterNames: []string{"main"},
			wantEtcdServers:  "--etcd-servers=https://127.0.0.1:4001",
			wantOverrides:    "--etcd-servers-overrides=/events#https://events.etcd.internal.split.example.com:4002,coordination.k8s.io/leases#https://leases.etcd.internal.split.example.com:4004",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := &NodeupModelContext{
				BootConfig: &nodeup.BootConfig{
					InstanceGroupRole: tc.role,
				},
				NodeupConfig: &nodeup.Config{
					ClusterName:       "split.example.com",
					KubernetesVersion: "1.32.0",
					EtcdManifests:     tc.etcdManifests,
					EtcdClusterNames:  tc.etcdClusterNames,
					APIServerConfig: &nodeup.APIServerConfig{
						KubeAPIServer: &kops.KubeAPIServerConfig{
							SecurePort:  443,
							EtcdServers: []string{"https://127.0.0.1:4001"},
							EtcdServersOverrides: []string{
								"/events#https://127.0.0.1:4002",
								"coordination.k8s.io/leases#https://127.0.0.1:4004",
							},
						},
					},
				},
			}
			if err := ctx.Init(); err != nil {
				t.Fatalf("Init failed: %v", err)
			}

			b := &KubeAPIServerBuilder{NodeupModelContext: ctx}
			pod, err := b.buildPod(t.Context(), ctx.NodeupConfig.APIServerConfig.KubeAPIServer.DeepCopy())
			if err != nil {
				t.Fatalf("buildPod failed: %v", err)
			}
			args := pod.Spec.Containers[0].Args
			if !slices.Contains(args, tc.wantEtcdServers) {
				t.Errorf("apiserver args missing %q: %v", tc.wantEtcdServers, args)
			}
			if !slices.Contains(args, tc.wantOverrides) {
				t.Errorf("apiserver args missing %q: %v", tc.wantOverrides, args)
			}
		})
	}
}
