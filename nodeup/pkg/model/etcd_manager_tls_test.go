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

package model

import (
	"slices"
	"sort"
	"testing"

	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/pkg/apis/nodeup"
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/upup/pkg/fi/nodeup/nodetasks"
)

func TestEtcdManagerTLSBuilderSplitClusters(t *testing.T) {
	cases := []struct {
		name             string
		etcdClusterNames []string
		wantPaths        []string
	}{
		{
			name:             "main-only host writes only etcd-manager-main PKI",
			etcdClusterNames: []string{"main"},
			wantPaths: []string{
				"/etc/kubernetes/pki/etcd-manager-main/etcd-clients-ca.crt",
				"/etc/kubernetes/pki/etcd-manager-main/etcd-clients-ca.key",
				"/etc/kubernetes/pki/etcd-manager-main/etcd-manager-ca.crt",
				"/etc/kubernetes/pki/etcd-manager-main/etcd-manager-ca.key",
				"/etc/kubernetes/pki/etcd-manager-main/etcd-peers-ca.crt",
				"/etc/kubernetes/pki/etcd-manager-main/etcd-peers-ca.key",
			},
		},
		{
			name:             "events and leases host writes both PKI dirs using shared client CA",
			etcdClusterNames: []string{"events", "leases"},
			wantPaths: []string{
				"/etc/kubernetes/pki/etcd-manager-events/etcd-clients-ca.crt",
				"/etc/kubernetes/pki/etcd-manager-events/etcd-clients-ca.key",
				"/etc/kubernetes/pki/etcd-manager-events/etcd-manager-ca.crt",
				"/etc/kubernetes/pki/etcd-manager-events/etcd-manager-ca.key",
				"/etc/kubernetes/pki/etcd-manager-events/etcd-peers-ca.crt",
				"/etc/kubernetes/pki/etcd-manager-events/etcd-peers-ca.key",
				"/etc/kubernetes/pki/etcd-manager-leases/etcd-clients-ca.crt",
				"/etc/kubernetes/pki/etcd-manager-leases/etcd-clients-ca.key",
				"/etc/kubernetes/pki/etcd-manager-leases/etcd-manager-ca.crt",
				"/etc/kubernetes/pki/etcd-manager-leases/etcd-manager-ca.key",
				"/etc/kubernetes/pki/etcd-manager-leases/etcd-peers-ca.crt",
				"/etc/kubernetes/pki/etcd-manager-leases/etcd-peers-ca.key",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ks := simplePrivateKeyset(previousCertificate, previousKey)
			ctx := &NodeupModelContext{
				KeyStore: fakeKeystore{
					T: t,
					privateKeysets: map[string]*kops.Keyset{
						"etcd-clients-ca":        ks,
						"etcd-manager-ca-main":   ks,
						"etcd-peers-ca-main":     ks,
						"etcd-manager-ca-events": ks,
						"etcd-peers-ca-events":   ks,
						"etcd-manager-ca-leases": ks,
						"etcd-peers-ca-leases":   ks,
					},
				},
				BootConfig: &nodeup.BootConfig{
					InstanceGroupRole: kops.InstanceGroupRoleEtcd,
				},
				NodeupConfig: &nodeup.Config{
					ClusterName:       "split.example.com",
					KubernetesVersion: "1.32.0",
					EtcdClusterNames:  tc.etcdClusterNames,
					CAs: map[string]string{
						"etcd-clients-ca":        dummyCertificate,
						"etcd-manager-ca-main":   dummyCertificate,
						"etcd-peers-ca-main":     dummyCertificate,
						"etcd-manager-ca-events": dummyCertificate,
						"etcd-peers-ca-events":   dummyCertificate,
						"etcd-manager-ca-leases": dummyCertificate,
						"etcd-peers-ca-leases":   dummyCertificate,
					},
					KeypairIDs: map[string]string{
						"etcd-clients-ca":        ks.Spec.PrimaryID,
						"etcd-manager-ca-main":   ks.Spec.PrimaryID,
						"etcd-peers-ca-main":     ks.Spec.PrimaryID,
						"etcd-manager-ca-events": ks.Spec.PrimaryID,
						"etcd-peers-ca-events":   ks.Spec.PrimaryID,
						"etcd-manager-ca-leases": ks.Spec.PrimaryID,
						"etcd-peers-ca-leases":   ks.Spec.PrimaryID,
					},
				},
			}
			if err := ctx.Init(); err != nil {
				t.Fatalf("Init failed: %v", err)
			}

			b := &EtcdManagerTLSBuilder{NodeupModelContext: ctx}
			target := &fi.NodeupModelBuilderContext{Tasks: map[string]fi.NodeupTask{}}
			if err := b.Build(target); err != nil {
				t.Fatalf("Build failed: %v", err)
			}

			var gotPaths []string
			for _, task := range target.Tasks {
				if fileTask, ok := task.(*nodetasks.File); ok {
					gotPaths = append(gotPaths, fileTask.Path)
				}
			}
			sort.Strings(gotPaths)
			if !slices.Equal(gotPaths, tc.wantPaths) {
				t.Errorf("PKI file paths = %v, want %v", gotPaths, tc.wantPaths)
			}
		})
	}
}
