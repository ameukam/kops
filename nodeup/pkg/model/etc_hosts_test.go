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
	"reflect"
	"testing"

	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/pkg/apis/nodeup"
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/upup/pkg/fi/nodeup/nodetasks"
)

func TestEtcHostsBuilderEtcdRouting(t *testing.T) {
	const clusterName = "split.example.com"

	cases := []struct {
		name             string
		role             kops.InstanceGroupRole
		etcdManifests    []string
		etcdClusterNames []string
		etcdIPs          []string
		etcdClusterIPs   map[string][]string
		wantRecords      []nodetasks.HostRecord
	}{
		{
			name: "dedicated apiserver with split per-store IPs",
			role: kops.InstanceGroupRoleAPIServer,
			etcdClusterIPs: map[string][]string{
				"main":   {"10.0.0.11"},
				"events": {"10.0.0.12"},
				"leases": {"10.0.0.13"},
			},
			wantRecords: []nodetasks.HostRecord{
				{Hostname: "main.etcd.internal." + clusterName, Addresses: []string{"10.0.0.11"}},
				{Hostname: "events.etcd.internal." + clusterName, Addresses: []string{"10.0.0.12"}},
				{Hostname: "leases.etcd.internal." + clusterName, Addresses: []string{"10.0.0.13"}},
			},
		},
		{
			name: "local-only scheduler apiserver with split main and events+leases IPs",
			role: "APIServer,Scheduler",
			etcdClusterIPs: map[string][]string{
				"main":   {"10.0.0.11"},
				"events": {"10.0.0.12"},
				"leases": {"10.0.0.13"},
			},
			wantRecords: []nodetasks.HostRecord{
				{Hostname: "main.etcd.internal." + clusterName, Addresses: []string{"10.0.0.11"}},
				{Hostname: "events.etcd.internal." + clusterName, Addresses: []string{"10.0.0.12"}},
				{Hostname: "leases.etcd.internal." + clusterName, Addresses: []string{"10.0.0.13"}},
			},
		},
		{
			name:    "dedicated apiserver with unified EtcdIPs maps main events and leases",
			role:    kops.InstanceGroupRoleAPIServer,
			etcdIPs: []string{"10.0.0.10"},
			wantRecords: []nodetasks.HostRecord{
				{Hostname: "main.etcd.internal." + clusterName, Addresses: []string{"10.0.0.10"}},
				{Hostname: "events.etcd.internal." + clusterName, Addresses: []string{"10.0.0.10"}},
				{Hostname: "leases.etcd.internal." + clusterName, Addresses: []string{"10.0.0.10"}},
			},
		},
		{
			name:             "hybrid apiserver hosting main locally maps only remote stores",
			role:             "APIServer,Etcd",
			etcdManifests:    []string{"manifests/etcd/main-hybrid-a.yaml"},
			etcdClusterNames: []string{"main"},
			etcdClusterIPs: map[string][]string{
				"main":   {"10.0.0.11"},
				"events": {"10.0.0.12"},
				"leases": {"10.0.0.13"},
			},
			wantRecords: []nodetasks.HostRecord{
				{Hostname: "events.etcd.internal." + clusterName, Addresses: []string{"10.0.0.12"}},
				{Hostname: "leases.etcd.internal." + clusterName, Addresses: []string{"10.0.0.13"}},
			},
		},
		{
			name:             "control plane hosting all stores locally adds no etcd records",
			role:             kops.InstanceGroupRoleControlPlane,
			etcdManifests:    []string{"manifests/etcd/main-master-a.yaml", "manifests/etcd/events-master-a.yaml"},
			etcdClusterNames: []string{"main", "events"},
			wantRecords:      nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := &NodeupModelContext{
				BootConfig: &nodeup.BootConfig{
					InstanceGroupRole: tc.role,
					EtcdIPs:           tc.etcdIPs,
					EtcdClusterIPs:    tc.etcdClusterIPs,
				},
				NodeupConfig: &nodeup.Config{
					ClusterName:       clusterName,
					KubernetesVersion: "1.32.0",
					EtcdManifests:     tc.etcdManifests,
					EtcdClusterNames:  tc.etcdClusterNames,
					APIServerConfig:   &nodeup.APIServerConfig{},
				},
			}
			if err := ctx.Init(); err != nil {
				t.Fatalf("Init failed: %v", err)
			}

			b := &EtcHostsBuilder{NodeupModelContext: ctx}
			target := &fi.NodeupModelBuilderContext{Tasks: map[string]fi.NodeupTask{}}
			if err := b.Build(target); err != nil {
				t.Fatalf("Build failed: %v", err)
			}

			taskObj := target.Tasks["UpdateEtcHostsTask/control-plane-address"]
			if len(tc.wantRecords) == 0 {
				if taskObj != nil {
					t.Fatalf("expected no UpdateEtcHostsTask, got %+v", taskObj)
				}
				return
			}
			task, ok := taskObj.(*nodetasks.UpdateEtcHostsTask)
			if !ok {
				t.Fatalf("UpdateEtcHostsTask not found")
			}
			if !reflect.DeepEqual(task.Records, tc.wantRecords) {
				t.Errorf("HostRecords = %+v, want %+v", task.Records, tc.wantRecords)
			}
		})
	}
}
