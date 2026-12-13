/*
Copyright 2021 The Kubernetes Authors.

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
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/upup/pkg/fi/nodeup/nodetasks"
)

// EtcHostsBuilder seeds some hostnames into /etc/hosts, avoiding some circular dependencies.
type EtcHostsBuilder struct {
	*NodeupModelContext
}

var _ fi.NodeupModelBuilder = &EtcHostsBuilder{}

// Build is responsible for configuring the /etc/hosts tasks.
func (b *EtcHostsBuilder) Build(c *fi.NodeupModelBuilderContext) error {

	task := &nodetasks.UpdateEtcHostsTask{
		Name: "control-plane-address",
	}

	if b.IsMaster && !b.PublishesDNSRecords() {
		task.Records = append(task.Records, nodetasks.HostRecord{
			Hostname:  b.APIInternalName(),
			Addresses: []string{"127.0.0.1"},
		})
		if b.NodeupConfig.APIServerConfig.API.PublicName != "" {
			task.Records = append(task.Records, nodetasks.HostRecord{
				Hostname:  b.NodeupConfig.APIServerConfig.API.PublicName,
				Addresses: []string{"127.0.0.1"},
			})
		}
	} else if len(b.BootConfig.APIServerIPs) > 0 {
		task.Records = append(task.Records, nodetasks.HostRecord{
			Hostname:  b.APIInternalName(),
			Addresses: b.BootConfig.APIServerIPs,
		})
		task.Records = append(task.Records, nodetasks.HostRecord{
			Hostname:  "kops-controller.internal." + b.NodeupConfig.ClusterName,
			Addresses: b.BootConfig.APIServerIPs,
		})
	}

	if b.HasAPIServer {
		if !b.HostsEtcd {
			// APIServer without local etcd: point each etcd store name to its load balancer.
			for _, store := range []string{"main", "events", "leases"} {
				addresses := b.BootConfig.EtcdIPs
				if len(b.BootConfig.EtcdClusterIPs) > 0 {
					addresses = b.BootConfig.EtcdClusterIPs[store]
				}
				task.Records = append(task.Records, nodetasks.HostRecord{
					Hostname:  store + ".etcd.internal." + b.NodeupConfig.ClusterName,
					Addresses: addresses,
				})
			}
		} else if len(b.BootConfig.EtcdClusterIPs) > 0 {
			// Hybrid APIServer hosting only a subset of etcd stores locally: point remote stores
			// to their respective load balancers.
			for _, store := range []string{"main", "events", "leases"} {
				if b.hostsEtcdCluster(store) {
					continue
				}
				if addresses := b.BootConfig.EtcdClusterIPs[store]; len(addresses) > 0 {
					task.Records = append(task.Records, nodetasks.HostRecord{
						Hostname:  store + ".etcd.internal." + b.NodeupConfig.ClusterName,
						Addresses: addresses,
					})
				}
			}
		}
	}

	if len(task.Records) != 0 {
		c.AddTask(task)
	}

	return nil
}
