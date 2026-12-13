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

package validation

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/kops/pkg/apis/kops"
)

func TestGCEValidateInstanceGroupSpec(t *testing.T) {
	const (
		unsupportedNic   = "Unsupported value::spec.gce.nicType"
		invalidNic       = "Invalid value::spec.gce.nicType"
		unsupportedTier  = "Unsupported value::spec.gce.totalEgressBandwidthTier"
		invalidTier      = "Invalid value::spec.gce.totalEgressBandwidthTier"
		invalidNested    = "Invalid value::spec.gce.enableNestedVirtualization"
		forbiddenGCEConf = "Forbidden::spec.gce"
	)

	newGCECluster := func() *kops.Cluster {
		return &kops.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: "test.example.com"},
			Spec: kops.ClusterSpec{
				CloudProvider: kops.CloudProviderSpec{
					GCE: &kops.GCESpec{Project: "test-project"},
				},
				Networking: kops.NetworkingSpec{
					Subnets: []kops.ClusterSubnetSpec{
						{Name: "us-central1", Region: "us-central1", Type: kops.SubnetTypePrivate},
					},
				},
			},
		}
	}

	newIG := func(machineType string, gceSpec *kops.GCEInstanceGroupSpec) *kops.InstanceGroup {
		return &kops.InstanceGroup{
			ObjectMeta: metav1.ObjectMeta{Name: "nodes"},
			Spec: kops.InstanceGroupSpec{
				Role:        kops.InstanceGroupRoleNode,
				Image:       "ubuntu-os-cloud/ubuntu-2404-noble-amd64-v20240423",
				MachineType: machineType,
				MinSize:     new(int32(1)),
				MaxSize:     new(int32(1)),
				Subnets:     []string{"us-central1"},
				Zones:       []string{"us-central1-a"},
				GCE:         gceSpec,
			},
		}
	}

	tests := []struct {
		name           string
		machineType    string
		gceSpec        *kops.GCEInstanceGroupSpec
		expectedErrors []string
	}{
		{
			name:        "nil gce spec remains backward compatible on e2",
			machineType: "e2-medium",
		},
		{
			name:        "nil gce spec remains backward compatible on arm",
			machineType: "c4a-standard-4",
		},
		{
			name:        "nil gce spec remains backward compatible on metal",
			machineType: "c4a-highmem-96-metal",
		},
		{
			name:        "empty gce spec allowed",
			machineType: "e2-medium",
			gceSpec:     &kops.GCEInstanceGroupSpec{},
		},
		{
			name:           "invalid nicType empty string",
			machineType:    "n4-standard-4",
			gceSpec:        &kops.GCEInstanceGroupSpec{NicType: new("")},
			expectedErrors: []string{unsupportedNic},
		},
		{
			name:           "invalid nicType unknown value",
			machineType:    "n4-standard-4",
			gceSpec:        &kops.GCEInstanceGroupSpec{NicType: new("IRDMA")},
			expectedErrors: []string{unsupportedNic},
		},
		{
			name:           "invalid totalEgressBandwidthTier empty string",
			machineType:    "c4-standard-48",
			gceSpec:        &kops.GCEInstanceGroupSpec{TotalEgressBandwidthTier: new("")},
			expectedErrors: []string{unsupportedTier},
		},
		{
			name:           "invalid totalEgressBandwidthTier unknown value",
			machineType:    "c4-standard-48",
			gceSpec:        &kops.GCEInstanceGroupSpec{TotalEgressBandwidthTier: new("TIER_2")},
			expectedErrors: []string{unsupportedTier},
		},
		{
			name:        "GVNIC allowed on gen4 x86 VM",
			machineType: "n4-standard-4",
			gceSpec:     &kops.GCEInstanceGroupSpec{NicType: new("GVNIC")},
		},
		{
			name:        "GVNIC allowed on arm VM",
			machineType: "c4a-standard-32",
			gceSpec:     &kops.GCEInstanceGroupSpec{NicType: new("GVNIC")},
		},
		{
			name:        "GVNIC allowed on e2 VM",
			machineType: "e2-medium",
			gceSpec:     &kops.GCEInstanceGroupSpec{NicType: new("GVNIC")},
		},
		{
			name:           "GVNIC rejected on bare metal",
			machineType:    "c4a-highmem-96-metal",
			gceSpec:        &kops.GCEInstanceGroupSpec{NicType: new("GVNIC")},
			expectedErrors: []string{invalidNic},
		},
		{
			name:        "IDPF allowed on bare metal",
			machineType: "c3-standard-192-metal",
			gceSpec:     &kops.GCEInstanceGroupSpec{NicType: new("IDPF")},
		},
		{
			name:        "IDPF allowed on c4a bare metal",
			machineType: "c4a-highmem-96-metal",
			gceSpec:     &kops.GCEInstanceGroupSpec{NicType: new("IDPF")},
		},
		{
			name:           "IDPF rejected on non-metal VM",
			machineType:    "n4-standard-4",
			gceSpec:        &kops.GCEInstanceGroupSpec{NicType: new("IDPF")},
			expectedErrors: []string{invalidNic},
		},
		{
			name:        "VIRTIO_NET allowed on e2",
			machineType: "e2-medium",
			gceSpec:     &kops.GCEInstanceGroupSpec{NicType: new("VIRTIO_NET")},
		},
		{
			name:        "VIRTIO_NET allowed on n2",
			machineType: "n2-standard-8",
			gceSpec:     &kops.GCEInstanceGroupSpec{NicType: new("VIRTIO_NET")},
		},
		{
			name:           "VIRTIO_NET rejected on gen3 VM",
			machineType:    "c3-standard-44",
			gceSpec:        &kops.GCEInstanceGroupSpec{NicType: new("VIRTIO_NET")},
			expectedErrors: []string{invalidNic},
		},
		{
			name:           "VIRTIO_NET rejected on gen4 VM",
			machineType:    "n4d-standard-8",
			gceSpec:        &kops.GCEInstanceGroupSpec{NicType: new("VIRTIO_NET")},
			expectedErrors: []string{invalidNic},
		},
		{
			name:           "VIRTIO_NET rejected on gen2 arm VM",
			machineType:    "t2a-standard-4",
			gceSpec:        &kops.GCEInstanceGroupSpec{NicType: new("VIRTIO_NET")},
			expectedErrors: []string{invalidNic},
		},
		{
			name:           "VIRTIO_NET rejected on bare metal",
			machineType:    "c3-standard-192-metal",
			gceSpec:        &kops.GCEInstanceGroupSpec{NicType: new("VIRTIO_NET")},
			expectedErrors: []string{invalidNic},
		},
		{
			name:        "DEFAULT bandwidth tier allowed on e2",
			machineType: "e2-medium",
			gceSpec:     &kops.GCEInstanceGroupSpec{TotalEgressBandwidthTier: new("DEFAULT")},
		},
		{
			name:        "TIER_1 allowed on n2-standard-32 with GVNIC",
			machineType: "n2-standard-32",
			gceSpec: &kops.GCEInstanceGroupSpec{
				NicType:                  new("GVNIC"),
				TotalEgressBandwidthTier: new("TIER_1"),
			},
		},
		{
			name:        "TIER_1 allowed on n2 custom 32 vCPUs with GVNIC",
			machineType: "n2-custom-32-131072",
			gceSpec: &kops.GCEInstanceGroupSpec{
				NicType:                  new("GVNIC"),
				TotalEgressBandwidthTier: new("TIER_1"),
			},
		},
		{
			name:        "TIER_1 allowed on n2d custom 48 vCPUs with GVNIC",
			machineType: "n2d-custom-48-196608",
			gceSpec: &kops.GCEInstanceGroupSpec{
				NicType:                  new("GVNIC"),
				TotalEgressBandwidthTier: new("TIER_1"),
			},
		},
		{
			name:           "TIER_1 on gen2 requires explicit GVNIC",
			machineType:    "n2-standard-32",
			gceSpec:        &kops.GCEInstanceGroupSpec{TotalEgressBandwidthTier: new("TIER_1")},
			expectedErrors: []string{invalidTier},
		},
		{
			name:        "TIER_1 rejected with VIRTIO_NET",
			machineType: "n2-standard-32",
			gceSpec: &kops.GCEInstanceGroupSpec{
				NicType:                  new("VIRTIO_NET"),
				TotalEgressBandwidthTier: new("TIER_1"),
			},
			expectedErrors: []string{invalidTier},
		},
		{
			name:        "TIER_1 rejected below n2 vCPU minimum",
			machineType: "n2-standard-16",
			gceSpec: &kops.GCEInstanceGroupSpec{
				NicType:                  new("GVNIC"),
				TotalEgressBandwidthTier: new("TIER_1"),
			},
			expectedErrors: []string{invalidTier},
		},
		{
			name:        "TIER_1 rejected below n2d vCPU minimum",
			machineType: "n2d-standard-32",
			gceSpec: &kops.GCEInstanceGroupSpec{
				NicType:                  new("GVNIC"),
				TotalEgressBandwidthTier: new("TIER_1"),
			},
			expectedErrors: []string{invalidTier},
		},
		{
			name:        "TIER_1 allowed on c4-standard-48 without explicit nicType",
			machineType: "c4-standard-48",
			gceSpec:     &kops.GCEInstanceGroupSpec{TotalEgressBandwidthTier: new("TIER_1")},
		},
		{
			name:        "TIER_1 allowed on c4a-standard-32 with GVNIC",
			machineType: "c4a-standard-32",
			gceSpec: &kops.GCEInstanceGroupSpec{
				NicType:                  new("GVNIC"),
				TotalEgressBandwidthTier: new("TIER_1"),
			},
		},
		{
			name:        "TIER_1 allowed on c4a bare metal with IDPF",
			machineType: "c4a-highmem-96-metal",
			gceSpec: &kops.GCEInstanceGroupSpec{
				NicType:                  new("IDPF"),
				TotalEgressBandwidthTier: new("TIER_1"),
			},
		},
		{
			name:           "TIER_1 rejected on c4-standard-32 below 48 vCPUs",
			machineType:    "c4-standard-32",
			gceSpec:        &kops.GCEInstanceGroupSpec{TotalEgressBandwidthTier: new("TIER_1")},
			expectedErrors: []string{invalidTier},
		},
		{
			name:           "TIER_1 rejected on c4 lssd below 288 vCPUs",
			machineType:    "c4-standard-48-lssd",
			gceSpec:        &kops.GCEInstanceGroupSpec{TotalEgressBandwidthTier: new("TIER_1")},
			expectedErrors: []string{invalidTier},
		},
		{
			name:        "TIER_1 allowed on c4 lssd 288 vCPUs",
			machineType: "c4-standard-288-lssd",
			gceSpec:     &kops.GCEInstanceGroupSpec{TotalEgressBandwidthTier: new("TIER_1")},
		},
		{
			name:           "TIER_1 rejected on unsupported n4 series",
			machineType:    "n4-standard-64",
			gceSpec:        &kops.GCEInstanceGroupSpec{TotalEgressBandwidthTier: new("TIER_1")},
			expectedErrors: []string{invalidTier},
		},
		{
			name:           "TIER_1 rejected on unsupported c4n series",
			machineType:    "c4n-standard-48",
			gceSpec:        &kops.GCEInstanceGroupSpec{TotalEgressBandwidthTier: new("TIER_1")},
			expectedErrors: []string{invalidTier},
		},
		{
			name:           "TIER_1 rejected on e2",
			machineType:    "e2-standard-32",
			gceSpec:        &kops.GCEInstanceGroupSpec{TotalEgressBandwidthTier: new("TIER_1")},
			expectedErrors: []string{invalidTier},
		},
		{
			name:        "nested virtualization allowed on n4 Intel VM",
			machineType: "n4-standard-8",
			gceSpec:     &kops.GCEInstanceGroupSpec{EnableNestedVirtualization: new(true)},
		},
		{
			name:        "nested virtualization allowed on n4d AMD VM",
			machineType: "n4d-standard-8",
			gceSpec:     &kops.GCEInstanceGroupSpec{EnableNestedVirtualization: new(true)},
		},
		{
			name:        "nested virtualization allowed on c3 Intel VM with GVNIC and TIER_1",
			machineType: "c3-standard-44",
			gceSpec: &kops.GCEInstanceGroupSpec{
				EnableNestedVirtualization: new(true),
				NicType:                    new("GVNIC"),
				TotalEgressBandwidthTier:   new("TIER_1"),
			},
		},
		{
			name:        "nested virtualization allowed on m4",
			machineType: "m4-megamem-112",
			gceSpec:     &kops.GCEInstanceGroupSpec{EnableNestedVirtualization: new(true)},
		},
		{
			name:           "nested virtualization rejected on E2",
			machineType:    "e2-medium",
			gceSpec:        &kops.GCEInstanceGroupSpec{EnableNestedVirtualization: new(true)},
			expectedErrors: []string{invalidNested},
		},
		{
			name:           "nested virtualization rejected on Arm c4a",
			machineType:    "c4a-standard-4",
			gceSpec:        &kops.GCEInstanceGroupSpec{EnableNestedVirtualization: new(true)},
			expectedErrors: []string{invalidNested},
		},
		{
			name:           "nested virtualization rejected on Arm n4a",
			machineType:    "n4a-standard-4",
			gceSpec:        &kops.GCEInstanceGroupSpec{EnableNestedVirtualization: new(true)},
			expectedErrors: []string{invalidNested},
		},
		{
			name:           "nested virtualization rejected on Arm t2a",
			machineType:    "t2a-standard-4",
			gceSpec:        &kops.GCEInstanceGroupSpec{EnableNestedVirtualization: new(true)},
			expectedErrors: []string{invalidNested},
		},
		{
			name:           "nested virtualization rejected on non-N4D AMD n2d",
			machineType:    "n2d-standard-8",
			gceSpec:        &kops.GCEInstanceGroupSpec{EnableNestedVirtualization: new(true)},
			expectedErrors: []string{invalidNested},
		},
		{
			name:           "nested virtualization rejected on non-N4D AMD c3d",
			machineType:    "c3d-standard-30",
			gceSpec:        &kops.GCEInstanceGroupSpec{EnableNestedVirtualization: new(true)},
			expectedErrors: []string{invalidNested},
		},
		{
			name:           "nested virtualization rejected on non-N4D AMD c4d",
			machineType:    "c4d-standard-48",
			gceSpec:        &kops.GCEInstanceGroupSpec{EnableNestedVirtualization: new(true)},
			expectedErrors: []string{invalidNested},
		},
		{
			name:           "nested virtualization rejected on non-N4D AMD t2d",
			machineType:    "t2d-standard-4",
			gceSpec:        &kops.GCEInstanceGroupSpec{EnableNestedVirtualization: new(true)},
			expectedErrors: []string{invalidNested},
		},
		{
			name:           "nested virtualization rejected on memory-optimized m3",
			machineType:    "m3-megamem-64",
			gceSpec:        &kops.GCEInstanceGroupSpec{EnableNestedVirtualization: new(true)},
			expectedErrors: []string{invalidNested},
		},
		{
			name:           "nested virtualization rejected on bare metal",
			machineType:    "c3-standard-192-metal",
			gceSpec:        &kops.GCEInstanceGroupSpec{EnableNestedVirtualization: new(true)},
			expectedErrors: []string{invalidNested},
		},
		{
			name:        "explicit enableNestedVirtualization=false allowed on E2",
			machineType: "e2-medium",
			gceSpec:     &kops.GCEInstanceGroupSpec{EnableNestedVirtualization: new(false)},
		},
		{
			name:        "explicit enableNestedVirtualization=false allowed on bare metal",
			machineType: "c4a-highmem-96-metal",
			gceSpec:     &kops.GCEInstanceGroupSpec{EnableNestedVirtualization: new(false)},
		},
	}

	cluster := newGCECluster()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ig := newIG(tc.machineType, tc.gceSpec)
			errs := CrossValidateInstanceGroup(ig, cluster, nil, true)
			testErrors(t, tc.name, errs, tc.expectedErrors)
		})
	}

	t.Run("spec.gce rejected on non-GCE cluster", func(t *testing.T) {
		awsCluster := &kops.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: "aws.example.com"},
			Spec: kops.ClusterSpec{
				CloudProvider: kops.CloudProviderSpec{
					AWS: &kops.AWSSpec{},
				},
				Networking: kops.NetworkingSpec{
					Subnets: []kops.ClusterSubnetSpec{
						{Name: "us-east-1a", Zone: "us-east-1a", Type: kops.SubnetTypePrivate},
					},
				},
			},
		}
		ig := newIG("n4-standard-4", &kops.GCEInstanceGroupSpec{NicType: new("GVNIC")})
		ig.Spec.Subnets = []string{"us-east-1a"}
		ig.Spec.Zones = nil
		errs := CrossValidateInstanceGroup(ig, awsCluster, nil, true)
		testErrors(t, "non-GCE spec.gce", errs, []string{forbiddenGCEConf})
	})
}

func TestGCEValidateClusterHyperdiskExtremeEtcd(t *testing.T) {
	newCluster := func(volumeType *string, iops *int32, throughput *int32) *kops.Cluster {
		return &kops.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: "test.example.com"},
			Spec: kops.ClusterSpec{
				CloudProvider: kops.CloudProviderSpec{
					GCE: &kops.GCESpec{Project: "test-project"},
				},
				EtcdClusters: []kops.EtcdClusterSpec{
					{
						Name: "main",
						Members: []kops.EtcdMemberSpec{
							{
								Name:             "a",
								InstanceGroup:    new("control-plane-a"),
								VolumeType:       volumeType,
								VolumeIOPS:       iops,
								VolumeThroughput: throughput,
							},
						},
					},
				},
			},
		}
	}

	tests := []struct {
		name           string
		volumeType     *string
		iops           *int32
		throughput     *int32
		expectedErrors []string
	}{
		{
			name:       "hyperdisk-extreme with IOPS and no throughput allowed",
			volumeType: new("hyperdisk-extreme"),
			iops:       new(int32(10000)),
		},
		{
			name:           "hyperdisk-extreme with explicit positive throughput rejected",
			volumeType:     new("hyperdisk-extreme"),
			iops:           new(int32(10000)),
			throughput:     new(int32(250)),
			expectedErrors: []string{"Forbidden::spec.etcdClusters[0].etcdMembers[0].volumeThroughput"},
		},
		{
			name:           "hyperdisk-extreme with negative throughput rejected",
			volumeType:     new("hyperdisk-extreme"),
			throughput:     new(int32(-1)),
			expectedErrors: []string{"Invalid value::spec.etcdClusters[0].etcdMembers[0].volumeThroughput"},
		},
		{
			name:       "hyperdisk-balanced with explicit throughput allowed",
			volumeType: new("hyperdisk-balanced"),
			iops:       new(int32(3000)),
			throughput: new(int32(250)),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			errs := gceValidateCluster(newCluster(tc.volumeType, tc.iops, tc.throughput))
			testErrors(t, tc.name, errs, tc.expectedErrors)
		})
	}
}
