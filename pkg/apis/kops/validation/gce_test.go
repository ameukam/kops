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
