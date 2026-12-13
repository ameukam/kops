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
