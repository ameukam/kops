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
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/utils/ptr"
)

func TestValidateGCEBareMetalBootstrapGroups(t *testing.T) {
	newCluster := func(igName string) *kops.Cluster {
		return &kops.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: "gce.example.com"},
			Spec: kops.ClusterSpec{
				CloudProvider: kops.CloudProviderSpec{
					GCE: &kops.GCESpec{
						Project: "test-project",
						BareMetalBootstrap: &kops.GCEBareMetalBootstrapSpec{
							Enabled: ptr.To(true),
							Instances: []kops.GCEBareMetalBootstrapInstance{
								{
									InstanceID:    "1234567890",
									Zone:          "us-central1-a",
									InstanceGroup: igName,
									PublicKey:     "pub",
								},
							},
						},
					},
				},
			},
		}
	}

	groups := []*kops.InstanceGroup{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "nodes-metal"},
			Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleNode, Zones: []string{"us-central1-a"}},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "other-zone"},
			Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleNode, Zones: []string{"us-central1-b"}},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "control-plane-us-central1-a"},
			Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleControlPlane},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "apiserver-us-central1-a"},
			Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleAPIServer},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "mixed-node-cp"},
			Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRole("Node,ControlPlane")},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "bastion"},
			Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleBastion},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "node-with-components"},
			Spec: kops.InstanceGroupSpec{
				Role:       kops.InstanceGroupRoleNode,
				Components: []kops.ClusterComponent{kops.ClusterComponentKopsController},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "node-with-services"},
			Spec: kops.InstanceGroupSpec{
				Role:     kops.InstanceGroupRoleNode,
				Services: []kops.WellKnownService{kops.WellKnownServiceKopsController},
			},
		},
	}

	tests := []struct {
		name          string
		igName        string
		wantErrSubstr string
	}{
		{name: "pure Node IG allowed", igName: "nodes-metal"},
		{name: "pin outside group zones", igName: "other-zone", wantErrSubstr: "not declared by InstanceGroup"},
		{name: "unknown IG rejected", igName: "nonexistent", wantErrSubstr: "unknown InstanceGroup"},
		{name: "ControlPlane IG rejected", igName: "control-plane-us-central1-a", wantErrSubstr: "only pure Node InstanceGroups"},
		{name: "APIServer IG rejected", igName: "apiserver-us-central1-a", wantErrSubstr: "only pure Node InstanceGroups"},
		{name: "composite Node+ControlPlane IG rejected", igName: "mixed-node-cp", wantErrSubstr: "only pure Node InstanceGroups"},
		{name: "Bastion IG rejected", igName: "bastion", wantErrSubstr: "only pure Node InstanceGroups"},
		{name: "Node IG with control-plane components rejected", igName: "node-with-components", wantErrSubstr: "control-plane services or components"},
		{name: "Node IG with control-plane services rejected", igName: "node-with-services", wantErrSubstr: "control-plane services or components"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateGCEBareMetalBootstrapGroups(newCluster(tc.igName), groups)
			if tc.wantErrSubstr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErrSubstr, err)
			}
		})
	}
}
