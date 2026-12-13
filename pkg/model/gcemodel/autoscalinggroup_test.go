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

package gcemodel

import (
	"cmp"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gcemock "k8s.io/kops/cloudmock/gce"
	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/pkg/model"
	"k8s.io/kops/pkg/model/iam"
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/upup/pkg/fi/cloudup/terraform"
	"k8s.io/kops/upup/pkg/fi/fitasks"
)

func TestSplitToZones(t *testing.T) {
	testcases := []struct {
		name     string
		minSize  *int32
		zones    []string
		expected map[string]int
		role     kops.InstanceGroupRole
		mustErr  bool
	}{
		{
			name:    "no zones, minSize 2",
			minSize: new(int32(2)),
			mustErr: true,
		},
		{
			name:    "1 zone, minSize 2",
			minSize: new(int32(2)),
			zones:   []string{"us-central1-a"},
			expected: map[string]int{
				"us-central1-a": 2,
			},
		},
		{
			name:    "2 zones, minSize 2",
			minSize: new(int32(2)),
			zones:   []string{"us-central1-a", "us-central1-b"},
			expected: map[string]int{
				"us-central1-a": 1,
				"us-central1-b": 1,
			},
		},
		{
			name:    "2 zones, minSize 3",
			minSize: new(int32(3)),
			zones:   []string{"us-central1-a", "us-central1-b"},
			expected: map[string]int{
				"us-central1-a": 2,
				"us-central1-b": 1,
			},
		},
		{
			name:    "3 zones, minSize 2",
			minSize: new(int32(2)),
			zones:   []string{"us-central1-a", "us-central1-b", "us-central1-c"},
			expected: map[string]int{
				"us-central1-a": 1,
				"us-central1-b": 1,
				"us-central1-c": 0,
			},
		},
		{
			name:    "1 zone, default minSize",
			minSize: nil, // Defaults to 1 by default
			zones:   []string{"us-central1-a"},
			expected: map[string]int{
				"us-central1-a": 1,
			},
		},
		{
			name:    "2 zones, default minSize (Node)",
			minSize: nil, // Defaults to 2 for Node
			role:    kops.InstanceGroupRoleNode,
			zones:   []string{"us-central1-a", "us-central1-b"},
			expected: map[string]int{
				"us-central1-a": 1,
				"us-central1-b": 1,
			},
		},
	}

	for _, g := range testcases {
		t.Run(g.name, func(t *testing.T) {
			ig := &kops.InstanceGroup{}
			ig.ObjectMeta.Name = "nodes"
			ig.Spec.Role = g.role
			ig.Spec.MinSize = g.minSize
			ig.Spec.Zones = g.zones

			b := &AutoscalingGroupModelBuilder{
				GCEModelContext: &GCEModelContext{
					KopsModelContext: &model.KopsModelContext{},
				},
			}

			actual, err := b.splitToZones(ig)

			if g.mustErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)

			if !reflect.DeepEqual(actual, g.expected) {
				t.Errorf("unexpected result. expected=%v, actual=%v", g.expected, actual)
			}
		})
	}
}

func TestBuildAutoscalerEnvVars(t *testing.T) {
	tests := []struct {
		machineType string
		image       string
		labels      map[string]string
		taints      []string
		want        string
	}{
		{
			machineType: "",
			want:        "os_distribution=ubuntu;arch=amd64;os=linux",
		},
		{
			machineType: "c4-standard-288-metal",
			want:        "os_distribution=ubuntu;arch=amd64;os=linux",
		},
		{
			machineType: "c4d-standard-16",
			want:        "os_distribution=ubuntu;arch=amd64;os=linux",
		},
		{
			machineType: "c4a-highmem-96-metal",
			want:        "os_distribution=ubuntu;arch=arm64;os=linux",
		},
		{
			machineType: "n4a-standard-8",
			image:       "cos-cloud/cos-arm64-stable",
			labels:      map[string]string{"b": "2", "a": "1"},
			taints:      []string{"dedicated=arm64:NoSchedule"},
			want:        "os_distribution=cos;arch=arm64;os=linux;node_labels=a=1,b=2;node_taints=dedicated=arm64:NoSchedule",
		},
		{
			machineType: "t2a-standard-4",
			want:        "os_distribution=ubuntu;arch=arm64;os=linux",
		},
		{
			machineType: "a4x-highgpu-4g",
			want:        "os_distribution=ubuntu;arch=arm64;os=linux",
		},
		{
			machineType: "a5x-highgpu-4g-metal",
			want:        "os_distribution=ubuntu;arch=arm64;os=linux",
		},
	}

	for _, tc := range tests {
		t.Run(cmp.Or(tc.machineType, "empty"), func(t *testing.T) {
			ig := &kops.InstanceGroup{
				Spec: kops.InstanceGroupSpec{
					MachineType: tc.machineType,
					Image:       tc.image,
					NodeLabels:  tc.labels,
					Taints:      tc.taints,
				},
			}
			got := buildAutoscalerEnvVars(ig)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestBuildInstanceTemplateGCEFieldsAndAliasIPRanges(t *testing.T) {
	cluster := &kops.Cluster{
		ObjectMeta: metav1.ObjectMeta{Name: "gce-templates.example.com"},
		Spec: kops.ClusterSpec{
			CloudProvider: kops.CloudProviderSpec{
				GCE: &kops.GCESpec{
					Project:        "test-project",
					ServiceAccount: "default",
				},
			},
			Networking: kops.NetworkingSpec{
				GCP: &kops.GCPNetworkingSpec{},
				Subnets: []kops.ClusterSubnetSpec{
					{
						Name:   "us-central1",
						Region: "us-central1",
						Type:   kops.SubnetTypePrivate,
					},
				},
			},
			KubeControllerManager: &kops.KubeControllerManagerConfig{
				NodeCIDRMaskSize: new(int32(25)),
			},
		},
	}

	igWithGCE := &kops.InstanceGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "workers-c3"},
		Spec: kops.InstanceGroupSpec{
			Role:        kops.InstanceGroupRoleNode,
			MachineType: "c3-standard-44",
			Image:       "ubuntu-os-cloud/ubuntu-2404-noble-amd64-v20240423",
			MinSize:     new(int32(1)),
			MaxSize:     new(int32(1)),
			Subnets:     []string{"us-central1"},
			Zones:       []string{"us-central1-a"},
			GCE: &kops.GCEInstanceGroupSpec{
				EnableNestedVirtualization: new(true),
				NicType:                    new("GVNIC"),
				TotalEgressBandwidthTier:   new("TIER_1"),
			},
		},
	}

	igDefault := &kops.InstanceGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "workers-default"},
		Spec: kops.InstanceGroupSpec{
			Role:        kops.InstanceGroupRoleNode,
			MachineType: "n4-standard-4",
			Image:       "ubuntu-os-cloud/ubuntu-2404-noble-amd64-v20240423",
			MinSize:     new(int32(1)),
			MaxSize:     new(int32(1)),
			Subnets:     []string{"us-central1"},
			Zones:       []string{"us-central1-a"},
		},
	}

	kopsCtx := &model.KopsModelContext{
		IAMModelContext: iam.IAMModelContext{Cluster: cluster},
		InstanceGroups:  []*kops.InstanceGroup{igWithGCE, igDefault},
	}
	b := &AutoscalingGroupModelBuilder{
		GCEModelContext: &GCEModelContext{
			KopsModelContext: kopsCtx,
		},
		BootstrapScriptBuilder: &model.BootstrapScriptBuilder{
			KopsModelContext: kopsCtx,
			Lifecycle:        fi.LifecycleSync,
		},
		Lifecycle: fi.LifecycleSync,
	}

	ctx := &fi.CloudupModelBuilderContext{
		Tasks: make(map[string]fi.CloudupTask),
	}
	for _, kp := range model.KeypairNamesForInstanceGroup(cluster, igWithGCE) {
		ctx.Tasks["Keypair/"+kp] = &fitasks.Keypair{Name: new(kp)}
	}
	subnet := &cluster.Spec.Networking.Subnets[0]

	tmpl, err := b.buildInstanceTemplate(ctx, igWithGCE, subnet)
	require.NoError(t, err)
	assert.Equal(t, new(true), tmpl.EnableNestedVirtualization)
	assert.Equal(t, new("GVNIC"), tmpl.NicType)
	assert.Equal(t, new("TIER_1"), tmpl.TotalEgressBandwidthTier)
	assert.Equal(t, new(false), tmpl.CanIPForward)
	assert.Equal(t, map[string]string{b.NameForIPAliasRange("pods"): "/25"}, tmpl.AliasIPRanges)

	// Render the built task to Terraform and verify alias_ip_range and GCE fields are emitted.
	// Replace the lazy bootstrap script task resource so RenderTerraform can materialize metadata without running BootstrapScript.
	tmpl.Metadata["startup-script"] = fi.NewStringResource("#!/bin/sh\necho bootstrap\n")
	cloud := gcemock.InstallMockGCECloud("us-central1", "test-project")
	outDir := t.TempDir()
	tfTarget := terraform.NewTerraformTarget(cloud, "test-project", outDir, nil)
	require.NoError(t, tmpl.RenderTerraform(tfTarget, nil, tmpl, tmpl))
	require.NoError(t, tfTarget.Finish(nil))
	tfBytes, err := os.ReadFile(filepath.Join(outDir, "kubernetes.tf"))
	require.NoError(t, err)
	hcl := string(tfBytes)
	assert.Contains(t, hcl, "alias_ip_range {")
	assert.Contains(t, hcl, `ip_cidr_range         = "/25"`)
	assert.Contains(t, hcl, `subnetwork_range_name = "`+b.NameForIPAliasRange("pods")+`"`)
	assert.Contains(t, hcl, "enable_nested_virtualization = true")
	assert.Contains(t, hcl, `nic_type   = "GVNIC"`)
	assert.Contains(t, hcl, `total_egress_bandwidth_tier = "TIER_1"`)

	// Default IG without spec.gce leaves new fields unset while keeping alias_ip_range.
	defTmpl, err := b.buildInstanceTemplate(ctx, igDefault, subnet)
	require.NoError(t, err)
	assert.Nil(t, defTmpl.EnableNestedVirtualization)
	assert.Nil(t, defTmpl.NicType)
	assert.Nil(t, defTmpl.TotalEgressBandwidthTier)
	assert.Equal(t, map[string]string{b.NameForIPAliasRange("pods"): "/25"}, defTmpl.AliasIPRanges)
}
