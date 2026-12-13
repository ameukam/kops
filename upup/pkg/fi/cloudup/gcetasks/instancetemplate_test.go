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

package gcetasks

import (
	"cmp"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	compute "google.golang.org/api/compute/v1"
	gcemock "k8s.io/kops/cloudmock/gce"
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/upup/pkg/fi/cloudup/gce"
	"k8s.io/kops/upup/pkg/fi/cloudup/terraform"
)

func TestGuessMachineTypeInfo(t *testing.T) {
	tests := []struct {
		machineType       string
		supportsMigration bool
	}{
		{machineType: "", supportsMigration: true},
		{machineType: "n4-standard-4", supportsMigration: true},
		{machineType: "c4a-standard-4", supportsMigration: true},
		{machineType: "e2-medium", supportsMigration: true},
		// GPU machine families cannot be live migrated.
		{machineType: "a3-highgpu-8g", supportsMigration: false},
		{machineType: "a4x-highgpu-4g", supportsMigration: false},
		{machineType: "g2-standard-4", supportsMigration: false},
		// Bare metal machine types cannot be live migrated.
		{machineType: "c4a-highmem-96-metal", supportsMigration: false},
		{machineType: "c4a-standard-96-metal", supportsMigration: false},
		{machineType: "c3-standard-192-metal", supportsMigration: false},
		{machineType: "c4-highmem-288-lssd-metal", supportsMigration: false},
		{machineType: "z3-highmem-192-highlssd-metal", supportsMigration: false},
	}

	for _, tc := range tests {
		t.Run(cmp.Or(tc.machineType, "empty"), func(t *testing.T) {
			info, err := guessMachineTypeInfo(tc.machineType)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if info.SupportsMigration != tc.supportsMigration {
				t.Errorf("SupportsMigration = %v, want %v", info.SupportsMigration, tc.supportsMigration)
			}

			wantOnHostMaintenance := "MIGRATE"
			if !tc.supportsMigration {
				wantOnHostMaintenance = "TERMINATE"
			}
			scheduling := buildScheduling(info, new(false), nil, nil)
			if scheduling.OnHostMaintenance != wantOnHostMaintenance {
				t.Errorf("OnHostMaintenance = %q, want %q", scheduling.OnHostMaintenance, wantOnHostMaintenance)
			}
		})
	}
}

func TestInstanceTemplateSubnetRegion(t *testing.T) {
	newTemplate := func(subnetRegion *string) *InstanceTemplate {
		return &InstanceTemplate{
			Name:            new("nodes-east"),
			NamePrefix:      new("nodes-east"),
			Lifecycle:       fi.LifecycleSync,
			Network:         &Network{Name: new("default")},
			Subnet:          &Subnet{Name: new("sn-east"), Region: subnetRegion},
			MachineType:     new("n4-standard-4"),
			BootDiskImage:   new("ubuntu-os-cloud/ubuntu-2404-noble-amd64-v20240423"),
			BootDiskSizeGB:  new(int64(64)),
			BootDiskType:    new("hyperdisk-balanced"),
			CanIPForward:    new(true),
			HasExternalIP:   new(false),
			Tags:            []string{"k8s-node"},
			Scopes:          []string{"compute-rw"},
			ServiceAccounts: []*ServiceAccount{{Email: new("default"), Shared: new(true)}},
		}
	}

	t.Run("mapToGCE", func(t *testing.T) {
		gotEast, err := newTemplate(new("us-east1")).mapToGCE("test-project", "us-central1")
		if err != nil {
			t.Fatalf("mapToGCE error: %v", err)
		}
		wantEast := "https://www.googleapis.com/compute/v1/projects/test-project/regions/us-east1/subnetworks/sn-east"
		if got := gotEast.Properties.NetworkInterfaces[0].Subnetwork; got != wantEast {
			t.Errorf("Subnetwork = %q, want %q", got, wantEast)
		}

		gotFallback, err := newTemplate(nil).mapToGCE("test-project", "us-central1")
		if err != nil {
			t.Fatalf("mapToGCE error: %v", err)
		}
		wantFallback := "https://www.googleapis.com/compute/v1/projects/test-project/regions/us-central1/subnetworks/sn-east"
		if got := gotFallback.Properties.NetworkInterfaces[0].Subnetwork; got != wantFallback {
			t.Errorf("Subnetwork = %q, want %q", got, wantFallback)
		}
	})

	t.Run("render_gce_and_find", func(t *testing.T) {
		cloud := gcemock.InstallMockGCECloud("us-central1", "test-project-sr")
		target := gce.NewGCEAPITarget(cloud)
		tmpl := newTemplate(new("us-east1"))
		if err := tmpl.RenderGCE(target, nil, tmpl, tmpl); err != nil {
			t.Fatalf("RenderGCE error: %v", err)
		}

		ctx := &fi.CloudupContext{T: fi.CloudupSubContext{Cloud: cloud}}
		found, err := newTemplate(new("us-east1")).Find(ctx)
		if err != nil {
			t.Fatalf("Find error: %v", err)
		}
		if found == nil || found.Subnet == nil || fi.ValueOf(found.Subnet.Region) != "us-east1" {
			t.Fatalf("expected Find to return Subnet.Region=us-east1, got %+v", found)
		}

		notFound, err := newTemplate(new("us-central1")).Find(ctx)
		if err != nil {
			t.Fatalf("Find error: %v", err)
		}
		if notFound != nil {
			t.Errorf("expected Find for primary region not to match secondary-region template")
		}
	})

	t.Run("render_terraform", func(t *testing.T) {
		renderHCL := func(subnetRegion *string) string {
			t.Helper()
			cloud := gcemock.InstallMockGCECloud("us-central1", "test-project-tf")
			outDir := t.TempDir()
			target := terraform.NewTerraformTarget(cloud, "test-project-tf", outDir, nil)
			tmpl := newTemplate(subnetRegion)
			if err := tmpl.RenderTerraform(target, nil, tmpl, tmpl); err != nil {
				t.Fatalf("RenderTerraform error: %v", err)
			}
			if err := target.Finish(nil); err != nil {
				t.Fatalf("Finish error: %v", err)
			}
			b, err := os.ReadFile(filepath.Join(outDir, "kubernetes.tf"))
			if err != nil {
				t.Fatalf("ReadFile error: %v", err)
			}
			return string(b)
		}

		extractTemplateBlock := func(hcl string) string {
			t.Helper()
			idx := strings.Index(hcl, `resource "google_compute_instance_template"`)
			if idx == -1 {
				t.Fatalf("missing google_compute_instance_template block in:\n%s", hcl)
			}
			return hcl[idx:]
		}

		hclEast := extractTemplateBlock(renderHCL(new("us-east1")))
		if !strings.Contains(hclEast, `"us-east1"`) || !strings.Contains(hclEast, "region") {
			t.Errorf("expected secondary-region template HCL to set region = us-east1, got:\n%s", hclEast)
		}

		hclPrimary := extractTemplateBlock(renderHCL(new("us-central1")))
		if strings.Contains(hclPrimary, "region") {
			t.Errorf("expected primary-region template HCL to omit region, got:\n%s", hclPrimary)
		}

		hclNil := extractTemplateBlock(renderHCL(nil))
		if strings.Contains(hclNil, "region") {
			t.Errorf("expected nil-region template HCL to omit region, got:\n%s", hclNil)
		}
	})
}

func TestInstanceTemplateGCEOptionsAndAliasIPRanges(t *testing.T) {
	newTemplate := func() *InstanceTemplate {
		return &InstanceTemplate{
			Name:              new("nodes"),
			NamePrefix:        new("nodes"),
			Lifecycle:         fi.LifecycleSync,
			Network:           &Network{Name: new("default")},
			Subnet:            &Subnet{Name: new("sn-central"), Region: new("us-central1")},
			MachineType:       new("c3-standard-44"),
			BootDiskImage:     new("ubuntu-os-cloud/ubuntu-2404-noble-amd64-v20240423"),
			BootDiskSizeGB:    new(int64(64)),
			BootDiskType:      new("hyperdisk-balanced"),
			CanIPForward:      new(false),
			HasExternalIP:     new(false),
			StackType:         new("IPV4_ONLY"),
			Tags:              []string{"k8s-node"},
			Scopes:            []string{"compute-rw"},
			ServiceAccounts:   []*ServiceAccount{{Email: new("default"), Shared: new(true)}},
			GuestAccelerators: []AcceleratorConfig{},
		}
	}

	t.Run("mapToGCE", func(t *testing.T) {
		defTmpl := newTemplate()
		gotDefault, err := defTmpl.mapToGCE("test-project", "us-central1")
		if err != nil {
			t.Fatalf("mapToGCE default error: %v", err)
		}
		if gotDefault.Properties.AdvancedMachineFeatures != nil {
			t.Errorf("expected nil AdvancedMachineFeatures by default, got %+v", gotDefault.Properties.AdvancedMachineFeatures)
		}
		if gotDefault.Properties.NetworkPerformanceConfig != nil {
			t.Errorf("expected nil NetworkPerformanceConfig by default, got %+v", gotDefault.Properties.NetworkPerformanceConfig)
		}
		if gotDefault.Properties.NetworkInterfaces[0].NicType != "" {
			t.Errorf("expected empty NicType by default, got %q", gotDefault.Properties.NetworkInterfaces[0].NicType)
		}
		if len(gotDefault.Properties.NetworkInterfaces[0].AliasIpRanges) != 0 {
			t.Errorf("expected no AliasIpRanges by default, got %+v", gotDefault.Properties.NetworkInterfaces[0].AliasIpRanges)
		}

		full := newTemplate()
		full.EnableNestedVirtualization = new(true)
		full.NicType = new("GVNIC")
		full.TotalEgressBandwidthTier = new("TIER_1")
		full.AliasIPRanges = map[string]string{
			"pods-range": "/24",
			"aux-range":  "/28",
		}
		gotFull, err := full.mapToGCE("test-project", "us-central1")
		if err != nil {
			t.Fatalf("mapToGCE full error: %v", err)
		}
		if gotFull.Properties.AdvancedMachineFeatures == nil || !gotFull.Properties.AdvancedMachineFeatures.EnableNestedVirtualization {
			t.Errorf("expected EnableNestedVirtualization=true, got %+v", gotFull.Properties.AdvancedMachineFeatures)
		}
		if gotFull.Properties.NetworkPerformanceConfig == nil || gotFull.Properties.NetworkPerformanceConfig.TotalEgressBandwidthTier != "TIER_1" {
			t.Errorf("expected TotalEgressBandwidthTier=TIER_1, got %+v", gotFull.Properties.NetworkPerformanceConfig)
		}
		if got := gotFull.Properties.NetworkInterfaces[0].NicType; got != "GVNIC" {
			t.Errorf("NicType = %q, want GVNIC", got)
		}
		wantAliases := []*compute.AliasIpRange{
			{SubnetworkRangeName: "aux-range", IpCidrRange: "/28"},
			{SubnetworkRangeName: "pods-range", IpCidrRange: "/24"},
		}
		if !reflect.DeepEqual(gotFull.Properties.NetworkInterfaces[0].AliasIpRanges, wantAliases) {
			t.Errorf("AliasIpRanges = %+v, want %+v", gotFull.Properties.NetworkInterfaces[0].AliasIpRanges, wantAliases)
		}
	})

	t.Run("render_gce_find_and_idempotence", func(t *testing.T) {
		cloud := gcemock.InstallMockGCECloud("us-central1", "test-project-opts")
		target := gce.NewGCEAPITarget(cloud)
		ctx := &fi.CloudupContext{T: fi.CloudupSubContext{Cloud: cloud}}

		tmpl := newTemplate()
		tmpl.EnableNestedVirtualization = new(true)
		tmpl.NicType = new("GVNIC")
		tmpl.TotalEgressBandwidthTier = new("TIER_1")
		tmpl.AliasIPRanges = map[string]string{"pods-range": "/24"}

		if err := tmpl.RenderGCE(target, nil, tmpl, tmpl); err != nil {
			t.Fatalf("RenderGCE error: %v", err)
		}

		expected := newTemplate()
		expected.EnableNestedVirtualization = new(true)
		expected.NicType = new("GVNIC")
		expected.TotalEgressBandwidthTier = new("TIER_1")
		expected.AliasIPRanges = map[string]string{"pods-range": "/24"}

		actual, err := expected.Find(ctx)
		if err != nil {
			t.Fatalf("Find error: %v", err)
		}
		if actual == nil {
			t.Fatal("expected Find to return matching template, got nil")
		}
		if !fi.ValueOf(actual.EnableNestedVirtualization) {
			t.Errorf("actual.EnableNestedVirtualization = %v, want true", actual.EnableNestedVirtualization)
		}
		if fi.ValueOf(actual.NicType) != "GVNIC" {
			t.Errorf("actual.NicType = %q, want GVNIC", fi.ValueOf(actual.NicType))
		}
		if fi.ValueOf(actual.TotalEgressBandwidthTier) != "TIER_1" {
			t.Errorf("actual.TotalEgressBandwidthTier = %q, want TIER_1", fi.ValueOf(actual.TotalEgressBandwidthTier))
		}
		if !reflect.DeepEqual(actual.AliasIPRanges, map[string]string{"pods-range": "/24"}) {
			t.Errorf("actual.AliasIPRanges = %+v, want map[pods-range:/24]", actual.AliasIPRanges)
		}

		changes := &InstanceTemplate{}
		if changed := fi.BuildChanges(actual, expected, changes); changed {
			t.Errorf("expected no changes on idempotent Find, got changes: %+v", changes)
		}

		// Changing any single field must not match the existing immutable template.
		mutators := []struct {
			name   string
			mutate func(*InstanceTemplate)
		}{
			{name: "disable nested virt", mutate: func(it *InstanceTemplate) { it.EnableNestedVirtualization = new(false) }},
			{name: "unset nested virt", mutate: func(it *InstanceTemplate) { it.EnableNestedVirtualization = nil }},
			{name: "change nicType", mutate: func(it *InstanceTemplate) { it.NicType = new("IDPF") }},
			{name: "unset nicType", mutate: func(it *InstanceTemplate) { it.NicType = nil }},
			{name: "change bandwidth tier", mutate: func(it *InstanceTemplate) { it.TotalEgressBandwidthTier = new("DEFAULT") }},
			{name: "unset bandwidth tier", mutate: func(it *InstanceTemplate) { it.TotalEgressBandwidthTier = nil }},
			{name: "change alias ip range", mutate: func(it *InstanceTemplate) { it.AliasIPRanges = map[string]string{"pods-range": "/25"} }},
			{name: "remove alias ip range", mutate: func(it *InstanceTemplate) { it.AliasIPRanges = nil }},
		}
		for _, m := range mutators {
			cand := newTemplate()
			cand.EnableNestedVirtualization = new(true)
			cand.NicType = new("GVNIC")
			cand.TotalEgressBandwidthTier = new("TIER_1")
			cand.AliasIPRanges = map[string]string{"pods-range": "/24"}
			m.mutate(cand)

			found, err := cand.Find(ctx)
			if err != nil {
				t.Fatalf("%s: Find error: %v", m.name, err)
			}
			if found != nil {
				t.Errorf("%s: expected Find to return nil for changed template", m.name)
			}
		}
	})

	t.Run("default_normalization_idempotence", func(t *testing.T) {
		cloud := gcemock.InstallMockGCECloud("us-central1", "test-project-norm")
		target := gce.NewGCEAPITarget(cloud)
		ctx := &fi.CloudupContext{T: fi.CloudupSubContext{Cloud: cloud}}

		// Create a template with unset GCE options (as existing clusters have).
		base := newTemplate()
		if err := base.RenderGCE(target, nil, base, base); err != nil {
			t.Fatalf("RenderGCE error: %v", err)
		}

		// Simulate GCE returning UNSPECIFIED_NIC_TYPE and explicit default structs.
		templates, err := cloud.Compute().InstanceTemplates().List(t.Context(), "test-project-norm")
		if err != nil || len(templates) != 1 {
			t.Fatalf("expected 1 template, got %d (err=%v)", len(templates), err)
		}
		templates[0].Properties.NetworkInterfaces[0].NicType = "UNSPECIFIED_NIC_TYPE"
		templates[0].Properties.AdvancedMachineFeatures = &compute.AdvancedMachineFeatures{EnableNestedVirtualization: false}
		templates[0].Properties.NetworkPerformanceConfig = &compute.NetworkPerformanceConfig{TotalEgressBandwidthTier: "DEFAULT"}

		// Matching against unset fields must be idempotent.
		unsetCand := newTemplate()
		actual, err := unsetCand.Find(ctx)
		if err != nil || actual == nil {
			t.Fatalf("expected Find to match normalized default template, got actual=%v err=%v", actual, err)
		}
		if fi.BuildChanges(actual, unsetCand, &InstanceTemplate{}) {
			t.Errorf("expected no changes for unset candidate against normalized default template")
		}

		// Matching against explicit false / DEFAULT must also be idempotent.
		explicitDefaults := newTemplate()
		explicitDefaults.EnableNestedVirtualization = new(false)
		explicitDefaults.TotalEgressBandwidthTier = new("DEFAULT")
		actual, err = explicitDefaults.Find(ctx)
		if err != nil || actual == nil {
			t.Fatalf("expected Find to match explicit defaults, got actual=%v err=%v", actual, err)
		}
		if fi.BuildChanges(actual, explicitDefaults, &InstanceTemplate{}) {
			t.Errorf("expected no changes for explicit false/DEFAULT against normalized default template")
		}
	})

	t.Run("render_terraform", func(t *testing.T) {
		renderHCL := func(tmpl *InstanceTemplate) string {
			t.Helper()
			cloud := gcemock.InstallMockGCECloud("us-central1", "test-project-tf")
			outDir := t.TempDir()
			target := terraform.NewTerraformTarget(cloud, "test-project-tf", outDir, nil)
			if err := tmpl.RenderTerraform(target, nil, tmpl, tmpl); err != nil {
				t.Fatalf("RenderTerraform error: %v", err)
			}
			if err := target.Finish(nil); err != nil {
				t.Fatalf("Finish error: %v", err)
			}
			b, err := os.ReadFile(filepath.Join(outDir, "kubernetes.tf"))
			if err != nil {
				t.Fatalf("ReadFile error: %v", err)
			}
			return string(b)
		}

		defaultHCL := renderHCL(newTemplate())
		for _, forbidden := range []string{"advanced_machine_features", "nic_type", "network_performance_config", "alias_ip_range"} {
			if strings.Contains(defaultHCL, forbidden) {
				t.Errorf("expected default HCL to omit %q, got:\n%s", forbidden, defaultHCL)
			}
		}

		full := newTemplate()
		full.EnableNestedVirtualization = new(true)
		full.NicType = new("GVNIC")
		full.TotalEgressBandwidthTier = new("TIER_1")
		full.AliasIPRanges = map[string]string{
			"pods-cluster": "/24",
		}
		fullHCL := renderHCL(full)
		for _, want := range []string{
			"advanced_machine_features {",
			"enable_nested_virtualization = true",
			`nic_type   = "GVNIC"`,
			"alias_ip_range {",
			`ip_cidr_range         = "/24"`,
			`subnetwork_range_name = "pods-cluster"`,
			"network_performance_config {",
			`total_egress_bandwidth_tier = "TIER_1"`,
		} {
			if !strings.Contains(fullHCL, want) {
				t.Errorf("expected full HCL to contain %q, got:\n%s", want, fullHCL)
			}
		}

		metal := newTemplate()
		metal.MachineType = new("c4a-highmem-96-metal")
		metal.NicType = new("IDPF")
		metal.TotalEgressBandwidthTier = new("TIER_1")
		metalHCL := renderHCL(metal)
		for _, want := range []string{
			`nic_type   = "IDPF"`,
			`total_egress_bandwidth_tier = "TIER_1"`,
			`on_host_maintenance = "TERMINATE"`,
		} {
			if !strings.Contains(metalHCL, want) {
				t.Errorf("expected metal HCL to contain %q, got:\n%s", want, metalHCL)
			}
		}
	})
}
