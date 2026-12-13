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

package validation

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/upup/pkg/fi/cloudup/gce"
	gcetpm "k8s.io/kops/upup/pkg/fi/cloudup/gce/tpm"
	"k8s.io/kops/util/pkg/architectures"
)

var (
	gceValidNicTypes                  = []string{"GVNIC", "IDPF", "VIRTIO_NET"}
	gceValidTotalEgressBandwidthTiers = []string{"DEFAULT", "TIER_1"}

	// Minimum vCPU counts per GCE machine series that supports TIER_1 egress bandwidth.
	// https://cloud.google.com/compute/docs/networking/configure-vm-with-high-bandwidth-configuration
	gceTier1MinVCPUs = map[string]int{
		"n2":  32,
		"n2d": 48,
		"c2":  30,
		"c2d": 32,
		"c3":  44,
		"c3d": 30,
		"c4":  48,
		"c4a": 32,
		"c4d": 48,
		"m3":  64,
		"z3":  44,
	}
)

type gceMachineTypeInfo struct {
	name    string
	series  string
	vcpus   int
	isMetal bool
	hasLSSD bool
}

func parseGCEMachineType(machineType string) gceMachineTypeInfo {
	mt := strings.TrimSpace(gce.LastComponent(machineType))
	if mt == "" {
		return gceMachineTypeInfo{}
	}
	parts := strings.Split(mt, "-")
	series := parts[0]
	info := gceMachineTypeInfo{
		name:    mt,
		series:  series,
		isMetal: strings.HasSuffix(mt, "-metal") || series == "x4" || series == "x5",
		hasLSSD: slices.Contains(parts, "lssd") || slices.Contains(parts, "standardlssd") || slices.Contains(parts, "highlssd"),
	}
	switch {
	case series == "custom" && len(parts) >= 2:
		if n, err := strconv.Atoi(parts[1]); err == nil && n > 0 {
			info.vcpus = n
		}
	case len(parts) >= 3 && parts[1] == "custom":
		if n, err := strconv.Atoi(parts[2]); err == nil && n > 0 {
			info.vcpus = n
		}
	case len(parts) >= 3:
		if n, err := strconv.Atoi(parts[2]); err == nil && n > 0 {
			info.vcpus = n
		}
	}
	return info
}

func gceIsGen3OrLaterSeries(series string) bool {
	switch series {
	case "c3", "c3d", "h3", "z3", "m3", "a3",
		"n4", "n4a", "n4d", "c4", "c4a", "c4d", "c4n", "h4d", "m4", "m4n", "z4d", "z4m", "a4", "a4x", "g4", "x4",
		"x5", "a5x":
		return true
	default:
		return false
	}
}

func gceIsNonN4DAMDSeries(series string) bool {
	switch series {
	case "n2d", "c2d", "t2d", "c3d", "c4d", "g4", "h4d", "z4d":
		return true
	default:
		return false
	}
}

func gceIsIneligibleNestedMemorySeries(series string) bool {
	switch series {
	case "m1", "m2", "m3":
		return true
	default:
		return false
	}
}

func gceTier1RequiresExplicitGVNIC(series string) bool {
	switch series {
	case "n2", "n2d", "c2", "c2d":
		return true
	default:
		return false
	}
}

func gceValidateCluster(c *kops.Cluster) field.ErrorList {
	allErrs := field.ErrorList{}

	fieldSpec := field.NewPath("spec")

	for i, subnet := range c.Spec.Networking.Subnets {
		f := fieldSpec.Child("networking", "subnets").Index(i)
		if subnet.Zone != "" {
			allErrs = append(allErrs, field.Invalid(f.Child("zone"), subnet.Zone, "zones should not be specified for GCE subnets, as GCE subnets are regional"))
		}
	}

	if provider := c.Spec.CloudProvider.GCE; provider != nil && provider.BareMetalBootstrap != nil {
		allErrs = append(allErrs, validateGCEBareMetalBootstrap(
			provider.BareMetalBootstrap, fieldSpec.Child("cloudProvider", "gce", "bareMetalBootstrap"),
		)...)
	}

	for i, etcdCluster := range c.Spec.EtcdClusters {
		for j, member := range etcdCluster.Members {
			if fi.ValueOf(member.VolumeType) == "hyperdisk-extreme" && member.VolumeThroughput != nil {
				throughputPath := fieldSpec.Child("etcdClusters").Index(i).Child("etcdMembers").Index(j).Child("volumeThroughput")
				if *member.VolumeThroughput < 0 {
					allErrs = append(allErrs, field.Invalid(throughputPath, *member.VolumeThroughput, "volumeThroughput must not be negative"))
				} else if *member.VolumeThroughput > 0 {
					allErrs = append(allErrs, field.Forbidden(throughputPath, "hyperdisk-extreme does not support explicitly provisioned throughput; throughput is derived from provisioned IOPS"))
				}
			}
		}
	}

	return allErrs
}

func gceValidateInstanceGroupSpec(ig *kops.InstanceGroup, fldPath *field.Path) field.ErrorList {
	if ig.Spec.GCE == nil {
		return nil
	}

	allErrs := field.ErrorList{}
	spec := ig.Spec.GCE
	mt := parseGCEMachineType(ig.Spec.MachineType)

	nicPath := fldPath.Child("nicType")
	nicErrs := IsValidValue(nicPath, spec.NicType, gceValidNicTypes)
	allErrs = append(allErrs, nicErrs...)

	if len(nicErrs) == 0 && spec.NicType != nil && mt.series != "" {
		nicType := *spec.NicType
		switch nicType {
		case "IDPF":
			if !mt.isMetal {
				allErrs = append(allErrs, field.Invalid(nicPath, nicType, fmt.Sprintf("IDPF is only supported on bare metal machine types, not %q", ig.Spec.MachineType)))
			}
		case "GVNIC":
			if mt.isMetal {
				allErrs = append(allErrs, field.Invalid(nicPath, nicType, fmt.Sprintf("GVNIC is not supported on bare metal machine type %q; use IDPF", ig.Spec.MachineType)))
			}
		case "VIRTIO_NET":
			if mt.isMetal {
				allErrs = append(allErrs, field.Invalid(nicPath, nicType, fmt.Sprintf("VIRTIO_NET is not supported on bare metal machine type %q; use IDPF", ig.Spec.MachineType)))
			} else if gce.MachineTypeArchitecture(mt.name) == architectures.ArchitectureArm64 {
				allErrs = append(allErrs, field.Invalid(nicPath, nicType, fmt.Sprintf("VIRTIO_NET is not supported on Arm machine type %q; use GVNIC", ig.Spec.MachineType)))
			} else if gceIsGen3OrLaterSeries(mt.series) {
				allErrs = append(allErrs, field.Invalid(nicPath, nicType, fmt.Sprintf("VIRTIO_NET is not supported on machine type %q; use GVNIC", ig.Spec.MachineType)))
			}
		}
	}

	tierPath := fldPath.Child("totalEgressBandwidthTier")
	tierErrs := IsValidValue(tierPath, spec.TotalEgressBandwidthTier, gceValidTotalEgressBandwidthTiers)
	allErrs = append(allErrs, tierErrs...)

	if len(tierErrs) == 0 && fi.ValueOf(spec.TotalEgressBandwidthTier) == "TIER_1" {
		tier := *spec.TotalEgressBandwidthTier
		if fi.ValueOf(spec.NicType) == "VIRTIO_NET" {
			allErrs = append(allErrs, field.Invalid(tierPath, tier, "TIER_1 egress bandwidth tier cannot be used with VIRTIO_NET; use GVNIC or IDPF"))
		}
		if mt.series != "" {
			minVCPUs, supported := gceTier1MinVCPUs[mt.series]
			if !supported {
				allErrs = append(allErrs, field.Invalid(tierPath, tier, fmt.Sprintf("TIER_1 egress bandwidth tier is not supported on machine type %q", ig.Spec.MachineType)))
			} else {
				if mt.series == "c4" && mt.hasLSSD && mt.vcpus > 0 && mt.vcpus < 288 {
					allErrs = append(allErrs, field.Invalid(tierPath, tier, fmt.Sprintf("TIER_1 egress bandwidth tier on C4 Local SSD machine type %q requires 288 vCPUs", ig.Spec.MachineType)))
				} else if mt.vcpus > 0 && mt.vcpus < minVCPUs {
					allErrs = append(allErrs, field.Invalid(tierPath, tier, fmt.Sprintf("TIER_1 egress bandwidth tier on %q requires at least %d vCPUs", ig.Spec.MachineType, minVCPUs)))
				}
				if spec.NicType == nil && gceTier1RequiresExplicitGVNIC(mt.series) {
					allErrs = append(allErrs, field.Invalid(tierPath, tier, fmt.Sprintf("TIER_1 egress bandwidth tier on %q requires spec.gce.nicType=GVNIC", ig.Spec.MachineType)))
				}
			}
		}
	}

	if fi.ValueOf(spec.EnableNestedVirtualization) && mt.series != "" {
		nestedPath := fldPath.Child("enableNestedVirtualization")
		switch {
		case mt.isMetal:
			allErrs = append(allErrs, field.Invalid(nestedPath, true, fmt.Sprintf("nested virtualization is not supported on bare metal machine type %q", ig.Spec.MachineType)))
		case gce.MachineTypeArchitecture(mt.name) == architectures.ArchitectureArm64:
			allErrs = append(allErrs, field.Invalid(nestedPath, true, fmt.Sprintf("nested virtualization is not supported on Arm machine type %q", ig.Spec.MachineType)))
		case mt.series == "e2":
			allErrs = append(allErrs, field.Invalid(nestedPath, true, fmt.Sprintf("nested virtualization is not supported on E2 machine type %q", ig.Spec.MachineType)))
		case gceIsNonN4DAMDSeries(mt.series):
			allErrs = append(allErrs, field.Invalid(nestedPath, true, fmt.Sprintf("nested virtualization is not supported on AMD machine type %q; only N4D supports nested virtualization among AMD series", ig.Spec.MachineType)))
		case gceIsIneligibleNestedMemorySeries(mt.series):
			allErrs = append(allErrs, field.Invalid(nestedPath, true, fmt.Sprintf("nested virtualization is not supported on memory-optimized machine type %q", ig.Spec.MachineType)))
		}
	}

	return allErrs
}

type gceBareMetalPinKey struct {
	zone       string
	instanceID string
}

func validateGCEBareMetalBootstrap(spec *kops.GCEBareMetalBootstrapSpec, fldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}
	if spec == nil {
		return allErrs
	}

	if spec.Enabled == nil && (spec.PrivateKeyPath != "" || len(spec.Instances) > 0) {
		allErrs = append(allErrs, field.Required(fldPath.Child("enabled"), "enabled must be explicitly set when configuring bareMetalBootstrap"))
	}

	if spec.PrivateKeyPath != "" {
		p := spec.PrivateKeyPath
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.HasSuffix(p, "/") || strings.ContainsAny(p, "\x00 \t\r\n") {
			allErrs = append(allErrs, field.Invalid(fldPath.Child("privateKeyPath"), p, "privateKeyPath must be a clean absolute file path"))
		}
	}

	seen := make(map[gceBareMetalPinKey]bool, len(spec.Instances))
	for i, inst := range spec.Instances {
		instPath := fldPath.Child("instances").Index(i)

		if inst.InstanceID == "" {
			allErrs = append(allErrs, field.Required(instPath.Child("instanceID"), "instanceID is required"))
		} else if !gcetpm.IsCanonicalNumericInstanceID(inst.InstanceID) {
			allErrs = append(allErrs, field.Invalid(instPath.Child("instanceID"), inst.InstanceID, "instanceID must be a canonical positive numeric GCE instance ID"))
		}

		if inst.Zone == "" {
			allErrs = append(allErrs, field.Required(instPath.Child("zone"), "zone is required"))
		} else if !gce.IsValidZone(inst.Zone) {
			allErrs = append(allErrs, field.Invalid(instPath.Child("zone"), inst.Zone, "zone must be a valid GCE zone name"))
		}

		if inst.Zone != "" && inst.InstanceID != "" {
			key := gceBareMetalPinKey{zone: inst.Zone, instanceID: inst.InstanceID}
			if seen[key] {
				allErrs = append(allErrs, field.Duplicate(instPath, fmt.Sprintf("%s/%s", inst.Zone, inst.InstanceID)))
			}
			seen[key] = true
		}

		if inst.InstanceGroup == "" {
			allErrs = append(allErrs, field.Required(instPath.Child("instanceGroup"), "instanceGroup is required"))
		} else {
			allErrs = append(allErrs, ValidateInstanceGroupName(inst.InstanceGroup, instPath.Child("instanceGroup"))...)
		}

		if strings.TrimSpace(inst.PublicKey) == "" {
			allErrs = append(allErrs, field.Required(instPath.Child("publicKey"), "publicKey is required"))
		} else if _, err := gcetpm.ParseAndValidateBareMetalPublicKey(inst.PublicKey); err != nil {
			// Redact the raw value so an accidentally pasted private key is never echoed in errors.
			allErrs = append(allErrs, field.Invalid(instPath.Child("publicKey"), "<redacted>", err.Error()))
		}
	}

	return allErrs
}

func gceValidateInstanceGroup(ig *kops.InstanceGroup, cloud gce.GCECloud) field.ErrorList {
	allErrs := field.ErrorList{}

	if ig.Spec.GCPProvisioningModel != nil {
		fieldSpec := field.NewPath("spec")
		allErrs = append(allErrs, IsValidValue(fieldSpec.Child("gcpProvisioningModel"), ig.Spec.GCPProvisioningModel, []string{"STANDARD", "SPOT"})...)
	}

	if ig.Spec.Manager != kops.InstanceManagerExternal && len(ig.Spec.Zones) == 0 {
		allErrs = append(allErrs, field.Required(field.NewPath("spec", "zones"), "zones should be specified"))
	}
	return allErrs
}
