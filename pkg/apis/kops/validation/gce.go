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
	"regexp"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/upup/pkg/fi/cloudup/gce"
	gcetpm "k8s.io/kops/upup/pkg/fi/cloudup/gce/tpm"
)

var gceZonePattern = regexp.MustCompile(`^[a-z]+-[a-z]+[0-9]+-[a-z]$`)

func gceValidateCluster(c *kops.Cluster) field.ErrorList {
	allErrs := field.ErrorList{}

	fieldSpec := field.NewPath("spec")

	for i, subnet := range c.Spec.Networking.Subnets {
		f := fieldSpec.Child("networking", "subnets").Index(i)
		if subnet.Zone != "" {
			allErrs = append(allErrs, field.Invalid(f.Child("zone"), subnet.Zone, "zones should not be specified for GCE subnets, as GCE subnets are regional"))
		}
	}

	if c.Spec.CloudProvider.GCE != nil && c.Spec.CloudProvider.GCE.BareMetalBootstrap != nil {
		allErrs = append(allErrs, validateGCEBareMetalBootstrap(
			c.Spec.CloudProvider.GCE.BareMetalBootstrap,
			fieldSpec.Child("cloudProvider", "gce", "bareMetalBootstrap"),
		)...)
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
		} else if !gceZonePattern.MatchString(inst.Zone) {
			allErrs = append(allErrs, field.Invalid(instPath.Child("zone"), inst.Zone, "zone must be a valid GCE zone name"))
		} else if _, err := gce.ZoneToRegion(inst.Zone); err != nil {
			allErrs = append(allErrs, field.Invalid(instPath.Child("zone"), inst.Zone, err.Error()))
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

	if len(ig.Spec.Zones) == 0 {
		allErrs = append(allErrs, field.Required(field.NewPath("spec", "zones"), "zones should be specified"))
	}
	return allErrs
}
