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
	"slices"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/upup/pkg/fi/cloudup/gce"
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

func gceValidateCluster(c *kops.Cluster) field.ErrorList {
	allErrs := field.ErrorList{}

	fieldSpec := field.NewPath("spec")

	for i, subnet := range c.Spec.Networking.Subnets {
		f := fieldSpec.Child("networking", "subnets").Index(i)
		if subnet.Zone != "" {
			allErrs = append(allErrs, field.Invalid(f.Child("zone"), subnet.Zone, "zones should not be specified for GCE subnets, as GCE subnets are regional"))
		}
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
