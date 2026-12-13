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

package gcetpm

import "strings"

// TPMVerifierOptions describes how we authenticate instances with GCE TPM authentication.
type TPMVerifierOptions struct {
	// ProjectID is the GCP project we require
	ProjectID string `json:"projectID,omitempty"`

	// Region is the region we require instances to be in.
	//
	// Deprecated: Use Regions instead.
	Region string `json:"region,omitempty"`

	// Regions lists all allowed regions for multi-region GCE clusters.
	// When non-empty, it takes precedence over Region.
	Regions []string `json:"regions,omitempty"`

	// ExternalWorkerGroups maps each External worker InstanceGroup name to its
	// allowed GCE zones.
	ExternalWorkerGroups map[string][]string `json:"externalWorkerGroups,omitempty"`

	// ClusterName is the cluster-name tag we require
	ClusterName string `json:"clusterName,omitempty"`

	// MaxTimeSkew is the maximum time skew to allow (in seconds)
	MaxTimeSkew int64 `json:"MaxTimeSkew,omitempty"`

	// BareMetalBootstrap configures explicit opt-in key-based bootstrap
	// authentication for pinned GCE x86 bare-metal instances lacking vTPM.
	BareMetalBootstrap *BareMetalVerifierOptions `json:"bareMetalBootstrap,omitempty"`
}

// normalizeZone extracts the short GCE zone name from a zone name or full GCE zone URL.
// Done inline rather than importing cloudup/gce, since nodeup imports this package via gcetpmsigner.
func normalizeZone(zone string) string {
	if idx := strings.LastIndex(zone, "/"); idx != -1 {
		zone = zone[idx+1:]
	}
	return zone
}

// zoneRegion returns the GCE region for a zone name or URL, or "" if malformed.
func zoneRegion(zone string) string {
	zone = normalizeZone(zone)
	tokens := strings.Split(zone, "-")
	if len(tokens) != 3 || tokens[0] == "" || tokens[1] == "" || tokens[2] == "" {
		return ""
	}
	return tokens[0] + "-" + tokens[1]
}

// IsZoneAllowed reports whether zone (either a zone name or full GCE zone URL)
// belongs to an allowed region.
func (o *TPMVerifierOptions) IsZoneAllowed(zone string) bool {
	zone = normalizeZone(zone)
	if len(o.Regions) > 0 {
		for _, r := range o.Regions {
			if r != "" && strings.HasPrefix(zone, r+"-") {
				return true
			}
		}
		return false
	}
	return o.Region != "" && strings.HasPrefix(zone, o.Region+"-")
}

// IsInstanceGroupAllowed reports whether an instance belonging to the named
// InstanceGroup is allowed to authenticate from zone (either a zone name or
// full GCE zone URL).
//
// Declared ExternalWorkerGroups are restricted to their explicitly listed zones.
// Undeclared InstanceGroups (including control-plane and native worker groups)
// are allowed in the primary region and in non-external native subnet regions
// listed in Regions, but are rejected in external-only regions.
func (o *TPMVerifierOptions) IsInstanceGroupAllowed(name, zone string) bool {
	if o == nil {
		return false
	}
	zone = normalizeZone(zone)
	region := zoneRegion(zone)
	if region == "" || !o.IsZoneAllowed(zone) {
		return false
	}

	if name != "" {
		if allowedZones, declared := o.ExternalWorkerGroups[name]; declared {
			for _, z := range allowedZones {
				if normalizeZone(z) == zone {
					return true
				}
			}
			return false
		}
	}

	// Undeclared groups remain allowed in the primary region even if an
	// external worker group also declares zones there.
	if o.Region != "" && region == o.Region {
		return true
	}

	// Reject external-only regions for undeclared groups while still allowing
	// non-external native subnet regions present in Regions.
	for _, zones := range o.ExternalWorkerGroups {
		for _, z := range zones {
			if zoneRegion(z) == region {
				return false
			}
		}
	}
	return true
}
