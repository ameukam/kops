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

package gcetpmverifier

import (
	"context"
	"crypto"
	"fmt"
	"strconv"
	"strings"
	"time"

	compute "google.golang.org/api/compute/v1"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/kops/pkg/apis/kops"
	kopsvalidation "k8s.io/kops/pkg/apis/kops/validation"
	"k8s.io/kops/upup/pkg/fi/cloudup/gce"
	gcetpm "k8s.io/kops/upup/pkg/fi/cloudup/gce/tpm"
)

const defaultBareMetalMaxTimeSkew int64 = 300

// InstanceGroupGetter loads the authoritative kOps InstanceGroup object by name
// on the server side so the verifier can enforce pure-Node role constraints.
type InstanceGroupGetter func(ctx context.Context, name string) (*kops.InstanceGroup, error)

type bareMetalPinKey struct {
	zone       string
	instanceID uint64
}

type pinnedBareMetalInstance struct {
	instanceID    uint64
	zone          string
	instanceGroup string
	publicKey     crypto.PublicKey
}

type bareMetalVerifier struct {
	opt              gcetpm.TPMVerifierOptions
	computeClient    *compute.Service
	getInstanceGroup InstanceGroupGetter
	pinned           map[bareMetalPinKey]*pinnedBareMetalInstance
	now              func() time.Time
}

func newBareMetalVerifier(opt *gcetpm.TPMVerifierOptions, computeClient *compute.Service, getInstanceGroup InstanceGroupGetter) (*bareMetalVerifier, error) {
	if opt == nil {
		return nil, fmt.Errorf("GCE verifier options are required")
	}
	if opt.BareMetalBootstrap == nil || !opt.BareMetalBootstrap.Enabled {
		return nil, fmt.Errorf("GCE bare-metal bootstrap is not enabled")
	}
	if opt.ProjectID == "" {
		return nil, fmt.Errorf("GCE verifier projectID is required")
	}
	if opt.ClusterName == "" {
		return nil, fmt.Errorf("GCE verifier clusterName is required")
	}
	if computeClient == nil {
		return nil, fmt.Errorf("compute API client is required")
	}
	if getInstanceGroup == nil {
		return nil, fmt.Errorf("instance group getter is required for GCE bare-metal verifier")
	}

	resolvedOpt := *opt
	if resolvedOpt.MaxTimeSkew <= 0 {
		resolvedOpt.MaxTimeSkew = defaultBareMetalMaxTimeSkew
	}

	pinned := make(map[bareMetalPinKey]*pinnedBareMetalInstance, len(opt.BareMetalBootstrap.Instances))
	for i, entry := range opt.BareMetalBootstrap.Instances {
		if !gcetpm.IsCanonicalNumericInstanceID(entry.InstanceID) {
			return nil, fmt.Errorf("bareMetalBootstrap.instances[%d].instanceID %q must be a canonical positive numeric GCE instance ID", i, entry.InstanceID)
		}
		numericID, err := strconv.ParseUint(entry.InstanceID, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("bareMetalBootstrap.instances[%d].instanceID %q: %w", i, entry.InstanceID, err)
		}
		if !gce.IsValidZone(entry.Zone) {
			return nil, fmt.Errorf("bareMetalBootstrap.instances[%d].zone %q is not a valid GCE zone", i, entry.Zone)
		}
		if entry.InstanceGroup == "" {
			return nil, fmt.Errorf("bareMetalBootstrap.instances[%d].instanceGroup is required", i)
		}
		if errs := kopsvalidation.ValidateInstanceGroupName(entry.InstanceGroup, field.NewPath("instanceGroup")); len(errs) > 0 {
			return nil, fmt.Errorf("bareMetalBootstrap.instances[%d].instanceGroup %q is invalid: %v", i, entry.InstanceGroup, errs.ToAggregate())
		}

		pubKey, err := gcetpm.ParseAndValidateBareMetalPublicKey(entry.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("bareMetalBootstrap.instances[%d].publicKey is invalid: %w", i, err)
		}

		key := bareMetalPinKey{zone: entry.Zone, instanceID: numericID}
		if _, exists := pinned[key]; exists {
			return nil, fmt.Errorf("duplicate bareMetalBootstrap pin for zone %q and instanceID %q", entry.Zone, entry.InstanceID)
		}
		pinned[key] = &pinnedBareMetalInstance{
			instanceID:    numericID,
			zone:          entry.Zone,
			instanceGroup: entry.InstanceGroup,
			publicKey:     pubKey,
		}
	}

	return &bareMetalVerifier{
		opt:              resolvedOpt,
		computeClient:    computeClient,
		getInstanceGroup: getInstanceGroup,
		pinned:           pinned,
		now:              time.Now,
	}, nil
}

func isValidGCEInstanceName(name string) bool {
	if name == "" || strings.Contains(name, "..") || strings.ContainsAny(name, "/\\?# \t\r\n") {
		return false
	}
	return true
}

func isZonalMIGPath(createdBy string, zone string) bool {
	marker := "/zones/" + zone + "/instanceGroupManagers/"
	idx := strings.Index(createdBy, marker)
	if idx == -1 {
		return false
	}
	migName := createdBy[idx+len(marker):]
	return migName != "" && !strings.Contains(migName, "/")
}

func extractProjectFromGCEURL(rawURL string) string {
	const marker = "/projects/"
	idx := strings.Index(rawURL, marker)
	if idx == -1 {
		return ""
	}
	rest := rawURL[idx+len(marker):]
	proj, _, _ := strings.Cut(rest, "/")
	return proj
}
