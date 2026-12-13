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
	"strings"
	"time"

	compute "google.golang.org/api/compute/v1"
	"k8s.io/kops/pkg/apis/kops"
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
