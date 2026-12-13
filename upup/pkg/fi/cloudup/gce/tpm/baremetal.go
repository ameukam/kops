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

package gcetpm

import (
	"slices"
	"strconv"
	"strings"
)

const (
	// DefaultBareMetalPrivateKeyPath is the default local path on GCE bare-metal
	// hosts where the operator provisions the per-machine private key file.
	DefaultBareMetalPrivateKeyPath = "/etc/kubernetes/kops/pki/machine/private.pem"

	// GCEBareMetalAuthenticationTokenPrefix is the Authorization scheme prefix
	// for GCE bare-metal key-based bootstrap authentication.
	GCEBareMetalAuthenticationTokenPrefix = "x-gce-baremetal " //nolint:gosec // This is an authentication scheme prefix, not a credential.

	// AudienceBareMetalNodeAuthentication binds bare-metal bootstrap signatures
	// exclusively to GCE bare-metal node bootstrap requests.
	AudienceBareMetalNodeAuthentication = "kops.k8s.io/gce-bare-metal-node-bootstrap"

	// MachineTypeC3Highmem192Metal is the GCE C3 x86 bare-metal machine type lacking vTPM.
	MachineTypeC3Highmem192Metal = "c3-highmem-192-metal"

	// MachineTypeC4Standard288Metal is the GCE C4 x86 bare-metal machine type lacking vTPM.
	MachineTypeC4Standard288Metal = "c4-standard-288-metal"

	// MinBareMetalRSAKeyBits is the minimum accepted RSA key size for bare-metal bootstrap keys.
	MinBareMetalRSAKeyBits = 2048
)

// SupportedBareMetalMachineTypes lists the exact GCE x86 bare-metal machine
// types lacking vTPM that are eligible for explicit opt-in key-based bootstrap.
var SupportedBareMetalMachineTypes = []string{
	MachineTypeC3Highmem192Metal,
	MachineTypeC4Standard288Metal,
}

// IsSupportedBareMetalMachineType reports whether machineType (either a bare
// machine type name or a GCE machine type resource URL) is an exact supported
// GCE x86 bare-metal machine type lacking vTPM.
func IsSupportedBareMetalMachineType(machineType string) bool {
	if idx := strings.LastIndex(machineType, "/"); idx != -1 {
		machineType = machineType[idx+1:]
	}
	return slices.Contains(SupportedBareMetalMachineTypes, machineType)
}

// IsCanonicalNumericInstanceID reports whether id is a canonical positive base-10 uint64.
func IsCanonicalNumericInstanceID(id string) bool {
	if id == "" {
		return false
	}
	parsed, err := strconv.ParseUint(id, 10, 64)
	if err != nil || parsed == 0 {
		return false
	}
	return strconv.FormatUint(parsed, 10) == id
}
