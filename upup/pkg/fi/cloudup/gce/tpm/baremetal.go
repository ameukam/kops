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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/pem"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"k8s.io/kops/pkg/pki"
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

// ParseAndValidateBareMetalPublicKey parses a single PEM-encoded public key and
// validates that it uses a supported algorithm and key size.
func ParseAndValidateBareMetalPublicKey(pemData string) (crypto.PublicKey, error) {
	trimmed := strings.TrimSpace(pemData)
	if trimmed == "" {
		return nil, fmt.Errorf("public key is empty")
	}

	block, rest := pem.Decode([]byte(trimmed))
	if block == nil {
		return nil, fmt.Errorf("public key is not valid PEM")
	}
	if strings.Contains(block.Type, "PRIVATE KEY") {
		return nil, fmt.Errorf("public key must contain a PEM public key, not a private key")
	}
	if block.Type != "PUBLIC KEY" && block.Type != "RSA PUBLIC KEY" {
		return nil, fmt.Errorf("unsupported PEM block type %q; expected PUBLIC KEY or RSA PUBLIC KEY", block.Type)
	}
	if len(strings.TrimSpace(string(rest))) > 0 {
		if extra, _ := pem.Decode(rest); extra != nil && strings.Contains(extra.Type, "PRIVATE KEY") {
			return nil, fmt.Errorf("public key must contain only a PEM public key, not a private key")
		}
		return nil, fmt.Errorf("public key must contain a single PEM block")
	}

	pub, err := pki.ParsePEMPublicKey([]byte(trimmed))
	if err != nil {
		return nil, fmt.Errorf("parsing PEM public key: %w", err)
	}
	if pub == nil || pub.Key == nil {
		return nil, fmt.Errorf("public key is empty")
	}
	if err := ValidateBareMetalPublicKey(pub.Key); err != nil {
		return nil, err
	}
	return pub.Key, nil
}

// ValidateBareMetalPublicKey checks that pub uses a supported key algorithm and strength.
func ValidateBareMetalPublicKey(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
		default:
			return fmt.Errorf("unsupported ECDSA curve; supported curves are P-256, P-384, and P-521")
		}
		if k.X == nil || k.Y == nil {
			return fmt.Errorf("invalid ECDSA public key")
		}
		return nil
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return fmt.Errorf("invalid Ed25519 public key length")
		}
		return nil
	case *rsa.PublicKey:
		if k.N == nil || k.N.BitLen() < MinBareMetalRSAKeyBits {
			return fmt.Errorf("RSA public key must be at least %d bits", MinBareMetalRSAKeyBits)
		}
		return nil
	default:
		return fmt.Errorf("unsupported public key type %T; supported types are ECDSA, Ed25519, and RSA", pub)
	}
}

// ValidateBareMetalPrivateKey checks that signer uses a supported key algorithm and strength.
func ValidateBareMetalPrivateKey(signer crypto.Signer) error {
	if signer == nil {
		return fmt.Errorf("private key is nil")
	}
	return ValidateBareMetalPublicKey(signer.Public())
}
