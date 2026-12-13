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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func TestTPMVerifierOptionsIsZoneAllowed(t *testing.T) {
	tests := []struct {
		name string
		opts TPMVerifierOptions
		zone string
		want bool
	}{
		{
			name: "single region matches",
			opts: TPMVerifierOptions{Region: "us-central1"},
			zone: "https://www.googleapis.com/compute/v1/projects/p/zones/us-central1-a",
			want: true,
		},
		{
			name: "single region rejects other region",
			opts: TPMVerifierOptions{Region: "us-central1"},
			zone: "us-east1-b",
			want: false,
		},
		{
			name: "multi region matches secondary region",
			opts: TPMVerifierOptions{Region: "us-central1", Regions: []string{"us-central1", "us-east1", "us-west1"}},
			zone: "https://www.googleapis.com/compute/v1/projects/p/zones/us-west1-c",
			want: true,
		},
		{
			name: "multi region rejects excluded region",
			opts: TPMVerifierOptions{Region: "us-central1", Regions: []string{"us-central1", "us-east1"}},
			zone: "us-east4-a",
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.opts.IsZoneAllowed(tc.zone); got != tc.want {
				t.Errorf("IsZoneAllowed(%q) = %v, want %v", tc.zone, got, tc.want)
			}
		})
	}
}

func TestTPMVerifierOptionsIsInstanceGroupAllowed(t *testing.T) {
	optsWithExternal := TPMVerifierOptions{
		Region:  "us-central1",
		Regions: []string{"europe-west1", "us-central1", "us-east1"},
		ExternalWorkerGroups: map[string][]string{
			"ext-east": {"us-east1-b", "us-east1-c"},
			"ext-eu":   {"europe-west1-b"},
		},
	}

	optsWithPrimaryOverlap := TPMVerifierOptions{
		Region:  "us-central1",
		Regions: []string{"us-central1", "us-east1"},
		ExternalWorkerGroups: map[string][]string{
			"ext-mixed": {"us-central1-b", "us-east1-a"},
		},
	}

	optsWithNativeMultiRegion := TPMVerifierOptions{
		Region:  "us-central1",
		Regions: []string{"us-central1", "us-east1", "us-west1"},
		ExternalWorkerGroups: map[string][]string{
			"ext-east": {"us-east1-a"},
		},
	}

	tests := []struct {
		name string
		opts *TPMVerifierOptions
		ig   string
		zone string
		want bool
	}{
		{
			name: "declared external IG allowed in declared short zone",
			opts: &optsWithExternal,
			ig:   "ext-east",
			zone: "us-east1-b",
			want: true,
		},
		{
			name: "declared external IG allowed in declared zone URL",
			opts: &optsWithExternal,
			ig:   "ext-east",
			zone: "https://www.googleapis.com/compute/v1/projects/p/zones/us-east1-c",
			want: true,
		},
		{
			name: "declared external IG rejected in undeclared zone of same region",
			opts: &optsWithExternal,
			ig:   "ext-east",
			zone: "us-east1-d",
			want: false,
		},
		{
			name: "declared external IG rejected in primary region when not declared",
			opts: &optsWithExternal,
			ig:   "ext-east",
			zone: "us-central1-a",
			want: false,
		},
		{
			name: "declared external IG rejected in another external IG zone",
			opts: &optsWithExternal,
			ig:   "ext-east",
			zone: "europe-west1-b",
			want: false,
		},
		{
			name: "control plane IG allowed in primary region",
			opts: &optsWithExternal,
			ig:   "control-plane-us-central1-a",
			zone: "https://www.googleapis.com/compute/v1/projects/p/zones/us-central1-a",
			want: true,
		},
		{
			name: "control plane IG rejected in external-only region",
			opts: &optsWithExternal,
			ig:   "control-plane-us-central1-a",
			zone: "us-east1-b",
			want: false,
		},
		{
			name: "undeclared IG rejected in external-only region",
			opts: &optsWithExternal,
			ig:   "rogue-nodes",
			zone: "https://www.googleapis.com/compute/v1/projects/p/zones/europe-west1-b",
			want: false,
		},
		{
			name: "control plane IG allowed in primary region even when external IG shares primary region",
			opts: &optsWithPrimaryOverlap,
			ig:   "control-plane-us-central1-a",
			zone: "us-central1-a",
			want: true,
		},
		{
			name: "external IG overlapping primary region is still limited to declared zones",
			opts: &optsWithPrimaryOverlap,
			ig:   "ext-mixed",
			zone: "us-central1-a",
			want: false,
		},
		{
			name: "external IG overlapping primary region allowed in its declared primary zone",
			opts: &optsWithPrimaryOverlap,
			ig:   "ext-mixed",
			zone: "us-central1-b",
			want: true,
		},
		{
			name: "undeclared IG rejected in external-only region of overlapping group",
			opts: &optsWithPrimaryOverlap,
			ig:   "nodes-us-central1",
			zone: "us-east1-a",
			want: false,
		},
		{
			name: "undeclared native IG allowed in non-external native subnet region",
			opts: &optsWithNativeMultiRegion,
			ig:   "nodes-us-west1",
			zone: "https://www.googleapis.com/compute/v1/projects/p/zones/us-west1-b",
			want: true,
		},
		{
			name: "undeclared native IG rejected in external-only region alongside native multi-region",
			opts: &optsWithNativeMultiRegion,
			ig:   "nodes-us-west1",
			zone: "us-east1-a",
			want: false,
		},
		{
			name: "declared external IG rejected in native subnet region when not declared there",
			opts: &optsWithNativeMultiRegion,
			ig:   "ext-east",
			zone: "us-west1-b",
			want: false,
		},
		{
			name: "legacy single-region without external groups preserves behavior",
			opts: &TPMVerifierOptions{Region: "us-central1"},
			ig:   "nodes-us-central1",
			zone: "us-central1-a",
			want: true,
		},
		{
			name: "legacy single-region rejects other region",
			opts: &TPMVerifierOptions{Region: "us-central1"},
			ig:   "nodes-us-central1",
			zone: "us-east1-a",
			want: false,
		},
		{
			name: "malformed zone rejected",
			opts: &optsWithExternal,
			ig:   "control-plane-us-central1-a",
			zone: "us-central1-",
			want: false,
		},
		{
			name: "empty zone rejected",
			opts: &optsWithExternal,
			ig:   "ext-east",
			zone: "",
			want: false,
		},
		{
			name: "nil options rejected",
			opts: nil,
			ig:   "ext-east",
			zone: "us-east1-b",
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.opts.IsInstanceGroupAllowed(tc.ig, tc.zone); got != tc.want {
				t.Errorf("IsInstanceGroupAllowed(%q, %q) = %v, want %v", tc.ig, tc.zone, got, tc.want)
			}
		})
	}
}

func TestIsSupportedBareMetalMachineType(t *testing.T) {
	tests := []struct {
		machineType string
		want        bool
	}{
		{"c3-highmem-192-metal", true},
		{"c4-standard-288-metal", true},
		{"https://www.googleapis.com/compute/v1/projects/p/zones/us-central1-a/machineTypes/c3-highmem-192-metal", true},
		{"projects/123456/machineTypes/c4-standard-288-metal", true},
		{"c3-highmem-192", false},
		{"c4-standard-288", false},
		{"c3-standard-192-metal", false},
		{"c3-highmem-192-metal-custom", false},
		{"n2-standard-4", false},
		{"c3-highmem-192-metal/", false},
		{"", false},
	}

	for _, tc := range tests {
		if got := IsSupportedBareMetalMachineType(tc.machineType); got != tc.want {
			t.Errorf("IsSupportedBareMetalMachineType(%q) = %v, want %v", tc.machineType, got, tc.want)
		}
	}
}

func TestIsCanonicalNumericInstanceID(t *testing.T) {
	tests := []struct {
		id   string
		want bool
	}{
		{"1", true},
		{"1234567890123456789", true},
		{"18446744073709551615", true},
		{"", false},
		{"0", false},
		{"012345", false},
		{"-123", false},
		{"123abc", false},
		{"123 456", false},
		{"18446744073709551616", false},
	}

	for _, tc := range tests {
		if got := IsCanonicalNumericInstanceID(tc.id); got != tc.want {
			t.Errorf("IsCanonicalNumericInstanceID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}

func TestBareMetalKeyValidationAndSignatures(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating ECDSA key: %v", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating Ed25519 key: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}

	encodePub := func(pub any) string {
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatalf("marshaling public key: %v", err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}

	payload := []byte(`{"clusterName":"test.example.com","instanceID":"12345"}`)

	for _, tc := range []struct {
		name   string
		pubPEM string
		signer interface {
			Public() any
		}
		sign func([]byte) ([]byte, error)
	}{
		{
			name:   "ECDSA P-256",
			pubPEM: encodePub(&ecKey.PublicKey),
			sign:   func(p []byte) ([]byte, error) { return SignBareMetalPayload(ecKey, p) },
		},
		{
			name:   "Ed25519",
			pubPEM: encodePub(edPub),
			sign:   func(p []byte) ([]byte, error) { return SignBareMetalPayload(edPriv, p) },
		},
		{
			name:   "RSA-2048",
			pubPEM: encodePub(&rsaKey.PublicKey),
			sign:   func(p []byte) ([]byte, error) { return SignBareMetalPayload(rsaKey, p) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pub, err := ParseAndValidateBareMetalPublicKey(tc.pubPEM)
			if err != nil {
				t.Fatalf("ParseAndValidateBareMetalPublicKey failed: %v", err)
			}
			sig, err := tc.sign(payload)
			if err != nil {
				t.Fatalf("SignBareMetalPayload failed: %v", err)
			}
			if !VerifyBareMetalSignature(pub, payload, sig) {
				t.Fatalf("VerifyBareMetalSignature returned false for valid signature")
			}
			if VerifyBareMetalSignature(pub, append(payload, 'x'), sig) {
				t.Fatalf("VerifyBareMetalSignature accepted tampered payload")
			}
		})
	}

	// Reject private key PEM
	ecPrivDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal EC private key: %v", err)
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecPrivDER}))
	if _, err := ParseAndValidateBareMetalPublicKey(privPEM); err == nil || !strings.Contains(err.Error(), "not a private key") {
		t.Fatalf("expected private key rejection, got %v", err)
	}

	// Reject weak RSA-1024 key
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generating weak RSA key: %v", err)
	}
	if _, err := ParseAndValidateBareMetalPublicKey(encodePub(&weakRSA.PublicKey)); err == nil || !strings.Contains(err.Error(), "at least 2048") {
		t.Fatalf("expected weak RSA key rejection, got %v", err)
	}

	// Reject P-224 ECDSA key
	p224Key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatalf("generating P-224 key: %v", err)
	}
	if _, err := ParseAndValidateBareMetalPublicKey(encodePub(&p224Key.PublicKey)); err == nil || !strings.Contains(err.Error(), "unsupported ECDSA curve") {
		t.Fatalf("expected P-224 rejection, got %v", err)
	}

	// Reject multiple PEM blocks
	doublePEM := encodePub(&ecKey.PublicKey) + encodePub(edPub)
	if _, err := ParseAndValidateBareMetalPublicKey(doublePEM); err == nil || !strings.Contains(err.Error(), "single PEM block") {
		t.Fatalf("expected multi-block rejection, got %v", err)
	}
}
