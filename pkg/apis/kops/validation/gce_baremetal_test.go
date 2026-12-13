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

package validation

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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/utils/ptr"
)

func generateTestPublicKeyPEM(t *testing.T, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshaling public key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestGCEValidateClusterBareMetalBootstrap(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating ECDSA key: %v", err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating Ed25519 key: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generating weak RSA key: %v", err)
	}
	ecPrivDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshaling EC private key: %v", err)
	}
	ecPrivPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecPrivDER}))

	ecPubPEM := generateTestPublicKeyPEM(t, &ecKey.PublicKey)
	edPubPEM := generateTestPublicKeyPEM(t, edPub)
	rsaPubPEM := generateTestPublicKeyPEM(t, &rsaKey.PublicKey)
	weakRSAPubPEM := generateTestPublicKeyPEM(t, &weakRSA.PublicKey)

	newCluster := func(bm *kops.GCEBareMetalBootstrapSpec) *kops.Cluster {
		return &kops.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: "gce.example.com"},
			Spec: kops.ClusterSpec{
				CloudProvider: kops.CloudProviderSpec{
					GCE: &kops.GCESpec{
						Project:            "test-project",
						BareMetalBootstrap: bm,
					},
				},
			},
		}
	}

	tests := []struct {
		name           string
		bm             *kops.GCEBareMetalBootstrapSpec
		wantErrSubstr  string
		forbidInErrors string
	}{
		{
			name: "nil bareMetalBootstrap is valid",
			bm:   nil,
		},
		{
			name: "enabled with empty instances is valid for staged rollout",
			bm: &kops.GCEBareMetalBootstrapSpec{
				Enabled: ptr.To(true),
			},
		},
		{
			name: "enabled with multi-region ECDSA Ed25519 and RSA pins is valid",
			bm: &kops.GCEBareMetalBootstrapSpec{
				Enabled:        ptr.To(true),
				PrivateKeyPath: "/etc/kubernetes/kops/pki/machine/private.pem",
				Instances: []kops.GCEBareMetalBootstrapInstance{
					{
						InstanceID:    "1000000000000000001",
						Zone:          "us-central1-a",
						InstanceGroup: "nodes-metal-us",
						PublicKey:     ecPubPEM,
					},
					{
						InstanceID:    "2000000000000000002",
						Zone:          "europe-west4-b",
						InstanceGroup: "nodes-metal-eu",
						PublicKey:     edPubPEM,
					},
					{
						InstanceID:    "3000000000000000003",
						Zone:          "asia-northeast1-c",
						InstanceGroup: "nodes-metal-ap",
						PublicKey:     rsaPubPEM,
					},
				},
			},
		},
		{
			name: "disabled with valid pins is valid",
			bm: &kops.GCEBareMetalBootstrapSpec{
				Enabled: ptr.To(false),
				Instances: []kops.GCEBareMetalBootstrapInstance{
					{
						InstanceID:    "1000000000000000001",
						Zone:          "us-central1-a",
						InstanceGroup: "nodes-metal",
						PublicKey:     ecPubPEM,
					},
				},
			},
		},
		{
			name: "missing explicit enabled when instances configured",
			bm: &kops.GCEBareMetalBootstrapSpec{
				Instances: []kops.GCEBareMetalBootstrapInstance{
					{
						InstanceID:    "1000000000000000001",
						Zone:          "us-central1-a",
						InstanceGroup: "nodes-metal",
						PublicKey:     ecPubPEM,
					},
				},
			},
			wantErrSubstr: "enabled must be explicitly set",
		},
		{
			name: "relative privateKeyPath rejected",
			bm: &kops.GCEBareMetalBootstrapSpec{
				Enabled:        ptr.To(true),
				PrivateKeyPath: "relative/private.pem",
			},
			wantErrSubstr: "privateKeyPath must be a clean absolute file path",
		},
		{
			name: "unclean privateKeyPath rejected",
			bm: &kops.GCEBareMetalBootstrapSpec{
				Enabled:        ptr.To(true),
				PrivateKeyPath: "/etc/kubernetes/../private.pem",
			},
			wantErrSubstr: "privateKeyPath must be a clean absolute file path",
		},
		{
			name: "non-numeric instanceID rejected",
			bm: &kops.GCEBareMetalBootstrapSpec{
				Enabled: ptr.To(true),
				Instances: []kops.GCEBareMetalBootstrapInstance{
					{
						InstanceID:    "node-metal-1",
						Zone:          "us-central1-a",
						InstanceGroup: "nodes-metal",
						PublicKey:     ecPubPEM,
					},
				},
			},
			wantErrSubstr: "canonical positive numeric GCE instance ID",
		},
		{
			name: "leading zero instanceID rejected",
			bm: &kops.GCEBareMetalBootstrapSpec{
				Enabled: ptr.To(true),
				Instances: []kops.GCEBareMetalBootstrapInstance{
					{
						InstanceID:    "0123456789",
						Zone:          "us-central1-a",
						InstanceGroup: "nodes-metal",
						PublicKey:     ecPubPEM,
					},
				},
			},
			wantErrSubstr: "canonical positive numeric GCE instance ID",
		},
		{
			name: "invalid zone rejected",
			bm: &kops.GCEBareMetalBootstrapSpec{
				Enabled: ptr.To(true),
				Instances: []kops.GCEBareMetalBootstrapInstance{
					{
						InstanceID:    "1234567890",
						Zone:          "projects/p/zones/us-central1-a",
						InstanceGroup: "nodes-metal",
						PublicKey:     ecPubPEM,
					},
				},
			},
			wantErrSubstr: "zone must be a valid GCE zone name",
		},
		{
			name: "duplicate zone and instanceID rejected",
			bm: &kops.GCEBareMetalBootstrapSpec{
				Enabled: ptr.To(true),
				Instances: []kops.GCEBareMetalBootstrapInstance{
					{
						InstanceID:    "1234567890",
						Zone:          "us-central1-a",
						InstanceGroup: "nodes-metal",
						PublicKey:     ecPubPEM,
					},
					{
						InstanceID:    "1234567890",
						Zone:          "us-central1-a",
						InstanceGroup: "nodes-metal",
						PublicKey:     edPubPEM,
					},
				},
			},
			wantErrSubstr: "Duplicate value",
		},
		{
			name: "invalid instanceGroup name rejected",
			bm: &kops.GCEBareMetalBootstrapSpec{
				Enabled: ptr.To(true),
				Instances: []kops.GCEBareMetalBootstrapInstance{
					{
						InstanceID:    "1234567890",
						Zone:          "us-central1-a",
						InstanceGroup: "../control-plane",
						PublicKey:     ecPubPEM,
					},
				},
			},
			wantErrSubstr: "instanceGroup",
		},
		{
			name: "weak RSA key rejected",
			bm: &kops.GCEBareMetalBootstrapSpec{
				Enabled: ptr.To(true),
				Instances: []kops.GCEBareMetalBootstrapInstance{
					{
						InstanceID:    "1234567890",
						Zone:          "us-central1-a",
						InstanceGroup: "nodes-metal",
						PublicKey:     weakRSAPubPEM,
					},
				},
			},
			wantErrSubstr: "at least 2048 bits",
		},
		{
			name: "private key pasted into publicKey rejected without leaking key bytes",
			bm: &kops.GCEBareMetalBootstrapSpec{
				Enabled: ptr.To(true),
				Instances: []kops.GCEBareMetalBootstrapInstance{
					{
						InstanceID:    "1234567890",
						Zone:          "us-central1-a",
						InstanceGroup: "nodes-metal",
						PublicKey:     ecPrivPEM,
					},
				},
			},
			wantErrSubstr:  "not a private key",
			forbidInErrors: "BEGIN EC PRIVATE KEY",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			errs := gceValidateCluster(newCluster(tc.bm))
			if tc.wantErrSubstr == "" {
				if len(errs) != 0 {
					t.Fatalf("expected no errors, got %v", errs)
				}
				return
			}
			if len(errs) == 0 {
				t.Fatalf("expected error containing %q, got none", tc.wantErrSubstr)
			}
			errMsg := errs.ToAggregate().Error()
			if !strings.Contains(errMsg, tc.wantErrSubstr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErrSubstr, errMsg)
			}
			if tc.forbidInErrors != "" && strings.Contains(errMsg, tc.forbidInErrors) {
				t.Fatalf("error output must not contain %q, got %q", tc.forbidInErrors, errMsg)
			}
		})
	}
}

func TestValidateGCEBareMetalBootstrapGroups(t *testing.T) {
	newCluster := func(igName string) *kops.Cluster {
		return &kops.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: "gce.example.com"},
			Spec: kops.ClusterSpec{
				CloudProvider: kops.CloudProviderSpec{
					GCE: &kops.GCESpec{
						Project: "test-project",
						BareMetalBootstrap: &kops.GCEBareMetalBootstrapSpec{
							Enabled: ptr.To(true),
							Instances: []kops.GCEBareMetalBootstrapInstance{
								{
									InstanceID:    "1234567890",
									Zone:          "us-central1-a",
									InstanceGroup: igName,
									PublicKey:     "pub",
								},
							},
						},
					},
				},
			},
		}
	}

	groups := []*kops.InstanceGroup{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "nodes-metal"},
			Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleNode, Zones: []string{"us-central1-a"}},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "other-zone"},
			Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleNode, Zones: []string{"us-central1-b"}},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "control-plane-us-central1-a"},
			Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleControlPlane},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "apiserver-us-central1-a"},
			Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleAPIServer},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "mixed-node-cp"},
			Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRole("Node,ControlPlane")},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "bastion"},
			Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleBastion},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "node-with-components"},
			Spec: kops.InstanceGroupSpec{
				Role:       kops.InstanceGroupRoleNode,
				Components: []kops.ClusterComponent{kops.ClusterComponentKopsController},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "node-with-services"},
			Spec: kops.InstanceGroupSpec{
				Role:     kops.InstanceGroupRoleNode,
				Services: []kops.WellKnownService{kops.WellKnownServiceKopsController},
			},
		},
	}

	tests := []struct {
		name          string
		igName        string
		wantErrSubstr string
	}{
		{name: "pure Node IG allowed", igName: "nodes-metal"},
		{name: "pin outside group zones", igName: "other-zone", wantErrSubstr: "not declared by InstanceGroup"},
		{name: "unknown IG rejected", igName: "nonexistent", wantErrSubstr: "unknown InstanceGroup"},
		{name: "ControlPlane IG rejected", igName: "control-plane-us-central1-a", wantErrSubstr: "only pure Node InstanceGroups"},
		{name: "APIServer IG rejected", igName: "apiserver-us-central1-a", wantErrSubstr: "only pure Node InstanceGroups"},
		{name: "composite Node+ControlPlane IG rejected", igName: "mixed-node-cp", wantErrSubstr: "only pure Node InstanceGroups"},
		{name: "Bastion IG rejected", igName: "bastion", wantErrSubstr: "only pure Node InstanceGroups"},
		{name: "Node IG with control-plane components rejected", igName: "node-with-components", wantErrSubstr: "control-plane services or components"},
		{name: "Node IG with control-plane services rejected", igName: "node-with-services", wantErrSubstr: "control-plane services or components"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateGCEBareMetalBootstrapGroups(newCluster(tc.igName), groups)
			if tc.wantErrSubstr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErrSubstr, err)
			}
		})
	}
}
