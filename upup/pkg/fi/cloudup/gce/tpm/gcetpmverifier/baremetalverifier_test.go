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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	compute "google.golang.org/api/compute/v1"
	"google.golang.org/api/option"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/pkg/bootstrap"
	nodeidentitygce "k8s.io/kops/pkg/nodeidentity/gce"
	"k8s.io/kops/upup/pkg/fi/cloudup/gce/gcemetadata"
	gcetpm "k8s.io/kops/upup/pkg/fi/cloudup/gce/tpm"
	"k8s.io/utils/ptr"
)

const (
	testBMZone       = "europe-west4-b"
	testBMInstance   = "bm-worker-1"
	testBMInstanceID = uint64(9876543210123456789)
	testBMIG         = "nodes-metal"
	testBMMIG        = "ext-nodes-metal-europe-west4-b"
	testBMTemplate   = "ext-nodes-metal-template"
)

type fakeBMComputeAPI struct {
	zone             string
	instance         *compute.Instance
	migName          string
	migExists        bool
	managedInstances []*compute.ManagedInstance
	instanceTemplate *compute.InstanceTemplate
	requests         []string
}

func (f *fakeBMComputeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests = append(f.requests, r.URL.Path)

	var response any
	switch r.URL.Path {
	case "/projects/" + testProject + "/zones/" + f.zone + "/instances/" + testBMInstance:
		response = f.instance
	case "/projects/" + testProject + "/zones/" + f.zone + "/instanceGroupManagers/" + f.migName + "/listManagedInstances":
		if !f.migExists {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		response = &compute.InstanceGroupManagersListManagedInstancesResponse{
			ManagedInstances: f.managedInstances,
		}
	case "/projects/" + testProject + "/global/instanceTemplates/" + testBMTemplate:
		response = f.instanceTemplate
	default:
		http.Error(w, "unexpected request "+r.URL.Path, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func defaultFakeBMComputeAPI(machineType string) *fakeBMComputeAPI {
	return &fakeBMComputeAPI{
		zone:    testBMZone,
		migName: testBMMIG,
		instance: &compute.Instance{
			Name:        testBMInstance,
			Id:          testBMInstanceID,
			Status:      "RUNNING",
			SelfLink:    "https://www.googleapis.com/compute/v1/projects/" + testProject + "/zones/" + testBMZone + "/instances/" + testBMInstance,
			Zone:        "https://www.googleapis.com/compute/v1/projects/" + testProject + "/zones/" + testBMZone,
			MachineType: "https://www.googleapis.com/compute/v1/projects/" + testProject + "/zones/" + testBMZone + "/machineTypes/" + machineType,
			Metadata: &compute.Metadata{
				Items: []*compute.MetadataItems{
					// Real GCE created-by metadata uses the numeric project number.
					{Key: "created-by", Value: ptr.To("projects/123456789012/zones/" + testBMZone + "/instanceGroupManagers/" + testBMMIG)},
					// Mutable instance metadata must never be trusted.
					{Key: gcemetadata.MetadataKeyClusterName, Value: ptr.To("spoofed.example.com")},
					{Key: nodeidentitygce.MetadataKeyInstanceGroupName, Value: ptr.To("control-plane-us-central1-a")},
				},
			},
			NetworkInterfaces: []*compute.NetworkInterface{
				{NetworkIP: "10.20.0.15"},
			},
		},
		migExists: true,
		managedInstances: []*compute.ManagedInstance{
			{
				Id: testBMInstanceID,
				Version: &compute.ManagedInstanceVersion{
					InstanceTemplate: "https://www.googleapis.com/compute/v1/projects/" + testProject + "/global/instanceTemplates/" + testBMTemplate,
				},
			},
		},
		instanceTemplate: &compute.InstanceTemplate{
			Name: testBMTemplate,
			Properties: &compute.InstanceProperties{
				Metadata: &compute.Metadata{
					Items: []*compute.MetadataItems{
						{Key: gcemetadata.MetadataKeyClusterName, Value: ptr.To(testClusterName)},
						{Key: nodeidentitygce.MetadataKeyInstanceGroupName, Value: ptr.To(testBMIG)},
						{Key: "kops-k8s-io-instance-group-manager", Value: ptr.To("External")},
					},
				},
			},
		},
	}
}

func encodePublicKeyPEM(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshaling public key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func buildBareMetalToken(t *testing.T, signer crypto.Signer, data gcetpm.BareMetalAuthTokenData) string {
	t.Helper()
	payload, err := json.Marshal(&data)
	if err != nil {
		t.Fatalf("marshaling token data: %v", err)
	}
	sig, err := gcetpm.SignBareMetalPayload(signer, payload)
	if err != nil {
		t.Fatalf("signing token data: %v", err)
	}
	tok, err := json.Marshal(&gcetpm.AuthToken{
		Data:      payload,
		Signature: sig,
	})
	if err != nil {
		t.Fatalf("marshaling token: %v", err)
	}
	return gcetpm.GCEBareMetalAuthenticationTokenPrefix + base64.StdEncoding.EncodeToString(tok)
}

func defaultBMTokenData(body []byte, now time.Time) gcetpm.BareMetalAuthTokenData {
	h := sha256.Sum256(body)
	return gcetpm.BareMetalAuthTokenData{
		ClusterName:  testClusterName,
		GCPProjectID: testProject,
		Zone:         testBMZone,
		Instance:     testBMInstance,
		InstanceID:   fmt.Sprintf("%d", testBMInstanceID),
		RequestHash:  h[:],
		Timestamp:    now.Unix(),
		Audience:     gcetpm.AudienceBareMetalNodeAuthentication,
	}
}

func newTestBMVerifier(t *testing.T, fake *fakeBMComputeAPI, pubPEM string, igGetter InstanceGroupGetter, now time.Time) *bareMetalVerifier {
	t.Helper()
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	computeClient, err := compute.NewService(context.Background(), option.WithEndpoint(srv.URL+"/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatalf("building compute client: %v", err)
	}

	if igGetter == nil {
		igGetter = func(ctx context.Context, name string) (*kops.InstanceGroup, error) {
			if name != testBMIG {
				return nil, fmt.Errorf("instance group %q not found", name)
			}
			return &kops.InstanceGroup{
				ObjectMeta: metav1.ObjectMeta{Name: testBMIG},
				Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleNode, Manager: kops.InstanceManagerExternal, Zones: []string{testBMZone}},
			}, nil
		}
	}

	opt := &gcetpm.TPMVerifierOptions{
		ProjectID:            testProject,
		Region:               "us-central1", // Control plane is in us-central1 while external bare-metal MIG is in europe-west4-b.
		Regions:              []string{"us-central1", "europe-west4"},
		ExternalWorkerGroups: map[string][]string{testBMIG: {testBMZone}, "other-nodes": {testBMZone}},
		ClusterName:          testClusterName,
		MaxTimeSkew:          300,
		BareMetalBootstrap: &gcetpm.BareMetalVerifierOptions{
			Enabled: true,
			Instances: []gcetpm.BareMetalPinnedInstance{
				{
					InstanceID:    fmt.Sprintf("%d", testBMInstanceID),
					Zone:          testBMZone,
					InstanceGroup: testBMIG,
					PublicKey:     pubPEM,
				},
			},
		},
	}

	v, err := newBareMetalVerifier(opt, computeClient, igGetter)
	if err != nil {
		t.Fatalf("newBareMetalVerifier failed: %v", err)
	}
	v.now = func() time.Time { return now }
	return v
}

func TestBareMetalVerifierPositive(t *testing.T) {
	now := time.Unix(1700000000, 0)
	body := []byte(`{"apiVersion":"kops/v1alpha2","includeNodeConfig":true}`)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating ECDSA key: %v", err)
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating Ed25519 key: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}

	tests := []struct {
		name        string
		machineType string
		signer      crypto.Signer
	}{
		{name: "c3-highmem-192-metal with ECDSA P-256", machineType: gcetpm.MachineTypeC3Highmem192Metal, signer: ecKey},
		{name: "c4-standard-288-metal with Ed25519", machineType: gcetpm.MachineTypeC4Standard288Metal, signer: edPriv},
		{name: "c3-highmem-192-metal with RSA-2048", machineType: gcetpm.MachineTypeC3Highmem192Metal, signer: rsaKey},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := defaultFakeBMComputeAPI(tc.machineType)
			verifier := newTestBMVerifier(t, fake, encodePublicKeyPEM(t, tc.signer.Public()), nil, now)

			token := buildBareMetalToken(t, tc.signer, defaultBMTokenData(body, now))
			req := httptest.NewRequest(http.MethodPost, "/bootstrap", nil)
			res, err := verifier.VerifyToken(context.Background(), req, token, body)
			if err != nil {
				t.Fatalf("VerifyToken unexpected error: %v", err)
			}
			if res.NodeName != testBMInstance {
				t.Errorf("NodeName = %q, want %q", res.NodeName, testBMInstance)
			}
			if res.InstanceGroupName != testBMIG {
				t.Errorf("InstanceGroupName = %q, want %q", res.InstanceGroupName, testBMIG)
			}
			if res.CAPIMachine != nil {
				t.Errorf("CAPIMachine = %v, want nil", res.CAPIMachine)
			}
			if len(res.CertificateNames) != 1 || res.CertificateNames[0] != "10.20.0.15" {
				t.Errorf("CertificateNames = %v, want [10.20.0.15]", res.CertificateNames)
			}
		})
	}
}

func TestBareMetalVerifierDenials(t *testing.T) {
	now := time.Unix(1700000000, 0)
	body := []byte(`{"apiVersion":"kops/v1alpha2","includeNodeConfig":true}`)

	validKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating ECDSA key: %v", err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating second ECDSA key: %v", err)
	}
	validPubPEM := encodePublicKeyPEM(t, validKey.Public())

	tests := []struct {
		name               string
		signer             crypto.Signer
		mutateToken        func(d *gcetpm.BareMetalAuthTokenData)
		verifyBody         []byte
		mutateFake         func(f *fakeBMComputeAPI)
		ig                 *kops.InstanceGroup
		igErr              error
		wantErr            string
		expectNoAPILookups bool
	}{
		{
			name:               "wrong signature rejected before any API or IG lookups",
			signer:             otherKey,
			wantErr:            "failed to verify claim signature",
			expectNoAPILookups: true,
		},
		{
			name:               "replayed token across different request body rejected",
			verifyBody:         []byte(`{"apiVersion":"kops/v1alpha2","certs":{"kubelet":"attacker-csr"}}`),
			wantErr:            "incorrect RequestHash",
			expectNoAPILookups: true,
		},
		{
			name: "expired timestamp rejected",
			mutateToken: func(d *gcetpm.BareMetalAuthTokenData) {
				d.Timestamp = now.Add(-301 * time.Second).Unix()
			},
			wantErr:            "incorrect Timestamp",
			expectNoAPILookups: true,
		},
		{
			name: "future timestamp rejected",
			mutateToken: func(d *gcetpm.BareMetalAuthTokenData) {
				d.Timestamp = now.Add(301 * time.Second).Unix()
			},
			wantErr:            "incorrect Timestamp",
			expectNoAPILookups: true,
		},
		{
			name: "wrong audience rejected",
			mutateToken: func(d *gcetpm.BareMetalAuthTokenData) {
				d.Audience = gcetpm.AudienceNodeAuthentication
			},
			wantErr:            "incorrect Audience",
			expectNoAPILookups: true,
		},
		{
			name: "wrong cluster in token rejected",
			mutateToken: func(d *gcetpm.BareMetalAuthTokenData) {
				d.ClusterName = "other.example.com"
			},
			wantErr:            "clusterName does not match expected",
			expectNoAPILookups: true,
		},
		{
			name: "wrong project in token rejected",
			mutateToken: func(d *gcetpm.BareMetalAuthTokenData) {
				d.GCPProjectID = "other-project"
			},
			wantErr:            "projectID does not match expected",
			expectNoAPILookups: true,
		},
		{
			name: "unpinned instance ID rejected",
			mutateToken: func(d *gcetpm.BareMetalAuthTokenData) {
				d.InstanceID = "1111111111111111111"
			},
			wantErr:            "not pinned for bootstrap",
			expectNoAPILookups: true,
		},
		{
			name: "pinned instance ID in wrong zone rejected",
			mutateToken: func(d *gcetpm.BareMetalAuthTokenData) {
				d.Zone = "europe-west4-a"
			},
			wantErr:            "not pinned for bootstrap",
			expectNoAPILookups: true,
		},
		{
			name: "non-bare-metal machine type c3-standard-192 rejected",
			mutateFake: func(f *fakeBMComputeAPI) {
				f.instance.MachineType = "https://www.googleapis.com/compute/v1/projects/" + testProject + "/zones/" + testBMZone + "/machineTypes/c3-standard-192"
			},
			wantErr: "not a supported GCE bare-metal type",
		},
		{
			name: "non-bare-metal machine type c4-standard-288 rejected",
			mutateFake: func(f *fakeBMComputeAPI) {
				f.instance.MachineType = "https://www.googleapis.com/compute/v1/projects/" + testProject + "/zones/" + testBMZone + "/machineTypes/c4-standard-288"
			},
			wantErr: "not a supported GCE bare-metal type",
		},
		{
			name: "recreated VM with same name but different numeric ID rejected",
			mutateFake: func(f *fakeBMComputeAPI) {
				f.instance.Id = 5555555555555555555
			},
			wantErr: "instance ID does not match pinned value",
		},
		{
			name: "instance name mismatch rejected",
			mutateFake: func(f *fakeBMComputeAPI) {
				f.instance.Name = "different-name"
			},
			wantErr: "instance name does not match token",
		},
		{
			name: "instance zone mismatch rejected",
			mutateFake: func(f *fakeBMComputeAPI) {
				f.instance.Zone = "https://www.googleapis.com/compute/v1/projects/" + testProject + "/zones/us-central1-a"
			},
			wantErr: "instance zone does not match pinned zone",
		},
		{
			name: "instance selfLink project mismatch rejected",
			mutateFake: func(f *fakeBMComputeAPI) {
				f.instance.SelfLink = "https://www.googleapis.com/compute/v1/projects/other-project/zones/" + testBMZone + "/instances/" + testBMInstance
			},
			wantErr: "instance selfLink project",
		},
		{
			name: "terminated instance rejected",
			mutateFake: func(f *fakeBMComputeAPI) {
				f.instance.Status = "TERMINATED"
			},
			wantErr: "expected RUNNING",
		},
		{
			name: "CAPI-labeled instance rejected",
			mutateFake: func(f *fakeBMComputeAPI) {
				f.instance.Labels = map[string]string{nodeidentitygce.LabelKeyCAPIRoleName: "node"}
			},
			wantErr: "does not support CAPI instances",
		},
		{
			name: "regional MIG rejected",
			mutateFake: func(f *fakeBMComputeAPI) {
				f.instance.Metadata.Items[0].Value = ptr.To("projects/123456789012/regions/europe-west4/instanceGroupManagers/" + testBMMIG)
			},
			wantErr: "not managed by a zonal MIG",
		},
		{
			name: "wrong-zone MIG rejected",
			mutateFake: func(f *fakeBMComputeAPI) {
				f.instance.Metadata.Items[0].Value = ptr.To("projects/123456789012/zones/europe-west4-a/instanceGroupManagers/" + testBMMIG)
			},
			wantErr: "not managed by a zonal MIG",
		},
		{
			name: "instance not actually a MIG member rejected",
			mutateFake: func(f *fakeBMComputeAPI) {
				f.managedInstances = nil
			},
			wantErr: "not managed by mig",
		},
		{
			name: "template cluster mismatch rejected",
			mutateFake: func(f *fakeBMComputeAPI) {
				f.instanceTemplate.Properties.Metadata.Items[0].Value = ptr.To("other.example.com")
			},
			wantErr: "clusterName does not match expected",
		},
		{
			name: "template instance group mismatch vs pin rejected",
			mutateFake: func(f *fakeBMComputeAPI) {
				f.instanceTemplate.Properties.Metadata.Items[1].Value = ptr.To("other-nodes")
			},
			wantErr: "does not match pinned instance group",
		},
		{
			name: "pin stale after a zone change",
			ig: &kops.InstanceGroup{
				ObjectMeta: metav1.ObjectMeta{Name: testBMIG},
				Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleNode, Manager: kops.InstanceManagerExternal, Zones: []string{"europe-west4-c"}},
			},
			wantErr: "pinned zone or manager no longer matches",
		},
		{
			name:    "server-side ControlPlane IG rejected",
			ig:      &kops.InstanceGroup{ObjectMeta: metav1.ObjectMeta{Name: testBMIG}, Spec: kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleControlPlane}},
			wantErr: "only permits pure Node instance groups",
		},
		{
			name:    "server-side APIServer IG rejected",
			ig:      &kops.InstanceGroup{ObjectMeta: metav1.ObjectMeta{Name: testBMIG}, Spec: kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleAPIServer}},
			wantErr: "only permits pure Node instance groups",
		},
		{
			name:    "server-side composite Node+ControlPlane IG rejected",
			ig:      &kops.InstanceGroup{ObjectMeta: metav1.ObjectMeta{Name: testBMIG}, Spec: kops.InstanceGroupSpec{Role: kops.InstanceGroupRole("Node,ControlPlane")}},
			wantErr: "only permits pure Node instance groups",
		},
		{
			name:    "server-side Bastion IG rejected",
			ig:      &kops.InstanceGroup{ObjectMeta: metav1.ObjectMeta{Name: testBMIG}, Spec: kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleBastion}},
			wantErr: "only permits pure Node instance groups",
		},
		{
			name: "server-side Node IG with control-plane components rejected",
			ig: &kops.InstanceGroup{
				ObjectMeta: metav1.ObjectMeta{Name: testBMIG},
				Spec: kops.InstanceGroupSpec{
					Role:       kops.InstanceGroupRoleNode,
					Components: []kops.ClusterComponent{kops.ClusterComponentKopsController},
				},
			},
			wantErr: "control-plane services or components",
		},
		{
			name: "server-side Node IG with control-plane services rejected",
			ig: &kops.InstanceGroup{
				ObjectMeta: metav1.ObjectMeta{Name: testBMIG},
				Spec: kops.InstanceGroupSpec{
					Role:     kops.InstanceGroupRoleNode,
					Services: []kops.WellKnownService{kops.WellKnownServiceKopsController},
				},
			},
			wantErr: "control-plane services or components",
		},
		{
			name:    "server-side missing IG rejected",
			igErr:   fmt.Errorf("not found"),
			wantErr: "loading instance group",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := defaultFakeBMComputeAPI(gcetpm.MachineTypeC3Highmem192Metal)
			if tc.mutateFake != nil {
				tc.mutateFake(fake)
			}

			igCalls := 0
			igGetter := func(ctx context.Context, name string) (*kops.InstanceGroup, error) {
				igCalls++
				if tc.igErr != nil {
					return nil, tc.igErr
				}
				if tc.ig != nil {
					return tc.ig, nil
				}
				return &kops.InstanceGroup{
					ObjectMeta: metav1.ObjectMeta{Name: testBMIG},
					Spec:       kops.InstanceGroupSpec{Role: kops.InstanceGroupRoleNode, Manager: kops.InstanceManagerExternal, Zones: []string{testBMZone}},
				}, nil
			}

			verifier := newTestBMVerifier(t, fake, validPubPEM, igGetter, now)
			signer := crypto.Signer(validKey)
			if tc.signer != nil {
				signer = tc.signer
			}
			data := defaultBMTokenData(body, now)
			if tc.mutateToken != nil {
				tc.mutateToken(&data)
			}
			token := buildBareMetalToken(t, signer, data)

			verifyBody := body
			if tc.verifyBody != nil {
				verifyBody = tc.verifyBody
			}

			req := httptest.NewRequest(http.MethodPost, "/bootstrap", nil)
			res, err := verifier.VerifyToken(context.Background(), req, token, verifyBody)
			if err == nil {
				t.Fatalf("expected error containing %q, got result %+v", tc.wantErr, res)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
			}
			if tc.expectNoAPILookups {
				if len(fake.requests) != 0 {
					t.Errorf("expected zero Compute API requests on pre-auth denial, got %v", fake.requests)
				}
				if igCalls != 0 {
					t.Errorf("expected zero IG lookups on pre-auth denial, got %d", igCalls)
				}
			}
		})
	}
}

func TestChainVerifierNoFallbackOnTPMFailure(t *testing.T) {
	// Set up both normal TPM verifier and bare-metal verifier in ChainVerifier,
	// pinning the same instance in bare-metal verifier. A failed TPM token must NEVER
	// fall back to the bare-metal verifier, while valid TPM and valid bare-metal tokens
	// each route exclusively to their own verifier.
	now := time.Now()
	body := []byte(`{"apiVersion":"kops/v1alpha2"}`)

	tpmFake := defaultFakeComputeAPI(t)
	tpmV := newTestVerifier(t, tpmFake)

	bmKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating ECDSA key: %v", err)
	}
	bmFake := defaultFakeBMComputeAPI(gcetpm.MachineTypeC4Standard288Metal)
	bmV := newTestBMVerifier(t, bmFake, encodePublicKeyPEM(t, bmKey.Public()), nil, now)

	chain := bootstrap.NewChainVerifier(tpmV, bmV)
	req := httptest.NewRequest(http.MethodPost, "/bootstrap", nil)

	// 1. Valid TPM token still succeeds through normal path.
	tpmToken := buildAuthToken(t, tpmFake.signingKey, body)
	res, err := chain.VerifyToken(context.Background(), req, tpmToken, body)
	if err != nil {
		t.Fatalf("valid TPM token failed in chain: %v", err)
	}
	if res.NodeName != testInstance {
		t.Fatalf("TPM result NodeName = %q, want %q", res.NodeName, testInstance)
	}

	// 2. Bad TPM token fails and never reaches bare-metal Compute API.
	wrongTPMKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating wrong RSA key: %v", err)
	}
	badTPMToken := buildAuthToken(t, wrongTPMKey, body)
	if _, err := chain.VerifyToken(context.Background(), req, badTPMToken, body); err == nil {
		t.Fatalf("expected bad TPM token to be rejected")
	}
	if len(bmFake.requests) != 0 {
		t.Fatalf("failed TPM token must not trigger bare-metal verifier lookups, got %v", bmFake.requests)
	}

	// 3. Valid bare-metal token succeeds via bare-metal verifier without triggering TPM API calls.
	tpmReqsBefore := len(tpmFake.requests)
	bmToken := buildBareMetalToken(t, bmKey, defaultBMTokenData(body, now))
	bmRes, err := chain.VerifyToken(context.Background(), req, bmToken, body)
	if err != nil {
		t.Fatalf("valid bare-metal token failed in chain: %v", err)
	}
	if bmRes.NodeName != testBMInstance || bmRes.InstanceGroupName != testBMIG {
		t.Fatalf("unexpected bare-metal verify result: %+v", bmRes)
	}
	if len(tpmFake.requests) != tpmReqsBefore {
		t.Fatalf("bare-metal token must not trigger TPM verifier API calls")
	}
}
