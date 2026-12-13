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
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	compute "google.golang.org/api/compute/v1"
	"google.golang.org/api/option"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/kops/pkg/apis/kops"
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
