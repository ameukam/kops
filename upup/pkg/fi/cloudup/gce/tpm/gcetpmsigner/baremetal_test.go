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

package gcetpmsigner

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"k8s.io/kops/pkg/bootstrap"
)

type stubTPMAuthenticator struct{}

func (stubTPMAuthenticator) CreateToken([]byte) (string, error) {
	return "x-gce-tpm stub", nil
}

func stubSignerDeps(t *testing.T) {
	t.Helper()
	origMachineType := getMetadataMachineType
	origProject := getMetadataProjectID
	origZone := getMetadataZone
	origName := getMetadataInstanceName
	origID := getMetadataInstanceID
	origNewTPM := newTPMAuthenticatorFn

	t.Cleanup(func() {
		getMetadataMachineType = origMachineType
		getMetadataProjectID = origProject
		getMetadataZone = origZone
		getMetadataInstanceName = origName
		getMetadataInstanceID = origID
		newTPMAuthenticatorFn = origNewTPM
	})

	getMetadataProjectID = func() (string, error) { return "test-project", nil }
	getMetadataZone = func() (string, error) { return "us-central1-a", nil }
	getMetadataInstanceName = func() (string, error) { return "bm-node-1", nil }
	getMetadataInstanceID = func() (string, error) { return "1234567890123456789", nil }
}

func TestNewAuthenticatorSelectionAndNoTPMFallback(t *testing.T) {
	t.Run("default nil options uses TPM without querying machine type", func(t *testing.T) {
		stubSignerDeps(t)
		getMetadataMachineType = func() (string, error) {
			t.Fatal("machine type metadata must not be queried when bare-metal bootstrap is disabled")
			return "", nil
		}
		newTPMAuthenticatorFn = func() (bootstrap.Authenticator, error) {
			return stubTPMAuthenticator{}, nil
		}

		auth, err := NewAuthenticator(nil)
		if err != nil {
			t.Fatalf("NewAuthenticator(nil) error = %v", err)
		}
		if _, ok := auth.(stubTPMAuthenticator); !ok {
			t.Fatalf("expected TPM authenticator, got %T", auth)
		}
	})

	t.Run("non-bare-metal machine type preserves TPM and never falls back on TPM error", func(t *testing.T) {
		stubSignerDeps(t)
		getMetadataMachineType = func() (string, error) {
			return "projects/123/machineTypes/c3-standard-192", nil
		}
		tpmErr := errors.New("tpm open failed")
		newTPMAuthenticatorFn = func() (bootstrap.Authenticator, error) {
			return nil, tpmErr
		}

		_, err := NewAuthenticator(&BareMetalAuthenticatorOptions{
			Enabled:        true,
			ClusterName:    "cluster.example.com",
			PrivateKeyPath: "/etc/kubernetes/kops/pki/machine/private.pem",
		})
		if !errors.Is(err, tpmErr) {
			t.Fatalf("expected TPM error %v without fallback, got %v", tpmErr, err)
		}
	})

	t.Run("machine-type metadata error fails loudly without fallback", func(t *testing.T) {
		stubSignerDeps(t)
		getMetadataMachineType = func() (string, error) {
			return "", errors.New("metadata unreachable")
		}
		newTPMAuthenticatorFn = func() (bootstrap.Authenticator, error) {
			t.Fatal("must not fall back to TPM when machine-type lookup fails")
			return nil, nil
		}

		_, err := NewAuthenticator(&BareMetalAuthenticatorOptions{
			Enabled:     true,
			ClusterName: "cluster.example.com",
		})
		if err == nil || !strings.Contains(err.Error(), "metadata unreachable") {
			t.Fatalf("expected metadata error, got %v", err)
		}
	})

	for _, machineType := range []string{
		"projects/123/machineTypes/c3-highmem-192-metal",
		"projects/123/machineTypes/c4-standard-288-metal",
	} {
		t.Run("supported bare-metal machine type selects key authenticator without touching TPM: "+machineType, func(t *testing.T) {
			stubSignerDeps(t)
			getMetadataMachineType = func() (string, error) { return machineType, nil }
			newTPMAuthenticatorFn = func() (bootstrap.Authenticator, error) {
				t.Fatal("TPM authenticator must not be called for opted-in bare-metal machine type")
				return nil, nil
			}

			keyPath := filepath.Join(t.TempDir(), "private.pem")
			auth, err := NewAuthenticator(&BareMetalAuthenticatorOptions{
				Enabled:        true,
				ClusterName:    "cluster.example.com",
				PrivateKeyPath: keyPath,
			})
			if err != nil {
				t.Fatalf("NewAuthenticator error = %v", err)
			}
			if _, ok := auth.(*bareMetalAuthenticator); !ok {
				t.Fatalf("expected *bareMetalAuthenticator, got %T", auth)
			}
		})
	}
}
