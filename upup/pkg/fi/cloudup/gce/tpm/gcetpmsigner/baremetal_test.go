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
	"bytes"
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
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8s.io/kops/pkg/bootstrap"
	gcetpm "k8s.io/kops/upup/pkg/fi/cloudup/gce/tpm"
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

func writePrivateKeyFile(t *testing.T, dir string, name string, pemBytes []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, pemBytes, mode); err != nil {
		t.Fatalf("writing key file: %v", err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatalf("chmod key file: %v", err)
	}
	return p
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

func TestBareMetalAuthenticatorCreateTokenAndKeyPermissions(t *testing.T) {
	stubSignerDeps(t)
	dir := t.TempDir()

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating ECDSA key: %v", err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshaling ECDSA key: %v", err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating Ed25519 key: %v", err)
	}
	edDER, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		t.Fatalf("marshaling Ed25519 key: %v", err)
	}
	edPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edDER})

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}
	rsaPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})

	fixedTime := time.Unix(1700000000, 0)
	body := []byte(`{"apiVersion":"kops/v1alpha2","includeNodeConfig":true}`)

	for _, tc := range []struct {
		name    string
		privPEM []byte
		pubKey  crypto.PublicKey
	}{
		{name: "ECDSA P-256", privPEM: ecPEM, pubKey: &ecKey.PublicKey},
		{name: "Ed25519", privPEM: edPEM, pubKey: edPub},
		{name: "RSA-2048", privPEM: rsaPEM, pubKey: &rsaKey.PublicKey},
	} {
		t.Run("signs valid bound token with "+tc.name, func(t *testing.T) {
			keyPath := writePrivateKeyFile(t, dir, tc.name+".pem", tc.privPEM, 0o600)
			authIface, err := NewBareMetalAuthenticator("cluster.example.com", keyPath)
			if err != nil {
				t.Fatalf("NewBareMetalAuthenticator error = %v", err)
			}
			auth := authIface.(*bareMetalAuthenticator)
			auth.now = func() time.Time { return fixedTime }

			tokenStr, err := auth.CreateToken(body)
			if err != nil {
				t.Fatalf("CreateToken error = %v", err)
			}
			if !strings.HasPrefix(tokenStr, gcetpm.GCEBareMetalAuthenticationTokenPrefix) {
				t.Fatalf("unexpected token prefix: %q", tokenStr)
			}

			raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(tokenStr, gcetpm.GCEBareMetalAuthenticationTokenPrefix))
			if err != nil {
				t.Fatalf("decoding token: %v", err)
			}
			var tok gcetpm.AuthToken
			if err := json.Unmarshal(raw, &tok); err != nil {
				t.Fatalf("unmarshaling token: %v", err)
			}
			if !gcetpm.VerifyBareMetalSignature(tc.pubKey, tok.Data, tok.Signature) {
				t.Fatalf("signature did not verify against expected public key")
			}

			var data gcetpm.BareMetalAuthTokenData
			if err := json.Unmarshal(tok.Data, &data); err != nil {
				t.Fatalf("unmarshaling token data: %v", err)
			}
			wantHash := sha256.Sum256(body)
			if !bytes.Equal(data.RequestHash, wantHash[:]) {
				t.Errorf("requestHash mismatch")
			}
			if data.ClusterName != "cluster.example.com" ||
				data.GCPProjectID != "test-project" ||
				data.Zone != "us-central1-a" ||
				data.Instance != "bm-node-1" ||
				data.InstanceID != "1234567890123456789" ||
				data.Audience != gcetpm.AudienceBareMetalNodeAuthentication ||
				data.Timestamp != fixedTime.Unix() {
				t.Errorf("unexpected token data: %+v", data)
			}
		})
	}

	t.Run("rejects group/world readable private key file", func(t *testing.T) {
		keyPath := writePrivateKeyFile(t, dir, "world.pem", ecPEM, 0o644)
		auth, err := NewBareMetalAuthenticator("cluster.example.com", keyPath)
		if err != nil {
			t.Fatalf("NewBareMetalAuthenticator error = %v", err)
		}
		_, err = auth.CreateToken(body)
		if err == nil || !strings.Contains(err.Error(), "insecure permissions") {
			t.Fatalf("expected insecure permissions error, got %v", err)
		}
	})

	t.Run("rejects missing private key file without falling back", func(t *testing.T) {
		auth, err := NewBareMetalAuthenticator("cluster.example.com", filepath.Join(dir, "does-not-exist.pem"))
		if err != nil {
			t.Fatalf("NewBareMetalAuthenticator error = %v", err)
		}
		_, err = auth.CreateToken(body)
		if err == nil || !strings.Contains(err.Error(), "opening bare-metal private key") {
			t.Fatalf("expected file open error, got %v", err)
		}
	})

	t.Run("rejects weak RSA-1024 private key file", func(t *testing.T) {
		weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatalf("generating weak RSA key: %v", err)
		}
		weakPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(weakRSA)})
		keyPath := writePrivateKeyFile(t, dir, "weak.pem", weakPEM, 0o600)
		auth, err := NewBareMetalAuthenticator("cluster.example.com", keyPath)
		if err != nil {
			t.Fatalf("NewBareMetalAuthenticator error = %v", err)
		}
		_, err = auth.CreateToken(body)
		if err == nil || !strings.Contains(err.Error(), "at least 2048 bits") {
			t.Fatalf("expected weak RSA key error, got %v", err)
		}
	})

	t.Run("rejects relative private key path", func(t *testing.T) {
		_, err := NewBareMetalAuthenticator("cluster.example.com", "relative/private.pem")
		if err == nil || !strings.Contains(err.Error(), "clean absolute path") {
			t.Fatalf("expected absolute path error, got %v", err)
		}
	})
}
