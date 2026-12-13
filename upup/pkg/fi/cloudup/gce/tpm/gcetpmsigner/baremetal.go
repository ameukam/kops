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
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cloud.google.com/go/compute/metadata"
	"k8s.io/klog/v2"
	"k8s.io/kops/pkg/bootstrap"
	"k8s.io/kops/pkg/pki"
	gcetpm "k8s.io/kops/upup/pkg/fi/cloudup/gce/tpm"
)

// BareMetalAuthenticatorOptions configures explicit opt-in GCE bare-metal
// key-based bootstrap authentication for supported machine types lacking vTPM.
type BareMetalAuthenticatorOptions struct {
	// Enabled explicitly opts this node into bare-metal key-based bootstrap
	// when running on an exact supported GCE x86 bare-metal machine type.
	Enabled bool

	// ClusterName is the kOps cluster name bound into every signed token.
	ClusterName string

	// PrivateKeyPath is the local filesystem path to the operator-provisioned
	// per-machine private key file. Defaults to gcetpm.DefaultBareMetalPrivateKeyPath.
	PrivateKeyPath string
}

var (
	getMetadataMachineType  = func() (string, error) { return metadata.Get("instance/machine-type") }
	getMetadataProjectID    = metadata.ProjectID
	getMetadataZone         = metadata.Zone
	getMetadataInstanceName = metadata.InstanceName
	getMetadataInstanceID   = metadata.InstanceID
	newTPMAuthenticatorFn   = NewTPMAuthenticator
)

// NewAuthenticator selects the GCE bootstrap authenticator.
//
// By default it always returns the GCE vTPM authenticator. Only when bare-metal
// bootstrap is explicitly opted in AND the GCE metadata machine type matches an
// exact supported bare-metal machine type lacking vTPM does it select the
// per-machine key authenticator. It never falls back from TPM failures.
func NewAuthenticator(bareMetal *BareMetalAuthenticatorOptions) (bootstrap.Authenticator, error) {
	if bareMetal == nil || !bareMetal.Enabled {
		return newTPMAuthenticatorFn()
	}

	machineType, err := getMetadataMachineType()
	if err != nil {
		return nil, fmt.Errorf("error getting machine type from GCE metadata: %w", err)
	}
	machineType = strings.TrimSpace(machineType)

	if !gcetpm.IsSupportedBareMetalMachineType(machineType) {
		return newTPMAuthenticatorFn()
	}

	return NewBareMetalAuthenticator(bareMetal.ClusterName, bareMetal.PrivateKeyPath)
}

type bareMetalAuthenticator struct {
	clusterName    string
	projectID      string
	zone           string
	instance       string
	instanceID     string
	privateKeyPath string
	now            func() time.Time
}

var _ bootstrap.Authenticator = (*bareMetalAuthenticator)(nil)

// NewBareMetalAuthenticator constructs a GCE bare-metal bootstrap authenticator
// backed by an operator-provisioned per-machine private key file.
func NewBareMetalAuthenticator(clusterName string, privateKeyPath string) (bootstrap.Authenticator, error) {
	if clusterName == "" {
		return nil, fmt.Errorf("clusterName is required for GCE bare-metal bootstrap")
	}
	if privateKeyPath == "" {
		privateKeyPath = gcetpm.DefaultBareMetalPrivateKeyPath
	}
	if !filepath.IsAbs(privateKeyPath) || filepath.Clean(privateKeyPath) != privateKeyPath {
		return nil, fmt.Errorf("invalid bare-metal private key path %q: must be a clean absolute path", privateKeyPath)
	}

	projectID, err := getMetadataProjectID()
	if err != nil {
		return nil, fmt.Errorf("error getting projectID from metadata: %w", err)
	}
	zone, err := getMetadataZone()
	if err != nil {
		return nil, fmt.Errorf("error getting zone from metadata: %w", err)
	}
	instance, err := getMetadataInstanceName()
	if err != nil {
		return nil, fmt.Errorf("error getting instance from metadata: %w", err)
	}
	instanceID, err := getMetadataInstanceID()
	if err != nil {
		return nil, fmt.Errorf("error getting instance ID from metadata: %w", err)
	}

	projectID = strings.TrimSpace(projectID)
	zone = strings.TrimSpace(zone)
	instance = strings.TrimSpace(instance)
	instanceID = strings.TrimSpace(instanceID)

	if projectID == "" {
		return nil, fmt.Errorf("projectID from GCE metadata was empty")
	}
	if zone == "" {
		return nil, fmt.Errorf("zone from GCE metadata was empty")
	}
	if instance == "" {
		return nil, fmt.Errorf("instance name from GCE metadata was empty")
	}
	if !gcetpm.IsCanonicalNumericInstanceID(instanceID) {
		return nil, fmt.Errorf("instance ID %q from GCE metadata is not a valid numeric ID", instanceID)
	}

	return &bareMetalAuthenticator{
		clusterName:    clusterName,
		projectID:      projectID,
		zone:           zone,
		instance:       instance,
		instanceID:     instanceID,
		privateKeyPath: privateKeyPath,
		now:            time.Now,
	}, nil
}

func (a *bareMetalAuthenticator) CreateToken(body []byte) (string, error) {
	signer, err := loadBareMetalPrivateKey(a.privateKeyPath)
	if err != nil {
		return "", err
	}

	klog.V(2).Infof("bare-metal bootstrap public key is %v", debugToPEM(signer.Public()))

	requestHash := sha256.Sum256(body)
	data := gcetpm.BareMetalAuthTokenData{
		ClusterName:  a.clusterName,
		GCPProjectID: a.projectID,
		Zone:         a.zone,
		Instance:     a.instance,
		InstanceID:   a.instanceID,
		RequestHash:  requestHash[:],
		Timestamp:    a.now().Unix(),
		Audience:     gcetpm.AudienceBareMetalNodeAuthentication,
	}

	payload, err := json.Marshal(&data)
	if err != nil {
		return "", fmt.Errorf("failed to marshal bare-metal token data: %w", err)
	}

	signature, err := gcetpm.SignBareMetalPayload(signer, payload)
	if err != nil {
		return "", fmt.Errorf("failed to sign bare-metal token data: %w", err)
	}

	token := &gcetpm.AuthToken{
		Data:      payload,
		Signature: signature,
	}

	b, err := json.Marshal(token)
	if err != nil {
		return "", fmt.Errorf("failed to marshal bare-metal token: %w", err)
	}

	return gcetpm.GCEBareMetalAuthenticationTokenPrefix + base64.StdEncoding.EncodeToString(b), nil
}

func loadBareMetalPrivateKey(path string) (crypto.Signer, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening bare-metal private key %q: %w", path, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stating bare-metal private key %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("bare-metal private key %q must be a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("bare-metal private key %q has insecure permissions %04o; must not be accessible by group or others", path, perm)
	}

	const maxPrivateKeyBytes = 64 * 1024
	keyBytes, err := io.ReadAll(io.LimitReader(f, maxPrivateKeyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading bare-metal private key %q: %w", path, err)
	}
	if len(keyBytes) > maxPrivateKeyBytes {
		return nil, fmt.Errorf("bare-metal private key %q exceeds maximum allowed size", path)
	}

	key, err := pki.ParsePEMPrivateKey(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing bare-metal private key %q: %w", path, err)
	}
	if key == nil || key.Key == nil {
		return nil, fmt.Errorf("bare-metal private key %q is empty", path)
	}
	if err := gcetpm.ValidateBareMetalPrivateKey(key.Key); err != nil {
		return nil, fmt.Errorf("validating bare-metal private key %q: %w", path, err)
	}
	return key.Key, nil
}
