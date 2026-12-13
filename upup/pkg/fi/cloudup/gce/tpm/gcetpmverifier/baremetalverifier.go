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
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	compute "google.golang.org/api/compute/v1"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/kops/pkg/apis/kops"
	kopsvalidation "k8s.io/kops/pkg/apis/kops/validation"
	"k8s.io/kops/pkg/bootstrap"
	nodeidentitygce "k8s.io/kops/pkg/nodeidentity/gce"
	"k8s.io/kops/pkg/wellknownports"
	"k8s.io/kops/upup/pkg/fi/cloudup/gce"
	"k8s.io/kops/upup/pkg/fi/cloudup/gce/gcemetadata"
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

var _ bootstrap.Verifier = (*bareMetalVerifier)(nil)

// NewBareMetalVerifier constructs an explicit opt-in verifier for pinned GCE x86
// bare-metal instances lacking vTPM.
func NewBareMetalVerifier(opt *gcetpm.TPMVerifierOptions, getInstanceGroup InstanceGroupGetter) (bootstrap.Verifier, error) {
	computeClient, err := compute.NewService(context.Background())
	if err != nil {
		return nil, fmt.Errorf("error building compute API client: %w", err)
	}
	return newBareMetalVerifier(opt, computeClient, getInstanceGroup)
}

func newBareMetalVerifier(opt *gcetpm.TPMVerifierOptions, computeClient *compute.Service, getInstanceGroup InstanceGroupGetter) (*bareMetalVerifier, error) {
	if opt == nil {
		return nil, fmt.Errorf("GCE verifier options are required")
	}
	if opt.BareMetalBootstrap == nil || !opt.BareMetalBootstrap.Enabled {
		return nil, fmt.Errorf("GCE bare-metal bootstrap is not enabled")
	}
	if opt.ProjectID == "" {
		return nil, fmt.Errorf("GCE verifier projectID is required")
	}
	if opt.ClusterName == "" {
		return nil, fmt.Errorf("GCE verifier clusterName is required")
	}
	if computeClient == nil {
		return nil, fmt.Errorf("compute API client is required")
	}
	if getInstanceGroup == nil {
		return nil, fmt.Errorf("instance group getter is required for GCE bare-metal verifier")
	}

	resolvedOpt := *opt
	if resolvedOpt.MaxTimeSkew <= 0 {
		resolvedOpt.MaxTimeSkew = defaultBareMetalMaxTimeSkew
	}

	pinned := make(map[bareMetalPinKey]*pinnedBareMetalInstance, len(opt.BareMetalBootstrap.Instances))
	for i, entry := range opt.BareMetalBootstrap.Instances {
		if !gcetpm.IsCanonicalNumericInstanceID(entry.InstanceID) {
			return nil, fmt.Errorf("bareMetalBootstrap.instances[%d].instanceID %q must be a canonical positive numeric GCE instance ID", i, entry.InstanceID)
		}
		numericID, err := strconv.ParseUint(entry.InstanceID, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("bareMetalBootstrap.instances[%d].instanceID %q: %w", i, entry.InstanceID, err)
		}
		if !isValidBareMetalZone(entry.Zone) {
			return nil, fmt.Errorf("bareMetalBootstrap.instances[%d].zone %q is not a valid GCE zone", i, entry.Zone)
		}
		if entry.InstanceGroup == "" {
			return nil, fmt.Errorf("bareMetalBootstrap.instances[%d].instanceGroup is required", i)
		}
		if errs := kopsvalidation.ValidateInstanceGroupName(entry.InstanceGroup, field.NewPath("instanceGroup")); len(errs) > 0 {
			return nil, fmt.Errorf("bareMetalBootstrap.instances[%d].instanceGroup %q is invalid: %v", i, entry.InstanceGroup, errs.ToAggregate())
		}

		pubKey, err := gcetpm.ParseAndValidateBareMetalPublicKey(entry.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("bareMetalBootstrap.instances[%d].publicKey is invalid: %w", i, err)
		}

		key := bareMetalPinKey{zone: entry.Zone, instanceID: numericID}
		if _, exists := pinned[key]; exists {
			return nil, fmt.Errorf("duplicate bareMetalBootstrap pin for zone %q and instanceID %q", entry.Zone, entry.InstanceID)
		}
		pinned[key] = &pinnedBareMetalInstance{
			instanceID:    numericID,
			zone:          entry.Zone,
			instanceGroup: entry.InstanceGroup,
			publicKey:     pubKey,
		}
	}

	return &bareMetalVerifier{
		opt:              resolvedOpt,
		computeClient:    computeClient,
		getInstanceGroup: getInstanceGroup,
		pinned:           pinned,
		now:              time.Now,
	}, nil
}

func (v *bareMetalVerifier) VerifyToken(ctx context.Context, rawRequest *http.Request, authToken string, body []byte) (*bootstrap.VerifyResult, error) {
	if !strings.HasPrefix(authToken, gcetpm.GCEBareMetalAuthenticationTokenPrefix) {
		return nil, bootstrap.ErrNotThisVerifier
	}
	if v.opt.BareMetalBootstrap == nil || !v.opt.BareMetalBootstrap.Enabled {
		return nil, fmt.Errorf("GCE bare-metal bootstrap is not enabled")
	}

	encoded := strings.TrimPrefix(authToken, gcetpm.GCEBareMetalAuthenticationTokenPrefix)
	tokenBytes, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decoding bare-metal authorization token: %w", err)
	}

	token := &gcetpm.AuthToken{}
	if err := json.Unmarshal(tokenBytes, token); err != nil {
		return nil, fmt.Errorf("unmarshalling bare-metal authorization token: %w", err)
	}
	if len(token.Data) == 0 || len(token.Signature) == 0 {
		return nil, fmt.Errorf("bare-metal authorization token missing data or signature")
	}

	var tokenData gcetpm.BareMetalAuthTokenData
	if err := json.Unmarshal(token.Data, &tokenData); err != nil {
		return nil, fmt.Errorf("unmarshalling bare-metal authorization token data: %w", err)
	}

	// Bind proof to audience, freshness, request body, cluster, and instance identity.
	if tokenData.Audience != gcetpm.AudienceBareMetalNodeAuthentication {
		return nil, fmt.Errorf("incorrect Audience")
	}
	if tokenData.Timestamp <= 0 {
		return nil, fmt.Errorf("incorrect Timestamp %v", tokenData.Timestamp)
	}
	timeSkew := math.Abs(v.now().Sub(time.Unix(tokenData.Timestamp, 0)).Seconds())
	if timeSkew > float64(v.opt.MaxTimeSkew) {
		return nil, fmt.Errorf("incorrect Timestamp %v", tokenData.Timestamp)
	}

	requestHash := sha256.Sum256(body)
	if !bytes.Equal(requestHash[:], tokenData.RequestHash) {
		return nil, fmt.Errorf("incorrect RequestHash")
	}

	if tokenData.ClusterName == "" {
		return nil, fmt.Errorf("clusterName is required")
	}
	if tokenData.ClusterName != v.opt.ClusterName {
		return nil, fmt.Errorf("clusterName does not match expected: got %q, want %q", tokenData.ClusterName, v.opt.ClusterName)
	}

	if tokenData.GCPProjectID == "" {
		return nil, fmt.Errorf("gcpProjectID is required")
	}
	if tokenData.GCPProjectID != v.opt.ProjectID {
		return nil, fmt.Errorf("projectID does not match expected: got %q, want %q", tokenData.GCPProjectID, v.opt.ProjectID)
	}

	if !isValidBareMetalZone(tokenData.Zone) {
		return nil, fmt.Errorf("zone %q is not a valid GCE zone", tokenData.Zone)
	}
	if !isValidGCEInstanceName(tokenData.Instance) {
		return nil, fmt.Errorf("instance %q is not a valid GCE instance name", tokenData.Instance)
	}
	if !gcetpm.IsCanonicalNumericInstanceID(tokenData.InstanceID) {
		return nil, fmt.Errorf("instanceID %q is not a valid numeric GCE instance ID", tokenData.InstanceID)
	}
	claimedID, err := strconv.ParseUint(tokenData.InstanceID, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("parsing instanceID %q: %w", tokenData.InstanceID, err)
	}

	// Look up the exact pinned (zone, numeric instance ID) entry and verify proof of possession
	// before making any external GCE Compute API or state-store calls.
	pinned, ok := v.pinned[bareMetalPinKey{zone: tokenData.Zone, instanceID: claimedID}]
	if !ok {
		return nil, fmt.Errorf("bare-metal instance ID %d in zone %q is not pinned for bootstrap", claimedID, tokenData.Zone)
	}
	if !gcetpm.VerifyBareMetalSignature(pinned.publicKey, token.Data, token.Signature) {
		return nil, fmt.Errorf("failed to verify claim signature for bare-metal node")
	}

	// Verify live GCE Compute instance state, exact identity, and supported bare-metal machine type.
	instance, err := v.computeClient.Instances.Get(v.opt.ProjectID, pinned.zone, tokenData.Instance).Context(ctx).Do()
	if err != nil {
		if isNotFound(err) {
			return nil, fmt.Errorf("unable to find instance in compute API: %w", err)
		}
		return nil, fmt.Errorf("error fetching instance from compute API: %w", err)
	}

	if instance.Status != "RUNNING" {
		return nil, fmt.Errorf("instance %q has status %q; expected RUNNING", instance.Name, instance.Status)
	}
	if instance.Id == 0 || instance.Id != pinned.instanceID {
		return nil, fmt.Errorf("instance ID does not match pinned value: got %d, want %d", instance.Id, pinned.instanceID)
	}
	if instance.Name != tokenData.Instance {
		return nil, fmt.Errorf("instance name does not match token: got %q, want %q", instance.Name, tokenData.Instance)
	}

	actualZone := gce.LastComponent(instance.Zone)
	if actualZone != pinned.zone {
		return nil, fmt.Errorf("instance zone does not match pinned zone: got %q, want %q", actualZone, pinned.zone)
	}
	if proj := extractProjectFromGCEURL(instance.SelfLink); proj != "" && proj != v.opt.ProjectID {
		return nil, fmt.Errorf("instance selfLink project %q does not match expected %q", proj, v.opt.ProjectID)
	}
	if proj := extractProjectFromGCEURL(instance.Zone); proj != "" && proj != v.opt.ProjectID {
		return nil, fmt.Errorf("instance zone project %q does not match expected %q", proj, v.opt.ProjectID)
	}

	actualMachineType := gce.LastComponent(instance.MachineType)
	if !gcetpm.IsSupportedBareMetalMachineType(actualMachineType) {
		return nil, fmt.Errorf("instance machine type %q is not a supported GCE bare-metal type", actualMachineType)
	}

	// Bare-metal bootstrap never grants CAPI or control-plane privileges.
	if instance.Labels[nodeidentitygce.LabelKeyCAPIRoleName] != "" {
		return nil, fmt.Errorf("GCE bare-metal bootstrap does not support CAPI instances")
	}

	// Require verified zonal MIG membership in the exact pinned zone and read cluster/IG only
	// from the MIG's original instance template, never from mutable instance metadata.
	createdBy := gce.GetMetadataValue(instance.Metadata, "created-by")
	if createdBy == "" {
		return nil, fmt.Errorf("cannot find owner for instance %s", instance.Name)
	}
	if !isZonalMIGPath(createdBy, pinned.zone) {
		return nil, fmt.Errorf("instance %s is not managed by a zonal MIG in zone %q", instance.Name, pinned.zone)
	}

	instanceTemplate, err := gce.GetInstanceTemplateForMIGMember(ctx, v.computeClient, v.opt.ProjectID, instance)
	if err != nil {
		return nil, err
	}
	if instanceTemplate == nil || instanceTemplate.Properties == nil {
		return nil, fmt.Errorf("instance template for instance %s did not have properties", instance.Name)
	}

	clusterName := gce.GetMetadataValue(instanceTemplate.Properties.Metadata, gcemetadata.MetadataKeyClusterName)
	if clusterName == "" {
		return nil, fmt.Errorf("could not determine cluster for instance %s", instance.SelfLink)
	}
	if clusterName != v.opt.ClusterName {
		return nil, fmt.Errorf("clusterName does not match expected: got %q, want %q", clusterName, v.opt.ClusterName)
	}

	instanceGroupName := gce.GetMetadataValue(instanceTemplate.Properties.Metadata, nodeidentitygce.MetadataKeyInstanceGroupName)
	if instanceGroupName == "" {
		return nil, fmt.Errorf("ig name not set on instance template %s", instanceTemplate.Name)
	}
	if instanceGroupName != pinned.instanceGroup {
		return nil, fmt.Errorf("instance template instance group %q does not match pinned instance group %q", instanceGroupName, pinned.instanceGroup)
	}

	// Validate the expected group against the authoritative kOps InstanceGroup on the server side.
	ig, err := v.getInstanceGroup(ctx, pinned.instanceGroup)
	if err != nil {
		return nil, fmt.Errorf("loading instance group %q: %w", pinned.instanceGroup, err)
	}
	if ig == nil {
		return nil, fmt.Errorf("instance group %q not found", pinned.instanceGroup)
	}
	if ig.Name != pinned.instanceGroup {
		return nil, fmt.Errorf("loaded instance group name %q does not match pinned %q", ig.Name, pinned.instanceGroup)
	}
	if !ig.IsRoleOnly(kops.InstanceGroupRoleNode) {
		return nil, fmt.Errorf("instance group %q has role %q; GCE bare-metal bootstrap only permits pure Node instance groups", ig.Name, ig.Spec.Role)
	}
	if len(ig.Spec.Services) > 0 || len(ig.Spec.Components) > 0 {
		return nil, fmt.Errorf("instance group %q configures control-plane services or components; GCE bare-metal bootstrap only permits pure Node instance groups", ig.Name)
	}

	sans, err := GetInstanceCertificateAlternateNames(instance)
	if err != nil {
		return nil, err
	}
	if len(instance.NetworkInterfaces) == 0 || instance.NetworkInterfaces[0].NetworkIP == "" {
		return nil, fmt.Errorf("instance %s has no primary network IP", instance.Name)
	}
	challengeEndpoint := instance.NetworkInterfaces[0].NetworkIP + ":" + strconv.Itoa(wellknownports.NodeupChallenge)

	return &bootstrap.VerifyResult{
		NodeName:          instance.Name,
		InstanceGroupName: pinned.instanceGroup,
		CAPIMachine:       nil,
		CertificateNames:  sans,
		ChallengeEndpoint: challengeEndpoint,
	}, nil
}

func isValidBareMetalZone(zone string) bool {
	if zone == "" || strings.ContainsAny(zone, "/\\ \t\r\n") {
		return false
	}
	if _, err := gce.ZoneToRegion(zone); err != nil {
		return false
	}
	return true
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
