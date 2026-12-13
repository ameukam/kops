/*
Copyright 2021 The Kubernetes Authors.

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

package gcetasks

import (
	"context"
	"fmt"
	"slices"

	"google.golang.org/api/cloudresourcemanager/v1"
	"k8s.io/klog/v2"
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/upup/pkg/fi/cloudup/gce"
	"k8s.io/kops/upup/pkg/fi/cloudup/terraform"
	"k8s.io/kops/upup/pkg/fi/cloudup/terraformWriter"
)

// ProjectIAMBinding represents an IAM rule on a project
// +kops:fitask
type ProjectIAMBinding struct {
	Name      *string
	Lifecycle fi.Lifecycle

	Project              *string
	MemberServiceAccount *ServiceAccount
	Role                 *string
}

var _ fi.CompareWithID = (*ProjectIAMBinding)(nil)

func (e *ProjectIAMBinding) CompareWithID() *string {
	return e.Name
}

func (e *ProjectIAMBinding) Find(c *fi.CloudupContext) (*ProjectIAMBinding, error) {
	ctx := context.TODO()

	cloud := c.T.Cloud.(gce.GCECloud)

	projectID := fi.ValueOf(e.Project)
	member := "serviceAccount:" + fi.ValueOf(e.MemberServiceAccount.Email)
	role := fi.ValueOf(e.Role)

	klog.V(2).Infof("Checking IAM for project %q", projectID)
	policy, err := cloud.CloudResourceManager().Projects.GetIamPolicy(projectID, getProjectIAMPolicyRequest()).Context(ctx).Do()
	if err != nil {
		if gce.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("error checking IAM for project %s: %w", projectID, err)
	}

	if !hasUnconditionalBinding(policy, member, role) {
		return nil, nil
	}

	actual := &ProjectIAMBinding{}
	actual.Project = e.Project
	actual.MemberServiceAccount = e.MemberServiceAccount
	actual.Role = e.Role

	// Ignore "system" fields
	actual.Name = e.Name
	actual.Lifecycle = e.Lifecycle

	return actual, nil
}

func (e *ProjectIAMBinding) Run(c *fi.CloudupContext) error {
	return fi.CloudupDefaultDeltaRunMethod(e, c)
}

func (_ *ProjectIAMBinding) CheckChanges(a, e, changes *ProjectIAMBinding) error {
	if fi.ValueOf(e.Project) == "" {
		return fi.RequiredField("Project")
	}
	if e.MemberServiceAccount == nil {
		return fi.RequiredField("MemberServiceAccount")
	}
	if fi.ValueOf(e.MemberServiceAccount.Email) == "" {
		return fi.RequiredField("MemberServiceAccount.Email")
	}
	if fi.ValueOf(e.Role) == "" {
		return fi.RequiredField("Role")
	}
	return nil
}

func (_ *ProjectIAMBinding) RenderGCE(t *gce.GCEAPITarget, a, e, changes *ProjectIAMBinding) error {
	ctx := context.TODO()

	projectID := fi.ValueOf(e.Project)
	member := "serviceAccount:" + fi.ValueOf(e.MemberServiceAccount.Email)
	role := fi.ValueOf(e.Role)

	// Avoid concurrent operations
	localMutex := gce.MutexForProjectIAM(projectID)
	localMutex.Lock()
	defer localMutex.Unlock()

	policy, err := t.Cloud.CloudResourceManager().Projects.GetIamPolicy(projectID, getProjectIAMPolicyRequest()).Context(ctx).Do()
	if err != nil {
		return fmt.Errorf("error getting IAM policy for project %s: %w", projectID, err)
	}
	// Etag is required for optimistic concurrency control and to prevent overwriting v3 conditional policies.
	if policy.Etag == "" {
		return fmt.Errorf("IAM policy for project %s has no etag; refusing to update", projectID)
	}

	changed := patchCRMPolicy(policy, member, role)

	if !changed {
		klog.Warningf("did not need to change policy (concurrent change?)")
		return nil
	}

	klog.V(2).Infof("updating IAM for project %s", projectID)
	if _, err := t.Cloud.CloudResourceManager().Projects.SetIamPolicy(projectID, &cloudresourcemanager.SetIamPolicyRequest{Policy: policy}).Context(ctx).Do(); err != nil {
		return fmt.Errorf("error updating IAM for project %s: %w", projectID, err)
	}

	return nil
}

// terraformProjectIAMMember is the model for a terraform google_project_iam_member rule
type terraformProjectIAMMember struct {
	Project string                   `cty:"project"`
	Role    string                   `cty:"role"`
	Member  *terraformWriter.Literal `cty:"member"`
}

func (_ *ProjectIAMBinding) RenderTerraform(t *terraform.TerraformTarget, a, e, changes *ProjectIAMBinding) error {
	tf := &terraformProjectIAMMember{
		Project: fi.ValueOf(e.Project),
		Role:    fi.ValueOf(e.Role),
		Member:  e.MemberServiceAccount.TerraformLink_Member(),
	}

	// Forget any legacy authoritative google_project_iam_binding in state without destroying
	// the role binding, so unrelated principals on the role are not revoked during migration.
	if err := t.RenderRemovedResource("google_project_iam_binding", *e.Name); err != nil {
		return err
	}

	return t.RenderResource("google_project_iam_member", *e.Name, tf)
}

func getProjectIAMPolicyRequest() *cloudresourcemanager.GetIamPolicyRequest {
	return &cloudresourcemanager.GetIamPolicyRequest{
		Options: &cloudresourcemanager.GetPolicyOptions{
			RequestedPolicyVersion: 3,
		},
	}
}

func hasUnconditionalBinding(policy *cloudresourcemanager.Policy, wantMember string, wantRole string) bool {
	for _, binding := range policy.Bindings {
		if binding.Condition != nil {
			continue
		}
		if binding.Role != wantRole {
			continue
		}
		if slices.Contains(binding.Members, wantMember) {
			return true
		}
	}
	return false
}

func policyHasConditions(policy *cloudresourcemanager.Policy) bool {
	for _, binding := range policy.Bindings {
		if binding.Condition != nil {
			return true
		}
	}
	return false
}

func patchCRMPolicy(policy *cloudresourcemanager.Policy, wantMember string, wantRole string) bool {
	if hasUnconditionalBinding(policy, wantMember, wantRole) {
		return false
	}

	var targetBinding *cloudresourcemanager.Binding
	for _, binding := range policy.Bindings {
		if binding.Condition != nil {
			continue
		}
		if binding.Role == wantRole {
			targetBinding = binding
			break
		}
	}

	if targetBinding != nil {
		targetBinding.Members = append(targetBinding.Members, wantMember)
	} else {
		policy.Bindings = append(policy.Bindings, &cloudresourcemanager.Binding{
			Members: []string{wantMember},
			Role:    wantRole,
		})
	}

	if policyHasConditions(policy) && policy.Version < 3 {
		policy.Version = 3
	}
	return true
}
