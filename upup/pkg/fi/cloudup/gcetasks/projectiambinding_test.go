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
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/option"
	gcemock "k8s.io/kops/cloudmock/gce"
	"k8s.io/kops/cloudmock/gce/gcphttp"
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/upup/pkg/fi/cloudup/gce"
	"k8s.io/kops/upup/pkg/fi/cloudup/terraform"
)

func TestProjectIAMBinding(t *testing.T) {
	ctx := context.TODO()

	project := "testproject"
	region := "us-test1"

	cloud := gcemock.InstallMockGCECloud(region, project)

	// We define a function so we can rebuild the tasks, because we modify in-place when running
	buildTasks := func() map[string]fi.CloudupTask {
		serviceAccount := &ServiceAccount{
			Lifecycle: fi.LifecycleSync,

			Email: new("foo@testproject.iam.gserviceaccount.com"),
		}

		binding := &ProjectIAMBinding{
			Lifecycle: fi.LifecycleSync,

			Project:              new("testproject"),
			MemberServiceAccount: serviceAccount,
			Role:                 new("roles/owner"),
		}

		return map[string]fi.CloudupTask{
			"serviceAccount": serviceAccount,
			"binding":        binding,
		}
	}

	{
		allTasks := buildTasks()
		checkHasChanges(t, ctx, cloud, allTasks)
	}

	{
		allTasks := buildTasks()
		runTasks(t, ctx, cloud, allTasks)
	}

	{
		allTasks := buildTasks()
		checkNoChanges(t, ctx, cloud, allTasks)
	}
}

func TestProjectIAMBindingPreservesV3ConditionalPolicyAndEtag(t *testing.T) {
	ctx := context.TODO()

	project := "testproject"
	region := "us-test1"
	role := "roles/container.serviceAgent"
	saEmail := "cp@testproject.iam.gserviceaccount.com"
	saMember := "serviceAccount:" + saEmail
	existingMember := "serviceAccount:service-123@container-engine-robot.iam.gserviceaccount.com"

	cloud := gcemock.InstallMockGCECloud(region, project)

	initial, err := cloud.CloudResourceManager().Projects.GetIamPolicy(project, getProjectIAMPolicyRequest()).Context(ctx).Do()
	if err != nil {
		t.Fatalf("failed to get initial IAM policy: %v", err)
	}

	condSameRole := &cloudresourcemanager.Expr{
		Title:       "temporary-access",
		Description: "conditional grant on same role and member",
		Expression:  "request.time < timestamp('2030-01-01T00:00:00Z')",
	}
	condOtherRole := &cloudresourcemanager.Expr{
		Title:      "scoped-viewer",
		Expression: "resource.name.startsWith('projects/testproject/buckets/foo')",
	}

	seedPolicy := &cloudresourcemanager.Policy{
		Version: 3,
		Etag:    initial.Etag,
		AuditConfigs: []*cloudresourcemanager.AuditConfig{
			{
				Service: "allServices",
				AuditLogConfigs: []*cloudresourcemanager.AuditLogConfig{
					{LogType: "ADMIN_READ"},
				},
			},
		},
		Bindings: []*cloudresourcemanager.Binding{
			{
				Role:      role,
				Members:   []string{saMember},
				Condition: condSameRole,
			},
			{
				Role:    role,
				Members: []string{existingMember},
			},
			{
				Role:      "roles/viewer",
				Members:   []string{"user:alice@example.com"},
				Condition: condOtherRole,
			},
		},
	}

	seeded, err := cloud.CloudResourceManager().Projects.SetIamPolicy(project, &cloudresourcemanager.SetIamPolicyRequest{
		Policy: seedPolicy,
	}).Context(ctx).Do()
	if err != nil {
		t.Fatalf("failed to seed v3 IAM policy: %v", err)
	}

	buildTasks := func() map[string]fi.CloudupTask {
		sa := &ServiceAccount{
			Lifecycle: fi.LifecycleSync,
			Email:     new(saEmail),
		}
		binding := &ProjectIAMBinding{
			Name:                 new("serviceaccount-control-plane"),
			Lifecycle:            fi.LifecycleSync,
			Project:              new(project),
			MemberServiceAccount: sa,
			Role:                 new(role),
		}
		return map[string]fi.CloudupTask{
			"serviceAccount": sa,
			"binding":        binding,
		}
	}

	// Conditional binding on the same role and member must NOT satisfy the unconditional grant.
	checkHasChanges(t, ctx, cloud, buildTasks())
	runTasks(t, ctx, cloud, buildTasks())
	checkNoChanges(t, ctx, cloud, buildTasks())

	got, err := cloud.CloudResourceManager().Projects.GetIamPolicy(project, getProjectIAMPolicyRequest()).Context(ctx).Do()
	if err != nil {
		t.Fatalf("failed to read updated IAM policy: %v", err)
	}
	if got.Version != 3 {
		t.Errorf("policy version = %d, want 3", got.Version)
	}
	if got.Etag == "" || got.Etag == seeded.Etag {
		t.Errorf("policy etag = %q, want updated non-empty etag distinct from %q", got.Etag, seeded.Etag)
	}
	if len(got.AuditConfigs) != 1 || got.AuditConfigs[0].Service != "allServices" {
		t.Errorf("audit configs not preserved: %+v", got.AuditConfigs)
	}

	var foundCondSameRole, foundCondOtherRole, foundUncond bool
	for _, b := range got.Bindings {
		switch {
		case b.Role == role && b.Condition != nil:
			foundCondSameRole = true
			if b.Condition.Expression != condSameRole.Expression || b.Condition.Title != condSameRole.Title {
				t.Errorf("conditional binding on target role altered: %+v", b.Condition)
			}
			if !slices.Equal(b.Members, []string{saMember}) {
				t.Errorf("conditional binding members = %v, want [%s]", b.Members, saMember)
			}
		case b.Role == role && b.Condition == nil:
			foundUncond = true
			if !slices.Contains(b.Members, existingMember) || !slices.Contains(b.Members, saMember) {
				t.Errorf("unconditional binding members = %v, want both %q and %q", b.Members, existingMember, saMember)
			}
		case b.Role == "roles/viewer" && b.Condition != nil:
			foundCondOtherRole = true
			if b.Condition.Expression != condOtherRole.Expression {
				t.Errorf("other conditional binding altered: %+v", b.Condition)
			}
		}
	}
	if !foundCondSameRole {
		t.Errorf("conditional binding for target role was lost")
	}
	if !foundCondOtherRole {
		t.Errorf("conditional binding for roles/viewer was lost")
	}
	if !foundUncond {
		t.Errorf("unconditional binding for target role was not added")
	}
}

func TestProjectIAMBindingConditionalOnlyAddsSeparateUnconditionalBinding(t *testing.T) {
	ctx := context.TODO()

	project := "testproject-cond-only"
	region := "us-test1"
	role := "roles/container.serviceAgent"
	saEmail := "cp@testproject-cond-only.iam.gserviceaccount.com"
	saMember := "serviceAccount:" + saEmail

	cloud := gcemock.InstallMockGCECloud(region, project)
	initial, err := cloud.CloudResourceManager().Projects.GetIamPolicy(project, getProjectIAMPolicyRequest()).Context(ctx).Do()
	if err != nil {
		t.Fatalf("failed to get initial IAM policy: %v", err)
	}

	_, err = cloud.CloudResourceManager().Projects.SetIamPolicy(project, &cloudresourcemanager.SetIamPolicyRequest{
		Policy: &cloudresourcemanager.Policy{
			Version: 3,
			Etag:    initial.Etag,
			Bindings: []*cloudresourcemanager.Binding{
				{
					Role:    role,
					Members: []string{saMember},
					Condition: &cloudresourcemanager.Expr{
						Title:      "cond-only",
						Expression: "request.time < timestamp('2030-01-01T00:00:00Z')",
					},
				},
			},
		},
	}).Context(ctx).Do()
	if err != nil {
		t.Fatalf("failed to seed conditional-only policy: %v", err)
	}

	buildTasks := func() map[string]fi.CloudupTask {
		sa := &ServiceAccount{Lifecycle: fi.LifecycleSync, Email: new(saEmail)}
		binding := &ProjectIAMBinding{
			Name:                 new("serviceaccount-control-plane"),
			Lifecycle:            fi.LifecycleSync,
			Project:              new(project),
			MemberServiceAccount: sa,
			Role:                 new(role),
		}
		return map[string]fi.CloudupTask{
			"serviceAccount": sa,
			"binding":        binding,
		}
	}

	checkHasChanges(t, ctx, cloud, buildTasks())
	runTasks(t, ctx, cloud, buildTasks())
	checkNoChanges(t, ctx, cloud, buildTasks())

	got, err := cloud.CloudResourceManager().Projects.GetIamPolicy(project, getProjectIAMPolicyRequest()).Context(ctx).Do()
	if err != nil {
		t.Fatalf("failed to read updated policy: %v", err)
	}
	if len(got.Bindings) != 2 {
		t.Fatalf("got %d bindings, want 2 (conditional + new unconditional)", len(got.Bindings))
	}
	if got.Version != 3 {
		t.Errorf("policy version = %d, want 3", got.Version)
	}
}

func TestPatchCRMPolicyDuplicateUnconditionalBindings(t *testing.T) {
	role := "roles/container.serviceAgent"
	member := "serviceAccount:cp@testproject.iam.gserviceaccount.com"
	other := "serviceAccount:other@testproject.iam.gserviceaccount.com"

	policy := &cloudresourcemanager.Policy{
		Version: 1,
		Etag:    "etag-1",
		Bindings: []*cloudresourcemanager.Binding{
			{Role: role, Members: []string{other}},
			{Role: role, Members: []string{member}},
		},
	}

	if !hasUnconditionalBinding(policy, member, role) {
		t.Fatalf("expected hasUnconditionalBinding to find member in second unconditional binding")
	}
	if patchCRMPolicy(policy, member, role) {
		t.Fatalf("expected patchCRMPolicy to report no change when member exists in later unconditional binding")
	}
	if !slices.Equal(policy.Bindings[0].Members, []string{other}) {
		t.Errorf("first binding was unexpectedly mutated: %v", policy.Bindings[0].Members)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type customCRMGCECloud struct {
	gce.GCECloud
	crm *cloudresourcemanager.Service
}

func (c *customCRMGCECloud) CloudResourceManager() *cloudresourcemanager.Service {
	return c.crm
}

func TestProjectIAMBindingRenderGCERejectsEmptyEtag(t *testing.T) {
	ctx := context.Background()
	setCalled := false
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, ":setIamPolicy") {
			setCalled = true
		}
		return gcphttp.OKResponse(&cloudresourcemanager.Policy{
			Version: 3,
			Etag:    "",
		})
	})
	crm, err := cloudresourcemanager.NewService(ctx, option.WithHTTPClient(&http.Client{Transport: transport}))
	if err != nil {
		t.Fatalf("failed to create crm service: %v", err)
	}

	baseCloud := gcemock.InstallMockGCECloud("us-test1", "testproject-empty-etag")
	cloud := &customCRMGCECloud{GCECloud: baseCloud, crm: crm}
	target := gce.NewGCEAPITarget(cloud)

	binding := &ProjectIAMBinding{
		Name:                 new("serviceaccount-control-plane"),
		Lifecycle:            fi.LifecycleSync,
		Project:              new("testproject-empty-etag"),
		MemberServiceAccount: &ServiceAccount{Email: new("cp@testproject-empty-etag.iam.gserviceaccount.com")},
		Role:                 new("roles/container.serviceAgent"),
	}

	if err := binding.RenderGCE(target, nil, binding, binding); err == nil {
		t.Fatalf("expected RenderGCE to fail when policy etag is empty")
	}
	if setCalled {
		t.Fatalf("SetIamPolicy must not be called when policy etag is empty")
	}
}

func TestProjectIAMBindingRenderTerraform(t *testing.T) {
	cloud := gcemock.InstallMockGCECloud("us-test1", "testproject")
	target := terraform.NewTerraformTarget(cloud, "testproject", t.TempDir(), nil)

	sa := &ServiceAccount{
		Name:  new("control-plane"),
		Email: new("control-plane-cluster@testproject.iam.gserviceaccount.com"),
	}
	binding := &ProjectIAMBinding{
		Name:                 new("serviceaccount-control-plane"),
		Lifecycle:            fi.LifecycleSync,
		Project:              new("testproject"),
		MemberServiceAccount: sa,
		Role:                 new("roles/container.serviceAgent"),
	}

	if err := binding.RenderTerraform(target, nil, binding, binding); err != nil {
		t.Fatalf("RenderTerraform failed: %v", err)
	}
	if err := target.Finish(nil); err != nil {
		t.Fatalf("Finish failed: %v", err)
	}

	hcl := string(target.Files["kubernetes.tf"])
	if strings.Contains(hcl, `resource "google_project_iam_binding"`) {
		t.Errorf("kubernetes.tf must not render authoritative google_project_iam_binding:\n%s", hcl)
	}
	for _, want := range []string{
		`resource "google_project_iam_member" "serviceaccount-control-plane"`,
		`member  = format("serviceAccount:%s", google_service_account.control-plane.email)`,
		`project = "testproject"`,
		`role    = "roles/container.serviceAgent"`,
		"removed {\n  from = google_project_iam_binding.serviceaccount-control-plane\n  lifecycle {\n    destroy = false\n  }\n}",
		`required_version = ">= 1.7.0"`,
	} {
		if !strings.Contains(hcl, want) {
			t.Errorf("kubernetes.tf missing %q:\n%s", want, hcl)
		}
	}
}
