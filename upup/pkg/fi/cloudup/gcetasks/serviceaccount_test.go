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
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	gcemock "k8s.io/kops/cloudmock/gce"
	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/pkg/assets"
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/upup/pkg/fi/cloudup/gce"
	"k8s.io/kops/upup/pkg/fi/cloudup/terraform"
	"k8s.io/kops/util/pkg/vfs"
)

func TestServiceAccount(t *testing.T) {
	ctx := context.TODO()

	project := "testproject"
	region := "us-test1"

	cloud := gcemock.InstallMockGCECloud(region, project)

	// We define a function so we can rebuild the tasks, because we modify in-place when running
	buildTasks := func() map[string]fi.CloudupTask {
		serviceAccount := &ServiceAccount{
			Name:      new("test"),
			Lifecycle: fi.LifecycleSync,

			Email:       new("test@testproject.iam.gserviceaccount.com"),
			Description: new("description of ServiceAccount"),
			DisplayName: new("display name of ServiceAccount"),
		}

		return map[string]fi.CloudupTask{
			*serviceAccount.Name: serviceAccount,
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

func TestServiceAccountExternalIAMHandoff(t *testing.T) {
	project := "testproject"
	target := terraform.NewTerraformTarget(gcemock.InstallMockGCECloud("us-central1", project), project, t.TempDir(), nil)
	sa := &ServiceAccount{
		Name:               new("control-plane"),
		Email:              new("control-plane@testproject.iam.gserviceaccount.com"),
		ExternalProjectIAM: new(true),
	}
	if err := sa.RenderTerraform(target, nil, sa, sa); err != nil {
		t.Fatal(err)
	}
	if err := target.Finish(nil); err != nil {
		t.Fatal(err)
	}
	hcl := string(target.Files["kubernetes.tf"])
	for _, resource := range []string{"google_project_iam_binding", "google_project_iam_member"} {
		if !strings.Contains(hcl, "from = "+resource+".serviceaccount-control-plane") || strings.Contains(hcl, `resource "`+resource+`"`) {
			t.Fatalf("expected handoff of %s without managing the grant:\n%s", resource, hcl)
		}
	}
	if strings.Count(hcl, "destroy = false") != 2 || !strings.Contains(hcl, `resource "google_service_account"`) {
		t.Fatalf("expected non-destructive handoff retaining the service account:\n%s", hcl)
	}
}

func TestServiceAccountShared(t *testing.T) {
	ctx := context.TODO()

	project := "testproject-shared-sa"
	region := "us-test1"
	email := "external-cp@testproject-shared-sa.iam.gserviceaccount.com"

	cloud := gcemock.InstallMockGCECloud(region, project)

	// Missing external service account must fail direct apply rather than silently creating it.
	missingSA := &ServiceAccount{
		Name:      new("shared"),
		Lifecycle: fi.LifecycleSync,
		Email:     new(email),
		Shared:    new(true),
	}
	if err := missingSA.RenderGCE(gce.NewGCEAPITarget(cloud), nil, missingSA, missingSA); err == nil {
		t.Fatalf("expected error for missing shared service account")
	}

	// Pre-create the external service account.
	seedSA := &ServiceAccount{
		Name:        new("external"),
		Lifecycle:   fi.LifecycleSync,
		Email:       new(email),
		Description: new("externally managed description"),
		DisplayName: new("externally managed name"),
	}
	runTasks(t, ctx, cloud, map[string]fi.CloudupTask{"seed": seedSA})

	// Shared task must not mutate the external account's metadata even if fields differ.
	sharedSA := &ServiceAccount{
		Name:        new("shared"),
		Lifecycle:   fi.LifecycleSync,
		Email:       new(email),
		Description: new("different description"),
		Shared:      new(true),
	}
	runTasks(t, ctx, cloud, map[string]fi.CloudupTask{"shared": sharedSA})

	got, err := cloud.IAM().ServiceAccounts().Get(ctx, "projects/"+project+"/serviceAccounts/"+email)
	if err != nil {
		t.Fatalf("failed to fetch service account: %v", err)
	}
	if got.Description != "externally managed description" {
		t.Errorf("shared service account description mutated to %q, want %q", got.Description, "externally managed description")
	}

	// TerraformLink_Member for shared accounts must include the serviceAccount: prefix once.
	if gotMember := sharedSA.TerraformLink_Member().String; gotMember != `"serviceAccount:`+email+`"` {
		t.Errorf("TerraformLink_Member() = %q, want %q", gotMember, `"serviceAccount:`+email+`"`)
	}
	prefixed := &ServiceAccount{Email: new("serviceAccount:" + email), Shared: new(true)}
	if gotMember := prefixed.TerraformLink_Member().String; gotMember != `"serviceAccount:`+email+`"` {
		t.Errorf("TerraformLink_Member() with prefix = %q, want %q", gotMember, `"serviceAccount:`+email+`"`)
	}
}

// TODO: Dedup with awstasks
var testRunTasksOptions = fi.RunTasksOptions{
	MaxTaskDuration:         2 * time.Second,
	WaitAfterAllTasksFailed: 500 * time.Millisecond,
}

// TODO: Dedup with awstasks
func checkNoChanges(t *testing.T, ctx context.Context, cloud fi.Cloud, allTasks map[string]fi.CloudupTask) {
	target := doDryRun(t, ctx, cloud, allTasks)

	if target.HasChanges() {
		var b bytes.Buffer
		if err := target.PrintReport(allTasks, &b); err != nil {
			t.Fatalf("error building report: %v", err)
		}
		t.Fatalf("Target had changes after executing: %v", b.String())
	}
}

func checkHasChanges(t *testing.T, ctx context.Context, cloud fi.Cloud, allTasks map[string]fi.CloudupTask) {
	target := doDryRun(t, ctx, cloud, allTasks)

	if !target.HasChanges() {
		t.Fatalf("expected dry-run to have changes")
	}
}

func runTasks(t *testing.T, ctx context.Context, cloud gce.GCECloud, allTasks map[string]fi.CloudupTask) {
	target := gce.NewGCEAPITarget(cloud)

	context, err := fi.NewCloudupContext(ctx, fi.DeletionProcessingModeDeleteIncludingDeferred, target, nil, cloud, nil, nil, nil, allTasks)
	if err != nil {
		t.Fatalf("error building context: %v", err)
	}

	if err := context.RunTasks(testRunTasksOptions); err != nil {
		t.Fatalf("unexpected error during Run: %v", err)
	}
}

func doDryRun(t *testing.T, ctx context.Context, cloud fi.Cloud, allTasks map[string]fi.CloudupTask) *fi.CloudupDryRunTarget {

	cluster := &kops.Cluster{
		Spec: kops.ClusterSpec{
			KubernetesVersion: "v1.23.0",
		},
	}
	assetBuilder := assets.NewAssetBuilder(vfs.Context, cluster.Spec.Assets, false)
	checkExisting := true
	target := fi.NewCloudupDryRunTarget(assetBuilder, checkExisting, os.Stderr)
	context, err := fi.NewCloudupContext(ctx, fi.DeletionProcessingModeDeleteIncludingDeferred, target, nil, cloud, nil, nil, nil, allTasks)
	if err != nil {
		t.Fatalf("error building context: %v", err)
	}

	if err := context.RunTasks(testRunTasksOptions); err != nil {
		t.Fatalf("unexpected error during Run: %v", err)
	}

	return target
}
