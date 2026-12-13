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
	"slices"
	"testing"

	"google.golang.org/api/cloudresourcemanager/v1"
	gcemock "k8s.io/kops/cloudmock/gce"
	"k8s.io/kops/upup/pkg/fi"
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
