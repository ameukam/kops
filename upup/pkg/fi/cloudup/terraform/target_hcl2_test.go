/*
Copyright 2020 The Kubernetes Authors.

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

package terraform

import (
	"bytes"
	"strings"
	"testing"

	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/pkg/diff"
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/upup/pkg/fi/cloudup/terraformWriter"
)

func TestWriteLocalsOutputs(t *testing.T) {
	cases := []struct {
		name     string
		values   map[string]terraformWriter.OutputValue
		expected string
	}{
		{
			name:     "empty map",
			expected: "",
		},
		{
			name: "single output",
			values: map[string]terraformWriter.OutputValue{
				"key1": {
					Value: terraformWriter.LiteralFromStringValue("value1"),
				},
			},
			expected: `
locals {
  key1 = "value1"
}

output "key1" {
  value = "value1"
}`,
		},
		{
			name: "list output",
			values: map[string]terraformWriter.OutputValue{
				"key1": {
					ValueArray: []*terraformWriter.Literal{
						terraformWriter.LiteralFromStringValue("value1"),
						terraformWriter.LiteralFromStringValue("value2"),
					},
				},
			},
			expected: `
locals {
  key1 = ["value1", "value2"]
}

output "key1" {
  value = ["value1", "value2"]
}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buf := &bytes.Buffer{}
			writeLocalsOutputs(buf, tc.values)
			actual := strings.TrimSpace(buf.String())
			expected := strings.TrimSpace(tc.expected)
			if actual != expected {
				diffString := diff.FormatDiff(expected, string(actual))
				t.Logf("diff:\n%s\n", diffString)
				t.Errorf("expected: '%s', got: '%s'\n", expected, actual)
			}
		})
	}
}

type stubGCECloud struct {
	fi.Cloud
}

func (stubGCECloud) ProviderID() kops.CloudProviderID { return kops.CloudProviderGCE }
func (stubGCECloud) Region() string                   { return "us-central1" }

func TestWriteRemovedAndRequiredVersion(t *testing.T) {
	t.Run("without removed blocks keeps required_version 0.15.0", func(t *testing.T) {
		target := NewTerraformTarget(stubGCECloud{}, "testproject", t.TempDir(), nil)
		if err := target.Finish(nil); err != nil {
			t.Fatalf("Finish failed: %v", err)
		}
		hcl := string(target.Files["kubernetes.tf"])
		if !strings.Contains(hcl, `required_version = ">= 0.15.0"`) {
			t.Errorf("expected required_version >= 0.15.0:\n%s", hcl)
		}
		if strings.Contains(hcl, "removed {") {
			t.Errorf("unexpected removed block:\n%s", hcl)
		}
	})

	t.Run("with removed blocks emits sorted deduplicated removed blocks and required_version 1.7.0", func(t *testing.T) {
		target := NewTerraformTarget(stubGCECloud{}, "testproject", t.TempDir(), nil)
		if err := target.RenderRemovedResource("google_project_iam_binding", "serviceaccount.control-plane"); err != nil {
			t.Fatalf("RenderRemovedResource failed: %v", err)
		}
		// Duplicate entry should be deduplicated.
		if err := target.RenderRemovedResource("google_project_iam_binding", "serviceaccount.control-plane"); err != nil {
			t.Fatalf("RenderRemovedResource duplicate failed: %v", err)
		}
		if err := target.Finish(nil); err != nil {
			t.Fatalf("Finish failed: %v", err)
		}

		hcl := string(target.Files["kubernetes.tf"])
		wantBlock := "removed {\n  from = google_project_iam_binding.serviceaccount-control-plane\n  lifecycle {\n    destroy = false\n  }\n}"
		if strings.Count(hcl, wantBlock) != 1 {
			t.Errorf("expected exactly one removed block %q, got:\n%s", wantBlock, hcl)
		}
		if !strings.Contains(hcl, `required_version = ">= 1.7.0"`) {
			t.Errorf("expected required_version >= 1.7.0:\n%s", hcl)
		}
	})
}
