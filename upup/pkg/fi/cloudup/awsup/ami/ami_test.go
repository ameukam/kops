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

package ami

import "testing"

func TestSSHUser(t *testing.T) {
	cases := []struct {
		name     string
		ownerID  string
		image    string
		expected string
	}{
		{name: "amazon linux 2023", ownerID: OwnerAmazonLinux2023, expected: "ec2-user"},
		{name: "redhat", ownerID: OwnerRedhat, expected: "ec2-user"},
		{name: "debian", ownerID: OwnerDebian, expected: "admin"},
		{name: "ubuntu", ownerID: OwnerUbuntu, expected: "ubuntu"},
		{name: "flatcar", ownerID: OwnerFlatcar, expected: "core"},
		{name: "rocky linux", ownerID: OwnerRockyLinux, expected: "rocky"},
		{name: "owner alias", ownerID: "debian", image: "custom", expected: "admin"},
		{name: "copied Flatcar", ownerID: "123456789012", image: "Flatcar-stable-1234-hvm", expected: "core"},
		{name: "copied Amazon Linux", ownerID: "123456789012", image: "al2027-preview-ami-2027", expected: "ec2-user"},
		{
			name:     "centos is matched on the image name",
			ownerID:  "123456789012",
			image:    "CentOS-Stream-ec2-9-20260101.0.x86_64",
			expected: "centos",
		},
		{
			name:     "an unrecognized image has no known user",
			ownerID:  "123456789012",
			image:    "my-custom-image",
			expected: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if actual := SSHUser(tc.ownerID, tc.image); actual != tc.expected {
				t.Errorf("SSHUser(owner=%q, name=%q) = %q, expected %q", tc.ownerID, tc.image, actual, tc.expected)
			}
		})
	}
}
