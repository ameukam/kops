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

package mockcloudresourcemanager

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"

	"google.golang.org/api/cloudresourcemanager/v1"
	"k8s.io/kops/cloudmock/gce/gcphttp"
)

type projects struct {
	mutex sync.Mutex

	projectBindings map[string]*cloudresourcemanager.Policy
}

func (s *projects) Init() {
	s.projectBindings = make(map[string]*cloudresourcemanager.Policy)
}

func (s *projects) getIAMPolicy(projectID string, request *http.Request) (*http.Response, error) {
	req := &cloudresourcemanager.GetIamPolicyRequest{}
	if request != nil && request.Body != nil {
		b, err := io.ReadAll(request.Body)
		if err != nil {
			return gcphttp.ErrorBadRequest("failed to read request body")
		}
		if len(b) > 0 {
			if err := json.Unmarshal(b, req); err != nil {
				return gcphttp.ErrorBadRequest("invalid getIamPolicy request")
			}
		}
	}

	s.mutex.Lock()
	defer s.mutex.Unlock()

	stored := s.projectBindings[projectID]
	if stored == nil {
		stored = &cloudresourcemanager.Policy{
			Etag: nextEtag(""),
		}
	}

	policy, err := clonePolicy(stored)
	if err != nil {
		return gcphttp.ErrorBadRequest("failed to clone policy")
	}

	requestedVersion := int64(1)
	if req.Options != nil && req.Options.RequestedPolicyVersion > 0 {
		requestedVersion = req.Options.RequestedPolicyVersion
	}

	if policyHasConditions(policy) {
		if requestedVersion < 3 {
			// Match GCP CRM v1 behavior when requesting a conditional policy without version 3.
			policy.Version = 1
			for _, binding := range policy.Bindings {
				if binding.Condition != nil {
					binding.Role = binding.Role + "_withcond_mock"
					binding.Condition = nil
				}
			}
		} else if policy.Version < 3 {
			policy.Version = 3
		}
	}

	return gcphttp.OKResponse(policy)
}

func clonePolicy(p *cloudresourcemanager.Policy) (*cloudresourcemanager.Policy, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	var out cloudresourcemanager.Policy
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func policyHasConditions(p *cloudresourcemanager.Policy) bool {
	for _, b := range p.Bindings {
		if b.Condition != nil {
			return true
		}
	}
	return false
}

func nextEtag(etag string) string {
	hash := sha256.Sum256([]byte(etag))
	nextEtag := hex.EncodeToString(hash[:])
	return nextEtag
}

func (s *projects) setIAMPolicy(projectID string, request *http.Request) (*http.Response, error) {
	b, err := io.ReadAll(request.Body)
	if err != nil {
		return gcphttp.ErrorBadRequest("")
	}

	req := &cloudresourcemanager.SetIamPolicyRequest{}
	if err := json.Unmarshal(b, &req); err != nil {
		return gcphttp.ErrorBadRequest("")
	}

	s.mutex.Lock()
	defer s.mutex.Unlock()

	oldBindings := s.projectBindings[projectID]
	if oldBindings == nil {
		oldBindings = &cloudresourcemanager.Policy{
			Etag: nextEtag(""),
		}
	}

	if req.Policy == nil {
		return gcphttp.ErrorBadRequest("policy is required")
	}

	newBindings := req.Policy

	if oldBindings.Etag != newBindings.Etag {
		// TODO: What is the actual error?
		return gcphttp.ErrorNotFound("etag")
	}

	for _, b := range newBindings.Bindings {
		if strings.Contains(b.Role, "_withcond_") {
			return gcphttp.ErrorBadRequest("conditional role binding requires requestedPolicyVersion 3")
		}
	}

	if (policyHasConditions(oldBindings) || policyHasConditions(newBindings)) && newBindings.Version < 3 {
		return gcphttp.ErrorBadRequest("policy with conditional bindings must specify version 3")
	}

	if req.UpdateMask == "" && newBindings.AuditConfigs == nil {
		newBindings.AuditConfigs = oldBindings.AuditConfigs
	}

	newBindings.Etag = nextEtag(oldBindings.Etag)
	s.projectBindings[projectID] = newBindings

	return gcphttp.OKResponse(newBindings)
}
