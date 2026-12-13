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

package model

import (
	"reflect"
	"strings"
	"testing"

	"k8s.io/kops/pkg/apis/kops"
	"k8s.io/kops/pkg/apis/nodeup"
	"k8s.io/kops/pkg/bootstrap"
	"k8s.io/kops/pkg/kopscontrollerclient"
	"k8s.io/kops/upup/pkg/fi"
	"k8s.io/kops/upup/pkg/fi/cloudup/gce/tpm/gcetpmsigner"
)

type stubAuthenticator struct{}

func (stubAuthenticator) CreateToken([]byte) (string, error) {
	return "token", nil
}

func TestBuildBootstrapClient_UsesConfigServerWhenSet(t *testing.T) {
	b := BootstrapClientBuilder{
		NodeupModelContext: &NodeupModelContext{
			BootConfig: &nodeup.BootConfig{
				ConfigServer: &nodeup.ConfigServerOptions{
					Servers:        []string{"https://10.0.1.2:3988/", "https://[fd00::2]:3988/"},
					TLSServerName:  "kops-controller.internal.example.k8s.local",
					CACertificates: "config-server-ca-pem",
				},
			},
			NodeupConfig: &nodeup.Config{
				ClusterName: "example.k8s.local",
				CAs:         map[string]string{fi.CertificateIDCA: "ca-pem"},
			},
		},
	}

	client, servers := b.buildBootstrapClient(stubAuthenticator{})
	wantServers := []string{"https://10.0.1.2:3988/", "https://[fd00::2]:3988/"}
	if !reflect.DeepEqual(servers, wantServers) {
		t.Fatalf("servers = %v, want %v", servers, wantServers)
	}
	if got, want := string(client.CAs), "config-server-ca-pem"; got != want {
		t.Fatalf("client.CAs = %q, want %q", got, want)
	}
	if got, want := client.Backoff, kopscontrollerclient.PerServerBackoff; got != want {
		t.Fatalf("client.Backoff = %+v, want %+v", got, want)
	}

	b.BootConfig.ConfigServer.CACertificates = ""
	client, _ = b.buildBootstrapClient(stubAuthenticator{})
	if got, want := string(client.CAs), "ca-pem"; got != want {
		t.Fatalf("with no config server CA, client.CAs = %q, want %q", got, want)
	}
}

func TestBuildBootstrapClient_FallsBackToDNSName(t *testing.T) {
	b := BootstrapClientBuilder{
		NodeupModelContext: &NodeupModelContext{
			NodeupConfig: &nodeup.Config{
				ClusterName: "example.k8s.local",
				CAs:         map[string]string{fi.CertificateIDCA: "ca-pem"},
			},
		},
	}

	client, servers := b.buildBootstrapClient(stubAuthenticator{})
	if len(servers) != 0 {
		t.Fatalf("servers = %v, want empty", servers)
	}
	wantURL := "https://kops-controller.internal.example.k8s.local:3988/"
	if got := client.BaseURL.String(); got != wantURL {
		t.Fatalf("client.BaseURL = %q, want %q", got, wantURL)
	}
}

func TestNewGCEBootstrapAuthenticator(t *testing.T) {
	orig := newGCEAuthenticatorFn
	t.Cleanup(func() { newGCEAuthenticatorFn = orig })

	t.Run("default nil bare-metal config uses TPM path", func(t *testing.T) {
		var gotOpts *gcetpmsigner.BareMetalAuthenticatorOptions
		newGCEAuthenticatorFn = func(opts *gcetpmsigner.BareMetalAuthenticatorOptions) (bootstrap.Authenticator, error) {
			gotOpts = opts
			return stubAuthenticator{}, nil
		}

		_, err := NewGCEBootstrapAuthenticator(&nodeup.BootConfig{
			ClusterName:       "cluster.example.com",
			InstanceGroupRole: kops.InstanceGroupRoleNode,
		}, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotOpts != nil {
			t.Fatalf("expected nil bare-metal options for default TPM path, got %+v", gotOpts)
		}
	})

	t.Run("explicit opt-in on pure Node BootConfig forwards cluster and key path", func(t *testing.T) {
		var gotOpts *gcetpmsigner.BareMetalAuthenticatorOptions
		newGCEAuthenticatorFn = func(opts *gcetpmsigner.BareMetalAuthenticatorOptions) (bootstrap.Authenticator, error) {
			gotOpts = opts
			return stubAuthenticator{}, nil
		}

		_, err := NewGCEBootstrapAuthenticator(&nodeup.BootConfig{
			InstanceGroupRole: kops.InstanceGroupRoleNode,
			GCEBareMetalBootstrap: &nodeup.GCEBareMetalBootstrapConfig{
				Enabled:        true,
				PrivateKeyPath: "/etc/kubernetes/kops/pki/machine/private.pem",
			},
		}, "fallback.example.com")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotOpts == nil || !gotOpts.Enabled || gotOpts.ClusterName != "fallback.example.com" || gotOpts.PrivateKeyPath != "/etc/kubernetes/kops/pki/machine/private.pem" {
			t.Fatalf("unexpected options forwarded: %+v", gotOpts)
		}
	})

	for _, role := range []kops.InstanceGroupRole{
		kops.InstanceGroupRoleControlPlane,
		kops.InstanceGroupRoleAPIServer,
		kops.InstanceGroupRoleBastion,
		kops.InstanceGroupRole("Node,ControlPlane"),
	} {
		t.Run("rejects bare-metal opt-in for non-pure-Node role "+string(role), func(t *testing.T) {
			newGCEAuthenticatorFn = func(opts *gcetpmsigner.BareMetalAuthenticatorOptions) (bootstrap.Authenticator, error) {
				t.Fatal("must not call GCE authenticator when BootConfig role is not pure Node")
				return nil, nil
			}
			_, err := NewGCEBootstrapAuthenticator(&nodeup.BootConfig{
				ClusterName:       "cluster.example.com",
				InstanceGroupRole: role,
				GCEBareMetalBootstrap: &nodeup.GCEBareMetalBootstrapConfig{
					Enabled: true,
				},
			}, "")
			if err == nil || !strings.Contains(err.Error(), "only supported for pure Node") {
				t.Fatalf("expected non-Node role error, got %v", err)
			}
		})
	}
}
