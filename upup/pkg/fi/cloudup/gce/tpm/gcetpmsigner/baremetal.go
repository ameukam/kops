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
	"fmt"
	"io"
	"os"

	"k8s.io/kops/pkg/pki"
	gcetpm "k8s.io/kops/upup/pkg/fi/cloudup/gce/tpm"
)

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
