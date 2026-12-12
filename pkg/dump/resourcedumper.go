/*
Copyright 2023 The Kubernetes Authors.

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

package dump

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/yaml"
)

const (
	resourceDumpConcurrency = 20
	maxRateLimitRetries     = 2
	maxRetryAfterDelay      = 5 * time.Second
	baseRetryAfterDelay     = 100 * time.Millisecond
	maxDrainBodyBytes       = 4 << 10
)

type dumpResource struct {
	gvr        schema.GroupVersionResource
	namespaced bool
}

// resourceTransport applies a single bounded retry budget for HTTP 429
// responses across discovery, list, and log requests. By default client-go
// retries 429 ten times when Retry-After is present and zero times when absent.
type resourceTransport struct {
	base http.RoundTripper
}

func (t resourceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return t.base.RoundTrip(req)
	}

	for attempt := 0; ; attempt++ {
		resp, err := t.base.RoundTrip(req)
		if err != nil || resp.StatusCode != http.StatusTooManyRequests {
			return resp, err
		}

		after := resp.Header.Get("Retry-After")
		// Remove Retry-After so client-go does not start its own retry loop.
		resp.Header.Del("Retry-After")
		if attempt >= maxRateLimitRetries {
			return resp, nil
		}

		delay, ok := parseRetryDelay(after, attempt)
		if !ok {
			return resp, nil
		}

		// Preserve the 429 instead of turning a wait that cannot finish
		// into a request timeout, which could trigger namespace recovery.
		if deadline, ok := req.Context().Deadline(); ok && time.Until(deadline) <= delay {
			return resp, nil
		}

		// Drain small error bodies so HTTP/1.1 keep-alive connections are reused.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainBodyBytes))
		_ = resp.Body.Close()

		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-req.Context().Done():
				timer.Stop()
				return nil, req.Context().Err()
			case <-timer.C:
			}
		} else if err := req.Context().Err(); err != nil {
			return nil, err
		}
	}
}

// parseRetryDelay determines the backoff duration for a 429 response. It
// returns ok == false when the server requests a delay longer than
// maxRetryAfterDelay so callers fail promptly instead of retrying early.
func parseRetryDelay(retryAfter string, attempt int) (time.Duration, bool) {
	if retryAfter != "" {
		if seconds, err := strconv.ParseUint(retryAfter, 10, 64); err == nil {
			if seconds > uint64(maxRetryAfterDelay/time.Second) {
				return 0, false
			}
			return time.Duration(seconds) * time.Second, true
		}
		if until, err := http.ParseTime(retryAfter); err == nil {
			delay := time.Until(until)
			if delay > maxRetryAfterDelay {
				return 0, false
			}
			if delay < 0 {
				delay = 0
			}
			return delay, true
		}
	}

	delay := baseRetryAfterDelay << attempt
	// Add jitter in [0, delay/2] to spread retries across concurrent workers.
	jitter := time.Duration(rand.Int64N(int64(delay/2) + 1))
	return delay + jitter, true
}

func (k *KubernetesDumper) dumpResources(ctx context.Context) error {
	discoveryClient, err := discovery.NewDiscoveryClientForConfigAndClient(k.config, k.listHTTPClient)
	if err != nil {
		return fmt.Errorf("creating discovery client: %w", err)
	}
	resources, discoveryErr := discoverDumpResources(ctx, discoveryClient)

	dumpErr := parallel(ctx, resourceDumpConcurrency, maps.Values(resources), func(r dumpResource) error {
		return k.dumpSingleResource(ctx, r)
	})
	return errors.Join(discoveryErr, dumpErr)
}

// listNamespaces writes the namespace artifact once and retains only the names
// needed by resource and pod-log recovery.
func (k *KubernetesDumper) listNamespaces(ctx context.Context) ([]string, error) {
	list, err := k.dynamicClient.Resource(v1.SchemeGroupVersion.WithResource("namespaces")).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing namespaces: %w", err)
	}
	names := make([]string, 0, len(list.Items))
	var errs []error
	for i := range list.Items {
		name := list.Items[i].GetName()
		if !safeComponent(name) {
			errs = append(errs, fmt.Errorf("invalid namespace %q", name))
			continue
		}
		names = append(names, name)
	}
	errs = append(errs, k.writeResourceList(ctx, "namespaces", false, list))
	return names, errors.Join(errs...)
}

func requestTimedOut(err error) bool {
	var timeout net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout())
}

// Only retry a typed snapshot dynamically for non-API errors such as a
// decoding failure. A request timeout needs a smaller list, not the same GET.
func retryDynamic(ctx context.Context, err error) bool {
	var status apierrors.APIStatus
	return ctx.Err() == nil && !errors.As(err, &status) && !errors.Is(err, context.Canceled) && !requestTimedOut(err)
}

// recoverNamespaces isolates RBAC, conversion and list-size failures. Stay
// within the current worker rather than starting a worker pool per resource.
func (k *KubernetesDumper) recoverNamespaces(ctx context.Context, name string, err error, visit func(string) error) error {
	listErr := fmt.Errorf("listing %s: %w", name, err)
	if ctx.Err() != nil || apierrors.IsTooManyRequests(err) ||
		!(apierrors.IsForbidden(err) || apierrors.IsInternalError(err) ||
			apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err) || requestTimedOut(err)) {
		return listErr
	}

	names, nsErr := k.namespaces(ctx)
	if len(names) == 0 {
		return errors.Join(listErr, nsErr)
	}
	var errs []error
	if nsErr != nil {
		errs = append(errs, nsErr)
	}
	for _, ns := range names {
		if ctx.Err() != nil {
			break
		}
		if err := visit(ns); err != nil {
			errs = append(errs, fmt.Errorf("listing %s in %s: %w", name, ns, err))
		}
	}
	return errors.Join(errs...)
}

// Keep the lists separate so recovery does not copy every Pod or discard
// namespace-specific list metadata. Only failed typed decodes need a second
// request for unstructured resource output.
type podSnapshot struct {
	lists   []*v1.PodList
	dynamic []string
}

func (k *KubernetesDumper) listPods(ctx context.Context) (podSnapshot, error) {
	var snapshot podSnapshot
	list := func(ns string) error {
		pods, err := k.listClient.Pods(ns).List(ctx, metav1.ListOptions{})
		if err == nil {
			snapshot.lists = append(snapshot.lists, pods)
		} else if retryDynamic(ctx, err) {
			snapshot.dynamic = append(snapshot.dynamic, ns)
		}
		return err
	}
	err := list(v1.NamespaceAll)
	if err != nil {
		err = k.recoverNamespaces(ctx, "pods", err, list)
	}
	return snapshot, err
}

func (k *KubernetesDumper) dumpSingleResource(ctx context.Context, r dumpResource) error {
	switch r.gvr {
	case v1.SchemeGroupVersion.WithResource("namespaces"):
		_, err := k.namespaces(ctx)
		return err
	case v1.SchemeGroupVersion.WithResource("nodes"):
		nodes, err := k.nodes()
		if err == nil {
			return k.writeNodes(nodes)
		}
		if !retryDynamic(ctx, err) {
			return fmt.Errorf("listing nodes: %w", err)
		}
	case v1.SchemeGroupVersion.WithResource("pods"):
		snapshot, err := k.pods(ctx)
		errs := []error{err}
		for _, pods := range snapshot.lists {
			if ctx.Err() != nil {
				break
			}
			if err := k.writePods(ctx, pods); err != nil {
				errs = append(errs, err)
			}
		}
		for _, ns := range snapshot.dynamic {
			if ctx.Err() != nil {
				break
			}
			if err := k.dumpDynamicResource(ctx, r, ns); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	return k.dumpDynamicResource(ctx, r, v1.NamespaceAll)
}

func (k *KubernetesDumper) dumpDynamicResource(ctx context.Context, r dumpResource, namespace string) error {
	name := r.gvr.GroupResource().String()
	lister := k.dynamicClient.Resource(r.gvr)
	dumpNamespace := func(ns string) error {
		list, err := lister.Namespace(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return err
		}
		return k.writeResourceList(ctx, name, true, list)
	}
	if namespace != v1.NamespaceAll {
		if err := dumpNamespace(namespace); err != nil {
			return fmt.Errorf("listing %s in %s: %w", name, namespace, err)
		}
		return nil
	}
	list, err := lister.List(ctx, metav1.ListOptions{})
	if err == nil {
		return k.writeResourceList(ctx, name, r.namespaced, list)
	}
	if !r.namespaced {
		return fmt.Errorf("listing %s: %w", name, err)
	}
	return k.recoverNamespaces(ctx, name, err, dumpNamespace)
}

// discoverDumpResources discovers all listable resources across preferred and
// non-preferred API versions without duplicates. It uses aggregated discovery
// when available and bounds per-version fan-out on older clusters.
func discoverDumpResources(ctx context.Context, d *discovery.DiscoveryClient) (map[schema.GroupResource]dumpResource, error) {
	groups, aggregated, stale, err := d.GroupsAndMaybeResourcesWithContext(ctx)
	var errs []error
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		errs = append(errs, fmt.Errorf("discovering API groups: %w", err))
	}

	// Preserve partial groups when /apis fails, and ensure core v1 is attempted.
	if groups == nil {
		groups = &metav1.APIGroupList{}
	}
	hasCoreV1 := false
	for _, g := range groups.Groups {
		if g.Name == "" {
			hasCoreV1 = true
			break
		}
	}
	if !hasCoreV1 {
		groups.Groups = append(groups.Groups, metav1.APIGroup{
			Versions:         []metav1.GroupVersionForDiscovery{{Version: "v1"}},
			PreferredVersion: metav1.GroupVersionForDiscovery{Version: "v1"},
		})
	}

	if len(stale) != 0 {
		errs = append(errs, &discovery.ErrGroupDiscoveryFailed{Groups: stale})
	}

	type versionEntry struct {
		gv        schema.GroupVersion
		preferred bool
		list      *metav1.APIResourceList
	}

	var versions []versionEntry
	for _, group := range groups.Groups {
		for _, v := range group.Versions {
			gv := schema.GroupVersion{Group: group.Name, Version: v.Version}
			if (gv.Group != "" && !safeComponent(gv.Group)) || !safeComponent(gv.Version) {
				errs = append(errs, fmt.Errorf("invalid API group version %q", gv))
				continue
			}
			versions = append(versions, versionEntry{
				gv:        gv,
				preferred: v.Version == group.PreferredVersion.Version,
				list:      aggregated[gv],
			})
		}
	}

	if aggregated == nil {
		discErr := parallel(ctx, resourceDumpConcurrency, pointers(versions), func(v *versionEntry) error {
			list, err := d.ServerResourcesForGroupVersionWithContext(ctx, v.gv.String())
			if err != nil {
				return fmt.Errorf("discovering %s: %w", v.gv, err)
			}
			v.list = list
			return nil
		})
		errs = append(errs, discErr)
	}

	// Select versions in deterministic server order after discovery completes
	// so worker scheduling never influences which non-preferred version wins.
	resources := make(map[schema.GroupResource]dumpResource)
	for _, v := range versions {
		if v.list == nil {
			continue
		}
		for _, r := range v.list.APIResources {
			switch r.Name {
			case "componentstatuses", "podtemplates", "replicationcontrollers", "controllerrevisions":
				continue
			}
			if strings.Contains(r.Name, "/") || !slices.Contains(r.Verbs, "list") {
				continue
			}
			if !safeComponent(r.Name) {
				errs = append(errs, fmt.Errorf("invalid resource name %q", r.Name))
				continue
			}
			gvr := v.gv.WithResource(r.Name)
			if _, exists := resources[gvr.GroupResource()]; !exists || v.preferred {
				resources[gvr.GroupResource()] = dumpResource{
					gvr:        gvr,
					namespaced: r.Namespaced,
				}
			}
		}
	}
	return resources, errors.Join(errs...)
}

// writeNodes encodes the shared Node snapshot without mutating the original
// slice elements.
func (k *KubernetesDumper) writeNodes(nodes *v1.NodeList) error {
	list := *nodes
	list.TypeMeta = metav1.TypeMeta{APIVersion: "v1", Kind: "NodeList"}
	list.Items = slices.Clone(nodes.Items)
	for i := range list.Items {
		list.Items[i].TypeMeta = metav1.TypeMeta{APIVersion: "v1", Kind: "Node"}
		list.Items[i].ManagedFields = nil
	}
	return k.writeResource("", "nodes", len(list.Items), &list)
}

// writePods splits the shared Pod snapshot into per-namespace artifacts without
// mutating the original slice elements.
func (k *KubernetesDumper) writePods(ctx context.Context, pods *v1.PodList) error {
	byNamespace := make(map[string][]int)
	for i := range pods.Items {
		ns := pods.Items[i].Namespace
		byNamespace[ns] = append(byNamespace[ns], i)
	}
	var errs []error
	for ns, indices := range byNamespace {
		if ctx.Err() != nil {
			break
		}
		if !safeComponent(ns) {
			errs = append(errs, fmt.Errorf("invalid pod namespace %q", ns))
			continue
		}
		list := *pods
		list.TypeMeta = metav1.TypeMeta{APIVersion: "v1", Kind: "PodList"}
		list.Items = make([]v1.Pod, len(indices))
		for i, idx := range indices {
			list.Items[i] = pods.Items[idx]
			list.Items[i].TypeMeta = metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"}
			list.Items[i].ManagedFields = nil
		}
		if err := k.writeResource(ns, "pods", len(indices), &list); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (k *KubernetesDumper) writeResourceList(ctx context.Context, name string, namespaced bool, list *unstructured.UnstructuredList) error {
	if len(list.Items) == 0 {
		return nil
	}

	byNamespace := make(map[string][]map[string]any)
	for i := range list.Items {
		item := &list.Items[i]
		var ns string
		if namespaced {
			ns = item.GetNamespace()
		}
		sanitizeUnstructuredObject(name, item)
		byNamespace[ns] = append(byNamespace[ns], item.Object)
	}

	var errs []error
	for ns, items := range byNamespace {
		if ctx.Err() != nil {
			break
		}
		if namespaced && !safeComponent(ns) {
			errs = append(errs, fmt.Errorf("invalid namespace %q for %s", ns, name))
			continue
		}
		list.Object["items"] = items
		if err := k.writeResource(ns, name, len(items), list.Object); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// sanitizeUnstructuredObject strips managedFields and redacts sensitive Secret
// fields and annotations in place while preserving keys for troubleshooting.
func sanitizeUnstructuredObject(resourceName string, item *unstructured.Unstructured) {
	metadata, _ := item.Object["metadata"].(map[string]any)
	delete(metadata, "managedFields")

	if resourceName != "secrets" && item.GetKind() != "Secret" {
		return
	}

	// Fail closed on Secret annotations (including last-applied-configuration),
	// preserving only known non-sensitive Kubernetes service account metadata.
	if annotations, ok := metadata["annotations"].(map[string]any); ok {
		for key := range annotations {
			switch key {
			case "kubernetes.io/service-account.name", "kubernetes.io/service-account.uid":
			default:
				annotations[key] = "REDACTED"
			}
		}
	}

	for _, field := range []string{"data", "stringData"} {
		data, ok := item.Object[field].(map[string]any)
		if !ok {
			delete(item.Object, field)
			continue
		}
		for key := range data {
			data[key] = "REDACTED"
		}
	}
}

func (k *KubernetesDumper) writeResource(ns, name string, count int, list any) error {
	if count == 0 {
		return nil
	}
	rel := path.Join("cluster-info", ns, name+"."+k.output)
	err := k.artifacts.writeFile(rel, func(w io.Writer) error {
		return encodeResourceList(w, k.output, list)
	})
	if err != nil {
		return fmt.Errorf("writing %s: %w", rel, err)
	}
	k.artifacts.addResources(ns, name, count)
	return nil
}

func encodeResourceList(w io.Writer, format string, list any) error {
	if format == "json" {
		return json.NewEncoder(w).Encode(list)
	}
	data, err := yaml.Marshal(list)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}
