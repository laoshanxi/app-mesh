// tenancy.go
package appmesh

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

func namespacePath(namespace string, segments ...string) string {
	apiPath := "/appmesh/namespaces/" + url.PathEscape(namespace)
	for _, segment := range segments {
		apiPath += "/" + url.PathEscape(segment)
	}
	return apiPath
}

func (r *AppMeshClient) getJSONMap(op, apiPath string, params url.Values) (map[string]interface{}, error) {
	code, raw, _, err := r.get(apiPath, params, nil)
	if err != nil {
		return nil, fmt.Errorf("%s request failed: %w", op, err)
	}
	if code != http.StatusOK {
		return nil, newAPIError(op, code, string(raw))
	}
	result := map[string]interface{}{}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("failed to unmarshal %s response: %w", op, err)
	}
	return result, nil
}

func (r *AppMeshClient) getJSONList(op, apiPath string) ([]map[string]interface{}, error) {
	code, raw, _, err := r.get(apiPath, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("%s request failed: %w", op, err)
	}
	if code != http.StatusOK {
		return nil, newAPIError(op, code, string(raw))
	}
	items := []map[string]interface{}{}
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("failed to unmarshal %s response: %w", op, err)
	}
	return items, nil
}

func (r *AppMeshClient) putJSONMap(op, apiPath string, payload map[string]interface{}) (map[string]interface{}, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal %s request: %w", op, err)
	}
	code, raw, err := r.put(apiPath, nil, nil, body)
	if err != nil {
		return nil, fmt.Errorf("%s request failed: %w", op, err)
	}
	if code != http.StatusOK && code != http.StatusCreated {
		return nil, newAPIError(op, code, string(raw))
	}
	result := map[string]interface{}{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &result); err != nil {
			return nil, fmt.Errorf("failed to unmarshal %s response: %w", op, err)
		}
	}
	return result, nil
}

func (r *AppMeshClient) postJSONMap(op, apiPath string, payload map[string]interface{}) (map[string]interface{}, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal %s request: %w", op, err)
	}
	code, raw, _, err := r.post(apiPath, nil, nil, body)
	if err != nil {
		return nil, fmt.Errorf("%s request failed: %w", op, err)
	}
	if code != http.StatusOK && code != http.StatusCreated {
		return nil, newAPIError(op, code, string(raw))
	}
	result := map[string]interface{}{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &result); err != nil {
			return nil, fmt.Errorf("failed to unmarshal %s response: %w", op, err)
		}
	}
	return result, nil
}

func (r *AppMeshClient) deleteResource(op, apiPath string, params url.Values) (bool, error) {
	code, raw, err := r.delete(apiPath, params)
	if err != nil {
		return false, fmt.Errorf("%s request failed: %w", op, err)
	}
	switch code {
	case http.StatusOK, http.StatusNoContent:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, newAPIError(op, code, string(raw))
	}
}

// ListNamespaces returns all namespaces.
func (r *AppMeshClient) ListNamespaces() ([]map[string]interface{}, error) {
	return r.getJSONList("list namespaces", "/appmesh/namespaces")
}

// CreateNamespace creates a namespace; metadata supplies optional description/labels.
func (r *AppMeshClient) CreateNamespace(namespace string, metadata map[string]interface{}) (map[string]interface{}, error) {
	if strings.TrimSpace(namespace) == "" {
		return nil, fmt.Errorf("namespace is required")
	}
	payload := map[string]interface{}{}
	for key, value := range metadata {
		payload[key] = value
	}
	if provided, ok := payload["name"]; ok && provided != nil {
		name, isString := provided.(string)
		if !isString || name != namespace {
			return nil, fmt.Errorf("metadata.name must match namespace")
		}
	}
	payload["name"] = namespace
	return r.postJSONMap("create namespace", "/appmesh/namespaces", payload)
}

// GetNamespace returns one namespace.
func (r *AppMeshClient) GetNamespace(namespace string) (map[string]interface{}, error) {
	if strings.TrimSpace(namespace) == "" {
		return nil, fmt.Errorf("namespace is required")
	}
	return r.getJSONMap("get namespace", namespacePath(namespace), nil)
}

// DeleteNamespace deletes a namespace; force also deletes its applications and bindings.
// Returns false when the namespace does not exist.
func (r *AppMeshClient) DeleteNamespace(namespace string, force ...bool) (bool, error) {
	if strings.TrimSpace(namespace) == "" {
		return false, fmt.Errorf("namespace is required")
	}
	var params url.Values
	if len(force) > 0 && force[0] {
		params = url.Values{}
		params.Set("force", "true")
	}
	return r.deleteResource("delete namespace", namespacePath(namespace), params)
}

// ListNamespaceRoles returns roles in a namespace.
func (r *AppMeshClient) ListNamespaceRoles(namespace string) ([]map[string]interface{}, error) {
	if strings.TrimSpace(namespace) == "" {
		return nil, fmt.Errorf("namespace is required")
	}
	return r.getJSONList("list namespace roles", namespacePath(namespace, "roles"))
}

// GetNamespaceRole returns one namespace role.
func (r *AppMeshClient) GetNamespaceRole(namespace, roleName string) (map[string]interface{}, error) {
	if strings.TrimSpace(namespace) == "" || strings.TrimSpace(roleName) == "" {
		return nil, fmt.Errorf("namespace and role name are required")
	}
	return r.getJSONMap("get namespace role", namespacePath(namespace, "roles", roleName), nil)
}

// PutNamespaceRole creates or updates a namespace role.
func (r *AppMeshClient) PutNamespaceRole(namespace, roleName string,
	role map[string]interface{}) (map[string]interface{}, error) {
	if strings.TrimSpace(namespace) == "" || strings.TrimSpace(roleName) == "" {
		return nil, fmt.Errorf("namespace and role name are required")
	}
	return r.putJSONMap("put namespace role", namespacePath(namespace, "roles", roleName), role)
}

// DeleteNamespaceRole deletes a namespace role; returns false when it does not exist.
func (r *AppMeshClient) DeleteNamespaceRole(namespace, roleName string) (bool, error) {
	if strings.TrimSpace(namespace) == "" || strings.TrimSpace(roleName) == "" {
		return false, fmt.Errorf("namespace and role name are required")
	}
	return r.deleteResource("delete namespace role", namespacePath(namespace, "roles", roleName), nil)
}

// ListBindings returns bindings in a namespace.
func (r *AppMeshClient) ListNamespaceBindings(namespace string) ([]map[string]interface{}, error) {
	if strings.TrimSpace(namespace) == "" {
		return nil, fmt.Errorf("namespace is required")
	}
	return r.getJSONList("list bindings", namespacePath(namespace, "bindings"))
}

// GetBinding returns one namespace binding.
func (r *AppMeshClient) GetNamespaceBinding(namespace, bindingID string) (map[string]interface{}, error) {
	if strings.TrimSpace(namespace) == "" || strings.TrimSpace(bindingID) == "" {
		return nil, fmt.Errorf("namespace and binding ID are required")
	}
	return r.getJSONMap("get binding", namespacePath(namespace, "bindings", bindingID), nil)
}

// PutBinding creates or updates a namespace binding.
func (r *AppMeshClient) PutNamespaceBinding(namespace, bindingID string,
	binding map[string]interface{}) (map[string]interface{}, error) {
	if strings.TrimSpace(namespace) == "" || strings.TrimSpace(bindingID) == "" {
		return nil, fmt.Errorf("namespace and binding ID are required")
	}
	return r.putJSONMap("put binding", namespacePath(namespace, "bindings", bindingID), binding)
}

// DeleteBinding deletes a namespace binding; returns false when it does not exist.
func (r *AppMeshClient) DeleteNamespaceBinding(namespace, bindingID string) (bool, error) {
	if strings.TrimSpace(namespace) == "" || strings.TrimSpace(bindingID) == "" {
		return false, fmt.Errorf("namespace and binding ID are required")
	}
	return r.deleteResource("delete binding", namespacePath(namespace, "bindings", bindingID), nil)
}

// GetEffectiveBindings explains effective permissions for a subject and resource.
func (r *AppMeshClient) EffectiveNamespaceBindings(namespace, subject, resource string) (map[string]interface{}, error) {
	if strings.TrimSpace(namespace) == "" {
		return nil, fmt.Errorf("namespace is required")
	}
	queries := url.Values{}
	queries.Set("subject", subject)
	if resource != "" {
		queries.Set("resource", resource)
	}
	return r.getJSONMap("get effective bindings", namespacePath(namespace, "bindings", "effective"), queries)
}

// ListGroups returns security groups.
func (r *AppMeshClient) ListGroups() ([]map[string]interface{}, error) {
	return r.getJSONList("list groups", "/appmesh/security/groups")
}

// GetGroup returns one security group.
func (r *AppMeshClient) GetGroup(groupName string) (map[string]interface{}, error) {
	if strings.TrimSpace(groupName) == "" {
		return nil, fmt.Errorf("group name is required")
	}
	return r.getJSONMap("get group", "/appmesh/security/groups/"+url.PathEscape(groupName), nil)
}

// PutGroup creates or updates a security group (body carries members).
func (r *AppMeshClient) PutGroup(groupName string, group map[string]interface{}) (map[string]interface{}, error) {
	if strings.TrimSpace(groupName) == "" {
		return nil, fmt.Errorf("group name is required")
	}
	return r.putJSONMap("put group", "/appmesh/security/groups/"+url.PathEscape(groupName), group)
}

// DeleteGroup deletes a security group; returns false when it does not exist.
func (r *AppMeshClient) DeleteGroup(groupName string) (bool, error) {
	if strings.TrimSpace(groupName) == "" {
		return false, fmt.Errorf("group name is required")
	}
	return r.deleteResource("delete group", "/appmesh/security/groups/"+url.PathEscape(groupName), nil)
}

// GetPolicy exports the current policy document set.
func (r *AppMeshClient) ExportPolicy() (map[string]interface{}, error) {
	return r.getJSONMap("get policy", "/appmesh/security/policy", nil)
}

// ApplyPolicy applies declarative policy documents, optionally as a dry run.
func (r *AppMeshClient) ApplyPolicy(documents []interface{}, dryRun bool) (map[string]interface{}, error) {
	if documents == nil {
		documents = []interface{}{}
	}
	return r.postJSONMap("apply policy", "/appmesh/security/policy/apply", map[string]interface{}{
		"documents": documents,
		"dry_run":   dryRun,
	})
}
