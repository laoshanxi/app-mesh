package appmesh

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNamespaceHeaderOnRequests(t *testing.T) {
	client, fake := newFakeClient(http.StatusOK, `[]`)
	client.SetNamespace("team-a")
	_, err := client.ListApps()
	require.NoError(t, err)
	require.Len(t, fake.sent, 1)
	assert.Equal(t, "team-a", fake.sent[0].header[headerNamespace])

	client, fake = newFakeClient(http.StatusOK, `[]`)
	_, err = client.ListApps()
	require.NoError(t, err)
	assert.NotContains(t, fake.sent[0].header, headerNamespace)

	// Option.Namespace configures the same header at construction.
	fake = &fakeRequester{status: http.StatusOK, body: `[]`}
	configured, err := newHTTPClientWithRequester(Option{Namespace: "team-b", InsecureSkipVerify: true}, fake)
	require.NoError(t, err)
	_, err = configured.ListApps()
	require.NoError(t, err)
	assert.Equal(t, "team-b", fake.sent[0].header[headerNamespace])

	// An explicit per-request header wins.
	client, fake = newFakeClient(http.StatusOK, `[]`)
	client.SetNamespace("team-a")
	_, _, _, err = client.get("/appmesh/apps", nil, map[string]string{headerNamespace: "team-b"})
	require.NoError(t, err)
	assert.Equal(t, "team-b", fake.sent[0].header[headerNamespace])
}

func TestNamespaceMethods(t *testing.T) {
	client, fake := newFakeClient(http.StatusOK, `[{"name":"team-a"}]`)
	namespaces, err := client.ListNamespaces()
	require.NoError(t, err)
	assert.Len(t, namespaces, 1)
	assert.Equal(t, http.MethodGet, fake.sent[0].method)
	assert.Equal(t, "/appmesh/namespaces", fake.sent[0].path)

	client, fake = newFakeClient(http.StatusOK, `{"name":"team-a"}`)
	created, err := client.CreateNamespace("team-a", map[string]interface{}{"description": "Team A"})
	require.NoError(t, err)
	assert.Equal(t, "team-a", created["name"])
	assert.Equal(t, http.MethodPost, fake.sent[0].method)
	assert.Equal(t, "/appmesh/namespaces", fake.sent[0].path)
	var payload map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(fake.sent[0].body), &payload))
	assert.Equal(t, "team-a", payload["name"])
	assert.Equal(t, "Team A", payload["description"])

	client, fake = newFakeClient(http.StatusOK, `{"name":"team-a"}`)
	_, err = client.CreateNamespace("team-a", map[string]interface{}{"name": "team-b"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "metadata.name must match namespace")
	assert.Empty(t, fake.sent)
	_, err = client.CreateNamespace("team-a", map[string]interface{}{"name": 1})
	require.Error(t, err)
	assert.Empty(t, fake.sent)

	client, fake = newFakeClient(http.StatusOK, `{"name":"team-a"}`)
	_, err = client.GetNamespace("team-a")
	require.NoError(t, err)
	assert.Equal(t, "/appmesh/namespaces/team-a", fake.sent[0].path)

	client, fake = newFakeClient(http.StatusOK, `{}`)
	deleted, err := client.DeleteNamespace("team-a")
	require.NoError(t, err)
	assert.True(t, deleted)
	assert.Equal(t, http.MethodDelete, fake.sent[0].method)
	assert.NotContains(t, fake.sent[0].queries, "force")

	client, fake = newFakeClient(http.StatusOK, `{"deleted":true}`)
	deleted, err = client.DeleteNamespace("team-a", true)
	require.NoError(t, err)
	assert.True(t, deleted)
	assert.Equal(t, http.MethodDelete, fake.sent[0].method)
	assert.Equal(t, "true", fake.sent[0].queries["force"])

	client, _ = newFakeClient(http.StatusNotFound, `{"message":"missing"}`)
	deleted, err = client.DeleteNamespace("team-a")
	require.NoError(t, err)
	assert.False(t, deleted)
}

func TestTenancyRoleBindingMethods(t *testing.T) {
	client, fake := newFakeClient(http.StatusOK, `{"rules":[]}`)
	_, err := client.PutNamespaceRole("team-a", "deployer", map[string]interface{}{"rules": []interface{}{}})
	require.NoError(t, err)
	assert.Equal(t, http.MethodPut, fake.sent[0].method)
	assert.Equal(t, "/appmesh/namespaces/team-a/roles/deployer", fake.sent[0].path)

	client, fake = newFakeClient(http.StatusOK, `[]`)
	_, err = client.ListNamespaceRoles("team-a")
	require.NoError(t, err)
	assert.Equal(t, "/appmesh/namespaces/team-a/roles", fake.sent[0].path)

	client, fake = newFakeClient(http.StatusOK, `{"id":"b-1"}`)
	_, err = client.PutNamespaceBinding("team-a", "b-1", map[string]interface{}{
		"effect": "allow",
		"role":   "app-operator",
		"subjects": []interface{}{
			map[string]interface{}{"kind": "group", "name": "team-a"},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "/appmesh/namespaces/team-a/bindings/b-1", fake.sent[0].path)
	assert.Contains(t, fake.sent[0].body, `"role":"app-operator"`)
	assert.Contains(t, fake.sent[0].body, `"subjects"`)

	client, fake = newFakeClient(http.StatusOK, `{"allow":true,"reason":"explicit_allow"}`)
	effective, err := client.EffectiveNamespaceBindings("team-a", "group:team-a", "apps")
	require.NoError(t, err)
	assert.Equal(t, true, effective["allow"])
	assert.Equal(t, "/appmesh/namespaces/team-a/bindings/effective", fake.sent[0].path)
	assert.Equal(t, "group:team-a", fake.sent[0].queries["subject"])
	assert.Equal(t, "apps", fake.sent[0].queries["resource"])

	client, fake = newFakeClient(http.StatusOK, `{"allow":true,"reason":"explicit_allow"}`)
	_, err = client.EffectiveNamespaceBindings("team-a", "group:team-a", "")
	require.NoError(t, err)
	assert.Equal(t, "/appmesh/namespaces/team-a/bindings/effective", fake.sent[0].path)
	assert.Equal(t, "group:team-a", fake.sent[0].queries["subject"])
	assert.NotContains(t, fake.sent[0].queries, "resource")

	client, _ = newFakeClient(http.StatusNotFound, `{}`)
	deleted, err := client.DeleteNamespaceBinding("team-a", "b-1")
	require.NoError(t, err)
	assert.False(t, deleted)
}

func TestTenancyGroupAndPolicyMethods(t *testing.T) {
	client, fake := newFakeClient(http.StatusOK, `{"name":"team-a","members":["p1"]}`)
	_, err := client.PutGroup("team-a", map[string]interface{}{"name": "team-a", "members": []string{"p1"}})
	require.NoError(t, err)
	assert.Equal(t, http.MethodPut, fake.sent[0].method)
	assert.Equal(t, "/appmesh/security/groups/team-a", fake.sent[0].path)
	assert.Contains(t, fake.sent[0].body, `"name":"team-a"`)
	assert.Contains(t, fake.sent[0].body, `"members":["p1"]`)

	client, fake = newFakeClient(http.StatusOK, `[]`)
	_, err = client.ListGroups()
	require.NoError(t, err)
	assert.Equal(t, "/appmesh/security/groups", fake.sent[0].path)

	client, fake = newFakeClient(http.StatusOK, `{"documents":[]}`)
	_, err = client.ExportPolicy()
	require.NoError(t, err)
	assert.Equal(t, "/appmesh/security/policy", fake.sent[0].path)

	client, fake = newFakeClient(http.StatusOK, `{"dry_run":true}`)
	docs := []interface{}{map[string]interface{}{"kind": "Namespace"}}
	_, err = client.ApplyPolicy(docs, true)
	require.NoError(t, err)
	assert.Equal(t, http.MethodPost, fake.sent[0].method)
	assert.Equal(t, "/appmesh/security/policy/apply", fake.sent[0].path)
	var payload map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(fake.sent[0].body), &payload))
	assert.Equal(t, true, payload["dry_run"])
	assert.Len(t, payload["documents"], 1)

	client, _ = newFakeClient(http.StatusOK, `{}`)
	deleted, err := client.DeleteGroup("team-a")
	require.NoError(t, err)
	assert.True(t, deleted)
}

func TestTenancyRejectsBlankRequiredParameters(t *testing.T) {
	client, fake := newFakeClient(http.StatusOK, `{}`)
	tests := []struct {
		name string
		call func() error
	}{
		{"create namespace", func() error { _, err := client.CreateNamespace(" \t\n", nil); return err }},
		{"get namespace", func() error { _, err := client.GetNamespace(" \t\n"); return err }},
		{"delete namespace", func() error { _, err := client.DeleteNamespace(" \t\n"); return err }},
		{"list roles", func() error { _, err := client.ListNamespaceRoles(" \t\n"); return err }},
		{"get role namespace", func() error { _, err := client.GetNamespaceRole(" \t\n", "role"); return err }},
		{"get role name", func() error { _, err := client.GetNamespaceRole("team-a", " \t\n"); return err }},
		{"put role namespace", func() error { _, err := client.PutNamespaceRole(" \t\n", "role", nil); return err }},
		{"put role name", func() error { _, err := client.PutNamespaceRole("team-a", " \t\n", nil); return err }},
		{"delete role namespace", func() error { _, err := client.DeleteNamespaceRole(" \t\n", "role"); return err }},
		{"delete role name", func() error { _, err := client.DeleteNamespaceRole("team-a", " \t\n"); return err }},
		{"list bindings", func() error { _, err := client.ListNamespaceBindings(" \t\n"); return err }},
		{"get binding namespace", func() error { _, err := client.GetNamespaceBinding(" \t\n", "b-1"); return err }},
		{"get binding ID", func() error { _, err := client.GetNamespaceBinding("team-a", " \t\n"); return err }},
		{"put binding namespace", func() error { _, err := client.PutNamespaceBinding(" \t\n", "b-1", nil); return err }},
		{"put binding ID", func() error { _, err := client.PutNamespaceBinding("team-a", " \t\n", nil); return err }},
		{"delete binding namespace", func() error { _, err := client.DeleteNamespaceBinding(" \t\n", "b-1"); return err }},
		{"delete binding ID", func() error { _, err := client.DeleteNamespaceBinding("team-a", " \t\n"); return err }},
		{"effective bindings", func() error { _, err := client.EffectiveNamespaceBindings(" \t\n", "subject", ""); return err }},
		{"get group", func() error { _, err := client.GetGroup(" \t\n"); return err }},
		{"put group", func() error { _, err := client.PutGroup(" \t\n", nil); return err }},
		{"delete group", func() error { _, err := client.DeleteGroup(" \t\n"); return err }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.call()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "required")
			assert.Empty(t, fake.sent)
		})
	}
}

func TestApplyPolicyNilDocumentsNormalizesToEmptyList(t *testing.T) {
	client, fake := newFakeClient(http.StatusOK, `{}`)
	_, err := client.ApplyPolicy(nil, false)
	require.NoError(t, err)
	var payload map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(fake.sent[0].body), &payload))
	assert.Equal(t, []interface{}{}, payload["documents"])
	assert.Equal(t, false, payload["dry_run"])
}
