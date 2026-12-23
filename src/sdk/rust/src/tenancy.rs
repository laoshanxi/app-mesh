// tenancy.rs

use std::collections::HashMap;

use bytes::Bytes;
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};

use crate::client_http::{encode_path_segment, AppMeshClient};
use crate::constants::HTTP_HEADER_CONTENT_TYPE;
use crate::error::AppMeshError;
use crate::response_ext::ResponseExt;

type Result<T> = std::result::Result<T, AppMeshError>;

fn namespace_base(namespace: &str) -> String {
    format!("/appmesh/namespaces/{}", encode_path_segment(namespace))
}

fn json_or_null(response: &http::Response<Bytes>) -> Result<Value> {
    if response.body().is_empty() {
        Ok(Value::Null)
    } else {
        response.json()
    }
}

impl AppMeshClient {
    async fn tenancy_request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        query: Option<HashMap<String, String>>,
    ) -> Result<Value> {
        let body_bytes = body.map(serde_json::to_vec).transpose()?;
        let headers = body_bytes.as_ref().map(|_| {
            let mut headers = HashMap::new();
            headers.insert(HTTP_HEADER_CONTENT_TYPE.to_string(), "application/json".to_string());
            headers
        });
        let response = self.send(method, path, body_bytes.as_deref(), headers, query, true).await?;
        json_or_null(&response)
    }

    async fn tenancy_delete(&self, path: &str, query: Option<HashMap<String, String>>) -> Result<bool> {
        let response = self.send(Method::DELETE, path, None, None, query, false).await?;
        match response.status() {
            StatusCode::OK | StatusCode::NO_CONTENT => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            status => Err(AppMeshError::RequestFailed { status, message: response.text().unwrap_or_default() }),
        }
    }

    // -- Namespaces ---------------------------------------------------------

    /// Lists all namespaces.
    pub async fn list_namespaces(&self) -> Result<Value> {
        self.tenancy_request(Method::GET, "/appmesh/namespaces", None, None).await
    }

    /// Creates a namespace.
    pub async fn create_namespace(&self, name: &str) -> Result<Value> {
        let body = json!({ "name": name });
        self.tenancy_request(Method::POST, "/appmesh/namespaces", Some(&body), None).await
    }

    /// Gets one namespace's metadata.
    pub async fn describe_namespace(&self, name: &str) -> Result<Value> {
        let path = format!("/appmesh/namespaces/{}", encode_path_segment(name));
        self.tenancy_request(Method::GET, &path, None, None).await
    }

    /// Deletes a namespace; `force` also deletes its applications and bindings.
    /// Returns `false` when the namespace does not exist.
    pub async fn delete_namespace(&self, name: &str, force: bool) -> Result<bool> {
        let query = force.then(|| {
            let mut query = HashMap::new();
            query.insert("force".to_string(), "true".to_string());
            query
        });
        let path = format!("/appmesh/namespaces/{}", encode_path_segment(name));
        self.tenancy_delete(&path, query).await
    }

    // -- Roles --------------------------------------------------------------

    /// Lists namespace-scoped roles.
    pub async fn list_namespace_roles(&self, namespace: &str) -> Result<Value> {
        let path = format!("{}/roles", namespace_base(namespace));
        self.tenancy_request(Method::GET, &path, None, None).await
    }

    /// Gets one namespace-scoped role.
    pub async fn get_namespace_role(&self, namespace: &str, name: &str) -> Result<Value> {
        let path = format!("{}/roles/{}", namespace_base(namespace), encode_path_segment(name));
        self.tenancy_request(Method::GET, &path, None, None).await
    }

    /// Creates or updates a namespace-scoped role.
    pub async fn put_namespace_role(&self, namespace: &str, name: &str, role: Value) -> Result<Value> {
        let path = format!("{}/roles/{}", namespace_base(namespace), encode_path_segment(name));
        self.tenancy_request(Method::PUT, &path, Some(&role), None).await
    }

    /// Deletes a namespace-scoped role.
    /// Returns `false` when the role does not exist.
    pub async fn delete_namespace_role(&self, namespace: &str, name: &str) -> Result<bool> {
        let path = format!("{}/roles/{}", namespace_base(namespace), encode_path_segment(name));
        self.tenancy_delete(&path, None).await
    }

    // -- Bindings -----------------------------------------------------------

    /// Lists bindings in a namespace.
    pub async fn list_namespace_bindings(&self, namespace: &str) -> Result<Value> {
        let path = format!("{}/bindings", namespace_base(namespace));
        self.tenancy_request(Method::GET, &path, None, None).await
    }

    /// Gets one binding in a namespace.
    pub async fn get_namespace_binding(&self, namespace: &str, id: &str) -> Result<Value> {
        let path = format!("{}/bindings/{}", namespace_base(namespace), encode_path_segment(id));
        self.tenancy_request(Method::GET, &path, None, None).await
    }

    /// Creates or updates a binding in a namespace.
    pub async fn put_namespace_binding(&self, namespace: &str, id: &str, binding: Value) -> Result<Value> {
        let path = format!("{}/bindings/{}", namespace_base(namespace), encode_path_segment(id));
        self.tenancy_request(Method::PUT, &path, Some(&binding), None).await
    }

    /// Deletes a binding in a namespace.
    /// Returns `false` when the binding does not exist.
    pub async fn delete_namespace_binding(&self, namespace: &str, id: &str) -> Result<bool> {
        let path = format!("{}/bindings/{}", namespace_base(namespace), encode_path_segment(id));
        self.tenancy_delete(&path, None).await
    }

    /// Explains effective permissions for a subject, optionally narrowed to a resource.
    pub async fn effective_namespace_bindings(
        &self,
        namespace: &str,
        subject: &str,
        resource: Option<&str>,
    ) -> Result<Value> {
        let mut query = HashMap::new();
        query.insert("subject".to_string(), subject.to_string());
        if let Some(resource) = resource.filter(|resource| !resource.is_empty()) {
            query.insert("resource".to_string(), resource.to_string());
        }
        let path = format!("{}/bindings/effective", namespace_base(namespace));
        self.tenancy_request(Method::GET, &path, None, Some(query)).await
    }

    // -- Groups -------------------------------------------------------------

    /// Lists security groups.
    pub async fn list_groups(&self) -> Result<Value> {
        self.tenancy_request(Method::GET, "/appmesh/security/groups", None, None).await
    }

    /// Gets one security group.
    pub async fn get_group(&self, name: &str) -> Result<Value> {
        let path = format!("/appmesh/security/groups/{}", encode_path_segment(name));
        self.tenancy_request(Method::GET, &path, None, None).await
    }

    /// Creates or updates a security group.
    pub async fn put_group(&self, name: &str, group: Value) -> Result<Value> {
        let path = format!("/appmesh/security/groups/{}", encode_path_segment(name));
        self.tenancy_request(Method::PUT, &path, Some(&group), None).await
    }

    /// Deletes a security group.
    /// Returns `false` when the group does not exist.
    pub async fn delete_group(&self, name: &str) -> Result<bool> {
        let path = format!("/appmesh/security/groups/{}", encode_path_segment(name));
        self.tenancy_delete(&path, None).await
    }

    // -- Policy -------------------------------------------------------------

    /// Exports the current policy documents.
    pub async fn export_policy(&self) -> Result<Value> {
        self.tenancy_request(Method::GET, "/appmesh/security/policy", None, None).await
    }

    /// Applies declarative policy documents; `dry_run` validates without applying.
    pub async fn apply_policy(&self, documents: &[Value], dry_run: bool) -> Result<Value> {
        let body = json!({ "documents": documents, "dry_run": dry_run });
        self.tenancy_request(Method::POST, "/appmesh/security/policy/apply", Some(&body), None).await
    }
}
