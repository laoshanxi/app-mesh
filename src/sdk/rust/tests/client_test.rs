// client_test.rs

#[cfg(test)]
mod tests {
    use appmesh::{
        AppMeshClient, Application, ClientBuilder, OAuthClient, StaticAccessTokenProvider, TokenSetProviderOptions,
    };
    use mockito::{Matcher, Server, ServerGuard};
    use serde_json::json;
    use std::sync::Arc;

    fn create_test_client(server: &ServerGuard) -> Arc<AppMeshClient> {
        ClientBuilder::new().url(server.url()).danger_accept_invalid_certs(true).build().unwrap()
    }

    #[tokio::test]
    async fn test_set_token_in_memory() {
        let server = Server::new_async().await;

        // set_token on a new client (in-memory, no cookie file)
        let client = create_test_client(&server);
        assert!(client.get_access_token().is_none(), "No token initially");

        client.set_token("test-set-token-value");
        assert_eq!(client.get_access_token(), Some("test-set-token-value".to_string()));

        // Overwrite
        client.set_token("test-set-token-value-2");
        assert_eq!(client.get_access_token(), Some("test-set-token-value-2".to_string()));
    }

    // -- Token provider 401 retry -------------------------------------------

    /// Provider stub that always holds a refresh grant; force_refresh mints "new-token".
    struct RefreshingProvider;

    #[async_trait::async_trait]
    impl appmesh::TokenProvider for RefreshingProvider {
        async fn access_token(&self) -> Result<String, appmesh::AppMeshError> {
            Ok("old-token".into())
        }

        fn can_refresh(&self) -> bool {
            true
        }

        async fn force_refresh(&self) -> Result<appmesh::TokenSet, appmesh::AppMeshError> {
            Ok(appmesh::TokenSet {
                access_token: "new-token".into(),
                refresh_token: Some("refresh".into()),
                expires_at: None,
                refresh_at: None,
                token_type: "Bearer".into(),
                scope: None,
            })
        }

        async fn revoke(&self) -> Result<bool, appmesh::AppMeshError> {
            Ok(false)
        }

        fn snapshot(&self) -> Option<appmesh::TokenSet> {
            None
        }
    }

    // -- HMAC request signing -------------------------------------------------

    #[tokio::test]
    async fn test_request_signer_headers_reach_the_server() {
        use appmesh::RequestSigner;

        let mut server = Server::new_async().await;
        let mock = server
            .mock("PUT", "/appmesh/config")
            .match_header("x-request-key", "ak-e2e")
            .match_header("x-timestamp", mockito::Matcher::Regex(r"^\d+$".into()))
            .match_header("x-nonce", mockito::Matcher::Regex(r"^[0-9a-f]{32}$".into()))
            .match_header("x-signature", mockito::Matcher::Regex(r"^[0-9a-f]{64}$".into()))
            .with_status(200)
            .with_body("{}")
            .expect(1)
            .create_async()
            .await;

        let signer = RequestSigner::new("ak-e2e", "e2e-secret").expect("signer");
        let client =
            ClientBuilder::new().url(server.url()).danger_accept_invalid_certs(true).request_signer(signer).build().unwrap();

        client.set_config(json!({ "k": "v" })).await.unwrap();
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_unsigned_client_sends_no_signature_headers() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock("GET", "/appmesh/apps")
            .match_header("x-signature", mockito::Matcher::Missing)
            .match_header("x-request-key", mockito::Matcher::Missing)
            .with_status(200)
            .with_body("[]")
            .expect(1)
            .create_async()
            .await;

        let client = create_test_client(&server);
        client.list_apps().await.unwrap();
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_401_retry_replays_body_after_refresh() {
        // Python SDK parity: a 401 on a request with a replayable body (here a
        // POST with a JSON payload) triggers exactly one provider refresh, then
        // the request is re-sent once with the fresh token.
        let mut server = Server::new_async().await;
        let rejected = server
            .mock("PUT", "/appmesh/config")
            .match_header("authorization", "Bearer old-token")
            .with_status(401)
            .expect(1)
            .create_async()
            .await;
        let accepted = server
            .mock("PUT", "/appmesh/config")
            .match_header("authorization", "Bearer new-token")
            .with_status(200)
            .with_body("{}")
            .expect(1)
            .create_async()
            .await;

        let client = create_test_client(&server);
        client.set_token_provider(Some(Arc::new(RefreshingProvider)));
        client.set_config(json!({ "k": "v" })).await.unwrap();

        rejected.assert_async().await;
        accepted.assert_async().await;
        assert_eq!(client.get_access_token(), Some("new-token".to_string()));
    }

    #[tokio::test]
    async fn test_401_static_provider_does_not_retry() {
        // StaticAccessTokenProvider keeps can_refresh=false: the 401 surfaces
        // unchanged and the request is not replayed.
        let mut server = Server::new_async().await;
        let rejected =
            server.mock("PUT", "/appmesh/config").with_status(401).with_body("unauthorized").expect(1).create_async().await;

        let client = create_test_client(&server);
        client.set_token_provider(Some(Arc::new(StaticAccessTokenProvider::new("static-token").unwrap())));
        let error = client.set_config(json!({ "k": "v" })).await.unwrap_err();
        assert!(
            matches!(error, appmesh::AppMeshError::RequestFailed { status, .. } if status.as_u16() == 401),
            "got: {error}"
        );
        rejected.assert_async().await;
    }

    #[tokio::test]
    async fn test_401_retry_refreshes_via_from_token_set_provider() {
        // End-to-end: a from_token_set provider backs the Engine 401 retry.
        // First call: old-token is rejected, the provider posts the refresh
        // grant (grant_type=refresh_token + client_id), installs the rotated
        // pair, and the replay succeeds. Second call: the rotated refresh
        // token (refresh-2) must be the one sent to the token endpoint.
        let mut server = Server::new_async().await;
        let token_url = format!("{}/auth/token", server.url());

        let first_refresh = server
            .mock("POST", "/auth/token")
            .match_body(Matcher::AllOf(vec![
                Matcher::UrlEncoded("grant_type".into(), "refresh_token".into()),
                Matcher::UrlEncoded("refresh_token".into(), "refresh-1".into()),
                Matcher::UrlEncoded("client_id".into(), "appmesh-cli".into()),
            ]))
            .with_status(200)
            .with_body(r#"{"access_token":"new-token","refresh_token":"refresh-2","token_type":"Bearer","expires_in":3600}"#)
            .expect(1)
            .create_async()
            .await;
        let second_refresh = server
            .mock("POST", "/auth/token")
            .match_body(Matcher::AllOf(vec![
                Matcher::UrlEncoded("grant_type".into(), "refresh_token".into()),
                Matcher::UrlEncoded("refresh_token".into(), "refresh-2".into()),
                Matcher::UrlEncoded("client_id".into(), "appmesh-cli".into()),
            ]))
            .with_status(200)
            // No refresh_token in the response: the grant stays refresh-2.
            .with_body(r#"{"access_token":"newer-token","token_type":"Bearer","expires_in":3600}"#)
            .expect(1)
            .create_async()
            .await;

        let rejected_old = server
            .mock("PUT", "/appmesh/config")
            .match_header("authorization", "Bearer old-token")
            .with_status(401)
            .expect(1)
            .create_async()
            .await;
        let accepted_first = server
            .mock("PUT", "/appmesh/config")
            .match_header("authorization", "Bearer new-token")
            .match_body(Matcher::Json(json!({ "k": "v1" })))
            .with_status(200)
            .with_body("{}")
            .expect(1)
            .create_async()
            .await;
        let rejected_rotated = server
            .mock("PUT", "/appmesh/config")
            .match_header("authorization", "Bearer new-token")
            .match_body(Matcher::Json(json!({ "k": "v2" })))
            .with_status(401)
            .expect(1)
            .create_async()
            .await;
        let accepted_second = server
            .mock("PUT", "/appmesh/config")
            .match_header("authorization", "Bearer newer-token")
            .match_body(Matcher::Json(json!({ "k": "v2" })))
            .with_status(200)
            .with_body("{}")
            .expect(1)
            .create_async()
            .await;

        let provider =
            OAuthClient::from_token_set(token_url, "old-token", "refresh-1", TokenSetProviderOptions::default()).unwrap();
        let client = create_test_client(&server);
        client.set_token_provider(Some(Arc::new(provider)));

        client.set_config(json!({ "k": "v1" })).await.unwrap();
        assert_eq!(client.get_access_token(), Some("new-token".to_string()));

        client.set_config(json!({ "k": "v2" })).await.unwrap();
        assert_eq!(client.get_access_token(), Some("newer-token".to_string()));

        rejected_old.assert_async().await;
        accepted_first.assert_async().await;
        rejected_rotated.assert_async().await;
        accepted_second.assert_async().await;
        first_refresh.assert_async().await;
        second_refresh.assert_async().await;
    }

    #[tokio::test]
    async fn test_jwt_token_constructor() {
        let server = Server::new_async().await;

        // jwt_token via builder
        let client = ClientBuilder::new()
            .url(server.url())
            .danger_accept_invalid_certs(true)
            .jwt_token("test-constructor-token")
            .build()
            .unwrap();
        assert_eq!(client.get_access_token(), Some("test-constructor-token".to_string()));
    }

    #[tokio::test]
    async fn test_list_apps() {
        let mut server = Server::new_async().await;

        server
            .mock("GET", "/appmesh/apps")
            .with_status(200)
            .with_body(r#"[{"name":"app1","command":"ping"},{"name":"app2","command":"curl"}]"#)
            .create_async()
            .await;

        let client = create_test_client(&server);
        let result = client.list_apps().await.unwrap();

        assert_eq!(result.len(), 2);
        assert_eq!(result[0].name, Some("app1".to_string()));
        assert_eq!(result[1].name, Some("app2".to_string()));
    }

    #[tokio::test]
    async fn test_register_app_raw() {
        let mut server = Server::new_async().await;

        let app_json = json!({
            "name": "test-app",
            "command": "echo 'test'"
        });

        server.mock("PUT", "/appmesh/apps/test-app").with_status(200).with_body(app_json.to_string()).create_async().await;

        let client = create_test_client(&server);

        let result = client.register_app_raw(app_json.clone()).await.unwrap();
        assert_eq!(result.name, Some("test-app".to_string()));
    }

    #[tokio::test]
    async fn test_register_app_typed() {
        let mut server = Server::new_async().await;

        server
            .mock("PUT", "/appmesh/apps/test-app")
            .with_status(200)
            .with_body(r#"{"name":"test-app","command":"echo 'test'","shell":true}"#)
            .create_async()
            .await;

        let client = create_test_client(&server);

        let app = Application::builder("test-app").command("echo 'test'").shell(true).build();
        let result = client.register_app(&app, None).await.unwrap();
        assert_eq!(result.name, Some("test-app".to_string()));
    }

    #[tokio::test]
    async fn test_get_app_output() {
        let mut server = Server::new_async().await;

        // Use Matcher::Any for query since the method adds query params
        server
            .mock("GET", "/appmesh/apps/test-app/output")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_header("X-Output-Position", "100")
            .with_header("X-Exit-Code", "0")
            .with_body("test output")
            .create_async()
            .await;

        let client = create_test_client(&server);
        let result = client.get_app_output("test-app", 0, 0, 1024, None, None).await.unwrap();

        assert_eq!(result.output, "test output");
        assert_eq!(result.output_position, Some(100));
        assert_eq!(result.exit_code, Some(0));
    }

    #[tokio::test]
    async fn test_get_app_output_absent_headers_stay_none() {
        let mut server = Server::new_async().await;

        // A long-poll timeout carries no headers: no new output, process alive.
        server
            .mock("GET", "/appmesh/apps/test-app/output")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_body("")
            .create_async()
            .await;

        let client = create_test_client(&server);
        let result = client.get_app_output("test-app", 0, 0, 1024, None, None).await.unwrap();

        assert_eq!(result.output_position, None);
        assert_eq!(result.exit_code, None);
    }

    #[tokio::test]
    async fn test_get_app_output_malformed_exit_code_is_error() {
        let mut server = Server::new_async().await;

        server
            .mock("GET", "/appmesh/apps/test-app/output")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_header("X-Exit-Code", "not-a-number")
            .with_body("output")
            .create_async()
            .await;

        let client = create_test_client(&server);
        // A malformed exit code must error — defaulting to 0 would report a
        // failed process as successful.
        assert!(client.get_app_output("test-app", 0, 0, 1024, None, None).await.is_err());
    }

    #[tokio::test]
    async fn test_get_app_output_malformed_position_is_error() {
        let mut server = Server::new_async().await;

        server
            .mock("GET", "/appmesh/apps/test-app/output")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_header("X-Output-Position", "bogus")
            .with_body("output")
            .create_async()
            .await;

        let client = create_test_client(&server);
        assert!(client.get_app_output("test-app", 0, 0, 1024, None, None).await.is_err());
    }

    #[tokio::test]
    async fn test_run_app() {
        let mut server = Server::new_async().await;

        // The blocking variant of the merged run route is selected by sync=1.
        server
            .mock("POST", "/appmesh/apps/run")
            .match_query(Matcher::UrlEncoded("sync".into(), "1".into()))
            .with_status(200)
            .with_header("X-Exit-Code", "0")
            .with_body("execution successful")
            .create_async()
            .await;

        let client = create_test_client(&server);

        let app = Application::builder("test-app").command("echo 'test'").build();
        let (exit_code, output) = client.run_app(&app, 3600, 7200).await.unwrap();

        assert_eq!(exit_code, Some(0));
        assert_eq!(output, "execution successful");
    }

    #[tokio::test]
    async fn test_run_sync_shortcut() {
        let mut server = Server::new_async().await;

        server
            .mock("POST", "/appmesh/apps/run")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_header("X-Exit-Code", "0")
            .with_body("hello")
            .create_async()
            .await;

        let client = create_test_client(&server);

        let (exit_code, output) = client.run_sync("echo hello", 60, 120).await.unwrap();
        assert_eq!(exit_code, Some(0));
        assert_eq!(output, "hello");
    }

    #[tokio::test]
    async fn test_run_app_malformed_exit_code_is_error() {
        let mut server = Server::new_async().await;

        server
            .mock("POST", "/appmesh/apps/run")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_header("X-Exit-Code", "NaN")
            .with_body("execution failed")
            .create_async()
            .await;

        let client = create_test_client(&server);

        let app = Application::builder("test-app").command("false").build();
        // A malformed exit code must error — reading it as 0 would turn a
        // failed process into a success for every caller.
        assert!(client.run_app(&app, 60, 120).await.is_err());
    }

    #[tokio::test]
    async fn test_wait_poll_keeps_cursor_when_position_header_absent() {
        let mut server = Server::new_async().await;

        server
            .mock("POST", "/appmesh/apps/run")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_body(r#"{"name":"waitapp","process_uuid":"uid-1"}"#)
            .create_async()
            .await;
        // Poll 1 (no stdout_position in the query yet): deliver output and a cursor.
        server
            .mock("GET", "/appmesh/apps/waitapp/output")
            .match_query(Matcher::Any)
            .expect(1)
            .with_status(200)
            .with_header("X-Output-Position", "5")
            .with_body("hello")
            .create_async()
            .await;
        // Poll 2 (stdout_position=5): long-poll timeout, no headers. The cursor
        // must stay at 5 — resetting to 0 would re-deliver output from byte 0.
        server
            .mock("GET", "/appmesh/apps/waitapp/output")
            .match_query(Matcher::UrlEncoded("stdout_position".into(), "5".into()))
            .expect(1)
            .with_status(200)
            .with_body("")
            .create_async()
            .await;
        // Poll 3 must still ask from stdout_position=5 to reach the exit code.
        server
            .mock("GET", "/appmesh/apps/waitapp/output")
            .match_query(Matcher::UrlEncoded("stdout_position".into(), "5".into()))
            .expect(1)
            .with_status(200)
            .with_header("X-Exit-Code", "0")
            .with_body("")
            .create_async()
            .await;
        server.mock("DELETE", "/appmesh/apps/waitapp").with_status(200).create_async().await;

        let client = create_test_client(&server);
        let run =
            client.run_app_nowait(&Application::builder("waitapp").command("echo hello").build(), 30, 60).await.unwrap();

        let code = client.wait_for_run(&run, None, 30).await.unwrap();
        // A cursor reset would send poll 3 without stdout_position, miss the
        // exit-code mock, and end in a caller-side timeout (None) instead.
        assert_eq!(code, Some(0));
    }

    #[tokio::test]
    async fn test_tags() {
        let mut server = Server::new_async().await;

        server
            .mock("PUT", "/appmesh/labels/env")
            .match_query(Matcher::UrlEncoded("value".into(), "prod".into()))
            .with_status(200)
            .create_async()
            .await;
        server.mock("GET", "/appmesh/labels").with_status(200).with_body(r#"{"env": "prod"}"#).create_async().await;
        server.mock("DELETE", "/appmesh/labels/env").with_status(200).create_async().await;

        let client = create_test_client(&server);

        client.update_label("env", "prod").await.unwrap();
        let tags: serde_json::Value = client.list_labels().await.unwrap();
        assert_eq!(tags["env"], "prod");
        client.delete_label("env").await.unwrap();
    }

    #[test]
    fn test_parse_duration_integer() {
        let secs = AppMeshClient::parse_duration("3600").unwrap();
        assert_eq!(secs, 3600);
    }

    #[test]
    fn test_parse_duration_iso8601() {
        let secs = AppMeshClient::parse_duration("P1W").unwrap();
        assert_eq!(secs, 604800);

        let secs = AppMeshClient::parse_duration("P2DT12H").unwrap();
        assert_eq!(secs, 216000);

        let secs = AppMeshClient::parse_duration("PT5M30S").unwrap();
        assert_eq!(secs, 330);
    }

    // -----------------------------------------------------------------------
    // Wire-format checks (mocked HTTP server, no daemon needed)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_upload_file_raw_body_wire_format() {
        use std::io::Write;

        let mut server = Server::new_async().await;

        // The plain-HTTP file route takes the raw file bytes as the body; a
        // multipart request would be stored verbatim and corrupt the file.
        let content = b"AppMesh raw upload unit test\n";
        let mut upload_src = tempfile::NamedTempFile::new().expect("failed to create temp upload file");
        upload_src.write_all(content).expect("write to temp file failed");
        upload_src.flush().unwrap();

        let mock = server
            .mock("POST", "/appmesh/files")
            .match_header("x-file-path", "/tmp/upload_wire.txt")
            .match_body(Matcher::Exact("AppMesh raw upload unit test\n".to_string()))
            .with_status(201)
            .create_async()
            .await;

        let client = create_test_client(&server);
        client
            .upload_file(upload_src.path().to_str().unwrap(), "/tmp/upload_wire.txt", false)
            .await
            .expect("upload_file failed");

        mock.assert_async().await;
    }

    // upload_file_with must send X-File-Overwrite only when the caller opts in:
    // the engine refuses an existing destination with 409 unless the header is
    // present.
    #[tokio::test]
    async fn test_upload_file_overwrite_header() {
        use std::io::Write;

        let mut server = Server::new_async().await;

        let content = b"AppMesh overwrite unit test\n";
        let mut upload_src = tempfile::NamedTempFile::new().expect("failed to create temp upload file");
        upload_src.write_all(content).expect("write to temp file failed");
        upload_src.flush().unwrap();

        let overwrite_mock = server
            .mock("POST", "/appmesh/files")
            .match_header("x-file-path", "/tmp/upload_overwrite.txt")
            .match_header("x-file-overwrite", "true")
            .with_status(201)
            .create_async()
            .await;

        let client = create_test_client(&server);
        client
            .upload_file_with(upload_src.path().to_str().unwrap(), "/tmp/upload_overwrite.txt", false, true)
            .await
            .expect("overwrite upload failed");
        overwrite_mock.assert_async().await;

        // The default upload must not carry the header.
        let plain_mock = server
            .mock("POST", "/appmesh/files")
            .match_header("x-file-path", "/tmp/upload_overwrite.txt")
            .match_header("x-file-overwrite", Matcher::Missing)
            .with_status(201)
            .create_async()
            .await;

        client
            .upload_file(upload_src.path().to_str().unwrap(), "/tmp/upload_overwrite.txt", false)
            .await
            .expect("default upload failed");
        plain_mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_subscribe_unsupported_over_http() {
        let server = Server::new_async().await;
        let client = create_test_client(&server);

        let err = client.subscribe("some-app", None, None).await.expect_err("HTTP subscribe must fail");
        assert!(matches!(err, appmesh::AppMeshError::UnsupportedFeature { .. }), "expected UnsupportedFeature, got: {err}");
    }

    #[tokio::test]
    async fn test_async_run_wait_uses_captured_forward_to() {
        let mut server = Server::new_async().await;
        let client = create_test_client(&server);

        // forward_to is sent as given; the server resolves a bare host to its own port.
        let expected_host = "127.0.0.1";

        let run_mock = server
            .mock("POST", "/appmesh/apps/run")
            .match_query(Matcher::Any)
            .match_header("x-target-host", expected_host)
            .with_status(200)
            .with_body(r#"{"name":"fwd-app","process_uuid":"fwd-uuid"}"#)
            .create_async()
            .await;
        // The wait's poll must still carry the snapshot even after the client
        // clears forward_to.
        let output_mock = server
            .mock("GET", "/appmesh/apps/fwd-app/output")
            .match_query(Matcher::Any)
            .match_header("x-target-host", expected_host)
            .with_status(200)
            .with_header("x-exit-code", "0")
            .with_body("")
            .create_async()
            .await;
        let delete_mock = server.mock("DELETE", "/appmesh/apps/fwd-app").with_status(200).create_async().await;

        client.set_forward_to(Some("127.0.0.1".to_string()));
        let app = Application::builder("fwd-app").command("true").build();
        let run = client.run_app_nowait(&app, 10, 10).await.expect("run_app_nowait failed");
        client.set_forward_to(None);

        let exit_code = run.wait(None, 5).await.expect("wait failed");
        assert_eq!(exit_code, Some(0));

        run_mock.assert_async().await;
        output_mock.assert_async().await;
        delete_mock.assert_async().await;
    }

    // -- Namespace and tenancy API ------------------------------------------

    #[tokio::test]
    async fn test_namespace_header_attached_to_legacy_app_requests() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock("GET", "/appmesh/apps")
            .match_header("x-appmesh-namespace", "team-a")
            .with_status(200)
            .with_body("[]")
            .expect(1)
            .create_async()
            .await;

        let client =
            ClientBuilder::new().url(server.url()).danger_accept_invalid_certs(true).namespace("team-a").build().unwrap();
        assert_eq!(client.get_namespace(), Some("team-a".to_string()));
        client.list_apps().await.unwrap();
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_namespace_header_absent_when_unset_or_non_app_path() {
        let mut server = Server::new_async().await;
        let app_mock = server
            .mock("GET", "/appmesh/apps")
            .match_header("x-appmesh-namespace", Matcher::Missing)
            .with_status(200)
            .with_body("[]")
            .expect(1)
            .create_async()
            .await;
        let namespace_mock = server
            .mock("GET", "/appmesh/namespaces")
            .match_header("x-appmesh-namespace", Matcher::Missing)
            .with_status(200)
            .with_body("[]")
            .expect(1)
            .create_async()
            .await;

        let client = create_test_client(&server);
        client.list_apps().await.unwrap();

        // A configured namespace rides legacy app paths, not canonical paths.
        let scoped =
            ClientBuilder::new().url(server.url()).danger_accept_invalid_certs(true).namespace("team-a").build().unwrap();
        scoped.list_namespaces().await.unwrap();

        app_mock.assert_async().await;
        namespace_mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_tenancy_endpoints_paths_bodies_and_query() {
        let mut server = Server::new_async().await;
        let create_ns = server
            .mock("POST", "/appmesh/namespaces")
            .match_header("content-type", "application/json")
            .match_body(Matcher::Json(json!({ "name": "team-a" })))
            .with_status(200)
            .with_body(r#"{"name":"team-a"}"#)
            .expect(1)
            .create_async()
            .await;
        let delete_ns = server
            .mock("DELETE", "/appmesh/namespaces/team-a")
            .match_query(Matcher::UrlEncoded("force".into(), "true".into()))
            .with_status(200)
            .with_body("{}")
            .expect(1)
            .create_async()
            .await;
        let effective = server
            .mock("GET", "/appmesh/namespaces/team-a/bindings/effective")
            .match_query(Matcher::AllOf(vec![
                Matcher::UrlEncoded("subject".into(), "oidc:alice".into()),
                Matcher::UrlEncoded("resource".into(), "apps/orders".into()),
            ]))
            .with_status(200)
            .with_body(r#"{"allow":true,"reason":"explicit_allow","revision":7}"#)
            .expect(1)
            .create_async()
            .await;
        let put_group = server
            .mock("PUT", "/appmesh/security/groups/team-a")
            .match_body(Matcher::Json(json!({ "name": "team-a", "members": ["oidc:alice"] })))
            .with_status(200)
            .with_body("{}")
            .expect(1)
            .create_async()
            .await;
        let apply = server
            .mock("POST", "/appmesh/security/policy/apply")
            .match_body(Matcher::Json(json!({
                "documents": [{"kind": "Namespace", "metadata": {"name": "team-a"}}],
                "dry_run": true
            })))
            .with_status(200)
            .with_body(r#"{"revision":8}"#)
            .expect(1)
            .create_async()
            .await;

        let client = create_test_client(&server);
        assert_eq!(client.create_namespace("team-a").await.unwrap()["name"], "team-a");
        assert!(client.delete_namespace("team-a", true).await.unwrap());
        let decision = client.effective_namespace_bindings("team-a", "oidc:alice", Some("apps/orders")).await.unwrap();
        assert_eq!(decision["allow"], true);
        client.put_group("team-a", json!({"name": "team-a", "members": ["oidc:alice"]})).await.unwrap();
        let applied =
            client.apply_policy(&[json!({"kind": "Namespace", "metadata": {"name": "team-a"}})], true).await.unwrap();
        assert_eq!(applied["revision"], 8);

        create_ns.assert_async().await;
        delete_ns.assert_async().await;
        effective.assert_async().await;
        put_group.assert_async().await;
        apply.assert_async().await;
    }

    #[tokio::test]
    async fn test_namespace_header_attached_to_http_sse_streams() {
        let mut server = Server::new_async().await;
        let output_mock = server
            .mock("GET", "/appmesh/apps/worker/output/stream")
            .match_query(Matcher::Any)
            .match_header("x-appmesh-namespace", "team-a")
            .with_status(200)
            .with_header("content-type", "text/event-stream")
            .with_body("event: end\ndata: {\"reason\":\"eof\"}\n\n")
            .expect(1)
            .create_async()
            .await;
        let task_mock = server
            .mock("POST", "/appmesh/apps/worker/task/stream")
            .match_query(Matcher::Any)
            .match_header("x-appmesh-namespace", "team-a")
            .with_status(200)
            .with_header("content-type", "text/event-stream")
            .with_body("event: end\ndata: {\"reason\":\"final\"}\n\n")
            .expect(1)
            .create_async()
            .await;

        let client =
            ClientBuilder::new().url(server.url()).danger_accept_invalid_certs(true).namespace("team-a").build().unwrap();
        let mut output = client.follow_output("worker", 0, "", false, 5).await.unwrap();
        assert!(output.next().await.unwrap().is_none());
        assert_eq!(output.end().unwrap().reason, "eof");
        let mut task = client.run_task_stream("worker", json!({"k": "v"}), 5).await.unwrap();
        assert!(task.next().await.unwrap().is_none());
        assert_eq!(task.end().unwrap().reason, "final");

        output_mock.assert_async().await;
        task_mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_explicit_namespace_header_wins_on_legacy_app_path() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock("GET", "/appmesh/apps")
            .match_header("x-appmesh-namespace", "team-b")
            .with_status(200)
            .with_body("[]")
            .expect(1)
            .create_async()
            .await;

        let client =
            ClientBuilder::new().url(server.url()).danger_accept_invalid_certs(true).namespace("team-a").build().unwrap();
        let headers = std::collections::HashMap::from([("X-AppMesh-Namespace".to_string(), "team-b".to_string())]);
        client.raw_request(reqwest::Method::GET, "/appmesh/apps", None, Some(headers), None, true).await.unwrap();
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_mixed_case_explicit_namespace_header_wins_on_legacy_app_path() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock("GET", "/appmesh/apps")
            .match_header("x-appmesh-namespace", Matcher::Regex("^team-b$".into()))
            .with_status(200)
            .with_body("[]")
            .expect(1)
            .create_async()
            .await;

        let client =
            ClientBuilder::new().url(server.url()).danger_accept_invalid_certs(true).namespace("team-a").build().unwrap();
        let headers = std::collections::HashMap::from([("x-ApPmEsH-NaMeSpAcE".to_string(), "team-b".to_string())]);
        client.raw_request(reqwest::Method::GET, "/appmesh/apps", None, Some(headers), None, true).await.unwrap();
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_tenancy_deletes_return_false_on_not_found() {
        let mut server = Server::new_async().await;
        for (method, path) in [
            ("DELETE", "/appmesh/namespaces/missing"),
            ("DELETE", "/appmesh/namespaces/team-a/roles/missing"),
            ("DELETE", "/appmesh/namespaces/team-a/bindings/missing"),
            ("DELETE", "/appmesh/security/groups/missing"),
        ] {
            server.mock(method, path).with_status(404).with_body("{}").create_async().await;
        }
        let client = create_test_client(&server);
        assert!(!client.delete_namespace("missing", false).await.unwrap());
        assert!(!client.delete_namespace_role("team-a", "missing").await.unwrap());
        assert!(!client.delete_namespace_binding("team-a", "missing").await.unwrap());
        assert!(!client.delete_group("missing").await.unwrap());
    }
}

// ---------------------------------------------------------------------------
// Integration tests — require a live AppMesh server at https://127.0.0.1:6060
// Run with: cargo test --test client_test integration -- --test-threads=1
// ---------------------------------------------------------------------------

#[cfg(test)]
mod integration {
    // These tests talk to a live App Mesh daemon (https://127.0.0.1:6060) with a
    // caller-obtained Dex bearer (APPMESH_BEARER_TOKEN). They are #[ignore]d so the
    // documented plain `cargo test` stays green without a daemon; run them with:
    //   cargo test -- --ignored
    use appmesh::{AppMeshClient, Application, ClientBuilder};
    use std::env;
    use std::io::Write;
    use std::sync::Arc;
    use tempfile::NamedTempFile;

    /// Server REST endpoint; APPMESH_TEST_URL overrides the default so a
    /// relocated/multi-instance daemon (shifted ports) can host the runs.
    fn server_url() -> String {
        env::var("APPMESH_TEST_URL").unwrap_or_else(|_| "https://127.0.0.1:6060".to_string())
    }

    /// Build a client pointed at the real server with a caller-obtained Dex bearer.
    async fn setup_client() -> Arc<AppMeshClient> {
        let client = ClientBuilder::new().url(server_url()).danger_accept_invalid_certs(true).build().unwrap();
        client.set_token(&env::var("APPMESH_BEARER_TOKEN").expect("APPMESH_BEARER_TOKEN is required"));
        client
    }

    // -----------------------------------------------------------------------
    // 1. App management: enable_app, disable_app, delete_app, check_app_health
    // -----------------------------------------------------------------------

    #[tokio::test]
    #[ignore = "requires a running App Mesh daemon and APPMESH_BEARER_TOKEN; run with cargo test -- --ignored"]
    async fn test_app_management() {
        let client = setup_client().await;
        let app_name = "rust-integ-app-mgmt";

        // Create a long-lived test app (keep-alive so it stays registered).
        let app = Application::builder(app_name).command("sleep 300").shell(true).build();
        let created = client.register_app(&app, None).await.expect("register_app failed");
        assert_eq!(created.name.as_deref(), Some(app_name));

        // Disable the app and verify health reflects disabled state.
        client.disable_app(app_name).await.expect("disable_app failed");
        let disabled = client.get_app(app_name).await.expect("get_app after disable failed");
        // status 3 == DISABLED in AppMesh convention; just verify the call succeeded
        let _ = disabled;

        // Re-enable the app.
        client.enable_app(app_name).await.expect("enable_app failed");
        let enabled = client.get_app(app_name).await.expect("get_app after enable failed");
        assert_eq!(enabled.name.as_deref(), Some(app_name));

        // check_app_health returns a bool (true == healthy).
        // The result may be true or false depending on runtime state; the call must not error.
        let _healthy = client.check_app_health(app_name).await.expect("check_app_health failed");

        // Cleanup.
        let deleted = client.delete_app(app_name).await.expect("delete_app failed");
        assert!(deleted, "delete_app should return true on success");
    }

    // -----------------------------------------------------------------------
    // 2. Current principal and roles
    // -----------------------------------------------------------------------

    #[tokio::test]
    #[ignore = "requires a running App Mesh daemon and APPMESH_BEARER_TOKEN; run with cargo test -- --ignored"]
    async fn test_user_and_roles() {
        let client = setup_client().await;

        // get_current_principal returns the verified Dex principal.
        let me = client.get_current_principal().await.expect("get_current_principal failed");
        assert!(me.is_object(), "get_current_principal should return a principal object");

        // list_roles — should return a non-empty map.
        let roles = client.list_roles().await.expect("list_roles failed");
        assert!(!roles.is_empty(), "list_roles returned empty map");

        // list_permissions — global permission catalogue, must not be empty.
        let perms = client.list_permissions().await.expect("list_permissions failed");
        assert!(!perms.is_empty(), "list_permissions returned empty list");

        // get_effective_permissions returns the current principal's permissions.
        let user_perms = client.get_effective_permissions().await.expect("get_effective_permissions failed");
        let _ = user_perms;
    }

    // -----------------------------------------------------------------------
    // 3. Config: get_config, get_host_resources, get_metrics, set_log_level
    // -----------------------------------------------------------------------

    #[tokio::test]
    #[ignore = "requires a running App Mesh daemon and APPMESH_BEARER_TOKEN; run with cargo test -- --ignored"]
    async fn test_config() {
        let client = setup_client().await;

        // get_config — returns the daemon's JSON config blob.
        let config = client.get_config().await.expect("get_config failed");
        assert!(config.is_object(), "get_config should return a JSON object");

        // get_host_resources — CPU/memory/disk info.
        let resources = client.get_host_resources().await.expect("get_host_resources failed");
        assert!(resources.is_object(), "get_host_resources should return a JSON object");
        assert_eq!(resources.get("schema_version").and_then(|v| v.as_u64()), Some(3));
        for field in [
            "collected_at_unix_seconds",
            "cpu_effective_processors",
            "mem_available_bytes",
            "swap_source",
            "collector_errors",
        ] {
            assert!(resources.get(field).is_some(), "get_host_resources missing {field}: {resources:?}");
        }

        // get_metrics — Prometheus-format text, must be non-empty.
        let metrics = client.get_metrics().await.expect("get_metrics failed");
        assert!(metrics.contains("appmesh_metrics_scrapes_total"), "get_metrics missing scrape counter");

        // set_log_level — round-trip: set DEBUG, restore to INFO.
        let new_level = client.set_log_level("DEBUG").await.expect("set_log_level(DEBUG) failed");
        assert_eq!(new_level.to_uppercase(), "DEBUG");

        let restored = client.set_log_level("INFO").await.expect("set_log_level(INFO) failed");
        assert_eq!(restored.to_uppercase(), "INFO");
    }

    // -----------------------------------------------------------------------
    // 4. Async run: run_app_nowait + AppRun::wait
    // -----------------------------------------------------------------------

    #[tokio::test]
    #[ignore = "requires a running App Mesh daemon and APPMESH_BEARER_TOKEN; run with cargo test -- --ignored"]
    async fn test_async_run() {
        let client = setup_client().await;

        // Fire an async run for a quick command.
        let app = Application::builder("_integ_async_run_").command("echo async-hello").shell(true).build();

        let run_handle = client.run_app_nowait(&app, 30, 60).await.expect("run_app_nowait failed");

        assert!(!run_handle.app_name.is_empty(), "app_name must not be empty");
        assert!(!run_handle.proc_uid.is_empty(), "proc_uid must not be empty");

        // Wait for the command to finish (30 s budget, no stdout handler).
        let exit_code = run_handle.wait(None, 30).await.expect("AppRun::wait failed");

        // echo exits 0.
        assert_eq!(exit_code, Some(0), "async run of 'echo' should exit 0");
    }

    // -----------------------------------------------------------------------
    // 5. File operations: upload_file, download_file
    // -----------------------------------------------------------------------

    #[tokio::test]
    #[ignore = "requires a running App Mesh daemon and APPMESH_BEARER_TOKEN; run with cargo test -- --ignored"]
    async fn test_file_operations() {
        let client = setup_client().await;

        // Write a small temp file with known content.
        let mut upload_src = NamedTempFile::new().expect("failed to create temp upload file");
        let content = b"AppMesh Rust SDK integration test payload\n";
        upload_src.write_all(content).expect("write to temp file failed");
        upload_src.flush().unwrap();

        // Choose a unique remote path to avoid "file already exist" errors. It
        // must sit in the exchangeable work/share area: the daemon jails transfers there.
        let share_dir = std::env::var("APPMESH_TEST_WORK_SHARE").unwrap_or_else(|_| "/opt/appmesh/work/share".to_string());
        let remote_path = format!(
            "{}/appmesh_rust_integ_{}.txt",
            share_dir,
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
        );
        let remote_path = remote_path.as_str();

        // Upload.
        client.upload_file(upload_src.path().to_str().unwrap(), remote_path, false).await.expect("upload_file failed");

        // Download to a fresh temp file.
        let download_dst = NamedTempFile::new().expect("failed to create temp download file");
        client.download_file(remote_path, download_dst.path().to_str().unwrap(), false).await.expect("download_file failed");

        // Verify the downloaded content matches what we uploaded.
        let downloaded = std::fs::read(download_dst.path()).expect("failed to read downloaded file");
        assert_eq!(downloaded, content, "downloaded content does not match uploaded content");
    }
}
