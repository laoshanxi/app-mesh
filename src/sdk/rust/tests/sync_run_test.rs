
use appmesh::{
    AppMeshClient, AppMeshError, ClientBuilder, SYNC_RUN_OUTPUT_PAGE_BYTES, SYNC_RUN_TRUNCATED_RETENTION_SECONDS,
};
use mockito::{Matcher, Mock, Server, ServerOpts};
use std::sync::Arc;

fn create_test_client(server: &Server) -> Arc<AppMeshClient> {
    ClientBuilder::new().url(server.url()).danger_accept_invalid_certs(true).build().unwrap()
}

fn full_page(fill: u8) -> Vec<u8> {
    vec![fill; SYNC_RUN_OUTPUT_PAGE_BYTES]
}

#[tokio::test]
async fn first_page_over_ceiling_raises_without_paging() {
    let mut server = Server::new_with_opts_async(ServerOpts { assert_on_drop: true, ..Default::default() }).await;
    let mut mocks: Vec<Mock> = Vec::new();
    mocks.push(
        server
            .mock("POST", "/appmesh/apps/run")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_header("X-Output-Truncated", "1")
            .with_header("X-Output-Position", &SYNC_RUN_OUTPUT_PAGE_BYTES.to_string())
            .with_header("X-App-Name", "run-7")
            .with_body(full_page(b'a'))
            .expect(1)
            .create_async()
            .await,
    );
    server
        .mock("GET", "/appmesh/apps/run-7/output")
        .match_query(Matcher::Any)
        .with_status(200)
        .expect(0)
        .create_async()
        .await;
    server.mock("DELETE", "/appmesh/apps/run-7").with_status(200).expect(0).create_async().await;

    let client = create_test_client(&server);
    let ceiling = SYNC_RUN_OUTPUT_PAGE_BYTES as u64 - 10;
    let err = client.run_sync_with_max_output("cat big", 60, 120, Some(ceiling)).await.unwrap_err();
    assert!(
        matches!(err, AppMeshError::OutputLimitExceeded { max_output_bytes, ref app_name, .. } if max_output_bytes == ceiling && app_name == "run-7")
    );
    drop(mocks);
}

#[tokio::test]
async fn short_final_page_crossing_ceiling_raises_and_keeps_the_run() {
    let mut server = Server::new_with_opts_async(ServerOpts { assert_on_drop: true, ..Default::default() }).await;
    let mut mocks: Vec<Mock> = Vec::new();
    mocks.push(truncated_sync_run(&mut server, "run-8", full_page(b'a')).await);
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-8/output")
            .match_query(Matcher::UrlEncoded("stdout_position".into(), SYNC_RUN_OUTPUT_PAGE_BYTES.to_string()))
            .with_status(200)
            .with_body(vec![b'b'; 4 * SYNC_RUN_OUTPUT_PAGE_BYTES / 10])
            .expect(1)
            .create_async()
            .await,
    );
    server.mock("DELETE", "/appmesh/apps/run-8").with_status(200).expect(0).create_async().await;

    let client = create_test_client(&server);
    let ceiling = SYNC_RUN_OUTPUT_PAGE_BYTES as u64 + 10;
    let err = client.run_sync_with_max_output("cat big", 60, 120, Some(ceiling)).await.unwrap_err();
    assert!(
        matches!(err, AppMeshError::OutputLimitExceeded { max_output_bytes, ref app_name, .. } if max_output_bytes == ceiling && app_name == "run-8")
    );
    drop(mocks);
}

#[tokio::test]
async fn empty_final_page_is_still_under_ceiling() {
    let mut server = Server::new_with_opts_async(ServerOpts { assert_on_drop: true, ..Default::default() }).await;
    let mut mocks: Vec<Mock> = Vec::new();
    mocks.push(truncated_sync_run(&mut server, "run-9", full_page(b'a')).await);
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-9/output")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_body("")
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(server.mock("DELETE", "/appmesh/apps/run-9").with_status(200).expect(1).create_async().await);

    let client = create_test_client(&server);
    let ceiling = SYNC_RUN_OUTPUT_PAGE_BYTES as u64;
    let (_, output) = client.run_sync_with_max_output("cat big", 60, 120, Some(ceiling)).await.unwrap();
    assert_eq!(output.len(), ceiling as usize);
    drop(mocks);
}

#[tokio::test]
async fn exactly_at_ceiling_with_short_final_page_deletes_the_run() {
    let mut server = Server::new_with_opts_async(ServerOpts { assert_on_drop: true, ..Default::default() }).await;
    let mut mocks: Vec<Mock> = Vec::new();
    mocks.push(truncated_sync_run(&mut server, "run-10", full_page(b'a')).await);
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-10/output")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_body("tail")
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-10/output")
            .match_query(Matcher::UrlEncoded(
                "stdout_position".into(),
                (SYNC_RUN_OUTPUT_PAGE_BYTES + 4).to_string(),
            ))
            .with_status(200)
            .with_header("X-Output-Position", &(SYNC_RUN_OUTPUT_PAGE_BYTES + 4).to_string())
            .with_body("")
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(server.mock("DELETE", "/appmesh/apps/run-10").with_status(200).expect(1).create_async().await);

    let client = create_test_client(&server);
    let ceiling = SYNC_RUN_OUTPUT_PAGE_BYTES as u64 + 4;
    let (_, output) = client.run_sync_with_max_output("cat big", 60, 120, Some(ceiling)).await.unwrap();
    assert_eq!(output.len(), ceiling as usize);
    drop(mocks);
}

async fn truncated_sync_run(server: &mut Server, run_name: &str, first_page: Vec<u8>) -> Mock {
    server
        .mock("POST", "/appmesh/apps/run")
        .match_query(Matcher::UrlEncoded("sync".into(), "1".into()))
        .with_status(200)
        .with_header("X-Exit-Code", "0")
        .with_header("X-Output-Truncated", "1")
        .with_header("X-Output-Position", &SYNC_RUN_OUTPUT_PAGE_BYTES.to_string())
        .with_header("X-App-Name", run_name)
        .with_body(first_page)
        .expect(1)
        .create_async()
        .await
}
#[tokio::test]
async fn untruncated_run_keeps_legacy_return_value() {
    let mut server = Server::new_with_opts_async(ServerOpts { assert_on_drop: true, ..Default::default() }).await;
    let mut mocks: Vec<Mock> = Vec::new();
    mocks.push(
        server
            .mock("POST", "/appmesh/apps/run")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_header("X-Exit-Code", "3")
            .with_body("execution successful")
            .expect(1)
            .create_async()
            .await,
    );

    let client = create_test_client(&server);
    let (exit_code, output) = client.run_sync("echo hello", 60, 120).await.unwrap();
    assert_eq!(exit_code, Some(3));
    assert_eq!(output, "execution successful");
}

#[tokio::test]
async fn truncated_run_pages_follow_the_daemon_position_header() {
    let mut server = Server::new_with_opts_async(ServerOpts { assert_on_drop: true, ..Default::default() }).await;
    let mut mocks: Vec<Mock> = Vec::new();
    mocks.push(
        server
            .mock("POST", "/appmesh/apps/run")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_header("X-Exit-Code", "0")
            .with_header("X-Output-Truncated", "1")
            .with_header("X-Output-Position", &SYNC_RUN_OUTPUT_PAGE_BYTES.to_string())
            .with_header("X-App-Name", "run-1")
            .with_body(full_page(b'a'))
            .expect(1)
            .create_async()
            .await,
    );
    // Docker cursors advance more than the bytes returned, so the next request
    // must use the header position, not position + page bytes.
    let ns_cursor = (2 * SYNC_RUN_OUTPUT_PAGE_BYTES + 500) as i64;
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-1/output")
            .match_query(Matcher::UrlEncoded("stdout_position".into(), SYNC_RUN_OUTPUT_PAGE_BYTES.to_string()))
            .with_status(200)
            .with_header("X-Output-Position", &ns_cursor.to_string())
            .with_body(full_page(b'b'))
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-1/output")
            .match_query(Matcher::UrlEncoded("stdout_position".into(), ns_cursor.to_string()))
            .with_status(200)
            .with_header("X-Output-Position", &(ns_cursor + 4).to_string())
            .with_body("tail")
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-1/output")
            .match_query(Matcher::UrlEncoded("stdout_position".into(), (ns_cursor + 4).to_string()))
            .with_status(200)
            .with_header("X-Output-Position", &(ns_cursor + 4).to_string())
            .with_body("")
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(
        server
            .mock("DELETE", "/appmesh/apps/run-1")
            .with_status(200)
            .with_header("Content-Type", "application/json")
            .with_body("true")
            .expect(1)
            .create_async()
            .await,
    );

    let client = create_test_client(&server);
    let (exit_code, output) = client.run_sync("cat big", 60, 120).await.unwrap();
    assert_eq!(exit_code, Some(0));
    let mut expected = full_page(b'a');
    expected.extend(full_page(b'b'));
    expected.extend_from_slice(b"tail");
    assert_eq!(output.as_bytes(), expected.as_slice());
}

#[tokio::test]
async fn exactly_one_page_reads_one_empty_page() {
    let mut server = Server::new_with_opts_async(ServerOpts { assert_on_drop: true, ..Default::default() }).await;
    let mut mocks: Vec<Mock> = Vec::new();
    mocks.push(
        server
            .mock("POST", "/appmesh/apps/run")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_header("X-Output-Truncated", "1")
            .with_header("X-Output-Position", &SYNC_RUN_OUTPUT_PAGE_BYTES.to_string())
            .with_header("X-App-Name", "run-2")
            .with_body(full_page(b'x'))
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-2/output")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_body("")
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(
        server.mock("DELETE", "/appmesh/apps/run-2").with_status(404).with_body("false").expect(1).create_async().await,
    );

    let client = create_test_client(&server);
    let (exit_code, output) = client.run_sync("cat big", 60, 120).await.unwrap();
    assert_eq!(exit_code, None);
    assert_eq!(output.as_bytes(), full_page(b'x').as_slice());
}

#[tokio::test]
async fn multibyte_character_split_across_pages_is_kept() {
    let mut server = Server::new_with_opts_async(ServerOpts { assert_on_drop: true, ..Default::default() }).await;
    let mut mocks: Vec<Mock> = Vec::new();
    let mut first = full_page(b'a');
    first[SYNC_RUN_OUTPUT_PAGE_BYTES - 1] = "世".as_bytes()[0];
    mocks.push(
        server
            .mock("POST", "/appmesh/apps/run")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_header("X-Output-Truncated", "1")
            .with_header("X-Output-Position", &SYNC_RUN_OUTPUT_PAGE_BYTES.to_string())
            .with_header("X-App-Name", "run-3")
            .with_body(first)
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-3/output")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_body(&"世".as_bytes()[1..])
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-3/output")
            .match_query(Matcher::UrlEncoded(
                "stdout_position".into(),
                (SYNC_RUN_OUTPUT_PAGE_BYTES + 2).to_string(),
            ))
            .with_status(200)
            .with_header("X-Output-Position", &(SYNC_RUN_OUTPUT_PAGE_BYTES + 2).to_string())
            .with_body("")
            .expect(1)
            .create_async()
            .await,
    );

    let client = create_test_client(&server);
    let (_, output) = client.run_sync("cat big", 60, 120).await.unwrap();
    let mut expected = String::from_utf8(full_page(b'a')).unwrap();
    expected.pop();
    expected.push('世');
    assert_eq!(output, expected);
}

#[tokio::test]
async fn max_output_exceeded_errors_and_keeps_the_run() {
    let mut server = Server::new_with_opts_async(ServerOpts { assert_on_drop: true, ..Default::default() }).await;
    let mut mocks: Vec<Mock> = Vec::new();
    mocks.push(
        server
            .mock("POST", "/appmesh/apps/run")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_header("X-Output-Truncated", "1")
            .with_header("X-Output-Position", &SYNC_RUN_OUTPUT_PAGE_BYTES.to_string())
            .with_header("X-App-Name", "run-4")
            .with_body(full_page(b'a'))
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-4/output")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_body(full_page(b'b'))
            .expect(1)
            .create_async()
            .await,
    );

    let client = create_test_client(&server);
    let ceiling = SYNC_RUN_OUTPUT_PAGE_BYTES as u64 + 1024;
    let err = client.run_sync_with_max_output("cat big", 60, 120, Some(ceiling)).await.unwrap_err();
    match &err {
        AppMeshError::OutputLimitExceeded { max_output_bytes, app_name, retention_seconds } => {
            assert_eq!(*max_output_bytes, ceiling);
            assert_eq!(app_name, "run-4");
            assert_eq!(*retention_seconds, SYNC_RUN_TRUNCATED_RETENTION_SECONDS);
        }
        other => panic!("unexpected error: {:?}", other),
    }
    assert!(err.to_string().contains(&format!("max_output_bytes={}", ceiling)), "{}", err);
    assert!(
        err.to_string().contains(&format!("application 'run-4' for {} seconds", SYNC_RUN_TRUNCATED_RETENTION_SECONDS)),
        "{}",
        err
    );
}

#[tokio::test]
async fn max_output_not_exceeded_still_deletes_the_run() {
    let mut server = Server::new_with_opts_async(ServerOpts { assert_on_drop: true, ..Default::default() }).await;
    let mut mocks: Vec<Mock> = Vec::new();
    mocks.push(
        server
            .mock("POST", "/appmesh/apps/run")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_header("X-Output-Truncated", "1")
            .with_header("X-Output-Position", &SYNC_RUN_OUTPUT_PAGE_BYTES.to_string())
            .with_header("X-App-Name", "run-5")
            .with_body(full_page(b'a'))
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-5/output")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_body("tail")
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-5/output")
            .match_query(Matcher::UrlEncoded(
                "stdout_position".into(),
                (SYNC_RUN_OUTPUT_PAGE_BYTES + 4).to_string(),
            ))
            .with_status(200)
            .with_header("X-Output-Position", &(SYNC_RUN_OUTPUT_PAGE_BYTES + 4).to_string())
            .with_body("")
            .expect(1)
            .create_async()
            .await,
    );

    let client = create_test_client(&server);
    let (_, output) =
        client.run_sync_with_max_output("cat big", 60, 120, Some(SYNC_RUN_OUTPUT_PAGE_BYTES as u64 + 1024)).await.unwrap();
    assert_eq!(output.len(), SYNC_RUN_OUTPUT_PAGE_BYTES + 4);
}

#[tokio::test]
async fn failed_run_delete_is_tolerated() {
    let mut server = Server::new_with_opts_async(ServerOpts { assert_on_drop: true, ..Default::default() }).await;
    let mut mocks: Vec<Mock> = Vec::new();
    mocks.push(
        server
            .mock("POST", "/appmesh/apps/run")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_header("X-Output-Truncated", "1")
            .with_header("X-Output-Position", &SYNC_RUN_OUTPUT_PAGE_BYTES.to_string())
            .with_header("X-App-Name", "run-6")
            .with_body(full_page(b'a'))
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-6/output")
            .match_query(Matcher::Any)
            .with_status(200)
            .with_body("tail")
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-6/output")
            .match_query(Matcher::UrlEncoded(
                "stdout_position".into(),
                (SYNC_RUN_OUTPUT_PAGE_BYTES + 4).to_string(),
            ))
            .with_status(200)
            .with_header("X-Output-Position", &(SYNC_RUN_OUTPUT_PAGE_BYTES + 4).to_string())
            .with_body("")
            .expect(1)
            .create_async()
            .await,
    );

    let client = create_test_client(&server);
    let (_, output) = client.run_sync("cat big", 60, 120).await.unwrap();
    assert_eq!(output.len(), SYNC_RUN_OUTPUT_PAGE_BYTES + 4);
}

#[tokio::test]
async fn missing_position_header_falls_back_to_page_length() {
    let mut server = Server::new_with_opts_async(ServerOpts { assert_on_drop: true, ..Default::default() }).await;
    let mut mocks: Vec<Mock> = Vec::new();
    mocks.push(truncated_sync_run(&mut server, "run-11", full_page(b'a')).await);
    // Continuation page without X-Output-Position: the client advances by page length.
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-11/output")
            .match_query(Matcher::UrlEncoded("stdout_position".into(), SYNC_RUN_OUTPUT_PAGE_BYTES.to_string()))
            .with_status(200)
            .with_body("tail")
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(
        server
            .mock("GET", "/appmesh/apps/run-11/output")
            .match_query(Matcher::UrlEncoded(
                "stdout_position".into(),
                (SYNC_RUN_OUTPUT_PAGE_BYTES + 4).to_string(),
            ))
            .with_status(200)
            .with_header("X-Output-Position", &(SYNC_RUN_OUTPUT_PAGE_BYTES + 4).to_string())
            .with_body("")
            .expect(1)
            .create_async()
            .await,
    );
    mocks.push(server.mock("DELETE", "/appmesh/apps/run-11").with_status(200).expect(1).create_async().await);

    let client = create_test_client(&server);
    let (_, output) = client.run_sync("cat big", 60, 120).await.unwrap();
    assert_eq!(output.len(), SYNC_RUN_OUTPUT_PAGE_BYTES + 4);
    drop(mocks);
}

#[tokio::test]
async fn sync_run_non_200_returns_request_failed() {
    let mut server = Server::new_with_opts_async(ServerOpts { assert_on_drop: true, ..Default::default() }).await;
    let _m1 = server
        .mock("POST", "/appmesh/apps/run")
        .match_query(Matcher::Any)
        .with_status(500)
        .with_body("daemon boom")
        .expect(1)
        .create_async()
        .await;
    let _m2 = server
        .mock("POST", "/appmesh/apps/run")
        .match_query(Matcher::Any)
        .with_status(428)
        .with_body("precondition required")
        .expect(1)
        .create_async()
        .await;

    let client = create_test_client(&server);
    let err = client.run_sync("echo hi", 60, 120).await.unwrap_err();
    assert!(
        matches!(err, AppMeshError::RequestFailed { status, ref message } if status.as_u16() == 500 && message == "daemon boom")
    );

    let err = client.run_sync("echo hi", 60, 120).await.unwrap_err();
    assert!(
        matches!(err, AppMeshError::RequestFailed { status, ref message } if status.as_u16() == 428 && message == "precondition required")
    );
}

#[tokio::test]
async fn untruncated_max_output_enforced_by_byte_length() {
    let mut server = Server::new_with_opts_async(ServerOpts { assert_on_drop: true, ..Default::default() }).await;
    let _m = server
        .mock("POST", "/appmesh/apps/run")
        .match_query(Matcher::Any)
        .with_status(200)
        .with_header("X-Exit-Code", "0")
        .with_body("café")
        .expect(2)
        .create_async()
        .await;

    let client = create_test_client(&server);
    let err = client.run_sync_with_max_output("echo cafe", 60, 120, Some(4)).await.unwrap_err();
    assert!(matches!(
        err,
        AppMeshError::OutputLimitExceeded { max_output_bytes: 4, ref app_name, retention_seconds: 0 } if app_name.is_empty()
    ));
    let display = err.to_string();
    assert!(display.contains("max_output_bytes=4"), "{}", display);
    assert!(!display.contains("readable on application"), "{}", display);

    let (code, out) = client.run_sync_with_max_output("echo cafe", 60, 120, Some(5)).await.unwrap();
    assert_eq!(code, Some(0));
    assert_eq!(out, "café");
}

#[tokio::test]
async fn unsubscribe_and_cancel_task_surface_http_errors() {
    let mut server = Server::new_with_opts_async(ServerOpts { assert_on_drop: true, ..Default::default() }).await;
    let _u_ok = server
        .mock("DELETE", "/appmesh/apps/subscribe")
        .match_query(Matcher::UrlEncoded("subscription_id".into(), "s1".into()))
        .with_status(200)
        .expect(1)
        .create_async()
        .await;
    let _u_404 = server
        .mock("DELETE", "/appmesh/apps/subscribe")
        .match_query(Matcher::UrlEncoded("subscription_id".into(), "s2".into()))
        .with_status(404)
        .expect(1)
        .create_async()
        .await;
    let _u_401 = server
        .mock("DELETE", "/appmesh/apps/subscribe")
        .match_query(Matcher::UrlEncoded("subscription_id".into(), "s3".into()))
        .with_status(401)
        .with_body("denied")
        .expect(1)
        .create_async()
        .await;

    let _c_ok = server.mock("DELETE", "/appmesh/apps/t1/task").with_status(200).expect(1).create_async().await;
    let _c_208 = server.mock("DELETE", "/appmesh/apps/t2/task").with_status(208).expect(1).create_async().await;
    let _c_404 = server.mock("DELETE", "/appmesh/apps/t3/task").with_status(404).expect(1).create_async().await;
    let _c_500 =
        server.mock("DELETE", "/appmesh/apps/t4/task").with_status(500).with_body("boom").expect(1).create_async().await;

    let client = create_test_client(&server);
    assert!(client.unsubscribe("s1").await.unwrap());
    assert!(!client.unsubscribe("s2").await.unwrap());
    let err = client.unsubscribe("s3").await.unwrap_err();
    assert!(
        matches!(err, AppMeshError::RequestFailed { status, ref message } if status.as_u16() == 401 && message == "denied")
    );

    assert!(client.cancel_task("t1").await.unwrap());
    assert!(!client.cancel_task("t2").await.unwrap());
    assert!(!client.cancel_task("t3").await.unwrap());
    let err = client.cancel_task("t4").await.unwrap_err();
    assert!(
        matches!(err, AppMeshError::RequestFailed { status, ref message } if status.as_u16() == 500 && message == "boom")
    );
}
