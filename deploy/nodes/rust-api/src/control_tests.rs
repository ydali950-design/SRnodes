use super::*;

async fn send_report(
    api: &NodeApi,
    kind: usize,
    cancel: &CancellationToken,
) -> Result<(), ApiError> {
    match kind {
        0 => {
            api.alive_ip(
                &[AliveIp {
                    ip: "2001:db8::7".parse().unwrap(),
                    user_id: 901,
                }],
                cancel,
            )
            .await
        }
        1 => {
            api.detect_log(
                &[DetectLog {
                    list_id: 42,
                    user_id: 901,
                }],
                cancel,
            )
            .await
        }
        2 => {
            api.node_status(
                &NodeStatus::new("123.45", "0.12 0.34 0.56\n").unwrap(),
                cancel,
            )
            .await
        }
        _ => panic!("invalid synthetic report kind"),
    }
}

fn request_parts(request: &[u8]) -> (&str, &[u8]) {
    let end = request
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .unwrap();
    (
        std::str::from_utf8(&request[..end])
            .unwrap()
            .lines()
            .next()
            .unwrap(),
        &request[end + 4..],
    )
}

#[tokio::test]
async fn rule_reads_keep_exact_paths_query_and_object_arrays() {
    for (relay, path, body) in [
        (
            false,
            "GET /mod_mu/func/detect_rules?key=synthetic-key-%26%3D123 HTTP/1.1",
            r#"{"ret":1,"data":[{"id":42,"type":1,"regex":"synthetic-rule"}]}"#,
        ),
        (
            true,
            "GET /mod_mu/func/relay_rules?node_id=17&key=synthetic-key-%26%3D123 HTTP/1.1",
            r#"{"ret":1,"data":[{"id":7,"user_id":0,"dist_ip":"192.0.2.7","port":0,"priority":1}]}"#,
        ),
    ] {
        let mut server = fixture(response(200, body), Duration::ZERO).await;
        let cancel = CancellationToken::new();
        let result = if relay {
            server.api.relay_rules(&cancel).await
        } else {
            server.api.detect_rules(&cancel).await
        }
        .unwrap();
        assert_eq!(
            result.as_value(),
            &serde_json::from_str::<Value>(body).unwrap()["data"]
        );
        let request = server.requests.recv().await.unwrap();
        let (line, payload) = request_parts(&request);
        assert_eq!(line, path);
        assert!(payload.is_empty());
        assert_eq!(server.count.load(Ordering::SeqCst), 1);
    }
    for data in [
        "null",
        "{}",
        "[1]",
        "[[]]",
        "[null]",
        "\"synthetic-secret\"",
    ] {
        let body = format!(r#"{{"ret":1,"data":{data}}}"#);
        let server = fixture(response(200, &body), Duration::ZERO).await;
        assert!(matches!(
            server.api.detect_rules(&CancellationToken::new()).await,
            Err(ApiError::InvalidResponse)
        ));
        assert!(matches!(
            server.api.relay_rules(&CancellationToken::new()).await,
            Err(ApiError::InvalidResponse)
        ));
    }
    let body = format!(
        r#"{{"ret":1,"data":[{}]}}"#,
        vec!["{}"; MAX_CONTROL_ROWS + 1].join(",")
    );
    let server = fixture(response(200, &body), Duration::ZERO).await;
    assert!(matches!(
        server.api.detect_rules(&CancellationToken::new()).await,
        Err(ApiError::InvalidResponse)
    ));
}

#[tokio::test]
async fn control_posts_preserve_exact_json_and_legacy_node_id_query() {
    for (kind, path, expected) in [
        (
            0,
            "users/aliveip",
            br#"{"data":[{"ip":"2001:db8::7","user_id":901}]}"#.as_slice(),
        ),
        (
            1,
            "users/detectlog",
            br#"{"data":[{"list_id":42,"user_id":901}]}"#.as_slice(),
        ),
        (
            2,
            "nodes/17/info",
            br#"{"uptime":"123.45","load":"0.12 0.34 0.56\n"}"#.as_slice(),
        ),
    ] {
        let mut server = fixture(response(200, r#"{"ret":1,"data":"ok"}"#), Duration::ZERO).await;
        send_report(&server.api, kind, &CancellationToken::new())
            .await
            .unwrap();
        let request = server.requests.recv().await.unwrap();
        let (line, payload) = request_parts(&request);
        assert_eq!(
            line,
            format!("POST /mod_mu/{path}?node_id=17&key=synthetic-key-%26%3D123 HTTP/1.1")
        );
        assert_eq!(payload, expected);
        assert_eq!(server.count.load(Ordering::SeqCst), 1);
    }
    let mut server = fixture(response(200, r#"{"ret":1,"data":"ok"}"#), Duration::ZERO).await;
    server
        .api
        .alive_ip(&[], &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(
        request_parts(&server.requests.recv().await.unwrap()).1,
        br#"{"data":[]}"#
    );
    server
        .api
        .detect_log(&[], &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(
        request_parts(&server.requests.recv().await.unwrap()).1,
        br#"{"data":[]}"#
    );
}

#[tokio::test]
async fn each_control_post_is_sent_once_on_http_failure_or_lost_response() {
    for kind in 0..3 {
        let mut rejected =
            fixture(response(503, "synthetic-private-response"), Duration::ZERO).await;
        let result = send_report(&rejected.api, kind, &CancellationToken::new()).await;
        assert_eq!(result, Err(ApiError::HttpStatus(503)));
        assert!(!format!("{result:?}").contains("synthetic"));
        assert!(!request_parts(&rejected.requests.recv().await.unwrap())
            .1
            .is_empty());
        assert_eq!(rejected.count.load(Ordering::SeqCst), 1);

        let mut lost = fixture(String::new(), Duration::ZERO).await;
        assert!(matches!(
            send_report(&lost.api, kind, &CancellationToken::new()).await,
            Err(ApiError::Connection | ApiError::Transport)
        ));
        assert!(!request_parts(&lost.requests.recv().await.unwrap())
            .1
            .is_empty());
        assert_eq!(lost.count.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn each_control_post_cancels_after_complete_body_without_replay() {
    for kind in 0..3 {
        let mut server = fixture(
            response(200, r#"{"ret":1,"data":"ok"}"#),
            Duration::from_secs(5),
        )
        .await;
        let cancel = CancellationToken::new();
        let request = send_report(&server.api, kind, &cancel);
        tokio::pin!(request);
        tokio::select! {
            result = &mut request => panic!("request finished before cancellation: {result:?}"),
            body = server.requests.recv() => {
                assert!(!request_parts(&body.unwrap()).1.is_empty());
                cancel.cancel();
            }
        }
        assert_eq!(request.await, Err(ApiError::Cancelled));
        assert_eq!(server.count.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn control_posts_require_exact_success_envelope() {
    for body in [
        r#"{"ret":1,"data":null}"#,
        r#"{"ret":1,"data":true}"#,
        r#"{"ret":1,"data":"pong"}"#,
        r#"{"ret":1}"#,
        r#"{"ret":1,"data":"ok","data":"ok"}"#,
        "<html>synthetic-private-response</html>",
    ] {
        let server = fixture(response(200, body), Duration::ZERO).await;
        for kind in 0..3 {
            assert_eq!(
                send_report(&server.api, kind, &CancellationToken::new()).await,
                Err(ApiError::InvalidResponse)
            );
        }
    }
    let server = fixture(response(200, r#"{"ret":0}"#), Duration::ZERO).await;
    for kind in 0..3 {
        assert_eq!(
            send_report(&server.api, kind, &CancellationToken::new()).await,
            Err(ApiError::Rejected)
        );
    }
}

#[tokio::test]
async fn invalid_report_id_count_or_size_is_rejected_before_network() {
    let server = fixture(response(200, r#"{"ret":1,"data":"ok"}"#), Duration::ZERO).await;
    let cancel = CancellationToken::new();
    for user_id in [0, i32::MAX as u64 + 1] {
        assert_eq!(
            server
                .api
                .alive_ip(
                    &[AliveIp {
                        ip: "127.0.0.1".parse().unwrap(),
                        user_id
                    }],
                    &cancel
                )
                .await,
            Err(ApiError::InvalidRequest)
        );
        assert_eq!(
            server
                .api
                .detect_log(
                    &[DetectLog {
                        list_id: 1,
                        user_id
                    }],
                    &cancel
                )
                .await,
            Err(ApiError::InvalidRequest)
        );
    }
    for list_id in [0, i64::MAX as u64 + 1] {
        assert_eq!(
            server
                .api
                .detect_log(
                    &[DetectLog {
                        list_id,
                        user_id: 1
                    }],
                    &cancel
                )
                .await,
            Err(ApiError::InvalidRequest)
        );
    }
    let rows: Vec<_> = (0..=MAX_CONTROL_ROWS)
        .map(|_| AliveIp {
            ip: "127.0.0.1".parse().unwrap(),
            user_id: 1,
        })
        .collect();
    assert_eq!(
        server.api.alive_ip(&rows, &cancel).await,
        Err(ApiError::InvalidRequest)
    );
    let rows: Vec<_> = (0..=MAX_CONTROL_ROWS)
        .map(|_| DetectLog {
            list_id: 1,
            user_id: 1,
        })
        .collect();
    assert_eq!(
        server.api.detect_log(&rows, &cancel).await,
        Err(ApiError::InvalidRequest)
    );
    assert_eq!(
        server
            .api
            .request(
                Method::POST,
                "users/aliveip",
                true,
                Some(vec![0; MAX_REQUEST_BYTES + 1]),
                &cancel
            )
            .await,
        Err(ApiError::InvalidRequest)
    );
    assert_eq!(server.count.load(Ordering::SeqCst), 0);
    cancel.cancel();
    for kind in 0..3 {
        assert_eq!(
            send_report(&server.api, kind, &cancel).await,
            Err(ApiError::Cancelled)
        );
    }
    assert_eq!(server.count.load(Ordering::SeqCst), 0);
}

#[test]
fn report_numeric_and_storage_bounds_preserve_valid_values() {
    let alive = reports::alive_payload(&[AliveIp {
        ip: "192.0.2.7".parse().unwrap(),
        user_id: i32::MAX as u64,
    }])
    .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&alive).unwrap()["data"][0]["user_id"],
        i32::MAX
    );
    let detect = reports::detect_payload(&[DetectLog {
        list_id: i64::MAX as u64,
        user_id: i32::MAX as u64,
    }])
    .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&detect).unwrap()["data"][0]["list_id"],
        i64::MAX
    );
    for uptime in [
        "",
        "-1",
        "NaN",
        "inf",
        "1e999",
        "1e39",
        "123\n",
        "synthetic-private-value",
    ] {
        assert!(matches!(
            NodeStatus::new(uptime, "0 0 0"),
            Err(ApiError::InvalidRequest)
        ));
    }
    for load in [
        "",
        "0 0",
        "0 0 0 0",
        "-1 0 0",
        "NaN 0 0",
        "0 inf 0",
        "0 0 synthetic-private-value",
        "12345678901234567890123456789 0 0 0",
    ] {
        assert!(matches!(
            NodeStatus::new("1", load),
            Err(ApiError::InvalidRequest)
        ));
    }
    assert!(NodeStatus::new("0", "0.00 0.00 0.00").is_ok());
    assert!(NodeStatus::new("3.4e38", "0.00 0.00 0.00\n").is_ok());
}

#[test]
fn duplicate_keys_are_rejected_at_every_depth_before_value_construction() {
    for body in [
        r#"{"ret":1,"data":{"id":1,"id":2}}"#,
        r#"{"ret":1,"data":[{"id":1,"\u0069d":2}]}"#,
        r#"{"ret":1,"data":[],"extra":{"deep":[{"x":1,"x":2}]}}"#,
        r#"{"ret":1,"data":[],"extra":1,"extra":2}"#,
        r#"{"ret":1.0,"data":[]}"#,
    ] {
        assert_eq!(envelope(body.as_bytes()), Err(ApiError::InvalidResponse));
    }
    let exact =
        envelope(br#"{"ret":1,"data":{"id":1,"ID":2,"nested":[null,true,false,-1,1.25,"value"]}}"#)
            .unwrap();
    assert_eq!(exact["id"], 1);
    assert_eq!(exact["ID"], 2);
    assert_eq!(exact["nested"][4], 1.25);
    let too_deep = format!(
        r#"{{"ret":1,"data":{}null{}}}"#,
        "[".repeat(130),
        "]".repeat(130)
    );
    assert_eq!(
        envelope(too_deep.as_bytes()),
        Err(ApiError::InvalidResponse)
    );
}
