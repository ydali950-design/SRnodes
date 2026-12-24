use super::*;
use serde_json::json;

fn rules(values: serde_json::Value) -> AuditRules {
    AuditRules::from_api(&values).unwrap()
}

fn decode_hex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            ((char::from(pair[0]).to_digit(16).unwrap() << 4)
                | char::from(pair[1]).to_digit(16).unwrap()) as u8
        })
        .collect()
}

#[tokio::test]
async fn python_reference_covers_every_byte_and_approved_syntax() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/python_reference.py");
    let output = std::process::Command::new("python3")
        .arg(script)
        .output()
        .expect("test environment requires Python3");
    assert!(output.status.success());
    let reference: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    for row in reference["repr"].as_array().unwrap() {
        let bytes = decode_hex(row["hex"].as_str().unwrap());
        assert_eq!(python_bytes_repr(&bytes), row["text"].as_str().unwrap());
        assert_eq!(
            lowercase_hex(&bytes),
            row["hex"].as_str().unwrap().as_bytes()
        );
    }
    let cancel = CancellationToken::new();
    for row in reference["matches"].as_array().unwrap() {
        let bytes = decode_hex(row["hex"].as_str().unwrap());
        for (kind, key) in [(1, "text"), (2, "bytes")] {
            let matcher = AuditMatcher::new(&rules(
                json!([{"id": 7, "type": kind, "regex": row["pattern"]}]),
            ))
            .unwrap();
            let actual = matcher.check(&bytes, &cancel).await.unwrap().is_some();
            assert_eq!(
                actual,
                row[key].as_bool().unwrap(),
                "pattern={} kind={kind}",
                row["pattern"]
            );
        }
    }
}

#[tokio::test]
async fn text_precedes_hex_and_first_actual_match_is_reported() {
    let matcher = AuditMatcher::new(&rules(json!([
        {"id": 1, "type": 2, "regex": "68656c6c6f"},
        {"id": 2, "type": 1, "regex": "never"},
        {"id": 3, "type": 1, "regex": "^b'hello'$"},
        {"id": 4, "type": 1, "regex": "hello"}
    ])))
    .unwrap();
    let cancel = CancellationToken::new();
    assert_eq!(matcher.check(b"hello", &cancel).await, Ok(Some(3)));
    assert_eq!(matcher.check(b"other", &cancel).await, Ok(None));
    let hex = AuditMatcher::new(&rules(json!([{"id": 9, "type": 2, "regex": "^00ff$"}]))).unwrap();
    assert_eq!(hex.check(&[0, 255], &cancel).await, Ok(Some(9)));
    let zero_width =
        AuditMatcher::new(&rules(json!([{"id": 10, "type": 1, "regex": ""}]))).unwrap();
    assert_eq!(zero_width.check(b"", &cancel).await, Ok(Some(10)));
}

#[test]
fn unsupported_syntax_rejects_the_entire_set() {
    for expression in [
        r"(a)\1",
        r"(?<=a)b",
        r"(?P<name>a)",
        r"\B",
        r"\Z",
        r"\u0061",
        r"\x80",
        "a++",
        "(?x)a",
        "[a&&b]",
        "é",
    ] {
        let value = rules(json!([
            {"id": 1, "type": 1, "regex": "valid"},
            {"id": 2, "type": 1, "regex": expression}
        ]));
        assert!(
            matches!(
                AuditMatcher::new(&value),
                Err(RuntimeNetError::AuditUnsupported)
            ),
            "{expression}"
        );
    }
    let excessive = rules(json!([{"id": 1, "type": 1, "regex": "a{129}"}]));
    assert!(matches!(
        AuditMatcher::new(&excessive),
        Err(RuntimeNetError::Limit)
    ));
}

#[tokio::test]
async fn angle_escapes_outside_classes_reject_updates_for_text_and_hex() {
    let active =
        AuditMatcher::new(&rules(json!([{"id": 1, "type": 1, "regex": "hello"}]))).unwrap();
    let cancel = CancellationToken::new();
    for kind in [1, 2] {
        for expression in [r"\<", r"\>", r"\<hello\>"] {
            let update = rules(json!([
                {"id": 2, "type": 1, "regex": "valid"},
                {"id": 3, "type": kind, "regex": expression}
            ]));
            assert!(matches!(
                AuditMatcher::new(&update),
                Err(RuntimeNetError::AuditUnsupported)
            ));
            assert_eq!(active.check(b"hello", &cancel).await, Ok(Some(1)));
        }
    }
}

#[tokio::test]
async fn input_work_and_compile_budgets_are_errors() {
    let cancel = CancellationToken::new();
    let matcher = AuditMatcher::new(&rules(json!([{"id": 1, "type": 1, "regex": "a"}]))).unwrap();
    assert_eq!(
        matcher
            .check(&vec![0; MAX_DECODE_BUFFER + 1], &cancel)
            .await,
        Err(RuntimeNetError::Limit)
    );
    let many: Vec<_> = (1..=129)
        .map(|id| json!({"id":id,"type":1,"regex":"a"}))
        .collect();
    let matcher = AuditMatcher::new(&rules(json!(many))).unwrap();
    assert_eq!(
        matcher.check(&vec![0; MAX_DECODE_BUFFER], &cancel).await,
        Err(RuntimeNetError::Limit)
    );
    let patterns: Vec<_> = (1..=40)
        .map(|id| json!({"id":id,"type":1,"regex":"a".repeat(2000)}))
        .collect();
    assert!(matches!(
        AuditMatcher::new(&rules(json!(patterns))),
        Err(RuntimeNetError::Limit)
    ));
}

#[tokio::test]
async fn pre_cancelled_work_is_not_started() {
    let matcher = AuditMatcher::new(&rules(json!([{"id": 1, "type": 1, "regex": ""}]))).unwrap();
    let cancel = CancellationToken::new();
    cancel.cancel();
    assert_eq!(
        matcher.check(b"hello", &cancel).await,
        Err(RuntimeNetError::Cancelled)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_keeps_permit_until_cpu_work_really_finishes() {
    let pool = Arc::new(Semaphore::new(1));
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    let task_pool = pool.clone();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let task = tokio::spawn(async move {
        run_with_pool(&task_cancel, task_pool, move |_| {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            Ok(())
        })
        .await
    });
    entered_rx.await.unwrap();
    cancel.cancel();
    assert_eq!(task.await.unwrap(), Err(RuntimeNetError::Cancelled));
    assert_eq!(pool.available_permits(), 0);
    release_tx.send(()).unwrap();
    let permit = tokio::time::timeout(Duration::from_secs(1), pool.acquire())
        .await
        .unwrap()
        .unwrap();
    drop(permit);
    assert_eq!(pool.available_permits(), 1);
}

#[tokio::test]
async fn execution_failure_is_propagated_as_error() {
    let cancel = CancellationToken::new();
    // The upstream engine's own backtrack-limit fixture. Constructing this
    // private value bypasses syntax admission only to test real engine errors.
    let expression = RegexBuilder::new(r"(?i)(a|b|ab)*(?>c)")
        .bytes_mode(BytesMode::Ascii)
        .backtrack_limit(1)
        .seek(false)
        .build()
        .unwrap();
    let matcher = AuditMatcher {
        rules: Arc::new(vec![CompiledRule {
            id: 1,
            kind: AuditKind::Hex,
            expression,
        }]),
    };
    assert_eq!(
        matcher.check(&[0xab; 32], &cancel).await,
        Err(RuntimeNetError::AuditExecution)
    );
}
