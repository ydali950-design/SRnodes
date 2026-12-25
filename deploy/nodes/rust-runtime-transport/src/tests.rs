use super::*;
use jz_node_config::{AuditRules, MuTemplate, NodeSnapshot};
use jz_runtime_core::AccountRegistry;
use serde_json::json;

pub(crate) fn setup() -> (AccountRegistry, NodeSnapshot, SessionContext) {
    let snapshot = NodeSnapshot::from_api(
        &json!({"node_speedlimit":0,"traffic_rate":1,"mu_only":-1,"sort":0}),
        &json!([{"id":7,"port":31007,"passwd":"synthetic-transport-password",
            "method":"chacha20-ietf","protocol":"auth_aes128_md5","obfs":"tls1.2_ticket_auth",
            "protocol_param":"","obfs_param":"","forbidden_ip":"192.0.2.0/24","forbidden_port":"25",
            "disconnect_ip":"","is_multi_user":0,"node_speedlimit":0,"u":0,"d":0}]),
        &MuTemplate::new("%5m%id.%suffix", "fixture.test").unwrap(),
    )
    .unwrap();
    let mut registry = AccountRegistry::new().unwrap();
    let accounts = registry.apply(&snapshot).unwrap().accounts;
    let config = snapshot.listeners()[0].clone();
    let services = Arc::new(
        Services::new(
            DnsResolver::with_server_addresses_and_ipv6(
                ["127.0.0.1:5353".parse().unwrap(); 2],
                false,
            )
            .unwrap(),
            4,
            4,
        )
        .unwrap(),
    );
    let security = ListenerSecurity::new(
        &config,
        snapshot.users(),
        1,
        services.clock.now().unwrap().unix_seconds,
    )
    .unwrap();
    let view = Arc::new(
        ListenerView::new(
            config,
            security,
            accounts,
            AuditMatcher::new(&AuditRules::from_api(&json!([])).unwrap()).unwrap(),
            CancellationToken::new(),
        )
        .unwrap(),
    );
    let session =
        SessionContext::authenticated(view, services, 7, "127.0.0.1:42001".parse().unwrap())
            .unwrap();
    (registry, snapshot, session)
}

#[tokio::test]
async fn revoked_account_cancels_new_admission_without_cancelling_listener() {
    let (mut registry, _, session) = setup();
    assert!(registry.retire_all().unwrap().data.is_empty());
    let error = SessionContext::authenticated(
        session.view.clone(),
        session.services.clone(),
        7,
        session.peer,
    )
    .err()
    .expect("revoked account must not create a session");
    assert!(matches!(error, TransportError::Cancelled));
    assert_eq!(error.outcome(), ConnectionOutcome::Cancelled);
    assert!(!session.view.cancel.is_cancelled());
    let counters = session.user.meter.snapshot().unwrap();
    assert_eq!((counters.u, counters.d), (0, 0));
}

fn assert_admission_identity_failure(id: u32, port: u16, revoked: bool) {
    let (mut registry, _, session) = setup();
    let mut accounts = (*session.view.accounts).clone();
    let account = accounts.get_mut(&7).unwrap();
    let config = Arc::make_mut(&mut account.config);
    config.id = id;
    config.port = port;
    let view = Arc::new(
        session
            .view
            .refresh(
                session.view.security.clone(),
                Arc::new(accounts),
                session.view.audit.clone(),
            )
            .unwrap(),
    );
    if revoked {
        registry.retire_all().unwrap();
    }
    let error = SessionContext::authenticated(view, session.services.clone(), 7, session.peer)
        .err()
        .expect("mismatched identity must not create a session");
    assert!(matches!(error, TransportError::Identity));
    assert_eq!(error.outcome(), ConnectionOutcome::Failure);
    assert!(!session.view.cancel.is_cancelled());
    let counters = session.user.meter.snapshot().unwrap();
    assert_eq!((counters.u, counters.d), (0, 0));
}

#[tokio::test]
async fn active_account_id_mismatch_remains_admission_failure() {
    assert_admission_identity_failure(8, 31007, false);
}

#[tokio::test]
async fn active_account_port_mismatch_remains_admission_failure() {
    assert_admission_identity_failure(7, 31008, false);
}

#[tokio::test]
async fn identity_mismatch_takes_precedence_over_account_revocation() {
    assert_admission_identity_failure(8, 31007, true);
    assert_admission_identity_failure(7, 31008, true);
}

#[test]
fn ordinary_io_permission_denial_remains_failure_and_hides_error_text() {
    let error = TransportError::from(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "synthetic-private-error-text",
    ));
    assert!(matches!(
        error,
        TransportError::Io(std::io::ErrorKind::PermissionDenied)
    ));
    assert_eq!(error.outcome(), ConnectionOutcome::Failure);
    assert_eq!(error.to_string(), "transport_io_PermissionDenied");
}

#[test]
fn admission_io_errors_preserve_their_kind_without_becoming_cancellation() {
    for kind in [
        std::io::ErrorKind::Other,
        std::io::ErrorKind::PermissionDenied,
        std::io::ErrorKind::TimedOut,
    ] {
        let error = TransportError::from(AccountAdmissionError::Io(kind));
        assert!(matches!(error, TransportError::Io(actual) if actual == kind));
        assert_eq!(error.outcome(), ConnectionOutcome::Failure);
    }
}

#[tokio::test]
async fn account_revocation_cancels_pending_work_without_listener_replacement() {
    let (mut registry, _, session) = setup();
    let task_session = session.clone();
    let task = tokio::spawn(async move {
        task_session
            .guard(std::future::pending::<Result<(), TransportError>>())
            .await
    });
    registry.retire_all().unwrap();
    let error = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(matches!(error, TransportError::Cancelled));
    assert_eq!(error.outcome(), ConnectionOutcome::Cancelled);
    assert!(!session.view.cancel.is_cancelled());
}

#[tokio::test]
async fn already_revoked_account_cancels_before_polling_operation() {
    let (mut registry, _, session) = setup();
    registry.retire_all().unwrap();
    let error = session
        .guard(async {
            panic!("revoked operation must not be polled");
            #[allow(unreachable_code)]
            Ok::<(), TransportError>(())
        })
        .await
        .unwrap_err();
    assert!(matches!(error, TransportError::Cancelled));
    assert_eq!(error.outcome(), ConnectionOutcome::Cancelled);
    assert!(!session.view.cancel.is_cancelled());
}

#[tokio::test]
async fn account_retired_during_operation_is_cancelled_before_returning_result() {
    let (mut registry, _, session) = setup();
    let error = session
        .guard(async {
            registry.retire_all().unwrap();
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(matches!(error, TransportError::Cancelled));
    assert_eq!(error.outcome(), ConnectionOutcome::Cancelled);
    assert!(!session.view.cancel.is_cancelled());
}

#[tokio::test]
async fn listener_replacement_cancels_work_even_when_logical_account_survives() {
    let (_registry, _, session) = setup();
    session.view.cancel.cancel();
    assert!(session.account.ensure_active().is_ok());
    assert!(matches!(
        session.guard(async { Ok(()) }).await,
        Err(TransportError::Cancelled)
    ));
}

#[tokio::test]
async fn policy_uses_resolved_destination_and_audit_logs_only_real_rule() {
    let (_registry, _, mut session) = setup();
    let header = TargetHeader {
        address: jz_node_config::header::TargetAddress::Ip("192.0.2.8".parse().unwrap()),
        port: 443,
        connect_type: jz_node_config::header::ConnectType::Tcp,
    };
    assert!(matches!(
        session.targets(&header, false).await,
        Err(TransportError::Policy)
    ));
    let audit = AuditMatcher::new(
        &AuditRules::from_api(&json!([{"id":41,"type":1,"regex":"blocked-marker"}])).unwrap(),
    )
    .unwrap();
    session.view = Arc::new(
        session
            .view
            .refresh(
                session.view.security.clone(),
                session.view.accounts.clone(),
                audit,
            )
            .unwrap(),
    );
    assert!(matches!(
        session.audit(b"blocked-marker").await,
        Err(TransportError::AuditDenied)
    ));
    let report = session.services.events.capture().unwrap();
    assert_eq!(report.detected.len(), 1);
    assert_eq!(report.detected[0].list_id, 41);
    assert_eq!(report.detected[0].user_id, 7);
}

#[tokio::test]
async fn unchanged_refresh_preserves_shared_listener_lifecycle_and_account_generation() {
    let (mut registry, snapshot, session) = setup();
    let accounts = registry.apply(&snapshot).unwrap().accounts;
    let security = session
        .view
        .security
        .refresh_users(snapshot.users())
        .unwrap();
    let refreshed = session
        .view
        .refresh(security, accounts, session.view.audit.clone())
        .unwrap();
    assert!(session.view.user_rates.is_empty());
    assert!(refreshed.user_rates.is_empty());
    assert_eq!(
        session.user.meter.generation(),
        refreshed.accounts[&7].meter.generation()
    );
    refreshed.cancel.cancel();
    assert!(session.view.cancel.is_cancelled());
}
