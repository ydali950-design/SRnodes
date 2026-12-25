use super::*;
use jz_node_config::MuTemplate;
use serde_json::{json, Value};

fn user(id: u32, port: u16) -> Value {
    json!({"id":id,"port":port,"passwd":"fixture-password",
        "method":"chacha20-ietf","protocol":"auth_aes128_md5","obfs":"tls1.2_ticket_auth",
        "protocol_param":"","obfs_param":"","forbidden_ip":"","forbidden_port":"",
        "disconnect_ip":"","is_multi_user":0,"node_speedlimit":0.0,"u":0,"d":0})
}

fn snapshot(users: Value) -> NodeSnapshot {
    let snapshot = NodeSnapshot::from_api(
        &json!({"node_speedlimit":0,"traffic_rate":1,"mu_only":-1,"sort":0}),
        &users,
        &MuTemplate::new("%5m%id.%suffix", "fixture.test").unwrap(),
    )
    .unwrap();
    snapshot.validate_runtime_support().unwrap();
    snapshot
}

#[test]
fn revoked_account_admission_is_explicit_and_does_not_change_counters() {
    let mut registry = AccountRegistry::new().unwrap();
    let first = registry.apply(&snapshot(json!([user(7, 31007)]))).unwrap();
    let account = &first.accounts[&7];
    assert!(registry.retire_all().unwrap().data.is_empty());
    assert!(matches!(
        account.after_authentication(),
        Err(AccountAdmissionError::Revoked)
    ));
    let counters = account.meter.snapshot().unwrap();
    assert_eq!((counters.u, counters.d), (0, 0));
}

#[test]
fn admission_checks_identity_before_revocation_for_both_id_and_port() {
    for (id, port) in [(8, 31007), (7, 31008)] {
        for revoked in [false, true] {
            let mut registry = AccountRegistry::new().unwrap();
            let first = registry.apply(&snapshot(json!([user(7, 31007)]))).unwrap();
            let mut account = first.accounts[&7].clone();
            let config = Arc::make_mut(&mut account.config);
            config.id = id;
            config.port = port;
            if revoked {
                registry.retire_all().unwrap();
            }
            assert!(matches!(
                account.after_authentication(),
                Err(AccountAdmissionError::Identity)
            ));
            let counters = account.meter.snapshot().unwrap();
            assert_eq!((counters.u, counters.d), (0, 0));
        }
    }
}

#[test]
fn unchanged_refresh_preserves_generation_and_report_failure_cannot_replay() {
    let data = snapshot(json!([user(7, 31007)]));
    let mut registry = AccountRegistry::new().unwrap();
    let first = registry.apply(&data).unwrap();
    assert!(first.traffic.data.is_empty());
    let account = &first.accounts[&7];
    account
        .after_authentication()
        .unwrap()
        .record_encoded_download(17)
        .unwrap();
    let next = registry.apply(&data).unwrap();
    assert_eq!(
        account.meter.generation(),
        next.accounts[&7].meter.generation()
    );
    assert_eq!(next.traffic.data.len(), 1);
    assert_eq!(next.traffic.data[0].d, 17);
    // Simulate discarding a failed HTTP attempt. No enqueue/ACK API exists.
    drop(next.traffic);
    assert!(registry.capture().unwrap().data.is_empty());
    account
        .after_authentication()
        .unwrap()
        .ensure_active()
        .unwrap();
}

#[test]
fn credential_change_revokes_old_session_and_collects_all_tails_in_one_batch() {
    let mut registry = AccountRegistry::new().unwrap();
    let first = registry
        .apply(&snapshot(json!([user(7, 31007), user(8, 31008)])))
        .unwrap();
    let old = first.accounts[&7].after_authentication().unwrap();
    old.record_encoded_download(4).unwrap();
    first.accounts[&8]
        .after_authentication()
        .unwrap()
        .record_encoded_download(6)
        .unwrap();
    let mut changed = user(7, 31007);
    changed["passwd"] = json!("fixture-new-password");
    let next = registry
        .apply(&snapshot(json!([changed, user(8, 31008)])))
        .unwrap();
    assert_eq!(next.traffic.data.len(), 2);
    assert_eq!(next.traffic.data.iter().map(|r| r.d).sum::<u64>(), 10);
    assert!(old.ensure_active().is_err());
    assert!(first.accounts[&7].after_authentication().is_err());
    assert_ne!(
        first.accounts[&7].meter.generation(),
        next.accounts[&7].meter.generation()
    );
    assert_eq!(
        first.accounts[&8].meter.generation(),
        next.accounts[&8].meter.generation()
    );
    next.accounts[&7]
        .after_authentication()
        .unwrap()
        .record_encoded_download(3)
        .unwrap();
    let next_report = registry.capture().unwrap();
    assert_eq!(next_report.data.len(), 1);
    assert_eq!(next_report.data[0].d, 3);
}

#[test]
fn empty_success_and_shutdown_revoke_external_handles() {
    let mut registry = AccountRegistry::new().unwrap();
    let first = registry.apply(&snapshot(json!([user(7, 31007)]))).unwrap();
    let old = first.accounts[&7].after_authentication().unwrap();
    old.record_encoded_download(8).unwrap();
    let empty = registry.apply(&snapshot(Value::Null)).unwrap();
    assert!(empty.accounts.is_empty());
    assert_eq!(empty.traffic.data[0].d, 8);
    assert!(old.ensure_active().is_err());
    let resumed = registry.apply(&snapshot(json!([user(7, 31007)]))).unwrap();
    let account = resumed.accounts[&7].after_authentication().unwrap();
    account.record_encoded_download(12).unwrap();
    assert_eq!(registry.retire_all().unwrap().data[0].d, 12);
    assert!(account.ensure_active().is_err());
    assert!(matches!(registry.capture(), Err(RuntimeCoreError::Closed)));
}

#[test]
fn partial_sync_can_revoke_but_cannot_add_or_replace_permissions() {
    let mut registry = AccountRegistry::new().unwrap();
    let old = registry
        .apply(&snapshot(json!([
            user(7, 31007),
            user(8, 31008),
            user(9, 31009)
        ])))
        .unwrap()
        .accounts;
    old[&7]
        .after_authentication()
        .unwrap()
        .record_encoded_download(5)
        .unwrap();
    let mut changed = user(8, 31008);
    changed["passwd"] = json!("new-credential-not-yet-published");
    let report = registry
        .restrict_to(&snapshot(json!([changed, user(9, 31009), user(10, 31010)])))
        .unwrap();
    assert_eq!(report.data[0].d, 5);
    assert!(old[&7].after_authentication().is_err());
    assert!(old[&8].after_authentication().is_err());
    assert!(old[&9].after_authentication().is_ok());
    assert_eq!(
        registry.accounts().keys().copied().collect::<Vec<_>>(),
        vec![9]
    );
    assert!(registry.capture().unwrap().data.is_empty());
}

#[test]
fn port_swaps_do_not_alias_old_users_or_accounts() {
    let mut registry = AccountRegistry::new().unwrap();
    let first = registry
        .apply(&snapshot(json!([user(7, 31007), user(8, 31008)])))
        .unwrap();
    let next = registry
        .apply(&snapshot(json!([user(7, 31008), user(8, 31007)])))
        .unwrap();
    for id in [7, 8] {
        assert!(first.accounts[&id].after_authentication().is_err());
        let current = &next.accounts[&id];
        assert_eq!(current.meter.user_id(), u64::from(id));
        assert_eq!(current.meter.port(), current.config.port);
        current.after_authentication().unwrap();
    }
}

#[test]
fn auxiliary_events_are_bounded_deduplicated_and_destructively_captured() {
    let events = EventBook::default();
    let ip = "127.0.0.1".parse().unwrap();
    events.record_alive(7, ip).unwrap();
    events.record_alive(7, ip).unwrap();
    events.record_detected(7, i64::MAX as u64).unwrap();
    events.record_detected(7, i64::MAX as u64).unwrap();
    assert!(events.record_alive(0, ip).is_err());
    assert!(events.record_detected(7, 0).is_err());
    let capture = events.capture().unwrap();
    assert_eq!(capture.alive.len(), 1);
    assert_eq!(capture.detected.len(), 1);
    assert_eq!(capture.alive[0].user_id, 7);
    let next = events.capture().unwrap();
    assert!(next.alive.is_empty() && next.detected.is_empty());
}
