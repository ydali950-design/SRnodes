use super::*;

#[tokio::test(start_paused = true)]
async fn shared_direction_preserves_legacy_initial_burst() {
    let limiter = TcpRateLimiter::new(100.0).unwrap();
    let cancel = CancellationToken::new();
    limiter.wait_for(200, &cancel).await.unwrap();
    let clone = limiter.clone();
    let task = tokio::spawn(async move { clone.wait_for(1, &cancel).await });
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_millis(999)).await;
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_millis(3)).await;
    assert_eq!(task.await.unwrap(), Ok(()));
}

#[tokio::test]
async fn cancellation_does_not_hold_debt_mutex_or_charge_waiting_chunk() {
    let limiter = TcpRateLimiter::new(f64::MIN_POSITIVE).unwrap();
    let cancel = CancellationToken::new();
    limiter.wait_for(1, &cancel).await.unwrap();
    let clone = limiter.clone();
    let task_cancel = cancel.clone();
    let task = tokio::spawn(async move { clone.wait_for(10, &task_cancel).await });
    tokio::task::yield_now().await;
    {
        let guard = limiter.state.try_lock().unwrap();
        assert!(guard.debt <= 1.0);
    }
    cancel.cancel();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap(),
        Err(RuntimeNetError::Cancelled)
    );
    assert!(limiter.state.lock().unwrap().debt <= 1.0);
}

#[tokio::test]
async fn zero_is_unlimited_but_cancellation_and_input_limit_still_apply() {
    let limiter = TcpRateLimiter::new(0.0).unwrap();
    assert!(limiter.is_unlimited());
    assert!(TcpRateLimiter::new(-0.0).unwrap().is_unlimited());
    assert!(!TcpRateLimiter::new(f64::MIN_POSITIVE)
        .unwrap()
        .is_unlimited());
    let cancel = CancellationToken::new();
    for _ in 0..100 {
        limiter.wait_for(MAX_DECODE_BUFFER, &cancel).await.unwrap();
    }
    assert_eq!(
        limiter.wait_for(MAX_DECODE_BUFFER + 1, &cancel).await,
        Err(RuntimeNetError::Limit)
    );
    cancel.cancel();
    assert_eq!(
        limiter.wait_for(0, &cancel).await,
        Err(RuntimeNetError::Cancelled)
    );
    for value in [-1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(matches!(
            TcpRateLimiter::new(value),
            Err(RuntimeNetError::RateInvalid)
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn upload_and_download_instances_have_separate_debt() {
    let upload = TcpRateLimiter::new(1.0).unwrap();
    let download = TcpRateLimiter::new(1.0).unwrap();
    let cancel = CancellationToken::new();
    upload.wait_for(MAX_DECODE_BUFFER, &cancel).await.unwrap();
    download.wait_for(1, &cancel).await.unwrap();
    assert_eq!(download.state.lock().unwrap().debt, 1.0);
}
