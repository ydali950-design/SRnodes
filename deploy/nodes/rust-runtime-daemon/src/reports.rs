use crate::{timed, DaemonError};
use jz_node_api::{NodeApi, NodeStatus};
use jz_node_control::TrafficRequest;
use jz_runtime_core::EventBook;
use std::io::Read;
use tokio_util::sync::CancellationToken;

fn read_proc(path: &str) -> Result<String, DaemonError> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| DaemonError::Status)?
        .take(1025)
        .read_to_end(&mut bytes)
        .map_err(|_| DaemonError::Status)?;
    if bytes.len() > 1024 {
        return Err(DaemonError::Status);
    }
    String::from_utf8(bytes).map_err(|_| DaemonError::Status)
}
fn status() -> Result<NodeStatus, DaemonError> {
    let uptime = read_proc("/proc/uptime")?;
    let uptime = uptime
        .split_ascii_whitespace()
        .next()
        .ok_or(DaemonError::Status)?;
    let load = read_proc("/proc/loadavg")?
        .split_ascii_whitespace()
        .take(3)
        .collect::<Vec<_>>()
        .join(" ");
    NodeStatus::new(uptime, &load).map_err(Into::into)
}

pub(crate) async fn send(
    api: &NodeApi,
    traffic: TrafficRequest,
    events: &EventBook,
    cancel: &CancellationToken,
    periodic: bool,
) -> Result<(), DaemonError> {
    let captured = events.capture();
    if let Ok(captured) = &captured {
        if captured.dropped > 0 {
            eprintln!("event=report_events_dropped count={}", captured.dropped);
        }
    }
    let status = status();
    // All reports are consumed once. A lost/invalid response never restores a
    // previous baseline, queues a retry, or delays the next configuration pull.
    let traffic_send = async {
        if periodic || !traffic.data.is_empty() {
            let _ = timed("traffic", api.traffic(&traffic, cancel)).await;
        }
    };
    let alive_send = async {
        if let Ok(captured) = &captured {
            if !captured.alive.is_empty() {
                let _ = timed("alive_ip", api.alive_ip(&captured.alive, cancel)).await;
            }
        }
    };
    let detect_send = async {
        if let Ok(captured) = &captured {
            if !captured.detected.is_empty() {
                let _ = timed("detect_log", api.detect_log(&captured.detected, cancel)).await;
            }
        }
    };
    let status_send = async {
        match status {
            Ok(status) => {
                let _ = timed("node_status", api.node_status(&status, cancel)).await;
            }
            Err(error) => crate::stage_error("node_status", error),
        }
    };
    tokio::join!(traffic_send, alive_send, detect_send, status_send);
    captured?;
    Ok(())
}
