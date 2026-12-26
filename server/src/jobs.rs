//! Periodic maintenance, the equivalent of vaultwarden's job scheduler.
//!
//! A lease in `job_locks` lets exactly one replica of a deployment run each
//! maintenance pass; the others skip it.

use std::{collections::HashSet, time::Duration};

use crate::{
    AppState, CONFIG,
    api::purge_expired_sends,
    db::models::{Attachment, Device, Event, Item, JobLock, RateLimit, Send, ServerSettings, Tombstone},
    error::ApiResult,
    util::now,
};

const INTERVAL: Duration = Duration::from_secs(60 * 60);
/// Shorter than `INTERVAL`, so the same instance can take the lease again on its next tick.
const LEASE_SECS: i64 = 50 * 60;
const SETTINGS_REFRESH: Duration = Duration::from_secs(30);
const MAINTENANCE: &str = "maintenance";
/// Orphaned blobs younger than this may belong to an upload that is still in flight.
const ORPHAN_GRACE: Duration = Duration::from_secs(60 * 60);

pub fn spawn(state: AppState) {
    tokio::spawn(maintenance(state.clone()));
    tokio::spawn(refresh_settings(state));
}

async fn maintenance(state: AppState) {
    let mut ticker = tokio::time::interval(INTERVAL);
    loop {
        ticker.tick().await;
        match run_once(&state).await {
            Ok(true) => {}
            Ok(false) => tracing::debug!("maintenance skipped: another instance holds the lease"),
            Err(e) => tracing::warn!("maintenance failed: {e}"),
        }
    }
}

/// Runtime settings changed in the admin panel apply to every replica without a restart.
async fn refresh_settings(state: AppState) {
    let mut ticker = tokio::time::interval(SETTINGS_REFRESH);
    loop {
        ticker.tick().await;
        if let Err(e) = state.db.run(ServerSettings::load).await {
            tracing::warn!("could not reload runtime settings: {e}");
        }
    }
}

/// One maintenance pass. Returns false when another instance holds the lease.
async fn run_once(state: &AppState) -> ApiResult<bool> {
    let lease = now() + chrono::Duration::seconds(LEASE_SECS);
    let acquired = state.db.write(move |conn| JobLock::acquire(conn, MAINTENANCE, lease)).await?;
    if !acquired {
        return Ok(false);
    }

    match purge_expired_sends(state).await {
        Ok(0) => {}
        Ok(n) => tracing::info!("purged {n} expired sends"),
        Err(e) => tracing::warn!("send purge failed: {e}"),
    }

    let rate_limit_cutoff = now() - chrono::Duration::seconds(crate::ratelimit::WINDOW_SECS);
    let event_cutoff = now() - chrono::Duration::days(crate::config::RuntimeSettings::current().event_retention_days);
    let tombstone_cutoff = now() - chrono::Duration::days(CONFIG.tombstone_retention_days);
    let trash_cutoff = now() - chrono::Duration::days(CONFIG.trash_retention_days);
    let pending_cutoff = now() - chrono::Duration::hours(24);
    let device_cutoff = now() - chrono::Duration::days(CONFIG.refresh_token_days);
    let (rate_limits, events, tombstones, trashed, trash_blobs, pending, devices, known) = state
        .db
        .write(move |conn| {
            let rate_limits = RateLimit::purge_older_than(conn, rate_limit_cutoff)?;
            let events = Event::purge_older_than(conn, event_cutoff)?;
            let tombstones = Tombstone::purge_older_than(conn, tombstone_cutoff)?;
            // Items whose trash date is older than the cutoff; 0 keeps trashed items forever.
            let (trashed, trash_blobs) = if CONFIG.trash_retention_days > 0 {
                Item::purge_trashed(conn, trash_cutoff)?
            } else {
                (0, Vec::new())
            };
            let pending = Attachment::purge_stale_pending(conn, pending_cutoff)?;
            let devices = Device::purge_idle(conn, device_cutoff)?;
            let mut blobs = Attachment::all_blob_ids(conn)?;
            blobs.extend(Send::all_blob_ids(conn)?);
            let known: HashSet<String> = blobs.into_iter().collect();
            Ok((rate_limits, events, tombstones, trashed, trash_blobs, pending, devices, known))
        })
        .await?;

    let stale_uploads = pending.len();
    let mut blobs = trash_blobs;
    blobs.extend(pending);
    state.storage.delete_many(blobs).await;
    match state.storage.sweep(&known, ORPHAN_GRACE).await {
        Ok(0) => {}
        Ok(n) => tracing::info!("removed {n} unreferenced blobs"),
        Err(e) => tracing::warn!("blob sweep failed: {e}"),
    }
    if rate_limits + events + tombstones + trashed + stale_uploads + devices > 0 {
        tracing::info!(
            "maintenance: {events} events, {tombstones} tombstones, {trashed} trashed items, {stale_uploads} stale uploads, {devices} idle devices, {rate_limits} expired rate limits removed"
        );
    }

    if let Err(e) = state.storage.cleanup_tmp(Duration::from_secs(24 * 60 * 60)).await {
        tracing::warn!("tmp cleanup failed: {e}");
    }
    Ok(true)
}
