//! Per-site cooperative pacing limiter and exponential-backoff `429` / `Retry-After` cooldown guard.

use crate::model::AdapterError;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc2822;

/// Default base cooldown seconds when upstream returns 429 without `Retry-After`.
const BASE_COOLDOWN_SECS: u64 = 2;
/// Hard ceiling for exponential backoff cooldown window (5 minutes).
pub const MAX_COOLDOWN_SECS: u64 = 300;
/// Minimum safety floor for cooperative per-site pacing in production requests.
pub const DEFAULT_MIN_INTERVAL_MS: u64 = 1000;

/// Per-site pacing and cooldown state protected by a short-lived lock (never held across I/O or sleep).
#[derive(Debug, Default)]
struct PerSiteLimitState {
    next_slot: Option<Instant>,
    cooldown_until: Option<Instant>,
    consecutive_hits: u32,
}

/// Registry maintaining independent rate-limit pacing and `429` backoff cooldown per `site_id`.
#[derive(Debug, Default)]
pub struct SiteRateLimiterRegistry {
    sites: Mutex<BTreeMap<String, PerSiteLimitState>>,
}

fn remaining_seconds(until: Instant, now: Instant) -> u64 {
    let remaining = until.saturating_duration_since(now);
    (remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0)).clamp(1, MAX_COOLDOWN_SECS)
}

impl SiteRateLimiterRegistry {
    /// Reserves the next pacing slot for `site_id`, returning how long the caller must wait.
    ///
    /// Rejects immediately with [`AdapterError::RateLimited`] if `site_id` is in an active cooldown
    /// window, or [`AdapterError::Timeout`] if waiting for the slot would exceed `deadline`.
    ///
    /// # Errors
    /// Returns [`AdapterError::RateLimited`] or [`AdapterError::Timeout`].
    pub fn check_and_reserve(
        &self,
        site_id: &str,
        min_interval: Duration,
        now: Instant,
        deadline: Instant,
    ) -> Result<Duration, AdapterError> {
        if now >= deadline {
            return Err(AdapterError::Timeout);
        }
        let mut guard = self
            .sites
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.entry(site_id.to_owned()).or_default();

        if let Some(until) = entry.cooldown_until {
            if until > now {
                return Err(AdapterError::RateLimited {
                    retry_after_secs: Some(remaining_seconds(until, now)),
                });
            }
            // Clear only the expired window; keep `consecutive_hits` until a subsequent
            // request succeeds so sequential 429 retries escalate exponentially.
            entry.cooldown_until = None;
        }

        if min_interval.is_zero() {
            return Ok(Duration::ZERO);
        }

        let target = entry.next_slot.map_or(now, |slot| slot.max(now));
        if target >= deadline {
            return Err(AdapterError::Timeout);
        }
        entry.next_slot = Some(
            target
                .checked_add(min_interval)
                .ok_or(AdapterError::Timeout)?,
        );
        Ok(target.saturating_duration_since(now))
    }

    /// Reserves a slot at `Instant::now()` and sleeps if needed before executing an outbound call.
    ///
    /// # Errors
    /// Returns [`AdapterError::RateLimited`] or [`AdapterError::Timeout`].
    pub fn acquire_or_wait(
        &self,
        site_id: &str,
        min_interval: Duration,
        deadline: Instant,
    ) -> Result<(), AdapterError> {
        let wait = self.check_and_reserve(site_id, min_interval, Instant::now(), deadline)?;
        if !wait.is_zero() {
            std::thread::sleep(wait);
            // A concurrent request may have received a 429 while this caller waited.
            self.check_and_reserve(site_id, Duration::ZERO, Instant::now(), deadline)?;
        }
        Ok(())
    }

    /// Records a `429` / rate-limit event for `site_id` using per-site backoff bounds,
    /// extending its monotonic cooldown window.
    pub fn record_rate_limit_at_with_bounds(
        &self,
        site_id: &str,
        retry_after_secs: Option<u64>,
        base_cooldown_secs: u64,
        max_cooldown_secs: u64,
        now: Instant,
    ) -> u64 {
        let mut guard = self
            .sites
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.entry(site_id.to_owned()).or_default();

        let effective_max = max_cooldown_secs.clamp(1, MAX_COOLDOWN_SECS);
        let effective_base = base_cooldown_secs.clamp(1, effective_max);

        let hits = entry.consecutive_hits.saturating_add(1);
        entry.consecutive_hits = hits;
        let exp_wait = effective_base
            .saturating_mul(1u64.checked_shl((hits - 1).min(8)).unwrap_or(u64::MAX))
            .clamp(effective_base, effective_max);
        let proposed = retry_after_secs
            .map_or(exp_wait, |r| r.clamp(1, effective_max))
            .clamp(1, effective_max);
        let proposed_until = now + Duration::from_secs(proposed);

        let effective_until = entry
            .cooldown_until
            .map_or(proposed_until, |until| until.max(proposed_until));
        entry.cooldown_until = Some(effective_until);
        remaining_seconds(effective_until, now)
    }

    /// Records a `429` / rate-limit event for `site_id`, extending its monotonic cooldown window.
    pub fn record_rate_limit_at(
        &self,
        site_id: &str,
        retry_after_secs: Option<u64>,
        now: Instant,
    ) -> u64 {
        self.record_rate_limit_at_with_bounds(
            site_id,
            retry_after_secs,
            BASE_COOLDOWN_SECS,
            MAX_COOLDOWN_SECS,
            now,
        )
    }

    /// Records a rate-limit event at `Instant::now()` using per-site backoff bounds.
    pub fn record_rate_limit_with_bounds(
        &self,
        site_id: &str,
        retry_after_secs: Option<u64>,
        base_cooldown_secs: u64,
        max_cooldown_secs: u64,
    ) -> u64 {
        self.record_rate_limit_at_with_bounds(
            site_id,
            retry_after_secs,
            base_cooldown_secs,
            max_cooldown_secs,
            Instant::now(),
        )
    }

    /// Records a rate-limit event at `Instant::now()`.
    pub fn record_rate_limit(&self, site_id: &str, retry_after_secs: Option<u64>) -> u64 {
        self.record_rate_limit_at(site_id, retry_after_secs, Instant::now())
    }

    /// Records a successful response for `site_id` without shortening any active cooldown window.
    pub fn record_success_at(&self, site_id: &str, now: Instant) {
        let mut guard = self
            .sites
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.get_mut(site_id)
            && entry.cooldown_until.is_none_or(|until| until <= now)
        {
            entry.consecutive_hits = 0;
            entry.cooldown_until = None;
        }
    }

    /// Records a successful response at `Instant::now()`.
    pub fn record_success(&self, site_id: &str) {
        self.record_success_at(site_id, Instant::now());
    }

    /// Returns remaining cooldown seconds for `site_id` if currently rate-limited.
    pub fn cooldown_remaining_secs(&self, site_id: &str) -> Option<u64> {
        let now = Instant::now();
        let guard = self
            .sites
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let until = guard.get(site_id)?.cooldown_until?;
        (until > now).then(|| remaining_seconds(until, now))
    }
}

/// Parses an HTTP `Retry-After` header value (delta-seconds or RFC 2822 / IMF-fixdate HTTP-date).
pub fn parse_retry_after_header(value: &str) -> Option<u64> {
    parse_retry_after_header_at(value, OffsetDateTime::now_utc())
}

/// Parses an HTTP `Retry-After` header relative to `now_utc`.
pub fn parse_retry_after_header_at(value: &str, now_utc: OffsetDateTime) -> Option<u64> {
    let trimmed = value.trim_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let secs = trimmed.parse::<u64>().unwrap_or(MAX_COOLDOWN_SECS);
        return Some(secs.clamp(1, MAX_COOLDOWN_SECS));
    }
    if trimmed.len() <= 64
        && !trimmed.chars().any(char::is_control)
        && let Ok(target) = OffsetDateTime::parse(trimmed, &Rfc2822)
    {
        let delta = target.unix_timestamp() - now_utc.unix_timestamp();
        if delta > 0 {
            let secs = u64::try_from(delta).ok()?;
            return Some(secs.clamp(1, MAX_COOLDOWN_SECS));
        }
        return Some(1);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_site_isolation_and_monotonic_429_backoff() {
        let reg = SiteRateLimiterRegistry::default();
        let t0 = Instant::now();
        let deadline = t0 + Duration::from_secs(30);

        // First call on mteam gets immediate slot; second call waits 1000ms.
        assert_eq!(
            reg.check_and_reserve("mteam", Duration::from_millis(1000), t0, deadline)
                .unwrap(),
            Duration::ZERO
        );
        assert_eq!(
            reg.check_and_reserve("mteam", Duration::from_millis(1000), t0, deadline)
                .unwrap(),
            Duration::from_millis(1000)
        );
        // zhuque is completely unaffected by mteam pacing.
        assert_eq!(
            reg.check_and_reserve("zhuque", Duration::from_millis(1000), t0, deadline)
                .unwrap(),
            Duration::ZERO
        );

        // 429 on mteam sets monotonic cooldown without affecting zhuque.
        let wait1 = reg.record_rate_limit_at("mteam", None, t0);
        assert_eq!(wait1, 2);
        assert!(matches!(
            reg.check_and_reserve(
                "mteam",
                Duration::ZERO,
                t0 + Duration::from_secs(1),
                deadline
            ),
            Err(AdapterError::RateLimited {
                retry_after_secs: Some(_)
            })
        ));
        assert!(
            reg.check_and_reserve(
                "zhuque",
                Duration::ZERO,
                t0 + Duration::from_secs(1),
                deadline
            )
            .is_ok()
        );

        // Explicit Retry-After: 90 is honored and never shortened by a concurrent shorter 429.
        let wait2 = reg.record_rate_limit_at("mteam", Some(90), t0 + Duration::from_secs(3));
        assert_eq!(wait2, 90);
        let wait3 = reg.record_rate_limit_at("mteam", Some(10), t0 + Duration::from_secs(4));
        assert!(wait3 >= 88);

        // Concurrent success never clears an active cooldown window.
        reg.record_success_at("mteam", t0 + Duration::from_secs(5));
        assert!(matches!(
            reg.check_and_reserve(
                "mteam",
                Duration::ZERO,
                t0 + Duration::from_secs(6),
                deadline
            ),
            Err(AdapterError::RateLimited { .. })
        ));
    }

    #[test]
    fn deadlines_and_overlapping_cooldowns_do_not_wrap_or_round_down() {
        let reg = SiteRateLimiterRegistry::default();
        let now = Instant::now();
        let end = now + Duration::from_secs(30);
        assert!(matches!(
            reg.check_and_reserve("site", Duration::ZERO, now, now),
            Err(AdapterError::Timeout)
        ));
        assert!(matches!(
            reg.check_and_reserve("site", Duration::MAX, now, end),
            Err(AdapterError::Timeout)
        ));
        reg.record_rate_limit_at("site", None, now);
        let concurrent = now + Duration::from_millis(10);
        reg.record_success_at("site", concurrent);
        assert!(matches!(
            reg.check_and_reserve("site", Duration::ZERO, concurrent, end),
            Err(AdapterError::RateLimited {
                retry_after_secs: Some(2)
            })
        ));
        assert_eq!(
            reg.record_rate_limit_at("site", None, now + Duration::from_secs(3)),
            4
        );
    }

    #[test]
    fn parses_retry_after_delta_and_http_date() {
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        assert_eq!(parse_retry_after_header_at("45", now), Some(45));
        assert_eq!(
            parse_retry_after_header_at("9999", now),
            Some(MAX_COOLDOWN_SECS)
        );
        assert_eq!(parse_retry_after_header_at("0", now), Some(1));
        assert_eq!(
            parse_retry_after_header_at("Tue, 14 Nov 2023 22:14:20 GMT", now),
            Some(60)
        );
        assert_eq!(parse_retry_after_header_at("not-a-date", now), None);
        assert_eq!(parse_retry_after_header_at("+60", now), None);
        assert_eq!(parse_retry_after_header_at("1\r\n", now), None);
        assert_eq!(
            parse_retry_after_header_at("Tue, 14 Nov 2023 22:12:00 GMT", now),
            Some(1)
        );
        assert_eq!(
            parse_retry_after_header_at(&"9".repeat(512), now),
            Some(MAX_COOLDOWN_SECS)
        );
    }

    #[test]
    fn sequential_429_retries_escalate_exponentially_after_cooldown_expiry() {
        let reg = SiteRateLimiterRegistry::default();
        let t0 = Instant::now();
        let deadline = t0 + Duration::from_secs(600);

        // First 429 -> 2s cooldown.
        assert_eq!(reg.record_rate_limit_at("mteam", None, t0), 2);
        // Cooldown expires at t0 + 3s; caller reserves slot for retry.
        let t1 = t0 + Duration::from_secs(3);
        assert_eq!(
            reg.check_and_reserve("mteam", Duration::ZERO, t1, deadline)
                .unwrap(),
            Duration::ZERO
        );
        // Retry still receives 429 -> escalates to 4s (not reset to 2s).
        assert_eq!(reg.record_rate_limit_at("mteam", None, t1), 4);

        // Cooldown expires at t1 + 5s; next retry still receives 429 -> escalates to 8s.
        let t2 = t1 + Duration::from_secs(5);
        assert_eq!(
            reg.check_and_reserve("mteam", Duration::ZERO, t2, deadline)
                .unwrap(),
            Duration::ZERO
        );
        assert_eq!(reg.record_rate_limit_at("mteam", None, t2), 8);

        // Once a retry succeeds, consecutive_hits resets back to base 2s.
        let t3 = t2 + Duration::from_secs(9);
        reg.record_success_at("mteam", t3);
        assert_eq!(reg.record_rate_limit_at("mteam", None, t3), 2);
    }
}
