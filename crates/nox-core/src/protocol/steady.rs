//! Hidden mode: what a client, its entry node and the exits agree on.
//!
//! The client and its entry node exchange one packet in each direction per interval, real or not. A
//! real request then waits at the exit for a random part of one interval, which the client picks.
//! That wait has to reach over exactly one interval: then the moment the exit acts says nothing about
//! which client's interval it came from. A shorter or a longer one would.

use std::time::Duration;

/// Shortest interval: about 131 KB/s up and 175 KB/s down for each client.
pub const MIN_INTERVAL: Duration = Duration::from_millis(250);
/// Longest interval, and so the longest wait at an exit.
pub const MAX_INTERVAL: Duration = Duration::from_secs(2);
/// About 66 KB/s up and 88 KB/s down for each client, used or not.
pub const DEFAULT_INTERVAL: Duration = Duration::from_millis(500);

/// `interval` in whole milliseconds, moved into the allowed range.
#[must_use]
pub fn clamp_interval(interval: Duration) -> Duration {
    let whole = Duration::from_millis(u64::try_from(interval.as_millis()).unwrap_or(u64::MAX));
    whole.clamp(MIN_INTERVAL, MAX_INTERVAL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intervals_stay_in_the_allowed_range() {
        assert_eq!(clamp_interval(Duration::ZERO), MIN_INTERVAL);
        assert_eq!(clamp_interval(Duration::MAX), MAX_INTERVAL);
        assert_eq!(
            clamp_interval(Duration::from_micros(500_900)),
            DEFAULT_INTERVAL
        );
    }
}
