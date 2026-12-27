//! Hidden mode: what leaves the client does not depend on what the user does.

use crate::mixnet_client::MixnetClientError;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// SURB IDs announced per message, more than the SURBs that fit in one packet are used in this mode.
const IDS_PER_MESSAGE: usize = 16;
/// Every announcement is padded to this length; a full one needs less.
const ANNOUNCEMENT_LEN: usize = 768;
/// Packets that may wait for their turn, about 32 MB. At the default interval they take 8.5 minutes.
const MAX_WAITING_PACKETS: usize = 1024;
/// How long one steady message from the entry node counts. It reaches over a reconnect.
pub(crate) const CONFIRMATION_AGE: Duration = Duration::from_secs(10);

/// Whether a message from the entry node belongs to a steady stream. Those end in spaces.
pub(crate) fn is_padded(message: &str) -> bool {
    message.ends_with(' ')
}

/// Packets and SURB IDs that wait for their turn.
#[derive(Default)]
pub(crate) struct SteadyQueue {
    packets: Mutex<VecDeque<Vec<u8>>>,
    surb_ids: Mutex<VecDeque<String>>,
    confirmed_at: Mutex<Option<Instant>>,
}

impl SteadyQueue {
    /// Queues all of `packets`, or none if they do not fit.
    pub(crate) fn push_packets(&self, packets: Vec<Vec<u8>>) -> Result<(), MixnetClientError> {
        let mut waiting = self.packets.lock();
        if waiting.len() + packets.len() > MAX_WAITING_PACKETS {
            return Err(MixnetClientError::NotHidden(
                "too much is waiting for its turn",
            ));
        }
        waiting.extend(packets);
        Ok(())
    }

    pub(crate) fn next_packet(&self) -> Option<Vec<u8>> {
        self.packets.lock().pop_front()
    }

    pub(crate) fn has_packets(&self) -> bool {
        !self.packets.lock().is_empty()
    }

    /// The entry node just sent a message of a steady stream.
    pub(crate) fn confirm(&self) {
        *self.confirmed_at.lock() = Some(Instant::now());
    }

    pub(crate) fn is_confirmed(&self) -> bool {
        self.confirmed_at
            .lock()
            .is_some_and(|at| at.elapsed() < CONFIRMATION_AGE)
    }

    pub(crate) fn announce(&self, ids: Vec<String>) {
        self.surb_ids.lock().extend(ids);
    }

    /// Announces `ids` again on a new connection, in place of whatever was waiting.
    pub(crate) fn restart_announcements(&self, ids: Vec<String>) {
        *self.surb_ids.lock() = ids.into();
    }

    /// The next message to the entry node. It has the same length with and without IDs, and
    /// asks for one reply or padding every `interval_ms`. IDs wait until `with_ids`.
    pub(crate) fn next_announcement(&self, interval_ms: u128, with_ids: bool) -> String {
        let mut waiting = self.surb_ids.lock();
        let most = if with_ids { IDS_PER_MESSAGE } else { 0 };
        let count = waiting.len().min(most);
        let ids: Vec<_> = waiting.drain(..count).collect();
        let message = serde_json::json!({
            "type": "subscribe",
            "surb_ids": ids,
            "encoding": "base64",
            "steady_ms": interval_ms,
        });
        // JSON allows spaces at the end.
        format!("{:<ANNOUNCEMENT_LEN$}", message.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn announcements_have_one_length_and_lose_no_id() {
        let queue = SteadyQueue::default();
        let ids: Vec<_> = (0..40_u128).map(|n| format!("{n:032x}")).collect();
        queue.announce(ids.clone());
        let mut announced = Vec::new();
        for _ in 0..4 {
            let message = queue.next_announcement(2_000, true);
            assert_eq!(message.len(), ANNOUNCEMENT_LEN);
            let message: serde_json::Value = serde_json::from_str(&message).unwrap();
            assert_eq!(message["steady_ms"], 2_000);
            let ids = message["surb_ids"].as_array().unwrap();
            announced.extend(ids.iter().map(|id| id.as_str().unwrap().to_string()));
        }
        assert_eq!(announced, ids);
    }

    #[test]
    fn a_full_queue_takes_none_of_a_request() {
        let queue = SteadyQueue::default();
        let packets = |n: usize| vec![vec![0u8]; n];
        queue
            .push_packets(packets(MAX_WAITING_PACKETS - 1))
            .unwrap();
        assert!(queue.push_packets(packets(2)).is_err());
        assert_eq!(queue.packets.lock().len(), MAX_WAITING_PACKETS - 1);
        queue.push_packets(packets(1)).unwrap();
    }
}
