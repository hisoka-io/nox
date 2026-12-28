//! The lane place that a job of an exit holds, and can lend out while it only waits.

use parking_lot::Mutex;
use std::future::Future;
use tokio::sync::OwnedSemaphorePermit;

tokio::task_local! {
    static PLACE: Mutex<Option<OwnedSemaphorePermit>>;
}

/// Runs `job`, which holds `place` until it ends.
pub async fn hold<T>(place: OwnedSemaphorePermit, job: impl Future<Output = T>) -> T {
    PLACE.scope(Mutex::new(Some(place)), job).await
}

/// Runs `wait` without the place of this job, so that another job can run meanwhile, and then
/// takes a place again. `None` when the lane has stopped by then. Outside a lane it only waits.
pub async fn lend<T>(wait: impl Future<Output = T>) -> Option<T> {
    let place = PLACE.try_with(|place| place.lock().take()).ok().flatten();
    let lane = place.map(|place| place.semaphore().clone());
    let result = wait.await;
    if let Some(lane) = lane {
        let place = lane.acquire_owned().await.ok()?;
        PLACE.with(|own| *own.lock() = Some(place));
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::{oneshot, Semaphore};

    #[tokio::test]
    async fn a_waiting_job_lends_its_place_and_takes_one_again() {
        let lane = Arc::new(Semaphore::new(1));
        let place = lane.clone().acquire_owned().await.expect("place");
        let (tx, rx) = oneshot::channel::<()>();
        let (seen, in_lane) = (lane.clone(), lane.clone());
        let waiting = tokio::spawn(hold(place, async move {
            let result = lend(async { rx.await.is_ok() }).await;
            (result, seen.available_permits())
        }));
        let other = tokio::time::timeout(Duration::from_secs(5), in_lane.acquire()).await;
        let other = other.expect("the place is lent out").expect("open");
        tx.send(()).expect("the job waits");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiting.is_finished(), "it needs a place to go on");
        drop(other);
        assert_eq!(waiting.await.expect("job"), (Some(true), 0));
        assert_eq!(lane.available_permits(), 1, "the job gave its place back");

        lane.close();
        assert_eq!(lend(async { 7 }).await, Some(7), "outside a lane");
    }

    #[tokio::test]
    async fn a_stopped_lane_ends_the_job_that_lent_its_place() {
        let lane = Arc::new(Semaphore::new(1));
        let place = lane.clone().acquire_owned().await.expect("place");
        let stop = lane.clone();
        let result = hold(place, lend(async move { stop.close() })).await;
        assert_eq!(result, None);
    }
}
