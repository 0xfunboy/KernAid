//! Bound the caller's wait even if a kernel probe cannot be killed. Never
//! start a second disk operation while the first may still be executing.
use std::{
    sync::mpsc,
    thread::{self, JoinHandle},
    time::Duration,
};

#[derive(Default)]
pub(super) struct Probes {
    pending: Option<JoinHandle<()>>,
}

impl Probes {
    pub fn run<T: Send + 'static>(
        &mut self,
        timeout: Duration,
        probe: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        if self.pending.as_ref().is_some_and(|job| !job.is_finished()) {
            return None;
        }
        let (send, receive) = mpsc::channel();
        self.pending = Some(
            thread::Builder::new()
                .spawn(move || {
                    let _ = send.send(probe());
                })
                .ok()?,
        );
        let value = receive.recv_timeout(timeout).ok()?;
        self.pending = None;
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stalled_probe_does_not_block_console_or_pile_up_on_retry() {
        let (release, stalled) = mpsc::channel::<()>();
        let mut probes = Probes::default();
        assert_eq!(
            probes.run(Duration::from_millis(10), move || stalled.recv().ok()),
            None
        );
        assert_eq!(probes.run(Duration::from_secs(1), || 42), None);
        release.send(()).expect("still running");
        probes
            .pending
            .take()
            .expect("probe")
            .join()
            .expect("joined");
        assert_eq!(probes.run(Duration::from_secs(1), || 42), Some(42));
    }
}
