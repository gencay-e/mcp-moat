//! Operator approval tasks and their audit trail.
use super::*;
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct ActiveApprovals {
    next_token: u64,
    by_id: HashMap<serde_json::Value, u64>,
    all: HashMap<u64, (tokio::task::AbortHandle, Arc<AtomicBool>)>,
}

impl ActiveApprovals {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn next_token(&mut self) -> u64 {
        let token = self.next_token;
        self.next_token = self.next_token.wrapping_add(1);
        token
    }

    pub(super) fn insert(
        &mut self,
        token: u64,
        req_id: Option<serde_json::Value>,
        handle: tokio::task::AbortHandle,
        flag: Arc<AtomicBool>,
    ) {
        if let Some(id) = req_id {
            // A client that uses an id twice still gets an answer to both calls.
            self.by_id.insert(id, token);
        }
        self.all.insert(token, (handle, flag));
    }

    pub(super) fn remove(&mut self, token: u64, req_id: Option<&serde_json::Value>) {
        self.all.remove(&token);
        if let Some(id) = req_id {
            if self.by_id.get(id) == Some(&token) {
                self.by_id.remove(id);
            }
        }
    }

    pub(super) fn cancel_by_id(&mut self, req_id: &serde_json::Value) -> bool {
        let Some(token) = self.by_id.remove(req_id) else {
            return false;
        };
        if let Some((handle, flag)) = self.all.remove(&token) {
            flag.store(true, Ordering::Release);
            handle.abort();
            return true;
        }
        false
    }

    pub(super) fn retain_finished(&mut self) {
        let finished: Vec<u64> = self
            .all
            .iter()
            .filter_map(|(token, (handle, _))| handle.is_finished().then_some(*token))
            .collect();
        for token in finished {
            self.all.remove(&token);
        }
        self.by_id.retain(|_, token| self.all.contains_key(token));
    }

    pub(super) fn drain_and_cancel(&mut self) {
        self.by_id.clear();
        for (_, (handle, flag)) in self.all.drain() {
            flag.store(true, Ordering::Release);
            handle.abort();
        }
    }
}

pub(super) async fn cancel_approval_tasks(
    tasks: &Mutex<JoinSet<()>>,
    active: &Mutex<ActiveApprovals>,
    shutdown_cancel: &AtomicBool,
) {
    shutdown_cancel.store(true, Ordering::Release);
    active.lock().await.drain_and_cancel();
    let mut tasks = tasks.lock().await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

pub(super) struct ApprovalAudit<F: FnOnce(&str)>(pub(super) Option<F>);

impl<F: FnOnce(&str)> ApprovalAudit<F> {
    pub(super) fn finish(&mut self, outcome: &str) {
        if let Some(log) = self.0.take() {
            log(outcome);
        }
    }
}

impl<F: FnOnce(&str)> Drop for ApprovalAudit<F> {
    fn drop(&mut self) {
        self.finish("Cancelled");
    }
}
