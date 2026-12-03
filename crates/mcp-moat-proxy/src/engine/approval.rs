//! Operator approval tasks and their audit trail.
use super::*;

pub(super) async fn cancel_approval_tasks(tasks: &Mutex<JoinSet<()>>) {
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
