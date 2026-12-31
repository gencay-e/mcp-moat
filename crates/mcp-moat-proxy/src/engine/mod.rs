use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{oneshot, Mutex};
use tokio::task::JoinSet;
use tokio_stream::StreamExt;
use tokio_util::codec::{FramedRead, LinesCodecError};
use tracing::{debug, error, info, warn};

use mcp_moat_core::audit::{AuditChain, AuditDecision, AuditDirection, AuditLevel};
use mcp_moat_core::{
    id_of_long_message, is_client_response, parse_client_message, parse_completion_request,
    repair_surrogates, Decision, DlpEngine, JsonRpcResponse, PolicyEngine, TokenOptimizer,
};
use mcp_moat_tty::{ApprovalDecision, DirectConsole, SessionApprovalCache};

mod approval;
mod audit;
mod framing;
mod inbound;
mod outbound;
mod response;
mod routing;
mod stderr;

use approval::*;
use framing::*;
use response::*;
use routing::*;

type BoxedAsyncRead = Box<dyn AsyncRead + Unpin + Send>;
type BoxedAsyncWrite = Box<dyn AsyncWrite + Unpin + Send>;

pub struct ProxyServer {
    policy: Arc<PolicyEngine>,
    dlp: Arc<DlpEngine>,
    console: Arc<Mutex<Option<DirectConsole>>>,
    /// True when approval prompts were disabled on purpose (`--no-prompt`).
    no_prompt: bool,
    next_session_cache: std::sync::Mutex<Arc<Mutex<SessionApprovalCache>>>,
    audit_path: Option<PathBuf>,
    audit_level: AuditLevel,
    audit_write_lock: Arc<std::sync::Mutex<()>>,
    custom_in: Arc<Mutex<Option<BoxedAsyncRead>>>,
    custom_out: Arc<Mutex<Option<BoxedAsyncWrite>>>,
    custom_err: Arc<Mutex<Option<BoxedAsyncWrite>>>,
}

impl ProxyServer {
    pub fn new(policy: PolicyEngine) -> Self {
        let console = match DirectConsole::open() {
            Ok(c) => Some(c),
            Err(e) => {
                warn!("Could not open direct TTY console: {}. Interactive approvals will be skipped or auto-denied.", e);
                None
            }
        };

        let audit_path = policy.config().audit_log.clone();
        let audit_level = policy.config().audit_level;

        Self {
            dlp: Arc::new(
                DlpEngine::new().with_base64_heuristic(policy.config().dlp_base64_heuristic),
            ),
            policy: Arc::new(policy),
            console: Arc::new(Mutex::new(console)),
            no_prompt: false,
            next_session_cache: Default::default(),
            audit_path,
            audit_level,
            audit_write_lock: Arc::new(std::sync::Mutex::new(())),
            custom_in: Arc::new(Mutex::new(None)),
            custom_out: Arc::new(Mutex::new(None)),
            custom_err: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_console(policy: PolicyEngine, console: Option<DirectConsole>) -> Self {
        let audit_path = policy.config().audit_log.clone();
        let audit_level = policy.config().audit_level;
        // Passing no console here is the explicit `--no-prompt` mode.
        let no_prompt = console.is_none();

        Self {
            dlp: Arc::new(
                DlpEngine::new().with_base64_heuristic(policy.config().dlp_base64_heuristic),
            ),
            policy: Arc::new(policy),
            console: Arc::new(Mutex::new(console)),
            no_prompt,
            next_session_cache: Default::default(),
            audit_path,
            audit_level,
            audit_write_lock: Arc::new(std::sync::Mutex::new(())),
            custom_in: Arc::new(Mutex::new(None)),
            custom_out: Arc::new(Mutex::new(None)),
            custom_err: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_audit(mut self, path: PathBuf, level: AuditLevel) -> Self {
        self.audit_path = Some(path);
        self.audit_level = level;
        self
    }

    /// Returns the approval cache for the next session started on this proxy.
    pub fn session_cache(&self) -> Arc<Mutex<SessionApprovalCache>> {
        self.next_session_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Sets custom I/O streams (useful for integration tests or embedding)
    pub fn with_io<R, W, E>(mut self, stdin: R, stdout: W, stderr: E) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
        E: AsyncWrite + Unpin + Send + 'static,
    {
        // Replace the slots instead of locking them, so this cannot panic if a slot is held elsewhere.
        self.custom_in = Arc::new(Mutex::new(Some(Box::new(stdin))));
        self.custom_out = Arc::new(Mutex::new(Some(Box::new(stdout))));
        self.custom_err = Arc::new(Mutex::new(Some(Box::new(stderr))));
        self
    }

    /// Spawns the wrapped MCP server command and intercepts communication via configured or default stdio
    pub async fn wrap_and_run(&self, command: &str, args: &[String]) -> anyhow::Result<i32> {
        let client_in: BoxedAsyncRead = {
            let mut guard = self.custom_in.lock().await;
            guard.take().unwrap_or_else(|| Box::new(tokio::io::stdin()))
        };
        let client_out: BoxedAsyncWrite = {
            let mut guard = self.custom_out.lock().await;
            guard
                .take()
                .unwrap_or_else(|| Box::new(tokio::io::stdout()))
        };
        let client_err: BoxedAsyncWrite = {
            let mut guard = self.custom_err.lock().await;
            guard
                .take()
                .unwrap_or_else(|| Box::new(tokio::io::stderr()))
        };

        self.wrap_and_run_streams(command, args, client_in, client_out, client_err)
            .await
    }

    /// Intercepts communication between custom client streams and the wrapped child MCP server
    pub async fn wrap_and_run_streams<R, W, E>(
        &self,
        command: &str,
        args: &[String],
        client_in: R,
        client_out: W,
        client_err: E,
    ) -> anyhow::Result<i32>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
        E: AsyncWrite + Unpin + Send + 'static,
    {
        let audit_key = std::env::var_os("MOAT_AUDIT_KEY");
        if audit_key.as_ref().is_some_and(|v| v.is_empty()) {
            anyhow::bail!("MOAT_AUDIT_KEY must not be empty");
        }
        info!(
            "Spawning protected MCP server: {} ({} arguments)",
            command,
            args.len()
        );

        let executable = crate::command::resolve_command(command.as_ref())
            .map_err(|e| anyhow::anyhow!("Failed to spawn wrapped command '{}': {}", command, e))?;
        let mut child_command = Command::new(executable);
        mcp_moat_core::child_env::configure_child(child_command.as_std_mut(), self.policy.config());
        #[cfg(any(unix, windows))]
        crate::process::prepare(&mut child_command);
        let mut child = child_command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| anyhow::anyhow!("Failed to spawn wrapped command '{}': {}", command, e))?;
        #[cfg(any(unix, windows))]
        let mut child_job = match crate::process::attach_and_resume(&mut child) {
            Ok(job) => Some(job),
            Err(error) => {
                let _ = child.wait().await;
                return Err(error.into());
            }
        };

        let (child_stdin, child_stdout, child_stderr) =
            match require_child_pipes(child.stdin.take(), child.stdout.take(), child.stderr.take())
            {
                Ok(pipes) => pipes,
                Err(e) => {
                    // Fail closed: do not leave an unsupervised child running.
                    let _ = child.start_kill();
                    #[cfg(any(unix, windows))]
                    child_job.take();
                    let _ = child.wait().await;
                    return Err(e);
                }
            };

        let client_out_writer = Arc::new(Mutex::new(client_out));

        // Child stdin writer with a priority lane so keepalive pings are not stuck behind slow tool calls.
        let (priority_tx, priority_rx) = tokio::sync::mpsc::channel::<QueuedLine>(100);
        let (normal_tx, normal_rx) = tokio::sync::mpsc::channel::<QueuedLine>(1000);
        let queue_budget = Arc::new(tokio::sync::Semaphore::new(QUEUE_BUDGET_KIB as usize));
        let priority_budget = Arc::new(tokio::sync::Semaphore::new(QUEUE_BUDGET_KIB as usize));
        let console_gate = Arc::new(tokio::sync::Semaphore::new(1));
        let shutdown_cancel = Arc::new(AtomicBool::new(false));
        let active_approvals = Arc::new(Mutex::new(ActiveApprovals::new()));

        let child_stdin_handle = tokio::spawn(framing::write_child_stdin(
            child_stdin,
            priority_rx,
            normal_rx,
        ));

        // Audit writes are serialized and acknowledged before the caller can forward an action.
        let audit_failed = Arc::new(AtomicBool::new(false));
        let log_event = audit::logger(
            self.audit_path.clone(),
            audit_key,
            Arc::clone(&self.audit_write_lock),
            self.audit_level,
            Arc::clone(&self.dlp),
            Arc::clone(&audit_failed),
        );

        // Task 1: Inbound stream (LLM Client in -> Child MCP server stdin)
        let policy = Arc::clone(&self.policy);
        let console = Arc::clone(&self.console);
        let no_prompt = self.no_prompt;
        let session_cache = std::mem::take(
            &mut *self
                .next_session_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let session_cache_for_outbound = Arc::clone(&session_cache);
        let client_out_for_inbound = Arc::clone(&client_out_writer);
        let priority_tx_clone = priority_tx.clone();
        let normal_tx_clone = normal_tx.clone();
        let log_inbound = log_event.clone();
        let has_audit = self.audit_path.is_some();
        let audit_failed_for_inbound = Arc::clone(&audit_failed);
        let approval_tasks = Arc::new(Mutex::new(JoinSet::new()));
        let approval_tasks_inbound = Arc::clone(&approval_tasks);

        let inbound_handle = tokio::spawn(inbound::run(inbound::Inbound {
            client_in,
            policy,
            console,
            no_prompt,
            session_cache,
            client_out_for_inbound,
            priority_tx_clone,
            normal_tx_clone,
            queue_budget: Arc::clone(&queue_budget),
            priority_budget: Arc::clone(&priority_budget),
            console_gate: Arc::clone(&console_gate),
            shutdown_cancel: Arc::clone(&shutdown_cancel),
            active_approvals: Arc::clone(&active_approvals),
            log_inbound,
            has_audit,
            audit_failed_for_inbound,
            approval_tasks_inbound,
        }));

        // Task 2: Outbound stream (Child MCP server stdout -> Client stdout) with AST-DLP Sanitization & Token Optimization
        let client_out_for_outbound = Arc::clone(&client_out_writer);
        let dlp_for_stdout = Arc::clone(&self.dlp);
        let policy_for_stdout = Arc::clone(&self.policy);
        let log_outbound = log_event.clone();
        let delivery = Arc::new(outbound::Delivery::default());
        let outbound_handle = tokio::spawn(outbound::run(
            child_stdout,
            client_out_for_outbound,
            dlp_for_stdout,
            policy_for_stdout,
            session_cache_for_outbound,
            log_outbound,
            Arc::clone(&delivery),
        ));

        // Task 3: Autonomous Stderr-Drain-Task (prevents OS kernel pipe buffer deadlocks)
        let dlp_for_stderr = Arc::clone(&self.dlp);
        let console_for_stderr = Arc::clone(&self.console);
        let log_stderr = log_event.clone();
        let stderr_handle = tokio::spawn(stderr::drain(
            child_stderr,
            client_err,
            console_for_stderr,
            dlp_for_stderr,
            log_stderr,
        ));

        // Lifecycle management: wait for client input closure, child exit, or broken client stdout
        let mut inbound_handle = inbound_handle;
        let mut child_stdin_handle = child_stdin_handle;
        let mut outbound_handle = outbound_handle;
        let mut stderr_handle = stderr_handle;
        let mut complete = true;
        let mut inbound_joined = false;
        let exit_code = tokio::select! {
            status_res = child.wait() => {
                let status = status_res?;
                #[cfg(any(unix, windows))]
                child_job.take();
                inbound_handle.abort();
                child_stdin_handle.abort();
                complete &= outbound::finish(&mut outbound_handle, &delivery, crate::stop_signal()).await;
                if !matches!(tokio::time::timeout(Duration::from_millis(500), &mut stderr_handle).await, Ok(Ok(()))) { stderr_handle.abort(); complete = false; }
                exit_code_after(get_exit_code(status), &delivery)
            }
            inbound_result = &mut inbound_handle => {
                inbound_joined = true;
                if inbound_result.is_err() {
                    complete = false;
                    // Drop approval senders immediately so child_stdin_handle can finish.
                    cancel_approval_tasks(&approval_tasks, &active_approvals, &shutdown_cancel).await;
                }
                // Inbound stream finished (client closed stdin)
                // Drop writer senders so child_stdin writer task finishes and closes child stdin
                drop(priority_tx);
                drop(normal_tx);
                let graceful_shutdown = async {
                    if (&mut child_stdin_handle).await.is_err() { complete = false; }
                    child.wait().await
                };
                let exit_code = match wait_for_end(graceful_shutdown, &delivery).await {
                    Ended(Ok(status)) => get_exit_code(status),
                    Ended(Err(e)) => {
                        complete = false;
                        error!("Error waiting for child exit: {}", e);
                        1
                    }
                    reason => {
                        complete = false;
                        child_stdin_handle.abort();
                        let stopped = matches!(reason, Stopped(_));
                        if stopped {
                            warn!("Received a signal; killing child process");
                            outbound_handle.abort();
                        } else {
                            warn!("Child MCP server did not exit in time; killing child process");
                        }
                        let _ = child.start_kill();
                        #[cfg(any(unix, windows))]
                        child_job.take();
                        let _ = child.wait().await;
                        match reason {
                            Stopped(code) => code,
                            _ => 1,
                        }
                    }
                };
                #[cfg(any(unix, windows))]
                child_job.take();
                complete &= outbound::finish(&mut outbound_handle, &delivery, crate::stop_signal()).await;
                if !matches!(tokio::time::timeout(Duration::from_millis(500), &mut stderr_handle).await, Ok(Ok(()))) { stderr_handle.abort(); complete = false; }
                exit_code_after(exit_code, &delivery)
            }
            outbound_result = &mut outbound_handle => {
                if outbound_result.is_err() { complete = false; }
                // Outbound stream ended (child stdout closed or client stdout failed)
                // Wait with a 3s grace period for child process to exit and propagate exit code
                inbound_handle.abort();
                child_stdin_handle.abort();
                let exit_code = match tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
                    Ok(Ok(status)) => get_exit_code(status),
                    Ok(Err(e)) => {
                        complete = false;
                        error!("Error waiting for child exit: {}", e);
                        1
                    }
                    Err(_) => {
                        complete = false;
                        warn!("Child MCP server did not exit within 3s grace period; killing child process");
                        let _ = child.start_kill();
                        #[cfg(any(unix, windows))]
                        child_job.take();
                        let _ = child.wait().await;
                        1
                    }
                };
                #[cfg(any(unix, windows))]
                child_job.take();
                if !matches!(tokio::time::timeout(Duration::from_millis(500), &mut stderr_handle).await, Ok(Ok(()))) { stderr_handle.abort(); complete = false; }
                exit_code_after(exit_code, &delivery)
            }
            _ = tokio::signal::ctrl_c() => {
                complete = false;
                outbound_handle.abort();
                warn!("Received SIGINT/Ctrl+C; terminating child MCP server cleanly");
                inbound_handle.abort();
                child_stdin_handle.abort();
                let _ = child.start_kill();
                #[cfg(any(unix, windows))]
                child_job.take();
                let _ = child.wait().await;
                if !matches!(tokio::time::timeout(Duration::from_millis(500), &mut stderr_handle).await, Ok(Ok(()))) { stderr_handle.abort(); complete = false; }
                130
            }
            _ = crate::wait_for_sigterm() => {
                complete = false;
                outbound_handle.abort();
                warn!("Received SIGTERM; terminating child MCP server cleanly");
                inbound_handle.abort();
                child_stdin_handle.abort();
                let _ = child.start_kill();
                #[cfg(any(unix, windows))]
                child_job.take();
                let _ = child.wait().await;
                if !matches!(tokio::time::timeout(Duration::from_millis(500), &mut stderr_handle).await, Ok(Ok(()))) { stderr_handle.abort(); complete = false; }
                143
            }
        };

        if !inbound_joined {
            inbound_handle.abort();
            let _ = inbound_handle.await;
        }
        cancel_approval_tasks(&approval_tasks, &active_approvals, &shutdown_cancel).await;

        if !complete {
            warn!("Session did not shut down cleanly; audit session_end seal omitted");
        } else if !log_event(
            AuditDirection::Internal,
            "session_end".into(),
            None,
            None,
            None,
            None,
            None,
            None,
        ) {
            return Err(anyhow::anyhow!("Audit session end could not be written"));
        }
        Ok(exit_code)
    }
}

/// Output that did not reach the client is a failure, also if the server ended without one.
fn exit_code_after(code: i32, delivery: &outbound::Delivery) -> i32 {
    if code == 0 && delivery.waits_for_client() {
        warn!("The last output of the server did not reach the client");
        return 1;
    }
    code
}

enum End<T> {
    Ended(T),
    TimedOut,
    Stopped(i32),
}
use End::{Ended, Stopped, TimedOut};

/// The server gets three seconds to end after the client has closed its input, or ten if the client
/// is still taking output.
async fn wait_for_end<T>(
    end: impl std::future::Future<Output = T>,
    delivery: &outbound::Delivery,
) -> End<T> {
    let mut end = std::pin::pin!(end);
    let mut stop = std::pin::pin!(crate::stop_signal());
    let mut patience = outbound::Patience::new(delivery);
    loop {
        tokio::select! {
            result = &mut end => return Ended(result),
            code = &mut stop => return Stopped(code),
            _ = tokio::time::sleep(outbound::Patience::TICK) => if patience.is_over(6, 20) { return TimedOut },
        }
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use mcp_moat_core::PolicyConfig;

    #[test]
    fn missing_child_stdin_is_an_error() {
        let r = require_child_pipes(None::<u8>, Some(1u8), Some(1u8));
        assert!(r.unwrap_err().to_string().contains("stdin"));
    }

    #[test]
    fn missing_child_stdout_is_an_error() {
        let r = require_child_pipes(Some(1u8), None::<u8>, Some(1u8));
        assert!(r.unwrap_err().to_string().contains("stdout"));
    }

    #[test]
    fn missing_child_stderr_is_an_error() {
        let r = require_child_pipes(Some(1u8), Some(1u8), None::<u8>);
        assert!(r.unwrap_err().to_string().contains("stderr"));
    }

    #[test]
    fn all_child_pipes_present_is_ok() {
        assert!(require_child_pipes(Some(1u8), Some(2u8), Some(3u8)).is_ok());
    }

    #[tokio::test]
    async fn cancelled_approval_tasks_cannot_run_post_prompt_effects() {
        let completed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let completed_in_task = Arc::clone(&completed);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let tasks = Mutex::new(JoinSet::new());
        let active = Mutex::new(ActiveApprovals::new());
        let shutdown_cancel = AtomicBool::new(false);
        tasks.lock().await.spawn(async move {
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
            completed_in_task.store(true, Ordering::Release);
        });
        started_rx.await.unwrap();

        tokio::time::timeout(
            Duration::from_millis(100),
            cancel_approval_tasks(&tasks, &active, &shutdown_cancel),
        )
        .await
        .expect("approval task cancellation must not wait for the prompt");
        assert!(
            tasks.lock().await.is_empty(),
            "cancelled approval task must be joined"
        );
        assert!(!completed.load(Ordering::Acquire));
    }

    #[test]
    fn with_io_does_not_panic_when_a_slot_is_locked() {
        let policy = PolicyEngine::new(PolicyConfig::default()).unwrap();
        let server = ProxyServer::new(policy);
        let held = Arc::clone(&server.custom_in);
        let _guard = held.try_lock().unwrap();
        let _server = server.with_io(tokio::io::empty(), tokio::io::sink(), tokio::io::sink());
    }
}
