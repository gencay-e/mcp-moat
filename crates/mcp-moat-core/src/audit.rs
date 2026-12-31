use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum AuditLevel {
    #[default]
    Full,
    DecisionsOnly,
    ViolationsOnly,
}

impl std::str::FromStr for AuditLevel {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "full" => Ok(AuditLevel::Full),
            "decisions_only" | "decisions" => Ok(AuditLevel::DecisionsOnly),
            "violations_only" | "violations" => Ok(AuditLevel::ViolationsOnly),
            _ => Err(format!(
                "Unknown audit level: '{}'. Expected full, decisions_only, or violations_only",
                s
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDirection {
    Inbound,
    Outbound,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AuditDecision {
    Allow,
    Block { reason: String },
    AskOperator { summary: String },
}

impl AuditDecision {
    pub fn is_violation(&self) -> bool {
        matches!(self, AuditDecision::Block { .. })
    }
}

// An unknown field is not covered by the hash, so it would be an unnoticed change.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub sequence: u64,
    pub timestamp: String,
    pub session_id: String,
    pub direction: AuditDirection,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<AuditDecision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_decision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_preview: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dlp_redactions: Option<usize>,
    pub prev_hash: String,
    pub entry_hash: String,
    /// `"hmac-sha256"` (keyed with `MOAT_AUDIT_KEY`) or `"sha256"`. Absent in 0.4.x logs. Not part
    /// of the hash: it only lets a verifier without the key report `KeyRequired`; a verifier with
    /// the key always checks the HMAC, whatever this field says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_algorithm: Option<String>,
}

pub const HASH_ALGORITHM_HMAC: &str = "hmac-sha256";
pub const HASH_ALGORITHM_SHA256: &str = "sha256";

impl AuditEvent {
    /// Computes the cryptographic SHA-256 hash for an event over its canonical content + prev_hash
    #[allow(clippy::too_many_arguments)] // part of the public hashing API; fields are hashed one by one
    pub fn compute_hash(
        sequence: u64,
        timestamp: &str,
        session_id: &str,
        direction: AuditDirection,
        method: &str,
        tool_name: Option<&str>,
        target_path: Option<&str>,
        decision: Option<&AuditDecision>,
        operator_decision: Option<&str>,
        payload_preview: Option<&str>,
        dlp_redactions: Option<usize>,
        prev_hash: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(sequence.to_le_bytes());
        hasher.update((timestamp.len() as u32).to_le_bytes());
        hasher.update(timestamp.as_bytes());
        hasher.update((session_id.len() as u32).to_le_bytes());
        hasher.update(session_id.as_bytes());
        hasher.update(format!("{:?}", direction).as_bytes());
        hasher.update((method.len() as u32).to_le_bytes());
        hasher.update(method.as_bytes());

        if let Some(t) = tool_name {
            hasher.update([1u8]);
            hasher.update((t.len() as u32).to_le_bytes());
            hasher.update(t.as_bytes());
        } else {
            hasher.update([0u8]);
        }

        if let Some(p) = target_path {
            hasher.update([1u8]);
            hasher.update((p.len() as u32).to_le_bytes());
            hasher.update(p.as_bytes());
        } else {
            hasher.update([0u8]);
        }

        if let Some(d) = decision {
            let d_str = format!("{:?}", d);
            hasher.update([1u8]);
            hasher.update((d_str.len() as u32).to_le_bytes());
            hasher.update(d_str.as_bytes());
        } else {
            hasher.update([0u8]);
        }

        if let Some(o) = operator_decision {
            hasher.update([1u8]);
            hasher.update((o.len() as u32).to_le_bytes());
            hasher.update(o.as_bytes());
        } else {
            hasher.update([0u8]);
        }

        if let Some(pay) = payload_preview {
            hasher.update([1u8]);
            hasher.update((pay.len() as u32).to_le_bytes());
            hasher.update(pay.as_bytes());
        } else {
            hasher.update([0u8]);
        }

        if let Some(r) = dlp_redactions {
            hasher.update([1u8]);
            hasher.update((r as u64).to_le_bytes());
        } else {
            hasher.update([0u8]);
        }

        hasher.update(prev_hash.as_bytes());
        let result = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for byte in result {
            use std::fmt::Write;
            let _ = write!(hex, "{:02x}", byte);
        }
        hex
    }

    pub fn verify_hash(&self) -> bool {
        self.verify_hash_with_key(None)
    }
    fn verify_hash_with_key(&self, key: Option<&[u8]>) -> bool {
        let expected = Self::compute_hash(
            self.sequence,
            &self.timestamp,
            &self.session_id,
            self.direction,
            &self.method,
            self.tool_name.as_deref(),
            self.target_path.as_deref(),
            self.decision.as_ref(),
            self.operator_decision.as_deref(),
            self.payload_preview.as_deref(),
            self.dlp_redactions,
            &self.prev_hash,
        );
        let Some(key) = key else {
            return expected == self.entry_hash;
        };
        use hmac::{Hmac, KeyInit, Mac};
        let Some(tag) = decode_hex(&self.entry_hash) else {
            return false;
        };
        if tag.len() != 32 {
            return false;
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(b"mcp-moat audit hmac-sha256 v1\0");
        mac.update(expected.as_bytes());
        mac.verify_slice(&tag).is_ok()
    }
}

fn keyed_hash(hash: &str, key: Option<&[u8]>) -> String {
    let Some(key) = key else {
        return hash.to_string();
    };
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(b"mcp-moat audit hmac-sha256 v1\0");
    mac.update(hash.as_bytes());
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Helper that manages cryptographic sequence numbering and hash chaining for a session
#[derive(Clone)]
pub struct AuditChain {
    session_id: String,
    next_sequence: u64,
    last_hash: String,
    key: Option<Vec<u8>>,
}

impl AuditChain {
    pub fn new(session_id: impl Into<String>) -> Self {
        Self::with_key(session_id, None)
    }
    pub fn with_key(session_id: impl Into<String>, key: Option<Vec<u8>>) -> Self {
        Self {
            session_id: session_id.into(),
            next_sequence: 1,
            last_hash: GENESIS_HASH.to_string(),
            key,
        }
    }

    #[allow(clippy::too_many_arguments)] // mirrors the audit record fields
    pub fn create_event(
        &mut self,
        timestamp: String,
        direction: AuditDirection,
        method: String,
        tool_name: Option<String>,
        target_path: Option<String>,
        decision: Option<AuditDecision>,
        operator_decision: Option<String>,
        payload_preview: Option<String>,
        dlp_redactions: Option<usize>,
    ) -> AuditEvent {
        let seq = self.next_sequence;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .expect("AuditChain sequence overflow");

        let prev = self.last_hash.clone();
        let entry_hash = AuditEvent::compute_hash(
            seq,
            &timestamp,
            &self.session_id,
            direction,
            &method,
            tool_name.as_deref(),
            target_path.as_deref(),
            decision.as_ref(),
            operator_decision.as_deref(),
            payload_preview.as_deref(),
            dlp_redactions,
            &prev,
        );

        let entry_hash = keyed_hash(&entry_hash, self.key.as_deref());
        self.last_hash = entry_hash.clone();

        AuditEvent {
            sequence: seq,
            timestamp,
            session_id: self.session_id.clone(),
            direction,
            method,
            tool_name,
            target_path,
            decision,
            operator_decision,
            payload_preview,
            dlp_redactions,
            prev_hash: prev,
            entry_hash,
            hash_algorithm: Some(
                if self.key.is_some() {
                    HASH_ALGORITHM_HMAC
                } else {
                    HASH_ALGORITHM_SHA256
                }
                .to_string(),
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuditVerificationStatus {
    /// Every record verified (and every session sealed when a seal was required).
    Valid,
    /// No records at all: nothing was verified.
    Empty,
    /// The chain is intact but a session has no `session_end` seal (`--require-seal`).
    MissingSeal,
    /// The log was written with `MOAT_AUDIT_KEY` and no key was supplied.
    KeyRequired,
    /// The last record is cut off (an interrupted write); the records before it verified.
    Incomplete,
    /// A record, the chain or a checkpoint does not match.
    Tampered,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationReport {
    pub total_records: usize,
    pub is_valid: bool,
    pub status: AuditVerificationStatus,
    pub tampered_sequence: Option<u64>,
    pub error_message: Option<String>,
}

impl VerificationReport {
    pub fn status(&self) -> AuditVerificationStatus {
        self.status
    }

    fn failed(
        status: AuditVerificationStatus,
        total_records: usize,
        tampered_sequence: Option<u64>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            total_records,
            is_valid: false,
            status,
            tampered_sequence,
            error_message: Some(message.into()),
        }
    }
}

/// Per session: last sequence, last entry hash, sealed.
type SessionState = HashMap<String, (u64, String, bool)>;
/// Entry hashes seen at requested `(session, sequence)` positions.
type SeenPositions = HashMap<(String, u64), String>;
type ChainOutcome = (VerificationReport, SessionState, SeenPositions);

/// Verifies the cryptographic SHA-256 hash-chain of an audit log stream
pub fn verify_audit_log(
    reader: impl io::BufRead,
) -> Result<VerificationReport, Box<dyn std::error::Error>> {
    verify_audit_log_with_options(reader, None, false)
}

pub fn verify_audit_log_with_options(
    reader: impl io::BufRead,
    key: Option<&[u8]>,
    require_seal: bool,
) -> Result<VerificationReport, Box<dyn std::error::Error>> {
    let empty = std::collections::HashSet::new();
    Ok(verify_chain(reader, key, require_seal, &empty)?.0)
}

pub const MAX_AUDIT_LINE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedLineRead {
    Eof,
    Line,
    TooLong,
}

/// Reads one `\n`-delimited line into `buf` without allocating past `max_bytes`.
/// Oversized lines are discarded up to `\n` (or EOF) and reported as `BoundedLineRead::TooLong`.
pub fn read_bounded_audit_line(
    reader: &mut impl io::BufRead,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<BoundedLineRead> {
    buf.clear();
    let mut too_long = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if available.is_empty() {
            if too_long {
                return Ok(BoundedLineRead::TooLong);
            }
            return Ok(if buf.is_empty() {
                BoundedLineRead::Eof
            } else {
                BoundedLineRead::Line
            });
        }
        let (consume, got_nl) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };
        if !too_long {
            if buf.len().saturating_add(consume) > max_bytes {
                buf.clear();
                too_long = true;
            } else {
                buf.extend_from_slice(&available[..consume]);
            }
        }
        reader.consume(consume);
        if got_nl {
            return Ok(if too_long {
                BoundedLineRead::TooLong
            } else {
                BoundedLineRead::Line
            });
        }
    }
}

fn sanitize_error_text(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Verifies the chain. For every `(session, sequence)` in `wanted`, returns the entry hash seen.
fn verify_chain(
    mut reader: impl io::BufRead,
    key: Option<&[u8]>,
    require_seal: bool,
    wanted: &std::collections::HashSet<(String, u64)>,
) -> io::Result<ChainOutcome> {
    use AuditVerificationStatus::*;
    let mut interrupted = Vec::new();
    let mut sessions: SessionState = HashMap::new();
    let mut seen: SeenPositions = HashMap::new();
    let mut count = 0;
    let done = |report, sessions, seen| Ok((report, sessions, seen));

    // Stream line by line with a 16 MiB cap so corrupted audit logs cannot exhaust RAM.
    let mut line_bytes = Vec::new();
    let mut line_index = 0usize;
    loop {
        match read_bounded_audit_line(&mut reader, &mut line_bytes, MAX_AUDIT_LINE_BYTES)? {
            BoundedLineRead::Eof => break,
            BoundedLineRead::TooLong => {
                let message = format!(
                    "Audit record on line {} exceeds 16 MiB limit",
                    line_index + 1
                );
                return done(
                    VerificationReport::failed(Tampered, count, None, message),
                    sessions,
                    seen,
                );
            }
            BoundedLineRead::Line => {}
        }
        let current_line = line_index + 1;
        line_index += 1;
        // Half a record can end inside a character, so invalid UTF-8 is no read error.
        let line = String::from_utf8_lossy(&line_bytes);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let event: AuditEvent = match serde_json::from_str(trimmed) {
            Ok(ev) => ev,
            // Half a record: a full disk or a crash ended that session. The chain of every
            // session is still checked, and the log never counts as valid.
            Err(e) if e.is_eof() => {
                interrupted.push(current_line.to_string());
                continue;
            }
            Err(e) => {
                let message = format!(
                    "Malformed audit record on line {}: {}",
                    current_line,
                    sanitize_error_text(&e.to_string())
                );
                return done(
                    VerificationReport::failed(Tampered, count, None, message),
                    sessions,
                    seen,
                );
            }
        };
        count += 1;

        if !matches!(
            event.hash_algorithm.as_deref(),
            None | Some(HASH_ALGORITHM_HMAC) | Some(HASH_ALGORITHM_SHA256)
        ) {
            return done(
                VerificationReport::failed(
                    Tampered,
                    count,
                    Some(event.sequence),
                    format!("Unknown hash_algorithm at sequence {}", event.sequence),
                ),
                sessions,
                seen,
            );
        }

        if key.is_none() && event.hash_algorithm.as_deref() == Some(HASH_ALGORITHM_HMAC) {
            let message =
                "Audit log is authenticated with HMAC-SHA256; set MOAT_AUDIT_KEY to verify it";
            return done(
                VerificationReport::failed(KeyRequired, count, None, message),
                sessions,
                seen,
            );
        }

        if key.is_some() && event.hash_algorithm.as_deref() == Some(HASH_ALGORITHM_SHA256) {
            let message = format!(
                "Record at sequence {} is not HMAC-authenticated, but a key was supplied",
                event.sequence
            );
            return done(
                VerificationReport::failed(Tampered, count, Some(event.sequence), message),
                sessions,
                seen,
            );
        }

        let tampered = |message: String| {
            VerificationReport::failed(Tampered, count, Some(event.sequence), message)
        };
        let previous = sessions.get(&event.session_id).cloned();
        match &previous {
            None => {
                if event.sequence != 1 {
                    return done(
                        tampered(format!(
                            "Invalid starting sequence: expected sequence 1, found {}",
                            event.sequence
                        )),
                        sessions,
                        seen,
                    );
                }
                if event.prev_hash != GENESIS_HASH {
                    return done(
                        tampered(
                            "Broken genesis hash at sequence 1: genesis hash mismatch".to_string(),
                        ),
                        sessions,
                        seen,
                    );
                }
            }
            Some((last_seq, last_hash, sealed)) => {
                if *sealed {
                    return done(
                        tampered("Event after session end".to_string()),
                        sessions,
                        seen,
                    );
                }
                let Some(expected_seq) = last_seq.checked_add(1) else {
                    return done(
                        tampered("Sequence number overflow".to_string()),
                        sessions,
                        seen,
                    );
                };
                if event.sequence != expected_seq {
                    return done(
                        tampered(format!(
                            "Broken sequence continuity: expected sequence {}, found {}",
                            expected_seq, event.sequence
                        )),
                        sessions,
                        seen,
                    );
                }
                if event.prev_hash != *last_hash {
                    return done(
                        tampered(format!(
                            "Broken hash chain at sequence {}: previous entry hash mismatch",
                            event.sequence
                        )),
                        sessions,
                        seen,
                    );
                }
            }
        }
        if !event.verify_hash_with_key(key) {
            return done(
                tampered(format!(
                    "Corrupted entry hash at sequence {}: content does not match hash",
                    event.sequence
                )),
                sessions,
                seen,
            );
        }

        let position = (event.session_id.clone(), event.sequence);
        if wanted.contains(&position) {
            seen.insert(position, event.entry_hash.clone());
        }
        let sealed = event.direction == AuditDirection::Internal && event.method == "session_end";
        sessions.insert(event.session_id, (event.sequence, event.entry_hash, sealed));
    }

    if !interrupted.is_empty() {
        // An interrupted record explains one missing end record. Every open session is named, so
        // that it cannot hide the deleted end of another one.
        let mut open: Vec<String> = sessions
            .iter()
            .filter(|(_, (_, _, sealed))| !sealed)
            .map(|(id, _)| id.escape_debug().to_string())
            .collect();
        open.sort_unstable();
        let message = format!(
            "Interrupted audit record on line {}; sessions without an end record: {}",
            interrupted.join(", "),
            if open.is_empty() {
                "none".to_string()
            } else {
                open.join(", ")
            }
        );
        return done(
            VerificationReport::failed(Incomplete, count, None, message),
            sessions,
            seen,
        );
    }

    if count == 0 {
        return done(
            VerificationReport::failed(Empty, 0, None, "Audit log contains no records"),
            sessions,
            seen,
        );
    }

    if require_seal && sessions.values().any(|(_, _, sealed)| !sealed) {
        return done(
            VerificationReport::failed(MissingSeal, count, None, "Missing session end seal"),
            sessions,
            seen,
        );
    }
    done(
        VerificationReport {
            total_records: count,
            is_valid: true,
            status: Valid,
            tampered_sequence: None,
            error_message: None,
        },
        sessions,
        seen,
    )
}

/// Last verified position of one session at checkpoint time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointSession {
    pub session_id: String,
    pub last_sequence: u64,
    pub last_hash: String,
    pub sealed: bool,
}

/// Signed snapshot of an audit log, meant to be stored outside the log's directory. Verifying
/// the log against it detects a deleted log, a log cut back before the checkpoint and a log
/// replaced by other sessions, which the hash chain alone cannot (see SECURITY.md).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCheckpoint {
    pub format: String,
    pub version: u32,
    pub created_at: String,
    pub total_records: usize,
    pub sessions: Vec<CheckpointSession>,
    /// HMAC-SHA256 with `MOAT_AUDIT_KEY` over the fields above, hex encoded.
    pub signature: String,
}

pub const CHECKPOINT_FORMAT: &str = "mcp-moat-audit-checkpoint";

impl AuditCheckpoint {
    fn signing_input(&self) -> Vec<u8> {
        // the fields in declaration order, signature excluded; serde_json keeps struct order
        let body = serde_json::json!([
            self.format,
            self.version,
            self.created_at,
            self.total_records,
            self.sessions,
        ]);
        let mut input = b"mcp-moat audit checkpoint v1\0".to_vec();
        input.extend_from_slice(body.to_string().as_bytes());
        input
    }

    fn mac(&self, key: &[u8]) -> hmac::Hmac<Sha256> {
        use hmac::{KeyInit, Mac};
        let mut mac =
            hmac::Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(&self.signing_input());
        mac
    }

    fn signature_valid(&self, key: &[u8]) -> bool {
        use hmac::Mac;
        let Some(tag) = decode_hex(&self.signature) else {
            return false;
        };
        self.format == CHECKPOINT_FORMAT
            && self.version == 1
            && self.mac(key).verify_slice(&tag).is_ok()
    }
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2)
        || !bytes
            .iter()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let s = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(s, 16).ok()
        })
        .collect()
}

/// Verifies the log and, if it is intact, returns a checkpoint signed with `key`.
pub fn create_audit_checkpoint(
    reader: impl io::BufRead,
    key: &[u8],
    created_at: String,
) -> Result<AuditCheckpoint, VerificationReport> {
    use hmac::Mac;
    let empty = std::collections::HashSet::new();
    let (report, sessions, _) = verify_chain(reader, Some(key), false, &empty).map_err(|e| {
        VerificationReport::failed(AuditVerificationStatus::Tampered, 0, None, e.to_string())
    })?;
    if !report.is_valid {
        return Err(report);
    }
    let mut sessions: Vec<CheckpointSession> = sessions
        .into_iter()
        .map(
            |(session_id, (last_sequence, last_hash, sealed))| CheckpointSession {
                session_id,
                last_sequence,
                last_hash,
                sealed,
            },
        )
        .collect();
    sessions.sort_by(|a, b| a.session_id.cmp(&b.session_id));
    let mut checkpoint = AuditCheckpoint {
        format: CHECKPOINT_FORMAT.to_string(),
        version: 1,
        created_at,
        total_records: report.total_records,
        sessions,
        signature: String::new(),
    };
    checkpoint.signature = checkpoint
        .mac(key)
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(checkpoint)
}

/// Verifies the log and that it still contains every session position the checkpoint recorded.
/// Records appended after the checkpoint are fine.
pub fn verify_audit_log_with_checkpoint(
    reader: impl io::BufRead,
    key: &[u8],
    require_seal: bool,
    checkpoint: &AuditCheckpoint,
) -> Result<VerificationReport, Box<dyn std::error::Error>> {
    use AuditVerificationStatus::Tampered;
    if !checkpoint.signature_valid(key) {
        return Ok(VerificationReport::failed(
            Tampered,
            0,
            None,
            "Checkpoint signature does not match (wrong key or modified checkpoint)",
        ));
    }
    let wanted: std::collections::HashSet<(String, u64)> = checkpoint
        .sessions
        .iter()
        .map(|s| (s.session_id.clone(), s.last_sequence))
        .collect();
    let (report, _, seen) = verify_chain(reader, Some(key), require_seal, &wanted)?;
    if !report.is_valid {
        if !checkpoint.sessions.is_empty()
            && (report.status == AuditVerificationStatus::Empty
                || (report.status == AuditVerificationStatus::Incomplete
                    && checkpoint.sessions.iter().any(|s| {
                        seen.get(&(s.session_id.clone(), s.last_sequence)) != Some(&s.last_hash)
                    })))
        {
            return Ok(VerificationReport::failed(
                Tampered,
                report.total_records,
                report.tampered_sequence,
                format!(
                    "Audit log does not satisfy checkpoint: {}",
                    report.error_message.as_deref().unwrap_or("missing records")
                ),
            ));
        }
        return Ok(report);
    }
    for session in &checkpoint.sessions {
        match seen.get(&(session.session_id.clone(), session.last_sequence)) {
            Some(hash) if *hash == session.last_hash => {}
            Some(_) => {
                return Ok(VerificationReport::failed(
                    Tampered,
                    report.total_records,
                    Some(session.last_sequence),
                    format!(
                        "Session {} differs from the checkpoint at sequence {}",
                        session.session_id.escape_debug(),
                        session.last_sequence
                    ),
                ))
            }
            None => {
                return Ok(VerificationReport::failed(
                    Tampered,
                    report.total_records,
                    None,
                    format!(
                        "Session {} is missing records up to checkpointed sequence {}",
                        session.session_id.escape_debug(),
                        session.last_sequence
                    ),
                ))
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_chain_creation_and_verification() {
        let mut chain = AuditChain::new("session-123");

        let e1 = chain.create_event(
            "2026-10-24T00:00:01Z".to_string(),
            AuditDirection::Inbound,
            "initialize".to_string(),
            None,
            None,
            Some(AuditDecision::Allow),
            None,
            None,
            None,
        );

        let e2 = chain.create_event(
            "2026-10-24T00:00:02Z".to_string(),
            AuditDirection::Inbound,
            "tools/call".to_string(),
            Some("write_file".to_string()),
            Some("test.txt".to_string()),
            Some(AuditDecision::Block {
                reason: "Denied".to_string(),
            }),
            None,
            Some("content".to_string()),
            Some(0),
        );

        assert_eq!(e1.sequence, 1);
        assert_eq!(e1.prev_hash, GENESIS_HASH);
        assert_eq!(e2.sequence, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);

        assert!(e1.verify_hash());
        assert!(e2.verify_hash());

        // Verify log stream
        let log_data = format!(
            "{}\n{}\n",
            serde_json::to_string(&e1).unwrap(),
            serde_json::to_string(&e2).unwrap()
        );
        let report = verify_audit_log(log_data.as_bytes()).unwrap();
        assert!(report.is_valid);
        assert_eq!(report.total_records, 2);
    }

    #[test]
    fn test_tamper_detection_modified_content() {
        let mut chain = AuditChain::new("session-tamper");
        let mut e1 = chain.create_event(
            "2026-10-24T00:00:01Z".to_string(),
            AuditDirection::Inbound,
            "ping".to_string(),
            None,
            None,
            Some(AuditDecision::Allow),
            None,
            None,
            None,
        );

        // Tamper with event content without updating entry_hash
        e1.method = "tampered_method".to_string();

        let log_data = format!("{}\n", serde_json::to_string(&e1).unwrap());
        let report = verify_audit_log(log_data.as_bytes()).unwrap();
        assert!(!report.is_valid);
        assert_eq!(report.tampered_sequence, Some(1));
    }

    #[test]
    fn test_tamper_detection_deleted_line() {
        let mut chain = AuditChain::new("session-deletion");
        let e1 = chain.create_event(
            "2026-10-24T00:00:01Z".to_string(),
            AuditDirection::Inbound,
            "init".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let _e2 = chain.create_event(
            "2026-10-24T00:00:02Z".to_string(),
            AuditDirection::Inbound,
            "ping".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let e3 = chain.create_event(
            "2026-10-24T00:00:03Z".to_string(),
            AuditDirection::Inbound,
            "list".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        );

        // Attacker deletes line 2 (e2):
        let log_data = format!(
            "{}\n{}\n",
            serde_json::to_string(&e1).unwrap(),
            serde_json::to_string(&e3).unwrap()
        );
        let report = verify_audit_log(log_data.as_bytes()).unwrap();
        assert!(!report.is_valid);
        assert_eq!(
            report.tampered_sequence,
            Some(3),
            "Chain break must be caught on line 3"
        );
    }

    #[test]
    fn test_multi_session_verification() {
        let mut chain1 = AuditChain::new("session-1");
        let e1_1 = chain1.create_event(
            "2026-10-24T00:00:01Z".to_string(),
            AuditDirection::Inbound,
            "init".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let e1_2 = chain1.create_event(
            "2026-10-24T00:00:02Z".to_string(),
            AuditDirection::Inbound,
            "ping".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        );

        let mut chain2 = AuditChain::new("session-2");
        let e2_1 = chain2.create_event(
            "2026-10-24T00:01:01Z".to_string(),
            AuditDirection::Inbound,
            "init".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let e2_2 = chain2.create_event(
            "2026-10-24T00:01:02Z".to_string(),
            AuditDirection::Inbound,
            "tools/list".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        );

        let log_data = format!(
            "{}\n{}\n{}\n{}\n",
            serde_json::to_string(&e1_1).unwrap(),
            serde_json::to_string(&e1_2).unwrap(),
            serde_json::to_string(&e2_1).unwrap(),
            serde_json::to_string(&e2_2).unwrap()
        );
        let report = verify_audit_log(log_data.as_bytes()).unwrap();
        assert!(report.is_valid);
        assert_eq!(report.total_records, 4);
    }

    #[test]
    fn test_canonical_boundary_separation() {
        // Test that shifting string boundaries across tool_name and target_path produces different hashes
        let hash1 = AuditEvent::compute_hash(
            1,
            "2026-10-24T00:00:01Z",
            "sess-1",
            AuditDirection::Inbound,
            "tools/call",
            Some("read_file"),
            Some("/etc/shadow"),
            None,
            None,
            None,
            None,
            GENESIS_HASH,
        );

        let hash2 = AuditEvent::compute_hash(
            1,
            "2026-10-24T00:00:01Z",
            "sess-1",
            AuditDirection::Inbound,
            "tools/call",
            Some("read_file/etc/shadow"),
            None,
            None,
            None,
            None,
            None,
            GENESIS_HASH,
        );

        assert_ne!(
            hash1, hash2,
            "Canonical length prefixing must prevent field boundary collision"
        );
    }

    #[test]
    fn test_canonical_decision_vs_operator_decision() {
        let block_decision = AuditDecision::Block {
            reason: "Access denied".to_string(),
        };

        // Event A: Decision = Block, operator_decision = None
        let hash_a = AuditEvent::compute_hash(
            1,
            "2026-10-24T00:00:01Z",
            "sess-1",
            AuditDirection::Inbound,
            "tools/call",
            Some("write_file"),
            None,
            Some(&block_decision),
            None,
            None,
            None,
            GENESIS_HASH,
        );

        // Event B: Decision = None, operator_decision = formatted string of Block
        let d_str = format!("{:?}", block_decision);
        let hash_b = AuditEvent::compute_hash(
            1,
            "2026-10-24T00:00:01Z",
            "sess-1",
            AuditDirection::Inbound,
            "tools/call",
            Some("write_file"),
            None,
            None,
            Some(&d_str),
            None,
            None,
            GENESIS_HASH,
        );

        assert_ne!(
            hash_a, hash_b,
            "Domain tags must prevent decision vs operator_decision collision"
        );
    }

    #[test]
    fn test_interleaved_multi_session_verification() {
        let mut chain1 = AuditChain::new("session-A");
        let e1_1 = chain1.create_event(
            "2026-10-24T00:00:01Z".to_string(),
            AuditDirection::Inbound,
            "init".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let e1_2 = chain1.create_event(
            "2026-10-24T00:00:03Z".to_string(),
            AuditDirection::Inbound,
            "ping".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        );

        let mut chain2 = AuditChain::new("session-B");
        let e2_1 = chain2.create_event(
            "2026-10-24T00:00:02Z".to_string(),
            AuditDirection::Inbound,
            "init".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let e2_2 = chain2.create_event(
            "2026-10-24T00:00:04Z".to_string(),
            AuditDirection::Inbound,
            "tools/list".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        );

        // Interleaved: A1, B1, A2, B2
        let log_data = format!(
            "{}\n{}\n{}\n{}\n",
            serde_json::to_string(&e1_1).unwrap(),
            serde_json::to_string(&e2_1).unwrap(),
            serde_json::to_string(&e1_2).unwrap(),
            serde_json::to_string(&e2_2).unwrap()
        );
        let report = verify_audit_log(log_data.as_bytes()).unwrap();
        assert!(
            report.is_valid,
            "Interleaved sessions must verify successfully via per-session state tracking"
        );
        assert_eq!(report.total_records, 4);
    }

    #[test]
    fn test_session_starting_sequence_must_be_one() {
        let mut chain = AuditChain::new("session-invalid-start");
        let _e1 = chain.create_event(
            "2026-10-24T00:00:01Z".to_string(),
            AuditDirection::Inbound,
            "init".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let e2 = chain.create_event(
            "2026-10-24T00:00:02Z".to_string(),
            AuditDirection::Inbound,
            "ping".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        );

        // Start log file with e2 (sequence = 2), omitting sequence 1
        let log_data = format!("{}\n", serde_json::to_string(&e2).unwrap());
        let report = verify_audit_log(log_data.as_bytes()).unwrap();
        assert!(!report.is_valid);
        assert_eq!(report.tampered_sequence, Some(2));
        assert!(report
            .error_message
            .unwrap()
            .contains("Invalid starting sequence"));
    }

    #[test]
    fn test_tamper_detection_malformed_json_record() {
        let mut chain = AuditChain::new("session-malformed");
        let e1 = chain.create_event(
            "2026-10-24T00:00:01Z".to_string(),
            AuditDirection::Inbound,
            "init".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let line = serde_json::to_string(&e1).unwrap();
        // a final record cut off mid-write is incomplete, not tampered
        let report = verify_audit_log(format!("{line}\n\n{{").as_bytes()).unwrap();
        assert!(!report.is_valid);
        assert_eq!(report.total_records, 1);
        assert_eq!(report.status, AuditVerificationStatus::Incomplete);
        assert!(report
            .error_message
            .unwrap()
            .contains("Interrupted audit record on line 3"));
        // half a record (also half a character) followed by another session: incomplete too
        let mut chain = AuditChain::new("session-after-crash");
        let e2 = chain.create_event(
            "2026-10-24T00:00:02Z".to_string(),
            AuditDirection::Inbound,
            "init".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let next = serde_json::to_string(&e2).unwrap();
        let mut log = format!("{line}\n{{\"method\":\"").into_bytes();
        log.push(0xc3);
        log.extend_from_slice(format!("\n{next}\n").as_bytes());
        let report = verify_audit_log(log.as_slice()).unwrap();
        assert_eq!(report.status, AuditVerificationStatus::Incomplete);
        assert_eq!(report.total_records, 2);
        assert!(!report.is_valid);
        // but a changed record after it is still found
        let changed = String::from_utf8_lossy(&log).replace("00:00:02Z", "00:00:03Z");
        let report = verify_audit_log(changed.as_bytes()).unwrap();
        assert_eq!(report.status, AuditVerificationStatus::Tampered);
        // garbage that is not a cut-off JSON object stays a tamper finding
        let report = verify_audit_log(format!("{line}\n\nnot json").as_bytes()).unwrap();
        assert_eq!(report.status, AuditVerificationStatus::Tampered);
        assert!(report
            .error_message
            .unwrap()
            .contains("Malformed audit record on line 3"));
    }
}

#[cfg(test)]
mod keyed_contract_tests {
    use super::*;
    use std::hash::{BuildHasher, RandomState};

    #[test]
    fn keyed_seal_rejects_missing_wrong_key_and_truncation() {
        let key = RandomState::new()
            .hash_one(std::process::id())
            .to_le_bytes();
        let mut wrong_key = key;
        wrong_key[0] ^= 1;
        let mut chain = AuditChain::with_key("session", Some(key.to_vec()));
        let first = chain.create_event(
            "now".into(),
            AuditDirection::Internal,
            "start".into(),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let end = chain.create_event(
            "now".into(),
            AuditDirection::Internal,
            "session_end".into(),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let full = format!(
            "{}\n{}\n",
            serde_json::to_string(&first).unwrap(),
            serde_json::to_string(&end).unwrap()
        );
        assert!(
            verify_audit_log_with_options(full.as_bytes(), Some(&key), true)
                .unwrap()
                .is_valid
        );
        assert!(
            !verify_audit_log_with_options(full.as_bytes(), None, true)
                .unwrap()
                .is_valid
        );
        assert!(
            !verify_audit_log_with_options(full.as_bytes(), Some(&wrong_key), true)
                .unwrap()
                .is_valid
        );
        let truncated = format!("{}\n", serde_json::to_string(&first).unwrap());
        assert!(
            !verify_audit_log_with_options(truncated.as_bytes(), Some(&key), true)
                .unwrap()
                .is_valid
        );
        let mut forged = AuditChain::new("session");
        let event = forged.create_event(
            "now".into(),
            AuditDirection::Internal,
            "session_end".into(),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let data = format!("{}\n", serde_json::to_string(&event).unwrap());
        assert!(
            !verify_audit_log_with_options(data.as_bytes(), Some(&key), true)
                .unwrap()
                .is_valid
        );
    }

    #[test]
    fn empty_and_whitespace_audit_logs_fail_closed() {
        for input in ["", "   \n\t\n"] {
            for require_seal in [false, true] {
                let report =
                    verify_audit_log_with_options(input.as_bytes(), None, require_seal).unwrap();
                assert!(!report.is_valid);
                assert_eq!(report.total_records, 0);
                assert_eq!(report.status(), AuditVerificationStatus::Empty);
            }
        }
    }
}
