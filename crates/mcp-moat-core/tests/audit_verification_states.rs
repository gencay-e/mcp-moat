//! The six verification states, 0.4.x log compatibility and signed checkpoints.
use mcp_moat_core::{
    create_audit_checkpoint, verify_audit_log_with_checkpoint, verify_audit_log_with_options,
    AuditChain, AuditDecision, AuditDirection, AuditVerificationStatus as Status,
};

const KEY: &[u8] = b"test-audit-key";

/// A session of `calls` tool calls, optionally sealed, as JSON lines.
fn session(id: &str, key: Option<&[u8]>, calls: usize, seal: bool) -> Vec<String> {
    let mut chain = AuditChain::with_key(id, key.map(<[u8]>::to_vec));
    let mut lines = Vec::new();
    for i in 0..calls {
        let event = chain.create_event(
            format!("1796000{i:03}Z"),
            AuditDirection::Inbound,
            "tools/call".into(),
            Some("echo".into()),
            None,
            Some(AuditDecision::Allow),
            None,
            Some(format!("{{\"call\":{i}}}")),
            None,
        );
        lines.push(serde_json::to_string(&event).unwrap());
    }
    if seal {
        let end = chain.create_event(
            "1796000999Z".into(),
            AuditDirection::Internal,
            "session_end".into(),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        lines.push(serde_json::to_string(&end).unwrap());
    }
    lines
}

fn log(lines: &[String]) -> String {
    lines.iter().map(|l| format!("{l}\n")).collect()
}

fn status(text: &str, key: Option<&[u8]>, seal: bool) -> Status {
    verify_audit_log_with_options(text.as_bytes(), key, seal)
        .unwrap()
        .status
}

#[test]
fn all_six_states() {
    let keyed = log(&session("s1", Some(KEY), 3, true));
    let unsealed = log(&session("s1", Some(KEY), 3, false));

    assert_eq!(status(&keyed, Some(KEY), true), Status::Valid);
    assert_eq!(status("", Some(KEY), true), Status::Empty);
    assert_eq!(status(" \n\t\n", None, false), Status::Empty);
    assert_eq!(status(&unsealed, Some(KEY), true), Status::MissingSeal);
    assert_eq!(status(&unsealed, Some(KEY), false), Status::Valid);
    assert_eq!(status(&keyed, None, false), Status::KeyRequired);
    assert_eq!(status(&keyed, Some(b"wrong-key"), false), Status::Tampered);

    let cut = &keyed[..keyed.len() - 25];
    assert_eq!(status(cut, Some(KEY), false), Status::Incomplete);
    assert_eq!(
        status(&format!("{cut}\n\n  \n"), Some(KEY), false),
        Status::Incomplete
    );
    let report = verify_audit_log_with_options(cut.as_bytes(), Some(KEY), false).unwrap();
    assert_eq!(
        report.total_records, 3,
        "records before the cut still verify"
    );
    assert!(!report.is_valid);

    let lines = session("s1", Some(KEY), 3, true);
    let mid_cut = format!(
        "{}\n{}\n{}\n",
        lines[0],
        &lines[1][..lines[1].len() / 2],
        lines[2]
    );
    assert_eq!(status(&mid_cut, Some(KEY), false), Status::Tampered);

    let edited = keyed.replacen("\"call\\\":1", "\"call\\\":7", 1);
    assert_ne!(edited, keyed);
    assert_eq!(status(&edited, Some(KEY), false), Status::Tampered);

    // an unkeyed log checked with a key is not authenticated
    let plain = log(&session("s1", None, 2, true));
    assert_eq!(status(&plain, None, true), Status::Valid);
    assert_eq!(status(&plain, Some(KEY), false), Status::Tampered);
}

#[test]
fn new_records_name_their_hash_algorithm() {
    let keyed = session("s1", Some(KEY), 1, false);
    let plain = session("s1", None, 1, false);
    assert!(keyed[0].contains("\"hash_algorithm\":\"hmac-sha256\""));
    assert!(plain[0].contains("\"hash_algorithm\":\"sha256\""));
}

/// Logs written by moat 0.4.1 (`moat wrap --audit-log`, with and without MOAT_AUDIT_KEY=fixture-key)
/// have no `hash_algorithm` and must keep verifying.
#[test]
fn logs_from_0_4_still_verify() {
    let keyed = include_str!("fixtures/audit-0.4-keyed.jsonl");
    let plain = include_str!("fixtures/audit-0.4-plain.jsonl");
    assert!(!keyed.contains("hash_algorithm") && !plain.contains("hash_algorithm"));
    assert_eq!(status(keyed, Some(b"fixture-key"), true), Status::Valid);
    assert_eq!(status(plain, None, true), Status::Valid);
    // without the marker an unkeyed check of a keyed 0.4 log cannot tell a missing key apart
    assert_eq!(status(keyed, None, false), Status::Tampered);
    assert_eq!(status(keyed, Some(b"other-key"), false), Status::Tampered);
}

fn checkpoint_status(
    text: &str,
    key: &[u8],
    checkpoint: &mcp_moat_core::AuditCheckpoint,
) -> Status {
    verify_audit_log_with_checkpoint(text.as_bytes(), key, false, checkpoint)
        .unwrap()
        .status
}

#[test]
fn checkpoint_detects_deletion_truncation_replacement_and_wrong_keys() {
    let mut lines = session("s1", Some(KEY), 3, true);
    lines.extend(session("s2", Some(KEY), 2, false));
    let original = log(&lines);
    let checkpoint =
        create_audit_checkpoint(original.as_bytes(), KEY, "1796001000Z".into()).unwrap();
    assert_eq!(checkpoint.total_records, 6);
    assert_eq!(checkpoint.sessions.len(), 2);
    assert_eq!(checkpoint.sessions[1].last_sequence, 2);
    assert!(!checkpoint.sessions[1].sealed);

    assert_eq!(
        checkpoint_status(&original, KEY, &checkpoint),
        Status::Valid
    );

    // appending after the checkpoint is normal operation
    let mut grown = lines.clone();
    grown.extend(session("s3", Some(KEY), 1, true));
    assert_eq!(
        checkpoint_status(&log(&grown), KEY, &checkpoint),
        Status::Valid
    );

    // cut back before the checkpoint: the chain alone still verifies
    let truncated = log(&lines[..lines.len() - 1]);
    assert_eq!(status(&truncated, Some(KEY), false), Status::Valid);
    assert_eq!(
        checkpoint_status(&truncated, KEY, &checkpoint),
        Status::Tampered
    );

    // dropped session
    assert_eq!(
        checkpoint_status(&log(&lines[..4]), KEY, &checkpoint),
        Status::Tampered
    );

    // replaced by a different, internally valid log
    let replaced = log(&session("other", Some(KEY), 6, true));
    assert_eq!(status(&replaced, Some(KEY), true), Status::Valid);
    assert_eq!(
        checkpoint_status(&replaced, KEY, &checkpoint),
        Status::Tampered
    );

    // same session ids and positions, different records: s1 sequence 4 is a call, not the seal
    let mut rewritten = session("s1", Some(KEY), 4, false);
    rewritten.extend(session("s2", Some(KEY), 2, false));
    assert_eq!(status(&log(&rewritten), Some(KEY), false), Status::Valid);
    let report =
        verify_audit_log_with_checkpoint(log(&rewritten).as_bytes(), KEY, false, &checkpoint)
            .unwrap();
    assert_eq!(report.status, Status::Tampered);
    assert_eq!(report.tampered_sequence, Some(4));

    // wrong key and edited checkpoint
    assert_eq!(
        checkpoint_status(&original, b"wrong-key", &checkpoint),
        Status::Tampered
    );
    let mut edited = checkpoint.clone();
    edited.total_records = 1;
    assert_eq!(checkpoint_status(&original, KEY, &edited), Status::Tampered);
    let mut moved = checkpoint.clone();
    moved.sessions[0].last_sequence = 1;
    assert_eq!(checkpoint_status(&original, KEY, &moved), Status::Tampered);

    // no checkpoint for a log that does not verify
    let failed = create_audit_checkpoint(
        &truncated.as_bytes()[..truncated.len() - 10],
        KEY,
        "x".into(),
    );
    assert_eq!(failed.unwrap_err().status, Status::Incomplete);

    // wiped to 0 bytes or truncated mid-line before checkpoint -> Tampered, not Empty/Incomplete
    assert_eq!(checkpoint_status("", KEY, &checkpoint), Status::Tampered);
    assert_eq!(checkpoint_status("{", KEY, &checkpoint), Status::Tampered);
    assert_eq!(
        checkpoint_status(&original[..original.len() - 10], KEY, &checkpoint),
        Status::Tampered
    );

    // truncated record AFTER a complete checkpoint stays Incomplete
    let mut appended = lines.clone();
    appended.extend(session("s3", Some(KEY), 1, true));
    let with_appended = log(&appended);
    assert_eq!(
        checkpoint_status(&with_appended[..with_appended.len() - 10], KEY, &checkpoint),
        Status::Incomplete
    );
}
