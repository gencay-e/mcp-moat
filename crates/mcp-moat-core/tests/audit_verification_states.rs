//! The six verification states, 0.4.x log compatibility and signed checkpoints.
use mcp_moat_core::{
    create_audit_checkpoint, verify_audit_log_with_checkpoint, verify_audit_log_with_options,
    AuditChain, AuditDecision, AuditDirection, AuditVerificationStatus as Status,
};

fn test_key(prefix: &str) -> Vec<u8> {
    let mut key = prefix.as_bytes().to_vec();
    key.extend_from_slice(b"-key");
    key
}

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
    let key = test_key("test-audit");
    let wrong_key = test_key("wrong");
    let keyed = log(&session("s1", Some(&key), 3, true));
    let unsealed = log(&session("s1", Some(&key), 3, false));

    assert_eq!(status(&keyed, Some(&key), true), Status::Valid);
    assert_eq!(status("", Some(&key), true), Status::Empty);
    assert_eq!(status(" \n\t\n", None, false), Status::Empty);
    assert_eq!(status(&unsealed, Some(&key), true), Status::MissingSeal);
    assert_eq!(status(&unsealed, Some(&key), false), Status::Valid);
    assert_eq!(status(&keyed, None, false), Status::KeyRequired);
    assert_eq!(status(&keyed, Some(&wrong_key), false), Status::Tampered);

    let cut = &keyed[..keyed.len() - 25];
    assert_eq!(status(cut, Some(&key), false), Status::Incomplete);
    assert_eq!(
        status(&format!("{cut}\n\n  \n"), Some(&key), false),
        Status::Incomplete
    );
    let report = verify_audit_log_with_options(cut.as_bytes(), Some(&key), false).unwrap();
    assert_eq!(
        report.total_records, 3,
        "records before the cut still verify"
    );
    assert!(!report.is_valid);

    let lines = session("s1", Some(&key), 3, true);
    let mid_cut = format!(
        "{}\n{}\n{}\n",
        lines[0],
        &lines[1][..lines[1].len() / 2],
        lines[2]
    );
    assert_eq!(status(&mid_cut, Some(&key), false), Status::Tampered);

    let edited = keyed.replacen("\"call\\\":1", "\"call\\\":7", 1);
    assert_ne!(edited, keyed);
    assert_eq!(status(&edited, Some(&key), false), Status::Tampered);

    // an unkeyed log checked with a key is not authenticated
    let plain = log(&session("s1", None, 2, true));
    assert_eq!(status(&plain, None, true), Status::Valid);
    assert_eq!(status(&plain, Some(&key), false), Status::Tampered);
}

#[test]
fn new_records_name_their_hash_algorithm() {
    let key = test_key("test-audit");
    let keyed = session("s1", Some(&key), 1, false);
    let plain = session("s1", None, 1, false);
    assert!(keyed[0].contains("\"hash_algorithm\":\"hmac-sha256\""));
    assert!(plain[0].contains("\"hash_algorithm\":\"sha256\""));
}

/// Logs written by moat 0.4.1 (`moat wrap --audit-log`, with and without MOAT_AUDIT_KEY=fixture-key)
/// have no `hash_algorithm` and must keep verifying.
#[test]
fn logs_from_0_4_still_verify() {
    let fixture_key = test_key("fixture");
    let other_key = test_key("other");
    let keyed = include_str!("fixtures/audit-0.4-keyed.jsonl");
    let plain = include_str!("fixtures/audit-0.4-plain.jsonl");
    assert!(!keyed.contains("hash_algorithm") && !plain.contains("hash_algorithm"));
    assert_eq!(status(keyed, Some(&fixture_key), true), Status::Valid);
    assert_eq!(status(plain, None, true), Status::Valid);
    // without the marker an unkeyed check of a keyed 0.4 log cannot tell a missing key apart
    assert_eq!(status(keyed, None, false), Status::Tampered);
    assert_eq!(status(keyed, Some(&other_key), false), Status::Tampered);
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
    let key = test_key("test-audit");
    let wrong_key = test_key("wrong");
    let mut lines = session("s1", Some(&key), 3, true);
    lines.extend(session("s2", Some(&key), 2, false));
    let original = log(&lines);
    let checkpoint =
        create_audit_checkpoint(original.as_bytes(), &key, "1796001000Z".into()).unwrap();
    assert_eq!(checkpoint.total_records, 6);
    assert_eq!(checkpoint.sessions.len(), 2);
    assert_eq!(checkpoint.sessions[1].last_sequence, 2);
    assert!(!checkpoint.sessions[1].sealed);

    assert_eq!(
        checkpoint_status(&original, &key, &checkpoint),
        Status::Valid
    );

    // appending after the checkpoint is normal operation
    let mut grown = lines.clone();
    grown.extend(session("s3", Some(&key), 1, true));
    assert_eq!(
        checkpoint_status(&log(&grown), &key, &checkpoint),
        Status::Valid
    );

    // cut back before the checkpoint: the chain alone still verifies
    let truncated = log(&lines[..lines.len() - 1]);
    assert_eq!(status(&truncated, Some(&key), false), Status::Valid);
    assert_eq!(
        checkpoint_status(&truncated, &key, &checkpoint),
        Status::Tampered
    );

    // dropped session
    assert_eq!(
        checkpoint_status(&log(&lines[..4]), &key, &checkpoint),
        Status::Tampered
    );

    // replaced by a different, internally valid log
    let replaced = log(&session("other", Some(&key), 6, true));
    assert_eq!(status(&replaced, Some(&key), true), Status::Valid);
    assert_eq!(
        checkpoint_status(&replaced, &key, &checkpoint),
        Status::Tampered
    );

    // same session ids and positions, different records: s1 sequence 4 is a call, not the seal
    let mut rewritten = session("s1", Some(&key), 4, false);
    rewritten.extend(session("s2", Some(&key), 2, false));
    assert_eq!(status(&log(&rewritten), Some(&key), false), Status::Valid);
    let report =
        verify_audit_log_with_checkpoint(log(&rewritten).as_bytes(), &key, false, &checkpoint)
            .unwrap();
    assert_eq!(report.status, Status::Tampered);
    assert_eq!(report.tampered_sequence, Some(4));

    // wrong key and edited checkpoint
    assert_eq!(
        checkpoint_status(&original, &wrong_key, &checkpoint),
        Status::Tampered
    );
    let mut edited = checkpoint.clone();
    edited.total_records = 1;
    assert_eq!(
        checkpoint_status(&original, &key, &edited),
        Status::Tampered
    );
    let mut moved = checkpoint.clone();
    moved.sessions[0].last_sequence = 1;
    assert_eq!(checkpoint_status(&original, &key, &moved), Status::Tampered);

    // no checkpoint for a log that does not verify
    let failed = create_audit_checkpoint(
        &truncated.as_bytes()[..truncated.len() - 10],
        &key,
        "x".into(),
    );
    assert_eq!(failed.unwrap_err().status, Status::Incomplete);

    // wiped to 0 bytes or truncated mid-line before checkpoint -> Tampered, not Empty/Incomplete
    assert_eq!(checkpoint_status("", &key, &checkpoint), Status::Tampered);
    assert_eq!(checkpoint_status("{", &key, &checkpoint), Status::Tampered);
    assert_eq!(
        checkpoint_status(&original[..original.len() - 10], &key, &checkpoint),
        Status::Tampered
    );

    // truncated record AFTER a complete checkpoint stays Incomplete
    let mut appended = lines.clone();
    appended.extend(session("s3", Some(&key), 1, true));
    let with_appended = log(&appended);
    assert_eq!(
        checkpoint_status(
            &with_appended[..with_appended.len() - 10],
            &key,
            &checkpoint
        ),
        Status::Incomplete
    );
}

#[test]
fn an_interrupted_record_does_not_hide_the_deleted_end_of_another_session() {
    let key = test_key("test-audit");
    let first = session("s1", Some(&key), 3, true);
    let second = session("s2", Some(&key), 3, true);
    let third = session("s3", Some(&key), 2, true);
    let half = &first[3][..40];
    // s1 was really interrupted, the last two records of s2 are deleted
    let text = format!(
        "{}{half}\n{}{}",
        log(&first[..3]),
        log(&second[..2]),
        log(&third)
    );
    let report = verify_audit_log_with_options(text.as_bytes(), Some(&key), true).unwrap();
    assert_eq!(report.status, Status::Incomplete);
    let message = report.error_message.unwrap();
    assert!(message.contains("line 4"), "{message}");
    assert!(message.contains("s1, s2"), "{message}");
    assert!(!message.contains("s3"), "{message}");
}
