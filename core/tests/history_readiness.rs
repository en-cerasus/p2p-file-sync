use p2p_sync_core::host::{HostError, Sender};

#[test]
fn writer_stores_history_proof_only_for_reconciled_source() {
    let root = tempfile::tempdir().unwrap();
    let setup = root.path().join("setup");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("setup")
        .arg(&setup)
        .args(["127.0.0.1:8780", "127.0.0.1:8780", "1", "1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let config = setup.join("sender/server.json");
    let state = root.path().join("state");
    let source = root.path().join("source");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("song.tja"), b"original contents").unwrap();
    let mut sender = Sender::open(&config, &state).unwrap();
    sender.refresh_tree(&source).unwrap();
    sender.acknowledge_history(&source).unwrap();

    let settings: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
    let database = state.join(settings["share"].as_str().unwrap()).join("1/sync.db");
    let connection = rusqlite::Connection::open(database).unwrap();
    let count: i64 = connection
        .query_row("SELECT COUNT(*) FROM history_ack", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 1);

    std::fs::write(source.join("song.tja"), b"unpublished local edit").unwrap();
    assert!(matches!(
        sender.acknowledge_history(&source),
        Err(HostError::HistoryReadiness(_))
    ));
    let count: i64 = connection
        .query_row("SELECT COUNT(*) FROM history_ack", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 1);
}
