use p2p_sync_core::host::{HostError, Sender};

fn create_setup(setup: &std::path::Path, writers: &str) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("setup")
        .arg(setup)
        .args(["127.0.0.1:8780", "127.0.0.1:8780", "1", writers])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn writer_stores_history_proof_only_for_reconciled_source() {
    let root = tempfile::tempdir().unwrap();
    let setup = root.path().join("setup");
    create_setup(&setup, "1");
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

#[test]
fn two_writers_exchange_issued_proofs_during_sync_and_separate_tls_session() {
    let root = tempfile::tempdir().unwrap();
    let setup = root.path().join("setup");
    create_setup(&setup, "2");
    let first_config = setup.join("sender/server.json");
    let second_config = setup.join("writer-2/server.json");
    let first_state = root.path().join("first-state");
    let second_state = root.path().join("second-state");
    let source = root.path().join("source");
    std::fs::create_dir(&source).unwrap();
    let mut first = Sender::open(&first_config, &first_state).unwrap();
    let mut second = Sender::open(&second_config, &second_state).unwrap();
    first.acknowledge_history(&source).unwrap();
    second.acknowledge_history(&source).unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let direct = setup.join("writer-2/direct.json");
    let mut settings: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&direct).unwrap()).unwrap();
    settings["address"] = address.to_string().into();
    std::fs::write(&direct, settings.to_string()).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            for _ in 0..2 {
                first.serve(listener.accept().unwrap().0).unwrap();
            }
        });
        second.catch_up(&direct).unwrap();
        second.exchange_history_acknowledgements(&direct).unwrap();
        server.join().unwrap();
    });

    let share = settings["share"].as_str().unwrap();
    for state in [&first_state, &second_state] {
        let database = state.join(share).join("1/sync.db");
        let connection = rusqlite::Connection::open(database).unwrap();
        let count: i64 = connection
            .query_row("SELECT COUNT(*) FROM history_ack", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 2);
    }
}
