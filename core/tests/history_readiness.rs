use p2p_sync_core::{
    host::{pull_from_config, HostError, Sender},
    p2p_sync_receiver_acknowledge_history_v1,
};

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
    assert!(matches!(
        sender.compaction_readiness(&source),
        Err(HostError::CompactionReadiness(
            p2p_sync_core::compaction::CompactionReadinessError::MissingExternalAnchor
        ))
    ));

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

#[test]
fn receiver_issues_proof_after_materialized_files_match_history() {
    let root = tempfile::tempdir().unwrap();
    let setup = root.path().join("setup");
    create_setup(&setup, "1");
    let source = root.path().join("source");
    let destination = root.path().join("destination");
    std::fs::create_dir(&source).unwrap();
    std::fs::create_dir(&destination).unwrap();
    std::fs::write(source.join("song.tja"), b"verified chart").unwrap();
    let config = setup.join("sender/server.json");
    let mut sender = Sender::open(&config, &root.path().join("writer-state")).unwrap();
    sender.refresh_tree(&source).unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let direct = setup.join("receiver/direct.json");
    let mut settings: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&direct).unwrap()).unwrap();
    settings["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&direct, settings.to_string()).unwrap();
    let state = root.path().join("reader-state");
    std::thread::scope(|threads| {
        let server = threads.spawn(|| sender.serve(listener.accept().unwrap().0).unwrap());
        pull_from_config(&direct, &state, &destination).unwrap();
        server.join().unwrap();
    });
    assert_eq!(std::fs::read(destination.join("song.tja")).unwrap(), b"verified chart");
    let acknowledge = || {
        let paths = [&direct, &state, &destination];
        let bytes: Vec<_> = paths.iter().map(|path| path.to_str().unwrap().as_bytes()).collect();
        unsafe {
            p2p_sync_receiver_acknowledge_history_v1(
                bytes[0].as_ptr(), bytes[0].len(),
                bytes[1].as_ptr(), bytes[1].len(),
                bytes[2].as_ptr(), bytes[2].len(),
            )
        }
    };
    assert_eq!(acknowledge(), 0);

    let destination = destination.canonicalize().unwrap();
    let destination_id: String = p2p_sync_core::sha256(destination.as_os_str().as_encoded_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let database = state.join(settings["share"].as_str().unwrap())
        .join("1").join(destination_id).join("sync.db");
    let connection = rusqlite::Connection::open(database).unwrap();
    let count: i64 = connection
        .query_row("SELECT COUNT(*) FROM history_ack", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 1);

    std::fs::write(destination.join("song.tja"), b"local edit").unwrap();
    assert_eq!(acknowledge(), 11);
}
