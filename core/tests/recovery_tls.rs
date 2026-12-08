use std::net::{TcpListener, TcpStream};

use p2p_sync_core::{
    direct::DirectError,
    host::{pull_from_config, HostError, Sender},
    recovery::RecoveryError,
    wire::WireError,
};

#[test]
fn lagging_writer_archives_old_state_from_pruned_peer_over_tls() {
    let root = tempfile::tempdir().unwrap();
    let setup = root.path().join("setup");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("setup").arg(&setup)
        .args(["127.0.0.1:8788", "127.0.0.1:8788", "1", "2"])
        .output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let first_config = setup.join("sender/server.json");
    let second_config = setup.join("writer-2/server.json");
    let direct_config = setup.join("writer-2/direct.json");
    let mut first_settings: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&first_config).unwrap()).unwrap();
    first_settings["bind"] = "127.0.0.1:0".into();
    std::fs::write(&first_config, first_settings.to_string()).unwrap();
    let first_state = root.path().join("first-state");
    let second_state = root.path().join("second-state");
    let lagging_state = root.path().join("lagging-state");
    drop(Sender::open(&second_config, &lagging_state).unwrap());
    let mut first = Sender::open(&first_config, &first_state).unwrap();
    let mut second = Sender::open(&second_config, &second_state).unwrap();
    let first_source = root.path().join("first-source");
    let second_source = root.path().join("second-source");
    let lagging_source = root.path().join("lagging-source");
    for path in [&first_source, &second_source, &lagging_source] {
        std::fs::create_dir(path).unwrap();
    }
    std::fs::write(first_source.join("song.tja"), b"signed chart").unwrap();
    let first_peer = first.publish(&first_source.join("song.tja")).unwrap().peer;
    let first_hex: String = first_peer.iter().map(|byte| format!("{byte:02x}")).collect();
    let second_peer: String = first_settings["members"].as_object().unwrap().iter()
        .find(|(peer, role)| peer.as_str() != first_hex && role.as_str() == Some("writer"))
        .unwrap().0.clone();
    let mut direct: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&direct_config).unwrap()).unwrap();
    let listener = first.bind().unwrap();
    direct["address"] = listener.local_addr().unwrap().to_string().into();
    direct["event_peer"] = first_hex.clone().into();
    direct.as_object_mut().unwrap().remove("fallback_peers");
    std::fs::write(&direct_config, direct.to_string()).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| first.serve(listener.accept().unwrap().0).unwrap());
        assert_eq!(second.catch_up(&direct_config).unwrap(), 1);
        server.join().unwrap();
    });
    std::fs::write(second_source.join("song.tja"), b"signed chart").unwrap();
    first.acknowledge_history(&first_source).unwrap();
    second.acknowledge_history(&second_source).unwrap();
    let receiver_direct = setup.join("receiver/direct.json");
    let receiver_state = root.path().join("receiver-state");
    let receiver_destination = root.path().join("receiver-destination");
    std::fs::create_dir(&receiver_destination).unwrap();
    let mut receiver_settings: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&receiver_direct).unwrap()).unwrap();
    let listener = first.bind().unwrap();
    receiver_settings["address"] = listener.local_addr().unwrap().to_string().into();
    receiver_settings["event_peer"] = first_hex.clone().into();
    receiver_settings.as_object_mut().unwrap().remove("fallback_peers");
    std::fs::write(&receiver_direct, receiver_settings.to_string()).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| first.serve(listener.accept().unwrap().0).unwrap());
        pull_from_config(&receiver_direct, &receiver_state, &receiver_destination).unwrap();
        server.join().unwrap();
    });
    p2p_sync_core::host::acknowledge_receiver_history(
        &receiver_direct, &receiver_state, &receiver_destination,
    ).unwrap();
    let listener = first.bind().unwrap();
    receiver_settings["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&receiver_direct, receiver_settings.to_string()).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| first.serve(listener.accept().unwrap().0).unwrap());
        pull_from_config(&receiver_direct, &receiver_state, &receiver_destination).unwrap();
        server.join().unwrap();
    });
    let listener = first.bind().unwrap();
    direct["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&direct_config, direct.to_string()).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| first.serve(listener.accept().unwrap().0).unwrap());
        second.exchange_history_acknowledgements(&direct_config).unwrap();
        server.join().unwrap();
    });
    let share = first_settings["share"].as_str().unwrap().to_owned();
    let first_db = first_state.join(&share).join("1/sync.db");
    let count: i64 = rusqlite::Connection::open(&first_db).unwrap()
        .query_row("SELECT COUNT(*) FROM history_ack", [], |row| row.get(0)).unwrap();
    assert_eq!(count, 3, "the first peer must retain every member acknowledgement");
    let second_anchor = root.path().join("second-anchor.bin");
    second.export_recovery_anchor(&second_anchor).unwrap();
    let first_anchor = root.path().join("first-anchor.bin");
    first.export_recovery_anchor(&first_anchor).unwrap();
    first_settings["recovery_anchor"] = serde_json::json!({
        "file": second_anchor, "peer": second_peer,
    });
    std::fs::write(&first_config, first_settings.to_string()).unwrap();
    drop(first);
    let mut first = Sender::open(&first_config, &first_state).unwrap();
    let plan = first.seal_compaction_plan(&first_source).unwrap();
    drop(first);
    let prepared_compaction = first_state.join(&share).join("prepared-compaction");
    std::fs::write(first_source.join("song.tja"), b"changed after agreement").unwrap();
    let changed = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("stage-verified-compaction")
        .args([&first_config, &first_state, &first_source, &prepared_compaction])
        .output().unwrap();
    assert!(!changed.status.success());
    assert!(!prepared_compaction.exists());
    std::fs::write(first_source.join("song.tja"), b"signed chart").unwrap();
    let unrelated_state = first_state.join(&share).join("1/receiver-owned-state");
    std::fs::create_dir(&unrelated_state).unwrap();
    let mixed = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("stage-verified-compaction")
        .args([&first_config, &first_state, &first_source, &prepared_compaction])
        .output().unwrap();
    assert!(!mixed.status.success());
    assert!(!prepared_compaction.exists());
    std::fs::remove_dir(&unrelated_state).unwrap();
    let stage = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("stage-verified-compaction")
        .args([&first_config, &first_state, &first_source, &prepared_compaction])
        .output().unwrap();
    assert!(stage.status.success(), "{}", String::from_utf8_lossy(&stage.stderr));
    let repeated = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("stage-verified-compaction")
        .args([&first_config, &first_state, &first_source, &prepared_compaction])
        .output().unwrap();
    assert!(!repeated.status.success());
    assert!(prepared_compaction.join("compaction-ready.bin").is_file());
    let original_journal: i64 = rusqlite::Connection::open(&first_db).unwrap()
        .query_row("SELECT COUNT(*) FROM journal", [], |row| row.get(0)).unwrap();
    let compact_journal: i64 = rusqlite::Connection::open(prepared_compaction.join("sync.db"))
        .unwrap().query_row("SELECT COUNT(*) FROM journal", [], |row| row.get(0)).unwrap();
    assert!(original_journal > 0);
    assert_eq!(compact_journal, 0);
    std::fs::create_dir(&unrelated_state).unwrap();
    let mixed_activate = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("activate-staged-compaction")
        .args([&first_config, &first_state, &first_source, &prepared_compaction])
        .output().unwrap();
    assert!(!mixed_activate.status.success());
    assert!(!first_state.join(&share).join("compaction-switch.json").exists());
    std::fs::remove_dir(&unrelated_state).unwrap();
    let compaction_run_lock = std::fs::OpenOptions::new().read(true).write(true)
        .open(first_state.join(&share).join("rejoin-run.lock")).unwrap();
    compaction_run_lock.lock_shared().unwrap();
    let activate_compaction = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("activate-staged-compaction")
        .args([&first_config, &first_state, &first_source, &prepared_compaction])
        .output().unwrap();
    assert!(!activate_compaction.status.success());
    let compaction_marker = first_state.join(&share).join("compaction-switch.json");
    assert!(compaction_marker.is_file());
    drop(compaction_run_lock);
    let compaction_plan: serde_json::Value = serde_json::from_slice(
        &std::fs::read(&compaction_marker).unwrap(),
    ).unwrap();
    let old_first_state = std::path::PathBuf::from(
        compaction_plan["old_state"].as_str().unwrap(),
    );
    std::fs::rename(first_state.join(&share).join("1"), &old_first_state).unwrap();
    assert!(matches!(Sender::open(&first_config, &first_state), Err(HostError::RejoinIncomplete)));
    let staged_body = prepared_compaction.join("files").join(
        p2p_sync_core::sha256(b"signed chart").iter()
            .map(|byte| format!("{byte:02x}")).collect::<String>(),
    );
    std::fs::write(&staged_body, b"damaged compact cache").unwrap();
    assert!(Sender::resume_staged_compaction(&first_config, &first_state).is_err());
    assert!(compaction_marker.is_file());
    std::fs::write(&staged_body, b"signed chart").unwrap();
    let resume_compaction = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("resume-staged-compaction").args([&first_config, &first_state])
        .output().unwrap();
    assert!(resume_compaction.status.success(), "{}",
        String::from_utf8_lossy(&resume_compaction.stderr));
    assert!(!compaction_marker.exists());
    let mut first = Sender::open(&first_config, &first_state).unwrap();
    assert!(old_first_state.join("sync.db").is_file());
    assert_eq!(plan.journal_tip, original_journal);
    receiver_settings["recovery_anchor"] = serde_json::json!({
        "file": first_anchor, "peer": first_hex,
    });
    let listener = first.bind().unwrap();
    receiver_settings["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&receiver_direct, receiver_settings.to_string()).unwrap();
    let receiver_file = receiver_destination.join("song.tja");
    let before_receiver_file = std::fs::read(&receiver_file).unwrap();
    let receiver_preview = std::thread::scope(|threads| {
        let server = threads.spawn(|| first.serve(listener.accept().unwrap().0).unwrap());
        let preview = p2p_sync_core::host::preview_receiver_rejoin(
            &receiver_direct, &receiver_state, &receiver_destination,
        ).unwrap();
        server.join().unwrap();
        preview
    });
    assert!(receiver_preview.local_prefix_verified);
    assert!(receiver_preview.differing_paths.is_empty());
    assert_eq!(std::fs::read(&receiver_file).unwrap(), before_receiver_file);
    extern "C" fn save_preview(context: *mut std::ffi::c_void, data: *const u8, len: usize) {
        let output = unsafe { &mut *context.cast::<Vec<u8>>() };
        output.extend_from_slice(unsafe { std::slice::from_raw_parts(data, len) });
    }
    let listener = first.bind().unwrap();
    receiver_settings["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&receiver_direct, receiver_settings.to_string()).unwrap();
    let mut preview_json = Vec::<u8>::new();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| first.serve(listener.accept().unwrap().0).unwrap());
        let [config, state, destination] =
            [&receiver_direct, &receiver_state, &receiver_destination]
                .map(|path| path.to_str().unwrap().as_bytes());
        assert_eq!(unsafe { p2p_sync_core::p2p_sync_preview_receiver_rejoin_v1(
            config.as_ptr(), config.len(), state.as_ptr(), state.len(),
            destination.as_ptr(), destination.len(), Some(save_preview),
            (&mut preview_json as *mut Vec<u8>).cast(),
        ) }, 0);
        server.join().unwrap();
    });
    let preview_value: serde_json::Value = serde_json::from_slice(&preview_json).unwrap();
    assert_eq!(preview_value["local_prefix_verified"], true);
    assert_eq!(preview_value["differing_paths"].as_array().unwrap().len(), 0);
    std::fs::write(&receiver_file, b"local receiver edit").unwrap();
    let listener = first.bind().unwrap();
    receiver_settings["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&receiver_direct, receiver_settings.to_string()).unwrap();
    let changed_preview = std::thread::scope(|threads| {
        let server = threads.spawn(|| first.serve(listener.accept().unwrap().0).unwrap());
        let preview = p2p_sync_core::host::preview_receiver_rejoin(
            &receiver_direct, &receiver_state, &receiver_destination,
        ).unwrap();
        server.join().unwrap();
        preview
    });
    assert_eq!(changed_preview.differing_paths, vec![vec!["song.tja".to_owned()]]);
    assert_eq!(std::fs::read(&receiver_file).unwrap(), b"local receiver edit");
    let listener = first.bind().unwrap();
    receiver_settings["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&receiver_direct, receiver_settings.to_string()).unwrap();
    let receiver_archive = root.path().join("receiver-rejoin-archive");
    let archived_receiver = std::thread::scope(|threads| {
        let server = threads.spawn(|| first.serve(listener.accept().unwrap().0).unwrap());
        let command = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
            .arg("archive-receiver-rejoin")
            .args([&receiver_direct, &receiver_state, &receiver_destination, &receiver_archive])
            .output().unwrap();
        assert!(command.status.success(), "{}", String::from_utf8_lossy(&command.stderr));
        server.join().unwrap();
        serde_json::from_slice::<p2p_sync_core::rejoin::RejoinStateArchiveReport>(
            &std::fs::read(receiver_archive.join("report.json")).unwrap(),
        ).unwrap()
    });
    assert!(archived_receiver.database.bytes > 0);
    assert_eq!(std::fs::read(receiver_archive.join("source-all/source/song.tja")).unwrap(),
        b"local receiver edit");
    assert_eq!(std::fs::read(receiver_archive.join("source-differences/source/song.tja")).unwrap(),
        b"local receiver edit");
    assert_eq!(std::fs::read(&receiver_file).unwrap(), b"local receiver edit");
    let listener = first.bind().unwrap();
    receiver_settings["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&receiver_direct, receiver_settings.to_string()).unwrap();
    let ffi_archive = root.path().join("receiver-ffi-archive");
    std::thread::scope(|threads| {
        let server = threads.spawn(|| first.serve(listener.accept().unwrap().0).unwrap());
        let [config, state, destination, output] =
            [&receiver_direct, &receiver_state, &receiver_destination, &ffi_archive]
                .map(|path| path.to_str().unwrap().as_bytes());
        assert_eq!(unsafe { p2p_sync_core::p2p_sync_archive_receiver_rejoin_v1(
            config.as_ptr(), config.len(), state.as_ptr(), state.len(),
            destination.as_ptr(), destination.len(), output.as_ptr(), output.len(),
        ) }, 0);
        server.join().unwrap();
    });
    assert_eq!(std::fs::read(ffi_archive.join("source-all/source/song.tja")).unwrap(),
        b"local receiver edit");
    let staged_receiver_db = root.path().join("staged-receiver.db");
    let stage_receiver = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("stage-receiver-rejoin-db")
        .args([&receiver_direct, &receiver_state, &receiver_destination,
               &receiver_archive, &staged_receiver_db])
        .output().unwrap();
    assert!(stage_receiver.status.success(), "{}",
        String::from_utf8_lossy(&stage_receiver.stderr));
    let receiver_snapshots: i64 = rusqlite::Connection::open(&staged_receiver_db).unwrap()
        .query_row("SELECT COUNT(*) FROM history_snapshot", [], |row| row.get(0)).unwrap();
    assert_eq!(receiver_snapshots, 1);
    assert_eq!(std::fs::read(&receiver_file).unwrap(), b"local receiver edit");
    let listener = first.bind().unwrap();
    receiver_settings["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&receiver_direct, receiver_settings.to_string()).unwrap();
    let receiver_files = root.path().join("receiver-rejoin-files");
    std::thread::scope(|threads| {
        let server = threads.spawn(|| first.serve(listener.accept().unwrap().0).unwrap());
        let fetched = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
            .arg("fetch-receiver-rejoin-files")
            .args([&receiver_direct, &receiver_state, &receiver_destination,
                   &staged_receiver_db, &receiver_files])
            .output().unwrap();
        assert!(fetched.status.success(), "{}", String::from_utf8_lossy(&fetched.stderr));
        server.join().unwrap();
    });
    assert_eq!(std::fs::read(receiver_files.join("destination/song.tja")).unwrap(),
        b"signed chart");
    assert_eq!(std::fs::read(&receiver_file).unwrap(), b"local receiver edit");
    let listener = first.bind().unwrap();
    receiver_settings["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&receiver_direct, receiver_settings.to_string()).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| first.serve(listener.accept().unwrap().0).unwrap());
        let retried = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
            .arg("fetch-receiver-rejoin-files")
            .args([&receiver_direct, &receiver_state, &receiver_destination,
                   &staged_receiver_db, &receiver_files])
            .output().unwrap();
        assert!(retried.status.success(), "{}", String::from_utf8_lossy(&retried.stderr));
        server.join().unwrap();
    });
    assert_eq!(std::fs::read(receiver_files.join("destination/song.tja")).unwrap(),
        b"signed chart");
    assert_eq!(std::fs::read(&receiver_file).unwrap(), b"local receiver edit");
    let listener = first.bind().unwrap();
    receiver_settings["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&receiver_direct, receiver_settings.to_string()).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| first.serve(listener.accept().unwrap().0).unwrap());
        let (files, bytes) = p2p_sync_core::host::stage_receiver_rejoin_ready(
            &receiver_direct, &receiver_state, &receiver_destination,
            &receiver_archive, &staged_receiver_db, &receiver_files,
        ).unwrap();
        assert_eq!((files, bytes), (1, 12));
        server.join().unwrap();
    });
    let ready = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("verify-receiver-rejoin-ready")
        .args([&receiver_direct, &receiver_state, &receiver_destination,
               &receiver_archive, &staged_receiver_db, &receiver_files])
        .output().unwrap();
    assert!(ready.status.success(), "{}", String::from_utf8_lossy(&ready.stderr));
    std::fs::write(&receiver_file, b"changed after backup").unwrap();
    assert!(p2p_sync_core::host::verify_receiver_rejoin_ready(
        &receiver_direct, &receiver_state, &receiver_destination,
        &receiver_archive, &staged_receiver_db, &receiver_files,
    ).is_err());
    std::fs::write(&receiver_file, b"local receiver edit").unwrap();
    std::fs::write(receiver_files.join("destination/song.tja"), b"damaged staged file").unwrap();
    assert!(p2p_sync_core::host::verify_receiver_rejoin_ready(
        &receiver_direct, &receiver_state, &receiver_destination,
        &receiver_archive, &staged_receiver_db, &receiver_files,
    ).is_err());
    std::fs::write(receiver_files.join("destination/song.tja"), b"signed chart").unwrap();
    let prepared_receiver = root.path().join("prepared-receiver-destination");
    let prepare_receiver = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("prepare-receiver-rejoin-destination")
        .args([&receiver_direct, &receiver_state, &receiver_destination,
               &receiver_archive, &staged_receiver_db, &receiver_files,
               &prepared_receiver])
        .output().unwrap();
    assert!(prepare_receiver.status.success(), "{}",
        String::from_utf8_lossy(&prepare_receiver.stderr));
    assert_eq!(std::fs::read(prepared_receiver.join("source/song.tja")).unwrap(),
        b"signed chart");
    assert_eq!(std::fs::read(&receiver_file).unwrap(), b"local receiver edit");
    assert!(p2p_sync_core::host::prepare_receiver_rejoin_destination(
        &receiver_direct, &receiver_state, &receiver_destination,
        &receiver_archive, &staged_receiver_db, &receiver_files,
        &prepared_receiver,
    ).is_err());
    let receiver_id: String = p2p_sync_core::sha256(
        receiver_destination.canonicalize().unwrap().as_os_str().as_encoded_bytes(),
    ).iter().map(|byte| format!("{byte:02x}")).collect();
    let active_receiver_state = receiver_state.join(&share).join("1").join(&receiver_id);
    let prepared_receiver_state = active_receiver_state.with_file_name(format!("{receiver_id}.rejoin-prepared"));
    let prepare_state = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("prepare-receiver-rejoin-state")
        .args([&receiver_direct, &receiver_state, &receiver_destination,
               &receiver_archive, &staged_receiver_db, &receiver_files,
               &prepared_receiver_state])
        .output().unwrap();
    assert!(prepare_state.status.success(), "{}",
        String::from_utf8_lossy(&prepare_state.stderr));
    assert!(prepared_receiver_state.join("sync.db").is_file());
    assert!(active_receiver_state.join("sync.db").is_file());
    assert_eq!(std::fs::read(&receiver_file).unwrap(), b"local receiver edit");
    let switch_ready = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("verify-receiver-rejoin-switch-ready")
        .args([&receiver_direct, &receiver_state, &receiver_destination,
               &receiver_archive, &staged_receiver_db, &receiver_files,
               &prepared_receiver, &prepared_receiver_state])
        .output().unwrap();
    assert!(switch_ready.status.success(), "{}",
        String::from_utf8_lossy(&switch_ready.stderr));
    std::fs::write(prepared_receiver.join("source/song.tja"), b"damaged prepared file").unwrap();
    assert!(p2p_sync_core::host::verify_receiver_rejoin_switch_ready(
        &receiver_direct, &receiver_state, &receiver_destination,
        &receiver_archive, &staged_receiver_db, &receiver_files,
        &prepared_receiver, &prepared_receiver_state,
    ).is_err());
    std::fs::write(prepared_receiver.join("source/song.tja"), b"signed chart").unwrap();
    let cached_hash: String = p2p_sync_core::sha256(b"signed chart")
        .iter().map(|byte| format!("{byte:02x}")).collect();
    let prepared_cached = prepared_receiver_state.join("files").join(cached_hash);
    std::fs::write(&prepared_cached, b"damaged cached body").unwrap();
    assert!(p2p_sync_core::host::verify_receiver_rejoin_switch_ready(
        &receiver_direct, &receiver_state, &receiver_destination,
        &receiver_archive, &staged_receiver_db, &receiver_files,
        &prepared_receiver, &prepared_receiver_state,
    ).is_err());
    std::fs::write(&prepared_cached, b"signed chart").unwrap();
    extern "C" fn copy_json(context: *mut std::ffi::c_void, data: *const u8, len: usize) {
        let output = unsafe { &mut *(context as *mut Vec<u8>) };
        output.extend_from_slice(unsafe { std::slice::from_raw_parts(data, len) });
    }
    let inputs: Vec<Vec<u8>> = [&receiver_direct, &receiver_state, &receiver_destination,
        &receiver_archive, &staged_receiver_db, &receiver_files]
        .iter().map(|path| path.to_str().unwrap().as_bytes().to_vec()).collect();
    let mut prepared_json = Vec::new();
    assert_eq!(unsafe { p2p_sync_core::p2p_sync_prepare_receiver_rejoin_v1(
        inputs[0].as_ptr(), inputs[0].len(), inputs[1].as_ptr(), inputs[1].len(),
        inputs[2].as_ptr(), inputs[2].len(), inputs[3].as_ptr(), inputs[3].len(),
        inputs[4].as_ptr(), inputs[4].len(), inputs[5].as_ptr(), inputs[5].len(),
        Some(copy_json), &mut prepared_json as *mut _ as *mut std::ffi::c_void,
    ) }, 0);
    let prepared_json: serde_json::Value = serde_json::from_slice(&prepared_json).unwrap();
    let gui_destination = std::path::PathBuf::from(prepared_json["prepared_destination"].as_str().unwrap());
    let gui_state = std::path::PathBuf::from(prepared_json["prepared_state"].as_str().unwrap());
    assert_ne!(gui_destination, prepared_receiver);
    assert_ne!(gui_state, prepared_receiver_state);
    assert_eq!(std::fs::read(gui_destination.join("source/song.tja")).unwrap(), b"signed chart");
    assert!(gui_state.join("sync.db").is_file());
    assert_eq!(std::fs::read(&receiver_file).unwrap(), b"local receiver edit");
    std::fs::write(&receiver_file, before_receiver_file).unwrap();
    let mut second_settings: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&second_config).unwrap()).unwrap();
    second_settings["recovery_anchor"] = serde_json::json!({
        "file": first_anchor, "peer": first_hex,
    });
    std::fs::write(&second_config, second_settings.to_string()).unwrap();
    assert!(matches!(
        Sender::open(&second_config, &lagging_state),
        Err(HostError::Recovery(RecoveryError::Behind(_)))
    ));
    std::fs::write(lagging_source.join("offline.tja"), b"unsent chart").unwrap();
    let old_db = lagging_state.join(&share).join("1/sync.db");
    let original_db = std::fs::read(&old_db).unwrap();
    let listener = first.bind().unwrap();
    direct["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&direct_config, direct.to_string()).unwrap();
    let archive = root.path().join("saved-old-state");
    let report = std::thread::scope(|threads| {
        let server = threads.spawn(|| first.serve(listener.accept().unwrap().0).unwrap());
        let report = Sender::archive_rejoin_from_peer(
            &second_config, &lagging_state, &direct_config, &lagging_source, &archive,
        ).unwrap();
        server.join().unwrap();
        report
    });
    assert!(report.local_frontier.is_empty());
    assert_eq!(report.baseline_frontier.len(), 1);
    assert!(report.database.bytes > 0);
    assert_eq!(std::fs::read(&old_db).unwrap(), original_db);
    assert_eq!(std::fs::read(lagging_source.join("offline.tja")).unwrap(), b"unsent chart");
    assert_eq!(std::fs::read(archive.join("source-all/source/offline.tja")).unwrap(), b"unsent chart");
    assert!(archive.join("old-sync.db").is_file());
    let staged_db = root.path().join("staged-rejoin.db");
    Sender::stage_rejoin_database(
        &second_config, &lagging_state, &lagging_source, &archive, &staged_db,
    ).unwrap();
    assert!(staged_db.is_file());
    let staged = rusqlite::Connection::open(&staged_db).unwrap();
    let snapshot_count: i64 = staged.query_row(
        "SELECT COUNT(*) FROM history_snapshot", [], |row| row.get(0),
    ).unwrap();
    assert_eq!(snapshot_count, 1);
    assert!(Sender::stage_rejoin_database(
        &second_config, &lagging_state, &lagging_source, &archive, &staged_db,
    ).is_err());
    let listener = first.bind().unwrap();
    direct["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&direct_config, direct.to_string()).unwrap();
    let staged_files = root.path().join("staged-files");
    std::thread::scope(|threads| {
        let server = threads.spawn(|| first.serve(listener.accept().unwrap().0).unwrap());
        Sender::fetch_rejoin_files(
            &second_config, &lagging_state, &direct_config, &lagging_source,
            &staged_db, &staged_files,
        ).unwrap();
        server.join().unwrap();
    });
    assert_eq!(Sender::verify_rejoin_ready(
        &second_config, &lagging_state, &lagging_source,
        &archive, &staged_db, &staged_files,
    ).unwrap(), (1, b"signed chart".len() as u64));
    std::fs::write(lagging_source.join("offline.tja"), b"changed after archive").unwrap();
    assert!(Sender::verify_rejoin_ready(
        &second_config, &lagging_state, &lagging_source,
        &archive, &staged_db, &staged_files,
    ).is_err());
    std::fs::write(lagging_source.join("offline.tja"), b"unsent chart").unwrap();
    std::fs::write(staged_files.join("destination/song.tja"), b"damaged staging").unwrap();
    assert!(Sender::verify_rejoin_ready(
        &second_config, &lagging_state, &lagging_source,
        &archive, &staged_db, &staged_files,
    ).is_err());
    std::fs::write(staged_files.join("destination/song.tja"), b"signed chart").unwrap();
    assert_eq!(
        std::fs::read(staged_files.join("destination/song.tja")).unwrap(),
        b"signed chart",
    );
    assert_eq!(
        p2p_sync_core::sha256(&std::fs::read(staged_files.join("destination/song.tja")).unwrap()),
        p2p_sync_core::sha256(b"signed chart"),
    );
    let prepared_source = root.path().join("prepared-source-swap");
    assert_eq!(Sender::prepare_rejoin_source_swap(
        &second_config, &lagging_state, &lagging_source,
        &archive, &staged_db, &staged_files, &prepared_source,
    ).unwrap(), 1);
    assert_eq!(std::fs::read(prepared_source.join("source/song.tja")).unwrap(), b"signed chart");
    assert!(Sender::prepare_rejoin_source_swap(
        &second_config, &lagging_state, &lagging_source,
        &archive, &staged_db, &staged_files, &prepared_source,
    ).is_err());
    assert_eq!(std::fs::read(lagging_source.join("offline.tja")).unwrap(), b"unsent chart");
    let prepared_state = lagging_state.join(&share).join("prepared-generation");
    assert_eq!(Sender::prepare_rejoin_state_swap(
        &second_config, &lagging_state, &lagging_source,
        &archive, &staged_db, &staged_files, &prepared_state,
    ).unwrap(), 1);
    assert!(prepared_state.join("sync.db").is_file());
    let hash: String = p2p_sync_core::sha256(b"signed chart")
        .iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(std::fs::read(prepared_state.join("files").join(hash)).unwrap(), b"signed chart");
    assert!(Sender::prepare_rejoin_state_swap(
        &second_config, &lagging_state, &lagging_source,
        &archive, &staged_db, &staged_files, &prepared_state,
    ).is_err());
    assert_eq!(Sender::verify_rejoin_switch_ready(
        &second_config, &lagging_state, &lagging_source,
        &archive, &staged_db, &staged_files, &prepared_source, &prepared_state,
    ).unwrap(), 1);
    let cached = prepared_state.join("files").join(
        p2p_sync_core::sha256(b"signed chart").iter()
            .map(|byte| format!("{byte:02x}")).collect::<String>(),
    );
    std::fs::write(&cached, b"tampered chart").unwrap();
    assert!(Sender::verify_rejoin_switch_ready(
        &second_config, &lagging_state, &lagging_source,
        &archive, &staged_db, &staged_files, &prepared_source, &prepared_state,
    ).is_err());
    std::fs::write(&cached, b"signed chart").unwrap();
    assert_eq!(std::fs::read(&old_db).unwrap(), original_db);
    let listener = first.bind().unwrap();
    direct["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&direct_config, direct.to_string()).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| first.serve(listener.accept().unwrap().0).unwrap());
        Sender::fetch_rejoin_files(
            &second_config, &lagging_state, &direct_config, &lagging_source,
            &staged_db, &staged_files,
        ).unwrap();
        server.join().unwrap();
    });
    assert_eq!(std::fs::read(&old_db).unwrap(), original_db);
    assert_eq!(std::fs::read(lagging_source.join("offline.tja")).unwrap(), b"unsent chart");
    let switch_marker = first_state.join(&share).join("rejoin-switch.json");
    std::fs::write(&switch_marker, b"in progress").unwrap();
    assert!(matches!(Sender::open(&first_config, &first_state), Err(HostError::RejoinIncomplete)));
    assert!(matches!(first.acknowledge_history(&first_source), Err(HostError::RejoinIncomplete)));
    std::fs::remove_file(switch_marker).unwrap();
    let run_lock = std::fs::OpenOptions::new().read(true).write(true)
        .open(lagging_state.join(&share).join("rejoin-run.lock")).unwrap();
    run_lock.lock_shared().unwrap();
    let activate = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("activate-rejoin-switch")
        .args([&second_config, &lagging_state, &lagging_source, &archive,
            &staged_db, &staged_files, &prepared_source, &prepared_state])
        .output().unwrap();
    assert!(!activate.status.success());
    let marker = lagging_state.join(&share).join("rejoin-switch.json");
    assert!(marker.is_file());
    assert!(matches!(Sender::resume_rejoin_switch(&second_config, &lagging_state),
        Err(HostError::RejoinIncomplete)));
    drop(run_lock);
    let original_marker = std::fs::read(&marker).unwrap();
    let mut changed_marker: serde_json::Value = serde_json::from_slice(&original_marker).unwrap();
    changed_marker["old_state"] = serde_json::json!(root.path().join("outside-state"));
    std::fs::write(&marker, changed_marker.to_string()).unwrap();
    assert!(matches!(Sender::resume_rejoin_switch(&second_config, &lagging_state),
        Err(HostError::Configuration)));
    std::fs::write(&marker, &original_marker).unwrap();
    let switch: serde_json::Value = serde_json::from_slice(&original_marker).unwrap();
    let old_source = std::path::PathBuf::from(switch["old_source"].as_str().unwrap());
    let old_state = std::path::PathBuf::from(switch["old_state"].as_str().unwrap());
    std::fs::rename(&lagging_source, &old_source).unwrap();
    std::fs::rename(lagging_state.join(&share).join("1"), &old_state).unwrap();
    std::fs::rename(prepared_source.join("source"), &lagging_source).unwrap();
    assert!(matches!(Sender::open(&second_config, &lagging_state),
        Err(HostError::RejoinIncomplete)));
    std::fs::write(old_source.join("offline.tja"), b"damaged backup").unwrap();
    assert!(Sender::resume_rejoin_switch(&second_config, &lagging_state).is_err());
    assert!(marker.is_file());
    std::fs::write(old_source.join("offline.tja"), b"unsent chart").unwrap();
    let resume = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("resume-rejoin-switch").arg(&second_config).arg(&lagging_state)
        .output().unwrap();
    assert!(resume.status.success(), "{}", String::from_utf8_lossy(&resume.stderr));
    assert_eq!(std::fs::read(old_source.join("offline.tja")).unwrap(), b"unsent chart");
    assert!(old_state.join("sync.db").is_file());
    assert_eq!(std::fs::read(lagging_source.join("song.tja")).unwrap(), b"signed chart");
    assert!(!lagging_source.join("offline.tja").exists());
    assert!(!lagging_state.join(&share).join("rejoin-switch.json").exists());
    if let Err(error) = Sender::open(&second_config, &lagging_state) {
        panic!("rejoined host did not reopen: {error:?}");
    }
    // Activate the reviewed receiver state and retain both original trees.
    std::fs::write(&receiver_file, b"local receiver edit").unwrap();
    let (receiver_old_destination, receiver_old_state) =
        p2p_sync_core::host::activate_receiver_rejoin_switch(
            &receiver_direct, &receiver_state, &receiver_destination,
            &receiver_archive, &staged_receiver_db, &receiver_files,
            &prepared_receiver, &prepared_receiver_state,
        ).unwrap();
    assert_eq!(std::fs::read(&receiver_file).unwrap(), b"signed chart");
    assert_eq!(std::fs::read(receiver_old_destination.join("song.tja")).unwrap(),
        b"local receiver edit");
    assert!(receiver_old_state.join("sync.db").is_file());
    assert!(!receiver_state.join(&share).join("receiver-rejoin-switch.json").exists());
    // Restore this isolated fixture to its reviewed pre-switch state, then
    // model a crash after the durable marker and the first directory move.
    std::fs::rename(&receiver_destination, prepared_receiver.join("source")).unwrap();
    std::fs::rename(&active_receiver_state, &prepared_receiver_state).unwrap();
    std::fs::rename(&receiver_old_destination, &receiver_destination).unwrap();
    std::fs::rename(&receiver_old_state, &active_receiver_state).unwrap();
    let nonce = "00000000000000000000000000000001";
    let normalized_receiver_destination = receiver_destination.canonicalize().unwrap();
    let normalized_receiver_state = active_receiver_state.canonicalize().unwrap();
    let receiver_name = normalized_receiver_destination.file_name().unwrap().to_str().unwrap();
    let state_name = normalized_receiver_state.file_name().unwrap().to_str().unwrap();
    let receiver_old_destination = normalized_receiver_destination.with_file_name(
        format!("{receiver_name}.rejoin-old-{nonce}"));
    let receiver_old_state = normalized_receiver_state.with_file_name(
        format!("{state_name}.rejoin-old-{nonce}"));
    let receiver_marker = receiver_state.join(&share).join("receiver-rejoin-switch.json");
    std::fs::write(&receiver_marker, serde_json::json!({
        "version": 1,
        "configuration": receiver_direct.canonicalize().unwrap(),
        "state_root": receiver_state.canonicalize().unwrap(),
        "destination": receiver_destination.canonicalize().unwrap(),
        "old_destination": receiver_old_destination,
        "prepared_destination": prepared_receiver.canonicalize().unwrap(),
        "state": active_receiver_state.canonicalize().unwrap(),
        "old_state": receiver_old_state,
        "prepared_state": prepared_receiver_state.canonicalize().unwrap(),
        "archive": receiver_archive.canonicalize().unwrap(),
        "staged_db": staged_receiver_db.canonicalize().unwrap(),
        "staged_files": receiver_files.canonicalize().unwrap(),
    }).to_string()).unwrap();
    assert!(matches!(p2p_sync_core::host::recover_receiver_from_anchor_cancellable(
        &receiver_direct, &receiver_state, &receiver_destination, &|| false,
    ), Err(HostError::RejoinIncomplete)));
    let original_receiver_marker = std::fs::read(&receiver_marker).unwrap();
    let mut changed_receiver_marker: serde_json::Value =
        serde_json::from_slice(&original_receiver_marker).unwrap();
    changed_receiver_marker["old_state"] =
        serde_json::json!(root.path().join("outside-state"));
    std::fs::write(&receiver_marker, changed_receiver_marker.to_string()).unwrap();
    assert!(matches!(p2p_sync_core::host::resume_receiver_rejoin_switch(
        &receiver_direct, &receiver_state,
    ), Err(HostError::Configuration)));
    std::fs::write(&receiver_marker, original_receiver_marker).unwrap();
    std::fs::rename(&receiver_destination, &receiver_old_destination).unwrap();
    std::fs::write(receiver_old_destination.join("song.tja"), b"damaged backup").unwrap();
    let interrupted = p2p_sync_core::host::resume_receiver_rejoin_switch(
        &receiver_direct, &receiver_state,
    ).unwrap_err();
    assert!(!matches!(interrupted, HostError::Configuration));
    assert!(receiver_marker.is_file());
    std::fs::write(receiver_old_destination.join("song.tja"), b"local receiver edit").unwrap();
    std::fs::rename(&active_receiver_state, &receiver_old_state).unwrap();
    let (saved_destination, saved_state) =
        p2p_sync_core::host::resume_receiver_rejoin_switch(
            &receiver_direct, &receiver_state,
        ).unwrap_or_else(|error| panic!("receiver resume after repair: {error:?}"));
    assert_eq!(saved_destination, receiver_old_destination);
    assert_eq!(saved_state, receiver_old_state);
    assert!(!receiver_marker.exists());
    assert_eq!(std::fs::read(saved_destination.join("song.tja")).unwrap(), b"local receiver edit");
    assert!(saved_state.join("sync.db").is_file());
    assert_eq!(std::fs::read(&receiver_file).unwrap(), b"signed chart");
    assert_eq!(p2p_sync_core::host::recover_receiver_from_anchor_cancellable(
        &receiver_direct, &receiver_state, &receiver_destination, &|| false,
    ).unwrap(), 0);
    let listener = first.bind().unwrap();
    listener.set_nonblocking(true).unwrap();
    receiver_settings["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&receiver_direct, receiver_settings.to_string()).unwrap();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let pulled = std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        first.serve(stream).unwrap();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock =>
                        std::thread::sleep(std::time::Duration::from_millis(10)),
                    Err(error) => panic!("receiver test listener failed: {error}"),
                }
            }
        });
        let result = p2p_sync_core::host::pull_detailed(
            &receiver_direct, &receiver_state, &receiver_destination,
        );
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        server.join().unwrap();
        result
    });
    assert!(pulled.is_ok(), "compact receiver could not pull: {pulled:?}");
    assert_eq!(std::fs::read(&receiver_file).unwrap(), b"signed chart");
}

#[test]
fn rejoin_archive_command_preserves_old_state_when_peer_has_no_compact_baseline() {
    let root = tempfile::tempdir().unwrap();
    let setup = root.path().join("setup");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("setup").arg(&setup)
        .args(["127.0.0.1:8788", "127.0.0.1:8788", "1", "2"])
        .output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let first_config = setup.join("sender/server.json");
    let second_config = setup.join("writer-2/server.json");
    let direct_config = setup.join("writer-2/direct.json");
    let mut first_settings: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&first_config).unwrap()).unwrap();
    first_settings["bind"] = "127.0.0.1:0".into();
    std::fs::write(&first_config, first_settings.to_string()).unwrap();
    let first_state = root.path().join("first-state");
    let second_state = root.path().join("second-state");
    Sender::open(&second_config, &second_state).unwrap();
    let mut first = Sender::open(&first_config, &first_state).unwrap();
    let source_file = root.path().join("song.tja");
    std::fs::write(&source_file, b"remote chart").unwrap();
    let first_peer = first.publish(&source_file).unwrap().peer;
    let anchor = root.path().join("external-anchor.bin");
    first.export_recovery_anchor(&anchor).unwrap();
    let mut second_settings: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&second_config).unwrap()).unwrap();
    let first_hex: String = first_peer.iter().map(|byte| format!("{byte:02x}")).collect();
    second_settings["recovery_anchor"] = serde_json::json!({
        "file": anchor, "peer": first_hex,
    });
    std::fs::write(&second_config, second_settings.to_string()).unwrap();
    assert!(matches!(
        Sender::open(&second_config, &second_state),
        Err(HostError::Recovery(RecoveryError::Behind(_)))
    ));
    let mut direct: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&direct_config).unwrap()).unwrap();
    let listener = first.bind().unwrap();
    direct["address"] = listener.local_addr().unwrap().to_string().into();
    direct["event_peer"] = first_hex.into();
    direct.as_object_mut().unwrap().remove("fallback_peers");
    std::fs::write(&direct_config, direct.to_string()).unwrap();
    let share = second_settings["share"].as_str().unwrap();
    let old_db = second_state.join(share).join("1/sync.db");
    let original_db = std::fs::read(&old_db).unwrap();
    let source = root.path().join("offline-source");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("offline.tja"), b"local unsent chart").unwrap();
    let archive = root.path().join("new-archive");
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            let (socket, _) = listener.accept().unwrap();
            first.serve(socket).unwrap();
        });
        assert!(matches!(
            Sender::archive_rejoin_from_peer(
                &second_config, &second_state, &direct_config, &source, &archive,
            ),
            Err(HostError::Direct(DirectError::Wire(WireError::UnavailableBaseline)))
        ));
        server.join().unwrap();
    });
    assert!(!archive.exists());
    assert_eq!(std::fs::read(&old_db).unwrap(), original_db);
    assert_eq!(std::fs::read(source.join("offline.tja")).unwrap(), b"local unsent chart");
}

#[test]
fn archived_offline_edits_become_concurrent_with_remote_delete_and_edit() {
    let root = tempfile::tempdir().unwrap();
    let setup = root.path().join("setup");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("setup").arg(&setup)
        .args(["127.0.0.1:8788", "127.0.0.1:8788", "1", "2"])
        .output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let first_config = setup.join("sender/server.json");
    let second_config = setup.join("writer-2/server.json");
    let direct_config = setup.join("writer-2/direct.json");
    for config in [&first_config, &second_config] {
        let mut json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(config).unwrap()).unwrap();
        json["bind"] = "127.0.0.1:0".into();
        std::fs::write(config, json.to_string()).unwrap();
    }
    let first_state = root.path().join("first-state");
    let second_state = root.path().join("second-state");
    let song = root.path().join("song.tja");
    let other = root.path().join("other.tja");
    let third = root.path().join("third.tja");
    let remote_edit = root.path().join("remote-other.tja");
    let remote_third = root.path().join("remote-third.tja");
    let source = root.path().join("offline-source");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(&song, b"original song").unwrap();
    std::fs::write(&other, b"original other").unwrap();
    std::fs::write(&third, b"original third").unwrap();
    let mut first = Sender::open(&first_config, &first_state).unwrap();
    let first_peer = first.publish(&song).unwrap().peer;
    first.publish(&other).unwrap();
    first.publish(&third).unwrap();
    std::fs::create_dir(source.join("set")).unwrap();
    assert_eq!(first.publish_tree(&source).unwrap().directories, 1);
    let listener = first.bind().unwrap();
    let mut direct: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&direct_config).unwrap()).unwrap();
    direct["address"] = listener.local_addr().unwrap().to_string().into();
    let peer_hex: String = first_peer.iter().map(|byte| format!("{byte:02x}")).collect();
    direct["event_peer"] = peer_hex.clone().into();
    direct.as_object_mut().unwrap().remove("fallback_peers");
    std::fs::write(&direct_config, direct.to_string()).unwrap();
    let mut second = Sender::open(&second_config, &second_state).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            let (socket, _) = listener.accept().unwrap();
            first.serve(socket).unwrap();
        });
        assert_eq!(second.catch_up(&direct_config).unwrap(), 4);
        server.join().unwrap();
    });
    drop(second);
    std::fs::write(source.join("song.tja"), b"offline song edit").unwrap();
    std::fs::write(source.join("other.tja"), b"offline other edit").unwrap();
    std::fs::write(source.join("third.tja"), b"offline third edit").unwrap();
    std::fs::write(source.join("fresh.tja"), b"offline new file").unwrap();
    std::fs::write(source.join("set/new.tja"), b"offline nested new file").unwrap();
    std::fs::create_dir_all(source.join("new-a/new-b")).unwrap();
    std::fs::create_dir_all(source.join("empty-a/empty-b")).unwrap();
    std::fs::create_dir(source.join("empty-cli")).unwrap();
    std::fs::create_dir(source.join("empty-ffi")).unwrap();
    std::fs::write(source.join("new-a/new-b/one.tja"), b"first new directory file").unwrap();
    std::fs::write(source.join("new-a/new-b/two.tja"), b"second new directory file").unwrap();
    std::fs::create_dir(source.join("occupied-dir")).unwrap();
    std::fs::write(source.join("occupied-dir/blocked.tja"), b"offline in remote folder").unwrap();
    std::fs::write(source.join("reused.tja"), b"must not revive deletion").unwrap();
    std::fs::write(source.join("occupied.tja"), b"must not replace remote").unwrap();
    std::fs::write(&remote_edit, b"remote other edit").unwrap();
    std::fs::write(&remote_third, b"remote third edit").unwrap();
    let reused = root.path().join("reused.tja");
    let occupied = root.path().join("occupied.tja");
    std::fs::write(&reused, b"deleted remotely").unwrap();
    std::fs::write(&occupied, b"created remotely").unwrap();
    first.revise("song.tja", None).unwrap();
    first.revise("other.tja", Some(&remote_edit)).unwrap();
    first.revise("third.tja", Some(&remote_third)).unwrap();
    first.publish(&reused).unwrap();
    first.revise("reused.tja", None).unwrap();
    first.publish(&occupied).unwrap();
    let remote_tree = root.path().join("remote-tree");
    std::fs::create_dir_all(remote_tree.join("occupied-dir")).unwrap();
    assert_eq!(first.publish_tree(&remote_tree).unwrap().directories, 1);
    let anchor = setup.join("recovery-anchor.bin");
    first.export_recovery_anchor(&anchor).unwrap();
    let mut settings: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&second_config).unwrap()).unwrap();
    settings["recovery_anchor"] = serde_json::json!({
        "file": "../recovery-anchor.bin", "peer": peer_hex
    });
    std::fs::write(&second_config, settings.to_string()).unwrap();
    assert!(matches!(Sender::open(&second_config, &second_state),
        Err(HostError::Recovery(RecoveryError::Behind(_)))));
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            let (socket, _) = listener.accept().unwrap();
            first.serve(socket).unwrap();
        });
        assert_eq!(Sender::recover_from_anchor(&second_config, &second_state,
            &direct_config).unwrap(), 7);
        server.join().unwrap();
    });
    let mut recovered = Sender::open(&second_config, &second_state).unwrap();
    let archive = root.path().join("offline-archive");
    let report = recovered.archive_recovered_source(&source, &archive).unwrap();
    assert_eq!(report.files.len(), 10);
    assert!(report.directories.contains(&vec!["new-a".into(), "new-b".into()]));
    assert!(report.directories.contains(&vec!["empty-a".into(), "empty-b".into()]));
    let origin = report.recovery_origin.unwrap();
    assert_eq!(origin.frontier.len(), 1);
    assert_eq!(origin.frontier[0].sequence, 4);
    let manifest_path = archive.join("manifest.json");
    let original_manifest = std::fs::read(&manifest_path).unwrap();
    let mut wrong_origin: serde_json::Value = serde_json::from_slice(&original_manifest).unwrap();
    wrong_origin["recovery_origin"]["id"] = "00000000000000000000000000000000".into();
    std::fs::write(&manifest_path, wrong_origin.to_string()).unwrap();
    assert!(recovered.adopt_recovered_source_file(&archive, "song.tja").is_err());
    assert!(recovered.adopt_recovered_source_directory(&archive, "empty-a/empty-b").is_err());
    std::fs::write(&manifest_path, &original_manifest).unwrap();
    assert!(recovered.adopt_recovered_source_file(&archive, "unknown.tja").is_err());
    let first_id = recovered.adopt_recovered_source_file(&archive, "song.tja").unwrap();
    assert_eq!(first_id.sequence, 1);
    assert!(recovered.adopt_recovered_source_file(&archive, "song.tja").is_err());
    std::fs::write(archive.join("source/other.tja"), b"changed archive").unwrap();
    assert!(recovered.adopt_recovered_source_file(&archive, "other.tja").is_err());
    std::fs::write(archive.join("source/other.tja"), b"offline other edit").unwrap();
    let second_adoption = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("adopt-recovered-source-file").arg(&second_config).arg(&second_state)
        .arg(&archive).arg("other.tja").output().unwrap();
    assert!(second_adoption.status.success(), "{}",
        String::from_utf8_lossy(&second_adoption.stderr));
    let [config, state, archive_path] = [&second_config, &second_state, &archive]
        .map(|path| path.to_str().unwrap().as_bytes().to_vec());
    let shared_path = b"third.tja";
    let ffi_adopt = || unsafe { p2p_sync_core::p2p_sync_writer_adopt_recovered_source_file_v1(
        config.as_ptr(), config.len(), state.as_ptr(), state.len(),
        archive_path.as_ptr(), archive_path.len(), shared_path.as_ptr(), shared_path.len(),
    ) };
    assert_eq!(ffi_adopt(), 0);
    assert_ne!(ffi_adopt(), 0);
    assert!(recovered.adopt_recovered_source_file(&archive, "reused.tja").is_err());
    assert!(recovered.adopt_recovered_source_file(&archive, "occupied.tja").is_err());
    let fresh_path = b"fresh.tja";
    let fresh_ffi = || unsafe { p2p_sync_core::p2p_sync_writer_adopt_recovered_source_file_v1(
        config.as_ptr(), config.len(), state.as_ptr(), state.len(),
        archive_path.as_ptr(), archive_path.len(), fresh_path.as_ptr(), fresh_path.len(),
    ) };
    assert_eq!(fresh_ffi(), 0);
    assert_ne!(fresh_ffi(), 0);
    let nested_id = recovered.adopt_recovered_source_file(&archive, "set/new.tja").unwrap();
    assert_eq!(nested_id.sequence, 5);
    assert!(recovered.adopt_recovered_source_file(&archive, "set/new.tja").is_err());
    let mut unlisted_directory: serde_json::Value =
        serde_json::from_slice(&original_manifest).unwrap();
    unlisted_directory["directories"] = serde_json::json!([]);
    std::fs::write(&manifest_path, unlisted_directory.to_string()).unwrap();
    assert!(recovered.adopt_recovered_source_file(&archive, "new-a/new-b/one.tja").is_err());
    std::fs::write(&manifest_path, &original_manifest).unwrap();
    assert!(recovered.adopt_recovered_source_file(&archive, "occupied-dir/blocked.tja").is_err());
    let first_new = recovered.adopt_recovered_source_file(&archive, "new-a/new-b/one.tja").unwrap();
    assert_eq!(first_new.sequence, 8);
    let second_new = recovered.adopt_recovered_source_file(&archive, "new-a/new-b/two.tja").unwrap();
    assert_eq!(second_new.sequence, 9);
    assert!(recovered.adopt_recovered_source_file(&archive, "new-a/new-b/one.tja").is_err());
    let preview = recovered.preview_recovered_source_archive(&archive).unwrap();
    assert!(preview.directories.iter().any(|candidate| candidate.path == vec!["empty-a".to_string(), "empty-b".to_string()]
        && matches!(candidate.status, p2p_sync_core::source_review::AdoptionStatus::UnmatchedPath)));
    let empty_id = recovered.adopt_recovered_source_directory(&archive, "empty-a/empty-b").unwrap();
    assert_eq!(empty_id.sequence, 11);
    assert!(recovered.adopt_recovered_source_directory(&archive, "empty-a/empty-b").is_err());
    let cli_directory = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("adopt-recovered-source-directory").arg(&second_config).arg(&second_state)
        .arg(&archive).arg("empty-cli").output().unwrap();
    assert!(cli_directory.status.success(), "{}",
        String::from_utf8_lossy(&cli_directory.stderr));
    let ffi_directory_path = b"empty-ffi";
    let ffi_directory = || unsafe { p2p_sync_core::p2p_sync_writer_adopt_recovered_source_directory_v1(
        config.as_ptr(), config.len(), state.as_ptr(), state.len(),
        archive_path.as_ptr(), archive_path.len(),
        ffi_directory_path.as_ptr(), ffi_directory_path.len(),
    ) };
    assert_eq!(ffi_directory(), 0);
    assert_ne!(ffi_directory(), 0);
    let conflicts = recovered.conflicts().unwrap();
    assert_eq!(conflicts.len(), 3);
    assert!(conflicts.iter().any(|heads| heads.iter().any(|head| head.change.entry().is_none())
        && heads.iter().any(|head| head.change.entry().is_some_and(|entry|
            entry.kind == p2p_sync_core::replica::EntryKind::File(
                p2p_sync_core::sha256(b"offline song edit"))))));
    assert!(conflicts.iter().any(|heads| heads.iter().any(|head| head.change.entry()
        .is_some_and(|entry| entry.kind == p2p_sync_core::replica::EntryKind::File(
            p2p_sync_core::sha256(b"remote other edit"))))
        && heads.iter().any(|head| head.change.entry().is_some_and(|entry|
            entry.kind == p2p_sync_core::replica::EntryKind::File(
                p2p_sync_core::sha256(b"offline other edit"))))));
    assert!(conflicts.iter().any(|heads| heads.iter().any(|head| head.change.entry()
        .is_some_and(|entry| entry.kind == p2p_sync_core::replica::EntryKind::File(
            p2p_sync_core::sha256(b"remote third edit"))))
        && heads.iter().any(|head| head.change.entry().is_some_and(|entry|
            entry.kind == p2p_sync_core::replica::EntryKind::File(
                p2p_sync_core::sha256(b"offline third edit"))))));
    let protected = recovered.protected_originals_report().unwrap();
    assert!(protected["originals"].as_array().unwrap().iter()
        .any(|item| item["conflict"] == true && item["bytes"] == 13));
    assert_eq!(std::fs::read(source.join("song.tja")).unwrap(), b"offline song edit");
    assert_eq!(std::fs::read(source.join("other.tja")).unwrap(), b"offline other edit");
    let receiver_config = setup.join("receiver/direct.json");
    let mut receiver: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&receiver_config).unwrap()).unwrap();
    let second_endpoint: serde_json::Value = serde_json::from_slice(
        &std::fs::read(setup.join("sender/direct.json")).unwrap()).unwrap();
    let listener = recovered.bind().unwrap();
    receiver["address"] = listener.local_addr().unwrap().to_string().into();
    receiver["server_pin"] = second_endpoint["server_pin"].clone();
    receiver["server_name"] = second_endpoint["server_name"].clone();
    receiver["event_peer"] = first_id.peer.iter()
        .map(|byte| format!("{byte:02x}")).collect::<String>().into();
    receiver.as_object_mut().unwrap().remove("fallback_peers");
    std::fs::write(&receiver_config, receiver.to_string()).unwrap();
    let destination = root.path().join("receiver-files");
    std::fs::create_dir(&destination).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            let (socket, _) = listener.accept().unwrap();
            recovered.serve(socket).unwrap();
        });
        let summary = pull_from_config(&receiver_config, &root.path().join("receiver-state"),
            &destination).unwrap();
        assert!(summary.events_added >= 24);
        server.join().unwrap();
    });
    assert!(!destination.join("song.tja").exists());
    assert!(!destination.join("other.tja").exists());
    assert!(!destination.join("third.tja").exists());
    assert!(!destination.join("reused.tja").exists());
    assert_eq!(std::fs::read(destination.join("fresh.tja")).unwrap(), b"offline new file");
    assert_eq!(std::fs::read(destination.join("set/new.tja")).unwrap(),
        b"offline nested new file");
    assert_eq!(std::fs::read(destination.join("new-a/new-b/one.tja")).unwrap(),
        b"first new directory file");
    assert_eq!(std::fs::read(destination.join("new-a/new-b/two.tja")).unwrap(),
        b"second new directory file");
    assert!(!destination.join("occupied-dir/blocked.tja").exists());
    assert!(destination.join("empty-a/empty-b").is_dir());
    assert!(destination.join("empty-cli").is_dir());
    assert!(destination.join("empty-ffi").is_dir());
    assert_eq!(std::fs::read(destination.join("occupied.tja")).unwrap(), b"created remotely");
}

#[test]
fn receiver_auto_registers_first_anchor_after_successful_sync() {
    let root = tempfile::tempdir().unwrap();
    let setup = root.path().join("setup");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("setup").arg(&setup)
        .args(["127.0.0.1:8787", "127.0.0.1:8787", "1", "1"])
        .output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let sender_config = setup.join("sender/server.json");
    let receiver_config = setup.join("receiver/direct.json");
    let mut server_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&sender_config).unwrap()).unwrap();
    server_json["bind"] = "127.0.0.1:0".into();
    std::fs::write(&sender_config, server_json.to_string()).unwrap();
    let source = root.path().join("song.tja");
    std::fs::write(&source, b"auto anchor verified content").unwrap();
    let mut sender = Sender::open(&sender_config, &root.path().join("sender-state")).unwrap();
    sender.publish(&source).unwrap();
    let listener = sender.bind().unwrap();
    let mut direct_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&receiver_config).unwrap()).unwrap();
    direct_json["address"] = listener.local_addr().unwrap().to_string().into();
    direct_json["auto_recovery_anchor"] = "../auto-receiver-anchor.bin".into();
    std::fs::write(&receiver_config, direct_json.to_string()).unwrap();
    let state = root.path().join("receiver-state");
    let destination = root.path().join("destination");
    std::fs::create_dir(&destination).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            for _ in 0..2 {
                let (socket, _) = listener.accept().unwrap();
                sender.serve(socket).unwrap();
            }
        });
        let summary = pull_from_config(&receiver_config, &state, &destination).unwrap();
        assert_eq!(summary.events_added, 1);
        server.join().unwrap();
    });
    assert_eq!(std::fs::read(destination.join("song.tja")).unwrap(),
        b"auto anchor verified content");
    let anchor = setup.join("auto-receiver-anchor.bin");
    assert!(anchor.is_file());
    let updated: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&receiver_config).unwrap()).unwrap();
    assert_eq!(updated["recovery_anchor"]["file"].as_str().unwrap(),
        anchor.canonicalize().unwrap().to_str().unwrap());
    assert!(updated["recovery_anchor"]["peer"].as_str().is_some());
}

#[test]
fn writer_auto_registers_first_anchor_after_catch_up() {
    let root = tempfile::tempdir().unwrap();
    let setup = root.path().join("setup");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("setup").arg(&setup)
        .args(["127.0.0.1:8787", "127.0.0.1:8787", "1", "2"])
        .output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let first_config = setup.join("sender/server.json");
    let second_config = setup.join("writer-2/server.json");
    let peer_config = setup.join("writer-2/direct.json");
    let mut first_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&first_config).unwrap()).unwrap();
    first_json["bind"] = "127.0.0.1:0".into();
    std::fs::write(&first_config, first_json.to_string()).unwrap();
    let mut first = Sender::open(&first_config, &root.path().join("first-state")).unwrap();
    let source = root.path().join("song.tja");
    std::fs::write(&source, b"auto writer anchor content").unwrap();
    first.publish(&source).unwrap();
    let listener = first.bind().unwrap();
    let mut direct_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&peer_config).unwrap()).unwrap();
    direct_json["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&peer_config, direct_json.to_string()).unwrap();
    let mut second_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&second_config).unwrap()).unwrap();
    second_json["auto_recovery_anchor"] = "../auto-writer-anchor.bin".into();
    std::fs::write(&second_config, second_json.to_string()).unwrap();
    let second_state = root.path().join("second-state");
    let mut second = Sender::open(&second_config, &second_state).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            for _ in 0..2 {
                let (socket, _) = listener.accept().unwrap();
                first.serve(socket).unwrap();
            }
        });
        assert_eq!(second.catch_up_with_anchor(&second_config, &peer_config).unwrap(), 1);
        server.join().unwrap();
    });
    let anchor = setup.join("auto-writer-anchor.bin");
    assert!(anchor.is_file());
    let updated: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&second_config).unwrap()).unwrap();
    assert_eq!(updated["recovery_anchor"]["file"].as_str().unwrap(),
        anchor.canonicalize().unwrap().to_str().unwrap());
    assert!(Sender::open(&second_config, &second_state).is_ok());
}

#[test]
fn pinned_tls_peer_supplies_anchor_then_catchup_satisfies_startup_gate() {
    let root = tempfile::tempdir().unwrap();
    let setup = root.path().join("setup");
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("setup")
        .arg(&setup)
        .args(["127.0.0.1:8780", "127.0.0.1:8780", "1", "2"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let first_config = setup.join("sender/server.json");
    let second_config = setup.join("writer-2/server.json");
    let direct_config = setup.join("writer-2/direct.json");
    for config in [&first_config, &second_config] {
        let mut json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(config).unwrap()).unwrap();
        json["bind"] = "127.0.0.1:0".into();
        std::fs::write(config, json.to_string()).unwrap();
    }
    let first_state = root.path().join("first-state");
    let second_state = root.path().join("second-state");
    let source = root.path().join("song.tja");
    let next_source = root.path().join("next.tja");
    let recovered_source = root.path().join("recovered-source");
    std::fs::create_dir(&recovered_source).unwrap();
    std::fs::write(recovered_source.join("song.tja"), b"anchor exchange").unwrap();
    std::fs::write(&source, b"anchor exchange").unwrap();
    let mut first = Sender::open(&first_config, &first_state).unwrap();
    let trusted_peer = first.publish(&source).unwrap().peer;
    let listener: TcpListener = first.bind().unwrap();
    let mut direct: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&direct_config).unwrap()).unwrap();
    direct["address"] = listener.local_addr().unwrap().to_string().into();
    direct["event_peer"] = trusted_peer
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
        .into();
    direct.as_object_mut().unwrap().remove("fallback_peers");
    std::fs::write(&direct_config, direct.to_string()).unwrap();

    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            for _ in 0..2 {
                let (socket, _) = listener.accept().unwrap();
                first.serve(socket).unwrap();
            }
            std::fs::write(&next_source, b"later event").unwrap();
            first.publish(&next_source).unwrap();
            first.revise("song.tja", None).unwrap();
            for _ in 0..2 {
                let (socket, _) = listener.accept().unwrap();
                first.serve(socket).unwrap();
            }
        });
        let second = Sender::open(&second_config, &second_state).unwrap();
        let anchor = setup.join("peer-anchor.bin");
        second
            .fetch_recovery_anchor(&direct_config, trusted_peer, &anchor)
            .unwrap();
        drop(second);
        assert!(anchor.is_file());
        let mut settings: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&second_config).unwrap()).unwrap();
        let peer: String = trusted_peer
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        settings["recovery_anchor"] = serde_json::json!({"file":"../peer-anchor.bin", "peer":peer});
        std::fs::write(&second_config, settings.to_string()).unwrap();
        assert!(matches!(
            Sender::open(&second_config, &second_state),
            Err(HostError::Recovery(RecoveryError::Behind(_)))
        ));
        assert_eq!(
            Sender::recover_from_anchor(&second_config, &second_state, &direct_config).unwrap(),
            1
        );
        let old_anchor = std::fs::read(&anchor).unwrap();
        let refresh = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
            .arg("refresh-recovery-anchor")
            .arg(&second_config)
            .arg(&second_state)
            .arg(&direct_config)
            .output()
            .unwrap();
        assert!(
            refresh.status.success(),
            "{}",
            String::from_utf8_lossy(&refresh.stderr)
        );
        assert!(String::from_utf8_lossy(&refresh.stdout).contains("Imported 2 event(s)"));
        assert_ne!(std::fs::read(&anchor).unwrap(), old_anchor);
        server.join().unwrap();
        let mut recovered = Sender::open(&second_config, &second_state).unwrap();
        assert_eq!(
            recovered
                .recovery_review_candidates(&recovered_source)
                .unwrap(),
            vec![vec!["next.tja".to_owned()], vec!["song.tja".to_owned()]]
        );
        let unsent = recovered_source.join("unsent/nested");
        std::fs::create_dir_all(&unsent).unwrap();
        std::fs::write(unsent.join("draft.tja"), b"local draft not sent").unwrap();
        let archive = root.path().join("source-archive");
        assert!(matches!(
            recovered.archive_recovered_source(&recovered_source,
                &recovered_source.join("bad-archive")),
            Err(HostError::Configuration)
        ));
        let report = recovered.archive_recovered_source(&recovered_source, &archive).unwrap();
        assert_eq!(report.missing, vec![vec!["next.tja".to_owned()]]);
        assert_eq!(report.files.len(), 2);
        let origin = report.recovery_origin.as_ref().unwrap();
        assert_eq!(origin.id.len(), 32);
        assert!(origin.frontier.is_empty());
        assert_eq!(std::fs::read(archive.join("source/song.tja")).unwrap(), b"anchor exchange");
        assert_eq!(std::fs::read(archive.join("source/unsent/nested/draft.tja")).unwrap(),
            b"local draft not sent");
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(archive.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["missing"], serde_json::json!([["next.tja"]]));
        assert!(recovered.archive_recovered_source(&recovered_source, &archive).is_err());
        let cli_archive = root.path().join("cli-source-archive");
        let cli = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
            .arg("archive-recovered-source")
            .arg(&second_config).arg(&second_state)
            .arg(&recovered_source).arg(&cli_archive)
            .output().unwrap();
        assert!(cli.status.success(), "{}", String::from_utf8_lossy(&cli.stderr));
        assert_eq!(std::fs::read(cli_archive.join("source/unsent/nested/draft.tja")).unwrap(),
            b"local draft not sent");
        let verify = || std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
            .arg("verify-recovered-source-archive").arg(&cli_archive)
            .output().unwrap();
        assert!(verify().status.success());
        let preview = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
            .arg("preview-recovered-source-archive")
            .arg(&second_config).arg(&second_state).arg(&cli_archive)
            .output().unwrap();
        assert!(preview.status.success(), "{}", String::from_utf8_lossy(&preview.stderr));
        let preview: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
        assert_eq!(preview["missing"], serde_json::json!([["next.tja"]]));
        assert_eq!(preview["files"].as_array().unwrap().len(), 2);
        assert!(preview["files"].as_array().unwrap().iter().any(|file|
            file["path"] == serde_json::json!(["song.tja"])
                && file["status"] == "deleted_path"));
        assert!(preview["files"].as_array().unwrap().iter().any(|file|
            file["path"] == serde_json::json!(["unsent", "nested", "draft.tja"])
                && file["status"] == "unmatched_path"));
        let [ffi_config, ffi_state, ffi_path] = [&second_config, &second_state, &cli_archive]
            .map(|path| path.to_str().unwrap().as_bytes());
        let mut ffi_preview = Vec::new();
        assert_eq!(unsafe { p2p_sync_core::p2p_sync_writer_preview_recovered_source_archive_v1(
            ffi_config.as_ptr(), ffi_config.len(), ffi_state.as_ptr(), ffi_state.len(),
            ffi_path.as_ptr(), ffi_path.len(), Some(capture_paths),
            &mut ffi_preview as *mut _ as *mut std::ffi::c_void,
        ) }, 0);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&ffi_preview).unwrap(), preview);
        std::fs::write(cli_archive.join("source/unlisted.tja"), b"unlisted").unwrap();
        assert!(!verify().status.success());
        ffi_preview.clear();
        assert_ne!(unsafe { p2p_sync_core::p2p_sync_writer_preview_recovered_source_archive_v1(
            ffi_config.as_ptr(), ffi_config.len(), ffi_state.as_ptr(), ffi_state.len(),
            ffi_path.as_ptr(), ffi_path.len(), Some(capture_paths),
            &mut ffi_preview as *mut _ as *mut std::ffi::c_void,
        ) }, 0);
        assert!(ffi_preview.is_empty());
        let invalid_preview = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
            .arg("preview-recovered-source-archive")
            .arg(&second_config).arg(&second_state).arg(&cli_archive)
            .output().unwrap();
        assert!(!invalid_preview.status.success());
        std::fs::remove_file(cli_archive.join("source/unlisted.tja")).unwrap();
        assert!(verify().status.success());
        std::fs::write(cli_archive.join("source/unsent/nested/draft.tja"), b"changed").unwrap();
        assert!(!verify().status.success());
        let manifest_path = archive.join("manifest.json");
        let original_manifest = std::fs::read(&manifest_path).unwrap();
        let mut bad_origin: serde_json::Value = serde_json::from_slice(&original_manifest).unwrap();
        bad_origin["recovery_origin"]["frontier"] = serde_json::json!([
            {"peer": "invalid", "sequence": 1}
        ]);
        std::fs::write(&manifest_path, bad_origin.to_string()).unwrap();
        assert!(p2p_sync_core::source_review::verify_archive(&archive).is_err());
        std::fs::write(&manifest_path, &original_manifest).unwrap();
        let mut omitted: serde_json::Value = serde_json::from_slice(&original_manifest).unwrap();
        omitted["files"].as_array_mut().unwrap().remove(0);
        std::fs::write(&manifest_path, omitted.to_string()).unwrap();
        assert!(p2p_sync_core::source_review::verify_archive(&archive).is_err());
        std::fs::write(&manifest_path, &original_manifest).unwrap();
        assert!(p2p_sync_core::source_review::verify_archive(&archive).is_ok());
        let mut forged: serde_json::Value =
            serde_json::from_slice(&original_manifest).unwrap();
        forged["files"][0]["path"] = serde_json::json!(["..", "outside"]);
        std::fs::write(&manifest_path, forged.to_string()).unwrap();
        assert!(p2p_sync_core::source_review::verify_archive(&archive).is_err());
        assert_eq!(std::fs::read(recovered_source.join("song.tja")).unwrap(), b"anchor exchange");
        std::fs::remove_dir_all(recovered_source.join("unsent")).unwrap();
        extern "C" fn capture_paths(context: *mut std::ffi::c_void, data: *const u8, len: usize) {
            let output = unsafe { &mut *(context as *mut Vec<u8>) };
            output.extend_from_slice(unsafe { std::slice::from_raw_parts(data, len) });
        }
        let [config, state, source] = [&second_config, &second_state, &recovered_source]
            .map(|path| path.to_str().unwrap().as_bytes());
        let ffi_archive = root.path().join("ffi-source-archive");
        let archive_path = ffi_archive.to_str().unwrap().as_bytes();
        let mut archive_json = Vec::new();
        assert_eq!(unsafe { p2p_sync_core::p2p_sync_writer_archive_recovered_source_v1(
            config.as_ptr(), config.len(), state.as_ptr(), state.len(),
            source.as_ptr(), source.len(), archive_path.as_ptr(), archive_path.len(),
            Some(capture_paths), &mut archive_json as *mut _ as *mut std::ffi::c_void,
        ) }, 0);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&archive_json).unwrap()["missing"],
            serde_json::json!([["next.tja"]]));
        let mut verified_json: Vec<u8> = Vec::new();
        assert_eq!(unsafe { p2p_sync_core::p2p_sync_verify_recovered_source_archive_v1(
            archive_path.as_ptr(), archive_path.len(), Some(capture_paths),
            &mut verified_json as *mut _ as *mut std::ffi::c_void,
        ) }, 0);
        assert_eq!(archive_json, verified_json);
        let mut paths = Vec::new();
        assert_eq!(unsafe { p2p_sync_core::p2p_sync_writer_recovery_candidates_v1(
            config.as_ptr(), config.len(), state.as_ptr(), state.len(),
            source.as_ptr(), source.len(), Some(capture_paths),
            &mut paths as *mut _ as *mut std::ffi::c_void,
        ) }, 0);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&paths).unwrap(),
            serde_json::json!([["next.tja"], ["song.tja"]]));
        assert_eq!(unsafe { p2p_sync_core::p2p_sync_writer_resume_after_recovery_v1(
            config.as_ptr(), config.len(), state.as_ptr(), state.len(),
            source.as_ptr(), source.len(),
        ) }, 9);
        assert!(matches!(
            recovered.refresh_tree(&recovered_source),
            Err(HostError::RecoveryReviewRequired)
        ));
        assert!(matches!(
            recovered.publish(&recovered_source.join("song.tja")),
            Err(HostError::RecoveryReviewRequired)
        ));
        assert!(matches!(
            recovered.revise("song.tja", Some(&recovered_source.join("song.tja"))),
            Err(HostError::RecoveryReviewRequired)
        ));
        assert!(matches!(
            recovered.relocate("song.tja", "restored.tja"),
            Err(HostError::RecoveryReviewRequired)
        ));
        assert!(matches!(
            recovered.resume_tree_refresh(&recovered_source),
            Err(HostError::RecoveryReviewRequired)
        ));
        std::fs::rename(
            recovered_source.join("song.tja"),
            root.path().join("saved-song.tja"),
        )
        .unwrap();
        assert_eq!(
            recovered.recovery_review_candidates(&recovered_source).unwrap(),
            vec![vec!["next.tja".to_owned()]]
        );
        assert!(matches!(
            recovered.resume_tree_refresh(&recovered_source),
            Err(HostError::RecoveryReviewRequired)
        ));
        std::fs::copy(&next_source, recovered_source.join("next.tja")).unwrap();
        assert_eq!(unsafe { p2p_sync_core::p2p_sync_writer_resume_after_recovery_v1(
            config.as_ptr(), config.len(), state.as_ptr(), state.len(),
            source.as_ptr(), source.len(),
        ) }, 0);
        recovered.refresh_tree(&recovered_source).unwrap();
        assert_eq!(
            std::fs::read(root.path().join("saved-song.tja")).unwrap(),
            b"anchor exchange"
        );
    });
}

#[test]
fn receiver_anchor_rejects_restored_old_database_before_touching_destination() {
    let root = tempfile::tempdir().unwrap();
    let setup = root.path().join("setup");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("setup")
        .arg(&setup)
        .args(["127.0.0.1:8785", "127.0.0.1:8785", "1", "1"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let sender_config = setup.join("sender/server.json");
    let receiver_config = setup.join("receiver/direct.json");
    let state = root.path().join("receiver-state");
    let destination = root.path().join("destination");
    std::fs::create_dir(&destination).unwrap();
    let source = root.path().join("song.tja");
    std::fs::write(&source, b"deleted after first pull").unwrap();
    let mut settings: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&sender_config).unwrap()).unwrap();
    settings["bind"] = "127.0.0.1:0".into();
    std::fs::write(&sender_config, settings.to_string()).unwrap();
    let mut sender = Sender::open(&sender_config, &root.path().join("sender-state")).unwrap();
    let trusted_peer = sender.publish(&source).unwrap().peer;
    let listener = sender.bind().unwrap();
    let mut receiver: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&receiver_config).unwrap()).unwrap();
    receiver["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&receiver_config, receiver.to_string()).unwrap();

    let pull_once = |sender: &mut Sender| {
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&receiver_config).unwrap()).unwrap();
        let connections = if config.get("recovery_anchor").is_some() { 3 } else { 1 };
        std::thread::scope(|threads| {
            let server = threads.spawn(|| {
                for _ in 0..connections {
                    let (socket, _) = listener.accept().unwrap();
                    sender.serve(socket).unwrap();
                }
            });
            let result = pull_from_config(&receiver_config, &state, &destination);
            server.join().unwrap();
            result.unwrap();
        });
    };
    pull_once(&mut sender);
    assert_eq!(
        std::fs::read(destination.join("song.tja")).unwrap(),
        b"deleted after first pull"
    );
    let share = receiver["share"].as_str().unwrap();
    let destination_id: String = p2p_sync_core::sha256(
        destination
            .canonicalize()
            .unwrap()
            .as_os_str()
            .as_encoded_bytes(),
    )
    .iter()
    .map(|byte| format!("{byte:02x}"))
    .collect();
    let database = state
        .join(share)
        .join("1")
        .join(&destination_id)
        .join("sync.db");
    let witness = state.join(share).join("witness/1").join(&destination_id);
    let old_database = root.path().join("old-receiver.db");
    let old_witness = root.path().join("old-receiver-witness");
    std::fs::copy(&database, &old_database).unwrap();
    std::fs::create_dir(&old_witness).unwrap();
    for entry in std::fs::read_dir(&witness).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), old_witness.join(entry.file_name())).unwrap();
    }

    sender.revise("song.tja", None).unwrap();
    pull_once(&mut sender);
    // Windows applies the deletion immediately. macOS has no conditional
    // existing-file adapter, so the prior file remains pending recovery.
    #[cfg(windows)]
    assert!(!destination.join("song.tja").exists());
    #[cfg(not(windows))]
    assert_eq!(
        std::fs::read(destination.join("song.tja")).unwrap(),
        b"deleted after first pull"
    );
    let anchor = setup.join("receiver-anchor.bin");
    sender.export_recovery_anchor(&anchor).unwrap();
    let peer: String = trusted_peer
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    receiver["recovery_anchor"] = serde_json::json!({"file":"../receiver-anchor.bin", "peer":peer});
    std::fs::write(&receiver_config, receiver.to_string()).unwrap();
    pull_once(&mut sender);

    let reader_key = p2p_sync_core::auth::PeerSigningKey::from_bytes(
        &std::fs::read(setup.join("receiver/event-key.bin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let reader_peer: String = reader_key
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    receiver["recovery_anchor"]["peer"] = reader_peer.into();
    std::fs::write(&receiver_config, receiver.to_string()).unwrap();
    assert!(matches!(
        pull_from_config(&receiver_config, &state, &destination),
        Err(HostError::Configuration)
    ));
    receiver["recovery_anchor"]["peer"] = peer.into();
    let internal_anchor = state.join("internal-anchor.bin");
    std::fs::copy(&anchor, &internal_anchor).unwrap();
    receiver["recovery_anchor"]["file"] = internal_anchor.to_string_lossy().into_owned().into();
    std::fs::write(&receiver_config, receiver.to_string()).unwrap();
    assert!(matches!(
        pull_from_config(&receiver_config, &state, &destination),
        Err(HostError::Configuration)
    ));
    let destination_anchor = destination.join("receiver-anchor.bin");
    std::fs::copy(&anchor, &destination_anchor).unwrap();
    receiver["recovery_anchor"]["file"] = destination_anchor.to_string_lossy().into_owned().into();
    std::fs::write(&receiver_config, receiver.to_string()).unwrap();
    assert!(matches!(
        pull_from_config(&receiver_config, &state, &destination),
        Err(HostError::Configuration)
    ));
    assert!(matches!(
        p2p_sync_core::host::recover_receiver_from_anchor(&receiver_config, &state, &destination),
        Err(HostError::Configuration)
    ));
    receiver["recovery_anchor"]["file"] = "../receiver-anchor.bin".into();
    std::fs::write(&receiver_config, receiver.to_string()).unwrap();

    std::fs::copy(&old_database, &database).unwrap();
    std::fs::remove_dir_all(&witness).unwrap();
    std::fs::rename(&old_witness, &witness).unwrap();
    let destination_before_rejection = std::fs::read(destination.join("song.tja")).ok();
    assert!(matches!(
        pull_from_config(&receiver_config, &state, &destination),
        Err(HostError::Recovery(RecoveryError::Behind(_)))
    ));
    let [config_bytes, state_bytes, destination_bytes] =
        [&receiver_config, &state, &destination].map(|path| path.to_str().unwrap().as_bytes());
    let mut report = p2p_sync_core::host::PullSummaryV3::default();
    assert_eq!(
        unsafe {
            p2p_sync_core::p2p_sync_pull_v6(
                config_bytes.as_ptr(),
                config_bytes.len(),
                state_bytes.as_ptr(),
                state_bytes.len(),
                destination_bytes.as_ptr(),
                destination_bytes.len(),
                &mut report,
                None,
                std::ptr::null_mut(),
                None,
            )
        },
        8
    );
    assert_eq!(
        std::fs::read(destination.join("song.tja")).ok(),
        destination_before_rejection
    );

    std::fs::write(destination.join("song.tja"), b"deleted after first pull").unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            let (socket, _) = listener.accept().unwrap();
            sender.serve(socket).unwrap();
        });
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
            .arg("recover-receiver-from-anchor")
            .arg(&receiver_config)
            .arg(&state)
            .arg(&destination)
            .output()
            .unwrap();
        server.join().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert!(String::from_utf8_lossy(&output.stdout).contains("Recovered 1 signed event(s)"));
    });
    assert_eq!(std::fs::read(destination.join("song.tja")).unwrap(), b"deleted after first pull");
    let [config_bytes, state_bytes, destination_bytes] =
        [&receiver_config, &state, &destination].map(|path| path.to_str().unwrap().as_bytes());
    let mut added = u64::MAX;
    assert_eq!(unsafe { p2p_sync_core::p2p_sync_recover_receiver_v1(
        config_bytes.as_ptr(), config_bytes.len(),
        state_bytes.as_ptr(), state_bytes.len(),
        destination_bytes.as_ptr(), destination_bytes.len(),
        &mut added, None, std::ptr::null_mut(),
    ) }, 0);
    assert_eq!(added, 0);
    extern "C" fn stop_now(_: *mut std::ffi::c_void) -> u8 { 1 }
    assert_eq!(unsafe { p2p_sync_core::p2p_sync_recover_receiver_v1(
        config_bytes.as_ptr(), config_bytes.len(),
        state_bytes.as_ptr(), state_bytes.len(),
        destination_bytes.as_ptr(), destination_bytes.len(),
        &mut added, Some(stop_now), std::ptr::null_mut(),
    ) }, 7);
    assert_eq!(added, 0);
    pull_once(&mut sender);
    #[cfg(windows)]
    assert!(!destination.join("song.tja").exists());
    #[cfg(not(windows))]
    assert_eq!(
        std::fs::read(destination.join("song.tja")).unwrap(),
        b"deleted after first pull"
    );
}

#[test]
fn sender_registers_first_anchor_only_after_catching_up() {
    let root = tempfile::tempdir().unwrap();
    let setup = root.path().join("setup");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("setup").arg(&setup)
        .args(["127.0.0.1:8786", "127.0.0.1:8786", "1", "2"])
        .output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let first_config = setup.join("sender/server.json");
    let second_config = setup.join("writer-2/server.json");
    let direct_config = setup.join("writer-2/direct.json");
    for config in [&first_config, &second_config] {
        let mut json: serde_json::Value = serde_json::from_slice(&std::fs::read(config).unwrap()).unwrap();
        json["bind"] = "127.0.0.1:0".into();
        std::fs::write(config, json.to_string()).unwrap();
    }
    let source = root.path().join("song.tja");
    std::fs::write(&source, b"signed history").unwrap();
    let mut first = Sender::open(&first_config, &root.path().join("first-state")).unwrap();
    let trusted = first.publish(&source).unwrap().peer;
    let listener = first.bind().unwrap();
    let mut direct: serde_json::Value = serde_json::from_slice(&std::fs::read(&direct_config).unwrap()).unwrap();
    direct["address"] = listener.local_addr().unwrap().to_string().into();
    direct.as_object_mut().unwrap().remove("fallback_peers");
    std::fs::write(&direct_config, direct.to_string()).unwrap();
    let second_state = root.path().join("second-state");
    let mut second = Sender::open(&second_config, &second_state).unwrap();
    let anchor = setup.join("registered-anchor.bin");
    assert!(matches!(second.register_recovery_anchor(
        &second_config, &direct_config, trusted, &second_state.join("bad-anchor.bin")),
        Err(HostError::Configuration)));
    let original = std::fs::read(&second_config).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            for _ in 0..3 {
                let (socket, _) = listener.accept().unwrap();
                first.serve(socket).unwrap();
            }
        });
        assert!(matches!(second.register_recovery_anchor(
            &second_config, &direct_config, trusted, &anchor),
            Err(HostError::Recovery(RecoveryError::Behind(_)))));
        assert_eq!(std::fs::read(&second_config).unwrap(), original);
        assert!(!anchor.exists());
        assert_eq!(second.catch_up(&direct_config).unwrap(), 1);
        second.register_recovery_anchor(&second_config, &direct_config, trusted, &anchor).unwrap();
        server.join().unwrap();
    });
    assert!(anchor.is_file());
    let updated: serde_json::Value = serde_json::from_slice(&std::fs::read(&second_config).unwrap()).unwrap();
    assert_eq!(updated["recovery_anchor"]["file"].as_str().unwrap(), anchor.canonicalize().unwrap().to_str().unwrap());
    assert!(Sender::open(&second_config, &second_state).is_ok());
    assert!(matches!(second.register_recovery_anchor(
        &second_config, &direct_config, trusted, &setup.join("another-anchor.bin")),
        Err(HostError::Configuration)));
    let later = root.path().join("writer-later.tja");
    std::fs::write(&later, b"new signed event").unwrap();
    first.publish(&later).unwrap();
    let old_anchor = std::fs::read(&anchor).unwrap();
    extern "C" fn keep_running(_: *mut std::ffi::c_void) -> u8 { 0 }
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            for _ in 0..2 {
                let (socket, _) = listener.accept().unwrap();
                first.serve(socket).unwrap();
            }
        });
        let [config, state, peers] = [&second_config, &second_state, &direct_config]
            .map(|path| path.to_str().unwrap().as_bytes());
        let mut added = 0;
        assert_eq!(unsafe { p2p_sync_core::p2p_sync_writer_catch_up_v2(
            config.as_ptr(), config.len(), state.as_ptr(), state.len(),
            peers.as_ptr(), peers.len(), &mut added,
            Some(keep_running), std::ptr::null_mut(),
        ) }, 0);
        assert_eq!(added, 1);
        server.join().unwrap();
    });
    assert_ne!(std::fs::read(&anchor).unwrap(), old_anchor);
    assert!(Sender::open(&second_config, &second_state).is_ok());
    let mut serving = Sender::open(&second_config, &second_state).unwrap();
    let future = root.path().join("writer-future.tja");
    std::fs::write(&future, b"not yet imported").unwrap();
    first.publish(&future).unwrap();
    let future_anchor = setup.join("future-anchor.bin");
    first.export_recovery_anchor(&future_anchor).unwrap();
    std::fs::copy(&future_anchor, &anchor).unwrap();
    let listener = serving.bind().unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (socket, _) = listener.accept().unwrap();
    assert!(matches!(serving.serve(socket),
        Err(HostError::Recovery(RecoveryError::Behind(_)))));
}

#[test]
fn receiver_registers_pinned_anchor_only_after_catching_up() {
    let root = tempfile::tempdir().unwrap();
    let setup = root.path().join("setup");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("setup").arg(&setup)
        .args(["127.0.0.1:8787", "127.0.0.1:8787", "1", "1"])
        .output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let sender_config = setup.join("sender/server.json");
    let receiver_config = setup.join("receiver/direct.json");
    let mut sender_json: serde_json::Value = serde_json::from_slice(&std::fs::read(&sender_config).unwrap()).unwrap();
    sender_json["bind"] = "127.0.0.1:0".into();
    std::fs::write(&sender_config, sender_json.to_string()).unwrap();
    let state = root.path().join("receiver-state");
    let destination = root.path().join("destination");
    std::fs::create_dir(&destination).unwrap();
    let source = root.path().join("song.tja");
    std::fs::write(&source, b"verified receiver content").unwrap();
    let mut sender = Sender::open(&sender_config, &root.path().join("sender-state")).unwrap();
    sender.publish(&source).unwrap();
    let listener = sender.bind().unwrap();
    let mut direct: serde_json::Value = serde_json::from_slice(&std::fs::read(&receiver_config).unwrap()).unwrap();
    direct["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&receiver_config, direct.to_string()).unwrap();
    let anchor = setup.join("receiver-registered-anchor.bin");
    assert!(matches!(p2p_sync_core::host::register_receiver_recovery_anchor(
        &receiver_config, &state, &destination, &destination.join("bad-anchor.bin")),
        Err(HostError::Configuration)));
    let original = std::fs::read(&receiver_config).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            for _ in 0..6 {
                let (socket, _) = listener.accept().unwrap();
                sender.serve(socket).unwrap();
            }
        });
        let register = || std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
            .arg("register-receiver-recovery-anchor")
            .arg(&receiver_config).arg(&state).arg(&destination).arg(&anchor)
            .output().unwrap();
        let rejected = register();
        assert!(!rejected.status.success());
        assert_eq!(std::fs::read(&receiver_config).unwrap(), original);
        assert!(!anchor.exists());
        pull_from_config(&receiver_config, &state, &destination).unwrap();
        assert_eq!(std::fs::read(destination.join("song.tja")).unwrap(), b"verified receiver content");
        let registered = register();
        assert!(registered.status.success(), "{}", String::from_utf8_lossy(&registered.stderr));
        assert_eq!(std::fs::read(destination.join("song.tja")).unwrap(), b"verified receiver content");
        pull_from_config(&receiver_config, &state, &destination).unwrap();
        server.join().unwrap();
    });
    assert!(anchor.is_file());
    let updated: serde_json::Value = serde_json::from_slice(&std::fs::read(&receiver_config).unwrap()).unwrap();
    assert_eq!(updated["recovery_anchor"]["file"].as_str().unwrap(), anchor.canonicalize().unwrap().to_str().unwrap());
    assert!(matches!(p2p_sync_core::host::register_receiver_recovery_anchor(
        &receiver_config, &state, &destination, &setup.join("another-anchor.bin")),
        Err(HostError::Configuration)));
    let later = root.path().join("later.tja");
    std::fs::write(&later, b"later receiver content").unwrap();
    sender.publish(&later).unwrap();
    let old_anchor = std::fs::read(&anchor).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            for _ in 0..5 {
                let (socket, _) = listener.accept().unwrap();
                sender.serve(socket).unwrap();
            }
        });
        let refresh = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
            .arg("refresh-receiver-recovery-anchor")
            .arg(&receiver_config).arg(&state).arg(&destination)
            .output().unwrap();
        assert!(refresh.status.success(), "{}", String::from_utf8_lossy(&refresh.stderr));
        assert!(String::from_utf8_lossy(&refresh.stdout).contains("Imported 1 event(s)"));
        assert!(!destination.join("later.tja").exists());
        assert_ne!(std::fs::read(&anchor).unwrap(), old_anchor);
        pull_from_config(&receiver_config, &state, &destination).unwrap();
        server.join().unwrap();
    });
    assert_eq!(std::fs::read(destination.join("later.tja")).unwrap(), b"later receiver content");
    let automatic = root.path().join("automatic.tja");
    std::fs::write(&automatic, b"automatic anchor update").unwrap();
    sender.publish(&automatic).unwrap();
    let old_anchor = std::fs::read(&anchor).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            for _ in 0..3 {
                let (socket, _) = listener.accept().unwrap();
                sender.serve(socket).unwrap();
            }
        });
        pull_from_config(&receiver_config, &state, &destination).unwrap();
        server.join().unwrap();
    });
    assert_ne!(std::fs::read(&anchor).unwrap(), old_anchor);
    assert_eq!(std::fs::read(destination.join("automatic.tja")).unwrap(), b"automatic anchor update");
    let pending = root.path().join("before-pending.tja");
    std::fs::write(&pending, b"preflight keeps destination unchanged").unwrap();
    sender.publish(&pending).unwrap();
    let old_anchor = std::fs::read(&anchor).unwrap();
    extern "C" fn keep_running(_: *mut std::ffi::c_void) -> u8 { 0 }
    let [config, storage, target] = [&receiver_config, &state, &destination]
        .map(|path| path.to_str().unwrap().as_bytes());
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            for _ in 0..2 {
                let (socket, _) = listener.accept().unwrap();
                sender.serve(socket).unwrap();
            }
        });
        assert_eq!(unsafe { p2p_sync_core::p2p_sync_receiver_anchor_preflight_v1(
            config.as_ptr(), config.len(), storage.as_ptr(), storage.len(),
            target.as_ptr(), target.len(), Some(keep_running), std::ptr::null_mut(),
        ) }, 0);
        server.join().unwrap();
    });
    assert_ne!(std::fs::read(&anchor).unwrap(), old_anchor);
    assert!(!destination.join("before-pending.tja").exists());
    let future = root.path().join("after-preflight.tja");
    std::fs::write(&future, b"newer trusted history").unwrap();
    sender.publish(&future).unwrap();
    let future_anchor = setup.join("receiver-future-anchor.bin");
    sender.export_recovery_anchor(&future_anchor).unwrap();
    std::fs::copy(&future_anchor, &anchor).unwrap();
    assert_eq!(unsafe { p2p_sync_core::p2p_sync_receiver_anchor_preflight_v1(
        config.as_ptr(), config.len(), storage.as_ptr(), storage.len(),
        target.as_ptr(), target.len(), Some(keep_running), std::ptr::null_mut(),
    ) }, 8);
    assert!(!destination.join("before-pending.tja").exists());
}

#[test]
fn receiver_rejects_a_peer_whose_own_signed_history_was_rolled_back() {
    let root = tempfile::tempdir().unwrap();
    let setup = root.path().join("setup");
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("setup")
        .arg(&setup)
        .args(["127.0.0.1:8782", "127.0.0.1:8782", "1", "2"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let first_config = setup.join("sender/server.json");
    let second_config = setup.join("writer-2/server.json");
    let direct_config = setup.join("writer-2/direct.json");
    for config in [&first_config, &second_config] {
        let mut json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(config).unwrap()).unwrap();
        json["bind"] = "127.0.0.1:0".into();
        std::fs::write(config, json.to_string()).unwrap();
    }
    let first_state = root.path().join("first-state");
    let second_state = root.path().join("second-state");
    let source = root.path().join("song.tja");
    std::fs::write(&source, b"original is still here").unwrap();
    let peer = Sender::open(&first_config, &first_state)
        .unwrap()
        .publish(&source)
        .unwrap()
        .peer;
    let settings: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&first_config).unwrap()).unwrap();
    let share = settings["share"].as_str().unwrap();
    let database = first_state.join(share).join("1/sync.db");
    let witness = first_state.join(share).join("witness/1/sender");
    let old_database = root.path().join("old.db");
    let old_witness = root.path().join("old-witness");
    std::fs::copy(&database, &old_database).unwrap();
    std::fs::create_dir(&old_witness).unwrap();
    for entry in std::fs::read_dir(&witness).unwrap() {
        let entry = entry.unwrap();
        if entry
            .path()
            .extension()
            .is_some_and(|extension| extension == "witness")
        {
            std::fs::copy(entry.path(), old_witness.join(entry.file_name())).unwrap();
        }
    }
    Sender::open(&first_config, &first_state)
        .unwrap()
        .revise("song.tja", None)
        .unwrap();
    let mut direct: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&direct_config).unwrap()).unwrap();
    direct["event_peer"] = peer
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
        .into();
    direct.as_object_mut().unwrap().remove("fallback_peers");

    let mut first = Sender::open(&first_config, &first_state).unwrap();
    let listener = first.bind().unwrap();
    direct["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&direct_config, direct.to_string()).unwrap();
    let mut second = Sender::open(&second_config, &second_state).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            let (socket, _) = listener.accept().unwrap();
            first.serve(socket).unwrap();
        });
        assert_eq!(second.catch_up(&direct_config).unwrap(), 2);
        server.join().unwrap();
    });
    drop(first);

    std::fs::copy(&old_database, &database).unwrap();
    std::fs::remove_dir_all(&witness).unwrap();
    std::fs::rename(&old_witness, &witness).unwrap();
    let mut rolled_back = Sender::open(&first_config, &first_state).unwrap();
    let listener = rolled_back.bind().unwrap();
    direct["address"] = listener.local_addr().unwrap().to_string().into();
    std::fs::write(&direct_config, direct.to_string()).unwrap();
    std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            let (socket, _) = listener.accept().unwrap();
            let _ = rolled_back.serve(socket);
        });
        assert!(matches!(
            second.catch_up(&direct_config),
            Err(HostError::Direct(DirectError::Recovery(
                RecoveryError::RemoteBehind(_)
            )))
        ));
        server.join().unwrap();
    });
    assert_eq!(std::fs::read(&source).unwrap(), b"original is still here");
}
