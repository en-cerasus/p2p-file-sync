use p2p_sync_core::{
    generation::GenerationCheckpoint,
    host::{HostError, Sender},
    publish::PublishError,
};

#[test]
fn migrated_tombstone_blocks_automatic_republication_of_a_stale_source_file() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path();
    let setup = root.join("setup");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_p2p-send"))
        .arg("setup").arg(&setup)
        .args(["127.0.0.1:8769", "127.0.0.1:8769", "1", "1"])
        .output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let original = setup.join("sender/server.json");
    let next = setup.join("sender/next.json");
    let state = root.join("state");
    let source = root.join("source");
    std::fs::create_dir(&source).unwrap();
    let chart = source.join("song.tja");
    std::fs::write(&chart, b"deleted from the share, still on disk").unwrap();
    let mut sender = Sender::open(&original, &state).unwrap();
    assert_eq!(sender.publish_tree(&source).unwrap().files, 1);
    sender.revise("song.tja", None).unwrap();

    let mut configuration: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&original).unwrap()).unwrap();
    configuration["generation"] = 2.into();
    std::fs::write(&next, configuration.to_string()).unwrap();
    let administrator = root.join("administrator-seed.bin");
    let administrator_public = root.join("administrator-public.bin");
    let admin_key = p2p_sync_core::auth::PeerSigningKey::from_bytes(&[63; 32]);
    std::fs::write(&administrator, admin_key.to_bytes()).unwrap();
    std::fs::write(&administrator_public, admin_key.verifying_key().as_bytes()).unwrap();
    let bundle = root.join("migration");
    sender.prepare_generation(&next, &administrator, &bundle).unwrap();
    let checkpoint: GenerationCheckpoint =
        postcard::from_bytes(&std::fs::read(bundle.join("checkpoint.bin")).unwrap()).unwrap();
    assert_eq!(checkpoint.events.len(), 2);
    assert_eq!(checkpoint.heads.len(), 1);
    let head = checkpoint.events.iter().find(|event| event.id == checkpoint.heads[0]).unwrap();
    assert!(head.change.entry().is_none());
    configuration["migration"] = serde_json::json!({
        "previous_server": original,
        "administrator_public_key": administrator_public,
        "bundle": bundle,
    });
    std::fs::write(&next, configuration.to_string()).unwrap();
    drop(sender);

    let mut upgraded = Sender::open(&next, &state).unwrap();
    assert!(matches!(upgraded.refresh_tree(&source),
        Err(HostError::Publish(PublishError::NameConflict))));
    assert_eq!(std::fs::read(&chart).unwrap(), b"deleted from the share, still on disk");
    assert!(matches!(Sender::open(&original, &state),
        Err(HostError::InactiveGeneration)));

    let third = setup.join("sender/third.json");
    let third_bundle = root.join("third-migration");
    configuration["generation"] = 3.into();
    configuration.as_object_mut().unwrap().remove("migration");
    std::fs::write(&third, configuration.to_string()).unwrap();
    upgraded.prepare_generation(&third, &administrator, &third_bundle).unwrap();
    let third_checkpoint: GenerationCheckpoint = postcard::from_bytes(
        &std::fs::read(third_bundle.join("checkpoint.bin")).unwrap()).unwrap();
    assert_eq!(third_checkpoint.events.len(), 2);
    assert_eq!(third_checkpoint.heads, checkpoint.heads);
    configuration["migration"] = serde_json::json!({
        "previous_server": next,
        "administrator_public_key": administrator_public,
        "bundle": third_bundle,
    });
    std::fs::write(&third, configuration.to_string()).unwrap();
    drop(upgraded);
    p2p_sync_core::host::activate_verified_generation(&next, &third, &state).unwrap();
    let mut third_sender = Sender::open(&third, &state).unwrap();
    assert!(matches!(third_sender.refresh_tree(&source),
        Err(HostError::Publish(PublishError::NameConflict))));
    assert_eq!(std::fs::read(&chart).unwrap(), b"deleted from the share, still on disk");
    assert!(matches!(Sender::open(&next, &state), Err(HostError::InactiveGeneration)));
}
