use p2p_sync_core::{host::Sender, provision::create_share};

#[test]
fn first_device_share_opens_without_precreated_peers_and_never_overwrites() {
    let root = tempfile::tempdir().unwrap();
    let output = root.path().join("private-share");
    let created = create_share(&output, "  My iPhone  ").unwrap();
    assert_eq!(created.display_name, "  My iPhone  ");
    assert_eq!(created.server_configuration,
        std::fs::canonicalize(output.join("server.json")).unwrap());
    assert!(output.join("authority-key.bin").is_file());
    assert!(output.join("ca-key.der").is_file());
    assert_eq!(created.share.len(), 32);
    assert_eq!(created.peer.len(), 64);
    assert_eq!(created.authority.len(), 64);
    let server: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&created.server_configuration).unwrap()).unwrap();
    assert_eq!(server["client_pins"].as_array().unwrap().len(), 0);
    assert_eq!(server["client_identities"].as_object().unwrap().len(), 0);
    let state = root.path().join("state");
    let mut sender = Sender::open(&created.server_configuration, &state).unwrap();
    assert!(sender.validate_source_root(&output).is_err());
    assert!(sender.publish(&output.join("authority-key.bin")).is_err());
    assert!(sender.publish_tree(&output).is_err());
    let safe_source = root.path().join("safe-source");
    std::fs::create_dir(&safe_source).unwrap();
    std::fs::write(safe_source.join("track.txt"), b"safe content").unwrap();
    assert_eq!(sender.publish_tree(&safe_source).unwrap().files, 1);
    let original_seed = std::fs::read(output.join("event-key.bin")).unwrap();
    assert!(create_share(&output, "other device").is_err());
    assert_eq!(std::fs::read(output.join("event-key.bin")).unwrap(), original_seed);
    assert!(create_share(&root.path().join("invalid"), "\n").is_err());
    assert!(!root.path().join("invalid").exists());
}

#[test]
fn ffi_creates_share_without_disclosing_private_key_bytes() {
    extern "C" fn copy(context: *mut std::ffi::c_void, data: *const u8, len: usize) {
        let output = unsafe { &mut *context.cast::<Vec<u8>>() };
        output.extend_from_slice(unsafe { std::slice::from_raw_parts(data, len) });
    }
    let root = tempfile::tempdir().unwrap();
    let folder = root.path().join("new-share");
    let folder_bytes = folder.to_str().unwrap().as_bytes();
    let name = "My Windows PC".as_bytes();
    let mut report = Vec::new();
    let code = unsafe { p2p_sync_core::p2p_sync_create_share_v1(
        folder_bytes.as_ptr(), folder_bytes.len(), name.as_ptr(), name.len(),
        Some(copy), (&mut report as *mut Vec<u8>).cast(),
    ) };
    assert_eq!(code, 0);
    let json: serde_json::Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(json["display_name"], "My Windows PC");
    assert!(folder.join("server.json").is_file());
    let private_key = std::fs::read(folder.join("event-key.bin")).unwrap();
    assert!(!report.windows(private_key.len()).any(|window| window == private_key));
    let mut repeated = Vec::new();
    let code = unsafe { p2p_sync_core::p2p_sync_create_share_v1(
        folder_bytes.as_ptr(), folder_bytes.len(), name.as_ptr(), name.len(),
        Some(copy), (&mut repeated as *mut Vec<u8>).cast(),
    ) };
    assert_ne!(code, 0);
    assert!(repeated.is_empty());
}
