use p2p_sync_core::{auth::Role, host::Sender, invite::Invitation,
    provision::{create_share, issue_invitation, DEFAULT_SIGNAL_URL}};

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
    let rtc: serde_json::Value = serde_json::from_slice(
        &std::fs::read(output.join("rtc.json")).unwrap()).unwrap();
    assert_eq!(rtc["signal_url"], DEFAULT_SIGNAL_URL);
    assert_eq!(rtc["mode"], "connect");
    assert!(rtc.get("turn_username").is_none());
    assert_eq!(rtc["room"].as_str().unwrap().len(), 32);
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

#[test]
fn issued_role_keys_are_signed_and_recorded_before_returning() {
    let root = tempfile::tempdir().unwrap();
    let output = root.path().join("private-share");
    let created = create_share(&output, "Windows").unwrap();
    let signal = DEFAULT_SIGNAL_URL;
    for role in [Role::Reader, Role::Writer] {
        let issued = issue_invitation(&created.server_configuration, role, 600, signal).unwrap();
        let (parsed, _) = Invitation::parse_key(&issued.key, issued.expires_at - 1).unwrap();
        assert_eq!(parsed.role, role);
        assert_eq!(hex(&parsed.manager_certificate_pin),
            hex(&p2p_sync_core::sha256(&std::fs::read(output.join("certificate.der")).unwrap())));
        assert_eq!(issued.role, role);
        assert_eq!(parsed.signaling_room(), issued.room);
        let record: serde_json::Value = serde_json::from_slice(&std::fs::read(
            output.join("invitations").join(format!("{}.json", issued.room))).unwrap()).unwrap();
        assert_eq!(record["expires_at"], issued.expires_at);
        assert_eq!(record["share"], created.share);
        assert!(!record.to_string().contains(&issued.key));
        assert!(!record.to_string().contains(&hex(&parsed.invite_id)));
    }
    assert!(issue_invitation(&created.server_configuration, Role::Writer, 0, signal).is_err());
    assert!(issue_invitation(&created.server_configuration, Role::Writer, 600,
        "ws://insecure.example/signal").is_err());
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
