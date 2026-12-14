//! The same admission entry points are available to the Windows and Swift UIs.
//! All paths and key text are borrowed UTF-8; no callback retains their buffers.

use std::{ffi::c_void, panic::{catch_unwind, AssertUnwindSafe}, path::{Path, PathBuf}};

use serde::Serialize;

use crate::{auth::Role, borrowed_text, join_transport, provision,
    CancellationCallback, OriginalsCallback, INVALID_ARGUMENT, OK};

fn report<T: Serialize>(value: T, callback: OriginalsCallback, context: *mut c_void) -> i32 {
    match serde_json::to_vec(&value) {
        Ok(json) => { callback(context, json.as_ptr(), json.len()); OK }
        Err(_) => 6,
    }
}

fn path<'a>(pointer: *const u8, length: usize) -> Option<&'a Path> {
    unsafe { borrowed_text(pointer, length, 32_768) }.map(Path::new)
}

fn input<'a>(pointer: *const u8, length: usize, max: usize) -> Option<&'a str> {
    unsafe { borrowed_text(pointer, length, max) }
}

/// Return the registered peer IDs, display names and cryptographic roles of
/// this device's current generation. Connection observations are separate.
/// # Safety
/// Input is borrowed UTF-8; callback must not unwind or retain JSON.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_peers_v1(
    configuration: *const u8, configuration_len: usize,
    callback: Option<OriginalsCallback>, context: *mut c_void,
) -> i32 {
    let (Some(configuration), Some(callback)) =
        (path(configuration, configuration_len), callback) else { return INVALID_ARGUMENT };
    match catch_unwind(AssertUnwindSafe(|| provision::list_peers(configuration))) {
        Ok(Ok(peers)) => report(peers, callback, context),
        Ok(Err(_)) => 4,
        Err(_) => 6,
    }
}

/// Save a name override shown only on this device. An empty name removes the
/// override. Neither the peer ID nor signed membership is modified.
/// # Safety
/// All inputs are borrowed UTF-8 for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_set_local_name_v1(
    configuration: *const u8, configuration_len: usize,
    peer: *const u8, peer_len: usize,
    name: *const u8, name_len: usize,
) -> i32 {
    let (Some(configuration), Some(peer), Some(name)) = (
        path(configuration, configuration_len), input(peer, peer_len, 64),
        if name_len == 0 { Some("") } else { input(name, name_len, 256) },
    ) else { return INVALID_ARGUMENT };
    match catch_unwind(AssertUnwindSafe(||
        provision::set_local_peer_name(configuration, peer, name))) {
        Ok(Ok(())) => OK,
        Ok(Err(_)) => 4,
        Err(_) => 6,
    }
}

#[cfg(test)]
mod local_name_tests {
    use super::*;

    #[test]
    fn ffi_can_clear_a_local_name_with_an_empty_buffer() {
        let root = tempfile::tempdir().unwrap();
        let share = provision::create_share(&root.path().join("share"), "Original").unwrap();
        let config = share.server_configuration.to_str().unwrap().as_bytes();
        let peer = share.peer.as_bytes();
        let renamed = b"Renamed";
        assert_eq!(unsafe { p2p_sync_join_set_local_name_v1(config.as_ptr(), config.len(),
            peer.as_ptr(), peer.len(), renamed.as_ptr(), renamed.len()) }, OK);
        assert_eq!(provision::list_peers(&share.server_configuration).unwrap().peers[0].label, "Renamed");
        assert_eq!(unsafe { p2p_sync_join_set_local_name_v1(config.as_ptr(), config.len(),
            peer.as_ptr(), peer.len(), std::ptr::null(), 0) }, OK);
        assert_eq!(provision::list_peers(&share.server_configuration).unwrap().peers[0].label, "Original");
    }
}

/// Issue a one-use admission key. `role` is 0 for reader or 1 for writer.
/// Result JSON includes the secret key and must only be shown to the user.
/// # Safety
/// All inputs are borrowed for this call; callback must not unwind or retain JSON.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_issue_v1(
    configuration: *const u8, configuration_len: usize, role: u8, ttl_seconds: u64,
    callback: Option<OriginalsCallback>, context: *mut c_void,
) -> i32 {
    let (Some(configuration), Some(callback)) = (path(configuration, configuration_len), callback)
        else { return INVALID_ARGUMENT };
    let role = match role { 0 => Role::Reader, 1 => Role::Writer, _ => return INVALID_ARGUMENT };
    match catch_unwind(AssertUnwindSafe(||
        provision::issue_invitation(configuration, role, ttl_seconds,
            provision::DEFAULT_SIGNAL_URL))) {
        Ok(Ok(issued)) => report(issued, callback, context),
        Ok(Err(_)) => 4,
        Err(_) => 6,
    }
}

/// Invalidate a join key only if no device has begun registration. Existing
/// and staged joins are rejected so their recovery state remains intact.
/// # Safety
/// Inputs are borrowed UTF-8 for this call.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_abandon_unprepared_v1(
    configuration: *const u8, configuration_len: usize,
    room: *const u8, room_len: usize,
) -> i32 {
    let (Some(configuration), Some(room)) =
        (path(configuration, configuration_len), input(room, room_len, 32))
        else { return INVALID_ARGUMENT };
    match catch_unwind(AssertUnwindSafe(||
        provision::abandon_unprepared_invitation(configuration, room))) {
        Ok(Ok(())) => OK,
        Ok(Err(_)) => 4,
        Err(_) => 6,
    }
}

/// Make a fresh, private join draft on this device from a pasted key.
/// # Safety
/// Inputs are borrowed UTF-8; callback must not unwind or retain JSON.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_begin_v1(
    key: *const u8, key_len: usize, display_name: *const u8, display_name_len: usize,
    output: *const u8, output_len: usize,
    callback: Option<OriginalsCallback>, context: *mut c_void,
) -> i32 {
    let (Some(key), Some(display_name), Some(output), Some(callback)) = (
        input(key, key_len, 8_192), input(display_name, display_name_len, 256),
        path(output, output_len), callback,
    ) else { return INVALID_ARGUMENT };
    match catch_unwind(AssertUnwindSafe(|| provision::begin_join(key, display_name, output))) {
        Ok(Ok(started)) => report(started, callback, context),
        Ok(Err(_)) => 4,
        Err(_) => 6,
    }
}

/// Deliver one join package over the existing STUN-only WebRTC route. A
/// verified durable receipt is recorded before success is reported.
/// # Safety
/// Inputs and callbacks remain valid for the blocking call; callbacks must not unwind.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_serve_v1(
    configuration: *const u8, configuration_len: usize,
    state: *const u8, state_len: usize, room: *const u8, room_len: usize,
    status: Option<OriginalsCallback>, cancellation: Option<CancellationCallback>,
    context: *mut c_void,
) -> i32 {
    let (Some(configuration), Some(state), Some(room), Some(status), Some(cancellation)) = (
        path(configuration, configuration_len), path(state, state_len),
        input(room, room_len, 64), status, cancellation,
    ) else { return INVALID_ARGUMENT };
    let context_address = context as usize;
    let cancelled = || cancellation(context_address as *mut c_void) != 0;
    let outcome = catch_unwind(AssertUnwindSafe(||
        join_transport::serve_join_via_rtc_once(configuration, state, room, &cancelled,
            &|message| status(context_address as *mut c_void, message.as_ptr(), message.len()))));
    if cancelled() { return 7; }
    match outcome { Ok(Ok(())) => OK, Ok(Err(_)) => 4, Err(_) => 6 }
}

/// Fetch a package into a new directory. The caller must subsequently accept
/// it and wait for the manager to activate before normal synchronization.
/// # Safety
/// Inputs and callbacks remain valid for the blocking call; callbacks must not unwind.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_fetch_v1(
    draft: *const u8, draft_len: usize, output: *const u8, output_len: usize,
    status: Option<OriginalsCallback>, cancellation: Option<CancellationCallback>,
    context: *mut c_void,
) -> i32 {
    let (Some(draft), Some(output), Some(status), Some(cancellation)) = (
        path(draft, draft_len), path(output, output_len), status, cancellation,
    ) else { return INVALID_ARGUMENT };
    let context_address = context as usize;
    let cancelled = || cancellation(context_address as *mut c_void) != 0;
    let outcome = catch_unwind(AssertUnwindSafe(||
        join_transport::fetch_join_via_rtc(draft, output, &cancelled,
            &|message| status(context_address as *mut c_void, message.as_ptr(), message.len()))));
    if cancelled() { return 7; }
    match outcome { Ok(Ok(_)) => OK, Ok(Err(_)) => 4, Err(_) => 6 }
}

/// Verify a received package and build this device's private share in a new
/// directory. Existing share data and the draft are left intact.
/// # Safety
/// Inputs are borrowed UTF-8; callback must not unwind or retain JSON.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_accept_v1(
    draft: *const u8, draft_len: usize, package: *const u8, package_len: usize,
    output: *const u8, output_len: usize,
    callback: Option<OriginalsCallback>, context: *mut c_void,
) -> i32 {
    let (Some(draft), Some(package), Some(output), Some(callback)) = (
        path(draft, draft_len), path(package, package_len),
        path(output, output_len), callback,
    ) else { return INVALID_ARGUMENT };
    match catch_unwind(AssertUnwindSafe(||
        provision::accept_join_package(draft, package, output))) {
        Ok(Ok(joined)) => report(joined, callback, context),
        Ok(Err(_)) => 4,
        Err(_) => 6,
    }
}

/// Activate a manager's prepared generation only when every required device
/// acknowledged the matching package. Returns the new private config path.
/// # Safety
/// Inputs are borrowed UTF-8; callback must not unwind or retain JSON.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_activate_v1(
    configuration: *const u8, configuration_len: usize,
    state: *const u8, state_len: usize, room: *const u8, room_len: usize,
    callback: Option<OriginalsCallback>, context: *mut c_void,
) -> i32 {
    let (Some(configuration), Some(state), Some(room), Some(callback)) = (
        path(configuration, configuration_len), path(state, state_len),
        input(room, room_len, 64), callback,
    ) else { return INVALID_ARGUMENT };
    match catch_unwind(AssertUnwindSafe(||
        provision::activate_ready_join_generation(configuration, state, room))) {
        Ok(Ok(next)) => report(PathBuf::from(next), callback, context),
        Ok(Err(_)) => 4,
        Err(_) => 6,
    }
}

/// Read which devices have durably acknowledged the staged generation.
/// # Safety
/// Inputs are borrowed UTF-8; callback must not unwind or retain JSON.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_readiness_v1(
    configuration: *const u8, configuration_len: usize,
    state: *const u8, state_len: usize, room: *const u8, room_len: usize,
    callback: Option<OriginalsCallback>, context: *mut c_void,
) -> i32 {
    let (Some(configuration), Some(state), Some(room), Some(callback)) = (
        path(configuration, configuration_len), path(state, state_len),
        input(room, room_len, 64), callback,
    ) else { return INVALID_ARGUMENT };
    match catch_unwind(AssertUnwindSafe(||
        provision::join_readiness(configuration, state, room))) {
        Ok(Ok(readiness)) => report(readiness, callback, context),
        Ok(Err(_)) => 4,
        Err(_) => 6,
    }
}

/// Deliver a staged generation to one registered existing device, recording
/// its verified receipt before returning success.
/// # Safety
/// Inputs/callback context remain valid and thread safe for the blocking call.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_serve_existing_v1(
    configuration: *const u8, configuration_len: usize,
    state: *const u8, state_len: usize, room: *const u8, room_len: usize,
    peer: *const u8, peer_len: usize,
    status: Option<OriginalsCallback>, cancellation: Option<CancellationCallback>,
    context: *mut c_void,
) -> i32 {
    let (Some(configuration), Some(state), Some(room), Some(peer), Some(status), Some(cancellation)) = (
        path(configuration, configuration_len), path(state, state_len),
        input(room, room_len, 64), input(peer, peer_len, 64), status, cancellation,
    ) else { return INVALID_ARGUMENT };
    let Ok(peer) = provision::parse_hex::<32>(peer) else { return INVALID_ARGUMENT };
    let context_address = context as usize;
    let cancelled = || cancellation(context_address as *mut c_void) != 0;
    let outcome = catch_unwind(AssertUnwindSafe(||
        join_transport::serve_existing_peer_via_rtc_once(configuration, state, room, peer,
            &cancelled, &|message| status(context_address as *mut c_void,
                message.as_ptr(), message.len()))));
    if cancelled() { return 7; }
    match outcome { Ok(Ok(())) => OK, Ok(Err(_)) => 4, Err(_) => 6 }
}

/// Report the remaining registered devices that must receive a signed removal.
/// # Safety
/// Inputs are borrowed UTF-8; callback must not unwind or retain JSON.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_revoke_readiness_v1(
    configuration: *const u8, configuration_len: usize,
    state: *const u8, state_len: usize, removed: *const u8, removed_len: usize,
    callback: Option<OriginalsCallback>, context: *mut c_void,
) -> i32 {
    let (Some(configuration), Some(state), Some(removed), Some(callback)) = (
        path(configuration, configuration_len), path(state, state_len),
        input(removed, removed_len, 64), callback,
    ) else { return INVALID_ARGUMENT };
    match catch_unwind(AssertUnwindSafe(||
        provision::revocation_readiness(configuration, state, removed))) {
        Ok(Ok(readiness)) => report(readiness, callback, context),
        Ok(Err(_)) => 4,
        Err(_) => 6,
    }
}

/// Deliver the removal to one retained peer and durably record its receipt.
/// # Safety
/// Inputs/callback context remain valid and thread safe for the blocking call.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_revoke_serve_existing_v1(
    configuration: *const u8, configuration_len: usize,
    state: *const u8, state_len: usize, removed: *const u8, removed_len: usize,
    peer: *const u8, peer_len: usize,
    status: Option<OriginalsCallback>, cancellation: Option<CancellationCallback>,
    context: *mut c_void,
) -> i32 {
    let (Some(configuration), Some(state), Some(removed), Some(peer), Some(status), Some(cancellation)) = (
        path(configuration, configuration_len), path(state, state_len),
        input(removed, removed_len, 64), input(peer, peer_len, 64), status, cancellation,
    ) else { return INVALID_ARGUMENT };
    let Ok(peer) = provision::parse_hex::<32>(peer) else { return INVALID_ARGUMENT };
    let context_address = context as usize;
    let cancelled = || cancellation(context_address as *mut c_void) != 0;
    let outcome = catch_unwind(AssertUnwindSafe(||
        join_transport::serve_revocation_to_existing_peer_via_rtc_once(configuration, state,
            removed, peer, &cancelled, &|message| status(context_address as *mut c_void,
                message.as_ptr(), message.len()))));
    if cancelled() { return 7; }
    match outcome { Ok(Ok(())) => OK, Ok(Err(_)) => 4, Err(_) => 6 }
}

/// Activate only after every retained remote peer acknowledged the removal.
/// # Safety
/// Inputs are borrowed UTF-8; callback must not unwind or retain JSON.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_revoke_activate_v1(
    configuration: *const u8, configuration_len: usize,
    state: *const u8, state_len: usize, removed: *const u8, removed_len: usize,
    callback: Option<OriginalsCallback>, context: *mut c_void,
) -> i32 {
    let (Some(configuration), Some(state), Some(removed), Some(callback)) = (
        path(configuration, configuration_len), path(state, state_len),
        input(removed, removed_len, 64), callback,
    ) else { return INVALID_ARGUMENT };
    match catch_unwind(AssertUnwindSafe(||
        provision::activate_ready_peer_revocation(configuration, state, removed))) {
        Ok(Ok(next)) => report(next, callback, context),
        Ok(Err(_)) => 4,
        Err(_) => 6,
    }
}

/// Stage a received generation for this existing device. No local switch yet.
/// # Safety
/// Inputs/callback context remain valid and thread safe for the blocking call.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_fetch_existing_v1(
    configuration: *const u8, configuration_len: usize,
    state: *const u8, state_len: usize, output: *const u8, output_len: usize,
    status: Option<OriginalsCallback>, cancellation: Option<CancellationCallback>,
    result: Option<OriginalsCallback>, context: *mut c_void,
) -> i32 {
    let (Some(configuration), Some(state), Some(output), Some(status), Some(cancellation), Some(result)) = (
        path(configuration, configuration_len), path(state, state_len),
        path(output, output_len), status, cancellation, result,
    ) else { return INVALID_ARGUMENT };
    let context_address = context as usize;
    let cancelled = || cancellation(context_address as *mut c_void) != 0;
    let outcome = catch_unwind(AssertUnwindSafe(||
        join_transport::fetch_existing_peer_via_rtc(configuration, state, output,
            &cancelled, &|message| status(context_address as *mut c_void,
                message.as_ptr(), message.len()))));
    if cancelled() { return 7; }
    match outcome {
        Ok(Ok(staged)) => report(staged, result, context),
        Ok(Err(_)) => 4,
        Err(_) => 6,
    }
}

/// Send an active-generation notice to one staged existing device and wait
/// until it has locally switched and acknowledged the transition.
/// # Safety
/// Inputs/callback context remain valid and thread safe for the blocking call.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_notify_existing_v1(
    configuration: *const u8, configuration_len: usize,
    state: *const u8, state_len: usize,
    peer: *const u8, peer_len: usize,
    status: Option<OriginalsCallback>, cancellation: Option<CancellationCallback>,
    context: *mut c_void,
) -> i32 {
    let (Some(configuration), Some(state), Some(peer), Some(status), Some(cancellation)) = (
        path(configuration, configuration_len), path(state, state_len),
        input(peer, peer_len, 64), status, cancellation,
    ) else { return INVALID_ARGUMENT };
    let Ok(peer) = provision::parse_hex::<32>(peer) else { return INVALID_ARGUMENT };
    let context_address = context as usize;
    let cancelled = || cancellation(context_address as *mut c_void) != 0;
    let outcome = catch_unwind(AssertUnwindSafe(||
        join_transport::serve_existing_peer_activation_via_rtc_once(configuration, state, peer,
            &cancelled, &|message| status(context_address as *mut c_void,
                message.as_ptr(), message.len()))));
    if cancelled() { return 7; }
    match outcome { Ok(Ok(())) => OK, Ok(Err(_)) => 4, Err(_) => 6 }
}

/// Apply the manager's active-generation notice only when it matches the
/// signed generation already staged on this existing device.
/// # Safety
/// Inputs/callback context remain valid and thread safe for the blocking call.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_apply_existing_v1(
    previous: *const u8, previous_len: usize,
    staged: *const u8, staged_len: usize,
    state: *const u8, state_len: usize,
    status: Option<OriginalsCallback>, cancellation: Option<CancellationCallback>,
    context: *mut c_void,
) -> i32 {
    let (Some(previous), Some(staged), Some(state), Some(status), Some(cancellation)) = (
        path(previous, previous_len), path(staged, staged_len),
        path(state, state_len), status, cancellation,
    ) else { return INVALID_ARGUMENT };
    let context_address = context as usize;
    let cancelled = || cancellation(context_address as *mut c_void) != 0;
    let outcome = catch_unwind(AssertUnwindSafe(||
        join_transport::apply_existing_peer_activation_via_rtc(previous, staged, state,
            &cancelled, &|message| status(context_address as *mut c_void,
                message.as_ptr(), message.len()))));
    if cancelled() { return 7; }
    match outcome { Ok(Ok(())) => OK, Ok(Err(_)) => 4, Err(_) => 6 }
}

/// Notify the newly admitted device only after the signed generation is active.
/// # Safety
/// Inputs/callback context remain valid and thread safe for the blocking call.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_serve_activation_v1(
    previous: *const u8, previous_len: usize,
    current: *const u8, current_len: usize,
    state: *const u8, state_len: usize,
    room: *const u8, room_len: usize,
    status: Option<OriginalsCallback>, cancellation: Option<CancellationCallback>,
    context: *mut c_void,
) -> i32 {
    let (Some(previous), Some(current), Some(state), Some(room), Some(status), Some(cancellation)) = (
        path(previous, previous_len), path(current, current_len),
        path(state, state_len), input(room, room_len, 64), status, cancellation,
    ) else { return INVALID_ARGUMENT };
    let context_address = context as usize;
    let cancelled = || cancellation(context_address as *mut c_void) != 0;
    let outcome = catch_unwind(AssertUnwindSafe(||
        join_transport::serve_new_peer_activation_via_rtc_once(previous, current, state, room,
            &cancelled, &|message| status(context_address as *mut c_void,
                message.as_ptr(), message.len()))));
    if cancelled() { return 7; }
    match outcome { Ok(Ok(())) => OK, Ok(Err(_)) => 4, Err(_) => 6 }
}

/// Confirm manager activation before exposing a newly joined share to the UI.
/// # Safety
/// Inputs/callback context remain valid and thread safe for the blocking call.
#[no_mangle]
pub unsafe extern "C" fn p2p_sync_join_confirm_activation_v1(
    draft: *const u8, draft_len: usize,
    joined: *const u8, joined_len: usize,
    state: *const u8, state_len: usize,
    status: Option<OriginalsCallback>, cancellation: Option<CancellationCallback>,
    context: *mut c_void,
) -> i32 {
    let (Some(draft), Some(joined), Some(state), Some(status), Some(cancellation)) = (
        path(draft, draft_len), path(joined, joined_len),
        path(state, state_len), status, cancellation,
    ) else { return INVALID_ARGUMENT };
    let context_address = context as usize;
    let cancelled = || cancellation(context_address as *mut c_void) != 0;
    let outcome = catch_unwind(AssertUnwindSafe(||
        join_transport::confirm_new_peer_activation_via_rtc(draft, joined, state,
            &cancelled, &|message| status(context_address as *mut c_void,
                message.as_ptr(), message.len()))));
    if cancelled() { return 7; }
    match outcome { Ok(Ok(())) => OK, Ok(Err(_)) => 4, Err(_) => 6 }
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn capture(context: *mut c_void, json: *const u8, length: usize) {
        let output = unsafe { &mut *(context as *mut Vec<u8>) };
        output.extend_from_slice(unsafe { std::slice::from_raw_parts(json, length) });
    }

    #[test]
    fn ffi_issues_a_role_scoped_key_and_makes_a_private_join_draft() {
        let root = tempfile::tempdir().unwrap();
        let manager = provision::create_share(&root.path().join("manager"), "Windows").unwrap();
        let config = manager.server_configuration.to_str().unwrap().as_bytes();
        let mut issued = Vec::new();
        let context = (&mut issued as *mut Vec<u8>).cast();
        assert_eq!(unsafe { p2p_sync_join_issue_v1(config.as_ptr(), config.len(),
            0, 600, Some(capture), context) }, OK);
        let invitation: serde_json::Value = serde_json::from_slice(&issued).unwrap();
        assert_eq!(invitation["role"], "Reader");
        let key = invitation["key"].as_str().unwrap().as_bytes();
        assert!(key.starts_with(b"P2PSYNC1-"));
        let draft = root.path().join("draft");
        let destination = draft.to_str().unwrap().as_bytes();
        let mut started = Vec::new();
        let context = (&mut started as *mut Vec<u8>).cast();
        assert_eq!(unsafe { p2p_sync_join_begin_v1(key.as_ptr(), key.len(),
            b"iPhone".as_ptr(), 6, destination.as_ptr(), destination.len(),
            Some(capture), context) }, OK);
        let joined: serde_json::Value = serde_json::from_slice(&started).unwrap();
        assert_eq!(joined["role"], "Reader");
        assert_eq!(joined["share"], manager.share);
        assert!(draft.join("event-key.bin").is_file());
        assert_eq!(unsafe { p2p_sync_join_begin_v1(key.as_ptr(), key.len(),
            b"iPhone".as_ptr(), 6, destination.as_ptr(), destination.len(),
            Some(capture), context) }, 4);
        assert_eq!(unsafe { p2p_sync_join_issue_v1(config.as_ptr(), config.len(),
            9, 600, Some(capture), context) }, INVALID_ARGUMENT);
        let room = invitation["room"].as_str().unwrap().as_bytes();
        assert_eq!(unsafe { p2p_sync_join_abandon_unprepared_v1(config.as_ptr(), config.len(),
            room.as_ptr(), room.len()) }, OK);
        assert!(provision::prepare_registration(&manager.server_configuration,
            &std::fs::read(draft.join("join-request.bin")).unwrap()).is_err());
    }
}
