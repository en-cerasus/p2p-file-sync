#ifndef P2P_SYNC_CORE_H
#define P2P_SYNC_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define P2P_SYNC_SHA256_SIZE 32
#define P2P_SYNC_OK 0
#define P2P_SYNC_INVALID_ARGUMENT 1
#define P2P_SYNC_CANCELLED 7
#define P2P_SYNC_ROLLBACK_DETECTED 8
#define P2P_SYNC_HISTORY_NOT_READY 11

uint32_t p2p_sync_abi_version(void);

/* Buffers are borrowed only for the call. A null input is valid for length 0. */
int32_t p2p_sync_sha256(const uint8_t *input, size_t input_len,
                       uint8_t *output, size_t output_len);

typedef struct {
    uint64_t events_added;
    uint64_t files_published;
    uint64_t files_present;
    uint64_t files_blocked;
} p2p_sync_pull_summary;

/* Blocking call. Output is written only on success. Return codes 2–6
   indicate configuration, local storage, TLS setup, sync, or internal error.
   Code 8 means a deletion witness is absent from the restored local DB. */
int32_t p2p_sync_pull(const uint8_t *config, size_t config_len,
                      const uint8_t *state, size_t state_len,
                      const uint8_t *destination, size_t destination_len,
                      p2p_sync_pull_summary *output);

typedef struct {
    uint64_t events_added;
    uint64_t files_published;
    uint64_t files_present;
    uint64_t files_blocked;
    uint64_t files_updated;
    uint64_t files_removed;
} p2p_sync_pull_summary_v2;

int32_t p2p_sync_pull_v2(const uint8_t *config, size_t config_len,
                         const uint8_t *state, size_t state_len,
                         const uint8_t *destination, size_t destination_len,
                         p2p_sync_pull_summary_v2 *output);

typedef struct {
    p2p_sync_pull_summary_v2 sync;
    uint64_t protected_files;
    uint64_t protected_bytes;
    uint64_t protected_missing;
} p2p_sync_pull_summary_v3;

int32_t p2p_sync_pull_v3(const uint8_t *config, size_t config_len,
                         const uint8_t *state, size_t state_len,
                         const uint8_t *destination, size_t destination_len,
                         p2p_sync_pull_summary_v3 *output);

/* On success the optional callback receives one UTF-8 JSON array on
   the calling thread. Copy the bytes before returning from the callback.
   Entries have hash (32 bytes), names (strings), bytes (integer or null),
   conflict (boolean) and waiting (objects with peer in hex and state
   "confirmation" or "events"). */
typedef void (*p2p_sync_originals_callback)(void *context, const uint8_t *json, size_t len);
/* Create a new, private, one-device share directory. Output must not exist.
   The required callback receives public identifiers and the server.json path
   as borrowed UTF-8 JSON. No invitation or second device is created yet. */
int32_t p2p_sync_create_share_v1(const uint8_t *output, size_t output_len,
                                 const uint8_t *display_name, size_t display_name_len,
                                 p2p_sync_originals_callback result, void *context);
int32_t p2p_sync_pull_v4(const uint8_t *config, size_t config_len,
                         const uint8_t *state, size_t state_len,
                         const uint8_t *destination, size_t destination_len,
                         p2p_sync_pull_summary_v3 *output,
                         p2p_sync_originals_callback originals, void *context);

/* The optional cancellation callback runs on the calling thread. Return a
   nonzero value to stop at the next I/O boundary. The output stays unchanged
   on cancellation. Both callbacks borrow the same context. */
typedef uint8_t (*p2p_sync_cancel_callback)(void *context);
int32_t p2p_sync_pull_v5(const uint8_t *config, size_t config_len,
                         const uint8_t *state, size_t state_len,
                         const uint8_t *destination, size_t destination_len,
                         p2p_sync_pull_summary_v3 *output,
                         p2p_sync_originals_callback originals, void *context,
                         p2p_sync_cancel_callback cancellation);

/* Same call contract as v5. The callback JSON is an object with originals,
   conflicts and history arrays, plus history_bytes and history_missing.
   History entries include nullable path
   (components), content (hash and length), and archived_at (Unix seconds).
   A conflict has object (hex ID) and versions. Each
   version has peer (hex ID), sequence, nullable name, kind (file, directory,
   deleted) and nullable bytes (missing local file contents when null). */
int32_t p2p_sync_pull_v6(const uint8_t *config, size_t config_len,
                         const uint8_t *state, size_t state_len,
                         const uint8_t *destination, size_t destination_len,
                         p2p_sync_pull_summary_v3 *output,
                         p2p_sync_originals_callback details, void *context,
                         p2p_sync_cancel_callback cancellation);

/* Per-file transfer progress. `present` includes verified chunks already
   cached from an interrupted transfer; each new file begins a new sequence.
   The callback runs on the calling thread and must not unwind. */
typedef void (*p2p_sync_transfer_progress_callback)(void *context,
                                                     uint64_t present, uint64_t total);
int32_t p2p_sync_pull_v7(const uint8_t *config, size_t config_len,
                         const uint8_t *state, size_t state_len,
                         const uint8_t *destination, size_t destination_len,
                         p2p_sync_pull_summary_v3 *output,
                         p2p_sync_originals_callback details, void *context,
                         p2p_sync_cancel_callback cancellation,
                         p2p_sync_transfer_progress_callback progress);

/* Restore a receiver's private event and blob cache to its configured signed
   recovery anchor. The destination directory is read to identify state, but
   its files are never created, updated, or removed by this call. */
int32_t p2p_sync_recover_receiver_v1(const uint8_t *config, size_t config_len,
                                      const uint8_t *state, size_t state_len,
                                      const uint8_t *destination, size_t destination_len,
                                      uint64_t *events_added,
                                      p2p_sync_cancel_callback cancellation, void *context);

/* Verify a pinned peer's compact baseline and compare destination files.
   Callback JSON contains local_frontier_peers, baseline_frontier_peers,
   local_later_events, differing_paths (arrays of path components), and
   local_prefix_verified. Active receiver data is not replaced. */
int32_t p2p_sync_preview_receiver_rejoin_v1(const uint8_t *config, size_t config_len,
                                             const uint8_t *state, size_t state_len,
                                             const uint8_t *destination, size_t destination_len,
                                             p2p_sync_originals_callback callback, void *context);

/* Create a new verified receiver backup before a compact-baseline switch.
   The caller coordinates destination reads and ensures output does not exist.
   The active database and destination files are not replaced. */
int32_t p2p_sync_archive_receiver_rejoin_v1(const uint8_t *config, size_t config_len,
                                             const uint8_t *state, size_t state_len,
                                             const uint8_t *destination, size_t destination_len,
                                             const uint8_t *output, size_t output_len);

/* Stage a verified compact receiver baseline outside the live state and
   destination. Reuses an authenticated staged DB and resumable file output.
   Callback JSON contains files and bytes. */
int32_t p2p_sync_stage_receiver_rejoin_v1(
    const uint8_t *config, size_t config_len,
    const uint8_t *state, size_t state_len,
    const uint8_t *destination, size_t destination_len,
    const uint8_t *archive, size_t archive_len,
    const uint8_t *staged_db, size_t staged_db_len,
    const uint8_t *staged_files, size_t staged_files_len,
    p2p_sync_originals_callback callback, void *context);

/* Build and verify inert replacement directories beside the active receiver
   destination and state. Active data is unchanged. Callback JSON contains
   prepared_destination and prepared_state. */
int32_t p2p_sync_prepare_receiver_rejoin_v1(
    const uint8_t *config, size_t config_len,
    const uint8_t *state, size_t state_len,
    const uint8_t *destination, size_t destination_len,
    const uint8_t *archive, size_t archive_len,
    const uint8_t *staged_db, size_t staged_db_len,
    const uint8_t *staged_files, size_t staged_files_len,
    p2p_sync_originals_callback callback, void *context);

/* Replace the receiver's active destination and state only after verifying
   staged data and a full old-state archive. Retains both old directories.
   A failed switch blocks normal sync until resume. Callback JSON contains
   old_destination and old_state. */
int32_t p2p_sync_activate_receiver_rejoin_v1(
    const uint8_t *config, size_t config_len,
    const uint8_t *state, size_t state_len,
    const uint8_t *destination, size_t destination_len,
    const uint8_t *archive, size_t archive_len,
    const uint8_t *staged_db, size_t staged_db_len,
    const uint8_t *staged_files, size_t staged_files_len,
    const uint8_t *prepared_destination, size_t prepared_destination_len,
    const uint8_t *prepared_state, size_t prepared_state_len,
    p2p_sync_originals_callback callback, void *context);

/* Resume exactly the saved receiver switch. Keep its marker on errors.
   Callback JSON contains old_destination and old_state. */
int32_t p2p_sync_resume_receiver_rejoin_v1(
    const uint8_t *config, size_t config_len,
    const uint8_t *state, size_t state_len,
    p2p_sync_originals_callback callback, void *context);

/* Check and advance a pinned receiver recovery anchor before iOS resumes
   pending file operations. Does not change destination files. */
int32_t p2p_sync_receiver_anchor_preflight_v1(const uint8_t *config, size_t config_len,
                                               const uint8_t *state, size_t state_len,
                                               const uint8_t *destination, size_t destination_len,
                                               p2p_sync_cancel_callback cancellation, void *context);

/* Check the receiver's physical destination and protected bodies before
   persisting its signed history proof. The caller serializes destination
   edits throughout this call. Returns 11 when reconciliation is incomplete. */
int32_t p2p_sync_receiver_acknowledge_history_v1(const uint8_t *config, size_t config_len,
                                                  const uint8_t *state, size_t state_len,
                                                  const uint8_t *destination, size_t destination_len);

/* iOS receiver: list staged changes to existing files as JSON. Each item has
   object, kind (update/delete/move), source components, and optional
   destination components. All paths are relative to the selected destination.
   Fetching is finished before these calls. The apply call must run inside an
   NSFileCoordinator accessor covering source and destination write URLs.
   outcome: 0 no pending, 1 applied, 2 already applied, 3 diverged,
   4 superseded. Reviewed JSON must match the current staged item. */
int32_t p2p_sync_ios_pending_v1(const uint8_t *config, size_t config_len,
                                 const uint8_t *state, size_t state_len,
                                 const uint8_t *destination, size_t destination_len,
                                 p2p_sync_originals_callback callback, void *context);
int32_t p2p_sync_ios_apply_v1(const uint8_t *config, size_t config_len,
                               const uint8_t *state, size_t state_len,
                               const uint8_t *destination, size_t destination_len,
                               const uint8_t *reviewed, size_t reviewed_len,
                               int32_t *outcome);
/* Recompute protected-original counts and details after local recovery.
   The sync counters in output are zero; callback JSON matches pull_v6. */
int32_t p2p_sync_ios_snapshot_v1(const uint8_t *config, size_t config_len,
                                  const uint8_t *state, size_t state_len,
                                  const uint8_t *destination, size_t destination_len,
                                  p2p_sync_pull_summary_v3 *output,
                                  p2p_sync_originals_callback details, void *context);

/* Writer-only archive operations. History callback receives a JSON array
   with archive, current_heads, path, bytes and archived_at. The restore
   call accepts archive and reviewed-current IDs as 64-hex-peer:sequence.
   It records a new signed revision only when the reviewed head is current. */
int32_t p2p_sync_writer_history(const uint8_t *config, size_t config_len,
                                const uint8_t *state, size_t state_len,
                                p2p_sync_originals_callback callback, void *context);
/* Read-only verification of an isolated old-generation archive. The current
   config must contain migration paths. Callback receives a JSON report. */
int32_t p2p_sync_verify_isolated_archive_v1(const uint8_t *config, size_t config_len,
                                             const uint8_t *archive, size_t archive_len,
                                             p2p_sync_originals_callback callback, void *context);
/* Writer-side protected common originals, deduplicated by content hash.
   Callback JSON has files, bytes, missing and originals. */
int32_t p2p_sync_writer_protected_originals(const uint8_t *config, size_t config_len,
                                            const uint8_t *state, size_t state_len,
                                            p2p_sync_originals_callback callback, void *context);
int32_t p2p_sync_writer_restore(const uint8_t *config, size_t config_len,
                                const uint8_t *state, size_t state_len,
                                const uint8_t *archive, size_t archive_len,
                                const uint8_t *reviewed, size_t reviewed_len);
/* Delete selected history entries. Selection is a nonempty JSON array of
   id, archive, replaced_by and archived_at from the listing. Protected
   originals, current versions, pending recovery and other archives retain
   their content. Stale selections reject the whole request. */
int32_t p2p_sync_writer_delete_history(const uint8_t *config, size_t config_len,
                                       const uint8_t *state, size_t state_len,
                                       const uint8_t *selection, size_t selection_len);

/* Conflict listing returns groups with versions (id, name, kind). Resolve
   accepts the chosen ID and a JSON array of every reviewed candidate ID.
   It records a signed resolution only if the complete candidate set remains
   current. Directory conflicts cannot currently be resolved. */
int32_t p2p_sync_writer_conflicts(const uint8_t *config, size_t config_len,
                                  const uint8_t *state, size_t state_len,
                                  p2p_sync_originals_callback callback, void *context);
int32_t p2p_sync_writer_resolve(const uint8_t *config, size_t config_len,
                                const uint8_t *state, size_t state_len,
                                const uint8_t *choice, size_t choice_len,
                                const uint8_t *reviewed, size_t reviewed_len);

/* Runs an authenticated writer listener until cancellation returns nonzero.
   The ready callback receives the bound address as borrowed UTF-8 bytes.
   Invalid peer sessions do not stop the listener. Returns 7 when stopped. */
int32_t p2p_sync_writer_serve(const uint8_t *config, size_t config_len,
                              const uint8_t *state, size_t state_len,
                              p2p_sync_originals_callback ready,
                              p2p_sync_cancel_callback cancellation, void *context);

/* Blocking WebRTC DataChannel to local TCP bridge. Run on a background thread
   beside a receiver pull or writer listener. The manual JSON config supplies
   signaling URL, room, loopback address, mode and optional short-lived TURN
   credentials. The status callback receives borrowed UTF-8: signaling,
   datachannel, ready, closed or failed. Returns 7 after requested cancellation. */
int32_t p2p_sync_rtc_bridge_run_v1(const uint8_t *config, size_t config_len,
                                   p2p_sync_originals_callback status,
                                   p2p_sync_cancel_callback cancellation, void *context);
/* Apply an additional user-selected TURN byte ceiling. A lower rtc.json
   ceiling remains effective. This does not configure TURN credentials. */
int32_t p2p_sync_rtc_bridge_run_v2(const uint8_t *config, size_t config_len,
                                   uint64_t user_relay_limit,
                                   p2p_sync_originals_callback status,
                                   p2p_sync_cancel_callback cancellation, void *context);

/* Publish new and changed regular files from a selected source folder.
   The source must not contain private keys or the state directory. Missing
   source files do not become deletions. Callback JSON has files,
   directories and skipped counts. */
int32_t p2p_sync_writer_refresh_tree(const uint8_t *config, size_t config_len,
                                     const uint8_t *state, size_t state_len,
                                     const uint8_t *source, size_t source_len,
                                     p2p_sync_originals_callback callback, void *context);

/* Review paths that differ from recovered history. Callback JSON is an array
   of arrays of relative path components, including missing expected paths. */
int32_t p2p_sync_writer_recovery_candidates_v1(const uint8_t *config, size_t config_len,
                                                const uint8_t *state, size_t state_len,
                                                const uint8_t *source, size_t source_len,
                                                p2p_sync_originals_callback callback, void *context);
/* Create a new archive of physical source differences after history recovery.
   The source and recovery gate remain unchanged. Callback JSON is the archive
   manifest. Output must be outside the source and state folders. */
int32_t p2p_sync_writer_archive_recovered_source_v1(const uint8_t *config, size_t config_len,
                                                    const uint8_t *state, size_t state_len,
                                                    const uint8_t *source, size_t source_len,
                                                    const uint8_t *output, size_t output_len,
                                                    p2p_sync_originals_callback callback, void *context);
/* Recheck archived files against their recorded sizes and SHA-256 values. */
int32_t p2p_sync_verify_recovered_source_archive_v1(const uint8_t *archive, size_t archive_len,
                                                    p2p_sync_originals_callback callback, void *context);
/* Reverify the archive and compare it with current signed heads. Callback JSON
   is {files:[{path,status,current_versions}],directories:[{path,status,current_versions}],
   missing:[[components]]}. Read-only. */
int32_t p2p_sync_writer_preview_recovered_source_archive_v1(const uint8_t *config, size_t config_len,
                                                            const uint8_t *state, size_t state_len,
                                                            const uint8_t *archive, size_t archive_len,
                                                            p2p_sync_originals_callback callback, void *context);
/* Reissue one archived file as a signed version. Remote edits and deletion
   remain unresolved; the source folder and archive are not modified. */
int32_t p2p_sync_writer_adopt_recovered_source_file_v1(const uint8_t *config, size_t config_len,
                                                      const uint8_t *state, size_t state_len,
                                                      const uint8_t *archive, size_t archive_len,
                                                      const uint8_t *shared_path, size_t shared_path_len);
/* Register one archived directory at the pre-recovery frontier. The source
   folder and archive are not modified. */
int32_t p2p_sync_writer_adopt_recovered_source_directory_v1(const uint8_t *config, size_t config_len,
                                                           const uint8_t *state, size_t state_len,
                                                           const uint8_t *archive, size_t archive_len,
                                                           const uint8_t *shared_path, size_t shared_path_len);
/* Clear the post-recovery publishing gate only when the selected source has
   no remaining differences. The source folder is never modified. */
int32_t p2p_sync_writer_resume_after_recovery_v1(const uint8_t *config, size_t config_len,
                                                  const uint8_t *state, size_t state_len,
                                                  const uint8_t *source, size_t source_len);

/* Review locally issued files absent from an accessible source parent. The callback JSON is
   an array of {path: [components], head: "<peer>:<sequence>"}. A missing
   source root or parent is not treated as proof of deletion. */
int32_t p2p_sync_writer_missing_files(const uint8_t *config, size_t config_len,
                                      const uint8_t *state, size_t state_len,
                                      const uint8_t *source, size_t source_len,
                                      p2p_sync_originals_callback callback, void *context);

/* Publish a tombstone only while the selected head is current and its source
   name remains absent. This leaves the local source tree untouched. */
int32_t p2p_sync_writer_delete_missing_file(const uint8_t *config, size_t config_len,
                                            const uint8_t *state, size_t state_len,
                                            const uint8_t *source, size_t source_len,
                                            const uint8_t *shared_path, size_t shared_path_len,
                                            const uint8_t *reviewed, size_t reviewed_len);

/* Preserve a reviewed file ID after the user selects its new physical file
   inside the source root. The old name must remain absent, the new file must
   match the cached prior contents, and the destination must be unoccupied in
   the shared index. The call never moves the physical source file. */
int32_t p2p_sync_writer_relocate_missing_file(const uint8_t *config, size_t config_len,
                                              const uint8_t *state, size_t state_len,
                                              const uint8_t *source, size_t source_len,
                                              const uint8_t *shared_path, size_t shared_path_len,
                                              const uint8_t *reviewed, size_t reviewed_len,
                                              const uint8_t *destination, size_t destination_len);

/* Fetch signed peer changes and verified contents into a writer's serving
   cache. Peer endpoints come from the selected direct.json. On success,
   events_added receives the number of newly imported events. */
int32_t p2p_sync_writer_catch_up(const uint8_t *config, size_t config_len,
                                const uint8_t *state, size_t state_len,
                                const uint8_t *peers, size_t peers_len,
                                uint64_t *events_added);
/* The cancellable form returns 7 when interrupted. Completed chunks and
   accepted events remain available for the next attempt. */
int32_t p2p_sync_writer_catch_up_v2(const uint8_t *config, size_t config_len,
                                   const uint8_t *state, size_t state_len,
                                   const uint8_t *peers, size_t peers_len,
                                   uint64_t *events_added,
                                   p2p_sync_cancel_callback cancellation, void *context);

/* Join flow shared by Windows and iOS. All paths and key strings are UTF-8.
   The issued key is secret and delivered only through the result callback.
   role: 0 = read-only, 1 = writer. A callback receives borrowed JSON.
   Serve/fetch are blocking and must run off the UI thread; the cancellation
   callback and status context must support concurrent access. Status returns
   7 when cancelled. The manager must stop serving, then activate only after
   every required peer's verified receipt has been recorded. */
int32_t p2p_sync_join_issue_v1(const uint8_t *config, size_t config_len,
                               uint8_t role, uint64_t ttl_seconds,
                               p2p_sync_originals_callback result, void *context);
/* Abandon only an invitation with no prepared registration. The old record
   remains as an audit entry; a prepared or staged join returns an error. */
int32_t p2p_sync_join_abandon_unprepared_v1(const uint8_t *config, size_t config_len,
                                             const uint8_t *room, size_t room_len);
int32_t p2p_sync_join_begin_v1(const uint8_t *key, size_t key_len,
                               const uint8_t *display_name, size_t display_name_len,
                               const uint8_t *output, size_t output_len,
                               p2p_sync_originals_callback result, void *context);
int32_t p2p_sync_join_serve_v1(const uint8_t *config, size_t config_len,
                               const uint8_t *state, size_t state_len,
                               const uint8_t *room, size_t room_len,
                               p2p_sync_originals_callback status,
                               p2p_sync_cancel_callback cancellation, void *context);
int32_t p2p_sync_join_fetch_v1(const uint8_t *draft, size_t draft_len,
                               const uint8_t *output, size_t output_len,
                               p2p_sync_originals_callback status,
                               p2p_sync_cancel_callback cancellation, void *context);
int32_t p2p_sync_join_accept_v1(const uint8_t *draft, size_t draft_len,
                                const uint8_t *package, size_t package_len,
                                const uint8_t *output, size_t output_len,
                                p2p_sync_originals_callback result, void *context);
int32_t p2p_sync_join_peers_v1(const uint8_t *config, size_t config_len,
                              p2p_sync_originals_callback result, void *context);
/* Change a peer's presentation name on this device only. Empty name clears
   the override. Signed membership and peer identity are unchanged. */
int32_t p2p_sync_join_set_local_name_v1(const uint8_t *config, size_t config_len,
                                         const uint8_t *peer, size_t peer_len,
                                         const uint8_t *name, size_t name_len);
int32_t p2p_sync_join_activate_v1(const uint8_t *config, size_t config_len,
                                  const uint8_t *state, size_t state_len,
                                  const uint8_t *room, size_t room_len,
                                  p2p_sync_originals_callback next_config, void *context);
/* Existing peers must stage before manager activation. The manager checks
   readiness, activates, then sends each retained peer an activation notice.
   A failed notice can be retried without replacing the old generation. */
int32_t p2p_sync_join_readiness_v1(const uint8_t *config, size_t config_len,
                                   const uint8_t *state, size_t state_len,
                                   const uint8_t *room, size_t room_len,
                                   p2p_sync_originals_callback result, void *context);
int32_t p2p_sync_join_serve_existing_v1(const uint8_t *config, size_t config_len,
                                         const uint8_t *state, size_t state_len,
                                         const uint8_t *room, size_t room_len,
                                         const uint8_t *peer, size_t peer_len,
                                         p2p_sync_originals_callback status,
                                         p2p_sync_cancel_callback cancellation, void *context);
/* Revocation is staged without switching the active generation. Every
   retained remote peer must acknowledge it before activation. */
int32_t p2p_sync_revoke_readiness_v1(const uint8_t *config, size_t config_len,
                                    const uint8_t *state, size_t state_len,
                                    const uint8_t *removed, size_t removed_len,
                                    p2p_sync_originals_callback result, void *context);
int32_t p2p_sync_revoke_serve_existing_v1(const uint8_t *config, size_t config_len,
                                          const uint8_t *state, size_t state_len,
                                          const uint8_t *removed, size_t removed_len,
                                          const uint8_t *peer, size_t peer_len,
                                          p2p_sync_originals_callback status,
                                          p2p_sync_cancel_callback cancellation, void *context);
int32_t p2p_sync_revoke_activate_v1(const uint8_t *config, size_t config_len,
                                   const uint8_t *state, size_t state_len,
                                   const uint8_t *removed, size_t removed_len,
                                   p2p_sync_originals_callback next_config, void *context);
int32_t p2p_sync_join_fetch_existing_v1(const uint8_t *config, size_t config_len,
                                         const uint8_t *state, size_t state_len,
                                         const uint8_t *output, size_t output_len,
                                         p2p_sync_originals_callback status,
                                         p2p_sync_cancel_callback cancellation,
                                         p2p_sync_originals_callback result, void *context);
int32_t p2p_sync_join_notify_existing_v1(const uint8_t *config, size_t config_len,
                                          const uint8_t *state, size_t state_len,
                                          const uint8_t *peer, size_t peer_len,
                                          p2p_sync_originals_callback status,
                                          p2p_sync_cancel_callback cancellation, void *context);
int32_t p2p_sync_join_apply_existing_v1(const uint8_t *previous, size_t previous_len,
                                         const uint8_t *staged, size_t staged_len,
                                         const uint8_t *state, size_t state_len,
                                         p2p_sync_originals_callback status,
                                         p2p_sync_cancel_callback cancellation, void *context);
int32_t p2p_sync_join_serve_activation_v1(const uint8_t *previous, size_t previous_len,
                                          const uint8_t *current, size_t current_len,
                                          const uint8_t *state, size_t state_len,
                                          const uint8_t *room, size_t room_len,
                                          p2p_sync_originals_callback status,
                                          p2p_sync_cancel_callback cancellation, void *context);
int32_t p2p_sync_join_confirm_activation_v1(const uint8_t *draft, size_t draft_len,
                                            const uint8_t *joined, size_t joined_len,
                                            const uint8_t *state, size_t state_len,
                                            p2p_sync_originals_callback status,
                                            p2p_sync_cancel_callback cancellation, void *context);

#ifdef __cplusplus
}
#endif

#endif
