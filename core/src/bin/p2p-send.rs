use std::{env, path::Path, process::ExitCode, thread, time::Duration};

use p2p_sync_core::{host::Sender, replica::EventId};

enum PollSource {
    Folder(std::path::PathBuf),
    Peer {
        config: std::path::PathBuf,
        local: Option<(std::path::PathBuf, std::path::PathBuf)>,
    },
}

#[path = "p2p_send/setup.rs"]
mod setup;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let mode = args.first().and_then(|arg| arg.to_str());
    if mode == Some("setup") && (4..=6).contains(&args.len()) {
        let address = |index: usize| {
            args[index]
                .to_str()
                .and_then(|value| value.parse().ok())
                .ok_or_else(|| "Specify an IP address and port.".to_owned())
        };
        let output = Path::new(&args[1]);
        let receivers = match args.get(4) {
            Some(value) => value
                .to_str()
                .and_then(|count| count.parse().ok())
                .ok_or_else(|| "Specify the number of receiver configurations.".to_owned())?,
            None => 1,
        };
        let writers = match args.get(5) {
            Some(value) => value
                .to_str()
                .and_then(|count| count.parse().ok())
                .ok_or_else(|| "Specify the number of writer configurations.".to_owned())?,
            None => 1,
        };
        setup::create(output, address(2)?, address(3)?, receivers, writers)?;
        println!("Test connection files created in {}", output.display());
        return Ok(());
    }
    if !matches!(
        mode,
        Some(
            "publish"
                | "publish-tree"
                | "refresh-tree"
                | "acknowledge-history"
                | "compaction-readiness"
                | "seal-compaction-plan"
                | "verify-compaction-plan"
                | "stage-verified-compaction"
                | "exchange-history-acks"
                | "update"
                | "delete"
                | "move"
                | "conflicts"
                | "resolve"
                | "history"
                | "restore"
                | "catch-up"
                | "import-confirmations"
                | "prepare-generation"
                | "verify-generation"
                | "serve"
                | "serve-tree"
                | "serve-peer"
                | "pull"
                | "recover-receiver-from-anchor"
                | "preview-receiver-rejoin"
                | "archive-receiver-rejoin"
                | "stage-receiver-rejoin-db"
                | "fetch-receiver-rejoin-files"
                | "verify-receiver-rejoin-ready"
                | "prepare-receiver-rejoin-destination"
                | "prepare-receiver-rejoin-state"
                | "verify-receiver-rejoin-switch-ready"
                | "activate-receiver-rejoin-switch"
                | "resume-receiver-rejoin-switch"
                | "register-receiver-recovery-anchor"
                | "refresh-receiver-recovery-anchor"
                | "rtc-bridge"
                | "export-recovery-anchor"
                | "fetch-recovery-anchor"
                | "register-recovery-anchor"
                | "recover-from-anchor"
                | "refresh-recovery-anchor"
                | "review-recovered-source"
                | "archive-recovered-source"
                | "verify-recovered-source-archive"
                | "preview-recovered-source-archive"
                | "adopt-recovered-source-file"
                | "adopt-recovered-source-directory"
                | "resume-tree-refresh"
                | "archive-isolated-generation"
                | "verify-isolated-archive"
                | "archive-rejoin-state"
                | "stage-rejoin-database"
                | "fetch-rejoin-files"
                | "verify-rejoin-ready"
                | "prepare-rejoin-source-swap"
                | "prepare-rejoin-state-swap"
                | "verify-rejoin-switch-ready"
                | "activate-rejoin-switch"
                | "resume-rejoin-switch"
                | "activate-staged-compaction"
                | "resume-staged-compaction"
        )
    ) || (mode == Some("publish") && args.len() < 4)
        || (matches!(mode, Some("publish-tree" | "refresh-tree" | "acknowledge-history" | "compaction-readiness" | "seal-compaction-plan" | "verify-compaction-plan")) && args.len() != 4)
        || (mode == Some("stage-verified-compaction") && args.len() != 5)
        || (mode == Some("exchange-history-acks") && args.len() != 4)
        || (matches!(mode, Some("update" | "move")) && args.len() != 5)
        || (mode == Some("delete") && args.len() != 4)
        || (mode == Some("serve-tree") && args.len() != 5)
        || (mode == Some("serve-peer") && !matches!(args.len(), 5 | 7))
        || (mode == Some("serve") && args.len() != 3)
        || (mode == Some("pull") && args.len() != 4)
        || (mode == Some("recover-receiver-from-anchor") && args.len() != 4)
        || (mode == Some("preview-receiver-rejoin") && args.len() != 4)
        || (mode == Some("archive-receiver-rejoin") && args.len() != 5)
        || (mode == Some("stage-receiver-rejoin-db") && args.len() != 6)
        || (mode == Some("fetch-receiver-rejoin-files") && args.len() != 6)
        || (mode == Some("verify-receiver-rejoin-ready") && args.len() != 7)
        || (mode == Some("prepare-receiver-rejoin-destination") && args.len() != 8)
        || (mode == Some("prepare-receiver-rejoin-state") && args.len() != 8)
        || (mode == Some("verify-receiver-rejoin-switch-ready") && args.len() != 9)
        || (mode == Some("activate-receiver-rejoin-switch") && args.len() != 9)
        || (mode == Some("resume-receiver-rejoin-switch") && args.len() != 3)
        || (mode == Some("register-receiver-recovery-anchor") && args.len() != 5)
        || (mode == Some("refresh-receiver-recovery-anchor") && args.len() != 4)
        || (mode == Some("rtc-bridge") && args.len() != 2)
        || (mode == Some("export-recovery-anchor") && args.len() != 4)
        || (mode == Some("fetch-recovery-anchor") && args.len() != 6)
        || (mode == Some("register-recovery-anchor") && args.len() != 6)
        || (mode == Some("recover-from-anchor") && args.len() != 4)
        || (mode == Some("refresh-recovery-anchor") && args.len() != 4)
        || (matches!(mode, Some("review-recovered-source" | "resume-tree-refresh")) && args.len() != 4)
        || (mode == Some("archive-recovered-source") && args.len() != 5)
        || (mode == Some("verify-recovered-source-archive") && args.len() != 2)
        || (mode == Some("preview-recovered-source-archive") && args.len() != 4)
        || (mode == Some("adopt-recovered-source-file") && args.len() != 5)
        || (mode == Some("adopt-recovered-source-directory") && args.len() != 5)
        || (mode == Some("archive-isolated-generation") && args.len() != 7)
        || (mode == Some("verify-isolated-archive") && args.len() != 6)
        || (mode == Some("archive-rejoin-state") && args.len() != 6)
        || (mode == Some("stage-rejoin-database") && args.len() != 6)
        || (mode == Some("fetch-rejoin-files") && args.len() != 7)
        || (mode == Some("verify-rejoin-ready") && args.len() != 7)
        || (mode == Some("prepare-rejoin-source-swap") && args.len() != 8)
        || (mode == Some("prepare-rejoin-state-swap") && args.len() != 8)
        || (mode == Some("verify-rejoin-switch-ready") && args.len() != 9)
        || (mode == Some("activate-rejoin-switch") && args.len() != 9)
        || (mode == Some("resume-rejoin-switch") && args.len() != 3)
        || (mode == Some("activate-staged-compaction") && args.len() != 5)
        || (mode == Some("resume-staged-compaction") && args.len() != 3)
        || (mode == Some("conflicts") && args.len() != 3)
        || (mode == Some("resolve") && args.len() < 5)
        || (mode == Some("history") && args.len() != 3)
        || (mode == Some("restore") && args.len() != 5)
        || (mode == Some("catch-up") && args.len() != 4)
        || (mode == Some("import-confirmations") && args.len() != 6)
        || (mode == Some("prepare-generation") && args.len() != 6)
        || (mode == Some("verify-generation") && args.len() != 5)
    {
        return Err(
            "Usage: p2p-send setup <new-dir> <bind-ip:port> <peer-ip:port> [receivers] [writers]\n       p2p-send publish <server.json> <state-dir> <file> [file ...]\n       p2p-send publish-tree <server.json> <state-dir> <folder>\n       p2p-send refresh-tree <server.json> <state-dir> <folder>\n       p2p-send review-recovered-source <server.json> <state-dir> <folder>\n       p2p-send archive-recovered-source <server.json> <state-dir> <folder> <new-output-dir>\n       p2p-send verify-recovered-source-archive <archive-dir>\n       p2p-send preview-recovered-source-archive <server.json> <state-dir> <archive-dir>\n       p2p-send adopt-recovered-source-file <server.json> <state-dir> <archive-dir> <shared/path>\n       p2p-send adopt-recovered-source-directory <server.json> <state-dir> <archive-dir> <shared/path>\n       p2p-send resume-tree-refresh <server.json> <state-dir> <folder>\n       p2p-send update <server.json> <state-dir> <shared/path> <source>\n       p2p-send delete <server.json> <state-dir> <shared/path>\n       p2p-send move <server.json> <state-dir> <old/path> <new/path>\n       p2p-send conflicts <server.json> <state-dir>\n       p2p-send history <server.json> <state-dir>\n       p2p-send restore <server.json> <state-dir> <archive-id> <reviewed-current-id>\n       p2p-send catch-up <server.json> <state-dir> <direct.json>\n       p2p-send pull <direct.json> <receiver-state-dir> <destination>\n       p2p-send recover-receiver-from-anchor <direct.json> <receiver-state-dir> <destination>\n       p2p-send register-receiver-recovery-anchor <direct.json> <receiver-state-dir> <destination> <new-output-file>\n       p2p-send refresh-receiver-recovery-anchor <direct.json> <receiver-state-dir> <destination>\n       p2p-send rtc-bridge <rtc.json>\n       p2p-send export-recovery-anchor <server.json> <state-dir> <new-output-file>\n       p2p-send fetch-recovery-anchor <server.json> <state-dir> <direct.json> <trusted-peer-id> <new-output-file>\n       p2p-send register-recovery-anchor <server.json> <state-dir> <direct.json> <trusted-peer-id> <new-output-file>\n       p2p-send recover-from-anchor <server.json> <state-dir> <direct.json>\n       p2p-send refresh-recovery-anchor <server.json> <state-dir> <direct.json>\n       p2p-send archive-isolated-generation <old-server.json> <old-state-dir> <next-server.json> <administrator-public-key> <bundle-dir> <new-output-dir>\n       p2p-send verify-isolated-archive <old-server.json> <next-server.json> <administrator-public-key> <bundle-dir> <archive-dir>\n       p2p-send import-confirmations <server.json> <server-state-dir> <direct.json> <receiver-state-dir> <destination>\n       p2p-send prepare-generation <server.json> <state-dir> <next-server.json> <administrator-seed-file> <new-dir>\n       p2p-send verify-generation <previous-server.json> <next-server.json> <administrator-public-key> <bundle-dir>\n       p2p-send resolve <server.json> <state-dir> <chosen-id> <other-id> [other-id ...]\n       p2p-send serve <server.json> <state-dir>\n       p2p-send serve-peer <server.json> <state-dir> <direct.json> <interval-seconds> [receiver-state-dir destination]\n       p2p-send serve-tree <server.json> <state-dir> <folder> <interval-seconds>"
                .replace(
                    "p2p-send refresh-tree <server.json> <state-dir> <folder>",
                    "p2p-send refresh-tree <server.json> <state-dir> <folder>\n       p2p-send acknowledge-history <server.json> <state-dir> <folder>\n       p2p-send compaction-readiness <server.json> <state-dir> <folder>\n       p2p-send seal-compaction-plan <server.json> <state-dir> <folder>\n       p2p-send verify-compaction-plan <server.json> <state-dir> <folder>\n       p2p-send stage-verified-compaction <server.json> <state-dir> <folder> <new-sibling-dir>\n       p2p-send activate-staged-compaction <server.json> <state-dir> <folder> <prepared-state-dir>\n       p2p-send resume-staged-compaction <server.json> <state-dir>",
                )
                .replace(
                    "p2p-send catch-up <server.json> <state-dir> <direct.json>",
                    "p2p-send catch-up <server.json> <state-dir> <direct.json>\n       p2p-send exchange-history-acks <server.json> <state-dir> <direct.json>\n       p2p-send preview-receiver-rejoin <direct.json> <state-dir> <folder>\n       p2p-send archive-rejoin-state <server.json> <state-dir> <direct.json> <folder> <new-output-dir>\n       p2p-send stage-rejoin-database <server.json> <state-dir> <folder> <archive-dir> <new-output-db>\n       p2p-send fetch-rejoin-files <server.json> <state-dir> <direct.json> <folder> <staged-db> <new-output-dir>\n       p2p-send verify-rejoin-ready <server.json> <state-dir> <folder> <archive-dir> <staged-db> <staged-files-dir>\n       p2p-send prepare-rejoin-source-swap <server.json> <state-dir> <folder> <archive-dir> <staged-db> <staged-files-dir> <new-sibling-dir>\n       p2p-send prepare-rejoin-state-swap <server.json> <state-dir> <folder> <archive-dir> <staged-db> <staged-files-dir> <new-sibling-dir>\n       p2p-send verify-rejoin-switch-ready <server.json> <state-dir> <folder> <archive-dir> <staged-db> <staged-files-dir> <prepared-source-dir> <prepared-state-dir>\n       p2p-send activate-rejoin-switch <server.json> <state-dir> <folder> <archive-dir> <staged-db> <staged-files-dir> <prepared-source-dir> <prepared-state-dir>\n       p2p-send resume-rejoin-switch <server.json> <state-dir>",
                )
                .replace(
                    "p2p-send preview-receiver-rejoin <direct.json> <state-dir> <folder>",
                    "p2p-send preview-receiver-rejoin <direct.json> <state-dir> <folder>\n       p2p-send archive-receiver-rejoin <direct.json> <state-dir> <folder> <new-output-dir>",
                )
                .replace(
                    "p2p-send archive-rejoin-state <server.json>",
                    "p2p-send stage-receiver-rejoin-db <direct.json> <state-dir> <folder> <archive-dir> <new-output-db>\n       p2p-send fetch-receiver-rejoin-files <direct.json> <state-dir> <folder> <staged-db> <new-output-dir>\n       p2p-send verify-receiver-rejoin-ready <direct.json> <state-dir> <folder> <archive-dir> <staged-db> <staged-files-dir>\n       p2p-send prepare-receiver-rejoin-destination <direct.json> <state-dir> <folder> <archive-dir> <staged-db> <staged-files-dir> <new-sibling-dir>\n       p2p-send prepare-receiver-rejoin-state <direct.json> <state-dir> <folder> <archive-dir> <staged-db> <staged-files-dir> <new-sibling-dir>\n       p2p-send verify-receiver-rejoin-switch-ready <direct.json> <state-dir> <folder> <archive-dir> <staged-db> <staged-files-dir> <prepared-destination-dir> <prepared-state-dir>\n       p2p-send activate-receiver-rejoin-switch <direct.json> <state-dir> <folder> <archive-dir> <staged-db> <staged-files-dir> <prepared-destination-dir> <prepared-state-dir>\n       p2p-send resume-receiver-rejoin-switch <direct.json> <state-dir>\n       p2p-send archive-rejoin-state <server.json>",
                ),
        );
    }

    if mode == Some("verify-generation") {
        let count = p2p_sync_core::host::verify_generation_bundle(
            Path::new(&args[1]),
            Path::new(&args[2]),
            Path::new(&args[3]),
            Path::new(&args[4]),
        )
        .map_err(|error| format!("Could not verify migration: {error:?}"))?;
        println!("Verified migration with {count} file blob(s).");
        return Ok(());
    }
    if mode == Some("archive-isolated-generation") {
        let report = p2p_sync_core::isolation::archive_isolated_generation(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]), Path::new(&args[6]),
        ).map_err(|error| format!("Could not archive old-generation edits: {error:?}"))?;
        println!("Archived {} isolated event(s), {} verified blob(s); {} blob(s) missing.",
            report.events.len(), report.copied_blobs, report.missing_blobs.len());
        return Ok(());
    }
    if mode == Some("verify-isolated-archive") {
        let report = p2p_sync_core::isolation::verify_isolated_archive(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]),
        ).map_err(|error| format!("Could not verify isolated archive: {error:?}"))?;
        println!("Verified {} isolated event(s), {} blob(s); {} blob(s) missing.",
            report.events.len(), report.copied_blobs, report.missing_blobs.len());
        return Ok(());
    }
    if mode == Some("verify-recovered-source-archive") {
        let report = p2p_sync_core::source_review::verify_archive(Path::new(&args[1]))
            .map_err(|error| format!("Could not verify recovered source archive: {error}"))?;
        println!("Verified {} archived file(s); {} path(s) were missing from the source.",
            report.files.len(), report.missing.len());
        return Ok(());
    }
    if mode == Some("pull") {
        let summary = p2p_sync_core::host::pull_from_config(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
        ).map_err(|error| format!("Could not pull files: {error:?}"))?;
        println!("Pulled {} event(s), published {} file(s).", summary.events_added, summary.files_published);
        return Ok(());
    }
    if mode == Some("recover-receiver-from-anchor") {
        let added = p2p_sync_core::host::recover_receiver_from_anchor(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
        ).map_err(|error| format!("Could not recover receiver: {error:?}"))?;
        println!("Recovered {added} signed event(s); destination was not changed.");
        return Ok(());
    }
    if mode == Some("preview-receiver-rejoin") {
        let report = p2p_sync_core::host::preview_receiver_rejoin(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
        ).map_err(|error| format!("Could not preview receiver rejoin: {error:?}"))?;
        println!("Verified compact baseline. Local frontier: {} peer(s), baseline frontier: {} peer(s).",
            report.local_frontier.len(), report.baseline_frontier.len());
        println!("Local later events: {}; differing destination paths: {}; prefix locally verified: {}.",
            report.local_events_after_baseline.len(), report.differing_paths.len(), report.local_prefix_verified);
        println!("Active receiver state and destination files were not replaced.");
        return Ok(());
    }
    if mode == Some("archive-receiver-rejoin") {
        let report = p2p_sync_core::host::archive_receiver_rejoin(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]), Path::new(&args[4]),
        ).map_err(|error| format!("Could not archive receiver rejoin state: {error:?}"))?;
        println!("Archived receiver database, {} completed body/bodies, {} witness file(s) and destination files.",
            report.blobs.len(), report.witnesses.len());
        println!("Active receiver state and destination files were not replaced.");
        return Ok(());
    }
    if mode == Some("stage-receiver-rejoin-db") {
        p2p_sync_core::host::stage_receiver_rejoin_database(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]),
        ).map_err(|error| format!("Could not stage receiver rejoin database: {error:?}"))?;
        println!("Staged verified receiver database. Active state and destination files were not replaced.");
        return Ok(());
    }
    if mode == Some("fetch-receiver-rejoin-files") {
        let report = p2p_sync_core::host::fetch_receiver_rejoin_files(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]),
        ).map_err(|error| format!("Could not fetch receiver rejoin files: {error:?}"))?;
        println!("Staged {} file result(s) and {} newer event(s). Active receiver files were not replaced.",
            report.files.len(), report.events_added);
        return Ok(());
    }
    if mode == Some("verify-receiver-rejoin-ready") {
        let (files, bytes) = p2p_sync_core::host::verify_receiver_rejoin_ready(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]), Path::new(&args[6]),
        ).map_err(|error| format!("Receiver rejoin inputs changed or are incomplete: {error:?}"))?;
        println!("Verified receiver backup and {files} staged body/bodies ({bytes} bytes). Active files were not replaced.");
        return Ok(());
    }
    if mode == Some("prepare-receiver-rejoin-destination") {
        let files = p2p_sync_core::host::prepare_receiver_rejoin_destination(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]), Path::new(&args[6]),
            Path::new(&args[7]),
        ).map_err(|error| format!("Could not prepare receiver destination: {error:?}"))?;
        println!("Prepared {files} verified file(s) beside the active receiver destination.");
        return Ok(());
    }
    if mode == Some("prepare-receiver-rejoin-state") {
        let files = p2p_sync_core::host::prepare_receiver_rejoin_state(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]), Path::new(&args[6]),
            Path::new(&args[7]),
        ).map_err(|error| format!("Could not prepare receiver state: {error:?}"))?;
        println!("Prepared receiver database and {files} verified cached body/bodies beside active state.");
        return Ok(());
    }
    if mode == Some("verify-receiver-rejoin-switch-ready") {
        let files = p2p_sync_core::host::verify_receiver_rejoin_switch_ready(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]), Path::new(&args[6]),
            Path::new(&args[7]), Path::new(&args[8]),
        ).map_err(|error| format!("Receiver replacement changed or is incomplete: {error:?}"))?;
        println!("Verified {files} file body/bodies and both prepared receiver directories.");
        return Ok(());
    }
    if mode == Some("activate-receiver-rejoin-switch") {
        let (old_destination, old_state) = p2p_sync_core::host::activate_receiver_rejoin_switch(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]), Path::new(&args[6]),
            Path::new(&args[7]), Path::new(&args[8]),
        ).map_err(|error| format!("Could not switch receiver; use resume-receiver-rejoin-switch after correcting the problem: {error:?}"))?;
        println!("Receiver switch complete. Old destination: {}. Old state: {}.",
            old_destination.display(), old_state.display());
        return Ok(());
    }
    if mode == Some("resume-receiver-rejoin-switch") {
        let (old_destination, old_state) = p2p_sync_core::host::resume_receiver_rejoin_switch(
            Path::new(&args[1]), Path::new(&args[2]),
        ).map_err(|error| format!("Could not resume receiver switch: {error:?}"))?;
        println!("Receiver switch complete. Old destination: {}. Old state: {}.",
            old_destination.display(), old_state.display());
        return Ok(());
    }
    if mode == Some("register-receiver-recovery-anchor") {
        p2p_sync_core::host::register_receiver_recovery_anchor(
            Path::new(&args[1]), Path::new(&args[2]),
            Path::new(&args[3]), Path::new(&args[4]),
        ).map_err(|error| format!("Could not register receiver anchor: {error:?}"))?;
        println!("Registered signed recovery anchor in the receiver configuration.");
        return Ok(());
    }
    if mode == Some("refresh-receiver-recovery-anchor") {
        let added = p2p_sync_core::host::refresh_receiver_recovery_anchor(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
        ).map_err(|error| format!("Could not refresh receiver anchor: {error:?}"))?;
        println!("Imported {added} event(s) into the receiver cache and refreshed its anchor; destination was not changed.");
        return Ok(());
    }
    if mode == Some("rtc-bridge") {
        p2p_sync_core::rtc::run(Path::new(&args[1]), &|| false, &|state| println!("RTC {state}"))
            .map_err(|error| format!("Could not run WebRTC bridge: {error}"))?;
        return Ok(());
    }
    if mode == Some("recover-from-anchor") {
        let added = Sender::recover_from_anchor(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
        ).map_err(|error| format!("Could not recover from anchor: {error:?}"))?;
        println!("Recovered {added} signed event(s) and verified the trusted anchor.");
        return Ok(());
    }
    if mode == Some("archive-rejoin-state") {
        let report = Sender::archive_rejoin_from_peer(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]),
        ).map_err(|error| format!("Could not archive old rejoin state: {error:?}"))?;
        println!("Archived old database, {} cached file(s), {} witness file(s), and source differences.",
            report.blobs.len(), report.witnesses.len());
        println!("No active database or shared file was replaced.");
        return Ok(());
    }
    if mode == Some("stage-rejoin-database") {
        Sender::stage_rejoin_database(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]),
        ).map_err(|error| format!("Could not stage rejoin database: {error:?}"))?;
        println!("Verified and staged a new database. Active state and shared files were not replaced.");
        return Ok(());
    }
    if mode == Some("fetch-rejoin-files") {
        let report = Sender::fetch_rejoin_files(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]), Path::new(&args[6]),
        ).map_err(|error| format!("Could not fetch rejoin files: {error:?}"))?;
        println!("Staged {} file result(s) and {} newer event(s). Active files were not replaced.",
            report.files.len(), report.events_added);
        return Ok(());
    }
    if mode == Some("verify-rejoin-ready") {
        let (files, bytes) = Sender::verify_rejoin_ready(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]), Path::new(&args[6]),
        ).map_err(|error| format!("Rejoin staging is not ready: {error:?}"))?;
        println!("Verified old archive and staged database, source, and {files} cached body/bodies ({bytes} bytes). No active state was replaced.");
        return Ok(());
    }
    if mode == Some("prepare-rejoin-source-swap") {
        let files = Sender::prepare_rejoin_source_swap(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]), Path::new(&args[6]),
            Path::new(&args[7]),
        ).map_err(|error| format!("Could not prepare rejoin source: {error:?}"))?;
        println!("Prepared {files} verified file(s) beside the active source. Active state and files were not replaced.");
        return Ok(());
    }
    if mode == Some("prepare-rejoin-state-swap") {
        let files = Sender::prepare_rejoin_state_swap(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]), Path::new(&args[6]),
            Path::new(&args[7]),
        ).map_err(|error| format!("Could not prepare rejoin state: {error:?}"))?;
        println!("Prepared verified database and {files} cached body/bodies beside the active state. Active state and files were not replaced.");
        return Ok(());
    }
    if mode == Some("verify-rejoin-switch-ready") {
        let files = Sender::verify_rejoin_switch_ready(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]), Path::new(&args[6]),
            Path::new(&args[7]), Path::new(&args[8]),
        ).map_err(|error| format!("Rejoin switch is not ready: {error:?}"))?;
        println!("Verified both replacement directories and {files} cached body/bodies. Active state and files were not replaced.");
        return Ok(());
    }
    if mode == Some("activate-rejoin-switch") {
        let (old_source, old_state) = Sender::activate_rejoin_switch(
            Path::new(&args[1]), Path::new(&args[2]), Path::new(&args[3]),
            Path::new(&args[4]), Path::new(&args[5]), Path::new(&args[6]),
            Path::new(&args[7]), Path::new(&args[8]),
        ).map_err(|error| format!("Could not activate rejoin switch: {error:?}"))?;
        println!("Activated rejoin. Old source: {}. Old state: {}.",
            old_source.display(), old_state.display());
        return Ok(());
    }
    if mode == Some("resume-rejoin-switch") {
        let (old_source, old_state) = Sender::resume_rejoin_switch(
            Path::new(&args[1]), Path::new(&args[2]),
        ).map_err(|error| format!("Could not resume rejoin switch: {error:?}"))?;
        println!("Completed rejoin switch. Old source: {}. Old state: {}.",
            old_source.display(), old_state.display());
        return Ok(());
    }
    if mode == Some("activate-staged-compaction") {
        let old_state = Sender::activate_staged_compaction(
            Path::new(&args[1]), Path::new(&args[2]),
            Path::new(&args[3]), Path::new(&args[4]),
        ).map_err(|error| format!("Could not activate staged compaction: {error:?}"))?;
        println!("Activated compact state. Old generation retained at {}.", old_state.display());
        return Ok(());
    }
    if mode == Some("resume-staged-compaction") {
        let old_state = Sender::resume_staged_compaction(
            Path::new(&args[1]), Path::new(&args[2]),
        ).map_err(|error| format!("Could not resume staged compaction: {error:?}"))?;
        println!("Completed compact state switch. Old generation retained at {}.", old_state.display());
        return Ok(());
    }
    let mut sender = Sender::open(Path::new(&args[1]), Path::new(&args[2]))
        .map_err(|error| format!("Could not open sender configuration: {error:?}"))?;
    if mode == Some("review-recovered-source") {
        let candidates = sender.recovery_review_candidates(Path::new(&args[3]))
            .map_err(|error| format!("Could not review source: {error:?}"))?;
        for path in &candidates {
            println!("{}", path.join("/"));
        }
        println!("{} source candidate(s) require review.", candidates.len());
        return Ok(());
    }
    if mode == Some("archive-recovered-source") {
        let report = sender.archive_recovered_source(Path::new(&args[3]), Path::new(&args[4]))
            .map_err(|error| format!("Could not archive recovered source: {error:?}"))?;
        println!("Archived {} file(s); {} path(s) are missing. Review gate remains active.",
            report.files.len(), report.missing.len());
        return Ok(());
    }
    if mode == Some("preview-recovered-source-archive") {
        let preview = sender.preview_recovered_source_archive(Path::new(&args[3]))
            .map_err(|error| format!("Could not preview recovered source archive: {error:?}"))?;
        println!("{}", serde_json::to_string_pretty(&preview)
            .map_err(|error| format!("Could not serialize preview: {error}"))?);
        return Ok(());
    }
    if mode == Some("adopt-recovered-source-file") {
        let path = args[4].to_str().ok_or("Shared path must be UTF-8.")?;
        let id = sender.adopt_recovered_source_file(Path::new(&args[3]), path)
            .map_err(|error| format!("Could not adopt recovered source file: {error:?}"))?;
        println!("Published archived file as a signed version: {}:{}.",
            id.peer.iter().map(|byte| format!("{byte:02x}")).collect::<String>(), id.sequence);
        return Ok(());
    }
    if mode == Some("adopt-recovered-source-directory") {
        let path = args[4].to_str().ok_or("Shared path must be UTF-8.")?;
        let id = sender.adopt_recovered_source_directory(Path::new(&args[3]), path)
            .map_err(|error| format!("Could not adopt recovered source directory: {error:?}"))?;
        println!("Published archived directory as a signed version: {}:{}.",
            id.peer.iter().map(|byte| format!("{byte:02x}")).collect::<String>(), id.sequence);
        return Ok(());
    }
    if mode == Some("resume-tree-refresh") {
        sender.resume_tree_refresh(Path::new(&args[3]))
            .map_err(|error| format!("Could not resume automatic source refresh: {error:?}"))?;
        println!("Automatic source refresh may resume for the reviewed folder.");
        return Ok(());
    }
    if mode == Some("export-recovery-anchor") {
        sender
            .export_recovery_anchor(Path::new(&args[3]))
            .map_err(|error| format!("Could not export recovery anchor: {error:?}"))?;
        println!("Exported signed recovery anchor.");
        return Ok(());
    }
    if mode == Some("fetch-recovery-anchor") {
        sender
            .fetch_recovery_anchor(
                Path::new(&args[3]),
                parse_peer_id(&args[4])?,
                Path::new(&args[5]),
            )
            .map_err(|error| format!("Could not fetch recovery anchor: {error:?}"))?;
        println!("Fetched signed recovery anchor.");
        return Ok(());
    }
    if mode == Some("register-recovery-anchor") {
        sender
            .register_recovery_anchor(
                Path::new(&args[1]), Path::new(&args[3]),
                parse_peer_id(&args[4])?, Path::new(&args[5]),
            )
            .map_err(|error| format!("Could not register recovery anchor: {error:?}"))?;
        println!("Registered signed recovery anchor in the sender configuration.");
        return Ok(());
    }
    if mode == Some("refresh-recovery-anchor") {
        let added = sender
            .refresh_recovery_anchor(Path::new(&args[1]), Path::new(&args[3]))
            .map_err(|error| format!("Could not refresh recovery anchor: {error:?}"))?;
        println!("Imported {added} event(s) and advanced the trusted recovery anchor.");
        return Ok(());
    }
    if mode == Some("history") {
        let history = sender
            .history()
            .map_err(|error| format!("Could not read history: {error:?}"))?;
        println!(
            "{}",
            serde_json::to_string_pretty(&history).map_err(|error| error.to_string())?
        );
        return Ok(());
    }
    if mode == Some("restore") {
        let event = sender
            .restore_archive(parse_event_id(&args[3])?, parse_event_id(&args[4])?)
            .map_err(|error| format!("Could not restore archive: {error:?}"))?;
        println!("Recorded restoration (event {})", event.sequence);
        return Ok(());
    }
    if mode == Some("prepare-generation") {
        let count = sender
            .prepare_generation(
                Path::new(&args[3]),
                Path::new(&args[4]),
                Path::new(&args[5]),
            )
            .map_err(|error| format!("Could not prepare migration: {error:?}"))?;
        println!("Prepared migration with {count} verified file blob(s).");
        return Ok(());
    }
    if mode == Some("catch-up") {
        let added = sender
            .catch_up_with_anchor(Path::new(&args[1]), Path::new(&args[3]))
            .map_err(|error| format!("Could not synchronize serving cache: {error:?}"))?;
        println!("Imported {added} event(s).");
        return Ok(());
    }
    if mode == Some("import-confirmations") {
        let count = sender
            .import_local_confirmations(
                Path::new(&args[3]),
                Path::new(&args[4]),
                Path::new(&args[5]),
            )
            .map_err(|error| format!("Could not import confirmations: {error:?}"))?;
        println!("Processed {count} signed confirmation(s).");
        return Ok(());
    }
    if mode == Some("conflicts") {
        let conflicts = sender
            .conflicts()
            .map_err(|error| format!("Could not list conflicts: {error:?}"))?;
        for heads in conflicts {
            println!("Conflict");
            for head in heads {
                let peer: String = head
                    .id
                    .peer
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                let description = head
                    .change
                    .entry()
                    .map_or("(deleted)", |entry| entry.name.as_str());
                println!("  {peer}:{}  {description}", head.id.sequence);
            }
        }
        return Ok(());
    }
    if mode == Some("resolve") {
        let choice = parse_event_id(&args[3])?;
        let reviewed = args[3..]
            .iter()
            .map(|value| parse_event_id(value))
            .collect::<Result<_, _>>()?;
        let event = sender
            .resolve_conflict(choice, reviewed)
            .map_err(|error| format!("Could not resolve conflict: {error:?}"))?;
        println!("Recorded resolution (event {})", event.sequence);
        return Ok(());
    }
    if matches!(mode, Some("update" | "delete" | "move")) {
        let shared = args[3].to_str().ok_or("Shared path must be UTF-8.")?;
        let event = if mode == Some("move") {
            let destination = args[4].to_str().ok_or("Destination must be UTF-8.")?;
            sender.relocate(shared, destination)
        } else {
            sender.revise(shared, args.get(4).map(Path::new))
        }
        .map_err(|error| format!("Could not record shared-file change: {error:?}"))?;
        println!("Recorded change for {shared} (event {})", event.sequence);
        return Ok(());
    }
    if mode == Some("acknowledge-history") {
        sender.acknowledge_history(Path::new(&args[3]))
            .map_err(|error| format!("Could not acknowledge history: {error:?}"))?;
        println!("Verified source and stored this writer's history acknowledgement.");
        return Ok(());
    }
    if mode == Some("compaction-readiness") {
        let ready = sender.compaction_readiness(Path::new(&args[3]))
            .map_err(|error| format!("History is not ready for compaction: {error:?}"))?;
        println!("Compaction preflight passed for {} event(s): {ready:?}", ready.event_count);
        println!("No event history was deleted or activated as a compact baseline.");
        return Ok(());
    }
    if mode == Some("seal-compaction-plan") {
        let plan = sender.seal_compaction_plan(Path::new(&args[3]))
            .map_err(|error| format!("Could not seal compaction plan: {error:?}"))?;
        println!("Saved compaction plan at journal position {}.", plan.journal_tip);
        println!("No event history was deleted or activated as a compact baseline.");
        return Ok(());
    }
    if mode == Some("verify-compaction-plan") {
        let plan = sender.verify_compaction_plan(Path::new(&args[3]))
            .map_err(|error| format!("Could not verify compaction plan: {error:?}"))?;
        println!("Verified saved compaction plan at journal position {}.", plan.journal_tip);
        println!("No event history was deleted or activated as a compact baseline.");
        return Ok(());
    }
    if mode == Some("stage-verified-compaction") {
        let plan = sender.stage_verified_compaction(
            Path::new(&args[3]), Path::new(&args[4]),
        ).map_err(|error| format!("Could not stage verified compaction: {error:?}"))?;
        println!("Prepared compact state at journal position {}. Active state and source were not changed.",
            plan.journal_tip);
        return Ok(());
    }
    if mode == Some("exchange-history-acks") {
        sender.exchange_history_acknowledgements(Path::new(&args[3]))
            .map_err(|error| format!("Could not exchange history acknowledgements: {error:?}"))?;
        println!("Exchanged available signed history acknowledgements.");
        return Ok(());
    }
    if matches!(mode, Some("publish-tree" | "refresh-tree")) {
        let root = Path::new(&args[3]);
        let summary = if mode == Some("refresh-tree") {
            sender.refresh_tree(root)
        } else {
            sender.publish_tree(root)
        }
        .map_err(|error| format!("Could not publish folder: {error:?}"))?;
        println!(
            "Registered {} file(s) and {} folder(s); skipped {} link or special entry(s).",
            summary.files, summary.directories, summary.skipped
        );
        return Ok(());
    }
    if mode == Some("publish") {
        for source in &args[3..] {
            let event = sender.publish(Path::new(source)).map_err(|error| {
                format!(
                    "Could not publish {}: {error:?}",
                    Path::new(source).display()
                )
            })?;
            println!(
                "Registered {} (event {})",
                Path::new(source).display(),
                event.sequence
            );
        }
        return Ok(());
    }

    let polling = if matches!(mode, Some("serve-tree" | "serve-peer")) {
        let seconds = args[4]
            .to_str()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|seconds| (1..=86_400).contains(seconds))
            .ok_or("Use an interval from 1 to 86400 seconds.")?;
        let source = if mode == Some("serve-tree") {
            let root = sender
                .validate_source_root(Path::new(&args[3]))
                .map_err(|error| format!("Invalid source directory: {error:?}"))?;
            sender
                .refresh_tree(&root)
                .map_err(|error| format!("Initial scan failed: {error:?}"))?;
            PollSource::Folder(root)
        } else {
            PollSource::Peer {
                config: Path::new(&args[3]).to_owned(),
                local: (args.len() == 7).then(|| {
                    (
                        Path::new(&args[5]).to_owned(),
                        Path::new(&args[6]).to_owned(),
                    )
                }),
            }
        };
        let worker = Sender::open(Path::new(&args[1]), Path::new(&args[2]))
            .map_err(|error| format!("Could not open scan worker: {error:?}"))?;
        Some((worker, source, Duration::from_secs(seconds)))
    } else {
        None
    };

    let listener = sender
        .bind()
        .map_err(|error| format!("Could not bind listener: {error:?}"))?;
    if let Some((mut worker, source, interval)) = polling {
        let writer_config = Path::new(&args[1]).to_owned();
        thread::Builder::new()
            .name("share-refresh".into())
            .spawn(move || {
                if matches!(source, PollSource::Folder(_)) {
                    thread::sleep(interval);
                }
                loop {
                    let result = match &source {
                        PollSource::Folder(root) => worker
                            .validate_source_root(root)
                            .and_then(|root| worker.refresh_tree(&root))
                            .map(|_| ()),
                        PollSource::Peer { config, local } => {
                            if let Err(error) = worker.catch_up_with_anchor(&writer_config, config) {
                                eprintln!("Peer catch-up failed: {error:?}");
                            }
                            local
                                .as_ref()
                                .map(|(state, destination)| {
                                    worker
                                        .import_local_confirmations(config, state, destination)
                                        .map(|_| ())
                                })
                                .unwrap_or(Ok(()))
                        }
                    };
                    if let Err(error) = result {
                        eprintln!("Share refresh failed: {error:?}");
                    }
                    thread::sleep(interval);
                }
            })
            .map_err(|error| error.to_string())?;
    }
    println!(
        "Serving on {}",
        listener.local_addr().map_err(|error| error.to_string())?
    );
    for socket in listener.incoming() {
        let socket = socket.map_err(|error| error.to_string())?;
        if let Err(error) = sender.serve(socket) {
            eprintln!("Session ended: {error:?}");
        }
    }
    Ok(())
}

fn parse_event_id(value: &std::ffi::OsStr) -> Result<EventId, String> {
    let error = || "Specify a candidate as <64-hex-peer-id>:<sequence>.".to_owned();
    let (peer, sequence) = value
        .to_str()
        .and_then(|text| text.split_once(':'))
        .ok_or_else(error)?;
    if peer.len() != 64 || !peer.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(error());
    }
    let mut decoded = [0; 32];
    for (index, byte) in decoded.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&peer[index * 2..index * 2 + 2], 16).map_err(|_| error())?;
    }
    let sequence = sequence
        .parse::<u64>()
        .ok()
        .filter(|&value| value != 0)
        .ok_or_else(error)?;
    Ok(EventId {
        peer: decoded,
        sequence,
    })
}

fn parse_peer_id(value: &std::ffi::OsStr) -> Result<[u8; 32], String> {
    let error = || "Specify a trusted peer as 64 hexadecimal characters.".to_owned();
    let peer = value.to_str().ok_or_else(error)?;
    if peer.len() != 64 || !peer.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(error());
    }
    let mut decoded = [0; 32];
    for (index, byte) in decoded.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&peer[index * 2..index * 2 + 2], 16).map_err(|_| error())?;
    }
    Ok(decoded)
}
