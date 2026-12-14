import Foundation
import SwiftUI
import UIKit

/// Joining uses the same Rust admission flow as Windows. All private keys,
/// drafts and received packages stay inside this app's Application Support.
@MainActor
struct JoinView: View {
    @Environment(\.scenePhase) private var phase
    @AppStorage("directInternalConfigPath") private var directConfigPath = ""
    @AppStorage("directConfigBookmark") private var directBookmark = Data()
    @AppStorage("writerInternalConfigPath") private var writerConfigPath = ""
    @AppStorage("writerConfigBookmark") private var writerBookmark = Data()
    @AppStorage("directAutomaticSync") private var automaticSync = false
    @AppStorage("previousDirectConfigPath") private var previousDirectConfigPath = ""
    @AppStorage("previousDirectConfigBookmark") private var previousDirectBookmark = Data()
    @AppStorage("previousWriterConfigPath") private var previousWriterConfigPath = ""
    @AppStorage("previousWriterConfigBookmark") private var previousWriterBookmark = Data()
    @AppStorage("previousDirectAutomaticSync") private var previousAutomaticSync = false
    @AppStorage("pendingJoinDraftPath") private var pendingDraftPath = ""
    @AppStorage("pendingJoinPackagePath") private var pendingPackagePath = ""
    @AppStorage("pendingJoinSharePath") private var pendingSharePath = ""
    @AppStorage("pendingJoinConfirmed") private var pendingJoinConfirmed = false
    @AppStorage("pendingExistingPreviousPath") private var pendingExistingPreviousPath = ""
    @AppStorage("pendingExistingStagedPath") private var pendingExistingStagedPath = ""
    @AppStorage("pendingExistingPackagePath") private var pendingExistingPackagePath = ""
    @AppStorage("pendingManagerConfigPath") private var pendingManagerConfigPath = ""
    @AppStorage("pendingManagerStatePath") private var pendingManagerStatePath = ""
    @AppStorage("pendingManagerRoom") private var pendingManagerRoom = ""
    @AppStorage("pendingManagerPeers") private var pendingManagerPeers = ""
    @AppStorage("pendingNewNoticePreviousPath") private var pendingNewNoticePreviousPath = ""
    @AppStorage("pendingNewNoticeConfigPath") private var pendingNewNoticeConfigPath = ""
    @AppStorage("pendingNewNoticeRoom") private var pendingNewNoticeRoom = ""
    @AppStorage("pendingExistingNoticePeers") private var pendingExistingNoticePeers = ""
    @AppStorage("pendingRevocationConfigPath") private var pendingRevocationConfigPath = ""
    @AppStorage("pendingRevocationStatePath") private var pendingRevocationStatePath = ""
    @AppStorage("pendingRevocationPeer") private var pendingRevocationPeer = ""
    @AppStorage("pendingRevocationPeers") private var pendingRevocationPeers = ""
    @State private var keyText = ""
    @State private var deviceName = "iPhone"
    @State private var issuedKey = ""
    @State private var issueWriterKey = false
    @State private var joining = false
    @State private var cancellation: SyncCore.Cancellation?
    @State private var status = ""
    @State private var route = ""
    @State private var registeredPeers: [SyncCore.PeerEntry] = []
    @State private var peerGeneration: UInt64 = 0
    @State private var peerStatus = ""
    @State private var selectedRemovalPeer = ""
    @State private var confirmRemoval = false
    @State private var selectedNamePeer = ""
    @State private var draftPeerName = ""
    @State private var editingPeerName = false

    private var peerConfigFolder: URL? {
        let path = !writerConfigPath.isEmpty ? writerConfigPath : directConfigPath
        return path.isEmpty ? nil : URL(fileURLWithPath: path, isDirectory: true)
    }

    private var managerFolder: URL? {
        guard !writerConfigPath.isEmpty else { return nil }
        let folder = URL(fileURLWithPath: writerConfigPath, isDirectory: true)
        return FileManager.default.fileExists(atPath: folder.appendingPathComponent("authority-key.bin").path)
            ? folder : nil
    }

    private var pendingJoinIsCurrent: Bool {
        !pendingSharePath.isEmpty && directConfigPath == pendingSharePath
    }

    private var pendingJoinNeedsAttention: Bool {
        !pendingDraftPath.isEmpty && (!pendingJoinConfirmed || pendingJoinIsCurrent)
    }

    private var joinedConfigFolder: URL? {
        guard !directConfigPath.isEmpty else { return nil }
        let folder = URL(fileURLWithPath: directConfigPath, isDirectory: true)
        let base = folder.deletingLastPathComponent().lastPathComponent == "generations"
            ? folder.deletingLastPathComponent().deletingLastPathComponent()
            : folder
        return FileManager.default.fileExists(atPath: base.appendingPathComponent("join-request.bin").path)
            ? folder : nil
    }

    var body: some View {
        Form {
            if managerFolder != nil {
                Section("端末を招待") {
                    Toggle("読み書き可能なキー", isOn: $issueWriterKey)
                    Button("参加キーを発行して受付") { Task { await issueManagerKey() } }
                        .disabled(joining || !pendingManagerRoom.isEmpty || !pendingNewNoticeRoom.isEmpty
                            || !pendingExistingNoticePeers.isEmpty || !pendingRevocationPeer.isEmpty)
                    if !issuedKey.isEmpty {
                        Text(issuedKey).textSelection(.enabled)
                        Button("キーをコピー") { UIPasteboard.general.string = issuedKey }
                        Text("キーを参加端末へ渡し、この画面を開いたまま待ちます。")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    if !pendingManagerRoom.isEmpty {
                        Button("参加受付を再開") { Task { await resumeManagerJoin() } }
                            .disabled(joining)
                        Button("未使用の参加キーを破棄") { Task { await abandonUnpreparedJoin() } }
                            .disabled(joining || !pendingManagerPeers.isEmpty)
                    }
                    if !pendingNewNoticeRoom.isEmpty || !pendingExistingNoticePeers.isEmpty {
                        Button("端末への切り替え通知を再開") { Task { await resumeManagerNotices() } }
                            .disabled(joining)
                    }
                    if !pendingRevocationPeer.isEmpty {
                        Button("登録解除を再開") { Task { await resumeRevocation() } }
                            .disabled(joining)
                    }
                }
            }
            Section("共有に参加") {
                SecureField("共有キーを貼り付け", text: $keyText)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("端末の表示名", text: $deviceName)
                Button("参加を開始") { Task { await join(resume: false) } }
                    .disabled(joining || keyText.isEmpty || deviceName.isEmpty || pendingJoinNeedsAttention)
                if pendingJoinNeedsAttention {
                    Button(pendingJoinConfirmed && pendingJoinIsCurrent ? "参加確認を再送" : "前回の参加を再開") {
                        Task { await join(resume: true) }
                    }
                        .disabled(joining)
                    Button("前回の試行を保留して新しく始める") {
                        pendingDraftPath = ""
                        pendingPackagePath = ""
                        pendingSharePath = ""
                        pendingJoinConfirmed = false
                        status = "前回の試行は私有領域に残しています。新しいキーを入力できます。"
                    }
                    .disabled(joining)
                }
                if joining {
                    ProgressView("参加処理中…")
                    Button("中断", role: .cancel) { cancellation?.cancel() }
                }
            }
            if !previousDirectConfigPath.isEmpty || !previousDirectBookmark.isEmpty ||
                !previousWriterConfigPath.isEmpty || !previousWriterBookmark.isEmpty {
                Section("共有の切り替え") {
                    Button("前の共有設定に切り替える") { switchToPreviousShare() }
                        .disabled(joining)
                    Text("接続設定だけを切り替えます。同期済みファイルは移動・削除しません。")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            if joinedConfigFolder != nil {
                Section("参加済み共有の更新") {
                    Button("現在の共有履歴を更新") { Task { await catchUpExisting() } }
                        .disabled(joining)
                    Button("共有の世代更新を受け取る") { Task { await updateExisting(resume: false) } }
                        .disabled(joining || !pendingExistingPreviousPath.isEmpty)
                    if !pendingExistingPreviousPath.isEmpty {
                        Button("前回の更新を再開") { Task { await updateExisting(resume: true) } }
                            .disabled(joining)
                    }
                    Text("まず管理端末が通常配信中に履歴を更新します。参加受付中に次の世代を準備し、切り替え通知を受けてからこの端末も切り替えます。")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            if peerConfigFolder != nil {
                Section("登録端末") {
                    Button("端末一覧を更新") { Task { await loadPeers() } }
                        .disabled(joining)
                    ForEach(registeredPeers) { peer in
                        VStack(alignment: .leading) {
                            Text(peer.label + (peer.local ? "（この端末）" : ""))
                            Text(peer.role == "Writer" ? "読み書き可能" : "読み取り専用")
                                .font(.caption).foregroundStyle(.secondary)
                            if !peer.local {
                                Text(peer.connected == true ? "通信中" :
                                     peer.connected == false ? "現在通信なし" : "接続状態は未確認")
                                    .font(.caption).foregroundStyle(.secondary)
                                if let last = peer.last_sync {
                                    Text("最終通信: \(last.succeeded ? "成功" : "失敗") " +
                                         Date(timeIntervalSince1970: TimeInterval(last.at_unix))
                                            .formatted(date: .abbreviated, time: .shortened))
                                        .font(.caption).foregroundStyle(.secondary)
                                } else {
                                    Text("最終通信: 未確認").font(.caption).foregroundStyle(.secondary)
                                }
                                if let last = peer.last_pull {
                                    Text("最終取得: \(last.succeeded ? "成功" : "失敗") " +
                                         Date(timeIntervalSince1970: TimeInterval(last.at_unix))
                                            .formatted(date: .abbreviated, time: .shortened))
                                        .font(.caption).foregroundStyle(.secondary)
                                } else {
                                    Text("最終取得: 未確認").font(.caption).foregroundStyle(.secondary)
                                }
                            }
                            Button("この端末での表示名を変更") {
                                selectedNamePeer = peer.peer
                                draftPeerName = peer.display_name
                                editingPeerName = true
                            }
                            .disabled(joining)
                            if managerFolder != nil && !peer.local {
                                Button("この端末を登録解除", role: .destructive) {
                                    selectedRemovalPeer = peer.peer
                                    confirmRemoval = true
                                }
                                .disabled(joining || !pendingManagerRoom.isEmpty ||
                                    !pendingExistingNoticePeers.isEmpty || !pendingNewNoticeRoom.isEmpty ||
                                    !pendingRevocationPeer.isEmpty)
                            }
                        }
                    }
                    if !peerStatus.isEmpty { Text(peerStatus).font(.caption).foregroundStyle(.secondary) }
                }
            }
            if !status.isEmpty {
                Section("結果") {
                    Text(status)
                    if !route.isEmpty { Text(route).foregroundStyle(.secondary) }
                }
            }
        }
        .navigationTitle("参加")
        .onChange(of: phase) { _, newPhase in
            if newPhase != .active { cancellation?.cancel() }
        }
        .confirmationDialog("端末の登録解除", isPresented: $confirmRemoval, titleVisibility: .visible) {
            Button("登録解除を開始", role: .destructive) {
                Task { await startRevocation(peer: selectedRemovalPeer) }
            }
        } message: {
            Text("残る端末が次世代を受け取るまで切り替えません。オフライン端末がある場合は後で再開できます。")
        }
        .alert("この端末での表示名", isPresented: $editingPeerName) {
            TextField("空欄で元の名前に戻す", text: $draftPeerName)
            Button("保存") { Task { await renamePeer() } }
            Button("キャンセル", role: .cancel) {}
        } message: {
            Text("この端末の表示だけ変わります。他端末の名前は変わりません。")
        }
    }

    private func renamePeer() async {
        guard let folder = peerConfigFolder, !selectedNamePeer.isEmpty else { return }
        let peer = selectedNamePeer
        let name = draftPeerName
        let configuration = folder.appendingPathComponent("server.json")
        do {
            try await Task.detached(priority: .utility) {
                try SyncCore.setLocalPeerName(configuration: configuration, peer: peer, name: name)
            }.value
            await loadPeers()
            peerStatus = "この端末での表示名を更新しました。"
        } catch {
            peerStatus = "表示名を保存できませんでした。1～64文字で入力してください。"
        }
    }

    private func join(resume: Bool) async {
        guard !joining else { return }
        if resume && pendingJoinConfirmed && !pendingJoinIsCurrent { return }
        joining = true
        status = "参加の準備をしています…"
        route = ""
        let stop = SyncCore.Cancellation()
        cancellation = stop
        defer { joining = false; cancellation = nil }
        do {
            let draft: URL
            let package: URL
            let share: URL
            if resume {
                guard !pendingDraftPath.isEmpty, !pendingPackagePath.isEmpty,
                      !pendingSharePath.isEmpty else { throw JoinError.missingDraft }
                draft = URL(fileURLWithPath: pendingDraftPath, isDirectory: true)
                package = URL(fileURLWithPath: pendingPackagePath, isDirectory: true)
                share = URL(fileURLWithPath: pendingSharePath, isDirectory: true)
            } else {
                let support = try FileManager.default.url(for: .applicationSupportDirectory,
                                                          in: .userDomainMask, appropriateFor: nil, create: true)
                let privateRoot = support.appendingPathComponent("P2PSync", isDirectory: true)
                let drafts = privateRoot.appendingPathComponent("JoinDrafts", isDirectory: true)
                let packages = privateRoot.appendingPathComponent("JoinPackages", isDirectory: true)
                let shares = privateRoot.appendingPathComponent("Shares", isDirectory: true)
                for folder in [drafts, packages, shares] {
                    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
                }
                let id = UUID().uuidString
                draft = drafts.appendingPathComponent(id, isDirectory: true)
                package = packages.appendingPathComponent(id, isDirectory: true)
                share = shares.appendingPathComponent(id, isDirectory: true)
                let key = keyText
                let name = deviceName
                _ = try await Task.detached(priority: .utility) {
                    try SyncCore.beginJoin(key: key, displayName: name, output: draft)
                }.value
                keyText = ""
                pendingDraftPath = draft.path
                pendingPackagePath = package.path
                pendingSharePath = share.path
                pendingJoinConfirmed = false
            }
            if stop.isCancelled() { throw JoinError.cancelled }
            if !FileManager.default.fileExists(atPath: package.appendingPathComponent("package.json").path) {
                status = "管理端末に接続しています…"
                try await Task.detached(priority: .utility) {
                    try SyncCore.fetchJoin(draft: draft, output: package, cancellation: stop) { message in
                        Task { @MainActor in route = rtcStatusText(message) }
                    }
                }.value
            }
            if stop.isCancelled() { throw JoinError.cancelled }
            status = "受信した参加データを検証しています…"
            let joined = try await Task.detached(priority: .utility) {
                try SyncCore.acceptJoin(draft: draft, package: package, output: share)
            }.value
            let support = try FileManager.default.url(for: .applicationSupportDirectory,
                                                      in: .userDomainMask, appropriateFor: nil, create: true)
            let state = support.appendingPathComponent("P2PSync", isDirectory: true)
            status = "管理端末の有効化を確認しています…"
            try await Task.detached(priority: .utility) {
                try SyncCore.confirmJoinActivation(draft: draft,
                    joined: URL(fileURLWithPath: joined.server_configuration), state: state,
                    cancellation: stop) { message in
                    Task { @MainActor in route = rtcStatusText(message) }
                }
            }.value
            try Data().write(to: share.appendingPathComponent("share-folders-isolated-v1"), options: .atomic)
            // Keep the previous selection so joining another share never
            // strands an existing manually selected or app-private config.
            if !directConfigPath.isEmpty || !directBookmark.isEmpty ||
                !writerConfigPath.isEmpty || !writerBookmark.isEmpty {
                previousDirectConfigPath = directConfigPath
                previousDirectBookmark = directBookmark
                previousWriterConfigPath = writerConfigPath
                previousWriterBookmark = writerBookmark
                previousAutomaticSync = automaticSync
            }
            automaticSync = false
            directBookmark = Data()
            directConfigPath = share.path
            writerBookmark = Data()
            writerConfigPath = joined.role == "Writer" ? share.path : ""
            pendingJoinConfirmed = true
            status = "管理端末の有効化を確認しました（\(joined.role == "Writer" ? "読み書き可能" : "読み取り専用")）。自動同期はオフです。受信先は受信画面で確認できます。"
        } catch {
            status = stop.isCancelled() ? "参加を中断しました。前回の参加を再開できます。" :
                "参加できませんでした。キーの期限、管理端末の受付、通信状態を確認してください。前回の参加は再開できます。"
        }
    }

    private enum JoinError: Error { case missingDraft, cancelled }

    private func switchToPreviousShare() {
        guard !joining, !previousDirectConfigPath.isEmpty || !previousDirectBookmark.isEmpty ||
                !previousWriterConfigPath.isEmpty || !previousWriterBookmark.isEmpty else { return }
        let currentDirectPath = directConfigPath
        let currentDirectBookmark = directBookmark
        let currentWriterPath = writerConfigPath
        let currentWriterBookmark = writerBookmark
        let currentAutomaticSync = automaticSync
        automaticSync = false
        directBookmark = previousDirectBookmark
        directConfigPath = previousDirectConfigPath
        writerBookmark = previousWriterBookmark
        writerConfigPath = previousWriterConfigPath
        previousDirectConfigPath = currentDirectPath
        previousDirectBookmark = currentDirectBookmark
        previousWriterConfigPath = currentWriterPath
        previousWriterBookmark = currentWriterBookmark
        automaticSync = previousAutomaticSync
        previousAutomaticSync = currentAutomaticSync
        status = "共有設定を切り替えました。受信・配信画面で接続先を確認してください。"
    }

    private func managerStateFolder() throws -> URL {
        let support = try FileManager.default.url(for: .applicationSupportDirectory,
                                                  in: .userDomainMask, appropriateFor: nil, create: true)
        let state = support.appendingPathComponent("P2PSync/WriterState", isDirectory: true)
        try FileManager.default.createDirectory(at: state, withIntermediateDirectories: true)
        return state
    }

    private func issueManagerKey() async {
        guard !joining, let folder = managerFolder, pendingManagerRoom.isEmpty,
              pendingNewNoticeRoom.isEmpty, pendingExistingNoticePeers.isEmpty else { return }
        joining = true
        let stop = SyncCore.Cancellation()
        cancellation = stop
        defer { joining = false; cancellation = nil }
        do {
            let config = folder.appendingPathComponent("server.json")
            let state = try managerStateFolder()
            let writer = issueWriterKey
            let issued = try await Task.detached(priority: .utility) {
                try SyncCore.issueJoinKey(configuration: config, writer: writer)
            }.value
            pendingManagerConfigPath = config.path
            pendingManagerStatePath = state.path
            pendingManagerRoom = issued.room
            pendingManagerPeers = ""
            issuedKey = issued.key
            status = "参加キーを発行しました。参加端末の接続を待っています…"
            try await continueManagerJoin(config: config, state: state, room: issued.room, stop: stop)
        } catch {
            status = stop.isCancelled() ? "受付を中断しました。後で再開できます。" :
                "参加受付を完了できませんでした。配信を停止し、参加端末と接続状態を確認して再開してください。"
        }
    }

    private func resumeManagerJoin() async {
        guard !joining, !pendingManagerConfigPath.isEmpty,
              !pendingManagerStatePath.isEmpty, !pendingManagerRoom.isEmpty else { return }
        joining = true
        let stop = SyncCore.Cancellation()
        cancellation = stop
        defer { joining = false; cancellation = nil }
        do {
            try await continueManagerJoin(
                config: URL(fileURLWithPath: pendingManagerConfigPath),
                state: URL(fileURLWithPath: pendingManagerStatePath, isDirectory: true),
                room: pendingManagerRoom, stop: stop)
        } catch {
            status = stop.isCancelled() ? "受付を中断しました。後で再開できます。" :
                "参加受付を再開できませんでした。配信を停止し、各端末の準備状態を確認してください。"
        }
    }

    private func abandonUnpreparedJoin() async {
        guard !joining, !pendingManagerConfigPath.isEmpty,
              !pendingManagerRoom.isEmpty, pendingManagerPeers.isEmpty else { return }
        joining = true
        defer { joining = false }
        do {
            let config = URL(fileURLWithPath: pendingManagerConfigPath)
            let room = pendingManagerRoom
            try await Task.detached(priority: .utility) {
                try SyncCore.abandonUnpreparedJoin(configuration: config, room: room)
            }.value
            pendingManagerConfigPath = ""
            pendingManagerStatePath = ""
            pendingManagerRoom = ""
            issuedKey = ""
            status = "未使用の参加キーを無効化しました。新しいキーを発行できます。"
        } catch {
            status = "参加準備が始まっているため、キーを破棄できません。参加受付を再開してください。"
        }
    }

    private func continueManagerJoin(config: URL, state: URL, room: String,
                                     stop: SyncCore.Cancellation) async throws {
        var readiness = try? await Task.detached(priority: .utility) {
            try SyncCore.joinReadiness(configuration: config, state: state, room: room)
        }.value
        if readiness == nil {
            if let active = try? await Task.detached(priority: .utility, operation: {
                try SyncCore.activateJoin(configuration: config, state: state, room: room)
            }).value {
                await finishManagerActivation(previous: config, active: active, state: state,
                                              room: room, stop: stop)
                return
            }
            status = "新しい端末の接続を待っています…"
            try await Task.detached(priority: .utility) {
                try SyncCore.serveJoin(configuration: config, state: state, room: room,
                                       cancellation: stop) { message in
                    Task { @MainActor in route = rtcStatusText(message) }
                }
            }.value
            readiness = try await Task.detached(priority: .utility) {
                try SyncCore.joinReadiness(configuration: config, state: state, room: room)
            }.value
        }
        guard var ready = readiness else { throw JoinError.missingDraft }
        pendingManagerPeers = ready.existing.joined(separator: ",")
        if ready.missing.contains(where: { !ready.existing.contains($0) }) {
            status = "参加端末の受領を待っています…"
            try await Task.detached(priority: .utility) {
                try SyncCore.serveJoin(configuration: config, state: state, room: room,
                                       cancellation: stop) { message in
                    Task { @MainActor in route = rtcStatusText(message) }
                }
            }.value
            ready = try await Task.detached(priority: .utility) {
                try SyncCore.joinReadiness(configuration: config, state: state, room: room)
            }.value
        }
        for peer in ready.missing {
            guard ready.existing.contains(peer) else { throw JoinError.missingDraft }
            status = "既存端末 \(peer.prefix(12)) の準備を待っています…"
            try await Task.detached(priority: .utility) {
                try SyncCore.serveExistingJoin(configuration: config, state: state, room: room,
                                               peer: peer, cancellation: stop) { message in
                    Task { @MainActor in route = rtcStatusText(message) }
                }
            }.value
        }
        let finalReadiness = try await Task.detached(priority: .utility) {
            try SyncCore.joinReadiness(configuration: config, state: state, room: room)
        }.value
        guard finalReadiness.ready else { throw JoinError.missingDraft }
        pendingManagerPeers = finalReadiness.existing.joined(separator: ",")
        status = "全端末の準備を確認しました。新しい世代を有効化しています…"
        let active = try await Task.detached(priority: .utility) {
            try SyncCore.activateJoin(configuration: config, state: state, room: room)
        }.value
        await finishManagerActivation(previous: config, active: active, state: state,
                                      room: room, stop: stop)
    }

    private func finishManagerActivation(previous: URL, active: URL, state: URL,
                                         room: String, stop: SyncCore.Cancellation) async {
        writerConfigPath = active.deletingLastPathComponent().path
        pendingNewNoticePreviousPath = previous.path
        pendingNewNoticeConfigPath = active.path
        pendingNewNoticeRoom = room
        pendingExistingNoticePeers = pendingManagerPeers
        pendingManagerConfigPath = ""
        pendingManagerStatePath = ""
        pendingManagerRoom = ""
        pendingManagerPeers = ""
        do { try await notifyManagerPeers(state: state, stop: stop) }
        catch {
            status = stop.isCancelled() ? "切り替え通知を中断しました。後で再開できます。" :
                "端末へ切り替えを通知できませんでした。後で再開できます。"
        }
    }

    private func resumeManagerNotices() async {
        guard !joining, !pendingNewNoticeConfigPath.isEmpty else { return }
        joining = true
        let stop = SyncCore.Cancellation()
        cancellation = stop
        defer { joining = false; cancellation = nil }
        do { try await notifyManagerPeers(state: try managerStateFolder(), stop: stop) }
        catch {
            status = stop.isCancelled() ? "切り替え通知を中断しました。後で再開できます。" :
                "切り替え通知を再開できませんでした。各端末と接続状態を確認してください。"
        }
    }

    private func notifyManagerPeers(state: URL, stop: SyncCore.Cancellation) async throws {
        let active = URL(fileURLWithPath: pendingNewNoticeConfigPath)
        if !pendingNewNoticeRoom.isEmpty {
            let previous = URL(fileURLWithPath: pendingNewNoticePreviousPath)
            let room = pendingNewNoticeRoom
            status = "新しい端末の有効化確認を待っています…"
            try await Task.detached(priority: .utility) {
                try SyncCore.notifyNewJoin(previous: previous, current: active, state: state,
                                           room: room, cancellation: stop) { message in
                    Task { @MainActor in route = rtcStatusText(message) }
                }
            }.value
            pendingNewNoticePreviousPath = ""
            pendingNewNoticeRoom = ""
        }
        while let peer = pendingExistingNoticePeers.split(separator: ",").first.map(String.init) {
            status = "既存端末 \(peer.prefix(12)) の切り替えを待っています…"
            try await Task.detached(priority: .utility) {
                try SyncCore.notifyExistingJoin(configuration: active, state: state,
                                                peer: peer, cancellation: stop) { message in
                    Task { @MainActor in route = rtcStatusText(message) }
                }
            }.value
            pendingExistingNoticePeers = pendingExistingNoticePeers.split(separator: ",")
                .dropFirst().joined(separator: ",")
        }
        pendingNewNoticeConfigPath = ""
        issuedKey = ""
        status = "全端末の切り替えを確認しました。新しい世代で配信できます。"
    }

    private func startRevocation(peer: String) async {
        guard !joining, let folder = managerFolder,
              pendingManagerRoom.isEmpty, pendingExistingNoticePeers.isEmpty,
              pendingNewNoticeRoom.isEmpty, pendingRevocationPeer.isEmpty,
              registeredPeers.contains(where: { $0.peer == peer && !$0.local }) else { return }
        joining = true
        let stop = SyncCore.Cancellation()
        cancellation = stop
        defer { joining = false; cancellation = nil }
        do {
            let config = folder.appendingPathComponent("server.json")
            let state = try managerStateFolder()
            pendingRevocationConfigPath = config.path
            pendingRevocationStatePath = state.path
            pendingRevocationPeer = peer
            pendingRevocationPeers = ""
            try await continueRevocation(config: config, state: state, peer: peer, stop: stop)
        } catch {
            status = stop.isCancelled() ? "登録解除を中断しました。後で再開できます。" :
                "登録解除を完了できませんでした。旧設定を保持して後で再開できます。"
        }
    }

    private func resumeRevocation() async {
        guard !joining, !pendingRevocationConfigPath.isEmpty,
              !pendingRevocationStatePath.isEmpty, !pendingRevocationPeer.isEmpty else { return }
        joining = true
        let stop = SyncCore.Cancellation()
        cancellation = stop
        defer { joining = false; cancellation = nil }
        do {
            try await continueRevocation(
                config: URL(fileURLWithPath: pendingRevocationConfigPath),
                state: URL(fileURLWithPath: pendingRevocationStatePath, isDirectory: true),
                peer: pendingRevocationPeer, stop: stop)
        } catch {
            status = stop.isCancelled() ? "登録解除を中断しました。後で再開できます。" :
                "登録解除を再開できませんでした。端末の状態を確認してください。"
        }
    }

    private func continueRevocation(config: URL, state: URL, peer: String,
                                    stop: SyncCore.Cancellation) async throws {
        status = "残る端末の受領状態を確認しています…"
        guard var readiness = try? await Task.detached(priority: .utility, operation: {
            try SyncCore.revocationReadiness(configuration: config, state: state, removedPeer: peer)
        }).value else {
            let active = try await Task.detached(priority: .utility) {
                try SyncCore.activateRevocation(configuration: config, state: state, removedPeer: peer)
            }.value
            try await finishRevocation(active: active, state: state, stop: stop)
            return
        }
        pendingRevocationPeers = readiness.existing.joined(separator: ",")
        for remaining in readiness.missing {
            if stop.isCancelled() { throw JoinError.cancelled }
            status = "残る端末 \(remaining.prefix(12)) の準備を待っています…"
            try await Task.detached(priority: .utility) {
                try SyncCore.serveRevocation(configuration: config, state: state,
                    removedPeer: peer, peer: remaining, cancellation: stop) { message in
                    Task { @MainActor in route = rtcStatusText(message) }
                }
            }.value
        }
        readiness = try await Task.detached(priority: .utility) {
            try SyncCore.revocationReadiness(configuration: config, state: state, removedPeer: peer)
        }.value
        guard readiness.ready else { throw JoinError.missingDraft }
        pendingRevocationPeers = readiness.existing.joined(separator: ",")
        status = "残る全端末の準備を確認しました。新しい世代を有効化しています…"
        let active = try await Task.detached(priority: .utility) {
            try SyncCore.activateRevocation(configuration: config, state: state, removedPeer: peer)
        }.value
        try await finishRevocation(active: active, state: state, stop: stop)
    }

    private func finishRevocation(active: URL, state: URL,
                                  stop: SyncCore.Cancellation) async throws {
        writerConfigPath = active.deletingLastPathComponent().path
        pendingNewNoticeConfigPath = active.path
        pendingExistingNoticePeers = pendingRevocationPeers
        pendingRevocationConfigPath = ""
        pendingRevocationStatePath = ""
        pendingRevocationPeer = ""
        pendingRevocationPeers = ""
        try await notifyManagerPeers(state: state, stop: stop)
        await loadPeers()
        status = "登録解除を有効化し、残る全端末の切り替えを確認しました。"
    }

    private func loadPeers() async {
        guard let folder = peerConfigFolder else { return }
        do {
            let list = try await Task.detached(priority: .utility) {
                try SyncCore.listPeers(configuration: folder.appendingPathComponent("server.json"))
            }.value
            registeredPeers = list.peers
            peerGeneration = list.generation
            peerStatus = "世代 \(peerGeneration)。端末一覧を更新しました。"
        } catch {
            peerStatus = "端末一覧を読み込めませんでした。共有設定を確認してください。"
        }
    }

    private func catchUpExisting() async {
        guard !joining, let folder = joinedConfigFolder else { return }
        joining = true
        status = "共有履歴を更新しています…"
        route = ""
        let stop = SyncCore.Cancellation()
        cancellation = stop
        defer { joining = false; cancellation = nil }
        do {
            let support = try FileManager.default.url(for: .applicationSupportDirectory,
                                                      in: .userDomainMask, appropriateFor: nil, create: true)
            let state = support.appendingPathComponent("P2PSync", isDirectory: true)
            try FileManager.default.createDirectory(at: state, withIntermediateDirectories: true)
            let rtc = folder.appendingPathComponent("rtc.json")
            guard FileManager.default.fileExists(atPath: rtc.path) else { throw JoinError.missingDraft }
            let bridgeStop = SyncCore.Cancellation()
            defer { bridgeStop.cancel() }
            let ready = BridgeReady()
            let bridge = Task.detached(priority: .utility) {
                try? SyncCore.runRTCBridge(configuration: rtc, cancellation: bridgeStop) { message in
                    if message == "ready" { ready.finish(connected: true) }
                    if message == "failed" { ready.finish(connected: false) }
                    if message.hasPrefix("route:") {
                        Task { @MainActor in route = rtcStatusText(message) }
                    }
                }
                ready.finish(connected: false)
            }
            guard await waitForBridge(ready, cancellation: stop) else {
                throw SyncCore.CoreError.rtcFailed(5)
            }
            let added = try await Task.detached(priority: .utility) {
                try SyncCore.catchUpWriter(configuration: folder.appendingPathComponent("server.json"),
                                           state: state, peers: folder.appendingPathComponent("direct.json"),
                                           cancellation: stop)
            }.value
            bridgeStop.cancel()
            await bridge.value
            status = "共有履歴を更新しました（新しい変更 \(added) 件）。次の世代の準備を開始できます。"
        } catch {
            status = stop.isCancelled() ? "履歴の更新を中断しました。" :
                "共有履歴を更新できませんでした。管理端末の通常配信と接続を確認してください。"
        }
    }

    private func updateExisting(resume: Bool) async {
        guard !joining, joinedConfigFolder != nil else { return }
        joining = true
        status = "既存の共有を確認しています…"
        route = ""
        let stop = SyncCore.Cancellation()
        cancellation = stop
        defer { joining = false; cancellation = nil }
        do {
            let support = try FileManager.default.url(for: .applicationSupportDirectory,
                                                      in: .userDomainMask, appropriateFor: nil, create: true)
            let state = support.appendingPathComponent("P2PSync", isDirectory: true)
            let packages = state.appendingPathComponent("JoinPackages", isDirectory: true)
            try FileManager.default.createDirectory(at: packages, withIntermediateDirectories: true)
            let previous: URL
            let package: URL
            if resume {
                guard !pendingExistingPreviousPath.isEmpty, !pendingExistingPackagePath.isEmpty
                    else { throw JoinError.missingDraft }
                previous = URL(fileURLWithPath: pendingExistingPreviousPath)
                package = URL(fileURLWithPath: pendingExistingPackagePath, isDirectory: true)
            } else {
                previous = URL(fileURLWithPath: directConfigPath, isDirectory: true)
                    .appendingPathComponent("server.json")
                package = packages.appendingPathComponent(UUID().uuidString, isDirectory: true)
                pendingExistingPreviousPath = previous.path
                pendingExistingPackagePath = package.path
            }
            status = "管理端末と保存済みの世代を確認しています…"
            let received = try await Task.detached(priority: .utility) {
                try SyncCore.fetchExistingJoin(configuration: previous, state: state,
                                               output: package, cancellation: stop) { message in
                    Task { @MainActor in route = rtcStatusText(message) }
                }
            }.value
            let staged = URL(fileURLWithPath: received.server_configuration)
            pendingExistingStagedPath = staged.path
            if stop.isCancelled() { throw JoinError.cancelled }
            if !received.activated {
                status = "管理端末の有効化通知を待っています…"
                try await Task.detached(priority: .utility) {
                    try SyncCore.applyExistingJoin(previous: previous, staged: staged, state: state,
                                                   cancellation: stop) { message in
                        Task { @MainActor in route = rtcStatusText(message) }
                    }
                }.value
            }
            let newFolder = staged.deletingLastPathComponent().path
            let oldFolder = previous.deletingLastPathComponent().path
            if writerConfigPath == oldFolder { writerConfigPath = newFolder }
            directConfigPath = newFolder
            pendingExistingPreviousPath = ""
            pendingExistingStagedPath = ""
            pendingExistingPackagePath = ""
            status = "新しい世代を検証して切り替えました。受信・配信を再開できます。"
        } catch {
            status = stop.isCancelled() ? "更新を中断しました。前回の更新を再開できます。" :
                "更新を完了できませんでした。管理端末の受付状態と、この端末の同期状態を確認して再開してください。旧世代の設定は保持しています。"
        }
    }
}
