import Foundation
import SwiftUI

/// Joining uses the same Rust admission flow as Windows. All private keys,
/// drafts and received packages stay inside this app's Application Support.
@MainActor
struct JoinView: View {
    @Environment(\.scenePhase) private var phase
    @AppStorage("directInternalConfigPath") private var directConfigPath = ""
    @AppStorage("directConfigBookmark") private var directBookmark = Data()
    @AppStorage("writerInternalConfigPath") private var writerConfigPath = ""
    @AppStorage("writerConfigBookmark") private var writerBookmark = Data()
    @AppStorage("pendingJoinDraftPath") private var pendingDraftPath = ""
    @AppStorage("pendingJoinPackagePath") private var pendingPackagePath = ""
    @AppStorage("pendingJoinSharePath") private var pendingSharePath = ""
    @State private var keyText = ""
    @State private var deviceName = "iPhone"
    @State private var joining = false
    @State private var cancellation: SyncCore.Cancellation?
    @State private var status = ""
    @State private var route = ""

    var body: some View {
        Form {
            Section("共有に参加") {
                SecureField("共有キーを貼り付け", text: $keyText)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("端末の表示名", text: $deviceName)
                Button("参加を開始") { Task { await join(resume: false) } }
                    .disabled(joining || keyText.isEmpty || deviceName.isEmpty || !pendingDraftPath.isEmpty)
                if !pendingDraftPath.isEmpty {
                    Button("前回の参加を再開") { Task { await join(resume: true) } }
                        .disabled(joining)
                    Button("前回の試行を保留して新しく始める") {
                        pendingDraftPath = ""
                        pendingPackagePath = ""
                        pendingSharePath = ""
                        status = "前回の試行は私有領域に残しています。新しいキーを入力できます。"
                    }
                    .disabled(joining)
                }
                if joining {
                    ProgressView("参加処理中…")
                    Button("中断", role: .cancel) { cancellation?.cancel() }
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
    }

    private func join(resume: Bool) async {
        guard !joining else { return }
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
            directBookmark = Data()
            directConfigPath = share.path
            if joined.role == "Writer" {
                writerBookmark = Data()
                writerConfigPath = share.path
            }
            pendingDraftPath = ""
            pendingPackagePath = ""
            pendingSharePath = ""
            status = "参加データを検証・保存しました（\(joined.role == "Writer" ? "読み書き可能" : "読み取り専用")）。管理端末の有効化後に同期できます。"
        } catch {
            status = stop.isCancelled() ? "参加を中断しました。前回の参加を再開できます。" :
                "参加できませんでした。キーの期限、管理端末の受付、通信状態を確認してください。前回の参加は再開できます。"
        }
    }

    private enum JoinError: Error { case missingDraft, cancelled }
}
