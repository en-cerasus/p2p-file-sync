import BackgroundTasks
import Foundation
import SwiftUI
import UIKit
import UniformTypeIdentifiers

@main
struct P2PSyncApp: App {
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            TabView {
                NavigationStack { DirectSyncView() }
                    .tabItem { Label("受信", systemImage: "arrow.down.circle") }
                NavigationStack { WriterView() }
                    .tabItem { Label("配信", systemImage: "arrow.up.circle") }
                NavigationStack { JoinView() }
                    .tabItem { Label("参加", systemImage: "person.crop.circle.badge.plus") }
            }
        }
        .onChange(of: phase) { _, newPhase in
            if newPhase == .background {
                BackgroundSync.schedule()
            }
        }
        .backgroundTask(.appRefresh(BackgroundSync.identifier)) {
            await BackgroundSync.run()
        }
    }
}

@MainActor
private enum BackgroundSync {
    static let identifier = "io.github.en-cerasus.p2p-file-sync.refresh"
    static let bookmarkKey = "directConfigBookmark"
    static let internalKey = "directInternalConfigPath"
    static let enabledKey = "directAutomaticSync"

    static func schedule() {
        let defaults = UserDefaults.standard
        let hasExternal = !(defaults.data(forKey: bookmarkKey) ?? Data()).isEmpty
        let hasInternal = !(defaults.string(forKey: internalKey) ?? "").isEmpty
        guard defaults.bool(forKey: enabledKey), hasExternal || hasInternal else {
            BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: identifier)
            return
        }
        let request = BGAppRefreshTaskRequest(identifier: identifier)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 15 * 60)
        try? BGTaskScheduler.shared.submit(request)
    }

    static func run() async {
        let defaults = UserDefaults.standard
        guard defaults.bool(forKey: enabledKey) else { return }
        schedule()
        let folder: URL
        if let internalPath = defaults.string(forKey: internalKey), !internalPath.isEmpty {
            folder = URL(fileURLWithPath: internalPath, isDirectory: true)
        } else {
            guard let bookmark = defaults.data(forKey: bookmarkKey), !bookmark.isEmpty else { return }
            var stale = false
            guard let resolved = try? URL(resolvingBookmarkData: bookmark, options: [.withoutUI],
                                          relativeTo: nil, bookmarkDataIsStale: &stale) else { return }
            folder = resolved
        }
        _ = try? await SyncRunner.shared.run(folder: folder, cancellation: SyncCore.Cancellation())
    }
}

final class BridgeReady: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Bool?

    func finish(connected: Bool) {
        lock.lock()
        if result == nil { result = connected }
        lock.unlock()
    }

    var connectionResult: Bool? {
        lock.lock()
        defer { lock.unlock() }
        return result
    }
}

func waitForBridge(_ ready: BridgeReady,
                           cancellation: SyncCore.Cancellation) async -> Bool {
    for _ in 0..<80 {
        if cancellation.isCancelled() || Task.isCancelled { return false }
        if let connected = ready.connectionResult { return connected }
        try? await Task.sleep(nanoseconds: 250_000_000)
    }
    return !cancellation.isCancelled() && !Task.isCancelled && ready.connectionResult == true
}

private func startSyncConfigAccess(_ folder: URL) throws -> Bool {
    let support = try FileManager.default.url(for: .applicationSupportDirectory,
                                              in: .userDomainMask, appropriateFor: nil, create: true)
    let shares = support.appendingPathComponent("P2PSync/Shares", isDirectory: true)
        .resolvingSymlinksInPath().path + "/"
    if folder.resolvingSymlinksInPath().path.hasPrefix(shares) { return false }
    guard folder.startAccessingSecurityScopedResource() else {
        throw SyncRunner.Failure.permissionUnavailable
    }
    return true
}

/// Existing configurations keep their Files destination. Newly joined
/// app-private shares use a separate folder. An already created isolated
/// destination also stays selected after an app update.
private func receiverDestination(for folder: URL, documents: URL) throws -> URL {
    let support = try FileManager.default.url(for: .applicationSupportDirectory,
                                              in: .userDomainMask, appropriateFor: nil, create: true)
    let shares = support.appendingPathComponent("P2PSync/Shares", isDirectory: true)
        .resolvingSymlinksInPath().path + "/"
    let parent = folder.deletingLastPathComponent()
    let base = parent.lastPathComponent == "generations"
        ? parent.deletingLastPathComponent() : folder
    guard base.resolvingSymlinksInPath().path.hasPrefix(shares) else {
        return documents.appendingPathComponent("P2PSync", isDirectory: true)
    }
    guard let id = UUID(uuidString: base.lastPathComponent) else {
        throw SyncRunner.Failure.permissionUnavailable
    }
    let isolated = documents.appendingPathComponent("P2PSync Shares", isDirectory: true)
        .appendingPathComponent(id.uuidString, isDirectory: true)
    guard FileManager.default.fileExists(atPath: base.appendingPathComponent("share-folders-isolated-v1").path)
            || FileManager.default.fileExists(atPath: base.appendingPathComponent("source-isolated-v1").path)
            || FileManager.default.fileExists(atPath: isolated.path)
    else { return documents.appendingPathComponent("P2PSync", isDirectory: true) }
    return isolated
}

/// New app-private shares opt into an isolated source. Older shares retain
/// P2PShared so an update never silently changes their existing source tree.
func writerSourceFolder(for folder: URL?, documents: URL) -> URL {
    let legacy = documents.appendingPathComponent("P2PShared", isDirectory: true)
    guard let folder,
          let support = try? FileManager.default.url(for: .applicationSupportDirectory,
                                                     in: .userDomainMask, appropriateFor: nil, create: true) else {
        return legacy
    }
    let shares = support.appendingPathComponent("P2PSync/Shares", isDirectory: true)
        .resolvingSymlinksInPath().path + "/"
    let parent = folder.deletingLastPathComponent()
    let base = parent.lastPathComponent == "generations"
        ? parent.deletingLastPathComponent() : folder
    guard base.resolvingSymlinksInPath().path.hasPrefix(shares),
          let id = UUID(uuidString: base.lastPathComponent),
          (FileManager.default.fileExists(atPath: base.appendingPathComponent("share-folders-isolated-v1").path)
           || FileManager.default.fileExists(atPath: base.appendingPathComponent("source-isolated-v1").path))
    else { return legacy }
    return documents.appendingPathComponent("P2PShared Shares", isDirectory: true)
        .appendingPathComponent(id.uuidString, isDirectory: true)
}

func rtcStatusText(_ status: String) -> String {
    if status == "relay-limit" { return "TURN中継の使用量上限に達しました。" }
    if status == "failed" { return "WebRTC接続に失敗しました。再接続します…" }
    if status == "reconnecting" { return "WebRTCを再接続しています…" }
    guard status.hasPrefix("route:") else { return "WebRTC \(status)" }
    let parts = status.split(separator: " ")
    let route = parts.first == "route:relay" ? "TURN中継" : "直接接続"
    func bytes(_ value: Substring) -> String {
        UInt64(String(value.split(separator: "=").last ?? "")).map { "\($0.formatted()) バイト" } ?? "不明"
    }
    guard parts.count >= 3 else { return "WebRTC \(route)" }
    let cumulative = parts.count >= 4 ? " / TURN累計 \(bytes(parts[3]))" : ""
    return "WebRTC \(route) · 送信 \(bytes(parts[1])) / 受信 \(bytes(parts[2]))\(cumulative)"
}

private actor SyncRunner {
    static let shared = SyncRunner()
    private var running = false

    enum Failure: Error {
        case busy
        case permissionUnavailable
    }

    func run(folder: URL, cancellation: SyncCore.Cancellation,
             onRoute: @escaping @Sendable (String) -> Void = { _ in },
             onProgress: @escaping @Sendable (UInt64, UInt64) -> Void = { _, _ in }) async throws -> SyncCore.PullSummary {
        guard !running else { throw Failure.busy }
        try Task.checkCancellation()
        running = true
        defer { running = false }
        return try await withTaskCancellationHandler {
            try await Task.detached(priority: .utility) {
                let accessed = try startSyncConfigAccess(folder)
                defer { if accessed { folder.stopAccessingSecurityScopedResource() } }
                let manager = FileManager.default
                let state = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                            appropriateFor: nil, create: true)
                    .appendingPathComponent("P2PSync", isDirectory: true)
                let documents = try manager.url(for: .documentDirectory, in: .userDomainMask,
                                                appropriateFor: nil, create: true)
                let destination = try receiverDestination(for: folder, documents: documents)
                try manager.createDirectory(at: destination, withIntermediateDirectories: true)
                let rtc = folder.appendingPathComponent("rtc.json")
                let bridgeStop = SyncCore.Cancellation()
                defer { bridgeStop.cancel() }
                if manager.fileExists(atPath: rtc.path) {
                    let ready = BridgeReady()
                    Task.detached(priority: .utility) {
                        try? SyncCore.runRTCBridge(configuration: rtc, cancellation: bridgeStop) { status in
                            if status == "ready" { ready.finish(connected: true) }
                            if status == "failed" { ready.finish(connected: false) }
                            if status.hasPrefix("route:") || status == "relay-limit" { onRoute(status) }
                        }
                        ready.finish(connected: false)
                    }
                    guard await waitForBridge(ready, cancellation: cancellation) else {
                        throw SyncCore.CoreError.rtcFailed(5)
                    }
                }
                return try SyncCore.pull(configuration: folder.appendingPathComponent("direct.json"),
                                         state: state, destination: destination,
                                         cancellation: cancellation, progress: onProgress)
            }.value
        } onCancel: {
            cancellation.cancel()
        }
    }

    func runRecovery(folder: URL, cancellation: SyncCore.Cancellation,
                     onRoute: @escaping @Sendable (String) -> Void = { _ in }) async throws -> UInt64 {
        guard !running else { throw Failure.busy }
        try Task.checkCancellation()
        running = true
        defer { running = false }
        return try await withTaskCancellationHandler {
            try await Task.detached(priority: .utility) {
                let accessed = try startSyncConfigAccess(folder)
                defer { if accessed { folder.stopAccessingSecurityScopedResource() } }
                let manager = FileManager.default
                let state = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                            appropriateFor: nil, create: true)
                    .appendingPathComponent("P2PSync", isDirectory: true)
                let documents = try manager.url(for: .documentDirectory, in: .userDomainMask,
                                                appropriateFor: nil, create: true)
                let destination = try receiverDestination(for: folder, documents: documents)
                try manager.createDirectory(at: destination, withIntermediateDirectories: true)
                let rtc = folder.appendingPathComponent("rtc.json")
                let bridgeStop = SyncCore.Cancellation()
                defer { bridgeStop.cancel() }
                if manager.fileExists(atPath: rtc.path) {
                    let ready = BridgeReady()
                    Task.detached(priority: .utility) {
                        try? SyncCore.runRTCBridge(configuration: rtc, cancellation: bridgeStop) { status in
                            if status == "ready" { ready.finish(connected: true) }
                            if status == "failed" { ready.finish(connected: false) }
                            if status.hasPrefix("route:") || status == "relay-limit" { onRoute(status) }
                        }
                        ready.finish(connected: false)
                    }
                    guard await waitForBridge(ready, cancellation: cancellation) else {
                        throw SyncCore.CoreError.rtcFailed(5)
                    }
                }
                return try SyncCore.recoverReceiver(
                    configuration: folder.appendingPathComponent("direct.json"),
                    state: state, destination: destination, cancellation: cancellation)
            }.value
        } onCancel: {
            cancellation.cancel()
        }
    }

    func runRejoinPreview(folder: URL, cancellation: SyncCore.Cancellation,
                          onRoute: @escaping @Sendable (String) -> Void = { _ in }) async throws -> SyncCore.RejoinPreview {
        guard !running else { throw Failure.busy }
        try Task.checkCancellation()
        running = true
        defer { running = false }
        return try await withTaskCancellationHandler {
            try await Task.detached(priority: .utility) {
                let accessed = try startSyncConfigAccess(folder)
                defer { if accessed { folder.stopAccessingSecurityScopedResource() } }
                let manager = FileManager.default
                let state = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                            appropriateFor: nil, create: true)
                    .appendingPathComponent("P2PSync", isDirectory: true)
                let documents = try manager.url(for: .documentDirectory, in: .userDomainMask,
                                                appropriateFor: nil, create: true)
                let destination = try receiverDestination(for: folder, documents: documents)
                try manager.createDirectory(at: destination, withIntermediateDirectories: true)
                let rtc = folder.appendingPathComponent("rtc.json")
                let bridgeStop = SyncCore.Cancellation()
                defer { bridgeStop.cancel() }
                if manager.fileExists(atPath: rtc.path) {
                    let ready = BridgeReady()
                    Task.detached(priority: .utility) {
                        try? SyncCore.runRTCBridge(configuration: rtc, cancellation: bridgeStop) { status in
                            if status == "ready" { ready.finish(connected: true) }
                            if status == "failed" { ready.finish(connected: false) }
                            if status.hasPrefix("route:") || status == "relay-limit" { onRoute(status) }
                        }
                        ready.finish(connected: false)
                    }
                    guard await waitForBridge(ready, cancellation: cancellation) else {
                        throw SyncCore.CoreError.rtcFailed(5)
                    }
                }
                return try SyncCore.previewReceiverRejoin(
                    configuration: folder.appendingPathComponent("direct.json"),
                    state: state, destination: destination)
            }.value
        } onCancel: {
            cancellation.cancel()
        }
    }

    func runRejoinArchive(folder: URL, cancellation: SyncCore.Cancellation,
                          onRoute: @escaping @Sendable (String) -> Void = { _ in }) async throws -> URL {
        guard !running else { throw Failure.busy }
        try Task.checkCancellation()
        running = true
        defer { running = false }
        return try await withTaskCancellationHandler {
            try await Task.detached(priority: .utility) {
                let accessed = try startSyncConfigAccess(folder)
                defer { if accessed { folder.stopAccessingSecurityScopedResource() } }
                let manager = FileManager.default
                let state = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                            appropriateFor: nil, create: true)
                    .appendingPathComponent("P2PSync", isDirectory: true)
                let documents = try manager.url(for: .documentDirectory, in: .userDomainMask,
                                                appropriateFor: nil, create: true)
                let destination = try receiverDestination(for: folder, documents: documents)
                let backups = documents.appendingPathComponent("P2PSync Backups", isDirectory: true)
                try manager.createDirectory(at: backups, withIntermediateDirectories: true)
                let output = backups.appendingPathComponent(UUID().uuidString, isDirectory: true)
                let rtc = folder.appendingPathComponent("rtc.json")
                let bridgeStop = SyncCore.Cancellation()
                defer { bridgeStop.cancel() }
                if manager.fileExists(atPath: rtc.path) {
                    let ready = BridgeReady()
                    Task.detached(priority: .utility) {
                        try? SyncCore.runRTCBridge(configuration: rtc, cancellation: bridgeStop) { status in
                            if status == "ready" { ready.finish(connected: true) }
                            if status == "failed" { ready.finish(connected: false) }
                            if status.hasPrefix("route:") || status == "relay-limit" { onRoute(status) }
                        }
                        ready.finish(connected: false)
                    }
                    guard await waitForBridge(ready, cancellation: cancellation) else {
                        throw SyncCore.CoreError.rtcFailed(5)
                    }
                }
                if cancellation.isCancelled() { throw CancellationError() }
                try SyncCore.archiveReceiverRejoin(
                    configuration: folder.appendingPathComponent("direct.json"),
                    state: state, destination: destination, output: output)
                return output
            }.value
        } onCancel: {
            cancellation.cancel()
        }
    }

    func runRejoinStage(folder: URL, archive: URL, cancellation: SyncCore.Cancellation,
                        onRoute: @escaping @Sendable (String) -> Void = { _ in }) async throws -> SyncCore.StagedReceiverRejoin {
        guard !running else { throw Failure.busy }
        try Task.checkCancellation()
        running = true
        defer { running = false }
        return try await withTaskCancellationHandler {
            try await Task.detached(priority: .utility) {
                let accessed = try startSyncConfigAccess(folder)
                defer { if accessed { folder.stopAccessingSecurityScopedResource() } }
                let manager = FileManager.default
                let state = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                            appropriateFor: nil, create: true)
                    .appendingPathComponent("P2PSync", isDirectory: true)
                let documents = try manager.url(for: .documentDirectory, in: .userDomainMask,
                                                appropriateFor: nil, create: true)
                let destination = try receiverDestination(for: folder, documents: documents)
                let rtc = folder.appendingPathComponent("rtc.json")
                let bridgeStop = SyncCore.Cancellation()
                defer { bridgeStop.cancel() }
                if manager.fileExists(atPath: rtc.path) {
                    let ready = BridgeReady()
                    Task.detached(priority: .utility) {
                        try? SyncCore.runRTCBridge(configuration: rtc, cancellation: bridgeStop) { status in
                            if status == "ready" { ready.finish(connected: true) }
                            if status == "failed" { ready.finish(connected: false) }
                            if status.hasPrefix("route:") || status == "relay-limit" { onRoute(status) }
                        }
                        ready.finish(connected: false)
                    }
                    guard await waitForBridge(ready, cancellation: cancellation) else {
                        throw SyncCore.CoreError.rtcFailed(5)
                    }
                }
                if cancellation.isCancelled() { throw CancellationError() }
                return try SyncCore.stageReceiverRejoin(
                    configuration: folder.appendingPathComponent("direct.json"),
                    state: state, destination: destination, archive: archive,
                    stagedDatabase: URL(fileURLWithPath: archive.path + ".staged.db"),
                    stagedFiles: URL(fileURLWithPath: archive.path + ".staged-files", isDirectory: true))
            }.value
        } onCancel: {
            cancellation.cancel()
        }
    }

    func runRejoinPrepare(folder: URL, archive: URL,
                          cancellation: SyncCore.Cancellation) async throws -> SyncCore.PreparedReceiverRejoin {
        guard !running else { throw Failure.busy }
        try Task.checkCancellation()
        running = true
        defer { running = false }
        return try await withTaskCancellationHandler {
            try await Task.detached(priority: .utility) {
                let accessed = try startSyncConfigAccess(folder)
                defer { if accessed { folder.stopAccessingSecurityScopedResource() } }
                let manager = FileManager.default
                let state = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                            appropriateFor: nil, create: true)
                    .appendingPathComponent("P2PSync", isDirectory: true)
                let documents = try manager.url(for: .documentDirectory, in: .userDomainMask,
                                                appropriateFor: nil, create: true)
                let destination = try receiverDestination(for: folder, documents: documents)
                if cancellation.isCancelled() { throw CancellationError() }
                return try SyncCore.prepareReceiverRejoin(
                    configuration: folder.appendingPathComponent("direct.json"),
                    state: state, destination: destination, archive: archive,
                    stagedDatabase: URL(fileURLWithPath: archive.path + ".staged.db"),
                    stagedFiles: URL(fileURLWithPath: archive.path + ".staged-files", isDirectory: true))
            }.value
        } onCancel: {
            cancellation.cancel()
        }
    }

    func runRejoinSwitch(folder: URL, archive: URL?, preparedDestination: URL?,
                         preparedState: URL?, resume: Bool,
                         cancellation: SyncCore.Cancellation) async throws -> SyncCore.ReceiverSwitchResult {
        guard !running else { throw Failure.busy }
        try Task.checkCancellation()
        running = true
        defer { running = false }
        return try await withTaskCancellationHandler {
            try await Task.detached(priority: .utility) {
                let accessed = try startSyncConfigAccess(folder)
                defer { if accessed { folder.stopAccessingSecurityScopedResource() } }
                let manager = FileManager.default
                let state = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                            appropriateFor: nil, create: true)
                    .appendingPathComponent("P2PSync", isDirectory: true)
                let documents = try manager.url(for: .documentDirectory, in: .userDomainMask,
                                                appropriateFor: nil, create: true)
                let destination = try receiverDestination(for: folder, documents: documents)
                if cancellation.isCancelled() { throw CancellationError() }
                let configuration = folder.appendingPathComponent("direct.json")
                if resume {
                    return try SyncCore.resumeReceiverRejoin(
                        configuration: configuration, state: state,
                        destinationParent: destination.deletingLastPathComponent())
                }
                guard let archive, let preparedDestination, let preparedState else {
                    throw SyncCore.CoreError.rejoinSwitchFailed(2)
                }
                return try SyncCore.activateReceiverRejoin(
                    configuration: configuration, state: state, destination: destination,
                    archive: archive,
                    stagedDatabase: URL(fileURLWithPath: archive.path + ".staged.db"),
                    stagedFiles: URL(fileURLWithPath: archive.path + ".staged-files", isDirectory: true),
                    preparedDestination: preparedDestination, preparedState: preparedState)
            }.value
        } onCancel: {
            cancellation.cancel()
        }
    }
}

@MainActor
private final class SyncExecutionTime {
    private var taskID: UIBackgroundTaskIdentifier = .invalid

    init(cancellation: SyncCore.Cancellation) {
        taskID = UIApplication.shared.beginBackgroundTask(withName: "Finish P2P synchronization") { [weak self] in
            cancellation.cancel()
            self?.end()
        }
    }

    func end() {
        let activeTask = taskID
        guard activeTask != .invalid else { return }
        taskID = .invalid
        UIApplication.shared.endBackgroundTask(activeTask)
    }
}

@MainActor
struct DirectSyncView: View {
    @Environment(\.scenePhase) private var phase
    @AppStorage(BackgroundSync.bookmarkKey) private var configBookmark = Data()
    @AppStorage(BackgroundSync.internalKey) private var internalConfigPath = ""
    @AppStorage(BackgroundSync.enabledKey) private var automaticSync = false
    @AppStorage("relayLimitMiB") private var relayLimitMiB = 100
    @AppStorage("P2PSync.receiverRejoinArchive") private var rejoinArchivePath = ""
    @AppStorage("P2PSync.receiverRejoinArchiveConfig") private var rejoinArchiveConfig = ""
    @AppStorage("P2PSync.receiverRejoinPreparedDestination") private var rejoinPreparedDestination = ""
    @AppStorage("P2PSync.receiverRejoinPreparedState") private var rejoinPreparedState = ""
    @State private var configFolder: URL?
    @State private var pickingFolder = false
    @State private var syncing = false
    @State private var syncCancellation: SyncCore.Cancellation?
    @State private var stopping = false
    @State private var archiving = false
    @State private var rejoinProgress = ""
    @State private var result = ""
    @State private var rtcRouteStatus = ""
    @State private var transferPresent: UInt64 = 0
    @State private var transferTotal: UInt64 = 0
    @State private var transferProgressVisible = false
    @State private var syncRunID = UUID()
    @State private var originals: [SyncCore.ProtectedOriginal] = []
    @State private var conflicts: [SyncCore.FileConflict] = []
    @State private var history: [SyncCore.HistoryEntry] = []

    private var shouldPoll: Bool {
        automaticSync && configFolder != nil && phase == .active && !pickingFolder
    }

    private var destinationLabel: String? {
        guard let configFolder,
              let documents = try? FileManager.default.url(for: .documentDirectory,
                    in: .userDomainMask, appropriateFor: nil, create: true),
              let destination = try? receiverDestination(for: configFolder, documents: documents)
        else { return nil }
        return destination.path.replacingOccurrences(of: documents.path + "/", with: "",
            options: .anchored)
    }

    var body: some View {
        Form {
            Section {
                Button("手動の接続設定を選択") { pickingFolder = true }
                Text("共有キーで参加した場合、接続設定は自動で選ばれます。")
                    .font(.caption).foregroundStyle(.secondary)
                if let configFolder {
                    Text(configFolder.lastPathComponent)
                        .foregroundStyle(.secondary)
                }
                if let destinationLabel {
                    Text("受信先: このiPhone内 / P2P Sync / \(destinationLabel)")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Button("同期を開始") { Task { await sync() } }
                    .disabled(configFolder == nil)
                DisclosureGroup("履歴の復旧・受信先の再参加") {
                    Button("履歴だけを復旧") { Task { await recoverHistory() } }
                        .disabled(configFolder == nil)
                    Button("復帰前の差分を確認") { Task { await previewRejoin() } }
                        .disabled(configFolder == nil)
                    Button("復帰前のデータを退避") { Task { await archiveRejoin() } }
                        .disabled(configFolder == nil)
                    Button("復帰用データを取得・検証") { Task { await stageRejoin() } }
                        .disabled(configFolder == nil || rejoinArchivePath.isEmpty ||
                                  rejoinArchiveConfig != configFolder?.path)
                    Button("検証済みの復帰先を準備") { Task { await prepareRejoin() } }
                        .disabled(configFolder == nil || rejoinArchivePath.isEmpty ||
                                  rejoinArchiveConfig != configFolder?.path ||
                                  !FileManager.default.fileExists(atPath: rejoinArchivePath + ".staged.db") ||
                                  !FileManager.default.fileExists(atPath: rejoinArchivePath + ".staged-files"))
                    Button("復帰先に切り替える") { Task { await switchRejoin(resume: false) } }
                        .disabled(configFolder == nil || rejoinPreparedDestination.isEmpty ||
                                  rejoinPreparedState.isEmpty ||
                                  rejoinArchiveConfig != configFolder?.path)
                    Button("中断した復帰を再開") { Task { await switchRejoin(resume: true) } }
                        .disabled(configFolder == nil || rejoinArchiveConfig != configFolder?.path)
                }
            }
            .disabled(syncing)

            Toggle("自動同期", isOn: $automaticSync)
                .disabled(configFolder == nil || stopping)
            Picker("TURN中継の上限（MiB）", selection: $relayLimitMiB) {
                ForEach([10, 100, 500, 1024, 5120, 10240], id: \.self) { value in
                    Text("\(value) MiB").tag(value)
                }
            }
            .disabled(syncing)
            Text("有効なTURN設定がある場合だけ次回接続から適用します。")
                .font(.caption).foregroundStyle(.secondary)

            if syncing {
                ProgressView(archiving ? (rejoinProgress.isEmpty ? "復帰処理中…" : rejoinProgress) :
                             (stopping ? "同期を中断しています…" : "同期中…"))
                if transferProgressVisible && !archiving {
                    ProgressView(value: Double(transferPresent),
                                 total: Double(max(transferTotal, 1))) {
                        Text("ファイルを受信中: \(transferPresent.formatted()) / \(transferTotal.formatted()) バイト")
                    }
                }
                Button("同期を中断", role: .cancel) {
                    automaticSync = false
                    stopping = true
                    syncCancellation?.cancel()
                }
                .disabled(stopping || archiving)
            }
            if !result.isEmpty {
                Text(result)
                if !rtcRouteStatus.isEmpty { Text(rtcRouteStatus).foregroundStyle(.secondary) }
            }
            if !originals.isEmpty {
                DisclosureGroup("保護原本の一覧") {
                    ForEach(originals) { original in
                        VStack(alignment: .leading) {
                            LabeledContent(
                                original.names.isEmpty ? "名称不明" : original.names.joined(separator: "、"),
                                value: original.bytes.map { "\($0.formatted()) バイト" } ?? "本体未取得"
                            )
                            if original.conflict {
                                Text("競合未解決").font(.caption)
                            }
                            ForEach(original.waiting) { peer in
                                let status = peer.state == .events ? "変更の受信待ち" : "ピアの確認待ち"
                                Text("\(status)  \(String(peer.peer.prefix(12)))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            if !history.isEmpty {
                Section("48時間の履歴") {
                    ForEach(history.indices, id: \.self) { index in
                        let entry = history[index]
                        VStack(alignment: .leading) {
                            Text(entry.path?.joined(separator: "/") ?? "パス不明")
                            Text("\(entry.content.length.formatted()) バイト")
                            Text(Date(timeIntervalSince1970: TimeInterval(entry.archived_at)), style: .date)
                                .font(.caption).foregroundStyle(.secondary)
                            Text(Date(timeIntervalSince1970: TimeInterval(entry.archived_at)), style: .time)
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            if !conflicts.isEmpty {
                Section("未解決の競合") {
                    ForEach(conflicts) { conflict in
                        DisclosureGroup(conflict.versions.compactMap(\.name).first ?? "削除との競合") {
                            ForEach(conflict.versions) { version in
                                VStack(alignment: .leading) {
                                    Text(version.name ?? "削除候補")
                                    Text("\(String(version.peer.prefix(12))) / \(version.sequence)")
                                        .font(.caption).foregroundStyle(.secondary)
                                    if version.kind == "file" {
                                        Text(version.bytes.map { "\($0.formatted()) バイト" } ?? "本体未取得")
                                            .font(.caption)
                                    } else if version.kind == "directory" {
                                        Text("フォルダー").font(.caption)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        .navigationTitle("直接同期")
        .onChange(of: automaticSync) { _, _ in BackgroundSync.schedule() }
        .task(id: phase) {
            if phase == .active && configFolder == nil && !pickingFolder {
                restoreConfigFolder()
            }
        }
        .onChange(of: internalConfigPath) { _, _ in
            syncCancellation?.cancel()
            originals = []
            conflicts = []
            history = []
            restoreConfigFolder()
        }
        .onChange(of: configBookmark) { _, _ in
            syncCancellation?.cancel()
            originals = []
            conflicts = []
            history = []
            restoreConfigFolder()
        }
        .task(id: shouldPoll) {
            guard shouldPoll else { return }
            while !Task.isCancelled && shouldPoll {
                await sync()
                do {
                    try await Task.sleep(for: .seconds(10))
                } catch {
                    return
                }
            }
        }
        .fileImporter(isPresented: $pickingFolder, allowedContentTypes: [.folder]) { selection in
            switch selection {
            case .success(let url):
                selectConfigFolder(url)
            case .failure: result = "接続設定フォルダーを開けませんでした。"
            }
        }
    }

    private func bookmark(for url: URL) throws -> Data {
        guard url.startAccessingSecurityScopedResource() else {
            throw SyncRunner.Failure.permissionUnavailable
        }
        defer { url.stopAccessingSecurityScopedResource() }
        return try url.bookmarkData(options: .minimalBookmark, includingResourceValuesForKeys: nil, relativeTo: nil)
    }

    private func selectConfigFolder(_ url: URL) {
        do {
            configBookmark = try bookmark(for: url)
            internalConfigPath = ""
            configFolder = url
            rejoinArchivePath = ""
            rejoinArchiveConfig = ""
            rejoinPreparedDestination = ""
            rejoinPreparedState = ""
            originals = []
            conflicts = []
            history = []
            result = ""
        } catch {
            result = "接続設定フォルダーへのアクセスを保存できませんでした。"
        }
    }

    private func restoreConfigFolder() {
        if !internalConfigPath.isEmpty {
            let local = URL(fileURLWithPath: internalConfigPath, isDirectory: true)
            if FileManager.default.fileExists(atPath: local.appendingPathComponent("direct.json").path) {
                configFolder = local
                result = ""
                return
            }
            internalConfigPath = ""
        }
        guard !configBookmark.isEmpty else {
            configFolder = nil
            return
        }
        do {
            var stale = false
            let url = try URL(resolvingBookmarkData: configBookmark, options: [.withoutUI],
                              relativeTo: nil, bookmarkDataIsStale: &stale)
            if stale {
                configBookmark = try bookmark(for: url)
            } else {
                guard url.startAccessingSecurityScopedResource() else {
                    throw SyncRunner.Failure.permissionUnavailable
                }
                url.stopAccessingSecurityScopedResource()
            }
            configFolder = url
            result = ""
        } catch {
            configFolder = nil
            result = "保存した接続設定フォルダーを開けませんでした。もう一度選択してください。"
        }
    }

    private func sync() async {
        guard let configFolder, !syncing, phase == .active, !pickingFolder else { return }
        syncing = true
        result = ""
        rtcRouteStatus = ""
        transferProgressVisible = false
        let runID = UUID()
        syncRunID = runID
        let cancellation = SyncCore.Cancellation()
        syncCancellation = cancellation
        stopping = false
        let executionTime = SyncExecutionTime(cancellation: cancellation)
        defer {
            executionTime.end()
            syncing = false
            transferProgressVisible = false
            syncCancellation = nil
            stopping = false
        }
        do {
            // Leaving the foreground stops polling, while UIKit may still
            // grant time for this already-started sync to finish.
            let operation = Task {
                try await SyncRunner.shared.run(folder: configFolder, cancellation: cancellation,
                    onRoute: { route in
                    Task { @MainActor in
                        rtcRouteStatus = rtcStatusText(route)
                    }
                }, onProgress: { present, total in
                    Task { @MainActor in
                        guard syncing && syncRunID == runID else { return }
                        transferPresent = present
                        transferTotal = total
                        transferProgressVisible = true
                    }
                })
            }
            let summary = try await operation.value
            originals = summary.originals
            conflicts = summary.conflicts
            history = summary.history
            result = "イベント \(summary.eventsAdded) 件、新規 \(summary.filesPublished) 件、更新 \(summary.filesUpdated) 件、削除 \(summary.filesRemoved) 件、変更なし \(summary.filesPresent) 件、保留 \(summary.filesBlocked) 件\n保護原本 \(summary.protectedFiles) 件 (\(summary.protectedBytes.formatted()) バイト)、未取得 \(summary.protectedMissing) 件\n履歴の保存容量 \(summary.historyBytes.formatted()) バイト、未取得 \(summary.historyMissing) 件"
            if summary.historyAckStatus == 0 {
                result += "\n履歴確認: 同期先を照合して署名済み"
            } else if summary.historyAckStatus == 11 {
                result += "\n履歴確認: 同期先の照合待ち"
            } else {
                result += "\n履歴確認: 保存エラー (\(summary.historyAckStatus))"
            }
        } catch SyncRunner.Failure.busy {
            result = "別の同期が進行中です。"
        } catch SyncRunner.Failure.permissionUnavailable {
            self.configFolder = nil
            originals = []
            conflicts = []
            history = []
            result = "接続設定フォルダーへのアクセスを失いました。もう一度選択してください。"
        } catch SyncCore.CoreError.pullFailedAfterRecovery(let status, let updated, let removed) {
            result = "保存済みの変更を反映しました（更新 \(updated) 件、削除 \(removed) 件）。\n" + pullFailureMessage(status)
        } catch SyncCore.CoreError.pullFailed(let status) {
            result = pullFailureMessage(status)
        } catch SyncCore.CoreError.pendingFailed(let status) {
            switch status {
            case 8: result = "古い同期状態が復元された可能性があります。共有元を変更せず、状態の復旧が必要です。"
            case 2: result = "接続設定または保存先を確認してください。"
            case 3: result = "保存領域にアクセスできないため、保存済みの変更を反映できませんでした。"
            case 12: result = "同期設定または受信先を読み込めませんでした（段階12）。接続設定と受信先の表示を確認してください。"
            case 16: result = "アプリ内の接続設定ファイルを開けませんでした（段階16）。既存データを消さずに原因を確認してください。"
            case 17: result = "受信先フォルダーを開けませんでした（段階17）。Filesアプリで受信先を確認してください。"
            case 13: result = "同期状態の排他ロックを開けませんでした（段階13）。アプリを再起動して確認してください。"
            case 14: result = "保存済み同期状態を開けませんでした（段階14）。既存データを消さずに原因を確認してください。"
            case 15: result = "保存済み変更の一覧を読めませんでした（段階15）。既存データを消さずに原因を確認してください。"
            default: result = "保存済みの変更を反映できませんでした。同期先を確認してください。"
            }
        } catch SyncCore.CoreError.snapshotFailed(let status) {
            switch status {
            case 8: result = "古い同期状態が復元された可能性があります。共有元を変更せず、状態の復旧が必要です。"
            default: result = "同期後の保護原本と履歴を読み込めませんでした。"
            }
        } catch is DecodingError {
            result = "保護原本の一覧を読み込めませんでした。"
        } catch SyncCore.CoreError.missingOriginalsReport {
            result = "保護原本の一覧を読み込めませんでした。"
        } catch {
            result = "同期先を開けませんでした。"
        }
    }

    private func recoverHistory() async {
        guard let configFolder, !syncing, phase == .active, !pickingFolder else { return }
        automaticSync = false
        syncing = true
        stopping = false
        result = "履歴を復旧中…"
        rtcRouteStatus = ""
        let cancellation = SyncCore.Cancellation()
        syncCancellation = cancellation
        let executionTime = SyncExecutionTime(cancellation: cancellation)
        defer {
            executionTime.end()
            syncing = false
            syncCancellation = nil
            stopping = false
        }
        do {
            let added = try await SyncRunner.shared.runRecovery(folder: configFolder,
                                                                 cancellation: cancellation) { route in
                Task { @MainActor in rtcRouteStatus = rtcStatusText(route) }
            }
            result = "署名済み履歴 \(added) 件を復旧しました。共有先ファイルは変更していません。続けて通常の同期を実行できます。"
        } catch SyncRunner.Failure.busy {
            result = "別の同期が進行中です。"
        } catch SyncRunner.Failure.permissionUnavailable {
            self.configFolder = nil
            result = "接続設定フォルダーを開けませんでした。もう一度選択してください。"
        } catch SyncCore.CoreError.pullFailed(let status) {
            result = pullFailureMessage(status)
        } catch {
            result = "履歴を復旧できませんでした。接続先と設定を確認してください。"
        }
    }

    private func previewRejoin() async {
        guard let configFolder, !syncing, phase == .active, !pickingFolder else { return }
        automaticSync = false
        syncing = true
        stopping = false
        result = "復帰基準と同期先を確認中…"
        rtcRouteStatus = ""
        let cancellation = SyncCore.Cancellation()
        syncCancellation = cancellation
        let executionTime = SyncExecutionTime(cancellation: cancellation)
        defer {
            executionTime.end()
            syncing = false
            syncCancellation = nil
            stopping = false
        }
        do {
            let preview = try await SyncRunner.shared.runRejoinPreview(
                folder: configFolder, cancellation: cancellation) { route in
                    Task { @MainActor in rtcRouteStatus = rtcStatusText(route) }
                }
            if cancellation.isCancelled() {
                result = "確認を中断しました。同期先は切り替えていません。"
                return
            }
            let paths = preview.differing_paths.prefix(5).map { $0.joined(separator: "/") }
            let sample = paths.isEmpty ? "" : "\n差分の例: " + paths.joined(separator: "、")
            result = "署名済みの復帰基準を確認しました。同期先との差分 \(preview.differing_paths.count) 件、基準より後のローカル履歴 \(preview.local_later_events) 件。\(sample)\n現在のファイルと同期状態は切り替えていません。"
        } catch SyncRunner.Failure.busy {
            result = "別の同期が進行中です。"
        } catch SyncRunner.Failure.permissionUnavailable {
            self.configFolder = nil
            result = "接続設定フォルダーを開けませんでした。もう一度選択してください。"
        } catch SyncCore.CoreError.rejoinPreviewFailed(let status) {
            result = pullFailureMessage(status)
        } catch {
            result = "復帰基準を確認できませんでした。接続先と設定を確認してください。"
        }
    }

    private func archiveRejoin() async {
        guard let configFolder, !syncing, phase == .active, !pickingFolder else { return }
        automaticSync = false
        syncing = true
        archiving = true
        rejoinProgress = "旧データを退避中…"
        stopping = false
        result = "復帰前のDBとファイルを退避中…"
        rtcRouteStatus = ""
        let cancellation = SyncCore.Cancellation()
        syncCancellation = cancellation
        let executionTime = SyncExecutionTime(cancellation: cancellation)
        defer {
            executionTime.end()
            syncing = false
            archiving = false
            rejoinProgress = ""
            syncCancellation = nil
            stopping = false
        }
        do {
            let output = try await SyncRunner.shared.runRejoinArchive(
                folder: configFolder, cancellation: cancellation) { route in
                    Task { @MainActor in rtcRouteStatus = rtcStatusText(route) }
                }
            rejoinArchivePath = output.path
            rejoinArchiveConfig = configFolder.path
            rejoinPreparedDestination = ""
            rejoinPreparedState = ""
            result = "旧DBと同期先を退避しました。「このiPhone内」→「P2P Sync」→「P2PSync Backups」→「\(output.lastPathComponent)」で確認できます。現在の同期先は切り替えていません。"
        } catch SyncRunner.Failure.busy {
            result = "別の同期が進行中です。"
        } catch SyncRunner.Failure.permissionUnavailable {
            self.configFolder = nil
            result = "接続設定フォルダーを開けませんでした。もう一度選択してください。"
        } catch SyncCore.CoreError.rejoinArchiveFailed(let status) {
            result = status == 2
                ? "復帰用の接続設定と保存済みの同期状態を確認してください。同期先は切り替えていません。"
                : "退避を完了できませんでした。" + pullFailureMessage(status) +
                    " 不完全なフォルダーがP2PSync Backupsに残る場合があります。"
        } catch {
            result = "退避を完了できませんでした。接続先と空き容量を確認してください。"
        }
    }

    private func stageRejoin() async {
        guard let configFolder, !syncing, phase == .active, !pickingFolder,
              rejoinArchiveConfig == configFolder.path, !rejoinArchivePath.isEmpty else { return }
        let archive = URL(fileURLWithPath: rejoinArchivePath, isDirectory: true)
        guard FileManager.default.fileExists(atPath: archive.path) else {
            result = "旧データの退避先が見つかりません。もう一度退避してください。"
            return
        }
        automaticSync = false
        syncing = true
        archiving = true
        rejoinProgress = "復帰用データを取得・検証中…"
        stopping = false
        result = "署名済み復帰データを取得・検証中…"
        rtcRouteStatus = ""
        let cancellation = SyncCore.Cancellation()
        syncCancellation = cancellation
        let executionTime = SyncExecutionTime(cancellation: cancellation)
        defer {
            executionTime.end()
            syncing = false
            archiving = false
            rejoinProgress = ""
            syncCancellation = nil
            stopping = false
        }
        do {
            let staged = try await SyncRunner.shared.runRejoinStage(
                folder: configFolder, archive: archive, cancellation: cancellation) { route in
                    Task { @MainActor in rtcRouteStatus = rtcStatusText(route) }
                }
            rejoinPreparedDestination = ""
            rejoinPreparedState = ""
            result = "復帰用データ \(staged.files) 件（\(staged.bytes.formatted()) バイト）を署名とSHA-256で検証しました。現在の同期先は切り替えていません。"
        } catch SyncRunner.Failure.busy {
            result = "別の同期が進行中です。"
        } catch SyncRunner.Failure.permissionUnavailable {
            self.configFolder = nil
            result = "接続設定フォルダーを開けませんでした。もう一度選択してください。"
        } catch SyncCore.CoreError.rejoinStageFailed(let status) {
            result = "復帰用データを検証できませんでした。" + pullFailureMessage(status) +
                " 旧データと取得済みの一部は残ります。"
        } catch {
            result = "復帰用データを検証できませんでした。接続先と空き容量を確認してください。"
        }
    }

    private func prepareRejoin() async {
        guard let configFolder, !syncing, phase == .active, !pickingFolder,
              rejoinArchiveConfig == configFolder.path, !rejoinArchivePath.isEmpty else { return }
        let archive = URL(fileURLWithPath: rejoinArchivePath, isDirectory: true)
        automaticSync = false
        syncing = true
        archiving = true
        rejoinProgress = "復帰先を準備中…"
        stopping = false
        result = "復帰先のファイルとDBを別フォルダーへ準備中…"
        let cancellation = SyncCore.Cancellation()
        syncCancellation = cancellation
        let executionTime = SyncExecutionTime(cancellation: cancellation)
        defer {
            executionTime.end()
            syncing = false
            archiving = false
            rejoinProgress = ""
            syncCancellation = nil
            stopping = false
        }
        do {
            let prepared = try await SyncRunner.shared.runRejoinPrepare(
                folder: configFolder, archive: archive, cancellation: cancellation)
            rejoinPreparedDestination = prepared.prepared_destination
            rejoinPreparedState = prepared.prepared_state
            result = "検証済みの復帰先を準備しました。旧データと現在の同期先は残っています。確認してから「復帰先に切り替える」を押してください。"
        } catch SyncRunner.Failure.busy {
            result = "別の同期が進行中です。"
        } catch SyncRunner.Failure.permissionUnavailable {
            self.configFolder = nil
            result = "接続設定フォルダーを開けませんでした。もう一度選択してください。"
        } catch SyncCore.CoreError.rejoinPrepareFailed(let status) {
            result = "復帰先を準備できませんでした。" + pullFailureMessage(status) +
                " 現在の同期先は変更していません。"
        } catch {
            result = "復帰先を準備できませんでした。設定、旧データと空き容量を確認してください。"
        }
    }

    private func switchRejoin(resume: Bool) async {
        guard let configFolder, !syncing, phase == .active, !pickingFolder else { return }
        if !resume && (rejoinArchiveConfig != configFolder.path || rejoinArchivePath.isEmpty ||
                       rejoinPreparedDestination.isEmpty || rejoinPreparedState.isEmpty) { return }
        automaticSync = false
        syncing = true
        archiving = true
        rejoinProgress = resume ? "中断した復帰を再開中…" : "復帰先へ切り替え中…"
        stopping = false
        result = resume ? "中断した復帰を検証して再開中…" : "旧データを残して復帰先へ切り替え中…"
        let cancellation = SyncCore.Cancellation()
        syncCancellation = cancellation
        let executionTime = SyncExecutionTime(cancellation: cancellation)
        defer {
            executionTime.end()
            syncing = false
            archiving = false
            rejoinProgress = ""
            syncCancellation = nil
            stopping = false
        }
        do {
            let switched = try await SyncRunner.shared.runRejoinSwitch(
                folder: configFolder,
                archive: resume ? nil : URL(fileURLWithPath: rejoinArchivePath, isDirectory: true),
                preparedDestination: resume ? nil : URL(fileURLWithPath: rejoinPreparedDestination, isDirectory: true),
                preparedState: resume ? nil : URL(fileURLWithPath: rejoinPreparedState, isDirectory: true),
                resume: resume, cancellation: cancellation)
            rejoinArchivePath = ""
            rejoinArchiveConfig = ""
            rejoinPreparedDestination = ""
            rejoinPreparedState = ""
            result = "復帰先への切り替えが完了しました。旧同期先: \(switched.old_destination)\n旧DB: \(switched.old_state)\n旧データを確認してから通常の同期を再開できます。"
        } catch SyncRunner.Failure.busy {
            result = "別の同期が進行中です。"
        } catch SyncRunner.Failure.permissionUnavailable {
            self.configFolder = nil
            result = "接続設定フォルダーを開けませんでした。もう一度選択してください。"
        } catch SyncCore.CoreError.rejoinSwitchFailed(let status) {
            result = "復帰先へ切り替えられませんでした。" + pullFailureMessage(status) +
                " 中断途中なら「中断した復帰を再開」を使ってください。旧データは削除していません。"
        } catch SyncCore.CoreError.rejoinResumeFailed(let status) {
            result = "復帰を再開できませんでした。" + pullFailureMessage(status) +
                " 旧データは削除していません。"
        } catch {
            result = "復帰先への切り替えを完了できませんでした。旧データは削除していません。"
        }
    }

    private func pullFailureMessage(_ status: Int32) -> String {
        switch status {
        case 1, 2: return "接続設定または保存先を確認してください。"
        case 3: return "設定ファイルや保存領域にアクセスできませんでした。"
        case 4: return "TLS 証明書または秘密鍵を読み込めませんでした。"
        case 7: return "同期を中断しました。次回は保存済みのデータを再利用します。"
        case 8: return "古い同期状態が復元された可能性があります。共有元を変更せず、状態の復旧が必要です。"
        case 10: return "この端末の同期履歴は接続先の保持範囲より古いため、同期を停止しました。再初期同期が必要です。"
        default: return "同期に失敗しました。接続先、証明書、同期先を確認してください。"
        }
    }
}
