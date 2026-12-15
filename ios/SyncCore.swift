import CP2PSync
import Foundation

enum SyncCore {
    final class Cancellation: @unchecked Sendable {
        private let lock = NSLock()
        private var cancelled = false

        func cancel() {
            lock.lock()
            defer { lock.unlock() }
            cancelled = true
        }

        func isCancelled() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            return cancelled
        }
    }

    enum CoreError: Error {
        case incompatibleABI(UInt32)
        case hashingFailed(Int32)
        case pullFailed(Int32)
        case rejoinPreviewFailed(Int32)
        case rejoinArchiveFailed(Int32)
        case rejoinStageFailed(Int32)
        case rejoinPrepareFailed(Int32)
        case rejoinSwitchFailed(Int32)
        case rejoinResumeFailed(Int32)
        case pullFailedAfterRecovery(Int32, UInt64, UInt64)
        case missingOriginalsReport
        case writerFailed(Int32)
        case missingWriterReport
        case pendingFailed(Int32)
        case snapshotFailed(Int32)
        case coordinatedPathChanged
        case missingPendingDestination
        case rtcFailed(Int32)
        case joinFailed(Int32)
    }

    struct CreatedShare: Decodable, Sendable {
        let share: String
        let peer: String
        let authority: String
        let display_name: String
        let server_configuration: String
    }

    static func createShare(output: URL, displayName: String) throws -> CreatedShare {
        let folder = Array(output.path.utf8)
        let name = Array(displayName.utf8)
        var report = WriterReportContext(json: nil)
        let status = withUnsafeMutablePointer(to: &report) { context in
            folder.withUnsafeBufferPointer { folderBytes in
                name.withUnsafeBufferPointer { nameBytes in
                    p2p_sync_create_share_v1(
                        folderBytes.baseAddress, folderBytes.count,
                        nameBytes.baseAddress, nameBytes.count,
                        { context, data, length in
                            guard let context, let data else { return }
                            context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                Data(bytes: data, count: length)
                        }, UnsafeMutableRawPointer(context))
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode(CreatedShare.self, from: json)
    }

    struct StartedJoin: Decodable, Sendable {
        let peer: String
        let share: String
        let role: String
        let draft_directory: String
    }

    struct JoinedShare: Decodable, Sendable {
        let share: String
        let peer: String
        let role: String
        let generation: UInt64
        let direct_configuration: String
        let server_configuration: String
    }

    struct IssuedJoinKey: Decodable, Sendable {
        let key: String
        let room: String
    }

    struct JoinReadiness: Decodable, Sendable {
        let ready: Bool
        let missing: [String]
        let existing: [String]
    }

    static func issueJoinKey(configuration: URL, writer: Bool) throws -> IssuedJoinKey {
        let bytes = Array(configuration.path.utf8)
        var report = WriterReportContext(json: nil)
        let result = withUnsafeMutablePointer(to: &report) { context in
            bytes.withUnsafeBufferPointer { config in
                p2p_sync_join_issue_v1(config.baseAddress, config.count, writer ? 1 : 0, 600,
                    { context, data, length in
                        guard let context, let data else { return }
                        context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                            Data(bytes: data, count: length)
                    }, UnsafeMutableRawPointer(context))
            }
        }
        guard result == P2P_SYNC_OK else { throw CoreError.joinFailed(result) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode(IssuedJoinKey.self, from: json)
    }

    static func abandonUnpreparedJoin(configuration: URL, room: String) throws {
        let configBytes = Array(configuration.path.utf8)
        let roomBytes = Array(room.utf8)
        let result = configBytes.withUnsafeBufferPointer { config in
            roomBytes.withUnsafeBufferPointer { room in
                p2p_sync_join_abandon_unprepared_v1(config.baseAddress, config.count,
                    room.baseAddress, room.count)
            }
        }
        guard result == P2P_SYNC_OK else { throw CoreError.joinFailed(result) }
    }

    static func joinReadiness(configuration: URL, state: URL, room: String) throws -> JoinReadiness {
        let a = Array(configuration.path.utf8)
        let b = Array(state.path.utf8)
        let c = Array(room.utf8)
        var report = WriterReportContext(json: nil)
        let result = withUnsafeMutablePointer(to: &report) { context in
            a.withUnsafeBufferPointer { config in
                b.withUnsafeBufferPointer { stateBytes in
                    c.withUnsafeBufferPointer { roomBytes in
                        p2p_sync_join_readiness_v1(config.baseAddress, config.count,
                            stateBytes.baseAddress, stateBytes.count,
                            roomBytes.baseAddress, roomBytes.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                    Data(bytes: data, count: length)
                            }, UnsafeMutableRawPointer(context))
                    }
                }
            }
        }
        guard result == P2P_SYNC_OK else { throw CoreError.joinFailed(result) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode(JoinReadiness.self, from: json)
    }

    static func revocationReadiness(configuration: URL, state: URL,
                                    removedPeer: String) throws -> JoinReadiness {
        let a = Array(configuration.path.utf8)
        let b = Array(state.path.utf8)
        let c = Array(removedPeer.utf8)
        var report = WriterReportContext(json: nil)
        let result = withUnsafeMutablePointer(to: &report) { context in
            a.withUnsafeBufferPointer { config in
                b.withUnsafeBufferPointer { stateBytes in
                    c.withUnsafeBufferPointer { removed in
                        p2p_sync_revoke_readiness_v1(config.baseAddress, config.count,
                            stateBytes.baseAddress, stateBytes.count,
                            removed.baseAddress, removed.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                    Data(bytes: data, count: length)
                            }, UnsafeMutableRawPointer(context))
                    }
                }
            }
        }
        guard result == P2P_SYNC_OK else { throw CoreError.joinFailed(result) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode(JoinReadiness.self, from: json)
    }

    static func activateRevocation(configuration: URL, state: URL,
                                   removedPeer: String) throws -> URL {
        let a = Array(configuration.path.utf8)
        let b = Array(state.path.utf8)
        let c = Array(removedPeer.utf8)
        var report = WriterReportContext(json: nil)
        let result = withUnsafeMutablePointer(to: &report) { context in
            a.withUnsafeBufferPointer { config in
                b.withUnsafeBufferPointer { stateBytes in
                    c.withUnsafeBufferPointer { removed in
                        p2p_sync_revoke_activate_v1(config.baseAddress, config.count,
                            stateBytes.baseAddress, stateBytes.count,
                            removed.baseAddress, removed.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                    Data(bytes: data, count: length)
                            }, UnsafeMutableRawPointer(context))
                    }
                }
            }
        }
        guard result == P2P_SYNC_OK else { throw CoreError.joinFailed(result) }
        guard let json = report.json, let path = try? JSONDecoder().decode(String.self, from: json)
            else { throw CoreError.missingWriterReport }
        return URL(fileURLWithPath: path)
    }

    static func serveRevocation(configuration: URL, state: URL, removedPeer: String,
                                peer: String, cancellation: Cancellation,
                                onStatus: @escaping @Sendable (String) -> Void) throws {
        let a = Array(configuration.path.utf8)
        let b = Array(state.path.utf8)
        let c = Array(removedPeer.utf8)
        let d = Array(peer.utf8)
        var callbacks = RTCContext(cancellation: cancellation, onStatus: onStatus)
        let result = withUnsafeMutablePointer(to: &callbacks) { context in
            a.withUnsafeBufferPointer { config in
                b.withUnsafeBufferPointer { stateBytes in
                    c.withUnsafeBufferPointer { removed in
                        d.withUnsafeBufferPointer { peerBytes in
                            p2p_sync_revoke_serve_existing_v1(config.baseAddress, config.count,
                                stateBytes.baseAddress, stateBytes.count,
                                removed.baseAddress, removed.count,
                                peerBytes.baseAddress, peerBytes.count,
                                { context, data, length in
                                    guard let context, let data else { return }
                                    let callbacks = context.assumingMemoryBound(to: RTCContext.self).pointee
                                    if let message = String(data: Data(bytes: data, count: length), encoding: .utf8) {
                                        callbacks.onStatus(message)
                                    }
                                }, { context in
                                    guard let context else { return 0 }
                                    return context.assumingMemoryBound(to: RTCContext.self)
                                        .pointee.cancellation.isCancelled() ? 1 : 0
                                }, UnsafeMutableRawPointer(context))
                        }
                    }
                }
            }
        }
        guard result == P2P_SYNC_OK else { throw CoreError.joinFailed(result) }
    }

    static func activateJoin(configuration: URL, state: URL, room: String) throws -> URL {
        let a = Array(configuration.path.utf8)
        let b = Array(state.path.utf8)
        let c = Array(room.utf8)
        var report = WriterReportContext(json: nil)
        let result = withUnsafeMutablePointer(to: &report) { context in
            a.withUnsafeBufferPointer { config in
                b.withUnsafeBufferPointer { stateBytes in
                    c.withUnsafeBufferPointer { roomBytes in
                        p2p_sync_join_activate_v1(config.baseAddress, config.count,
                            stateBytes.baseAddress, stateBytes.count,
                            roomBytes.baseAddress, roomBytes.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                    Data(bytes: data, count: length)
                            }, UnsafeMutableRawPointer(context))
                    }
                }
            }
        }
        guard result == P2P_SYNC_OK else { throw CoreError.joinFailed(result) }
        guard let json = report.json, let path = try? JSONDecoder().decode(String.self, from: json)
            else { throw CoreError.missingWriterReport }
        return URL(fileURLWithPath: path)
    }

    static func serveJoin(configuration: URL, state: URL, room: String,
                          cancellation: Cancellation,
                          onStatus: @escaping @Sendable (String) -> Void) throws {
        let a = Array(configuration.path.utf8)
        let b = Array(state.path.utf8)
        let c = Array(room.utf8)
        var callbacks = RTCContext(cancellation: cancellation, onStatus: onStatus)
        let result = withUnsafeMutablePointer(to: &callbacks) { context in
            a.withUnsafeBufferPointer { config in
                b.withUnsafeBufferPointer { stateBytes in
                    c.withUnsafeBufferPointer { roomBytes in
                        p2p_sync_join_serve_v1(config.baseAddress, config.count,
                            stateBytes.baseAddress, stateBytes.count,
                            roomBytes.baseAddress, roomBytes.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                let callbacks = context.assumingMemoryBound(to: RTCContext.self).pointee
                                if let message = String(data: Data(bytes: data, count: length), encoding: .utf8) {
                                    callbacks.onStatus(message)
                                }
                            }, { context in
                                guard let context else { return 0 }
                                return context.assumingMemoryBound(to: RTCContext.self)
                                    .pointee.cancellation.isCancelled() ? 1 : 0
                            }, UnsafeMutableRawPointer(context))
                    }
                }
            }
        }
        guard result == P2P_SYNC_OK else { throw CoreError.joinFailed(result) }
    }

    static func serveExistingJoin(configuration: URL, state: URL, room: String, peer: String,
                                  cancellation: Cancellation,
                                  onStatus: @escaping @Sendable (String) -> Void) throws {
        let a = Array(configuration.path.utf8)
        let b = Array(state.path.utf8)
        let c = Array(room.utf8)
        let d = Array(peer.utf8)
        var callbacks = RTCContext(cancellation: cancellation, onStatus: onStatus)
        let result = withUnsafeMutablePointer(to: &callbacks) { context in
            a.withUnsafeBufferPointer { config in
                b.withUnsafeBufferPointer { stateBytes in
                    c.withUnsafeBufferPointer { roomBytes in
                        d.withUnsafeBufferPointer { peerBytes in
                            p2p_sync_join_serve_existing_v1(config.baseAddress, config.count,
                                stateBytes.baseAddress, stateBytes.count,
                                roomBytes.baseAddress, roomBytes.count,
                                peerBytes.baseAddress, peerBytes.count,
                                { context, data, length in
                                    guard let context, let data else { return }
                                    let callbacks = context.assumingMemoryBound(to: RTCContext.self).pointee
                                    if let message = String(data: Data(bytes: data, count: length), encoding: .utf8) {
                                        callbacks.onStatus(message)
                                    }
                                }, { context in
                                    guard let context else { return 0 }
                                    return context.assumingMemoryBound(to: RTCContext.self)
                                        .pointee.cancellation.isCancelled() ? 1 : 0
                                }, UnsafeMutableRawPointer(context))
                        }
                    }
                }
            }
        }
        guard result == P2P_SYNC_OK else { throw CoreError.joinFailed(result) }
    }

    static func notifyNewJoin(previous: URL, current: URL, state: URL, room: String,
                              cancellation: Cancellation,
                              onStatus: @escaping @Sendable (String) -> Void) throws {
        let a = Array(previous.path.utf8)
        let b = Array(current.path.utf8)
        let c = Array(state.path.utf8)
        let d = Array(room.utf8)
        var callbacks = RTCContext(cancellation: cancellation, onStatus: onStatus)
        let result = withUnsafeMutablePointer(to: &callbacks) { context in
            a.withUnsafeBufferPointer { previousBytes in
                b.withUnsafeBufferPointer { currentBytes in
                    c.withUnsafeBufferPointer { stateBytes in
                        d.withUnsafeBufferPointer { roomBytes in
                            p2p_sync_join_serve_activation_v1(previousBytes.baseAddress, previousBytes.count,
                                currentBytes.baseAddress, currentBytes.count,
                                stateBytes.baseAddress, stateBytes.count,
                                roomBytes.baseAddress, roomBytes.count,
                                { context, data, length in
                                    guard let context, let data else { return }
                                    let callbacks = context.assumingMemoryBound(to: RTCContext.self).pointee
                                    if let message = String(data: Data(bytes: data, count: length), encoding: .utf8) {
                                        callbacks.onStatus(message)
                                    }
                                }, { context in
                                    guard let context else { return 0 }
                                    return context.assumingMemoryBound(to: RTCContext.self)
                                        .pointee.cancellation.isCancelled() ? 1 : 0
                                }, UnsafeMutableRawPointer(context))
                        }
                    }
                }
            }
        }
        guard result == P2P_SYNC_OK else { throw CoreError.joinFailed(result) }
    }

    static func notifyExistingJoin(configuration: URL, state: URL, peer: String,
                                   cancellation: Cancellation,
                                   onStatus: @escaping @Sendable (String) -> Void) throws {
        let a = Array(configuration.path.utf8)
        let b = Array(state.path.utf8)
        let c = Array(peer.utf8)
        var callbacks = RTCContext(cancellation: cancellation, onStatus: onStatus)
        let result = withUnsafeMutablePointer(to: &callbacks) { context in
            a.withUnsafeBufferPointer { config in
                b.withUnsafeBufferPointer { stateBytes in
                    c.withUnsafeBufferPointer { peerBytes in
                        p2p_sync_join_notify_existing_v1(config.baseAddress, config.count,
                            stateBytes.baseAddress, stateBytes.count,
                            peerBytes.baseAddress, peerBytes.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                let callbacks = context.assumingMemoryBound(to: RTCContext.self).pointee
                                if let message = String(data: Data(bytes: data, count: length), encoding: .utf8) {
                                    callbacks.onStatus(message)
                                }
                            }, { context in
                                guard let context else { return 0 }
                                return context.assumingMemoryBound(to: RTCContext.self)
                                    .pointee.cancellation.isCancelled() ? 1 : 0
                            }, UnsafeMutableRawPointer(context))
                    }
                }
            }
        }
        guard result == P2P_SYNC_OK else { throw CoreError.joinFailed(result) }
    }

    struct PeerList: Decodable, Sendable {
        let generation: UInt64
        let peers: [PeerEntry]
    }

    struct PeerEntry: Decodable, Identifiable, Sendable {
        let peer: String
        let display_name: String
        let label: String
        let role: String
        let local: Bool
        let connected: Bool?
        let last_sync: PeerLastSync?
        let last_pull: PeerLastSync?
        var id: String { peer }
    }

    struct PeerLastSync: Decodable, Sendable {
        let at_unix: Int64
        let succeeded: Bool
    }

    static func listPeers(configuration: URL) throws -> PeerList {
        let bytes = Array(configuration.path.utf8)
        var report = WriterReportContext(json: nil)
        let result = withUnsafeMutablePointer(to: &report) { context in
            bytes.withUnsafeBufferPointer { config in
                p2p_sync_join_peers_v1(config.baseAddress, config.count,
                    { context, data, length in
                        guard let context, let data else { return }
                        context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                            Data(bytes: data, count: length)
                    }, UnsafeMutableRawPointer(context))
            }
        }
        guard result == P2P_SYNC_OK else { throw CoreError.joinFailed(result) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode(PeerList.self, from: json)
    }

    static func setLocalPeerName(configuration: URL, peer: String, name: String) throws {
        let configBytes = Array(configuration.path.utf8)
        let peerBytes = Array(peer.utf8)
        let nameBytes = Array(name.utf8)
        let result = configBytes.withUnsafeBufferPointer { config in
            peerBytes.withUnsafeBufferPointer { member in
                nameBytes.withUnsafeBufferPointer { display in
                    p2p_sync_join_set_local_name_v1(config.baseAddress, config.count,
                        member.baseAddress, member.count, display.baseAddress, display.count)
                }
            }
        }
        guard result == P2P_SYNC_OK else { throw CoreError.joinFailed(result) }
    }

    static func beginJoin(key: String, displayName: String, output: URL) throws -> StartedJoin {
        let keyBytes = Array(key.utf8)
        let nameBytes = Array(displayName.utf8)
        let outputBytes = Array(output.path.utf8)
        var report = WriterReportContext(json: nil)
        let status = withUnsafeMutablePointer(to: &report) { context in
            keyBytes.withUnsafeBufferPointer { key in
                nameBytes.withUnsafeBufferPointer { name in
                    outputBytes.withUnsafeBufferPointer { destination in
                        p2p_sync_join_begin_v1(key.baseAddress, key.count,
                            name.baseAddress, name.count,
                            destination.baseAddress, destination.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                    Data(bytes: data, count: length)
                            }, UnsafeMutableRawPointer(context))
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.joinFailed(status) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode(StartedJoin.self, from: json)
    }

    static func fetchJoin(draft: URL, output: URL, cancellation: Cancellation,
                          onStatus: @escaping @Sendable (String) -> Void) throws {
        let draftBytes = Array(draft.path.utf8)
        let outputBytes = Array(output.path.utf8)
        var callbacks = RTCContext(cancellation: cancellation, onStatus: onStatus)
        let status = withUnsafeMutablePointer(to: &callbacks) { context in
            draftBytes.withUnsafeBufferPointer { source in
                outputBytes.withUnsafeBufferPointer { destination in
                    p2p_sync_join_fetch_v1(source.baseAddress, source.count,
                        destination.baseAddress, destination.count,
                        { context, data, length in
                            guard let context, let data else { return }
                            let callbacks = context.assumingMemoryBound(to: RTCContext.self).pointee
                            if let value = String(data: Data(bytes: data, count: length), encoding: .utf8) {
                                callbacks.onStatus(value)
                            }
                        }, { context in
                            guard let context else { return 0 }
                            return context.assumingMemoryBound(to: RTCContext.self)
                                .pointee.cancellation.isCancelled() ? 1 : 0
                        }, UnsafeMutableRawPointer(context))
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.joinFailed(status) }
    }

    static func acceptJoin(draft: URL, package: URL, output: URL) throws -> JoinedShare {
        let draftBytes = Array(draft.path.utf8)
        let packageBytes = Array(package.path.utf8)
        let outputBytes = Array(output.path.utf8)
        var report = WriterReportContext(json: nil)
        let status = withUnsafeMutablePointer(to: &report) { context in
            draftBytes.withUnsafeBufferPointer { source in
                packageBytes.withUnsafeBufferPointer { package in
                    outputBytes.withUnsafeBufferPointer { destination in
                        p2p_sync_join_accept_v1(source.baseAddress, source.count,
                            package.baseAddress, package.count,
                            destination.baseAddress, destination.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                    Data(bytes: data, count: length)
                            }, UnsafeMutableRawPointer(context))
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.joinFailed(status) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode(JoinedShare.self, from: json)
    }

    static func confirmJoinActivation(draft: URL, joined: URL, state: URL,
                                      cancellation: Cancellation,
                                      onStatus: @escaping @Sendable (String) -> Void) throws {
        let a = Array(draft.path.utf8)
        let b = Array(joined.path.utf8)
        let c = Array(state.path.utf8)
        var callbacks = RTCContext(cancellation: cancellation, onStatus: onStatus)
        let result = withUnsafeMutablePointer(to: &callbacks) { context in
            a.withUnsafeBufferPointer { draftBytes in
                b.withUnsafeBufferPointer { joinedBytes in
                    c.withUnsafeBufferPointer { stateBytes in
                        p2p_sync_join_confirm_activation_v1(draftBytes.baseAddress, draftBytes.count,
                            joinedBytes.baseAddress, joinedBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                let callbacks = context.assumingMemoryBound(to: RTCContext.self).pointee
                                if let message = String(data: Data(bytes: data, count: length), encoding: .utf8) {
                                    callbacks.onStatus(message)
                                }
                            }, { context in
                                guard let context else { return 0 }
                                return context.assumingMemoryBound(to: RTCContext.self)
                                    .pointee.cancellation.isCancelled() ? 1 : 0
                            }, UnsafeMutableRawPointer(context))
                    }
                }
            }
        }
        guard result == P2P_SYNC_OK else { throw CoreError.joinFailed(result) }
    }

    struct StagedExistingJoin: Decodable, Sendable {
        let server_configuration: String
        let direct_configuration: String
        let generation: UInt64
        let activated: Bool
    }

    private final class ExistingJoinContext: @unchecked Sendable {
        let cancellation: Cancellation
        let onStatus: @Sendable (String) -> Void
        private let lock = NSLock()
        private var captured: Data?

        init(cancellation: Cancellation, onStatus: @escaping @Sendable (String) -> Void) {
            self.cancellation = cancellation
            self.onStatus = onStatus
        }

        func capture(_ data: Data) {
            lock.lock()
            captured = data
            lock.unlock()
        }

        var json: Data? {
            lock.lock()
            defer { lock.unlock() }
            return captured
        }
    }

    static func fetchExistingJoin(configuration: URL, state: URL, output: URL,
                                  cancellation: Cancellation,
                                  onStatus: @escaping @Sendable (String) -> Void) throws -> StagedExistingJoin {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let destination = Array(output.path.utf8)
        var callbacks = ExistingJoinContext(cancellation: cancellation, onStatus: onStatus)
        let status = withUnsafeMutablePointer(to: &callbacks) { context in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    destination.withUnsafeBufferPointer { destinationBytes in
                        p2p_sync_join_fetch_existing_v1(configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            destinationBytes.baseAddress, destinationBytes.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                let callbacks = context.assumingMemoryBound(to: ExistingJoinContext.self).pointee
                                if let message = String(data: Data(bytes: data, count: length), encoding: .utf8) {
                                    callbacks.onStatus(message)
                                }
                            }, { context in
                                guard let context else { return 0 }
                                return context.assumingMemoryBound(to: ExistingJoinContext.self)
                                    .pointee.cancellation.isCancelled() ? 1 : 0
                            }, { context, data, length in
                                guard let context, let data else { return }
                                context.assumingMemoryBound(to: ExistingJoinContext.self)
                                    .pointee.capture(Data(bytes: data, count: length))
                            }, UnsafeMutableRawPointer(context))
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.joinFailed(status) }
        guard let json = callbacks.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode(StagedExistingJoin.self, from: json)
    }

    static func applyExistingJoin(previous: URL, staged: URL, state: URL,
                                  cancellation: Cancellation,
                                  onStatus: @escaping @Sendable (String) -> Void) throws {
        let previousBytes = Array(previous.path.utf8)
        let stagedBytes = Array(staged.path.utf8)
        let storage = Array(state.path.utf8)
        var callbacks = RTCContext(cancellation: cancellation, onStatus: onStatus)
        let status = withUnsafeMutablePointer(to: &callbacks) { context in
            previousBytes.withUnsafeBufferPointer { previous in
                stagedBytes.withUnsafeBufferPointer { staged in
                    storage.withUnsafeBufferPointer { stateBytes in
                        p2p_sync_join_apply_existing_v1(previous.baseAddress, previous.count,
                            staged.baseAddress, staged.count,
                            stateBytes.baseAddress, stateBytes.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                let callbacks = context.assumingMemoryBound(to: RTCContext.self).pointee
                                if let message = String(data: Data(bytes: data, count: length), encoding: .utf8) {
                                    callbacks.onStatus(message)
                                }
                            }, { context in
                                guard let context else { return 0 }
                                return context.assumingMemoryBound(to: RTCContext.self)
                                    .pointee.cancellation.isCancelled() ? 1 : 0
                            }, UnsafeMutableRawPointer(context))
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.joinFailed(status) }
    }

    private struct RTCContext {
        let cancellation: Cancellation
        let onStatus: @Sendable (String) -> Void
    }

    static func runRTCBridge(configuration: URL, cancellation: Cancellation,
                             onStatus: @escaping @Sendable (String) -> Void) throws {
        let config = Array(configuration.path.utf8)
        let selected = UserDefaults.standard.integer(forKey: "relayLimitMiB")
        let limitMiB = [10, 100, 500, 1024, 5120, 10240].contains(selected) ? selected : 100
        let limitBytes = UInt64(limitMiB) * 1024 * 1024
        var callbacks = RTCContext(cancellation: cancellation, onStatus: onStatus)
        let status = withUnsafeMutablePointer(to: &callbacks) { context in
            config.withUnsafeBufferPointer { bytes in
                p2p_sync_rtc_bridge_run_v2(bytes.baseAddress, bytes.count, limitBytes,
                    { context, data, length in
                        guard let context, let data else { return }
                        let callbacks = context.assumingMemoryBound(to: RTCContext.self).pointee
                        if let value = String(data: Data(bytes: data, count: length), encoding: .utf8) {
                            callbacks.onStatus(value)
                        }
                    },
                    { context in
                        guard let context else { return 0 }
                        return context.assumingMemoryBound(to: RTCContext.self)
                            .pointee.cancellation.isCancelled() ? 1 : 0
                    }, UnsafeMutableRawPointer(context))
            }
        }
        guard status == P2P_SYNC_OK || status == 7 else { throw CoreError.rtcFailed(status) }
    }

    static var abiVersion: UInt32 { p2p_sync_abi_version() }

    static func sha256(_ data: Data) throws -> [UInt8] {
        let version = abiVersion
        guard version == 1 else { throw CoreError.incompatibleABI(version) }

        var digest = [UInt8](repeating: 0, count: Int(P2P_SYNC_SHA256_SIZE))
        let result = data.withUnsafeBytes { input in
            digest.withUnsafeMutableBufferPointer { output in
                p2p_sync_sha256(
                    input.bindMemory(to: UInt8.self).baseAddress, input.count,
                    output.baseAddress, output.count
                )
            }
        }
        guard result == P2P_SYNC_OK else { throw CoreError.hashingFailed(result) }
        return digest
    }

    struct ProtectedOriginal: Decodable, Identifiable, Sendable {
        struct WaitingPeer: Decodable, Identifiable, Sendable {
            enum State: String, Decodable, Sendable {
                case confirmation
                case events
            }

            let peer: String
            let state: State
            var id: String { peer }
        }

        let hash: [UInt8]
        let names: [String]
        let bytes: UInt64?
        let conflict: Bool
        let waiting: [WaitingPeer]

        var id: [UInt8] { hash }
    }

    struct PullSummary: Sendable {
        let eventsAdded: UInt64
        let filesPublished: UInt64
        let filesPresent: UInt64
        let filesBlocked: UInt64
        let filesUpdated: UInt64
        let filesRemoved: UInt64
        let protectedFiles: UInt64
        let protectedBytes: UInt64
        let protectedMissing: UInt64
        let originals: [ProtectedOriginal]
        let conflicts: [FileConflict]
        let history: [HistoryEntry]
        let historyBytes: UInt64
        let historyMissing: UInt64
        let historyAckStatus: Int32
    }

    struct RejoinPreview: Decodable, Sendable {
        let local_frontier_peers: Int
        let baseline_frontier_peers: Int
        let local_later_events: Int
        let differing_paths: [[String]]
        let local_prefix_verified: Bool
    }

    struct StagedReceiverRejoin: Decodable, Sendable {
        let files: Int
        let bytes: UInt64
    }

    struct PreparedReceiverRejoin: Decodable, Sendable {
        let prepared_destination: String
        let prepared_state: String
    }

    struct ReceiverSwitchResult: Decodable, Sendable {
        let old_destination: String
        let old_state: String
    }

    private struct PendingFile: Codable {
        enum Kind: String, Codable, Equatable {
            case update, delete, move
        }
        let object: String
        let kind: Kind
        let source: [String]
        let destination: [String]?
    }

    private struct PendingCounts {
        var updated: UInt64 = 0
        var removed: UInt64 = 0
        var blocked: UInt64 = 0
    }

    private static func pendingFiles(configuration: URL, state: URL, destination: URL) throws -> [PendingFile] {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let output = Array(destination.path.utf8)
        var context = PullContext(cancellation: Cancellation(), json: nil)
        let status = withUnsafeMutablePointer(to: &context) { pointer in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    output.withUnsafeBufferPointer { outputBytes in
                        p2p_sync_ios_pending_v1(
                            configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            outputBytes.baseAddress, outputBytes.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                context.assumingMemoryBound(to: PullContext.self).pointee.json =
                                    Data(bytes: data, count: length)
                            }, UnsafeMutableRawPointer(pointer)
                        )
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.pendingFailed(status) }
        guard let json = context.json else { throw CoreError.missingOriginalsReport }
        return try JSONDecoder().decode([PendingFile].self, from: json)
    }

    private static func pendingURL(root: URL, components: [String]) throws -> URL {
        guard !components.isEmpty else { throw CoreError.coordinatedPathChanged }
        var url = root
        for component in components {
            guard !component.isEmpty, component != ".", component != "..",
                  !component.contains("/"), !component.contains("\\"), !component.contains("\0") else {
                throw CoreError.coordinatedPathChanged
            }
            url.appendPathComponent(component)
        }
        return url
    }

    private static func applyPending(_ item: PendingFile, configuration: URL, state: URL,
                                     destination: URL) throws -> Int32 {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let output = Array(destination.path.utf8)
        let reviewed = Array(try JSONEncoder().encode(item))
        var outcome: Int32 = 0
        let status = config.withUnsafeBufferPointer { configBytes in
            storage.withUnsafeBufferPointer { stateBytes in
                output.withUnsafeBufferPointer { outputBytes in
                    reviewed.withUnsafeBufferPointer { reviewBytes in
                        p2p_sync_ios_apply_v1(
                            configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            outputBytes.baseAddress, outputBytes.count,
                            reviewBytes.baseAddress, reviewBytes.count, &outcome
                        )
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.pendingFailed(status) }
        return outcome
    }

    private static func recoverPending(configuration: URL, state: URL, destination: URL,
                                       cancellation: Cancellation) throws -> PendingCounts {
        var counts = PendingCounts()
        for item in try pendingFiles(configuration: configuration, state: state, destination: destination) {
            if cancellation.isCancelled() { break }
            let source = try pendingURL(root: destination, components: item.source)
            let coordinator = NSFileCoordinator(filePresenter: nil)
            var coordinationError: NSError?
            var operationError: Error?
            var outcome: Int32?
            if item.kind == .move {
                guard let components = item.destination else { throw CoreError.missingPendingDestination }
                let target = try pendingURL(root: destination, components: components)
                coordinator.coordinate(writingItemAt: source, options: .forMoving,
                                       writingItemAt: target, options: [], error: &coordinationError) {
                    actualSource, actualTarget in
                    guard actualSource.standardizedFileURL == source.standardizedFileURL,
                          actualTarget.standardizedFileURL == target.standardizedFileURL else {
                        operationError = CoreError.coordinatedPathChanged
                        return
                    }
                    do {
                        outcome = try applyPending(item, configuration: configuration,
                                                   state: state, destination: destination)
                    } catch { operationError = error }
                }
            } else {
                let options: NSFileCoordinator.WritingOptions = item.kind == .delete ? .forDeleting : .forReplacing
                coordinator.coordinate(writingItemAt: source, options: options,
                                       error: &coordinationError) { actualSource in
                    guard actualSource.standardizedFileURL == source.standardizedFileURL else {
                        operationError = CoreError.coordinatedPathChanged
                        return
                    }
                    do {
                        outcome = try applyPending(item, configuration: configuration,
                                                   state: state, destination: destination)
                    } catch { operationError = error }
                }
            }
            if let error = operationError as? CoreError,
               case .pendingFailed(8) = error { throw error }
            if coordinationError != nil || operationError != nil {
                counts.blocked += 1
            } else if outcome == 1 || outcome == 2 {
                if item.kind == .delete { counts.removed += 1 } else { counts.updated += 1 }
            } else if outcome != 0 {
                counts.blocked += 1
            }
        }
        return counts
    }

    private static func receiverSnapshot(configuration: URL, state: URL, destination: URL)
        throws -> (p2p_sync_pull_summary_v3, SyncDetails) {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let output = Array(destination.path.utf8)
        var summary = p2p_sync_pull_summary_v3()
        var context = PullContext(cancellation: Cancellation(), json: nil)
        let status = withUnsafeMutablePointer(to: &context) { pointer in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    output.withUnsafeBufferPointer { outputBytes in
                        p2p_sync_ios_snapshot_v1(
                            configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            outputBytes.baseAddress, outputBytes.count, &summary,
                            { context, data, length in
                                guard let context, let data else { return }
                                context.assumingMemoryBound(to: PullContext.self).pointee.json =
                                    Data(bytes: data, count: length)
                            }, UnsafeMutableRawPointer(pointer)
                        )
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.snapshotFailed(status) }
        guard let json = context.json else { throw CoreError.missingOriginalsReport }
        return (summary, try JSONDecoder().decode(SyncDetails.self, from: json))
    }

    private static func acknowledgeReceiverHistory(configuration: URL, state: URL,
                                                   destination: URL) -> Int32 {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let output = Array(destination.path.utf8)
        let coordinator = NSFileCoordinator(filePresenter: nil)
        var coordinationError: NSError?
        var status: Int32 = 11
        coordinator.coordinate(readingItemAt: destination, options: [],
                               error: &coordinationError) { coordinated in
            guard coordinated.standardizedFileURL == destination.standardizedFileURL else { return }
            status = config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    output.withUnsafeBufferPointer { outputBytes in
                        p2p_sync_receiver_acknowledge_history_v1(
                            configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            outputBytes.baseAddress, outputBytes.count
                        )
                    }
                }
            }
        }
        return coordinationError == nil ? status : 11
    }

    struct FileConflict: Decodable, Identifiable, Sendable {
        struct Version: Decodable, Identifiable, Sendable {
            let peer: String
            let sequence: UInt64
            let name: String?
            let kind: String
            let bytes: UInt64?
            var id: String { "\(peer):\(sequence)" }
        }
        let object: String
        let versions: [Version]
        var id: String { object }
    }

    struct HistoryEntry: Decodable, Sendable {
        struct Content: Decodable, Sendable {
            let length: UInt64
        }
        let path: [String]?
        let content: Content
        let archived_at: Int64
    }

    private struct SyncDetails: Decodable {
        let originals: [ProtectedOriginal]
        let conflicts: [FileConflict]
        let history: [HistoryEntry]
        let history_bytes: UInt64
        let history_missing: UInt64
    }

    private struct PullContext {
        let cancellation: Cancellation
        var json: Data?
        var progress: (@Sendable (UInt64, UInt64) -> Void)? = nil
    }

    struct WriterSummary: Decodable, Sendable {
        let files: UInt64
        let directories: UInt64
        let skipped: UInt64
    }

    struct MissingSourceFile: Decodable, Identifiable, Sendable {
        let path: [String]
        let head: String
        var id: String { head }
    }

    struct WriterProtectedReport: Decodable, Sendable {
        let files: UInt64
        let bytes: UInt64
        let missing: UInt64
        let originals: [ProtectedOriginal]
    }

    struct WriterHistoryEntry: Decodable, Identifiable, Sendable {
        let id: Int64
        let archive: String
        let replaced_by: String
        let current_heads: [String]
        let path: [String]?
        let bytes: UInt64
        let archived_at: Int64
    }

    struct IsolatedArchiveReport: Decodable, Sendable {
        let share: String
        let previous_generation: UInt64
        let next_generation: UInt64
        let events: [IsolatedEvent]
        let copied_blobs: UInt64
        let missing_blobs: [String]
    }

    struct SourceArchiveReport: Decodable, Sendable {
        struct ArchivedFile: Decodable, Sendable {
            let path: [String]
            let bytes: UInt64
            let sha256: String
        }

        let candidates: [[String]]
        let files: [ArchivedFile]
        let directories: [[String]]
        let missing: [[String]]
    }

    struct SourceAdoptionPreview: Decodable, Sendable {
        struct Candidate: Decodable, Sendable {
            let path: [String]
            let status: String
            let current_versions: [String]
        }

        let files: [Candidate]
        let directories: [Candidate]
        let missing: [[String]]
    }

    struct IsolatedEvent: Decodable, Identifiable, Sendable {
        let peer: String
        let sequence: UInt64
        let object: String
        let path_hint: String?
        let change: String
        let operation: String
        let content_sha256: String?
        var id: String { "\(peer):\(sequence)" }
    }

    private struct WriterArchiveSelection: Encodable {
        let id: Int64
        let archive: String
        let replaced_by: String
        let archived_at: Int64

        init(_ entry: WriterHistoryEntry) {
            id = entry.id
            archive = entry.archive
            replaced_by = entry.replaced_by
            archived_at = entry.archived_at
        }
    }

    struct WriterConflictVersion: Decodable, Identifiable, Sendable {
        let id: String
        let name: String?
        let kind: String
    }

    struct WriterConflict: Decodable, Identifiable, Sendable {
        let versions: [WriterConflictVersion]
        var id: String { versions.map(\.id).joined(separator: "|") }
    }

    private struct WriterReportContext {
        var json: Data?
    }

    static func verifyIsolatedArchive(configuration: URL, archive: URL) throws -> IsolatedArchiveReport {
        let config = Array(configuration.path.utf8)
        let folder = Array(archive.path.utf8)
        var report = WriterReportContext(json: nil)
        let status = withUnsafeMutablePointer(to: &report) { context in
            config.withUnsafeBufferPointer { configBytes in
                folder.withUnsafeBufferPointer { folderBytes in
                    p2p_sync_verify_isolated_archive_v1(
                        configBytes.baseAddress, configBytes.count,
                        folderBytes.baseAddress, folderBytes.count,
                        { context, data, length in
                            guard let context, let data else { return }
                            context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                Data(bytes: data, count: length)
                        }, UnsafeMutableRawPointer(context))
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode(IsolatedArchiveReport.self, from: json)
    }

    static func writerProtectedOriginals(configuration: URL, state: URL) throws -> WriterProtectedReport {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        var report = WriterReportContext(json: nil)
        let status = withUnsafeMutablePointer(to: &report) { context in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    p2p_sync_writer_protected_originals(
                        configBytes.baseAddress, configBytes.count,
                        stateBytes.baseAddress, stateBytes.count,
                        { context, data, length in
                            guard let context, let data else { return }
                            context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                Data(bytes: data, count: length)
                        }, UnsafeMutableRawPointer(context))
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode(WriterProtectedReport.self, from: json)
    }

    static func writerHistory(configuration: URL, state: URL) throws -> [WriterHistoryEntry] {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        var report = WriterReportContext(json: nil)
        let status = withUnsafeMutablePointer(to: &report) { context in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    p2p_sync_writer_history(configBytes.baseAddress, configBytes.count,
                                            stateBytes.baseAddress, stateBytes.count,
                                            { context, data, length in
                                                guard let context, let data else { return }
                                                context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                                    Data(bytes: data, count: length)
                                            }, UnsafeMutableRawPointer(context))
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode([WriterHistoryEntry].self, from: json)
    }

    static func writerConflicts(configuration: URL, state: URL) throws -> [WriterConflict] {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        var report = WriterReportContext(json: nil)
        let status = withUnsafeMutablePointer(to: &report) { context in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    p2p_sync_writer_conflicts(configBytes.baseAddress, configBytes.count,
                                              stateBytes.baseAddress, stateBytes.count,
                                              { context, data, length in
                                                  guard let context, let data else { return }
                                                  context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                                      Data(bytes: data, count: length)
                                              }, UnsafeMutableRawPointer(context))
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode([WriterConflict].self, from: json)
    }

    static func restoreWriterHistory(configuration: URL, state: URL,
                                     archive: String, reviewed: String) throws {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let archived = Array(archive.utf8)
        let current = Array(reviewed.utf8)
        let status = config.withUnsafeBufferPointer { configBytes in
            storage.withUnsafeBufferPointer { stateBytes in
                archived.withUnsafeBufferPointer { archiveBytes in
                    current.withUnsafeBufferPointer { currentBytes in
                        p2p_sync_writer_restore(
                            configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            archiveBytes.baseAddress, archiveBytes.count,
                            currentBytes.baseAddress, currentBytes.count)
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
    }

    static func deleteWriterHistory(configuration: URL, state: URL,
                                    entries: [WriterHistoryEntry]) throws {
        guard !entries.isEmpty else { return }
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let selected = try JSONEncoder().encode(entries.map(WriterArchiveSelection.init))
        let status = config.withUnsafeBufferPointer { configBytes in
            storage.withUnsafeBufferPointer { stateBytes in
                selected.withUnsafeBytes { selectedBytes in
                    let bytes = selectedBytes.bindMemory(to: UInt8.self)
                    return p2p_sync_writer_delete_history(
                        configBytes.baseAddress, configBytes.count,
                        stateBytes.baseAddress, stateBytes.count,
                        bytes.baseAddress, bytes.count)
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
    }

    static func resolveWriterConflict(configuration: URL, state: URL,
                                      choice: String, reviewed: [String]) throws {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let chosen = Array(choice.utf8)
        let candidates = try JSONEncoder().encode(reviewed)
        let status = config.withUnsafeBufferPointer { configBytes in
            storage.withUnsafeBufferPointer { stateBytes in
                chosen.withUnsafeBufferPointer { choiceBytes in
                    candidates.withUnsafeBytes { candidateBytes in
                        let bytes = candidateBytes.bindMemory(to: UInt8.self)
                        return p2p_sync_writer_resolve(
                            configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            choiceBytes.baseAddress, choiceBytes.count,
                            bytes.baseAddress, bytes.count)
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
    }

    static func writerRecoveryCandidates(configuration: URL, state: URL, source: URL) throws -> [[String]] {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let input = Array(source.path.utf8)
        var report = WriterReportContext(json: nil)
        let status = withUnsafeMutablePointer(to: &report) { context in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    input.withUnsafeBufferPointer { sourceBytes in
                        p2p_sync_writer_recovery_candidates_v1(
                            configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            sourceBytes.baseAddress, sourceBytes.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                    Data(bytes: data, count: length)
                            }, UnsafeMutableRawPointer(context))
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode([[String]].self, from: json)
    }

    static func archiveWriterRecoveredSource(configuration: URL, state: URL,
                                             source: URL, output: URL) throws -> SourceArchiveReport {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let input = Array(source.path.utf8)
        let target = Array(output.path.utf8)
        var report = WriterReportContext(json: nil)
        let status = withUnsafeMutablePointer(to: &report) { context in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    input.withUnsafeBufferPointer { sourceBytes in
                        target.withUnsafeBufferPointer { outputBytes in
                            p2p_sync_writer_archive_recovered_source_v1(
                                configBytes.baseAddress, configBytes.count,
                                stateBytes.baseAddress, stateBytes.count,
                                sourceBytes.baseAddress, sourceBytes.count,
                                outputBytes.baseAddress, outputBytes.count,
                                { context, data, length in
                                    guard let context, let data else { return }
                                    context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                        Data(bytes: data, count: length)
                                }, UnsafeMutableRawPointer(context))
                        }
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode(SourceArchiveReport.self, from: json)
    }

    static func verifyRecoveredSourceArchive(_ archive: URL) throws -> SourceArchiveReport {
        let folder = Array(archive.path.utf8)
        var report = WriterReportContext(json: nil)
        let status = withUnsafeMutablePointer(to: &report) { context in
            folder.withUnsafeBufferPointer { bytes in
                p2p_sync_verify_recovered_source_archive_v1(
                    bytes.baseAddress, bytes.count,
                    { context, data, length in
                        guard let context, let data else { return }
                        context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                            Data(bytes: data, count: length)
                    }, UnsafeMutableRawPointer(context))
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode(SourceArchiveReport.self, from: json)
    }

    static func previewRecoveredSourceArchive(configuration: URL, state: URL,
                                              archive: URL) throws -> SourceAdoptionPreview {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let folder = Array(archive.path.utf8)
        var report = WriterReportContext(json: nil)
        let status = withUnsafeMutablePointer(to: &report) { context in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    folder.withUnsafeBufferPointer { archiveBytes in
                        p2p_sync_writer_preview_recovered_source_archive_v1(
                            configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            archiveBytes.baseAddress, archiveBytes.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                    Data(bytes: data, count: length)
                            }, UnsafeMutableRawPointer(context))
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode(SourceAdoptionPreview.self, from: json)
    }

    static func adoptRecoveredSourceFile(configuration: URL, state: URL,
                                        archive: URL, sharedPath: String) throws {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let folder = Array(archive.path.utf8)
        let path = Array(sharedPath.utf8)
        let status = config.withUnsafeBufferPointer { configBytes in
            storage.withUnsafeBufferPointer { stateBytes in
                folder.withUnsafeBufferPointer { archiveBytes in
                    path.withUnsafeBufferPointer { pathBytes in
                        p2p_sync_writer_adopt_recovered_source_file_v1(
                            configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            archiveBytes.baseAddress, archiveBytes.count,
                            pathBytes.baseAddress, pathBytes.count)
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
    }

    static func adoptRecoveredSourceDirectory(configuration: URL, state: URL,
                                             archive: URL, sharedPath: String) throws {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let folder = Array(archive.path.utf8)
        let path = Array(sharedPath.utf8)
        let status = config.withUnsafeBufferPointer { configBytes in
            storage.withUnsafeBufferPointer { stateBytes in
                folder.withUnsafeBufferPointer { archiveBytes in
                    path.withUnsafeBufferPointer { pathBytes in
                        p2p_sync_writer_adopt_recovered_source_directory_v1(
                            configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            archiveBytes.baseAddress, archiveBytes.count,
                            pathBytes.baseAddress, pathBytes.count)
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
    }

    static func resumeWriterAfterRecovery(configuration: URL, state: URL, source: URL) throws {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let input = Array(source.path.utf8)
        let status = config.withUnsafeBufferPointer { configBytes in
            storage.withUnsafeBufferPointer { stateBytes in
                input.withUnsafeBufferPointer { sourceBytes in
                    p2p_sync_writer_resume_after_recovery_v1(
                        configBytes.baseAddress, configBytes.count,
                        stateBytes.baseAddress, stateBytes.count,
                        sourceBytes.baseAddress, sourceBytes.count)
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
    }

    static func refreshWriter(configuration: URL, state: URL, source: URL) throws -> WriterSummary {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let input = Array(source.path.utf8)
        var report = WriterReportContext(json: nil)
        let status = withUnsafeMutablePointer(to: &report) { context in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    input.withUnsafeBufferPointer { sourceBytes in
                        p2p_sync_writer_refresh_tree(
                            configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            sourceBytes.baseAddress, sourceBytes.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                    Data(bytes: data, count: length)
                            },
                            UnsafeMutableRawPointer(context)
                        )
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode(WriterSummary.self, from: json)
    }

    static func writerMissingFiles(configuration: URL, state: URL, source: URL) throws -> [MissingSourceFile] {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let input = Array(source.path.utf8)
        var report = WriterReportContext(json: nil)
        let status = withUnsafeMutablePointer(to: &report) { context in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    input.withUnsafeBufferPointer { sourceBytes in
                        p2p_sync_writer_missing_files(
                            configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            sourceBytes.baseAddress, sourceBytes.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                context.assumingMemoryBound(to: WriterReportContext.self).pointee.json =
                                    Data(bytes: data, count: length)
                            }, UnsafeMutableRawPointer(context))
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
        guard let json = report.json else { throw CoreError.missingWriterReport }
        return try JSONDecoder().decode([MissingSourceFile].self, from: json)
    }

    static func deleteMissingSourceFile(configuration: URL, state: URL, source: URL,
                                        file: MissingSourceFile) throws {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let input = Array(source.path.utf8)
        let path = Array(file.path.joined(separator: "/").utf8)
        let head = Array(file.head.utf8)
        let status = config.withUnsafeBufferPointer { configBytes in
            storage.withUnsafeBufferPointer { stateBytes in
                input.withUnsafeBufferPointer { sourceBytes in
                    path.withUnsafeBufferPointer { pathBytes in
                        head.withUnsafeBufferPointer { headBytes in
                            p2p_sync_writer_delete_missing_file(
                                configBytes.baseAddress, configBytes.count,
                                stateBytes.baseAddress, stateBytes.count,
                                sourceBytes.baseAddress, sourceBytes.count,
                                pathBytes.baseAddress, pathBytes.count,
                                headBytes.baseAddress, headBytes.count)
                        }
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
    }

    static func relocateMissingSourceFile(configuration: URL, state: URL, source: URL,
                                          file: MissingSourceFile, destination: URL) throws {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let input = Array(source.path.utf8)
        let path = Array(file.path.joined(separator: "/").utf8)
        let head = Array(file.head.utf8)
        let target = Array(destination.path.utf8)
        let status = config.withUnsafeBufferPointer { configBytes in
            storage.withUnsafeBufferPointer { stateBytes in
                input.withUnsafeBufferPointer { sourceBytes in
                    path.withUnsafeBufferPointer { pathBytes in
                        head.withUnsafeBufferPointer { headBytes in
                            target.withUnsafeBufferPointer { targetBytes in
                                p2p_sync_writer_relocate_missing_file(
                                    configBytes.baseAddress, configBytes.count,
                                    stateBytes.baseAddress, stateBytes.count,
                                    sourceBytes.baseAddress, sourceBytes.count,
                                    pathBytes.baseAddress, pathBytes.count,
                                    headBytes.baseAddress, headBytes.count,
                                    targetBytes.baseAddress, targetBytes.count)
                            }
                        }
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
    }

    private struct WriterCatchUpContext {
        let cancellation: Cancellation
    }

    static func catchUpWriter(configuration: URL, state: URL, peers: URL,
                              cancellation: Cancellation) throws -> UInt64 {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let peerConfig = Array(peers.path.utf8)
        var added: UInt64 = 0
        var callbacks = WriterCatchUpContext(cancellation: cancellation)
        let status = withUnsafeMutablePointer(to: &callbacks) { context in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    peerConfig.withUnsafeBufferPointer { peerBytes in
                        p2p_sync_writer_catch_up_v2(
                            configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            peerBytes.baseAddress, peerBytes.count, &added,
                            { context in
                                guard let context else { return 0 }
                                return context.assumingMemoryBound(to: WriterCatchUpContext.self)
                                    .pointee.cancellation.isCancelled() ? 1 : 0
                            }, UnsafeMutableRawPointer(context)
                        )
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.writerFailed(status) }
        return added
    }

    private struct WriterServeContext {
        let cancellation: Cancellation
        let onReady: @Sendable (String) -> Void
    }

    static func serveWriter(configuration: URL, state: URL, cancellation: Cancellation,
                            onReady: @escaping @Sendable (String) -> Void) throws {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        var callbacks = WriterServeContext(cancellation: cancellation, onReady: onReady)
        let status = withUnsafeMutablePointer(to: &callbacks) { context in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    p2p_sync_writer_serve(
                        configBytes.baseAddress, configBytes.count,
                        stateBytes.baseAddress, stateBytes.count,
                        { context, data, length in
                            guard let context, let data else { return }
                            let callbacks = context.assumingMemoryBound(to: WriterServeContext.self).pointee
                            if let address = String(data: Data(bytes: data, count: length), encoding: .utf8) {
                                callbacks.onReady(address)
                            }
                        },
                        { context in
                            guard let context else { return 0 }
                            return context.assumingMemoryBound(to: WriterServeContext.self)
                                .pointee.cancellation.isCancelled() ? 1 : 0
                        },
                        UnsafeMutableRawPointer(context)
                    )
                }
            }
        }
        guard status == 7 else { throw CoreError.writerFailed(status) }
    }

    private static func preflightReceiverAnchor(configuration: URL, state: URL, destination: URL,
                                                 cancellation: Cancellation) throws {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let output = Array(destination.path.utf8)
        var callbacks = PullContext(cancellation: cancellation, json: nil)
        let status = withUnsafeMutablePointer(to: &callbacks) { context in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { storageBytes in
                    output.withUnsafeBufferPointer { outputBytes in
                        p2p_sync_receiver_anchor_preflight_v1(
                            configBytes.baseAddress, configBytes.count,
                            storageBytes.baseAddress, storageBytes.count,
                            outputBytes.baseAddress, outputBytes.count,
                            { context in
                                guard let context else { return 0 }
                                return context.assumingMemoryBound(to: PullContext.self)
                                    .pointee.cancellation.isCancelled() ? 1 : 0
                            }, UnsafeMutableRawPointer(context)
                        )
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.pullFailed(status) }
    }

    static func pull(configuration: URL, state: URL, destination: URL,
                     cancellation: Cancellation = Cancellation(),
                     progress: @escaping @Sendable (UInt64, UInt64) -> Void = { _, _ in }) throws -> PullSummary {
        // Listing pending work is read-only. Check the remote anchor only when
        // a saved file operation may run before the normal pull checks it.
        do {
            let pending = try pendingFiles(configuration: configuration, state: state,
                                           destination: destination)
            if !pending.isEmpty {
                try preflightReceiverAnchor(configuration: configuration, state: state,
                                            destination: destination, cancellation: cancellation)
            }
        } catch CoreError.pendingFailed(2) {
            // A staged generation may have no activation marker yet.
        }
        let resumed: PendingCounts
        do {
            resumed = try recoverPending(configuration: configuration, state: state,
                                         destination: destination, cancellation: cancellation)
        } catch CoreError.pendingFailed(2) {
            // A new generation may have a staged baseline but no activation
            // marker yet. The pull below performs the transition checks.
            resumed = PendingCounts()
        }
        var summary = p2p_sync_pull_summary_v3()
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let output = Array(destination.path.utf8)
        var callbacks = PullContext(cancellation: cancellation, json: nil, progress: progress)
        let status = withUnsafeMutablePointer(to: &callbacks) { context in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { storageBytes in
                    output.withUnsafeBufferPointer { outputBytes in
                        p2p_sync_pull_v7(
                            configBytes.baseAddress, configBytes.count,
                            storageBytes.baseAddress, storageBytes.count,
                            outputBytes.baseAddress, outputBytes.count,
                            &summary,
                            nil,
                            UnsafeMutableRawPointer(context),
                            { context in
                                guard let context else { return 0 }
                                return context.assumingMemoryBound(to: PullContext.self)
                                    .pointee.cancellation.isCancelled() ? 1 : 0
                            },
                            { context, present, total in
                                guard let context else { return }
                                context.assumingMemoryBound(to: PullContext.self)
                                    .pointee.progress?(present, total)
                            }
                        )
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else {
            if resumed.updated != 0 || resumed.removed != 0 {
                throw CoreError.pullFailedAfterRecovery(status, resumed.updated, resumed.removed)
            }
            throw CoreError.pullFailed(status)
        }
        let recovered = try recoverPending(configuration: configuration, state: state,
                                           destination: destination, cancellation: cancellation)
        let (snapshot, details) = try receiverSnapshot(configuration: configuration,
                                                       state: state, destination: destination)
        let historyAckStatus = cancellation.isCancelled() ? 11 :
            acknowledgeReceiverHistory(configuration: configuration, state: state,
                                       destination: destination)
        let publishedLocally = recovered.updated + recovered.removed
        return PullSummary(
            eventsAdded: summary.sync.events_added, filesPublished: summary.sync.files_published,
            filesPresent: summary.sync.files_present,
            filesBlocked: max(summary.sync.files_blocked - min(summary.sync.files_blocked, publishedLocally),
                              recovered.blocked + resumed.blocked),
            filesUpdated: summary.sync.files_updated + resumed.updated + recovered.updated,
            filesRemoved: summary.sync.files_removed + resumed.removed + recovered.removed,
            protectedFiles: snapshot.protected_files, protectedBytes: snapshot.protected_bytes,
            protectedMissing: snapshot.protected_missing,
            originals: details.originals,
            conflicts: details.conflicts,
            history: details.history,
            historyBytes: details.history_bytes,
            historyMissing: details.history_missing,
            historyAckStatus: historyAckStatus
        )
    }

    static func recoverReceiver(configuration: URL, state: URL, destination: URL,
                                cancellation: Cancellation) throws -> UInt64 {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let output = Array(destination.path.utf8)
        var added: UInt64 = 0
        var callbacks = PullContext(cancellation: cancellation, json: nil)
        let status = withUnsafeMutablePointer(to: &callbacks) { context in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    output.withUnsafeBufferPointer { outputBytes in
                        p2p_sync_recover_receiver_v1(
                            configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            outputBytes.baseAddress, outputBytes.count,
                            &added,
                            { context in
                                guard let context else { return 0 }
                                return context.assumingMemoryBound(to: PullContext.self)
                                    .pointee.cancellation.isCancelled() ? 1 : 0
                            }, UnsafeMutableRawPointer(context))
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.pullFailed(status) }
        return added
    }

    static func previewReceiverRejoin(configuration: URL, state: URL,
                                      destination: URL) throws -> RejoinPreview {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let output = Array(destination.path.utf8)
        var context = PullContext(cancellation: Cancellation(), json: nil)
        let status = withUnsafeMutablePointer(to: &context) { pointer in
            config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    output.withUnsafeBufferPointer { outputBytes in
                        p2p_sync_preview_receiver_rejoin_v1(
                            configBytes.baseAddress, configBytes.count,
                            stateBytes.baseAddress, stateBytes.count,
                            outputBytes.baseAddress, outputBytes.count,
                            { context, data, length in
                                guard let context, let data else { return }
                                context.assumingMemoryBound(to: PullContext.self).pointee.json =
                                    Data(bytes: data, count: length)
                            }, UnsafeMutableRawPointer(pointer)
                        )
                    }
                }
            }
        }
        guard status == P2P_SYNC_OK else { throw CoreError.rejoinPreviewFailed(status) }
        guard let json = context.json else { throw CoreError.missingOriginalsReport }
        return try JSONDecoder().decode(RejoinPreview.self, from: json)
    }

    static func archiveReceiverRejoin(configuration: URL, state: URL,
                                      destination: URL, output: URL) throws {
        let config = Array(configuration.path.utf8)
        let storage = Array(state.path.utf8)
        let target = Array(destination.path.utf8)
        let archive = Array(output.path.utf8)
        let coordinator = NSFileCoordinator(filePresenter: nil)
        var coordinationError: NSError?
        var operationError: Error?
        coordinator.coordinate(readingItemAt: destination, options: [],
                               error: &coordinationError) { coordinated in
            guard coordinated.standardizedFileURL == destination.standardizedFileURL else {
                operationError = CoreError.coordinatedPathChanged
                return
            }
            let status = config.withUnsafeBufferPointer { configBytes in
                storage.withUnsafeBufferPointer { stateBytes in
                    target.withUnsafeBufferPointer { targetBytes in
                        archive.withUnsafeBufferPointer { archiveBytes in
                            p2p_sync_archive_receiver_rejoin_v1(
                                configBytes.baseAddress, configBytes.count,
                                stateBytes.baseAddress, stateBytes.count,
                                targetBytes.baseAddress, targetBytes.count,
                                archiveBytes.baseAddress, archiveBytes.count
                            )
                        }
                    }
                }
            }
            if status != P2P_SYNC_OK { operationError = CoreError.rejoinArchiveFailed(status) }
        }
        if let operationError { throw operationError }
        if let coordinationError { throw coordinationError }
    }

    static func stageReceiverRejoin(configuration: URL, state: URL, destination: URL,
                                    archive: URL, stagedDatabase: URL,
                                    stagedFiles: URL) throws -> StagedReceiverRejoin {
        let paths = [configuration, state, destination, archive, stagedDatabase, stagedFiles]
            .map { Array($0.path.utf8) }
        var report = PullContext(cancellation: Cancellation(), json: nil)
        let coordinator = NSFileCoordinator(filePresenter: nil)
        var coordinationError: NSError?
        var operationError: Error?
        coordinator.coordinate(readingItemAt: destination, options: [],
                               error: &coordinationError) { coordinated in
            guard coordinated.standardizedFileURL == destination.standardizedFileURL else {
                operationError = CoreError.coordinatedPathChanged
                return
            }
            let status = withUnsafeMutablePointer(to: &report) { context in
                paths[0].withUnsafeBufferPointer { a in
                    paths[1].withUnsafeBufferPointer { b in
                        paths[2].withUnsafeBufferPointer { c in
                            paths[3].withUnsafeBufferPointer { d in
                                paths[4].withUnsafeBufferPointer { e in
                                    paths[5].withUnsafeBufferPointer { f in
                                        p2p_sync_stage_receiver_rejoin_v1(
                                            a.baseAddress, a.count, b.baseAddress, b.count,
                                            c.baseAddress, c.count, d.baseAddress, d.count,
                                            e.baseAddress, e.count, f.baseAddress, f.count,
                                            { context, data, length in
                                                guard let context, let data else { return }
                                                context.assumingMemoryBound(to: PullContext.self).pointee.json =
                                                    Data(bytes: data, count: length)
                                            }, UnsafeMutableRawPointer(context))
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if status != P2P_SYNC_OK { operationError = CoreError.rejoinStageFailed(status) }
        }
        if let operationError { throw operationError }
        if let coordinationError { throw coordinationError }
        guard let json = report.json else { throw CoreError.missingOriginalsReport }
        return try JSONDecoder().decode(StagedReceiverRejoin.self, from: json)
    }

    private static func withPathBuffers<R>(_ urls: [URL],
                                            _ operation: ([UnsafeBufferPointer<UInt8>]) -> R) -> R {
        let storage = urls.map { Array($0.path.utf8) }
        var buffers: [UnsafeBufferPointer<UInt8>] = []
        func visit(_ index: Int) -> R {
            if index == storage.count { return operation(buffers) }
            return storage[index].withUnsafeBufferPointer { buffer in
                buffers.append(buffer)
                defer { buffers.removeLast() }
                return visit(index + 1)
            }
        }
        return visit(0)
    }

    static func prepareReceiverRejoin(configuration: URL, state: URL, destination: URL,
                                      archive: URL, stagedDatabase: URL,
                                      stagedFiles: URL) throws -> PreparedReceiverRejoin {
        var report = PullContext(cancellation: Cancellation(), json: nil)
        let coordinator = NSFileCoordinator(filePresenter: nil)
        var coordinationError: NSError?
        var operationError: Error?
        coordinator.coordinate(readingItemAt: destination, options: [],
                               error: &coordinationError) { coordinated in
            guard coordinated.standardizedFileURL == destination.standardizedFileURL else {
                operationError = CoreError.coordinatedPathChanged
                return
            }
            let status = withUnsafeMutablePointer(to: &report) { context in
                withPathBuffers([configuration, state, destination, archive,
                                 stagedDatabase, stagedFiles]) { paths in
                    p2p_sync_prepare_receiver_rejoin_v1(
                        paths[0].baseAddress, paths[0].count,
                        paths[1].baseAddress, paths[1].count,
                        paths[2].baseAddress, paths[2].count,
                        paths[3].baseAddress, paths[3].count,
                        paths[4].baseAddress, paths[4].count,
                        paths[5].baseAddress, paths[5].count,
                        { context, data, length in
                            guard let context, let data else { return }
                            context.assumingMemoryBound(to: PullContext.self).pointee.json =
                                Data(bytes: data, count: length)
                        }, UnsafeMutableRawPointer(context))
                }
            }
            if status != P2P_SYNC_OK { operationError = CoreError.rejoinPrepareFailed(status) }
        }
        if let operationError { throw operationError }
        if let coordinationError { throw coordinationError }
        guard let json = report.json else { throw CoreError.missingOriginalsReport }
        return try JSONDecoder().decode(PreparedReceiverRejoin.self, from: json)
    }

    static func activateReceiverRejoin(configuration: URL, state: URL, destination: URL,
                                       archive: URL, stagedDatabase: URL, stagedFiles: URL,
                                       preparedDestination: URL,
                                       preparedState: URL) throws -> ReceiverSwitchResult {
        var report = PullContext(cancellation: Cancellation(), json: nil)
        let coordinator = NSFileCoordinator(filePresenter: nil)
        var coordinationError: NSError?
        var operationError: Error?
        let parent = destination.deletingLastPathComponent()
        coordinator.coordinate(writingItemAt: parent, options: [],
                               error: &coordinationError) { coordinated in
            guard coordinated.standardizedFileURL == parent.standardizedFileURL else {
                operationError = CoreError.coordinatedPathChanged
                return
            }
            let status = withUnsafeMutablePointer(to: &report) { context in
                withPathBuffers([configuration, state, destination, archive,
                                 stagedDatabase, stagedFiles, preparedDestination,
                                 preparedState]) { paths in
                    p2p_sync_activate_receiver_rejoin_v1(
                        paths[0].baseAddress, paths[0].count,
                        paths[1].baseAddress, paths[1].count,
                        paths[2].baseAddress, paths[2].count,
                        paths[3].baseAddress, paths[3].count,
                        paths[4].baseAddress, paths[4].count,
                        paths[5].baseAddress, paths[5].count,
                        paths[6].baseAddress, paths[6].count,
                        paths[7].baseAddress, paths[7].count,
                        { context, data, length in
                            guard let context, let data else { return }
                            context.assumingMemoryBound(to: PullContext.self).pointee.json =
                                Data(bytes: data, count: length)
                        }, UnsafeMutableRawPointer(context))
                }
            }
            if status != P2P_SYNC_OK { operationError = CoreError.rejoinSwitchFailed(status) }
        }
        if let operationError { throw operationError }
        if let coordinationError { throw coordinationError }
        guard let json = report.json else { throw CoreError.missingOriginalsReport }
        return try JSONDecoder().decode(ReceiverSwitchResult.self, from: json)
    }

    static func resumeReceiverRejoin(configuration: URL, state: URL,
                                     destinationParent: URL) throws -> ReceiverSwitchResult {
        var report = PullContext(cancellation: Cancellation(), json: nil)
        let coordinator = NSFileCoordinator(filePresenter: nil)
        var coordinationError: NSError?
        var operationError: Error?
        coordinator.coordinate(writingItemAt: destinationParent, options: [],
                               error: &coordinationError) { coordinated in
            guard coordinated.standardizedFileURL == destinationParent.standardizedFileURL else {
                operationError = CoreError.coordinatedPathChanged
                return
            }
            let status = withUnsafeMutablePointer(to: &report) { context in
                withPathBuffers([configuration, state]) { paths in
                    p2p_sync_resume_receiver_rejoin_v1(
                        paths[0].baseAddress, paths[0].count,
                        paths[1].baseAddress, paths[1].count,
                        { context, data, length in
                            guard let context, let data else { return }
                            context.assumingMemoryBound(to: PullContext.self).pointee.json =
                                Data(bytes: data, count: length)
                        }, UnsafeMutableRawPointer(context))
                }
            }
            if status != P2P_SYNC_OK { operationError = CoreError.rejoinResumeFailed(status) }
        }
        if let operationError { throw operationError }
        if let coordinationError { throw coordinationError }
        guard let json = report.json else { throw CoreError.missingOriginalsReport }
        return try JSONDecoder().decode(ReceiverSwitchResult.self, from: json)
    }
}
