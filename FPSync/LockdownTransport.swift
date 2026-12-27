import Darwin
import Foundation
import IDevice

struct LockdownFailure: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

/// One classic-lockdown service: `lockdownd_start_service` answered a port, we
/// dialled it straight from the on-link address and (when the device asked for
/// it) opened the TLS session with the same classic pairing record.
struct LockdownService {
    let name: String
    let port: UInt16
    let usesTLS: Bool
    var fd: Int32
    /// `IdeviceHandle` for the service socket. Consumed by the FFI client that
    /// takes ownership (AFC) or by the plain-socket connection; nil afterwards.
    var device: OpaquePointer?
}

/// VPN-free classic lockdown session against this iPhone.
///
/// Every service the installer needs — AFC, ATC and installation_proxy — is
/// started through `lockdownd_start_service`, so nothing here depends on
/// `CoreDeviceProxy` or RSD and the path works on iOS 16 (where both are
/// missing). The socket is opened with the same `lo0`/`IPV6_BOUND_IF` trick as
/// `DirectLockdownTransport`, so it reaches lockdownd over Wi-Fi without a
/// loopback VPN.
final class LockdownTransport {
    let candidate: DirectLockdownTransport.Candidate
    private var client: OpaquePointer
    private var pairRecord: OpaquePointer
    private var services: [LockdownService] = []
    /// Whether `com.apple.atc` announced `EnableServiceSSL` on this device.
    private(set) var atcAnnouncedTLS = false
    /// Marco/Polo link. `com.apple.atc` hangs up on its first message when the
    /// same host has no heartbeat connection open, so it is started once and
    /// kept alive for the whole install.
    private var heartbeat: DirectHeartbeat?
    private var heartbeatFd: Int32 = -1
    private let pairingData: Data
    private let log: (String) -> Void
    private var closed = false

    private init(candidate: DirectLockdownTransport.Candidate,
                 client: OpaquePointer,
                 pairRecord: OpaquePointer,
                 pairingData: Data,
                 log: @escaping (String) -> Void) {
        self.candidate = candidate
        self.client = client
        self.pairRecord = pairRecord
        self.pairingData = pairingData
        self.log = log
    }

    /// Opens the session on the first interface that accepts it.
    static func open(pairingData: Data, log: @escaping (String) -> Void) throws -> LockdownTransport {
        let classicData = DirectTunnel.classicPairingData(from: pairingData)
        var pairRecord: OpaquePointer?
        let parseError: UnsafeMutablePointer<IdeviceFfiError>? = classicData.withUnsafeBytes { buffer in
            idevice_pairing_file_from_bytes(buffer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                            UInt(classicData.count), &pairRecord)
        }
        if let error = take(parseError, "无法解析传统 lockdown 配对记录") {
            throw error
        }
        guard let pairRecord else {
            throw LockdownFailure(message: L("配对文件句柄为空"))
        }

        let candidates = DirectLockdownTransport.candidates()
        guard !candidates.isEmpty else {
            idevice_pairing_file_free(pairRecord)
            throw LockdownFailure(message: LD("未检测到 Wi-Fi 或个人热点；连接后即可免 VPN 直连。"))
        }
        log(String(format: LD("直连配对：候选接口 %@"),
                   candidates.map { "\($0.name)(\($0.ip))" }.joined(separator: ", ")))

        var lastFailure: Error?
        for candidate in candidates {
            guard let fd = DirectLockdownTransport.openSocket(from: candidate, log: log) else {
                log(String(format: LD("直连配对：%@ 无法连接 62078"), candidate.name))
                continue
            }
            var device: OpaquePointer?
            let label = "3uFPSync"
            let fdError: UnsafeMutablePointer<IdeviceFfiError>? = label.withCString { text in
                idevice_from_fd(fd, text, &device)
            }
            if let error = Self.take(fdError, "idevice_from_fd 失败") {
                lastFailure = error
                shutdown(fd, SHUT_RDWR)
                continue
            }
            guard let device else {
                lastFailure = LockdownFailure(message: "lockdownd 句柄为空")
                shutdown(fd, SHUT_RDWR)
                continue
            }

            var client: OpaquePointer?
            if let error = take(lockdownd_new(device, &client), "lockdownd_new 失败") {
                lastFailure = error
                shutdown(fd, SHUT_RDWR)
                continue
            }
            guard let client else {
                lastFailure = LockdownFailure(message: "lockdownd 句柄为空")
                shutdown(fd, SHUT_RDWR)
                continue
            }

            if let error = take(lockdownd_start_session(client, pairRecord),
                                "lockdownd_start_session 失败") {
                lastFailure = error
                lockdownd_client_free(client)
                shutdown(fd, SHUT_RDWR)
                continue
            }

            let transport = LockdownTransport(candidate: candidate, client: client,
                                              pairRecord: pairRecord,
                                              pairingData: classicData, log: log)
            log("lockdown 会话已建立：\(candidate.name)，iOS \(transport.stringValue("ProductVersion") ?? "?")")
            return transport
        }
        idevice_pairing_file_free(pairRecord)
        if let lastFailure { throw lastFailure }
        throw LockdownFailure(message: LD("直连配对失败：%@"))
    }

    // MARK: - Device values

    func stringValue(_ key: String, domain: String? = nil) -> String? {
        guard let value = fetch(key, domain: domain) else { return nil }
        defer { plist_free(value) }
        var text: UnsafeMutablePointer<CChar>? = nil
        plist_get_string_val(value, &text)
        guard let text else { return nil }
        let result = String(cString: text)
        plist_mem_free(text)
        return result
    }

    func dataValue(_ key: String, domain: String? = nil) -> Data? {
        guard let value = fetch(key, domain: domain) else { return nil }
        defer { plist_free(value) }
        var bytes: UnsafeMutablePointer<CChar>? = nil
        var length: UInt64 = 0
        plist_get_data_val(value, &bytes, &length)
        guard let bytes else { return nil }
        let result = Data(bytes: bytes, count: Int(length))
        plist_mem_free(bytes)
        return result
    }

    func uintValue(_ key: String, domain: String? = nil) -> UInt64? {
        guard let value = fetch(key, domain: domain) else { return nil }
        defer { plist_free(value) }
        var number: UInt64 = 0
        plist_get_uint_val(value, &number)
        return number
    }

    private func fetch(_ key: String, domain: String?) -> plist_t? {
        var value: plist_t? = nil
        let error: UnsafeMutablePointer<IdeviceFfiError>? = key.withCString { keyPtr in
            if let domain {
                return domain.withCString { domainPtr in
                    lockdownd_get_value(client, keyPtr, domainPtr, &value)
                }
            }
            return lockdownd_get_value(client, keyPtr, nil, &value)
        }
        if let error {
            let detail = AfcIO.describe(error)
            idevice_error_free(error)
            log(String(format: L("lockdownd_get_value %@ 失败：%@"), String(key),
                       detail.isEmpty ? key : detail))
            return nil
        }
        return value
    }

    // MARK: - Services

    /// Starts `name` and opens its socket. The caller never owns the socket:
    /// `close()` shuts everything down.
    @discardableResult
    /// Starts a classic service. `tls` must only be true for callers that read
    /// through the `IdeviceHandle` (AFC): the TLS session wraps the socket, so a
    /// plain-text reader must not have it enabled.
    func startService(_ name: String, tls: Bool = false) throws -> LockdownService {
        var port: UInt16 = 0
        var usesTLS = false
        var startError: UnsafeMutablePointer<IdeviceFfiError>?
        name.withCString { identifier in
            startError = lockdownd_start_service(client, identifier, &port, &usesTLS)
        }
        if let error = Self.take(startError, "lockdownd_start_service(\(name)) 失败") {
            throw LockdownFailure(message: String(format: L("免 VPN 直连：%@ 不可用（%@）"),
                                                  name, error.message))
        }
        log(String(format: LD("直连配对：服务 %@ 端口=%d TLS=%@"),
                   name, Int(port), String(describing: usesTLS)))
        guard let fd = DirectLockdownTransport.openSocket(from: candidate, port: port, log: log) else {
            throw LockdownFailure(message: String(format: L("免 VPN 直连：%@ 端口 %d 无法连接"),
                                                  name, Int(port)))
        }

        // Only AFC needs an `IdeviceHandle` (its client reads through it). The
        // stream services are read from the socket itself, either as plain text
        // or through our own client TLS, so no handle is created for them.
        var device: OpaquePointer?
        if tls {
            let label = "3uFPSync"
            let fdError: UnsafeMutablePointer<IdeviceFfiError>? = label.withCString { text in
                idevice_from_fd(fd, text, &device)
            }
            if let error = Self.take(fdError, "idevice_from_fd(\(name)) 失败") {
                shutdown(fd, SHUT_RDWR)
                throw LockdownFailure(message: error.message)
            }
            if usesTLS, let device,
               let error = Self.take(idevice_start_session(device, pairRecord, false),
                                "\(name) TLS 会话失败") {
                idevice_free(device)
                shutdown(fd, SHUT_RDWR)
                throw LockdownFailure(message: error.message)
            }
        }

        let service = LockdownService(name: name, port: port, usesTLS: usesTLS, fd: fd, device: device)
        services.append(service)
        return service
    }

    /// Starts `com.apple.mobile.heartbeat` and answers Marco/Polo.
    ///
    /// AirTraffic closes `com.apple.atc` on the first message unless a
    /// heartbeat link from the same host is open (the phone logs
    /// `Watching: ... [pid=.. (atc ..)]` per link), which is exactly what a
    /// silent `-9807 closed` after a successful TLS handshake looks like.
    @discardableResult
    func ensureHeartbeat(log heartbeatLog: @escaping (String) -> Void) -> Bool {
        if heartbeat?.isAnswering == true { return true }
        heartbeat?.stop()
        do {
            let service = try startService("com.apple.mobile.heartbeat", tls: true)
            guard let device = service.device else {
                throw LockdownFailure(message: L("免 VPN 直连：heartbeat 句柄为空"))
            }
            // The heartbeat thread owns the socket and the handle from here on.
            detachHeartbeatSocket(service.name)
            var client: OpaquePointer?
            if let error = Self.take(heartbeat_new(device, &client), "heartbeat_new 失败") {
                // The handle is now owned by the client side; letting the
                // session close its socket is enough (never free it twice).
                throw error
            }
            guard let client else {
                throw LockdownFailure(message: L("免 VPN 直连：heartbeat 句柄为空"))
            }
            let started = DirectHeartbeat(client: client, log: heartbeatLog)
            let answered = started.waitUntilAnswered(timeout: 5)
            heartbeat = started
            heartbeatLog(String(format: LD("直连配对：heartbeat 已启动 answered=%@"),
                                String(describing: answered)))
            return answered
        } catch {
            heartbeatLog(String(format: LD("直连配对：heartbeat 启动失败（%@）"),
                                error.localizedDescription))
            return false
        }
    }

    /// Hands the heartbeat socket to its own thread: stop tracking it so
    /// `close()` does not shut the descriptor down or free the handle twice.
    private func detachHeartbeatSocket(_ name: String) {
        guard let index = services.lastIndex(where: { $0.name == name }) else { return }
        heartbeatFd = services[index].fd
        services[index].fd = -1
        services[index].device = nil
    }

    /// AFC over the classic service. The FFI client takes the Idevice handle.
    func afcClient() throws -> OpaquePointer {
        let service = try startService("com.apple.afc", tls: true)
        guard let device = service.device else {
            throw LockdownFailure(message: L("免 VPN 直连：AFC 句柄为空"))
        }
        var afc: OpaquePointer?
        if let error = Self.take(afc_client_new(device, &afc), "afc_client_new 失败") {
            throw LockdownFailure(message: error.message)
        }
        guard let afc else {
            throw LockdownFailure(message: L("免 VPN 直连：AFC 句柄为空"))
        }
        markConsumed(service.name)
        return afc
    }

    /// ATC / installation_proxy over the classic service port.
    ///
    /// Plain services are read from the socket directly. Services that announce
    /// `EnableServiceSSL` (ATC does on iOS 16) are wrapped in a client TLS
    /// session on *that same socket* — the service ticket is bound to the
    /// connection, so dialling the port a second time gets rejected.
    func streamConnection(service name: String,
                          log connectionLog: @escaping (String) -> Void) throws -> AtcConnection {
        let service = try startService(name)
        if name == "com.apple.atc" { atcAnnouncedTLS = service.usesTLS }
        if !service.usesTLS {
            let socket = service.fd
            var receive = timeval(tv_sec: 30, tv_usec: 0)
            setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &receive,
                       socklen_t(MemoryLayout<timeval>.size))
            return AtcConnection(socket: socket, log: connectionLog)
        }
        // TLS services (ATC, installation_proxy) run through the same FFI SSL
        // stack AFC and heartbeat already use: `idevice_start_session` turns the
        // service socket secure, and `idevice_to_stream` hands the encrypted
        // connection over as a plain read/write stream. The hand-rolled CFStream
        // TLS client this replaces completed the handshake and then saw the
        // device close (`-9807`) on the first read, for every service it tried.
        let fd = service.fd
        var device: OpaquePointer?
        let label = "3uFPSync"
        let fdError: UnsafeMutablePointer<IdeviceFfiError>? = label.withCString { text in
            idevice_from_fd(fd, text, &device)
        }
        if let error = Self.take(fdError, "idevice_from_fd(\(name)) 失败") {
            shutdown(fd, SHUT_RDWR)
            throw LockdownFailure(message: error.message)
        }
        guard let device else {
            shutdown(fd, SHUT_RDWR)
            throw LockdownFailure(message: L("免 VPN 直连：服务句柄为空"))
        }
        releaseSocket(name)
        detachDevice(name)
        if let error = Self.take(idevice_start_session(device, pairRecord, false),
                                 "\(name) TLS 会话失败") {
            idevice_free(device)
            throw LockdownFailure(message: error.message)
        }
        var stream: OpaquePointer?
        // `idevice_to_stream` consumes the Idevice handle.
        if let error = Self.take(idevice_to_stream(device, &stream), "idevice_to_stream 失败") {
            throw LockdownFailure(message: error.message)
        }
        guard let stream else { throw LockdownFailure(message: L("免 VPN 直连：服务流句柄为空")) }
        connectionLog(String(format: LD("直连配对：服务 %@ 已启用 FFI TLS 流"), name))
        return AtcConnection(stream: stream, ownsStream: true, log: connectionLog)
    }

    /// Hands the socket to a TLS channel: stop tracking it so `close()` does not
    /// shut it down twice.
    private func releaseSocket(_ name: String) {
        guard let index = services.lastIndex(where: { $0.name == name }) else { return }
        services[index].fd = -1
    }

    /// Drops the service's `IdeviceHandle` from the tracked list. Used when the
    /// handle is consumed (`idevice_to_stream`) or owned by a client.
    private func detachDevice(_ name: String) {
        guard let index = services.lastIndex(where: { $0.name == name }) else { return }
        services[index].device = nil
    }

    private func markConsumed(_ name: String) {
        guard let index = services.lastIndex(where: { $0.name == name }) else { return }
        services[index].device = nil
    }

    func close() {
        guard !closed else { return }
        closed = true
        heartbeat?.stop()
        if heartbeatFd >= 0 {
            shutdown(heartbeatFd, SHUT_RDWR)
            heartbeatFd = -1
        }
        heartbeat = nil
        for service in services {
            if let device = service.device { idevice_free(device) }
            if service.fd >= 0 { shutdown(service.fd, SHUT_RDWR) }
        }
        services.removeAll()
        lockdownd_client_free(client)
        idevice_pairing_file_free(pairRecord)
    }

    deinit { close() }

    private static func take(_ error: UnsafeMutablePointer<IdeviceFfiError>?,
                             _ fallback: String) -> LockdownFailure? {
        guard let error else { return nil }
        let detail = AfcIO.describe(error)
        idevice_error_free(error)
        return LockdownFailure(message: detail.isEmpty ? fallback : detail)
    }

}

/// How the flow reaches device services: an RSD adapter (rppairing tunnel or
/// the direct RSD route) or a classic lockdown session. The installer asks the
/// transport for an AFC client, an ATC connection and an installation_proxy
/// connection, so the rest of the flow does not care which one it got.
final class DeviceTransport {
    private(set) var lockdown: LockdownTransport?
    private(set) var adapter: OpaquePointer?
    private(set) var handshake: OpaquePointer?
    private(set) var heartbeat: DirectHeartbeat?
    private(set) var summary = ""
    private var streams: [OpaquePointer] = []

    var isLockdown: Bool { lockdown != nil }
    /// `com.apple.atc` announced TLS on this device (plain text then stays silent).
    var atcAnnouncedTLS: Bool { lockdown?.atcAnnouncedTLS ?? false }
    var isReady: Bool { lockdown != nil || (adapter != nil && handshake != nil) }

    func attach(lockdown: LockdownTransport, summary: String) {
        self.lockdown = lockdown
        self.summary = summary
    }

    func attach(adapter: OpaquePointer, handshake: OpaquePointer,
                heartbeat: DirectHeartbeat?, summary: String) {
        self.adapter = adapter
        self.handshake = handshake
        self.heartbeat = heartbeat
        self.summary = summary
    }

    // MARK: - Clients

    func afcClient() throws -> OpaquePointer {
        if let lockdown { return try lockdown.afcClient() }
        guard let adapter, let handshake else {
            throw LockdownFailure(message: L("配对隧道句柄为空"))
        }
        var afc: OpaquePointer?
        if let error = afc_client_connect_rsd(adapter, handshake, &afc) {
            let detail = AfcIO.describe(error)
            idevice_error_free(error)
            throw LockdownFailure(message: detail)
        }
        guard let afc else { throw LockdownFailure(message: L("AFC 句柄为空")) }
        return afc
    }

    /// ATC plus the RSD check-in label the caller must run first (nil when the
    /// connection is a classic lockdown service and needs no check-in).
    func atcConnection(log: @escaping (String) -> Void) throws
        -> (connection: AtcConnection, rsdCheckinLabel: String?) {
        if let lockdown {
            // Heartbeat first: without it the device drops ATC on the first
            // message (TLS handshake succeeds, then an immediate -9807).
            lockdown.ensureHeartbeat(log: log)
            let connection = try lockdown.streamConnection(service: "com.apple.atc", log: log)
            return (connection, nil)
        }
        guard let adapter, let handshake else {
            throw LockdownFailure(message: L("配对隧道句柄为空"))
        }
        guard let port = rsdServicePort(handshake: handshake,
                                        name: "com.apple.atc.shim.remote", log: log) else {
            throw LockdownFailure(message: L("RSD 没有公布 com.apple.atc.shim.remote"))
        }
        var stream: OpaquePointer?
        if let error = adapter_connect(adapter, port, &stream) {
            let detail = AfcIO.describe(error)
            idevice_error_free(error)
            throw LockdownFailure(message: detail)
        }
        guard let stream else { throw LockdownFailure(message: L("ATC 流句柄为空")) }
        streams.append(stream)
        return (AtcConnection(stream: stream, log: log), "3uFPSync")
    }

    func installationProxyConnection(log: @escaping (String) -> Void) throws
        -> (connection: AtcConnection, rsdCheckinLabel: String?) {
        if let lockdown {
            let connection = try lockdown.streamConnection(service: "com.apple.mobile.installation_proxy",
                                                           log: log)
            return (connection, nil)
        }
        guard let adapter, let handshake else {
            throw LockdownFailure(message: L("配对隧道句柄为空"))
        }
        let candidateNames = ["com.apple.mobile.installation_proxy.shim.remote",
                              "com.apple.mobile.installation_proxy"]
        var port: UInt16? = nil
        for name in candidateNames {
            if let found = silentRSDServicePort(handshake: handshake, name: name) {
                port = found
                log("RSD \(name) port=\(found)")
                break
            }
        }
        guard let port else {
            throw LockdownFailure(message: L("RSD 没有公布 installation_proxy 服务"))
        }
        var stream: OpaquePointer?
        if let error = adapter_connect(adapter, port, &stream) {
            let detail = AfcIO.describe(error)
            idevice_error_free(error)
            throw LockdownFailure(message: detail)
        }
        guard let stream else { throw LockdownFailure(message: L("InstallationProxy 流句柄为空")) }
        streams.append(stream)
        return (AtcConnection(stream: stream, log: log), "3uFPSync")
    }

    func close() {
        heartbeat?.stop()
        heartbeat = nil
        for stream in streams { idevice_stream_free(stream) }
        streams.removeAll()
        if let handshake { rsd_handshake_free(handshake) }
        if let adapter { adapter_free(adapter) }
        handshake = nil
        adapter = nil
        lockdown?.close()
        lockdown = nil
    }

    deinit { close() }

    // MARK: - RSD service lookups

    private func rsdServicePort(handshake: OpaquePointer, name: String,
                                log: @escaping (String) -> Void) -> UInt16? {
        var info: UnsafeMutablePointer<CRsdService>? = nil
        let error = name.withCString { rsd_get_service_info(handshake, $0, &info) }
        if let error {
            let detail = AfcIO.describe(error)
            idevice_error_free(error)
            log(String(format: L("rsd_get_service_info %@ 失败：%@"), String(name), detail))
            return nil
        }
        guard let info else { return nil }
        defer { rsd_free_service(info) }
        log("RSD \(name) port=\(info.pointee.port) usesRemoteXPC=\(info.pointee.uses_remote_xpc)")
        return info.pointee.port
    }

    private func silentRSDServicePort(handshake: OpaquePointer, name: String) -> UInt16? {
        var info: UnsafeMutablePointer<CRsdService>? = nil
        let error = name.withCString { rsd_get_service_info(handshake, $0, &info) }
        if let error {
            idevice_error_free(error)
            return nil
        }
        guard let info else { return nil }
        defer { rsd_free_service(info) }
        return info.pointee.port
    }
}
