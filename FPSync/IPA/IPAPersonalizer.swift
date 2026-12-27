import Foundation

struct IPAPersonalizeResult {
    let bundleIdentifier: String?
    let displayName: String?
    let modifiedSINFs: Int
    let skippedSINFs: Int
    let totalSINFs: Int
}

enum IPAPersonalizerError: LocalizedError {
    case invalidInput(String)
    case invalidZIP(String)
    case zip64Unsupported
    case unsafePath(String)
    case duplicateEntry(String)
    case unsupported(String)
    case sinfMalformed(String)
    case sinfNotC1F2
    case unencryptedIPA
    case cryptoFailed(String)
    case ioFailed(String)
    case sourceCredentialMismatch

    var errorDescription: String? {
        switch self {
        case .invalidInput(let message):
            return String(format: L("输入 IPA 无效：%@"), String(message))
        case .invalidZIP(let message):
            return String(format: L("ZIP 格式错误：%@"), String(message))
        case .zip64Unsupported:
            return L("不支持 ZIP64 格式的 IPA")
        case .unsafePath(let name):
            return String(format: L("IPA 包含不安全的路径：%@"), String(name))
        case .duplicateEntry(let name):
            return String(format: L("IPA 包含重复条目：%@"), String(name))
        case .unsupported(let message):
            return String(format: L("不支持：%@"), String(message))
        case .sinfMalformed(let message):
            return String(format: L("SINF 结构无效：%@"), String(message))
        case .sinfNotC1F2:
            return L("该 IPA 的 SINF 不是 c1f2 凭证加密")
        case .unencryptedIPA:
            return L("仅支持 App Store 下架的加密 IPA；未加密或已解密的 IPA 不提供安装")
        case .cryptoFailed(let message):
            return String(format: L("AES/MD5 加解密失败：%@"), String(message))
        case .ioFailed(let message):
            return String(format: L("读写文件失败：%@"), String(message))
        case .sourceCredentialMismatch:
            return L("该 IPA 的 SINF 无法用 c1f2 或提供的源凭证解密")
        }
    }
}

enum IPAPersonalizer {
    static let credentialHex = "c1f2fa8a9545286ebdc7dc59efc4ca3e"

    private static let maxSINFBytes = 16 * 1024 * 1024
    private static let maxInfoPlistBytes = 8 * 1024 * 1024

    /// 将 App Store 加密 IPA（SINF 由 c1f2 或 `sourceCredentialHex` 指定的源凭证加密）
    /// 重新个性化到目标 selector。未加密 / 已解密（无 SINF）的 IPA 会被拒绝。
    /// 同步执行，调用方应在后台队列调用。
    static func personalize(ipaURL: URL,
                            outputURL: URL,
                            target: SINFProcessor.Target = .c1f2,
                            sourceCredentialHex: String? = nil,
                            stripMetadata: Bool = true,
                            log: @escaping (String) -> Void) throws -> IPAPersonalizeResult {
        log(String(format: L("打开 IPA：%@"), String(ipaURL.lastPathComponent)))
        let trimmedSource = sourceCredentialHex?.trimmingCharacters(in: .whitespacesAndNewlines)
        let candidateSource = (trimmedSource?.isEmpty ?? true) ? nil : trimmedSource
        let sourceCredential: String?
        if let candidateSource {
            if (try? SINFProcessor.credentialBytes(candidateSource)) != nil {
                sourceCredential = candidateSource
                log(String(format: L("已提供源凭证（%d 位十六进制），仅在 c1f2 无法解开 priv 时使用"), Int(candidateSource.count)))
            } else {
                sourceCredential = nil
                log(L("源凭证格式无效（需 32 位十六进制），已忽略"))
            }
        } else {
            sourceCredential = nil
        }
        let archive: ZipArchive
        do {
            archive = try ZipArchive(url: ipaURL)
        } catch let error as IPAPersonalizerError {
            throw error
        } catch {
            throw IPAPersonalizerError.ioFailed(String(format: L("无法打开 %@：%@"), String(ipaURL.path), String(error.localizedDescription)))
        }
        defer { archive.close() }

        let sinfIndices = archive.entries.indices.filter {
            archive.entries[$0].nameString.lowercased().hasSuffix(".sinf")
        }
        log(String(format: L("发现 %d 个 SINF"), Int(sinfIndices.count)))

        var replacements: [Int: Data] = [:]
        var modifiedCount = 0
        var skippedCount = 0

        for index in sinfIndices {
            let entry = archive.entries[index]
            let oldData = try archive.readEntryPayload(index: index, maxBytes: maxSINFBytes)
            let outcome = try SINFProcessor.process(sinfData: oldData,
                                                       target: target,
                                                       sourceCredentialHex: sourceCredential) { message in
                log("[\(entry.nameString)] \(message)")
            }
            if outcome.modified {
                replacements[index] = outcome.data
                modifiedCount += 1
                log(String(format: L("已重新个性化：%@（%d → %d 字节）"), String(entry.nameString), Int(oldData.count), Int(outcome.data.count)))
            } else {
                skippedCount += 1
                log(String(format: L("已是目标 selector，跳过：%@"), String(entry.nameString)))
            }
        }

        let metadata = readInfoPlistMetadata(from: archive, log: log)

        guard !sinfIndices.isEmpty else {
            log(L("IPA 中没有 SINF：拒绝安装未加密 / 已解密的 IPA"))
            throw IPAPersonalizerError.unencryptedIPA
        }
        // App Store 靠 `iTunesMetadata.plist`（itemId / bundleid）把已安装的 App
        // 关联到账号的购买记录；整份删掉会让 App Store 显示「未下载」。所以这里
        // 保留条目、只清购买者身份字段（AppleID / DSPersonID / 下载账号信息）。
        var drop: Set<Int> = []
        if stripMetadata {
            for i in archive.entries.indices
            where archive.entries[i].nameString.lowercased().hasSuffix("itunesmetadata.plist") {
                let name = archive.entries[i].nameString
                if let scrubbed = try? Self.scrubbedStoreMetadata(from: archive, index: i) {
                    replacements[i] = scrubbed
                    log(String(format: L("保留 %@ 并清除账号字段（%d 字节）"),
                               name, Int(scrubbed.count)))
                } else {
                    drop.insert(i)
                    log(String(format: L("匿名化：移除 %@"), name))
                }
            }
        }
        try ZipArchive.writeRewritten(archive: archive, replacements: replacements, drop: drop, outputURL: outputURL, log: log)
        log(String(format: L("已输出：%@"), String(outputURL.path)))

        return IPAPersonalizeResult(
            bundleIdentifier: metadata.bundleIdentifier,
            displayName: metadata.displayName,
            modifiedSINFs: modifiedCount,
            skippedSINFs: skippedCount,
            totalSINFs: sinfIndices.count
        )
    }

    private static func readInfoPlistMetadata(from archive: ZipArchive, log: (String) -> Void) -> (bundleIdentifier: String?, displayName: String?) {
        guard let index = archive.entries.firstIndex(where: { isMainAppInfoPlist($0.nameString) }) else {
            return (nil, nil)
        }
        do {
            let data = try archive.readEntryPayload(index: index, maxBytes: maxInfoPlistBytes)
            let plist = try PropertyListSerialization.propertyList(from: data, options: [], format: nil)
            guard let dict = plist as? [String: Any] else { return (nil, nil) }
            let bundleID = dict["CFBundleIdentifier"] as? String
            let displayName = (dict["CFBundleDisplayName"] as? String) ?? (dict["CFBundleName"] as? String)
            return (bundleID, displayName)
        } catch {
            log(String(format: L("读取 Info.plist 失败（忽略）：%@"), String(error.localizedDescription)))
            return (nil, nil)
        }
    }

    /// 购买者身份字段：整份登记的账号、下载账号信息与密码令牌。`itemId`、
    /// bundle id、版本这些用来做商店关联的字段一律保留。
    private static let storeIdentityKeys: Set<String> = [
        "AppleID", "DSPersonID", "iTunesAccount", "AppleIDPasswordToken",
        "com.apple.iTunesStore.downloadInfo", "downloadInfo", "AccountInfo",
        "DownloadInfo", "PurchaserEmail", "OwnerName",
    ]

    private static func scrubbedStoreMetadata(from archive: ZipArchive, index: Int) throws -> Data? {
        let data = try archive.readEntryPayload(index: index, maxBytes: maxInfoPlistBytes)
        guard var dict = try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] else {
            return nil
        }
        scrubIdentity(&dict)
        return try PropertyListSerialization.data(fromPropertyList: dict, format: .binary, options: 0)
    }

    private static func scrubIdentity(_ dict: inout [String: Any]) {
        for key in dict.keys.filter({ storeIdentityKeys.contains($0) }) {
            dict.removeValue(forKey: key)
        }
        for (key, value) in dict {
            if var nested = value as? [String: Any] {
                scrubIdentity(&nested)
                dict[key] = nested
            } else if let list = value as? [Any] {
                dict[key] = list.map { item -> Any in
                    guard var nested = item as? [String: Any] else { return item }
                    scrubIdentity(&nested)
                    return nested
                }
            }
        }
    }

    private static func isMainAppInfoPlist(_ name: String) -> Bool {
        let parts = name.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        return parts.count == 3 && parts[0] == "Payload" && parts[1].hasSuffix(".app") && parts[2] == "Info.plist"
    }
}
