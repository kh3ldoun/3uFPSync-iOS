import Foundation

/// One installation job started from the UI.
enum InstallSource: Equatable {
    case localDevVPN
    case ipaFile(URL)
    case reauthorize

    var displayName: String {
        switch self {
        case .localDevVPN: return "LocalDevVPN"
        case .ipaFile(let url): return url.deletingPathExtension().lastPathComponent
        case .reauthorize: return L("设备授权")
        }
    }
}

/// Linear stages shown by the installer UI.
enum InstallStage: Int, CaseIterable, Identifiable {
    case prepare
    case authorize
    case repackage
    case upload
    case install
    case finished

    var id: Int { rawValue }

    var title: String {
        switch self {
        case .prepare: return L("连接设备")
        case .authorize: return L("授权同步")
        case .repackage: return L("处理 IPA")
        case .upload: return L("上传安装包")
        case .install: return L("安装应用")
        case .finished: return L("完成")
        }
    }

    var symbol: String {
        switch self {
        case .prepare: return "cable.connector"
        case .authorize: return "checkmark.shield"
        case .repackage: return "shippingbox"
        case .upload: return "arrow.up.circle"
        case .install: return "arrow.down.app"
        case .finished: return "checkmark.seal.fill"
        }
    }
}

struct InstallReport {
    let appName: String
    let bundleIdentifier: String?
    let installed: Bool
    let message: String
}

enum InstallEvent {
    case stage(InstallStage, String)
    case progress(Double)
    case log(String)
    case authorized(udid: String)
    case finished(InstallReport)
}

enum InstallEngine {
    enum AuthProvider: String {
        case aid = "aid"
        case i4cn = "i4cn"
        case threeU = "threeu"

        /// True for providers that use the 3u/i4.cn binary PackType AirFair
        /// protocol and c1f2 IPA personalization.
        var usesThreeUProtocol: Bool {
            switch self {
            case .i4cn, .threeU: return true
            case .aid: return false
            }
        }

        var displayName: String {
            switch self {
            case .aid: return "aid"
            case .i4cn: return "i4.cn"
            case .threeU: return "3uTools"
            }
        }
    }

    struct Configuration {
        let pairingData: Data
        let pairingKind: PairingKind
        let peerIP: String
        let lockdownPort: UInt16
        let remotePairingPort: UInt16
        var skipAuthorization: Bool = false
        /// Optional FairPlay credential that originally wrapped the SINF `priv`
        /// record; used only when the target c1f2 credential cannot decrypt it.
        var sourceCredentialHex: String? = nil
        /// Authorization service: `aid` (aidserv/aid native), `i4cn` (i4.cn c1f2),
        /// or `threeU` (3uTools c1f2).
        var authProvider: AuthProvider = .aid
        /// DSID passed to the aid server; 0 lets the server choose its default.
        var aidDSID: Int64 = 0
    }

    /// Name of the IPA bundled with the app (added as a bundle resource).
    static let bundledLocalDevVPNResource = "LocalDevVPN_1.3.0.c1f2"

    /// Runs the whole flow synchronously on the caller's background queue.
    /// Called by `InstallViewModel`; implemented in InstallEngine+Flow.swift.
    static func run(configuration: Configuration, source: InstallSource,
                    cancelToken: CancelToken,
                    onEvent: @escaping (InstallEvent) -> Void) {
        flowRun(configuration: configuration, source: source,
                cancelToken: cancelToken, onEvent: onEvent)
    }
}
