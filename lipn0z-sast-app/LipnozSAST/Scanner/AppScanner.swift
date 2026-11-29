import UIKit
import MachO

class AppScanner {

	static func listInstalledApps() -> [InstalledApp] {
		let fm = FileManager.default
		var apps: [InstalledApp] = []
		let appsDir = "/Applications"

		guard let entries = try? fm.contentsOfDirectory(atPath: appsDir) else { return [] }
		for entry in entries.sorted() {
			guard entry.hasSuffix(".app") else { continue }
			let appPath = "\(appsDir)/\(entry)"
			let plistPath = "\(appPath)/Info.plist"
			guard let plist = NSDictionary(contentsOfFile: plistPath) as? [String: Any] else { continue }

			let name = (plist["CFBundleDisplayName"] as? String) ?? (plist["CFBundleName"] as? String) ?? entry
			let bundleId = (plist["CFBundleIdentifier"] as? String) ?? ""
			let version = (plist["CFBundleShortVersionString"] as? String) ?? "?"

			var icon: UIImage? = nil
			if let iconFiles = (plist["CFBundleIcons"] as? [String: Any])?["CFBundlePrimaryIcon"] as? [String: Any],
			   let iconNames = iconFiles["CFBundleIconFiles"] as? [String],
			   let iconName = iconNames.last {
				icon = UIImage(contentsOfFile: "\(appPath)/\(iconName)@2x.png")
					?? UIImage(contentsOfFile: "\(appPath)/\(iconName).png")
			}

			apps.append(InstalledApp(name: name, bundleId: bundleId, version: version, path: appPath, icon: icon))
		}
		return apps
	}

	static func scan(appPath: String) -> ScanResult {
		let fm = FileManager.default
		let plistPath = "\(appPath)/Info.plist"
		let plist = (NSDictionary(contentsOfFile: plistPath) as? [String: Any]) ?? [:]

		let name = (plist["CFBundleDisplayName"] as? String) ?? (plist["CFBundleName"] as? String) ?? "Unknown"
		let bundleId = (plist["CFBundleIdentifier"] as? String) ?? ""
		let version = (plist["CFBundleShortVersionString"] as? String) ?? "?"
		let execName = (plist["CFBundleExecutable"] as? String) ?? ""
		let binaryPath = "\(appPath)/\(execName)"

		var findings: [Finding] = []

		// Info.plist
		findings += analyzePlist(plist)

		// Binary
		if fm.fileExists(atPath: binaryPath) {
			findings += analyzeBinary(binaryPath)
			findings += analyzeStrings(binaryPath)
			findings += analyzeJailbreakDetection(binaryPath)
		}

		// Storage
		findings += analyzeStorage(bundleId)

		findings.sort { $0.severity < $1.severity }
		return ScanResult(appName: name, bundleId: bundleId, version: version, appPath: appPath, findings: findings)
	}

	// MARK: - Plist
	private static func analyzePlist(_ plist: [String: Any]) -> [Finding] {
		var f: [Finding] = []

		if let ats = plist["NSAppTransportSecurity"] as? [String: Any] {
			if ats["NSAllowsArbitraryLoads"] as? Bool == true {
				f.append(Finding(severity: .high, category: "ATS", message: "NSAllowsArbitraryLoads = YES — all HTTP traffic allowed"))
			}
			if ats["NSAllowsArbitraryLoadsInWebContent"] as? Bool == true {
				f.append(Finding(severity: .medium, category: "ATS", message: "WebView HTTP traffic allowed"))
			}
			if let domains = ats["NSExceptionDomains"] as? [String: Any] {
				for (domain, config) in domains {
					if let c = config as? [String: Any], c["NSExceptionAllowsInsecureHTTPLoads"] as? Bool == true {
						f.append(Finding(severity: .medium, category: "ATS", message: "HTTP exception: \(domain)"))
					}
				}
			}
		}

		if let urlTypes = plist["CFBundleURLTypes"] as? [[String: Any]] {
			for urlType in urlTypes {
				if let schemes = urlType["CFBundleURLSchemes"] as? [String] {
					for scheme in schemes {
						f.append(Finding(severity: .info, category: "URL Scheme", message: "\(scheme)://"))
					}
				}
			}
		}

		if let bgModes = plist["UIBackgroundModes"] as? [String] {
			if bgModes.contains("location") {
				f.append(Finding(severity: .medium, category: "Privacy", message: "Background location tracking"))
			}
			if bgModes.contains("audio") {
				f.append(Finding(severity: .low, category: "Privacy", message: "Background audio"))
			}
		}

		let privacyKeys: [(String, String)] = [
			("NSCameraUsageDescription", "Camera"),
			("NSMicrophoneUsageDescription", "Microphone"),
			("NSLocationAlwaysUsageDescription", "Location Always"),
			("NSContactsUsageDescription", "Contacts"),
			("NSPhotoLibraryUsageDescription", "Photos"),
			("NSFaceIDUsageDescription", "Face ID"),
			("NSUserTrackingUsageDescription", "User Tracking"),
		]
		var perms: [String] = []
		for (key, label) in privacyKeys {
			if plist[key] != nil { perms.append(label) }
		}
		if !perms.isEmpty {
			f.append(Finding(severity: .info, category: "Permissions", message: perms.joined(separator: ", ")))
		}
		if perms.count > 5 {
			f.append(Finding(severity: .medium, category: "Privacy", message: "Excessive: \(perms.count) permissions"))
		}

		return f
	}

	// MARK: - Binary
	private static func analyzeBinary(_ path: String) -> [Finding] {
		var f: [Finding] = []
		guard let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe),
			  data.count > MemoryLayout<mach_header_64>.size else { return f }

		let magic: UInt32 = data.withUnsafeBytes { $0.load(as: UInt32.self) }
		guard magic == MH_MAGIC_64 else {
			if magic == FAT_CIGAM || magic == FAT_MAGIC {
				f.append(Finding(severity: .info, category: "Binary", message: "Fat binary (universal)"))
			}
			return f
		}

		let header: mach_header_64 = data.withUnsafeBytes { $0.load(as: mach_header_64.self) }

		if header.flags & UInt32(MH_PIE) == 0 {
			f.append(Finding(severity: .high, category: "Binary", message: "No PIE — ASLR disabled!"))
		} else {
			f.append(Finding(severity: .info, category: "Binary", message: "PIE enabled (ASLR)"))
		}

		var hasCanary = false
		var hasRPath = false
		var offset = MemoryLayout<mach_header_64>.size
		for _ in 0..<header.ncmds {
			guard offset + MemoryLayout<load_command>.size <= data.count else { break }
			let cmd: load_command = data.withUnsafeBytes { ptr in
				ptr.load(fromByteOffset: offset, as: load_command.self)
			}

			if cmd.cmd == LC_LOAD_DYLIB || cmd.cmd == UInt32(LC_LOAD_WEAK_DYLIB) {
				let dylib: dylib_command = data.withUnsafeBytes { ptr in
					ptr.load(fromByteOffset: offset, as: dylib_command.self)
				}
				let nameOff = offset + Int(dylib.dylib.name.offset)
				if nameOff < data.count {
					let nameData = data[nameOff..<min(nameOff + 256, data.count)]
					if let name = String(data: nameData.prefix(while: { $0 != 0 }), encoding: .utf8) {
						if name.contains("libclang_rt") { hasCanary = true }
					}
				}
			}
			if cmd.cmd == LC_RPATH { hasRPath = true }
			offset += Int(cmd.cmdsize)
		}

		if !hasCanary {
			f.append(Finding(severity: .medium, category: "Binary", message: "No stack canary detected"))
		}
		if hasRPath {
			f.append(Finding(severity: .low, category: "Binary", message: "@rpath — potential dylib hijacking"))
		}

		return f
	}

	// MARK: - Strings
	private static func analyzeStrings(_ path: String) -> [Finding] {
		var f: [Finding] = []
		guard let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe) else { return f }

		var strings: [String] = []
		var current = ""
		for byte in data {
			if byte >= 0x20 && byte < 0x7F {
				current.append(Character(UnicodeScalar(byte)))
			} else {
				if current.count >= 10 { strings.append(current) }
				current = ""
			}
		}

		let secretPatterns: [(String, String, Finding.Severity)] = [
			("-----BEGIN.*PRIVATE KEY-----", "Private Key", .critical),
			("AKIA[0-9A-Z]{16}", "AWS Access Key", .critical),
			("sk_live_", "Stripe Live Secret", .critical),
			("sk_test_", "Stripe Test Secret", .high),
			("ghp_[A-Za-z0-9]{30,}", "GitHub Token", .high),
			("AIza[0-9A-Za-z_-]{35}", "Google API Key", .high),
			("eyJ[A-Za-z0-9_-]{20,}", "JWT Token", .medium),
		]

		for (pattern, name, sev) in secretPatterns {
			for str in strings {
				if str.range(of: pattern, options: .regularExpression) != nil {
					let preview = String(str.prefix(50)) + (str.count > 50 ? "..." : "")
					f.append(Finding(severity: sev, category: "Secrets", message: "\(name): \(preview)"))
					break
				}
			}
		}

		var httpCount = 0
		for str in strings {
			if str.hasPrefix("http://") && !str.hasPrefix("http://localhost") && !str.hasPrefix("http://127.") && !str.hasPrefix("http://schemas") {
				httpCount += 1
				if httpCount <= 2 {
					f.append(Finding(severity: .medium, category: "Network", message: "HTTP: \(String(str.prefix(60)))"))
				}
			}
		}
		if httpCount > 2 {
			f.append(Finding(severity: .medium, category: "Network", message: "+\(httpCount - 2) more HTTP URLs"))
		}

		return f
	}

	// MARK: - Jailbreak Detection
	private static func analyzeJailbreakDetection(_ path: String) -> [Finding] {
		var f: [Finding] = []
		guard let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe),
			  let content = String(data: data, encoding: .ascii) else { return f }

		let jbPaths = ["/Applications/Cydia.app", "/usr/sbin/sshd", "/bin/bash", "/etc/apt", "/var/jb", "cydia://"]
		let jbAPIs = ["DYLD_INSERT_LIBRARIES", "dyld_get_image_name", "_dyld_image_count"]

		let pathHits = jbPaths.filter { content.contains($0) }.count
		let apiHits = jbAPIs.filter { content.contains($0) }.count

		if pathHits >= 3 && apiHits >= 2 {
			f.append(Finding(severity: .info, category: "JB Detect", message: "Strong detection (\(pathHits) paths, \(apiHits) APIs)"))
		} else if pathHits > 0 {
			f.append(Finding(severity: .low, category: "JB Detect", message: "Weak detection (\(pathHits) paths)"))
		} else {
			f.append(Finding(severity: .low, category: "JB Detect", message: "No jailbreak detection"))
		}

		if content.contains("SecTrustEvaluate") || content.contains("TrustKit") || content.contains("evaluateServerTrust") {
			f.append(Finding(severity: .info, category: "SSL Pin", message: "SSL pinning detected"))
		} else {
			f.append(Finding(severity: .medium, category: "SSL Pin", message: "No SSL pinning — MITM risk"))
		}

		return f
	}

	// MARK: - Storage
	private static func analyzeStorage(_ bundleId: String) -> [Finding] {
		var f: [Finding] = []
		let fm = FileManager.default
		let containerBase = "/var/mobile/Containers/Data/Application"

		guard let containers = try? fm.contentsOfDirectory(atPath: containerBase) else { return f }

		for uuid in containers {
			let containerPath = "\(containerBase)/\(uuid)"
			let metaPath = "\(containerPath)/.com.apple.mobile_container_manager.metadata.plist"
			guard let meta = NSDictionary(contentsOfFile: metaPath) as? [String: Any],
				  (meta["MCMMetadataIdentifier"] as? String) == bundleId else { continue }

			guard let enumerator = fm.enumerator(atPath: containerPath) else { break }
			var sqliteCount = 0
			while let file = enumerator.nextObject() as? String {
				let fullPath = "\(containerPath)/\(file)"
				if file.hasSuffix(".sqlite") || file.hasSuffix(".db") || file.hasSuffix(".sqlite3") {
					sqliteCount += 1
				}
				if file.hasSuffix(".plist") && !file.hasPrefix(".") {
					if let d = NSDictionary(contentsOfFile: fullPath) as? [String: Any] {
						for (key, val) in d {
							let lk = key.lowercased()
							if (lk.contains("password") || lk.contains("token") || lk.contains("secret") || lk.contains("apikey")),
							   let sv = val as? String, !sv.isEmpty {
								f.append(Finding(severity: .critical, category: "Storage", message: "Sensitive key '\(key)' in \(file)"))
							}
						}
					}
				}
				if file.hasSuffix(".log") {
					if let content = try? String(contentsOfFile: fullPath, encoding: .utf8) {
						if content.contains("password") || content.contains("Bearer ") {
							f.append(Finding(severity: .high, category: "Logging", message: "Credentials in \(file)"))
						}
					}
				}
			}
			if sqliteCount > 0 {
				f.append(Finding(severity: .info, category: "Storage", message: "\(sqliteCount) SQLite databases"))
			}
			break
		}
		return f
	}

	// MARK: - IPA Scan
	static func scanIPA(at ipaPath: String) -> ScanResult? {
		let fm = FileManager.default
		let tmpDir = NSTemporaryDirectory() + "lipn0z-sast-\(UUID().uuidString)"

		defer { try? fm.removeItem(atPath: tmpDir) }
		try? fm.createDirectory(atPath: tmpDir, withIntermediateDirectories: true)

		var pid: pid_t = 0
		let argv: [UnsafeMutablePointer<CChar>?] = [
			strdup("/usr/bin/unzip"), strdup("-q"), strdup("-o"),
			strdup(ipaPath), strdup("-d"), strdup(tmpDir), nil
		]
		defer { argv.forEach { free($0) } }

		posix_spawn(&pid, "/usr/bin/unzip", nil, nil, argv.map { $0 }, nil)

		var status: Int32 = 0
		waitpid(pid, &status, 0)

		let payloadPath = "\(tmpDir)/Payload"
		guard let entries = try? fm.contentsOfDirectory(atPath: payloadPath) else { return nil }
		guard let appDir = entries.first(where: { $0.hasSuffix(".app") }) else { return nil }

		return scan(appPath: "\(payloadPath)/\(appDir)")
	}
}
