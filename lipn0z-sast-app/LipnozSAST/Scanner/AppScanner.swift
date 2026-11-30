import UIKit
import MachO

class AppScanner {

	static func listInstalledApps() -> [InstalledApp] {
		let fm = FileManager.default
		var apps: [InstalledApp] = []

		for appsDir in ["/Applications", "/var/containers/Bundle/Application"] {
			guard let entries = try? fm.contentsOfDirectory(atPath: appsDir) else { continue }
			for entry in entries.sorted() {
				let path: String
				if entry.hasSuffix(".app") {
					path = "\(appsDir)/\(entry)"
				} else {
					guard let sub = try? fm.contentsOfDirectory(atPath: "\(appsDir)/\(entry)") else { continue }
					guard let app = sub.first(where: { $0.hasSuffix(".app") }) else { continue }
					path = "\(appsDir)/\(entry)/\(app)"
				}
				let plistPath = "\(path)/Info.plist"
				guard let plist = NSDictionary(contentsOfFile: plistPath) as? [String: Any] else { continue }
				let name = (plist["CFBundleDisplayName"] as? String) ?? (plist["CFBundleName"] as? String) ?? entry
				let bundleId = (plist["CFBundleIdentifier"] as? String) ?? ""
				let version = (plist["CFBundleShortVersionString"] as? String) ?? "?"
				var icon: UIImage? = nil
				if let iconFiles = (plist["CFBundleIcons"] as? [String: Any])?["CFBundlePrimaryIcon"] as? [String: Any],
				   let iconNames = iconFiles["CFBundleIconFiles"] as? [String],
				   let iconName = iconNames.last {
					icon = UIImage(contentsOfFile: "\(path)/\(iconName)@2x.png")
						?? UIImage(contentsOfFile: "\(path)/\(iconName).png")
				}
				apps.append(InstalledApp(name: name, bundleId: bundleId, version: version, path: path, icon: icon))
			}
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

		findings += analyzePlist(plist)
		findings += analyzeFrameworks(appPath)
		findings += analyzeFirebaseConfig(appPath)
		findings += analyzeProvisioningProfile(appPath)

		if fm.fileExists(atPath: binaryPath) {
			findings += analyzeBinary(binaryPath)
			findings += analyzeStringsOptimized(binaryPath)
			findings += analyzeJailbreakDetection(binaryPath)
			findings += analyzeCryptoAndAPIs(binaryPath)
		}

		findings += analyzeStorage(bundleId)
		findings += analyzeDataFiles(appPath)

		findings.sort { $0.severity < $1.severity }
		return ScanResult(appName: name, bundleId: bundleId, version: version, appPath: appPath, findings: findings)
	}

	// MARK: - Plist
	private static func analyzePlist(_ plist: [String: Any]) -> [Finding] {
		var f: [Finding] = []

		if let ats = plist["NSAppTransportSecurity"] as? [String: Any] {
			if ats["NSAllowsArbitraryLoads"] as? Bool == true {
				f.append(Finding(severity: .high, category: "ATS", message: "NSAllowsArbitraryLoads = YES — all HTTP allowed"))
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
			var schemes: [String] = []
			for urlType in urlTypes {
				if let s = urlType["CFBundleURLSchemes"] as? [String] { schemes += s }
			}
			if !schemes.isEmpty {
				f.append(Finding(severity: .info, category: "URL Schemes", message: schemes.joined(separator: ", ")))
			}
			if schemes.count > 5 {
				f.append(Finding(severity: .low, category: "URL Schemes", message: "\(schemes.count) URL schemes — large attack surface"))
			}
		}

		if let bgModes = plist["UIBackgroundModes"] as? [String] {
			if bgModes.contains("location") {
				f.append(Finding(severity: .medium, category: "Privacy", message: "Background location tracking"))
			}
			if bgModes.contains("audio") {
				f.append(Finding(severity: .low, category: "Privacy", message: "Background audio"))
			}
			if bgModes.contains("fetch") {
				f.append(Finding(severity: .info, category: "Privacy", message: "Background fetch enabled"))
			}
		}

		let privacyKeys: [(String, String)] = [
			("NSCameraUsageDescription", "Camera"),
			("NSMicrophoneUsageDescription", "Microphone"),
			("NSLocationAlwaysUsageDescription", "Location Always"),
			("NSLocationWhenInUseUsageDescription", "Location WhenInUse"),
			("NSContactsUsageDescription", "Contacts"),
			("NSPhotoLibraryUsageDescription", "Photos"),
			("NSPhotoLibraryAddUsageDescription", "Photo Save"),
			("NSFaceIDUsageDescription", "Face ID"),
			("NSUserTrackingUsageDescription", "User Tracking"),
			("NSBluetoothAlwaysUsageDescription", "Bluetooth"),
			("NSCalendarsUsageDescription", "Calendars"),
			("NSMotionUsageDescription", "Motion"),
			("NSSpeechRecognitionUsageDescription", "Speech"),
			("NSHealthShareUsageDescription", "Health Read"),
		]
		var perms: [String] = []
		for (key, label) in privacyKeys {
			if plist[key] != nil { perms.append(label) }
		}
		if !perms.isEmpty {
			f.append(Finding(severity: .info, category: "Permissions", message: perms.joined(separator: ", ")))
		}
		if perms.count > 5 {
			f.append(Finding(severity: .medium, category: "Privacy", message: "Excessive: \(perms.count) permissions requested"))
		}
		if perms.contains("User Tracking") {
			f.append(Finding(severity: .medium, category: "Tracking", message: "App Tracking Transparency — tracks users across apps"))
		}

		if let queries = plist["LSApplicationQueriesSchemes"] as? [String], queries.count > 10 {
			f.append(Finding(severity: .low, category: "Recon", message: "Queries \(queries.count) URL schemes — app fingerprinting"))
		}

		return f
	}

	// MARK: - Frameworks & SDKs
	private static func analyzeFrameworks(_ appPath: String) -> [Finding] {
		var f: [Finding] = []
		let fwPath = "\(appPath)/Frameworks"
		guard let frameworks = try? FileManager.default.contentsOfDirectory(atPath: fwPath) else { return f }

		let trackers: [(String, String, Finding.Severity)] = [
			("FBSDKCoreKit", "Facebook SDK — user data shared with Meta", .medium),
			("FBAudienceNetwork", "Facebook Audience Network — ad tracking", .medium),
			("FBAEMKit", "Facebook Aggregated Event Measurement", .low),
			("FBSDKLoginKit", "Facebook Login — social auth", .info),
			("FirebaseAnalytics", "Firebase Analytics — Google telemetry", .low),
			("GoogleAnalytics", "Google Analytics — usage tracking", .low),
			("GoogleTagManager", "Google Tag Manager — remote config tracking", .low),
			("GoogleAdsOnDeviceConversion", "Google Ads conversion tracking", .medium),
			("GoogleAppMeasurement", "Google App Measurement — telemetry", .low),
			("Adjust", "Adjust SDK — attribution tracking", .medium),
			("AdjustSigSdk", "Adjust Signature SDK — anti-fraud tracking", .low),
			("Clarity", "Microsoft Clarity — session recording/heatmaps", .high),
			("Braze", "Braze — marketing automation", .low),
			("Amplitude", "Amplitude — product analytics", .low),
			("Mixpanel", "Mixpanel — event tracking", .low),
			("Segment", "Segment — data pipeline", .medium),
			("AppsFlyer", "AppsFlyer — mobile attribution", .medium),
			("Branch", "Branch — deep link attribution", .low),
			("Crashlytics", "Firebase Crashlytics — crash reporting", .info),
			("Sentry", "Sentry — error tracking", .info),
			("NewRelic", "New Relic — performance monitoring", .info),
		]

		var trackerCount = 0
		for (name, desc, sev) in trackers {
			if frameworks.contains(where: { $0.contains(name) }) {
				f.append(Finding(severity: sev, category: "Tracker", message: desc))
				trackerCount += 1
			}
		}
		if trackerCount >= 5 {
			f.append(Finding(severity: .high, category: "Tracking", message: "\(trackerCount) tracking SDKs — heavy surveillance"))
		}

		let dangerousLibs: [(String, String, Finding.Severity)] = [
			("AFNetworking", "AFNetworking — check SSL validation config", .low),
			("Alamofire", "Alamofire — verify certificate pinning", .info),
			("SwiftyJSON", "SwiftyJSON — verify no unsafe parsing", .info),
			("Realm", "Realm DB — check encryption config", .low),
			("SQLite", "SQLite — verify parameterized queries", .low),
		]
		for (name, desc, sev) in dangerousLibs {
			if frameworks.contains(where: { $0.contains(name) }) {
				f.append(Finding(severity: sev, category: "Library", message: desc))
			}
		}

		f.append(Finding(severity: .info, category: "Frameworks", message: "\(frameworks.count) embedded frameworks"))
		return f
	}

	// MARK: - Firebase/Google Config
	private static func analyzeFirebaseConfig(_ appPath: String) -> [Finding] {
		var f: [Finding] = []
		let googlePlist = "\(appPath)/GoogleService-Info.plist"
		guard let config = NSDictionary(contentsOfFile: googlePlist) as? [String: Any] else { return f }

		if let apiKey = config["API_KEY"] as? String {
			f.append(Finding(severity: .high, category: "Firebase", message: "API Key exposed: \(apiKey)"))
		}
		if let dbURL = config["DATABASE_URL"] as? String {
			f.append(Finding(severity: .high, category: "Firebase", message: "Database URL: \(dbURL)"))
		}
		if let bucket = config["STORAGE_BUCKET"] as? String, !bucket.isEmpty {
			f.append(Finding(severity: .medium, category: "Firebase", message: "Storage bucket: \(bucket)"))
		}
		if let projectId = config["PROJECT_ID"] as? String {
			f.append(Finding(severity: .info, category: "Firebase", message: "Project: \(projectId)"))
		}
		if let gcmSender = config["GCM_SENDER_ID"] as? String {
			f.append(Finding(severity: .low, category: "Firebase", message: "GCM Sender: \(gcmSender)"))
		}
		if let clientId = config["CLIENT_ID"] as? String {
			f.append(Finding(severity: .medium, category: "Firebase", message: "OAuth Client ID exposed"))
		}
		if config["IS_ADS_ENABLED"] as? Bool == true || config["IS_ADS_ENABLED"] as? Int == 1 {
			f.append(Finding(severity: .medium, category: "Firebase", message: "Ads tracking enabled"))
		}
		if config["IS_ANALYTICS_ENABLED"] as? Bool == true || config["IS_ANALYTICS_ENABLED"] as? Int == 1 {
			f.append(Finding(severity: .low, category: "Firebase", message: "Analytics enabled"))
		}

		return f
	}

	// MARK: - Provisioning Profile
	private static func analyzeProvisioningProfile(_ appPath: String) -> [Finding] {
		var f: [Finding] = []
		let provPath = "\(appPath)/embedded.mobileprovision"
		guard FileManager.default.fileExists(atPath: provPath),
			  let data = try? Data(contentsOf: URL(fileURLWithPath: provPath)),
			  let content = String(data: data, encoding: .ascii) else { return f }

		if content.contains("get-task-allow") && content.contains("<true/>") {
			f.append(Finding(severity: .high, category: "Provisioning", message: "get-task-allow = true — debuggable build!"))
		}
		if content.contains("ProvisionsAllDevices") {
			f.append(Finding(severity: .medium, category: "Provisioning", message: "Enterprise/ad-hoc — provisions all devices"))
		}
		if content.contains("development") {
			f.append(Finding(severity: .medium, category: "Provisioning", message: "Development profile — not production"))
		}
		f.append(Finding(severity: .info, category: "Provisioning", message: "embedded.mobileprovision present"))
		return f
	}

	// MARK: - Binary
	private static func analyzeBinary(_ path: String) -> [Finding] {
		var f: [Finding] = []
		guard let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe),
			  data.count > MemoryLayout<mach_header_64>.size else { return f }

		f.append(Finding(severity: .info, category: "Binary", message: "Size: \(ByteCountFormatter.string(fromByteCount: Int64(data.count), countStyle: .file))"))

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
		var hasARC = false
		var dylibNames: [String] = []
		var offset = MemoryLayout<mach_header_64>.size

		for _ in 0..<header.ncmds {
			guard offset + MemoryLayout<load_command>.size <= data.count else { break }
			let cmd: load_command = data.withUnsafeBytes { $0.load(fromByteOffset: offset, as: load_command.self) }

			if cmd.cmd == LC_LOAD_DYLIB || cmd.cmd == UInt32(LC_LOAD_WEAK_DYLIB) {
				let dylib: dylib_command = data.withUnsafeBytes { $0.load(fromByteOffset: offset, as: dylib_command.self) }
				let nameOff = offset + Int(dylib.dylib.name.offset)
				if nameOff < data.count {
					let nameData = data[nameOff..<min(nameOff + 256, data.count)]
					if let libName = String(data: nameData.prefix(while: { $0 != 0 }), encoding: .utf8) {
						dylibNames.append(libName)
						if libName.contains("libclang_rt") { hasCanary = true }
						if libName.contains("libobjc") || libName.contains("libarclite") { hasARC = true }
					}
				}
			}
			if cmd.cmd == LC_RPATH { hasRPath = true }
			if cmd.cmd == UInt32(0x26) { hasARC = true }
			offset += Int(cmd.cmdsize)
		}

		if !hasCanary {
			f.append(Finding(severity: .medium, category: "Binary", message: "No stack canary detected"))
		} else {
			f.append(Finding(severity: .info, category: "Binary", message: "Stack canary present"))
		}
		if hasRPath {
			f.append(Finding(severity: .low, category: "Binary", message: "@rpath — potential dylib hijacking"))
		}
		if !hasARC {
			f.append(Finding(severity: .medium, category: "Binary", message: "No ARC — manual memory management (use-after-free risk)"))
		}

		let weakDylibs = dylibNames.filter { $0.contains("weak") }
		if !weakDylibs.isEmpty {
			f.append(Finding(severity: .low, category: "Binary", message: "\(weakDylibs.count) weak-linked dylibs"))
		}

		return f
	}

	// MARK: - Strings (optimized for large binaries)
	private static func analyzeStringsOptimized(_ path: String) -> [Finding] {
		var f: [Finding] = []
		guard let fh = FileHandle(forReadingAtPath: path) else { return f }
		defer { fh.closeFile() }

		let fileSize = fh.seekToEndOfFile()
		fh.seek(toFileOffset: 0)

		let maxScan = min(fileSize, 8 * 1024 * 1024)
		guard let data = try? fh.read(upToCount: Int(maxScan)) else { return f }

		var strings: [String] = []
		var current = ""
		for byte in data {
			if byte >= 0x20 && byte < 0x7F {
				current.append(Character(UnicodeScalar(byte)))
			} else {
				if current.count >= 8 { strings.append(current) }
				current = ""
			}
		}
		if current.count >= 8 { strings.append(current) }

		let secretPatterns: [(String, String, Finding.Severity)] = [
			("-----BEGIN.*PRIVATE KEY-----", "Embedded Private Key", .critical),
			("AKIA[0-9A-Z]{16}", "AWS Access Key", .critical),
			("sk_live_[A-Za-z0-9]{20,}", "Stripe Live Key", .critical),
			("sk_test_[A-Za-z0-9]{20,}", "Stripe Test Key", .high),
			("ghp_[A-Za-z0-9]{30,}", "GitHub Personal Token", .high),
			("gho_[A-Za-z0-9]{30,}", "GitHub OAuth Token", .high),
			("AIza[0-9A-Za-z_-]{35}", "Google API Key", .high),
			("ya29\\.[A-Za-z0-9_-]{20,}", "Google OAuth Token", .critical),
			("xox[bsrap]-[A-Za-z0-9-]{10,}", "Slack Token", .critical),
			("sq0atp-[A-Za-z0-9_-]{20,}", "Square Access Token", .critical),
			("pk_live_[A-Za-z0-9]{20,}", "Stripe Publishable Key", .medium),
			("rk_live_[A-Za-z0-9]{20,}", "Stripe Restricted Key", .high),
			("eyJ[A-Za-z0-9_-]{30,}\\.[A-Za-z0-9_-]{30,}", "JWT Token", .medium),
			("mongodb(\\+srv)?://[^\\s]{10,}", "MongoDB Connection String", .critical),
			("postgres://[^\\s]{10,}", "PostgreSQL Connection String", .critical),
			("mysql://[^\\s]{10,}", "MySQL Connection String", .critical),
		]

		for (pattern, name, sev) in secretPatterns {
			for str in strings {
				if str.range(of: pattern, options: .regularExpression) != nil {
					let preview = String(str.prefix(60)) + (str.count > 60 ? "..." : "")
					f.append(Finding(severity: sev, category: "Secrets", message: "\(name): \(preview)"))
					break
				}
			}
		}

		var httpCount = 0
		for str in strings {
			if str.hasPrefix("http://") && !str.hasPrefix("http://localhost") &&
			   !str.hasPrefix("http://127.") && !str.hasPrefix("http://schemas") &&
			   !str.hasPrefix("http://www.w3.org") && !str.hasPrefix("http://ns.adobe") {
				httpCount += 1
				if httpCount <= 3 {
					f.append(Finding(severity: .medium, category: "Network", message: "HTTP: \(String(str.prefix(70)))"))
				}
			}
		}
		if httpCount > 3 {
			f.append(Finding(severity: .medium, category: "Network", message: "+\(httpCount - 3) more HTTP URLs"))
		}

		if fileSize > maxScan {
			f.append(Finding(severity: .info, category: "Scan", message: "Scanned first \(maxScan / 1024 / 1024)MB of \(fileSize / 1024 / 1024)MB binary"))
		}

		return f
	}

	// MARK: - Crypto & Dangerous APIs
	private static func analyzeCryptoAndAPIs(_ path: String) -> [Finding] {
		var f: [Finding] = []
		guard let fh = FileHandle(forReadingAtPath: path) else { return f }
		defer { fh.closeFile() }

		let maxScan = min(fh.seekToEndOfFile(), 8 * 1024 * 1024)
		fh.seek(toFileOffset: 0)
		guard let data = try? fh.read(upToCount: Int(maxScan)),
			  let content = String(data: data, encoding: .ascii) else { return f }

		if content.contains("CC_MD5") || content.contains("kCCAlgorithmMD5") {
			f.append(Finding(severity: .medium, category: "Crypto", message: "MD5 hash — weak, use SHA256+"))
		}
		if content.contains("CC_SHA1") || content.contains("kCCAlgorithmSHA1") {
			f.append(Finding(severity: .medium, category: "Crypto", message: "SHA1 hash — deprecated, use SHA256+"))
		}
		if content.contains("kCCAlgorithmDES") || content.contains("kCCAlgorithm3DES") {
			f.append(Finding(severity: .high, category: "Crypto", message: "DES/3DES encryption — broken cipher"))
		}
		if content.contains("kCCOptionECBMode") {
			f.append(Finding(severity: .high, category: "Crypto", message: "ECB mode — patterns leak through encryption"))
		}
		if content.contains("SecRandomCopyBytes") {
			f.append(Finding(severity: .info, category: "Crypto", message: "Secure random number generation"))
		}

		if content.contains("UIPasteboard") {
			f.append(Finding(severity: .medium, category: "Clipboard", message: "UIPasteboard used — clipboard data exposure risk"))
		}
		if content.contains("UIWebView") {
			f.append(Finding(severity: .high, category: "WebView", message: "UIWebView (deprecated) — XSS and JS injection risk"))
		}
		if content.contains("WKWebView") {
			f.append(Finding(severity: .info, category: "WebView", message: "WKWebView used"))
			if content.contains("javaScriptEnabled") {
				f.append(Finding(severity: .low, category: "WebView", message: "JavaScript enabled in WKWebView"))
			}
		}
		if content.contains("evaluateJavaScript") {
			f.append(Finding(severity: .medium, category: "WebView", message: "evaluateJavaScript — potential code injection"))
		}

		if content.contains("NSLog") {
			f.append(Finding(severity: .low, category: "Logging", message: "NSLog — may leak data to device console"))
		}
		if content.contains("os_log") {
			f.append(Finding(severity: .info, category: "Logging", message: "os_log used"))
		}

		if content.contains("dlopen") || content.contains("dlsym") {
			f.append(Finding(severity: .medium, category: "Injection", message: "dlopen/dlsym — dynamic library loading"))
		}
		if content.contains("method_exchangeImplementations") || content.contains("class_replaceMethod") {
			f.append(Finding(severity: .high, category: "Injection", message: "Method swizzling — runtime tampering capable"))
		}

		if content.contains("SecItemAdd") || content.contains("SecItemCopyMatching") {
			f.append(Finding(severity: .info, category: "Keychain", message: "Keychain API used for secure storage"))
		}
		if content.contains("kSecAttrAccessibleAlways") {
			f.append(Finding(severity: .high, category: "Keychain", message: "kSecAttrAccessibleAlways — data accessible when locked!"))
		}
		if content.contains("kSecAttrAccessibleAfterFirstUnlock") {
			f.append(Finding(severity: .low, category: "Keychain", message: "Keychain accessible after first unlock"))
		}

		if content.contains("canOpenURL") {
			f.append(Finding(severity: .info, category: "Recon", message: "canOpenURL — checks for installed apps"))
		}

		return f
	}

	// MARK: - Jailbreak Detection
	private static func analyzeJailbreakDetection(_ path: String) -> [Finding] {
		var f: [Finding] = []
		guard let fh = FileHandle(forReadingAtPath: path) else { return f }
		defer { fh.closeFile() }

		let maxScan = min(fh.seekToEndOfFile(), 8 * 1024 * 1024)
		fh.seek(toFileOffset: 0)
		guard let data = try? fh.read(upToCount: Int(maxScan)),
			  let content = String(data: data, encoding: .ascii) else { return f }

		let jbPaths = ["/Applications/Cydia.app", "/usr/sbin/sshd", "/bin/bash", "/etc/apt",
					   "/var/jb", "cydia://", "/Library/MobileSubstrate", "/usr/bin/ssh",
					   "/.installed_palera1n", "/var/lib/dpkg", "sileo://", "zbra://"]
		let jbAPIs = ["DYLD_INSERT_LIBRARIES", "dyld_get_image_name", "_dyld_image_count",
					  "fork()", "system()", "ptrace"]

		let pathHits = jbPaths.filter { content.contains($0) }.count
		let apiHits = jbAPIs.filter { content.contains($0) }.count

		if pathHits >= 4 && apiHits >= 2 {
			f.append(Finding(severity: .info, category: "JB Detect", message: "Strong detection (\(pathHits) paths, \(apiHits) APIs)"))
		} else if pathHits >= 2 {
			f.append(Finding(severity: .low, category: "JB Detect", message: "Moderate detection (\(pathHits) paths)"))
		} else if pathHits > 0 {
			f.append(Finding(severity: .low, category: "JB Detect", message: "Weak detection (\(pathHits) paths)"))
		} else {
			f.append(Finding(severity: .medium, category: "JB Detect", message: "No jailbreak detection"))
		}

		if content.contains("SecTrustEvaluate") || content.contains("TrustKit") ||
		   content.contains("evaluateServerTrust") || content.contains("SecTrustEvaluateWithError") ||
		   content.contains("AlamoFire") && content.contains("ServerTrustManager") {
			f.append(Finding(severity: .info, category: "SSL Pin", message: "SSL pinning detected"))
		} else {
			f.append(Finding(severity: .high, category: "SSL Pin", message: "No SSL pinning — MITM vulnerable"))
		}

		return f
	}

	// MARK: - Data Files
	private static func analyzeDataFiles(_ appPath: String) -> [Finding] {
		var f: [Finding] = []
		let fm = FileManager.default

		guard let enumerator = fm.enumerator(atPath: appPath) else { return f }
		var plistCount = 0
		var nibCount = 0
		while let file = enumerator.nextObject() as? String {
			if file.hasSuffix(".plist") && !file.contains("Frameworks/") { plistCount += 1 }
			if file.hasSuffix(".nib") || file.hasSuffix(".storyboardc") { nibCount += 1 }

			let lf = file.lowercased()
			if lf.contains("secret") || lf.contains("credential") || lf.contains("apikey") || lf.contains("password") {
				if file.hasSuffix(".plist") || file.hasSuffix(".json") || file.hasSuffix(".txt") {
					f.append(Finding(severity: .high, category: "Files", message: "Suspicious file: \(file)"))
				}
			}
			if lf.hasSuffix(".sqlite") || lf.hasSuffix(".db") || lf.hasSuffix(".realm") {
				f.append(Finding(severity: .low, category: "Files", message: "Database in bundle: \(file)"))
			}
			if lf.hasSuffix(".json") && (lf.contains("config") || lf.contains("env") || lf.contains("settings")) {
				f.append(Finding(severity: .low, category: "Config", message: "Config file: \(file)"))
			}
		}
		if plistCount > 0 {
			f.append(Finding(severity: .info, category: "Files", message: "\(plistCount) plist files, \(nibCount) UI files"))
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
						for (key, _) in d {
							let lk = key.lowercased()
							if lk.contains("password") || lk.contains("token") || lk.contains("secret") || lk.contains("apikey") {
								f.append(Finding(severity: .critical, category: "Storage", message: "Sensitive key '\(key)' in \(file)"))
							}
						}
					}
				}
				if file.hasSuffix(".log") {
					if let content = try? String(contentsOfFile: fullPath, encoding: .utf8) {
						if content.contains("password") || content.contains("Bearer ") || content.contains("token=") {
							f.append(Finding(severity: .high, category: "Logging", message: "Credentials in \(file)"))
						}
					}
				}
			}
			if sqliteCount > 0 {
				f.append(Finding(severity: .info, category: "Storage", message: "\(sqliteCount) SQLite databases in container"))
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
