import Foundation

class IPAInstaller {

	static func install(ipaPath: String) -> Bool {
		let fm = FileManager.default
		let tmpDir = NSTemporaryDirectory() + "lipn0z-install-\(UUID().uuidString)"

		defer { try? fm.removeItem(atPath: tmpDir) }
		try? fm.createDirectory(atPath: tmpDir, withIntermediateDirectories: true)

		// Extract IPA
		if !spawn("/usr/bin/unzip", ["-q", "-o", ipaPath, "-d", tmpDir]) { return false }

		let payloadPath = "\(tmpDir)/Payload"
		guard let entries = try? fm.contentsOfDirectory(atPath: payloadPath),
			  let appDir = entries.first(where: { $0.hasSuffix(".app") }) else { return false }

		let appName = appDir
		let srcApp = "\(payloadPath)/\(appDir)"
		let destApp = "/Applications/\(appName)"

		// Remove old version if exists
		if fm.fileExists(atPath: destApp) {
			try? fm.removeItem(atPath: destApp)
		}

		// Copy to /Applications
		do {
			try fm.copyItem(atPath: srcApp, toPath: destApp)
		} catch {
			return false
		}

		// Fix permissions
		spawn("/bin/chmod", ["-R", "755", destApp])

		// Sign with ldid if available
		let plistPath = "\(destApp)/Info.plist"
		if let plist = NSDictionary(contentsOfFile: plistPath) as? [String: Any],
		   let exec = plist["CFBundleExecutable"] as? String {
			let binPath = "\(destApp)/\(exec)"
			if fm.fileExists(atPath: "/usr/bin/ldid") {
				spawn("/usr/bin/ldid", ["-S", binPath])
			} else if fm.fileExists(atPath: "/usr/local/bin/ldid") {
				spawn("/usr/local/bin/ldid", ["-S", binPath])
			}
		}

		// Refresh SpringBoard cache
		if fm.fileExists(atPath: "/usr/bin/uicache") {
			spawn("/usr/bin/uicache", ["-p", destApp])
		}

		return fm.fileExists(atPath: destApp)
	}

	@discardableResult
	private static func spawn(_ path: String, _ args: [String]) -> Bool {
		var pid: pid_t = 0
		let cArgs = ([path] + args).map { strdup($0) } + [nil]
		defer { cArgs.forEach { if let p = $0 { free(p) } } }

		let ret = posix_spawn(&pid, path, nil, nil, cArgs, nil)
		guard ret == 0 else { return false }

		var status: Int32 = 0
		waitpid(pid, &status, 0)
		return status == 0
	}
}
