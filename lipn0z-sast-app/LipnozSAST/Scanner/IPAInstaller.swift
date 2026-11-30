import Foundation

class IPAInstaller {

	struct Result {
		let success: Bool
		let message: String
	}

	static func install(ipaPath: String) -> Result {
		let fm = FileManager.default

		guard fm.fileExists(atPath: ipaPath) else {
			return Result(success: false, message: "IPA file not found at path")
		}

		// Use setuid root helper script
		let helperPaths = ["/usr/local/bin/lipn0z-install", "/var/jb/usr/local/bin/lipn0z-install"]
		guard let helper = helperPaths.first(where: { fm.fileExists(atPath: $0) }) else {
			return Result(success: false, message: "Install helper not found. Reinstall Lipn0z SAST.")
		}

		let pipe = Pipe()
		var pid: pid_t = 0
		let cArgs = [strdup(helper), strdup(ipaPath), nil]
		defer { cArgs.forEach { if let p = $0 { free(p) } } }

		var fileActions: posix_spawn_file_actions_t?
		posix_spawn_file_actions_init(&fileActions)
		posix_spawn_file_actions_adddup2(&fileActions, pipe.fileHandleForWriting.fileDescriptor, STDOUT_FILENO)
		posix_spawn_file_actions_adddup2(&fileActions, pipe.fileHandleForWriting.fileDescriptor, STDERR_FILENO)

		let ret = posix_spawn(&pid, helper, &fileActions, nil, cArgs, nil)
		posix_spawn_file_actions_destroy(&fileActions)
		pipe.fileHandleForWriting.closeFile()

		guard ret == 0 else {
			return Result(success: false, message: "Failed to launch installer (error \(ret))")
		}

		var status: Int32 = 0
		waitpid(pid, &status, 0)

		let outputData = pipe.fileHandleForReading.readDataToEndOfFile()
		let output = String(data: outputData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

		let exitCode = (status >> 8) & 0xFF
		if exitCode == 0 && output.hasPrefix("OK:") {
			let msg = String(output.dropFirst(3)).trimmingCharacters(in: .whitespaces)
			return Result(success: true, message: msg)
		} else {
			let errorMsg = output.hasPrefix("ERROR:") ? String(output.dropFirst(6)).trimmingCharacters(in: .whitespaces) : output
			return Result(success: false, message: errorMsg.isEmpty ? "Unknown error (exit \(exitCode))" : errorMsg)
		}
	}
}
