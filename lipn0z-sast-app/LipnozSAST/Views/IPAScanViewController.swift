import UIKit

class IPAScanViewController: UIViewController, UIDocumentPickerDelegate {

	private let importButton = UIButton(type: .system)
	private let statusLabel = UILabel()

	override func viewDidLoad() {
		super.viewDidLoad()
		title = "IPA Scan"
		view.backgroundColor = SASTheme.darkBg

		let stack = UIStackView()
		stack.axis = .vertical
		stack.spacing = 20
		stack.alignment = .center
		stack.translatesAutoresizingMaskIntoConstraints = false
		view.addSubview(stack)

		NSLayoutConstraint.activate([
			stack.centerXAnchor.constraint(equalTo: view.centerXAnchor),
			stack.centerYAnchor.constraint(equalTo: view.centerYAnchor),
			stack.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 40),
			stack.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -40),
		])

		let iconView = UIImageView(image: UIImage(systemName: "doc.zipper"))
		iconView.tintColor = SASTheme.accentPurple
		iconView.contentMode = .scaleAspectFit
		iconView.translatesAutoresizingMaskIntoConstraints = false
		iconView.heightAnchor.constraint(equalToConstant: 60).isActive = true
		stack.addArrangedSubview(iconView)

		let titleLabel = UILabel()
		titleLabel.text = "Import IPA"
		titleLabel.font = .systemFont(ofSize: 22, weight: .bold)
		titleLabel.textColor = .white
		stack.addArrangedSubview(titleLabel)

		let descLabel = UILabel()
		descLabel.text = "Select an IPA file to scan for security vulnerabilities"
		descLabel.font = .systemFont(ofSize: 14)
		descLabel.textColor = SASTheme.accentPurple.withAlphaComponent(0.6)
		descLabel.textAlignment = .center
		descLabel.numberOfLines = 0
		stack.addArrangedSubview(descLabel)

		importButton.setTitle("  Choose IPA File", for: .normal)
		importButton.setImage(UIImage(systemName: "folder.badge.plus"), for: .normal)
		importButton.titleLabel?.font = .systemFont(ofSize: 16, weight: .semibold)
		importButton.backgroundColor = SASTheme.accentPurple
		importButton.setTitleColor(.white, for: .normal)
		importButton.tintColor = .white
		importButton.layer.cornerRadius = 12
		importButton.translatesAutoresizingMaskIntoConstraints = false
		importButton.heightAnchor.constraint(equalToConstant: 48).isActive = true
		importButton.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
		importButton.addTarget(self, action: #selector(importTapped), for: .touchUpInside)
		stack.addArrangedSubview(importButton)

		statusLabel.font = .systemFont(ofSize: 13)
		statusLabel.textColor = SASTheme.accentPurple.withAlphaComponent(0.5)
		statusLabel.textAlignment = .center
		statusLabel.numberOfLines = 0
		stack.addArrangedSubview(statusLabel)

		// Path-based import
		let pathButton = UIButton(type: .system)
		pathButton.setTitle("Enter IPA Path", for: .normal)
		pathButton.titleLabel?.font = .systemFont(ofSize: 14)
		pathButton.setTitleColor(SASTheme.accentPurple.withAlphaComponent(0.7), for: .normal)
		pathButton.addTarget(self, action: #selector(enterPath), for: .touchUpInside)
		stack.addArrangedSubview(pathButton)
	}

	@objc private func importTapped() {
		let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.init(filenameExtension: "ipa")!], asCopy: true)
		picker.delegate = self
		present(picker, animated: true)
	}

	@objc private func enterPath() {
		let alert = UIAlertController(title: "IPA Path", message: "Enter full path to .ipa file", preferredStyle: .alert)
		alert.addTextField { $0.placeholder = "/var/mobile/Documents/app.ipa"; $0.keyboardType = .URL }
		alert.addAction(UIAlertAction(title: "Cancel", style: .cancel))
		alert.addAction(UIAlertAction(title: "Scan", style: .default) { _ in
			guard let path = alert.textFields?.first?.text, !path.isEmpty else { return }
			self.scanIPA(at: path)
		})
		present(alert, animated: true)
	}

	func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
		guard let url = urls.first else { return }
		scanIPA(at: url.path)
	}

	private func scanIPA(at path: String) {
		statusLabel.text = "Extracting and scanning..."
		importButton.isEnabled = false

		DispatchQueue.global().async {
			// Extract IPA manually
			let fm = FileManager.default
			let tmpDir = NSTemporaryDirectory() + "lipn0z-sast-\(UUID().uuidString)"
			try? fm.createDirectory(atPath: tmpDir, withIntermediateDirectories: true)

			// Use unzip via posix_spawn
			var pid: pid_t = 0
			let args: [UnsafeMutablePointer<CChar>?] = [
				strdup("/usr/bin/unzip"), strdup("-q"), strdup("-o"),
				strdup(path), strdup("-d"), strdup(tmpDir), nil
			]
			defer { args.forEach { free($0) } }

			posix_spawn(&pid, "/usr/bin/unzip", nil, nil, args.map { $0 }, nil)

			var status: Int32 = 0
			waitpid(pid, &status, 0)

			let payloadPath = "\(tmpDir)/Payload"
			let entries = (try? fm.contentsOfDirectory(atPath: payloadPath)) ?? []
			guard let appDir = entries.first(where: { $0.hasSuffix(".app") }) else {
				DispatchQueue.main.async {
					self.statusLabel.text = "Failed to extract IPA"
					self.importButton.isEnabled = true
				}
				try? fm.removeItem(atPath: tmpDir)
				return
			}

			let result = AppScanner.scan(appPath: "\(payloadPath)/\(appDir)")
			try? fm.removeItem(atPath: tmpDir)

			DispatchQueue.main.async {
				self.statusLabel.text = "Done! \(result.findings.count) findings"
				self.importButton.isEnabled = true
				let vc = ScanResultViewController(appPath: result.appPath)
				// Pass result directly since path is gone
				vc.title = result.appName
				self.navigationController?.pushViewController(vc, animated: true)
			}
		}
	}
}
