import UIKit
import UniformTypeIdentifiers

class IPAScanViewController: UIViewController, UIDocumentPickerDelegate, UITableViewDataSource, UITableViewDelegate {

	private let importButton = UIButton(type: .system)
	private let pathButton = UIButton(type: .system)
	private let statusLabel = UILabel()
	private let tableView = UITableView(frame: .zero, style: .insetGrouped)
	private let emptyStack = UIStackView()

	private var selectedIPAs: [(name: String, path: String)] = []

	override func viewDidLoad() {
		super.viewDidLoad()
		title = "IPA Scan"
		view.backgroundColor = SASTheme.darkBg

		setupEmptyState()
		setupTableView()
		setupBottomBar()
	}

	private func setupEmptyState() {
		let iconView = UIImageView(image: UIImage(systemName: "doc.zipper"))
		iconView.tintColor = SASTheme.accentPurple
		iconView.contentMode = .scaleAspectFit
		iconView.translatesAutoresizingMaskIntoConstraints = false
		iconView.heightAnchor.constraint(equalToConstant: 60).isActive = true

		let titleLabel = UILabel()
		titleLabel.text = "IPA Scanner & Installer"
		titleLabel.font = .systemFont(ofSize: 22, weight: .bold)
		titleLabel.textColor = .white
		titleLabel.textAlignment = .center

		let descLabel = UILabel()
		descLabel.text = "Select IPA files to scan for vulnerabilities or install on this device"
		descLabel.font = .systemFont(ofSize: 14)
		descLabel.textColor = SASTheme.accentPurple.withAlphaComponent(0.6)
		descLabel.textAlignment = .center
		descLabel.numberOfLines = 0

		importButton.setTitle("  Choose IPA File", for: .normal)
		importButton.setImage(UIImage(systemName: "folder.badge.plus"), for: .normal)
		importButton.titleLabel?.font = .systemFont(ofSize: 16, weight: .semibold)
		importButton.backgroundColor = SASTheme.accentPurple
		importButton.setTitleColor(.white, for: .normal)
		importButton.tintColor = .white
		importButton.layer.cornerRadius = 12
		importButton.addTarget(self, action: #selector(importTapped), for: .touchUpInside)
		importButton.translatesAutoresizingMaskIntoConstraints = false
		importButton.heightAnchor.constraint(equalToConstant: 48).isActive = true

		pathButton.setTitle("Enter IPA Path", for: .normal)
		pathButton.titleLabel?.font = .systemFont(ofSize: 14)
		pathButton.setTitleColor(SASTheme.accentPurple.withAlphaComponent(0.7), for: .normal)
		pathButton.addTarget(self, action: #selector(enterPath), for: .touchUpInside)

		statusLabel.font = .systemFont(ofSize: 13)
		statusLabel.textColor = SASTheme.accentPurple.withAlphaComponent(0.5)
		statusLabel.textAlignment = .center
		statusLabel.numberOfLines = 0

		emptyStack.axis = .vertical
		emptyStack.spacing = 16
		emptyStack.alignment = .fill
		emptyStack.translatesAutoresizingMaskIntoConstraints = false
		for v in [iconView, titleLabel, descLabel, importButton, statusLabel, pathButton] {
			emptyStack.addArrangedSubview(v)
		}
		view.addSubview(emptyStack)

		NSLayoutConstraint.activate([
			emptyStack.centerYAnchor.constraint(equalTo: view.centerYAnchor, constant: -40),
			emptyStack.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 40),
			emptyStack.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -40),
		])
	}

	private func setupTableView() {
		tableView.backgroundColor = SASTheme.darkBg
		tableView.separatorColor = SASTheme.accentPurple.withAlphaComponent(0.15)
		tableView.dataSource = self
		tableView.delegate = self
		tableView.translatesAutoresizingMaskIntoConstraints = false
		tableView.isHidden = true
		view.addSubview(tableView)

		NSLayoutConstraint.activate([
			tableView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
			tableView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
			tableView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
			tableView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
		])
	}

	private func setupBottomBar() {
		navigationItem.rightBarButtonItem = UIBarButtonItem(
			image: UIImage(systemName: "plus.circle.fill"),
			style: .plain,
			target: self,
			action: #selector(importTapped)
		)
	}

	private func updateUI() {
		let hasIPAs = !selectedIPAs.isEmpty
		emptyStack.isHidden = hasIPAs
		tableView.isHidden = !hasIPAs
		if hasIPAs {
			tableView.reloadData()
		}
	}

	// MARK: - Actions

	@objc private func importTapped() {
		let types: [UTType] = [.zip, .archive, .data]
		let picker = UIDocumentPickerViewController(forOpeningContentTypes: types, asCopy: true)
		picker.delegate = self
		picker.allowsMultipleSelection = true
		present(picker, animated: true)
	}

	@objc private func enterPath() {
		let alert = UIAlertController(title: "IPA Path", message: "Enter full path to .ipa file", preferredStyle: .alert)
		alert.addTextField { $0.placeholder = "/var/mobile/Documents/app.ipa" }
		alert.addAction(UIAlertAction(title: "Cancel", style: .cancel))
		alert.addAction(UIAlertAction(title: "Add", style: .default) { _ in
			guard let path = alert.textFields?.first?.text, !path.isEmpty else { return }
			let name = (path as NSString).lastPathComponent
			self.selectedIPAs.append((name: name, path: path))
			self.updateUI()
		})
		present(alert, animated: true)
	}

	// MARK: - Document Picker

	func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
		let fm = FileManager.default
		for url in urls {
			let name = url.lastPathComponent
			// Copy to /tmp so root helper can access it
			let dest = "/tmp/lipn0z-ipa-\(name)"
			try? fm.removeItem(atPath: dest)
			if let _ = try? fm.copyItem(atPath: url.path, toPath: dest) {
				selectedIPAs.append((name: name, path: dest))
			} else {
				selectedIPAs.append((name: name, path: url.path))
			}
		}
		updateUI()
	}

	// MARK: - TableView

	func numberOfSections(in tableView: UITableView) -> Int { 1 }

	func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
		selectedIPAs.count
	}

	func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
		"\(selectedIPAs.count) IPA File\(selectedIPAs.count == 1 ? "" : "s")"
	}

	func tableView(_ tableView: UITableView, willDisplayHeaderView view: UIView, forSection section: Int) {
		if let h = view as? UITableViewHeaderFooterView { h.textLabel?.textColor = SASTheme.accentPurple }
	}

	func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
		let ipa = selectedIPAs[indexPath.row]
		let cell = UITableViewCell(style: .subtitle, reuseIdentifier: nil)
		cell.backgroundColor = SASTheme.cardBg
		cell.textLabel?.text = ipa.name
		cell.textLabel?.textColor = .white
		cell.textLabel?.font = .systemFont(ofSize: 15, weight: .semibold)
		cell.detailTextLabel?.text = ipa.path
		cell.detailTextLabel?.textColor = SASTheme.accentPurple.withAlphaComponent(0.5)
		cell.detailTextLabel?.font = .systemFont(ofSize: 11)
		cell.detailTextLabel?.lineBreakMode = .byTruncatingMiddle
		cell.imageView?.image = UIImage(systemName: "doc.zipper")
		cell.imageView?.tintColor = SASTheme.accentPurple
		cell.accessoryType = .disclosureIndicator
		return cell
	}

	func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
		tableView.deselectRow(at: indexPath, animated: true)
		let ipa = selectedIPAs[indexPath.row]
		showActions(for: ipa, at: indexPath)
	}

	func tableView(_ tableView: UITableView, commit editingStyle: UITableViewCell.EditingStyle, forRowAt indexPath: IndexPath) {
		if editingStyle == .delete {
			selectedIPAs.remove(at: indexPath.row)
			if selectedIPAs.isEmpty {
				updateUI()
			} else {
				tableView.deleteRows(at: [indexPath], with: .automatic)
				tableView.headerView(forSection: 0)?.textLabel?.text = "\(selectedIPAs.count) IPA File\(selectedIPAs.count == 1 ? "" : "s")"
			}
		}
	}

	// MARK: - Action Sheet

	private func showActions(for ipa: (name: String, path: String), at indexPath: IndexPath) {
		let sheet = UIAlertController(title: ipa.name, message: ipa.path, preferredStyle: .actionSheet)

		sheet.addAction(UIAlertAction(title: "Scan for Vulnerabilities", style: .default) { _ in
			self.scanIPA(at: ipa.path)
		})

		sheet.addAction(UIAlertAction(title: "Install on Device", style: .default) { _ in
			self.installIPA(at: ipa.path, name: ipa.name)
		})

		sheet.addAction(UIAlertAction(title: "Scan & Install", style: .default) { _ in
			self.scanAndInstallIPA(at: ipa.path, name: ipa.name)
		})

		sheet.addAction(UIAlertAction(title: "Remove from List", style: .destructive) { _ in
			self.selectedIPAs.remove(at: indexPath.row)
			if self.selectedIPAs.isEmpty {
				self.updateUI()
			} else {
				self.tableView.deleteRows(at: [indexPath], with: .automatic)
			}
		})

		sheet.addAction(UIAlertAction(title: "Cancel", style: .cancel))

		if let popover = sheet.popoverPresentationController {
			popover.sourceView = tableView.cellForRow(at: indexPath)
		}
		present(sheet, animated: true)
	}

	// MARK: - Scan

	private func scanIPA(at path: String) {
		let hud = showHUD("Scanning...")

		DispatchQueue.global().async {
			let result = AppScanner.scanIPA(at: path)

			DispatchQueue.main.async {
				hud.removeFromSuperview()
				if let result = result {
					let vc = ScanResultViewController(result: result)
					self.navigationController?.pushViewController(vc, animated: true)
				} else {
					self.showAlert("Scan Failed", "Could not extract or scan the IPA file.")
				}
			}
		}
	}

	// MARK: - Install

	private func installIPA(at path: String, name: String) {
		let hud = showHUD("Installing \(name)...")

		DispatchQueue.global().async {
			let result = IPAInstaller.install(ipaPath: path)

			DispatchQueue.main.async {
				hud.removeFromSuperview()
				if result.success {
					self.showAlert("Installed", result.message)
				} else {
					self.showAlert("Install Failed", result.message)
				}
			}
		}
	}

	// MARK: - Scan & Install

	private func scanAndInstallIPA(at path: String, name: String) {
		let hud = showHUD("Scanning & Installing...")

		DispatchQueue.global().async {
			let result = AppScanner.scanIPA(at: path)
			let installResult = IPAInstaller.install(ipaPath: path)

			DispatchQueue.main.async {
				hud.removeFromSuperview()
				if let result = result {
					let vc = ScanResultViewController(result: result)
					if !installResult.success {
						vc.title = "\(result.appName) (install failed)"
					}
					self.navigationController?.pushViewController(vc, animated: true)
				} else if installResult.success {
					self.showAlert("Installed", installResult.message)
				} else {
					self.showAlert("Failed", "Scan failed. Install: \(installResult.message)")
				}
			}
		}
	}

	// MARK: - UI Helpers

	private func showHUD(_ text: String) -> UIView {
		let hud = UIView()
		hud.backgroundColor = UIColor.black.withAlphaComponent(0.7)
		hud.layer.cornerRadius = 16
		hud.translatesAutoresizingMaskIntoConstraints = false

		let spinner = UIActivityIndicatorView(style: .large)
		spinner.color = SASTheme.accentPurple
		spinner.startAnimating()
		spinner.translatesAutoresizingMaskIntoConstraints = false

		let label = UILabel()
		label.text = text
		label.textColor = .white
		label.font = .systemFont(ofSize: 14, weight: .medium)
		label.textAlignment = .center
		label.translatesAutoresizingMaskIntoConstraints = false

		hud.addSubview(spinner)
		hud.addSubview(label)
		view.addSubview(hud)

		NSLayoutConstraint.activate([
			hud.centerXAnchor.constraint(equalTo: view.centerXAnchor),
			hud.centerYAnchor.constraint(equalTo: view.centerYAnchor),
			hud.widthAnchor.constraint(equalToConstant: 200),
			hud.heightAnchor.constraint(equalToConstant: 120),
			spinner.centerXAnchor.constraint(equalTo: hud.centerXAnchor),
			spinner.topAnchor.constraint(equalTo: hud.topAnchor, constant: 24),
			label.topAnchor.constraint(equalTo: spinner.bottomAnchor, constant: 12),
			label.centerXAnchor.constraint(equalTo: hud.centerXAnchor),
		])

		return hud
	}

	private func showAlert(_ title: String, _ message: String) {
		let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
		alert.addAction(UIAlertAction(title: "OK", style: .default))
		present(alert, animated: true)
	}
}

