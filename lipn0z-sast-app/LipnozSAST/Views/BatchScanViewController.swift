import UIKit

class BatchScanViewController: UITableViewController {
	private let apps: [InstalledApp]
	private var results: [ScanResult] = []
	private var scanning = true

	init(apps: [InstalledApp]) {
		self.apps = apps
		super.init(style: .insetGrouped)
	}

	required init?(coder: NSCoder) { fatalError() }

	override func viewDidLoad() {
		super.viewDidLoad()
		title = "Scanning..."
		view.backgroundColor = SASTheme.darkBg
		tableView.backgroundColor = SASTheme.darkBg
		tableView.separatorColor = SASTheme.accentPurple.withAlphaComponent(0.15)
		startScan()
	}

	private func startScan() {
		DispatchQueue.global().async {
			for app in self.apps {
				let result = AppScanner.scan(appPath: app.path)
				DispatchQueue.main.async {
					self.results.append(result)
					self.results.sort { $0.totalIssues > $1.totalIssues }
					self.title = "Scanned \(self.results.count)/\(self.apps.count)"
					self.tableView.reloadData()
				}
			}
			DispatchQueue.main.async {
				self.scanning = false
				self.title = "Results (\(self.results.count) apps)"
			}
		}
	}

	override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
		results.count
	}

	override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
		let r = results[indexPath.row]
		let cell = UITableViewCell(style: .subtitle, reuseIdentifier: nil)
		cell.backgroundColor = SASTheme.cardBg
		cell.accessoryType = .disclosureIndicator
		cell.textLabel?.textColor = .white
		cell.textLabel?.font = .systemFont(ofSize: 15, weight: .semibold)
		cell.detailTextLabel?.font = .systemFont(ofSize: 12)

		cell.textLabel?.text = r.appName

		var parts: [String] = []
		if r.criticalCount > 0 { parts.append("\(r.criticalCount) CRIT") }
		if r.highCount > 0 { parts.append("\(r.highCount) HIGH") }
		if r.mediumCount > 0 { parts.append("\(r.mediumCount) MED") }
		if r.lowCount > 0 { parts.append("\(r.lowCount) LOW") }
		cell.detailTextLabel?.text = parts.isEmpty ? "Clean" : parts.joined(separator: " · ")

		if r.criticalCount > 0 {
			cell.detailTextLabel?.textColor = SASTheme.sevCritical
		} else if r.highCount > 0 {
			cell.detailTextLabel?.textColor = SASTheme.sevHigh
		} else if r.mediumCount > 0 {
			cell.detailTextLabel?.textColor = SASTheme.sevMedium
		} else {
			cell.detailTextLabel?.textColor = SASTheme.sevLow
		}

		let selectedBg = UIView()
		selectedBg.backgroundColor = SASTheme.subtlePurple
		cell.selectedBackgroundView = selectedBg

		return cell
	}

	override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
		tableView.deselectRow(at: indexPath, animated: true)
		let r = results[indexPath.row]
		let vc = ScanResultViewController(appPath: r.appPath)
		navigationController?.pushViewController(vc, animated: true)
	}
}
