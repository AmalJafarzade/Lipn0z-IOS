import UIKit

class ScanResultViewController: UITableViewController {
	private var result: ScanResult?
	private var groupedFindings: [(String, [Finding])] = []
	private let appPath: String?
	private let preloadedResult: ScanResult?

	init(appPath: String) {
		self.appPath = appPath
		self.preloadedResult = nil
		super.init(style: .insetGrouped)
	}

	init(result: ScanResult) {
		self.preloadedResult = result
		self.appPath = nil
		super.init(style: .insetGrouped)
		self.title = result.appName
	}

	required init?(coder: NSCoder) { fatalError() }

	override func viewDidLoad() {
		super.viewDidLoad()
		view.backgroundColor = SASTheme.darkBg
		tableView.backgroundColor = SASTheme.darkBg
		tableView.separatorColor = SASTheme.accentPurple.withAlphaComponent(0.15)

		if let r = preloadedResult {
			self.result = r
			self.title = r.appName
			groupFindings()
			tableView.reloadData()
		} else if let path = appPath {
			let spinner = UIActivityIndicatorView(style: .large)
			spinner.color = SASTheme.accentPurple
			spinner.startAnimating()
			tableView.backgroundView = spinner

			DispatchQueue.global().async {
				let scanResult = AppScanner.scan(appPath: path)
				DispatchQueue.main.async {
					spinner.stopAnimating()
					self.tableView.backgroundView = nil
					self.result = scanResult
					self.title = scanResult.appName
					self.groupFindings()
					self.tableView.reloadData()
				}
			}
		}
	}

	private func groupFindings() {
		guard let r = result else { return }
		var dict: [String: [Finding]] = [:]
		for f in r.findings {
			dict[f.category, default: []].append(f)
		}
		groupedFindings = dict.sorted { $0.value.first!.severity < $1.value.first!.severity }
	}

	override func numberOfSections(in tableView: UITableView) -> Int {
		result == nil ? 0 : 1 + groupedFindings.count
	}

	override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
		if section == 0 { return 1 }
		return groupedFindings[section - 1].1.count
	}

	override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
		if section == 0 { return "Summary" }
		return groupedFindings[section - 1].0
	}

	override func tableView(_ tableView: UITableView, willDisplayHeaderView view: UIView, forSection section: Int) {
		if let header = view as? UITableViewHeaderFooterView {
			header.textLabel?.textColor = SASTheme.accentPurple
		}
	}

	override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
		if indexPath.section == 0 {
			return summaryCell()
		}
		let finding = groupedFindings[indexPath.section - 1].1[indexPath.row]
		return findingCell(finding)
	}

	private func summaryCell() -> UITableViewCell {
		guard let r = result else { return UITableViewCell() }
		let cell = UITableViewCell(style: .default, reuseIdentifier: nil)
		cell.backgroundColor = SASTheme.cardBg
		cell.selectionStyle = .none

		let stack = UIStackView()
		stack.axis = .vertical
		stack.spacing = 8
		stack.translatesAutoresizingMaskIntoConstraints = false
		cell.contentView.addSubview(stack)

		NSLayoutConstraint.activate([
			stack.topAnchor.constraint(equalTo: cell.contentView.topAnchor, constant: 12),
			stack.leadingAnchor.constraint(equalTo: cell.contentView.leadingAnchor, constant: 16),
			stack.trailingAnchor.constraint(equalTo: cell.contentView.trailingAnchor, constant: -16),
			stack.bottomAnchor.constraint(equalTo: cell.contentView.bottomAnchor, constant: -12),
		])

		let scoreRow = UIStackView()
		scoreRow.axis = .horizontal
		scoreRow.spacing = 12
		scoreRow.alignment = .center

		let scoreLabel = UILabel()
		scoreLabel.text = r.score
		scoreLabel.font = .monospacedSystemFont(ofSize: 48, weight: .black)
		scoreLabel.textColor = r.scoreColor
		scoreLabel.textAlignment = .center
		scoreLabel.translatesAutoresizingMaskIntoConstraints = false
		scoreLabel.widthAnchor.constraint(equalToConstant: 80).isActive = true

		let scoreInfo = UIStackView()
		scoreInfo.axis = .vertical
		scoreInfo.spacing = 2

		let gradeLabel = UILabel()
		gradeLabel.text = "Security Score"
		gradeLabel.font = .systemFont(ofSize: 14, weight: .semibold)
		gradeLabel.textColor = .white

		let infoLabel = UILabel()
		infoLabel.text = "\(r.bundleId) • v\(r.version)"
		infoLabel.font = .systemFont(ofSize: 12)
		infoLabel.textColor = SASTheme.accentPurple.withAlphaComponent(0.6)

		let totalLabel = UILabel()
		totalLabel.text = "\(r.findings.count) findings • \(r.totalIssues) issues"
		totalLabel.font = .systemFont(ofSize: 12)
		totalLabel.textColor = SASTheme.accentPurple.withAlphaComponent(0.5)

		scoreInfo.addArrangedSubview(gradeLabel)
		scoreInfo.addArrangedSubview(infoLabel)
		scoreInfo.addArrangedSubview(totalLabel)

		scoreRow.addArrangedSubview(scoreLabel)
		scoreRow.addArrangedSubview(scoreInfo)
		stack.addArrangedSubview(scoreRow)

		let divider = UIView()
		divider.backgroundColor = SASTheme.accentPurple.withAlphaComponent(0.15)
		divider.translatesAutoresizingMaskIntoConstraints = false
		divider.heightAnchor.constraint(equalToConstant: 1).isActive = true
		stack.addArrangedSubview(divider)

		let countsStack = UIStackView()
		countsStack.axis = .horizontal
		countsStack.spacing = 8
		countsStack.distribution = .fillEqually

		let badges: [(String, Int, UIColor)] = [
			("CRIT", r.criticalCount, SASTheme.sevCritical),
			("HIGH", r.highCount, SASTheme.sevHigh),
			("MED", r.mediumCount, SASTheme.sevMedium),
			("LOW", r.lowCount, SASTheme.sevLow),
			("INFO", r.infoCount, SASTheme.sevInfo),
		]

		for (label, count, color) in badges {
			let badge = UIView()
			badge.backgroundColor = color.withAlphaComponent(0.15)
			badge.layer.cornerRadius = 8
			badge.layer.borderWidth = 1
			badge.layer.borderColor = color.withAlphaComponent(0.3).cgColor

			let bl = UILabel()
			bl.text = "\(count)\n\(label)"
			bl.numberOfLines = 2
			bl.textAlignment = .center
			bl.font = .monospacedSystemFont(ofSize: 11, weight: .bold)
			bl.textColor = color
			bl.translatesAutoresizingMaskIntoConstraints = false
			badge.addSubview(bl)

			NSLayoutConstraint.activate([
				bl.centerXAnchor.constraint(equalTo: badge.centerXAnchor),
				bl.centerYAnchor.constraint(equalTo: badge.centerYAnchor),
				badge.heightAnchor.constraint(equalToConstant: 48),
			])

			countsStack.addArrangedSubview(badge)
		}
		stack.addArrangedSubview(countsStack)

		return cell
	}

	private func findingCell(_ finding: Finding) -> UITableViewCell {
		let cell = UITableViewCell(style: .default, reuseIdentifier: nil)
		cell.backgroundColor = SASTheme.cardBg
		cell.selectionStyle = .none

		let sevColor = SASTheme.colorForSeverity(finding.severity)

		let sevLabel = UILabel()
		sevLabel.text = finding.severity.label
		sevLabel.font = .monospacedSystemFont(ofSize: 10, weight: .bold)
		sevLabel.textColor = sevColor
		sevLabel.backgroundColor = sevColor.withAlphaComponent(0.15)
		sevLabel.textAlignment = .center
		sevLabel.layer.cornerRadius = 4
		sevLabel.clipsToBounds = true
		sevLabel.translatesAutoresizingMaskIntoConstraints = false

		let msgLabel = UILabel()
		msgLabel.text = finding.message
		msgLabel.font = .systemFont(ofSize: 14)
		msgLabel.textColor = .white
		msgLabel.numberOfLines = 0
		msgLabel.translatesAutoresizingMaskIntoConstraints = false

		cell.contentView.addSubview(sevLabel)
		cell.contentView.addSubview(msgLabel)

		NSLayoutConstraint.activate([
			sevLabel.leadingAnchor.constraint(equalTo: cell.contentView.leadingAnchor, constant: 12),
			sevLabel.topAnchor.constraint(equalTo: cell.contentView.topAnchor, constant: 10),
			sevLabel.widthAnchor.constraint(equalToConstant: 60),
			sevLabel.heightAnchor.constraint(equalToConstant: 20),

			msgLabel.leadingAnchor.constraint(equalTo: sevLabel.trailingAnchor, constant: 8),
			msgLabel.trailingAnchor.constraint(equalTo: cell.contentView.trailingAnchor, constant: -12),
			msgLabel.topAnchor.constraint(equalTo: cell.contentView.topAnchor, constant: 10),
			msgLabel.bottomAnchor.constraint(equalTo: cell.contentView.bottomAnchor, constant: -10),
		])

		return cell
	}
}
