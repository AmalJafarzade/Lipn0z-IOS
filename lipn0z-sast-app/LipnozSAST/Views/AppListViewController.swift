import UIKit

class AppListViewController: UITableViewController {
	private var apps: [InstalledApp] = []
	private var filtered: [InstalledApp] = []
	private let searchController = UISearchController(searchResultsController: nil)

	override func viewDidLoad() {
		super.viewDidLoad()
		title = "Lipn0z SAST"
		navigationController?.navigationBar.prefersLargeTitles = true

		view.backgroundColor = SASTheme.darkBg
		tableView.backgroundColor = SASTheme.darkBg
		tableView.separatorColor = SASTheme.accentPurple.withAlphaComponent(0.15)
		tableView.register(AppCell.self, forCellReuseIdentifier: "AppCell")

		searchController.searchResultsUpdater = self
		searchController.obscuresBackgroundDuringPresentation = false
		searchController.searchBar.placeholder = "Search apps..."
		searchController.searchBar.tintColor = SASTheme.accentPurple
		navigationItem.searchController = searchController

		navigationItem.rightBarButtonItem = UIBarButtonItem(
			title: "Scan All",
			style: .plain,
			target: self,
			action: #selector(scanAll)
		)

		loadApps()
	}

	private func loadApps() {
		DispatchQueue.global().async {
			let loaded = AppScanner.listInstalledApps()
			DispatchQueue.main.async {
				self.apps = loaded
				self.filtered = loaded
				self.tableView.reloadData()
			}
		}
	}

	@objc private func scanAll() {
		let alert = UIAlertController(title: "Scan All Apps", message: "This will scan all \(filtered.count) apps. Continue?", preferredStyle: .alert)
		alert.addAction(UIAlertAction(title: "Cancel", style: .cancel))
		alert.addAction(UIAlertAction(title: "Scan", style: .default) { _ in
			let vc = BatchScanViewController(apps: self.filtered)
			self.navigationController?.pushViewController(vc, animated: true)
		})
		present(alert, animated: true)
	}

	override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
		filtered.count
	}

	override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
		let cell = tableView.dequeueReusableCell(withIdentifier: "AppCell", for: indexPath) as! AppCell
		cell.configure(with: filtered[indexPath.row])
		return cell
	}

	override func tableView(_ tableView: UITableView, heightForRowAt indexPath: IndexPath) -> CGFloat { 64 }

	override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
		tableView.deselectRow(at: indexPath, animated: true)
		let app = filtered[indexPath.row]
		let vc = ScanResultViewController(appPath: app.path)
		navigationController?.pushViewController(vc, animated: true)
	}
}

extension AppListViewController: UISearchResultsUpdating {
	func updateSearchResults(for searchController: UISearchController) {
		let query = searchController.searchBar.text?.lowercased() ?? ""
		filtered = query.isEmpty ? apps : apps.filter {
			$0.name.lowercased().contains(query) || $0.bundleId.lowercased().contains(query)
		}
		tableView.reloadData()
	}
}

class AppCell: UITableViewCell {
	private let iconView = UIImageView()
	private let nameLabel = UILabel()
	private let idLabel = UILabel()

	override init(style: UITableViewCell.CellStyle, reuseIdentifier: String?) {
		super.init(style: style, reuseIdentifier: reuseIdentifier)
		backgroundColor = SASTheme.cardBg
		let selectedBg = UIView()
		selectedBg.backgroundColor = SASTheme.subtlePurple
		selectedBackgroundView = selectedBg
		accessoryType = .disclosureIndicator

		iconView.layer.cornerRadius = 10
		iconView.layer.cornerCurve = .continuous
		iconView.clipsToBounds = true
		iconView.contentMode = .scaleAspectFit
		iconView.translatesAutoresizingMaskIntoConstraints = false

		nameLabel.font = .systemFont(ofSize: 16, weight: .semibold)
		nameLabel.textColor = .white
		nameLabel.translatesAutoresizingMaskIntoConstraints = false

		idLabel.font = .systemFont(ofSize: 12, weight: .regular)
		idLabel.textColor = SASTheme.accentPurple.withAlphaComponent(0.6)
		idLabel.translatesAutoresizingMaskIntoConstraints = false

		contentView.addSubview(iconView)
		contentView.addSubview(nameLabel)
		contentView.addSubview(idLabel)

		NSLayoutConstraint.activate([
			iconView.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 16),
			iconView.centerYAnchor.constraint(equalTo: contentView.centerYAnchor),
			iconView.widthAnchor.constraint(equalToConstant: 40),
			iconView.heightAnchor.constraint(equalToConstant: 40),

			nameLabel.leadingAnchor.constraint(equalTo: iconView.trailingAnchor, constant: 12),
			nameLabel.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -40),
			nameLabel.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 12),

			idLabel.leadingAnchor.constraint(equalTo: nameLabel.leadingAnchor),
			idLabel.trailingAnchor.constraint(equalTo: nameLabel.trailingAnchor),
			idLabel.topAnchor.constraint(equalTo: nameLabel.bottomAnchor, constant: 2),
		])
	}

	required init?(coder: NSCoder) { fatalError() }

	func configure(with app: InstalledApp) {
		nameLabel.text = app.name
		idLabel.text = "\(app.bundleId) • v\(app.version)"
		iconView.image = app.icon ?? UIImage(systemName: "app.fill")
		iconView.tintColor = SASTheme.accentPurple
	}
}
