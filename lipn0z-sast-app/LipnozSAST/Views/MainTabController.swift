import UIKit

class MainTabController: UITabBarController {
	override func viewDidLoad() {
		super.viewDidLoad()
		tabBar.unselectedItemTintColor = SASTheme.accentPurple.withAlphaComponent(0.4)

		let appsNav = UINavigationController(rootViewController: AppListViewController())
		appsNav.tabBarItem = UITabBarItem(title: "Apps", image: UIImage(systemName: "app.badge.checkmark"), tag: 0)

		let scanNav = UINavigationController(rootViewController: IPAScanViewController())
		scanNav.tabBarItem = UITabBarItem(title: "IPA Scan", image: UIImage(systemName: "doc.zipper"), tag: 1)

		setViewControllers([appsNav, scanNav], animated: false)
	}
}
