import UIKit

class SceneDelegate: UIResponder, UIWindowSceneDelegate {
	var window: UIWindow?

	func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
		guard let windowScene = scene as? UIWindowScene else { return }

		let window = UIWindow(windowScene: windowScene)
		window.overrideUserInterfaceStyle = .dark

		let navAppearance = UINavigationBarAppearance()
		navAppearance.configureWithOpaqueBackground()
		navAppearance.backgroundColor = SASTheme.darkBg
		navAppearance.titleTextAttributes = [.foregroundColor: SASTheme.accentPurple]
		navAppearance.largeTitleTextAttributes = [.foregroundColor: SASTheme.accentPurple]
		UINavigationBar.appearance().standardAppearance = navAppearance
		UINavigationBar.appearance().scrollEdgeAppearance = navAppearance
		UINavigationBar.appearance().tintColor = SASTheme.accentPurple

		let tabAppearance = UITabBarAppearance()
		tabAppearance.configureWithOpaqueBackground()
		tabAppearance.backgroundColor = SASTheme.darkBg
		UITabBar.appearance().standardAppearance = tabAppearance
		UITabBar.appearance().scrollEdgeAppearance = tabAppearance

		window.tintColor = SASTheme.accentPurple
		window.rootViewController = MainTabController()
		window.makeKeyAndVisible()
		self.window = window
	}
}
