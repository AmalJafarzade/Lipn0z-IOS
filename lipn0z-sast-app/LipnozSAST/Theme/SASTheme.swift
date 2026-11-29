import UIKit

enum SASTheme {
	static let primaryPurple = UIColor(red: 0.55, green: 0.12, blue: 0.85, alpha: 1.0)
	static let deepPurple = UIColor(red: 0.30, green: 0.05, blue: 0.55, alpha: 1.0)
	static let accentPurple = UIColor(red: 0.70, green: 0.30, blue: 1.0, alpha: 1.0)
	static let darkBg = UIColor(red: 0.06, green: 0.04, blue: 0.12, alpha: 1.0)
	static let cardBg = UIColor(red: 0.10, green: 0.07, blue: 0.18, alpha: 1.0)
	static let subtlePurple = UIColor(red: 0.14, green: 0.10, blue: 0.24, alpha: 1.0)

	static let sevCritical = UIColor(red: 1.0, green: 0.2, blue: 0.2, alpha: 1.0)
	static let sevHigh = UIColor(red: 1.0, green: 0.4, blue: 0.3, alpha: 1.0)
	static let sevMedium = UIColor(red: 1.0, green: 0.8, blue: 0.2, alpha: 1.0)
	static let sevLow = UIColor(red: 0.3, green: 0.9, blue: 0.4, alpha: 1.0)
	static let sevInfo = UIColor(red: 0.4, green: 0.8, blue: 1.0, alpha: 1.0)

	static func colorForSeverity(_ sev: Finding.Severity) -> UIColor {
		switch sev {
		case .critical: return sevCritical
		case .high: return sevHigh
		case .medium: return sevMedium
		case .low: return sevLow
		case .info: return sevInfo
		}
	}

	static func iconForSeverity(_ sev: Finding.Severity) -> String {
		switch sev {
		case .critical: return "exclamationmark.triangle.fill"
		case .high: return "exclamationmark.circle.fill"
		case .medium: return "exclamationmark.circle"
		case .low: return "info.circle"
		case .info: return "info.circle"
		}
	}
}
