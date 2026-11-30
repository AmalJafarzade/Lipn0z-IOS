import UIKit

struct Finding {
	enum Severity: Int, Comparable {
		case critical = 0, high, medium, low, info
		static func < (lhs: Severity, rhs: Severity) -> Bool { lhs.rawValue < rhs.rawValue }

		var label: String {
			switch self {
			case .critical: return "CRITICAL"
			case .high: return "HIGH"
			case .medium: return "MEDIUM"
			case .low: return "LOW"
			case .info: return "INFO"
			}
		}
	}

	let severity: Severity
	let category: String
	let message: String
}

struct ScanResult {
	let appName: String
	let bundleId: String
	let version: String
	let appPath: String
	let findings: [Finding]

	var criticalCount: Int { findings.filter { $0.severity == .critical }.count }
	var highCount: Int { findings.filter { $0.severity == .high }.count }
	var mediumCount: Int { findings.filter { $0.severity == .medium }.count }
	var lowCount: Int { findings.filter { $0.severity == .low }.count }
	var infoCount: Int { findings.filter { $0.severity == .info }.count }
	var totalIssues: Int { criticalCount + highCount + mediumCount + lowCount }

	var score: String {
		let pts = criticalCount * 25 + highCount * 10 + mediumCount * 4 + lowCount * 1
		if pts == 0 { return "A+" }
		if pts <= 5 { return "A" }
		if pts <= 15 { return "B" }
		if pts <= 30 { return "C" }
		if pts <= 60 { return "D" }
		return "F"
	}

	var scoreColor: UIColor {
		switch score.first {
		case "A": return UIColor(red: 0.2, green: 0.9, blue: 0.4, alpha: 1)
		case "B": return UIColor(red: 0.5, green: 0.9, blue: 0.3, alpha: 1)
		case "C": return UIColor(red: 1.0, green: 0.8, blue: 0.2, alpha: 1)
		case "D": return UIColor(red: 1.0, green: 0.5, blue: 0.2, alpha: 1)
		default: return UIColor(red: 1.0, green: 0.2, blue: 0.2, alpha: 1)
		}
	}
}

struct InstalledApp {
	let name: String
	let bundleId: String
	let version: String
	let path: String
	let icon: UIImage?
}
