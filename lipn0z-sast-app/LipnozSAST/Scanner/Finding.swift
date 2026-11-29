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
}

struct InstalledApp {
	let name: String
	let bundleId: String
	let version: String
	let path: String
	let icon: UIImage?
}
