import AppKit
import CoreGraphics

func path(_ url: URL) -> String {
    url.resolvingSymlinksInPath().standardizedFileURL.path
}

func launchID(_ app: NSRunningApplication) -> String? {
    app.launchDate.map { String(Int64(($0.timeIntervalSince1970 * 1_000_000).rounded())) }
}

func windows(of pid: pid_t) -> [[String: Any]] {
    let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID)
        as? [[String: Any]] ?? []
    return list.filter { ($0[kCGWindowOwnerPID as String] as? Int32) == pid
        && ($0[kCGWindowLayer as String] as? Int) == 0 }
}

let args = Array(CommandLine.arguments.dropFirst())
if args.count == 2 && args[0] == "inspect" {
    let expected = path(URL(fileURLWithPath: args[1]))
    let apps = NSWorkspace.shared.runningApplications.filter { $0.bundleURL.map(path) == expected }
    guard apps.count == 1, let app = apps.first, let launch = launchID(app) else { exit(2) }
    let openWindows = windows(of: app.processIdentifier)
    guard openWindows.count == 1, let id = openWindows[0][kCGWindowNumber as String] as? Int else { exit(3) }
    print("{\"pid\":\(app.processIdentifier),\"window_id\":\(id),\"launch_id\":\"\(launch)\"}")
} else if args.count == 3 && args[0] == "coverage" {
    guard let id = Int(args[1]), let pid = Int32(args[2]),
          let rows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements],
                                              kCGNullWindowID) as? [[String: Any]],
          let index = rows.firstIndex(where: { ($0[kCGWindowNumber as String] as? Int) == id
              && ($0[kCGWindowOwnerPID as String] as? Int32) == pid }),
          let targetBounds = rows[index][kCGWindowBounds as String] as? [String: Any],
          let rectangle = CGRect(dictionaryRepresentation: targetBounds as CFDictionary)
          else { exit(4) }
    let covered = rows[..<index].contains { row in
        guard (row[kCGWindowOwnerPID as String] as? Int32) != pid,
              (row[kCGWindowLayer as String] as? Int) == 0,
              (row[kCGWindowAlpha as String] as? Double) == 1,
              let bounds = row[kCGWindowBounds as String] as? [String: Any],
              let other = CGRect(dictionaryRepresentation: bounds as CFDictionary)
              else { return false }
        return other.contains(rectangle)
    }
    print(covered ? "{\"covered\":true}" : "{\"covered\":false}")
} else if args.count == 5 && args[0] == "verify" {
    guard let pid = Int32(args[1]), let id = Int(args[2]),
          let front = NSWorkspace.shared.frontmostApplication, front.processIdentifier != pid,
          let app = NSRunningApplication(processIdentifier: pid), !app.isTerminated, !app.isHidden,
          let bundle = app.bundleURL, path(bundle) == path(URL(fileURLWithPath: args[3])),
          launchID(app) == args[4], windows(of: pid).contains(where: {
              ($0[kCGWindowNumber as String] as? Int) == id
          }) else { exit(4) }
} else {
    exit(64)
}
