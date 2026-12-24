import AppKit

final class Lab: NSObject, NSApplicationDelegate, NSTextFieldDelegate {
    let output = URL(fileURLWithPath: CommandLine.arguments[1])
    let window = NSWindow(contentRect: NSRect(x: 160, y: 190, width: 520, height: 390),
                          styleMask: [.titled, .closable], backing: .buffered, defer: false)
    let text = NSTextField()
    let status = NSTextField(labelWithString: "Submissions: 0")
    let scroll = NSScrollView()
    var submissions = 0
    var targetActivations = 0
    var events: [[String: Any]] = []

    func record(_ event: String) {
        events.append(["event": event, "time_ns": DispatchTime.now().uptimeNanoseconds])
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        window.title = "PHONG DEV — CUA synthetic LAB"
        window.isReleasedWhenClosed = false
        let content = NSView(frame: window.contentView!.bounds)
        window.contentView = content
        text.frame = NSRect(x: 20, y: 330, width: 350, height: 28)
        text.placeholderString = "Synthetic QA text"
        text.setAccessibilityLabel("Synthetic QA text")
        text.delegate = self
        let button = NSButton(title: "Submit QA", target: self, action: #selector(submit))
        button.frame = NSRect(x: 385, y: 330, width: 110, height: 28)
        status.frame = NSRect(x: 20, y: 290, width: 480, height: 28)
        scroll.frame = NSRect(x: 20, y: 20, width: 475, height: 255)
        scroll.hasVerticalScroller = true
        scroll.setAccessibilityLabel("Synthetic QA scroll panel")
        let sheet = NSView(frame: NSRect(x: 0, y: 0, width: 445, height: 950))
        for row in 0..<24 {
            let label = NSTextField(labelWithString: "QA item \(row + 1)")
            label.frame = NSRect(x: 12, y: 925 - row * 39, width: 390, height: 24)
            sheet.addSubview(label)
        }
        scroll.documentView = sheet
        scroll.contentView.scroll(to: NSPoint(x: 0, y: 695))
        scroll.reflectScrolledClipView(scroll.contentView)
        scroll.contentView.postsBoundsChangedNotifications = true
        NotificationCenter.default.addObserver(self, selector: #selector(scrolled),
                                               name: NSView.boundsDidChangeNotification,
                                               object: scroll.contentView)
        [text, button, status, scroll].forEach(content.addSubview)
        window.orderBack(nil)
        record("prepared")
        publish()
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        record("application_did_become_active")
        targetActivations += 1
        publish()
    }

    func controlTextDidChange(_ obj: Notification) {
        record("text_changed")
        publish()
    }

    func applicationDidResignActive(_ notification: Notification) {
        record("application_did_resign_active")
        publish()
    }

    @objc func submit() {
        record("submitted")
        submissions += 1
        status.stringValue = "Submissions: \(submissions) · \(text.stringValue)"
        publish()
    }

    @objc func scrolled() {
        record("scrolled")
        publish()
    }

    func publish() {
        let state: [String: Any] = [
            "submissions": submissions, "text": text.stringValue, "status": status.stringValue,
            "scroll_y": Int(scroll.contentView.bounds.origin.y), "activations": targetActivations,
            "events": events,
        ]
        if let data = try? JSONSerialization.data(withJSONObject: state, options: [.sortedKeys]) {
            try? data.write(to: output, options: .atomic)
        }
    }
}

guard CommandLine.arguments.count == 2 else { exit(64) }
let app = NSApplication.shared
app.setActivationPolicy(.regular)
let lab = Lab()
app.delegate = lab
app.run()
