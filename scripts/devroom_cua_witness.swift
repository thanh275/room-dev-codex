import AppKit
import CoreGraphics

// Emit counters and a scoped category only. Never emit key values, coordinates,
// titles or identifiers of the foreground application.
let args = Array(CommandLine.arguments.dropFirst())
guard args.count >= 1 else { exit(64) }
let workspace = NSWorkspace.shared
let target = args[0]
var activations = 0
var spaces = 0
var pointerMoves = 0
var pointerMovesWithoutHID = 0
var sample = 0
func mouseCounter() -> UInt32 {
    [.mouseMoved, .leftMouseDragged, .rightMouseDragged, .otherMouseDragged].reduce(0) {
        $0 &+ CGEventSource.counterForEventType(.hidSystemState, eventType: $1)
    }
}
func position() -> CGPoint? { CGEvent(source: nil)?.location }
var lastPosition = position()
var lastMouse = mouseCounter()
@Sendable func category(_ application: NSRunningApplication?) -> String {
    guard let id = application?.bundleIdentifier else { return "unknown" }
    if id == target { return "target" }
    if id == "com.apple.Terminal" { return "terminal" }
    return "other"
}
func emit(_ event: String, _ application: NSRunningApplication?) {
    let record: [String: Any] = [
        "time_ns": DispatchTime.now().uptimeNanoseconds, "event": event, "front": category(application),
        "focus_changes": activations, "space_changes": spaces, "pointer_moves": pointerMoves,
        "pointer_moves_without_hid": pointerMovesWithoutHID, "hid_mouse": mouseCounter(),
        "hid_keys": CGEventSource.counterForEventType(.hidSystemState, eventType: .keyDown),
        "pointer_sample_available": lastPosition != nil,
    ]
    guard let data = try? JSONSerialization.data(withJSONObject: record) else { return }
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data([10]))
}
let center = workspace.notificationCenter
let activation = center.addObserver(forName: NSWorkspace.didActivateApplicationNotification, object: nil, queue: .main) { note in
    activations += 1
    emit("focus", note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication)
}
let space = center.addObserver(forName: NSWorkspace.activeSpaceDidChangeNotification, object: nil, queue: .main) { _ in
    spaces += 1
    emit("space", workspace.frontmostApplication)
}
let deadline = DispatchTime.now() + .seconds(420)
let timer = Timer(timeInterval: 0.010, repeats: true) { _ in
    let now = position()
    let mouse = mouseCounter()
    if let previous = lastPosition, let now, previous != now {
        pointerMoves += 1
        if mouse == lastMouse { pointerMovesWithoutHID += 1 }
    }
    lastPosition = now
    lastMouse = mouse
    sample += 1
    if sample % 5 == 0 { emit("sample", workspace.frontmostApplication) }
    if DispatchTime.now() > deadline { exit(0) }
}
RunLoop.main.add(timer, forMode: .common)
emit("started", workspace.frontmostApplication)
RunLoop.main.run()
