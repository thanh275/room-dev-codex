on run argv
    set argumentCount to count of argv
    if argumentCount < 4 or argumentCount > 6 then error "Invalid Terminal close arguments"
    set expectedWindowID to (item 1 of argv) as integer
    set expectedTTY to item 2 of argv
    set expectedTitle to item 3 of argv
    set closeToken to item 4 of argv
    set closeMode to "legacy"
    if argumentCount > 4 then set closeMode to item 5 of argv
    if argumentCount is 5 and closeMode is not "tracked-window" then error "Invalid tracked close mode"
    if argumentCount is 6 and closeMode is not "empty-after-close" then error "Invalid empty close mode"

    if application "Terminal" is not running then return "SKIPPED|window-absent|" & closeToken
    tell application "Terminal"
        if not (exists window id expectedWindowID) then return "SKIPPED|window-absent|" & closeToken
        set targetWindow to window id expectedWindowID
        set tabCount to count of tabs of targetWindow
        set originalWindowName to name of targetWindow
        if closeMode is "empty-after-close" then
            -- The controller supplies the name captured before the original close.
            if tabCount is not 0 then return "SKIPPED|window-no-longer-empty|" & closeToken
            if originalWindowName is not (item 6 of argv) then return "SKIPPED|empty-window-name-mismatch|" & closeToken
        else
            if tabCount is 0 then return "SKIPPED|window-tab-count-invalid|" & closeToken
            if tabCount is greater than 1 then return "SKIPPED|shared-window-multiple-tabs|" & closeToken
            set targetTab to tab 1 of targetWindow
            if (tty of targetTab) is not expectedTTY then return "SKIPPED|tty-mismatch|" & closeToken
            if («property titl» of targetTab) is not expectedTitle then return "SKIPPED|title-mismatch|" & closeToken
            if busy of targetTab is true then return "SKIPPED|tab-busy|" & closeToken
        end if

        close targetWindow
        repeat 10 times
            if not (exists window id expectedWindowID) then return "CLOSED|window=" & expectedWindowID & "|tty=" & expectedTTY & "|token=" & closeToken
            delay 0.1
        end repeat
        if closeMode is "legacy" then return "SKIPPED|close-not-verified|" & closeToken
        return "SKIPPED|close-not-verified|" & closeToken & "|" & originalWindowName
    end tell
end run
