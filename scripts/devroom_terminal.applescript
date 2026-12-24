on run argv
    if (count of argv) is not 2 then error "Expected launch command and window title"
    set launchCommand to item 1 of argv
    set windowTitle to item 2 of argv
    tell application "Terminal"
        set taskTab to do script (launchCommand)
        set taskTTY to (tty of taskTab)
        set custom title of taskTab to windowTitle
        activate
        delay 0.05
        set matchCount to 0
        set taskWindowID to 0
        repeat with candidateWindow in windows
            set candidateID to missing value
            try
                set candidateID to id of candidateWindow
            on error messageText number errorCode
                if errorCode is not -1728 and errorCode is not -1719 and errorCode is not -1700 then error messageText number errorCode
            end try
            if candidateID is not missing value then
                if (name of window id candidateID) contains windowTitle then
                    repeat with candidateTab in tabs of window id candidateID
                        if (tty of candidateTab) is taskTTY then
                            set matchCount to matchCount + 1
                            set taskWindowID to candidateID
                        end if
                    end repeat
                end if
            end if
        end repeat
        if matchCount is 0 then error "Launched Terminal TTY was not found"
        if matchCount is greater than 1 then error "Launched Terminal TTY is ambiguous"
        return (taskWindowID as text) & "|" & taskTTY
    end tell
end run
