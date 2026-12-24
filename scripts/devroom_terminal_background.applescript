on run argv
    if (count of argv) is not 2 then error "Expected exact Worker TTY and launch title"
    set taskTTY to item 1 of argv
    set windowTitle to item 2 of argv
    if application "Terminal" is not running then error "Terminal is not running"
    try
        tell application "Terminal"
            set matches to {}
            repeat with candidateWindow in windows
                -- A dead object in Terminal's window list has no stable ID.
                set candidateID to missing value
                try
                    set candidateID to id of candidateWindow
                on error messageText number errorCode
                    if errorCode is not -1728 and errorCode is not -1719 and errorCode is not -1700 then error messageText number errorCode
                end try
                -- Terminal can recycle TTYs. Require the unique launch title too.
                if candidateID is not missing value then
                    if (name of window id candidateID) contains windowTitle then
                        repeat with candidateTab in tabs of window id candidateID
                            if (tty of candidateTab) is taskTTY then set end of matches to candidateID
                        end repeat
                    end if
                end if
            end repeat
            if (count matches) is 0 then return "PENDING"
            if (count matches) is greater than 1 then error "The Worker launch title and TTY are ambiguous"
            return ((item 1 of matches) as text) & "|" & taskTTY
        end tell
    on error messageText number errorCode
        if errorCode is -1728 or errorCode is -1719 or errorCode is -10000 then return "PENDING"
        error messageText number errorCode
    end try
end run
