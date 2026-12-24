# WAYLAND_DEBUG output of test_deco_1440.exe (run_tests.sh), one window at a time: no title bar mode is asked for while the last one is
# unanswered (answered: the decoration's configure and the ack of the xdg_surface's; before the window's first commit nothing answers).
# The program says: DECO WANT n: n is the mode asked for last; DECO QUIET ... DECO LOUD: none is asked for in between.
# -v none=1: a compositor without xdg-decoration (Weston): no mode at all, only what the program checks counts.
function bad(s) { fails++; print "FAIL " s ": " $0 }
{ sub(/\r$/, "") }
/ -> zxdg_toplevel_decoration_v1[@#][0-9]+\.set_mode\(/ {
    n++; last = $0; sub(/.*set_mode\(/, "", last); sub(/\).*/, "", last)
    if (open) bad("a mode while the last one is unanswered")
    if (quiet) bad("a mode while none is needed")
    asked = 1; if (live) open = 1
    next
}
/ -> zxdg_decoration_manager_v1[@#][0-9]+\.get_toplevel_decoration\(/ { live = open = asked = answer = 0; next }
/ -> wl_surface[@#][0-9]+\.commit\(\)/ { if (asked && !live) live = open = 1; next }
/ -> xdg_surface[@#][0-9]+\.ack_configure\(/ { if (answer) open = answer = 0; next }
/zxdg_toplevel_decoration_v1[@#][0-9]+\.configure\(/ { answer = 1; next }
/^\[[0-9 :.]+\]/ { next }
/^DECO WANT / { wants++; if (!none && $3 != last) bad("the mode asked for last is " last); next }
/^DECO QUIET/ { quiet = 1; next }
/^DECO LOUD/ { quiet = 0; next }
/^DECO [a-z]+ OK/ { ok = $0; next }
{ print }
END { if (ok && !fails && wants && (none ? !n : n)) print "DECOPROTO" substr(ok, 5); else printf "deco: %d failures, %d modes, %d wants, program: %s\n", fails, n, wants, ok ? ok : "did not end well" }
