# WAYLAND_DEBUG=1 wire checker for test_kwin_surface_1440.exe:
#   -v check=state  KWS-2 + KWS-3: no second (un)set_fullscreen or (un)set_maximized while the last one is unanswered
#   -v check=bars   DGR-3: pure-GDI glass stays transparent; fullscreen glass with content subsurface keeps opaque black bars
function bad(s) { fails++; print "FAIL " s ": " $0 }
{ sub(/\r$/, "") }
check == "state" && / -> xdg_surface[@#][0-9]+\.get_toplevel\(/ {
    fs_open = 0; max_open = 0; fs_last = -1; max_last = -1; next
}
check == "state" && / -> xdg_toplevel[@#][0-9]+\.set_fullscreen\(/ {
    fs_n++
    if (fs_open) bad("set_fullscreen while last fullscreen request unanswered")
    fs_open = 1; fs_last = 1; next
}
check == "state" && / -> xdg_toplevel[@#][0-9]+\.unset_fullscreen\(/ {
    fs_n++
    if (fs_open) bad("unset_fullscreen while last fullscreen request unanswered")
    fs_open = 1; fs_last = 0; next
}
check == "state" && / -> xdg_toplevel[@#][0-9]+\.set_maximized\(/ {
    max_n++
    if (max_open) bad("set_maximized while last maximize request unanswered")
    max_open = 1; max_last = 1; next
}
check == "state" && / -> xdg_toplevel[@#][0-9]+\.unset_maximized\(/ {
    max_n++
    if (max_open) bad("unset_maximized while last maximize request unanswered")
    max_open = 1; max_last = 0; next
}
check == "state" && / -> xdg_surface[@#][0-9]+\.ack_configure\(/ {
    fs_open = 0; max_open = 0; next
}
check == "state" && /^STATE WANT FS / {
    wants++
    want = $4 + 0
    if (fs_last == -1 && want == 0) {
        # ok only for a freshly reshown unfullscreen toplevel; refused-wake tests must actually send unset_fullscreen
        if (refuse_phase) bad("unset_fullscreen was never sent after refusal wake")
    } else if (fs_last != want) {
        bad("last fullscreen state is " fs_last ", wanted " $4)
    }
    next
}
check == "state" && /^STATE WANT MAX / {
    wants++
    if (max_last != $4 + 0) bad("last maximize state is " max_last ", wanted " $4)
    next
}
check == "state" && /^STATE REFUSE/ { refuse_phase = 1; next }
check == "bars" && / -> xdg_wm_base[@#][0-9]+\.get_xdg_surface\(/ {
    s = $0; sub(/.*wl_surface[@#]/, "", s); sub(/\).*/, "", s); top_surf = s; opaque_state = 0; top_uncommitted = 0; next
}
check == "bars" && top_surf != "" && $0 ~ (" -> wl_surface[@#]" top_surf "\\.attach\\(") {
    top_uncommitted = 1; next
}
check == "bars" && top_surf != "" && $0 ~ (" -> wl_surface[@#]" top_surf "\\.commit\\(\\)") {
    top_uncommitted = 0; next
}
check == "bars" && top_surf != "" && $0 ~ (" -> wl_surface[@#]" top_surf "\\.set_opaque_region\\(wl_region") {
    opaque_state = 1; opaque_seen++; next
}
check == "bars" && top_surf != "" && $0 ~ (" -> wl_surface[@#]" top_surf "\\.set_opaque_region\\(nil\\)") {
    opaque_state = 0; transparent_seen++; next
}
check == "bars" && /^BARS GDI ONLY/ {
    gdi_phase++
    if (opaque_state != 0) bad("pure-GDI glass was blanked opaque (opaque_state=" opaque_state ")")
    next
}
check == "bars" && /^BARS HIDDEN CHILD/ {
    hid_phase++
    if (opaque_state != 1) bad("hidden-child GL bars stayed transparent (opaque_state=" opaque_state ")")
    if (top_uncommitted != 0) bad("toplevel attach_background left uncommitted after hidden-child GL attach")
    next
}
check == "bars" && /^BARS PHASE / {
    phases++
    if (opaque_state != 1) bad("bars surface is transparent (opaque_state=" opaque_state ") at phase " $3)
    if (top_uncommitted != 0) bad("toplevel attach left uncommitted at phase " $3)
    next
}
/^\[[0-9 :.]+\]/ { next }
/^FAIL/ { fails++; print; next }
/^KWIN SURFACE [a-z]+ OK/ { ok = $0; next }
{ print }
END {
    if (check == "state") {
        if (ok && !fails && wants >= 9 && fs_n >= 4 && max_n >= 2) print "KWINSURFACE state OK"
        else printf "state: %d failures, %d fs, %d max, %d wants, program: %s\n", fails, fs_n, max_n, wants, ok ? ok : "did not end well"
    } else if (check == "bars") {
        if (ok && !fails && gdi_phase == 1 && hid_phase == 1 && phases == 2 && opaque_seen >= 1) print "KWINSURFACE glassbars OK"
        else printf "bars: %d failures, %d gdi, %d hid, %d phases, %d opaque, program: %s\n", fails, gdi_phase, hid_phase, phases, opaque_seen, ok ? ok : "did not end well"
    } else {
        printf "unknown check mode: %s\n", check
    }
}
