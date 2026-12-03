# WAYLAND_DEBUG output of oledrag.exe on a seat (run_tests.sh): the drag icon gets its buffer with a commit
# after start_drag gave the surface its role (Weston maps the icon only from that commit). Other lines pass.
/ -> wl_data_device[@#][0-9]+\.start_drag\(/ {
    a = $0; sub(/.*start_drag\(/, "", a); split(a, arg, ", ")
    if (arg[3] ~ /^wl_surface[@#][0-9]+$/) { icon = arg[3]; started = 1 }
    next
}
started && index($0, " -> " icon ".commit()") { committed = 1; next }
/^\[ *[0-9.]+\]/ { next }
/OLEDRAG OK/ { ok = 1; next }
{ print }
END {
    if (ok && committed) print "OLEDRAG OK, icon committed after start_drag"
    else printf "oledrag ok=%d, icon %s committed after start_drag: %d\n", ok, icon ? icon : "(none)", committed
}
