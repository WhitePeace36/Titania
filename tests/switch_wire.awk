# WAYLAND_DEBUG=1 output of test_dcomp_alpha_1440.exe switch: between DCOMP SWITCH BEGIN and END the child window's swapchain
# changes three times (buffers with alpha, without, with), after ANIMATOR once more (new buffers), and no surface or subsurface is destroyed or left without a buffer
/^DCOMP SWITCH BEGIN/ { on = 1 }
/^DCOMP SWITCH ANIMATOR/ { animator = 1 }
/^DCOMP SWITCH END/ { on = 0 }
on && /wl_(sub)?surface[#@][0-9]+\.destroy\(\)/ { gone++; print "FAIL: " $0 }
on && /wl_surface[#@][0-9]+\.attach\(nil/ { gone++; print "FAIL: " $0 }
on && /create_immed\(/ && /, 140, 100, / {
    split($0, a, ", 140, 100, "); k = (a[2] + 0) % 256 == 88 ? "opaque" : "alpha"
    if (animator) more++
    if (k != last) { kinds = kinds " " k; last = k }
}
/^DCOMP SWITCH OK/ { ok = 1 }
/DCOMP ALPHA SKIP/ { print; skip = 1 }   # (run's skip=)
/^FAIL/ { print }
END {
    if (skip) exit 0
    print "buffers:" kinds ", the animator's: " more + 0
    if (ok && !gone && kinds == " alpha opaque alpha" && more >= 2) { print "SWITCH WIRE OK"; exit 0 }
    exit 1
}
