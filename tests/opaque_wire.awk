# WAYLAND_DEBUG=1 output of test_dcomp_alpha_1440.exe opaque|opaque-remote: every dmabuf of the 300x200 windows has a format
# without alpha (the fourcc begins with X), and at least `regions` content surfaces declare an opaque region
/create_immed\(/ && /, 300, 200, / {
    split($0, a, ", 300, 200, "); f = a[2] + 0; n++
    if (f % 256 != 88) { bad++; print "FAIL: buffer format " f }
}
/set_opaque_region\(wl_region/ { r++ }
/DCOMP OPAQUE OK/ { ok = 1 }
/DCOMP ALPHA SKIP/ { skip = 1 }
/^FAIL/ { print }
END {
    if (skip) { print "OPAQUE WIRE OK (no D3D11 device)"; exit 0 }
    printf "%d buffers, %d with alpha, %d opaque regions\n", n, bad, r
    if (ok && n >= 3 && !bad && r >= regions) { print "OPAQUE WIRE OK"; exit 0 }
    exit 1
}
