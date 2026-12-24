# WAYLAND_DEBUG=1 output of test_dwm_glass_1440.exe opaque: every shm buffer as large as its windows has no alpha
# (wl_shm format 1, XRGB8888), and each of the five windows declares its opaque region, never an empty one
/create_buffer\(/ { split($0, a, ", "); if (a[3] >= 200 && a[4] >= 100) { n++; if (a[6] + 0 != 1) { bad++; print "FAIL: " $0 } } }
/set_opaque_region\(wl_region/ { r++ }
/set_opaque_region\(nil/ { bad++; print "FAIL: " $0 }
/DWM GLASS OK/ { ok = 1 }
/^FAIL/ { print }
END {
    printf "%d buffers, %d faults, %d opaque regions\n", n, bad, r
    if (ok && n >= 5 && !bad && r >= 5) { print "GLASS WIRE OK"; exit 0 }
    exit 1
}
