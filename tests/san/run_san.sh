#!/bin/sh
# tests/san/run_san.sh ubsan|asan|tsan [OUTDIR]: the headless tests (tests/run_tests.sh without a compositor) on the
# runtime built with SAN=ubsan, SAN=asan, or SAN=tsan (make ubsan / make asan / make tsan first). Inside bwrap: / and $HOME read-only but
# for the build and OUTDIR (Titania's Z: is the host's /), a private /dev/shm and /tmp, no session bus, no
# Wayland. The sanitizer reports go to OUTDIR/report.* (one file per process), the test log to OUTDIR/run.log;
# a summary of the reports by source line at the end. TITANIA_TEST_ONLY selects tests as for make check.
# See docs/arch/sanitizers.md for the options and why they are needed.
san=$1; cd "$(dirname "$0")/../.." || exit 1
case "$san" in ubsan|asan|tsan) ;; *) echo "usage: $0 ubsan|asan|tsan [OUTDIR]"; exit 2 ;; esac
B=build-$san; [ -x $B/titania ] || { echo "$B/titania: make $san first"; exit 1; }
O=${2:-$B/san-out}; mkdir -p "$O" && O=$(cd "$O" && pwd) || exit 1
mkdir -p "$O/xdg/cache" "$O/xdg/data" "$O/xdg/config" || exit 1
W=$PWD
# common: no deadly-signal handlers (Titania's own handle SIGSEGV & co. for SEH), reports to files
common="handle_segv=0:handle_sigbus=0:handle_sigill=0:handle_sigfpe=0:handle_abort=0:allow_user_segv_handler=1:use_sigaltstack=0:log_path=$O/report:print_stacktrace=1"
# (/run: the sockets of the user's session and of the host's services; a read-only mount does not close them)
bwrap --ro-bind / / --tmpfs /run --ro-bind-try /run/udev/data /run/udev/data --unshare-net --dev-bind /dev /dev --tmpfs /dev/shm --proc /proc --tmpfs /tmp --bind "$W/$B" "$W/$B" --bind "$O" "$O" \
    --die-with-parent --new-session --unshare-pid --chdir "$W" \
    --setenv XDG_CACHE_HOME "$O/xdg/cache" --setenv XDG_DATA_HOME "$O/xdg/data" --setenv XDG_CONFIG_HOME "$O/xdg/config" \
    --setenv XDG_RUNTIME_DIR /tmp/san-run --setenv TMPDIR /tmp \
    --unsetenv WAYLAND_DISPLAY --unsetenv DISPLAY --unsetenv DBUS_SESSION_BUS_ADDRESS \
    --setenv PIPEWIRE_REMOTE titania-no-such-server \
    --setenv TITANIA_PREFIX "$W/$B/test-prefix" --setenv TITANIA_VCREDIST 0 \
    --setenv TITANIA_SYSCALL_DISPATCH 0 \
    --setenv UBSAN_OPTIONS "$common" \
    --setenv ASAN_OPTIONS "$common:detect_leaks=0:allocator_may_return_null=1:detect_stack_use_after_return=0:detect_odr_violation=0:intercept_tls_get_addr=0:suppressions=$W/tests/san/asan.supp" \
    --setenv TSAN_OPTIONS "$common:halt_on_error=0:second_deadlock_stack=1:report_thread_leaks=0" \
    sh -c "mkdir -p /tmp/san-run && chmod 700 /tmp/san-run && TITANIA_TEST_BUILD=$B ./tests/run_tests.sh" >"$O/run.log" 2>&1
rc=$?
tail -1 "$O/run.log"
n=$(cat "$O"/report.* 2>/dev/null | grep -cE 'runtime error|ERROR: AddressSanitizer|WARNING: ThreadSanitizer:')
echo "$san: $n reports in $O/report.*"
cat "$O"/report.* 2>/dev/null | sed -n 's/^\(.*:[0-9]*:[0-9]*\): runtime error: \(.*\)/\1: \2/p; s/^SUMMARY: AddressSanitizer: \(.*\)/asan: \1/p; s/^SUMMARY: ThreadSanitizer: \(.*\)/tsan: \1/p' | sort | uniq -c | sort -rn | head -60
exit $rc
