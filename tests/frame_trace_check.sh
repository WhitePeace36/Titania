#!/bin/sh
# frame_trace_check.sh MODE: runs test_frame_trace_1440.exe MODE and compares its count of hitches with the log.
# FRAME_TRACE_WANT=none: nothing may be logged. Run in the tests' directory.
. "$(dirname "$0")/in_sandbox.sh"
mode=$1
if [ "$mode" = log ] || [ "$mode" = two ]; then   # the log's reader stops for 400 ms at the empty lines that fill it
    out=$({ { ../titania test_frame_trace_1440.exe $mode 2>&1 >&3; echo "exit code $?" >&3; } | { while IFS= read -r l && [ -n "$l" ]; do printf '%s\n' "$l"; done; sleep 0.4; cat; } | grep --line-buffered .; } 3>&1)   # (whole lines: the program's own go to the same pipe)
    case $out in *"exit code 0"*) rc=0 ;; *) rc=1 ;; esac
elif [ "$mode" = own ]; then out=$(TITANIA_FRAME_TEST=own LD_PRELOAD="$PWD/own_wait.so" ../titania test_frame_trace_1440.exe own 2>&1); rc=$?
else out=$(../titania test_frame_trace_1440.exe "$mode" 2>&1); rc=$?; fi
out=$(printf '%s\n' "$out" | tr -d '\r'); printf '%s\n' "$out"
[ $rc = 0 ] || { echo "FAIL: exit code $rc"; exit 1; }
case $out in *"FRAME_TRACE SKIP"*) exit 0 ;; esac
own=$(printf '%s\n' "$out" | sed -n 's/^FRAME_TRACE OK hitches=\([0-9]*-[0-9]*\) changes=[0-9]*-[0-9]*$/\1/p')
changes=$(printf '%s\n' "$out" | sed -n 's/^FRAME_TRACE OK hitches=.* changes=\([0-9]*-[0-9]*\)$/\1/p')
[ -n "$own" ] || { echo "the program failed"; exit 1; }
hitches=$(printf '%s\n' "$out" | grep '\] frame hitch: ')
n=$(printf '%s' "$hitches" | grep -c .)
if [ "$FRAME_TRACE_WANT" = none ]; then
    printf '%s\n' "$out" | grep -q '\] frames: \|\] frame hitch: ' && { echo "FAIL: frame lines without tracing"; exit 1; }
    echo "FRAME TRACE CHECKED"; exit 0
fi
[ "$n" -ge "${own%-*}" ] && [ "$n" -le "${own#*-}" ] && { [ "$n" -ge 1 ] || [ "$mode" = uneven ] || [ "$mode" = usual ]; } || { echo "FAIL: $n hitch lines"; exit 1; }
ms='[0-9]*\.[0-9] ms'
printf '%s\n' "$out" | grep ' for time at [^,;]*, woken by ' && { echo "FAIL: a wait that another thread ended was not for time"; exit 1; }
case $mode in
    d3d*) printf '%s\n' "$hitches" | sed -n "s/.*hitch: \([0-9]*\)\.[0-9] ms, .*(Direct3D, window 0x[0-9a-f]*): .*waited for the game's next frame [1-9][0-9]*\.[0-9] ms.*, the rest $ms; .*all threads: \([0-9]*\)\.[0-9] ms on the CPU, \([0-9]*\) page faults + [0-9]* from the disk\$/\1 \2 \3/p" |
        awk -v mode="$mode" '$1 >= 80 { ok += mode == "d3dbusy" ? $2 >= 95 && $3 < 8000 : mode == "d3dsleep" ? $2 < 60 && $3 < 8000 : $3 >= 16000 } END { exit !ok }' ||
        { echo "FAIL: no line for what the game's thread did"; exit 1; } ;;
    log) printf '%s\n' "$hitches" | grep -q 'log \([5-9][0-9]\|[1-9][0-9][0-9][0-9]*\)\.[0-9] ms' && { echo "FAIL: blocked log stalled the present thread"; exit 1; }
        printf '%s\n' "$hitches" | grep -q 'present \([2-9][0-9][0-9]\|[1-9][0-9][0-9][0-9][0-9]*\)\.' && { echo "FAIL: the time of the log lines counts as present too"; exit 1; }
        printf '%s\n' "$hitches" | grep -q "other waits [1-9][0-9][0-9]\.[0-9] ms" || { echo "FAIL: missing hitch line after blocked log drained"; exit 1; } ;;
    two) printf '%s\n' "$hitches" | grep -q 'log \([5-9][0-9]\|[1-9][0-9][0-9][0-9]*\)\.[0-9] ms' && { echo "FAIL: blocked log stalled the present thread"; exit 1; }
        printf '%s\n' "$hitches" | grep -q 'present \([2-9][0-9][0-9]\|[1-9][0-9][0-9][0-9][0-9]*\)\.' && { echo "FAIL: the time of the log lines counts as present too"; exit 1; }
        [ "$(printf '%s\n' "$out" | grep -c '\] frames: 29 ')" = 2 ] || { echo "FAIL: missing drained summary for both swapchains"; exit 1; }
        echo "FRAME TRACE CHECKED"; exit 0 ;;   # (a summary for each swapchain)
    later) printf '%s\n' "$hitches" | sed -n '11,$p' | grep -v ' frame hitch: [1-9][0-9][0-9]\.[0-9] ms, ' && { echo "FAIL: a line for a short one behind the tenth"; exit 1; }
        [ "$n" -ge 12 ] || { echo "FAIL: no line for a long one behind the tenth"; exit 1; }
        echo "FRAME TRACE CHECKED"; exit 0 ;;   # (the summary counts more hitches than there are lines)
    feed) threads=$(printf '%s\n' "$out" | grep '\]   in that frame: thread [0-9]* "[^"]*" waited [0-9]*\.[0-9] ms for a semaphore at test_frame_trace_1440.exe+0x[0-9a-f]*, woken by [0-9]* "FeederThread"')
        cpu='; on the CPU in the last [0-9.]* ms: .*'
        printf '%s\n' "$threads" | grep -q "\"FeederThread\" without a long wait$cpu\"FeederThread\" \([6-9][0-9]\|[1-9][0-9][0-9]\)\.[0-9] ms.*; all threads: $ms, usually $ms per frame" || { echo "FAIL: no line for the thread that computed"; exit 1; }
        printf '%s\n' "$out" | grep -q '\]   [0-9]* "FeederThread" from [0-9.]* to [0-9.]* ms into the frame of [0-9.]* ms ([0-9.]* ms on the CPU) was in: ' || { echo "FAIL: the bystander hides where the thread computed"; exit 1; }
        printf '%s\n' "$out" | grep -q '\]   [0-9]* "Cruncher" (not in the chain above) from [0-9.]* to [0-9.]* ms into the frame of [0-9.]* ms ([0-9.]* ms on the CPU) was in: ' || { echo "FAIL: not where the busiest thread was"; exit 1; }
        printf '%s\n' "$threads" | grep -q "\"FeederThread\", which waited \(9[0-9]\|[1-9][0-9][0-9]\)\.[0-9] ms for time at test_frame_trace_1440.exe+0x[0-9a-f]*$cpu\"FeederThread\" [0-9]\.[0-9] ms, .*\"Cruncher\" " || { echo "FAIL: no line for the thread that slept"; exit 1; } ;;
    where) said=$(printf '%s\n' "$out" | grep -c '\]   where a busy thread was is not known: the kernel refuses perf_event_open (')
        lines=$(printf '%s\n' "$out" | grep '\]   [0-9]* "[^"]*" .* was in: ')
        if [ "$TITANIA_FRAME_TEST" = refuse ]; then
            [ "$said" = 1 ] && [ -z "$lines" ] || { echo "FAIL: said $said times that the kernel refuses it"; exit 1; }
        elif [ "$TITANIA_FRAME_TEST" = full ]; then
            printf '%s\n' "$out" | grep -q '\]   [0-9]* "OwnCode" computed most, but the kernel gave no samples of it: Too many open files$' && [ "$said" = 0 ] && [ -z "$lines" ] ||
                { echo "FAIL: not why there are no samples"; exit 1; }
        else
            [ "$said" = 0 ] || { echo "FAIL: the kernel refuses it here"; exit 1; }
            in='" from [0-9.]* to [0-9.]* ms into the frame of [0-9.]* ms (\([2-9]\|1[0-9]\)[0-9]\.[0-9] ms on the CPU) was in: '
            printf '%s\n' "$lines" | grep -q "\"OwnCode${in}test_frame_trace_1440.exe \([6-9][0-9]\|100\) % (+0x[0-9a-f]* [1-9][0-9]* %.*; SleepEx(0) 0 x" || { echo "FAIL: not the program's own code"; exit 1; }
            printf '%s\n' "$lines" | grep -q "\"InTitania${in}Titania \([6-9][0-9]\|100\) % (tt_CompareStringOrdinal \([6-9][0-9]\|100\) %.*; SleepEx(0) 0 x; the process read [89]\.[0-9] MB, " || { echo "FAIL: not the function in Titania, or not what was read"; exit 1; }
            zero=$(printf '%s\n' "$lines" | sed -n "s/.*\"Spinner${in}\(kernel\|Titania\|libc.so.6\|linux-gate.so.1\) .*; SleepEx(0) \([0-9]*\) x.*/\3/p")
            [ "${zero:-0}" -ge 1000 ] && [ "$zero" -le "$(printf '%s\n' "$out" | sed -n 's/^SPUN //p')" ] || { echo "FAIL: ${zero:-no} sleeps of no time"; exit 1; }
        fi ;;
    touch) printf '%s\n' "$out" | sed -n 's/.*\]   [0-9]* "Toucher" from .*; \([0-9]*\) page faults + [0-9]* from the disk; SleepEx(0) 0 x.*/\1/p' |
            awk 'NR == 1 { a = $1 } NR == 2 { b = $1 } END { print "its page faults: " a ", " b; exit !(NR == 2 && a >= 5000 && a < 8000 && b < 1000) }' ||
            { echo "FAIL: not the page faults of the thread"; exit 1; } ;;
    many) printf '%s\n' "$out" | iconv -f UTF-8 -t UTF-16 >/dev/null || { echo "FAIL: a name is cut within a character"; exit 1; }
        printf '%s\n' "$out" | grep -q '\]   in that frame: thread [0-9]* "PresentingName" ' || { echo "FAIL: the name that the kernel cut"; exit 1; }
        printf '%s\n' "$out" | grep -q '; on the CPU in the last [0-9.]* ms: .*"LastThread[^"]\{20,\}" not measured' || { echo "FAIL: the thread behind the 512th"; exit 1; }
        printf '%s\n' "$out" | grep -q "waited \(9[0-9]\|[1-9][0-9][0-9]\)\.[0-9] ms for an event until its time limit at test_frame_trace_1440.exe+0x" || { echo "FAIL: the time limit"; exit 1; }
        [ "$(printf '%s\n' "$out" | grep -c '^OWN tt-frame')" = 2 ] || { echo "FAIL: the names of the trace's own threads"; exit 1; } ;;
    port) printf '%s\n' "$out" | grep -q "in that frame: thread [0-9]* \"[^\"]*\" waited \(9[0-9]\|[1-9][0-9][0-9]\)\.[0-9] ms for a completion port at test_frame_trace_1440.exe+0x[0-9a-f]*, woken by [0-9]* \"PostThread\", which waited $ms for time at " || { echo "FAIL: no line for the thread that posted"; exit 1; } ;;
    made) at=$(printf '%s\n' "$out" | sed -n 's/^MADE //p')
        printf '%s\n' "$out" | grep -q "\]   [0-9]* \"MadeCode\" from [0-9.]* to [0-9.]* ms into the frame of .* was in: code in no module \([6-9][0-9]\|100\) %" || { echo "FAIL: not the code in no module"; exit 1; }
        made=$(printf '%s\n' "$out" | sed -n "s/.*\]   code in no module: \(9[0-9]\|100\) % of it in one place (0x[0-9a-f]*, [1-9][0-9]* different addresses); in an exception, or gone from its handler by a jump, at \([0-9]*\) of \([0-9]*\) looks; another thread in the same 512 bytes at \([0-9]*\) of \3 looks; private memory $at, 64 KB, protection 0x40: \(9[0-9]\|100\) % (+0x400 \(9[0-9]\|100\) %)\$/\2 \3 \4/p")
        # (looks in an exception, looks, looks with another thread: a plain one with a second thread, one in a handler, one that has left its handler by a jump)
        printf '%s\n' "$made" | awk 'NR == 1 { ok += $1 == 0 && $2 >= 3 && $3 >= 1 && $3 <= $2 } NR == 2 { ok += $1 >= 3 && $1 * 10 >= $2 * 7 && $1 <= $2 && $3 == 0 }
            NR == 3 { ok += $1 >= 3 && $1 <= $2 && $3 == 0 } END { exit !(NR == 3 && ok == 3) }' || { echo "FAIL: not the memory, the block and the looks: $made"; exit 1; } ;;
    usual) one=$(printf '%s\n' "$out" | grep -A1 '\] usual frame: [2-9][0-9]\.[0-9] ms, usually [2-9][0-9]\.[0-9] ms (Vulkan, window 0x[0-9a-f]*): .*; this thread: ')
        printf '%s\n' "$one" | grep -q '\]   in that frame: thread [0-9]* "[^"]*" without a long wait; on the CPU in the last [1-9][0-9.]* ms: .*; calls: 5 exceptions$' || { echo "FAIL: no lines for a usual frame"; exit 1; }
        printf '%s\n' "$out" | grep -q '\]   [0-9]* "[^"]*" from [0-9]\.[0-9] to [0-9.]* ms into the usual frame of [0-9.]* ms ([0-9.]* ms on the CPU) was in: test_frame_trace_1440.exe \([4-9][0-9]\|100\) % (+0x' || { echo "FAIL: not where the thread was in a usual frame"; exit 1; } ;;
    naps) printf '%s\n' "$out" | grep '\]   in that frame: .*, woken by [0-9]* "Napper" without a long wait; on the CPU ' |
            sed -n 's/.* "Napper" [0-9.]* ms (asleep at \([0-9]*\) of \([0-9]*\) looks: [a-z_0-9.]* (system call [0-9]*), perhaps test_frame_trace_1440.exe+0x[0-9a-f]* \([0-9]*\) x.*/\1 \2 \3/p' |
            awk '{ ok = $1 >= 10 && $3 >= 10 && $1 <= $2 } END { exit !ok }' || { echo "FAIL: not the call that it slept in"; exit 1; } ;;
    loading) printf '%s\n' "$hitches" | grep -q 'frame hitch: 1[3-9][0-9]\.[0-9] ms, usually [89][0-9]\.[0-9] ms' || { echo "FAIL: no line for the frame of 130 ms"; exit 1; }
        printf '%s\n' "$out" | sed -n 's/.*\]   [0-9]* "[^"]*" from \([0-9]*\)\.[0-9] to .* ms into the frame of 1[3-9][0-9]\.[0-9] ms (.*/\1/p' | awk '{ ok = $1 >= 100 && $1 < 118 } END { exit !ok }' || { echo "FAIL: not looked at after 100 ms"; exit 1; } ;;
    own) printf '%s\n' "$out" | grep -A2 "\] frame hitch: .*present \(9[0-9]\|[1-9][0-9][0-9]\)\.[0-9] ms" | grep "\]   $ms into the present: [a-z_0-9.]* (system call [0-9]*) from own_wait.so+0x[0-9a-f]*[ ,]" || { echo "FAIL: not the library that waits"; exit 1; } ;;
    shown) printf '%s\n' "$hitches" | grep -q "present waits \(9[0-9]\|[1-9][0-9][0-9]\)\.[0-9] ms.*, the rest $ms; " || { echo "FAIL: no line for the present wait"; exit 1; } ;;
    vblank) printf '%s\n' "$hitches" | grep -q "other waits \(1[4-9][0-9]\|[2-9][0-9][0-9]\)\.[0-9] ms.*, the rest $ms; " || { echo "FAIL: no line for the wait"; exit 1; } ;;
    io) printf '%s\n' "$hitches" | grep -q "other waits [1-9][0-9][0-9]\.[0-9] ms.*, the rest $ms; " || { echo "FAIL: no line for the wait"; exit 1; } ;;
    glwait) printf '%s\n' "$hitches" | grep -q "present [1-9][0-9][0-9]\.[0-9] ms.*, the rest $ms; " || { echo "FAIL: no line for the compositor"; exit 1; } ;;
    driver|neighbour|killed) long="present \(9[0-9]\|[1-9][0-9][0-9]\)\.[0-9] ms.*, the rest $ms; "
        printf '%s\n' "$hitches" | grep -q "$long" || { echo "FAIL: no line for the present"; exit 1; }
        list=$(printf '%s\n' "$out" | grep -A2 "\] frame hitch: .*$long" | sed -n "s/.*\]   $ms into the present: [a-z_0-9.]* (system call [0-9]*) from //p")
        # (it waits in libc: that is sure; from there on it is the stack, where the driver has to come first)
        printf '%s\n' "$list" | grep -q '^libc\.so\.[0-9]*+0x[0-9a-f]*, perhaps libvulkan_lvp\.so+0x' || { echo "FAIL: not the library that waits, then the driver: $list"; exit 1; }
        guess='\(, perhaps [^,]*+0x[0-9a-f]*\)'   # (what was found further up on the stack may have returned long ago)
        printf '%s\n' "$list" | grep -q "^[^,]*$guess*, titania\$" || { echo "FAIL: a guess is printed as a fact: $list"; exit 1; }
        twice=$(printf '%s\n' "$list" | tr ',' '\n' | sed 's/^ *//; s/^perhaps //; s/+0x.*//' | sort | uniq -d)
        [ -z "$twice" ] || { echo "FAIL: named twice, the list is full of old addresses:" $twice; exit 1; }
        case $list in *", titania") ;; *) echo "FAIL: the list ends before the present: $list"; exit 1 ;; esac ;;
    idle) twice=$(printf '%s\n' "$out" | sed -n 's/.*; on the CPU in the last [0-9.]* ms: \(.*\); all threads: .*/\1/p' | while IFS= read -r l; do printf '%s\n' "$l" | tr ',' '\n' | sed -n 's/^ *\([0-9]* "[^"]*"\).*/\1/p' | sort | uniq -d; done)
        [ -z "$twice" ] || { echo "FAIL: a thread is listed twice:" $twice; exit 1; }
        printf '%s\n' "$out" | grep -q 'woken by [0-9]* "IdleThread", which waited [0-9.]* ms for an event at [^,]*, woken by \([0-9]*\) ' || { echo "FAIL: no way back to the presenting thread"; exit 1; }
        printf '%s\n' "$out" | grep -q "in that frame: thread [0-9]* \"[^\"]*\" waited $ms for a semaphore at test_frame_trace_1440.exe+0x[0-9a-f]*, woken by [0-9]* \"IdleThread\", which waited \([6-9][0-9]\|[1-9][0-9][0-9]\)\.[0-9] ms for time at " || { echo "FAIL: the wait before the frame hides the one in it"; exit 1; }
        printf '%s\n' "$out" | grep '\]   in that frame: ' | tail -1 | grep -q "waited $ms for a semaphore at test_frame_trace_1440.exe+0x[0-9a-f]*, woken by [0-9]* \"IdleThread\"\( without a long wait\|, which waited [0-9.]* ms for an event at [^;]*\); on the CPU in the last [0-9.]* ms: .*\"IdleThread\" \([6-9][0-9]\|[1-9][0-9][0-9]\)\.[0-9] ms" || { echo "FAIL: not the thread that computed"; exit 1; }
        # the wait that is shown is the part inside the frame, which the program has measured (the last two frames; none is shown below 5 ms)
        printf '%s\n' "$out" | awk '/^IDLER / { least[++p] = $2; most[p] = $3 }
            /\]   in that frame: .*woken by [0-9]* "IdleThread"/ { shown[++l] = match($0, /"IdleThread", which waited [0-9.]* ms for an event at /) ? substr($0, RSTART + 27) + 0 : 0 }
            END { for (i = 1; i <= 2; i++) { s = shown[l - 2 + i]; if (s ? s < 5 || s < least[i] - 0.1 || s > most[i] + 0.1 : least[i] > 5) bad = 1; print "IdleThread waited " least[i] " to " most[i] " ms, shown: " s }
                  exit bad || p != 2 || l < 3 }' >&2 || { echo "FAIL: a wait before the frame is shown as its reason"; exit 1; } ;;
    sleep|gl) printf '%s\n' "$hitches" | grep -q "other waits [1-9][0-9][0-9]\.[0-9] ms.*, the rest $ms; this thread: $ms on the CPU, [0-9]* page faults" || { echo "FAIL: no line for the sleep"; exit 1; }
        printf '%s\n' "$hitches" | grep 'pipelines' && { echo "FAIL: pipelines"; exit 1; } ;;
    pipeline) printf '%s\n' "$hitches" | grep -q "pipelines \([89]\|[1-9][0-9]\)[0-9]\.[0-9] ms ([0-9]* x, longest $ms), " || { echo "FAIL: no line for the pipelines"; exit 1; } ;;
    thread) printf '%s\n' "$hitches" | grep -q "pipelines 0\.0 ms + \([89]\|[1-9][0-9]\)[0-9]\.[0-9] ms on other threads ([0-9]* x, longest $ms on thread [0-9]*), .*other waits " || { echo "FAIL: no line for the other thread's pipelines"; exit 1; }
        printf '%s\n' "$out" | grep -q '\]   in that frame: .* for a thread to end at [^,]*, woken by \([0-9]*\) "[^"]*" without a long wait; on the CPU in the last [0-9.]* ms: .*[ ,]\1 "[^"]*" \((ended)\|[6-9][0-9]\.[0-9] ms\|[1-9][0-9][0-9]\.[0-9] ms\)' || { echo "FAIL: the CPU time of a thread that has ended is not known"; exit 1; } ;;
esac
# (an OpenGL surface has no summary at its end, only every 10 s)
[ "${mode#gl}" != "$mode" ] || printf '%s\n' "$out" | grep -q "\] frames: 29 in [0-9.]* s (.*, window 0x[0-9a-f]*), $ms on average, 5 % $ms, 95 % $ms, 1 % worst $ms, longest $ms; changes: [0-9]*; hitches: $n\(, $ms: .*\)*\(; calls: .*\)*$" ||
    { echo "FAIL: no summary"; exit 1; }
if [ "${mode#gl}" = "$mode" ]; then
    c=$(printf '%s\n' "$out" | sed -n 's/.*\] frames: .*; changes: \([0-9]*\); .*/\1/p')
    [ "$c" -ge "${changes%-*}" ] && [ "$c" -le "${changes#*-}" ] || { echo "FAIL: $c changes"; exit 1; }
    [ "$mode" != uneven ] || [ "$c" -ge 20 ] || { echo "FAIL: only $c changes"; exit 1; }
fi
[ "$mode" != calls ] || printf '%s\n' "$out" | grep -q '\] frames: .*; calls: [56][0-9] VirtualAlloc, 5[0-9] VirtualFree, 40 VirtualProtect, 6 files opened, 9 failed opens, 3 threads started, 4 exceptions$' ||
    { echo "FAIL: the calls"; exit 1; }
echo "FRAME TRACE CHECKED"
