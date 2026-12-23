#!/bin/sh
# frame_trace_check.sh MODE: runs test_frame_trace_1440.exe MODE and compares its count of hitches with the log.
# FRAME_TRACE_WANT=none: nothing may be logged. Run in the tests' directory.
mode=$1
if [ "$mode" = log ] || [ "$mode" = two ]; then   # the log's reader stops for 400 ms at the empty lines that fill it
    out=$({ { ../titania test_frame_trace_1440.exe $mode 2>&1 >&3; echo "exit code $?" >&3; } | { while IFS= read -r l && [ -n "$l" ]; do printf '%s\n' "$l"; done; sleep 0.4; cat; } | grep .; } 3>&1)
    case $out in *"exit code 0"*) rc=0 ;; *) rc=1 ;; esac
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
[ "$n" -ge "${own%-*}" ] && [ "$n" -le "${own#*-}" ] && { [ "$n" -ge 1 ] || [ "$mode" = uneven ]; } || { echo "FAIL: $n hitch lines"; exit 1; }
ms='[0-9]*\.[0-9] ms'
case $mode in
    d3d*) printf '%s\n' "$hitches" | sed -n "s/.*hitch: \([0-9]*\)\.[0-9] ms, .*(Direct3D, window 0x[0-9a-f]*): .*waited for the game's next frame [1-9][0-9]*\.[0-9] ms.*, the rest $ms; .*all threads: \([0-9]*\)\.[0-9] ms on the CPU, \([0-9]*\) page faults + [0-9]* from the disk\$/\1 \2 \3/p" |
        awk -v mode="$mode" '$1 >= 80 { ok += mode == "d3dbusy" ? $2 >= 95 && $3 < 8000 : mode == "d3dsleep" ? $2 < 60 && $3 < 8000 : $3 >= 16000 } END { exit !ok }' ||
        { echo "FAIL: no line for what the game's thread did"; exit 1; } ;;
    log) printf '%s\n' "$hitches" | grep -q ": .*log [1-9][0-9][0-9]\.[0-9] ms, " || { echo "FAIL: no line for the slow log"; exit 1; } ;;
    two) printf '%s\n' "$hitches" | grep -q "log [1-9][0-9][0-9]\.[0-9] ms" || { echo "FAIL: no line for the slow log"; exit 1; }
        printf '%s\n' "$hitches" | grep 'present [2-9][0-9][0-9]\.' && { echo "FAIL: the time of the log lines counts as present too"; exit 1; }
        echo "FRAME TRACE CHECKED"; exit 0 ;;   # (a summary for each swapchain)
    feed) threads=$(printf '%s\n' "$out" | grep '\]   in that frame: thread [0-9]* "[^"]*" waited [0-9]*\.[0-9] ms for a semaphore at test_frame_trace_1440.exe+0x[0-9a-f]*, woken by [0-9]* "FeederThread"')
        cpu='; on the CPU in the last [0-9.]* ms: .*'
        printf '%s\n' "$threads" | grep -q "\"FeederThread\" without a long wait$cpu\"FeederThread\" \([6-9][0-9]\|[1-9][0-9][0-9]\)\.[0-9] ms.*; all threads: $ms, usually $ms per frame" || { echo "FAIL: no line for the thread that computed"; exit 1; }
        printf '%s\n' "$threads" | grep -q "\"FeederThread\", which waited \(9[0-9]\|[1-9][0-9][0-9]\)\.[0-9] ms for time at test_frame_trace_1440.exe+0x[0-9a-f]*$cpu\"FeederThread\" [0-9]\.[0-9] ms, .*\"Cruncher\" " || { echo "FAIL: no line for the thread that slept"; exit 1; } ;;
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
        printf '%s\n' "$out" | grep '\]   in that frame: ' | tail -1 | grep -q "waited $ms for a semaphore at test_frame_trace_1440.exe+0x[0-9a-f]*, woken by [0-9]* \"IdleThread\" without a long wait; on the CPU in the last [0-9.]* ms: .*\"IdleThread\" \([6-9][0-9]\|[1-9][0-9][0-9]\)\.[0-9] ms" || { echo "FAIL: a wait before the frame is shown as its reason"; exit 1; } ;;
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
