#!/bin/sh
# test_processes_2_1440: what only Linux sees. In the tests directory: sh processes_2.sh TITANIA search|quiet
# search (PCR-5): a program name that is nowhere is looked for once in each folder
# quiet (FAT-8): a program that starts again because the kernel put something where the system DLLs belong says nothing about it
. "$(dirname "$0")/in_sandbox.sh"
case $2 in
search)
    command -v strace >/dev/null && strace -qq -o /dev/null true 2>/dev/null || { echo "SKIP: no strace"; exit 0; }
    t=$(mktemp -d) || exit 1; trap 'rm -rf "$t"' EXIT
    strace -ff --seccomp-bpf -qq -e trace=stat,lstat,statx,newfstatat -e signal=none -o "$t/s" "$1" test_processes_2_1440.exe search 2>&1 | grep -q "PROCESSES 2 search OK" || { echo "FAIL: it did not run"; exit 1; }
    # the program's own folder is searched first and is not in PATH: a lookup there is two system calls (find the name, is it a file)
    n=$(cat "$t"/s.* | grep -c "\"$PWD/nosuchprog1440.exe\"")
    [ "$n" -gt 0 ] && [ "$n" -le 2 ] && echo "PROCESSES 2 search COUNTED" || echo "FAIL: $n system calls for the name in the program's folder, one search makes 2" ;;
quiet)
    out=$(TITANIA_VM_TEST=coretaken "$1" test_processes_2_1440.exe nothing 2>&1); rc=$?
    said=$(TITANIA_VM_TEST=coretaken TITANIA_DEBUG=1 "$1" test_processes_2_1440.exe nothing 2>&1 | grep -c "starting again")
    [ $rc = 42 ] && [ -z "$out" ] && [ "$said" = 1 ] && echo "PROCESSES 2 quiet OK" || echo "FAIL: exit code $rc, it said '$out'; with TITANIA_DEBUG=1 $said lines" ;;
esac
