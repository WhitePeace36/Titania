#!/bin/sh
# pc1_doc_linux.sh TITANIA EXE: unseen SIGKILL + MPY-1..5 native Linux mv/ln/rm/write/SIGSTOP zero-data-loss tests.
. "$(dirname "$0")/in_sandbox.sh"
set -e
d=$(mktemp -d)
ours() { grep -lazx "XDG_RUNTIME_DIR=$d/run" /proc/[0-9]*/environ 2>/dev/null | sed 's,/proc/\([0-9]*\)/.*,\1,'; }
kill_all() { for p in $(ours); do kill -9 "$p" 2>/dev/null || :; done; }
trap 'kill_all; rm -rf "$d"' EXIT
mkdir "$d/dir"; mkdir -m 700 "$d/run"
bad=0
fail() { echo "FAIL: $*" >&2; bad=1; }
wait_file() { i=0; while [ ! -e "$1" ]; do i=$((i+1)); [ $i -lt 400 ] || { fail "timeout waiting $1"; return 1; }; sleep 0.01; done; }
wait_ready() { i=0; while ! grep -q ready "$1" 2>/dev/null; do i=$((i+1)); [ $i -lt 400 ] || { fail "timeout waiting ready $1"; return 1; }; sleep 0.01; done; }

# 1. PC-1 unseen SIGKILL + safe guards (replaced, edited, symlinked parent, hard-linked before/after)
for f in gone new edited dir/linked twice after_ln; do echo data >"$d/$f"; done
ln "$d/twice" "$d/twice_user"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux hold "Z:$d/gone" "Z:$d/new" "Z:$d/edited" "Z:$d/dir/linked" "Z:$d/twice" "Z:$d/after_ln" >"$d/out1" &
pid=$!; wait_ready "$d/out1"
rm "$d/new"; echo mine >"$d/new"
mv "$d/dir" "$d/real"; ln -s real "$d/dir"
ln "$d/after_ln" "$d/after_user"
kill_all; wait "$pid" 2>/dev/null || :
echo mine >"$d/edited"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux none >/dev/null 2>&1 || :
[ ! -e "$d/gone" ] || fail "PC-1 unseen SIGKILL: gone stayed"
[ "$(cat "$d/new" 2>/dev/null)" = mine ] || fail "PC-1 unseen: replaced file deleted"
[ "$(cat "$d/edited" 2>/dev/null)" = mine ] || fail "PC-1 unseen: edited file deleted"
[ -e "$d/real/linked" ] || fail "PC-1 unseen: symlinked dir file deleted"
[ ! -e "$d/twice" ] && [ -e "$d/twice_user" ] || fail "PC-1 unseen: hard-link before open (twice/twice_user)"
[ -e "$d/after_ln" ] && [ -e "$d/after_user" ] || fail "PC-1 unseen: hard-link added after open deleted"

# 2. MPY-1 (all 4 variants): native mv / ln+rm / ln+DeleteFile / native edit before MoveFile
for f in m1a m1b m1c m1d; do echo data >"$d/$f"; done
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux hold "Z:$d/m1a" "Z:$d/m1b" "Z:$d/m1c" "Z:$d/m1d" >"$d/out2" &
pid=$!; wait_ready "$d/out2"
mv "$d/m1a" "$d/m1a_user"
ln "$d/m1b" "$d/m1b_user"; rm "$d/m1b"
ln "$d/m1c" "$d/m1c_user"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux del "Z:$d/m1c"
echo mine >"$d/m1d"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux move "Z:$d/m1a_user" "Z:$d/m1a_user2"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux rename_handle "Z:$d/m1b_user" "Z:$d/m1b_user2"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux move "Z:$d/m1c_user" "Z:$d/m1c_user2"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux move "Z:$d/m1d" "Z:$d/m1d_moved"
kill_all; wait "$pid" 2>/dev/null || :
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux none >/dev/null 2>&1 || :
[ -e "$d/m1a_user2" ] || fail "MPY-1a (mv + MoveFile): user2 deleted"
[ -e "$d/m1b_user2" ] || fail "MPY-1b (ln+rm + FileRenameInfo): user2 deleted"
[ -e "$d/m1c_user2" ] || fail "MPY-1c (ln+DeleteFile + MoveFile): user2 deleted"
[ "$(cat "$d/m1d_moved" 2>/dev/null)" = mine ] || fail "MPY-1d (edit + MoveFile + unseen kill): moved edited file deleted"

# 3. MPY-2: holder open, X with DOC killed, native Linux edits or moves, holder closes last
echo data >"$d/m2_edit"; echo data >"$d/m2_mv"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux plain_hold "Z:$d/m2_edit" "Z:$d/m2e.r" "Z:$d/m2e.g" & pe=$!
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux plain_hold "Z:$d/m2_mv" "Z:$d/m2m.r" "Z:$d/m2m.g" & pm=$!
wait_file "$d/m2e.r"; wait_file "$d/m2m.r"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux hold "Z:$d/m2_edit" "Z:$d/m2_mv" >"$d/out3" & px=$!
wait_ready "$d/out3"
kill -9 "$px"; wait "$px" 2>/dev/null || :
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux none >/dev/null 2>&1 || :  # settle while holders are open
echo mine >"$d/m2_edit"
mv "$d/m2_mv" "$d/m2_keep"
: >"$d/m2e.g"; : >"$d/m2m.g"
wait "$pe" 2>/dev/null || :; wait "$pm" 2>/dev/null || :
[ "$(cat "$d/m2_edit" 2>/dev/null)" = mine ] || fail "MPY-2a (holder + kill + edit + close): edited file deleted"
[ -e "$d/m2_keep" ] || fail "MPY-2b (holder + kill + mv + close): moved file deleted"

# 4. MPY-3: inherited handle, native mv / edit, parent closes in order, child killed
echo data >"$d/m3_mv"; echo data >"$d/m3_edit"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux mpy3 "Z:$d/m3_mv" "Z:$d/m3m.r1" "Z:$d/m3m.g1" "Z:$d/m3m.r2" & p3m=$!
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux mpy3 "Z:$d/m3_edit" "Z:$d/m3e.r1" "Z:$d/m3e.g1" "Z:$d/m3e.r2" & p3e=$!
wait_file "$d/m3m.r1"; wait_file "$d/m3e.r1"
mv "$d/m3_mv" "$d/m3_keep"
echo mine >"$d/m3_edit"
: >"$d/m3m.g1"; : >"$d/m3e.g1"
wait_file "$d/m3m.r2"; wait_file "$d/m3e.r2"
kill_all; wait "$p3m" "$p3e" 2>/dev/null || :
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux none >/dev/null 2>&1 || :
[ -e "$d/m3_keep" ] || fail "MPY-3a (inherited + mv + parent close + kill): keep deleted"
[ "$(cat "$d/m3_edit" 2>/dev/null)" = mine ] || fail "MPY-3b (inherited + edit + parent close + kill): edited file deleted"

# 5. MPY-4 (native ln): X opens a DOC, Y inherits, X closes, native ln a user, Z opens user, Y closes, Z closes
echo data >"$d/m4_a"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux mpy4 "Z:$d/m4_a" "Z:$d/m4_user" "Z:$d/m4.r1" "Z:$d/m4.g1" & p4=$!
wait_file "$d/m4.r1"
ln "$d/m4_a" "$d/m4_user"
: >"$d/m4.g1"
wait "$p4" || fail "MPY-4 native ln helper failed"
[ ! -e "$d/m4_a" ] && [ -e "$d/m4_user" ] || fail "MPY-4 native ln: a/user wrong state"

# 6. MPY-5: parent SIGSTOP'd, child SIGKILL'd, native Linux edits file, parent SIGCONT'd
echo data >"$d/m5_a"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux mpy5 "Z:$d/m5_a" >"$d/out5" & p5=$!
wait_ready "$d/out5"
c5=$(awk '/^ready /{print $2; exit}' "$d/out5")
[ -n "$c5" ] || fail "MPY-5: could not find child pid"
kill -STOP "$p5"
kill -9 "$c5"
# wait until child is zombie/gone
i=0; while [ $i -lt 200 ] && grep -qE '^State:.*[^Z]' "/proc/$c5/status" 2>/dev/null; do i=$((i+1)); sleep 0.01; done
echo mine >"$d/m5_a"
kill -CONT "$p5"
wait "$p5" 2>/dev/null || :
[ "$(cat "$d/m5_a" 2>/dev/null)" = mine ] || fail "MPY-5 (stopped parent + kill + edit + resume): edited file deleted!"

# 7. F1_NEW + BUG1 (#86): (a) P1 opens DOC, P2 inherits, P1 closes h; (b) P1 opens plain, P2 inherits, P1 calls Ex(9).
# In both cases Linux edits file, TerminateProcess(P1), unseen SIGKILL of P2 -> edited file MUST STAY
echo data >"$d/f1_a"; echo data >"$d/b1_a"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux f1_driver "Z:$d/f1_a" "Z:$d/f1.r1" "Z:$d/f1.g1" 0 & pf1=$!
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux f1_driver "Z:$d/b1_a" "Z:$d/b1.r1" "Z:$d/b1.g1" 1 & pb1=$!
wait_file "$d/f1.r1"; wait_file "$d/b1.r1"
echo mine >"$d/f1_a"; echo mine >"$d/b1_a"
: >"$d/f1.g1"; : >"$d/b1.g1"
wait "$pf1" "$pb1" 2>/dev/null || :
kill_all
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux none >/dev/null 2>&1 || :
[ "$(cat "$d/f1_a" 2>/dev/null)" = mine ] || fail "F1_NEW (P1 closed inherited DOC + edit + TerminateProcess(P1) + kill P2): edited file deleted!"
[ "$(cat "$d/b1_a" 2>/dev/null)" = mine ] || fail "BUG1 (inherited plain + Ex(9) + edit + TerminateProcess(P1) + kill P2): edited file deleted!"

# 8. F2 (native ln): 1-link plain open h2, native ln u t, DOC close on u -> u stays until h2 closes, then u goes and t stays
echo data >"$d/f2_u"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux plain_hold "Z:$d/f2_u" "Z:$d/f2.r" "Z:$d/f2.g" & pf2=$!
wait_file "$d/f2.r"
ln "$d/f2_u" "$d/f2_t"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux doc_close "Z:$d/f2_u"
[ -e "$d/f2_u" ] || fail "F2 native ln: u unlinked prematurely under open plain handle!"
: >"$d/f2.g"
wait "$pf2" 2>/dev/null || :
[ ! -e "$d/f2_u" ] && [ -e "$d/f2_t" ] || fail "F2 native ln after plain close: u/t wrong state"

# 9. F5: last plain close after unseen DOC SIGKILL (no settle in between): unmodified goes, edited stays (MPY-2)
echo data >"$d/f5_gone"; echo data >"$d/f5_edit"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux plain_hold "Z:$d/f5_gone" "Z:$d/f5g.r" "Z:$d/f5g.g" & p5g=$!
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux plain_hold "Z:$d/f5_edit" "Z:$d/f5e.r" "Z:$d/f5e.g" & p5e=$!
wait_file "$d/f5g.r"; wait_file "$d/f5e.r"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux hold "Z:$d/f5_gone" "Z:$d/f5_edit" >"$d/out9" & p5d=$!
wait_ready "$d/out9"
kill -9 "$p5d"; wait "$p5d" 2>/dev/null || :
echo mine >"$d/f5_edit"
: >"$d/f5g.g"; : >"$d/f5e.g"
wait "$p5g" 2>/dev/null || :; wait "$p5e" 2>/dev/null || :
[ ! -e "$d/f5_gone" ] || fail "F5a (unseen DOC SIGKILL + last plain close): unmodified file stayed!"
[ "$(cat "$d/f5_edit" 2>/dev/null)" = mine ] || fail "F5b (unseen DOC SIGKILL + edit + last plain close): edited file deleted!"

# 10. #102.4: killed B_PLAIN1 holder with LNK_PRELINK tombstone cleaned up by settle(false) (keep peer alive so clear_old_files doesn't run)
echo data >"$d/p102_u"; echo keep >"$d/p102_peer"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux plain_hold "Z:$d/p102_peer" "Z:$d/p102p.r" "Z:$d/p102p.g" & pkp=$!
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux plain_hold "Z:$d/p102_u" "Z:$d/p102.r" "Z:$d/p102.g" & pp=$!
wait_file "$d/p102p.r"; wait_file "$d/p102.r"
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux link_del "Z:$d/p102_u" "Z:$d/p102_t"
[ -n "$(ls -A "$d/run/titania-share/lnk" 2>/dev/null)" ] || fail "#102.4: expected LNK_PRELINK tombstone before kill!"
kill -9 "$pp"; wait "$pp" 2>/dev/null || :
env XDG_RUNTIME_DIR="$d/run" "$1" "$2" linux none >/dev/null 2>&1 || :
[ -z "$(ls -A "$d/run/titania-share/lnk" 2>/dev/null)" ] || fail "#102.4: stale LNK_PRELINK tombstone leaked after SIGKILL + settle(false)!"
: >"$d/p102p.g"; wait "$pkp" 2>/dev/null || :

[ $bad = 0 ] && echo "PC1 DOC linux OK"
exit $bad
