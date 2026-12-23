#!/bin/bash
# The clipboard between Titania and a native Wayland program (tests/wlpeer) on the compositor in
# $WAYLAND_DISPLAY (a private headless Weston with --fake-seat: run_tests.sh). Run from the test
# directory: clipnative.sh TITANIA. Prints CLIPNATIVE OK.
#  - Titania -> native: text (LF, UTF-8), PNG and BMP, text/uri-list, gnome-copied-files and
#    kde-cutselection for a cut, text/html without the Windows header, text/rtf, a delayed format
#  - the focus rule: a clipboard set in the background reaches others when Titania gets the focus (at once
#    through our earlier selection while it is still the selection), and stays
#    Titania's own (the stale selection sent with the focus is not someone else's copy); a newer copy in
#    another program meanwhile wins (also after two sets with one serial); an EmptyClipboard in the background does not wipe another's selection
#  - native -> Titania: the old owner gets WM_DESTROYCLIPBOARD even without the focus; text (CRLF),
#    HTML Format with its header, RTF, CF_HDROP and the cut, CF_DIB from PNG
#  - native -> Titania, hostile: a source that never ends (GetClipboardData fails in time), a tiny PNG that
#    claims a huge image, text/uri-list with remote hosts and broken escapes
#  - the bridge: a process without a Wayland seat sees native text through /dev/shm; the native program keeps
#    the selection; a selection without text withdraws the mirror
#  - WM_RENDERALLFORMATS: delayed data rendered when the owner window goes stays readable
. "$(dirname "$0")/in_sandbox.sh"
TT=${1:-../titania}
D=$(mktemp -d)
fails=0
fail() { echo "FAIL: $*"; fails=$((fails+1)); }
mkfifo "$D/tin" "$D/tout" "$D/pin" "$D/pout"
./wlpeer <"$D/pin" >"$D/pout" 2>"$D/peer.err" & PP=$!
env TITANIA_STRICT=1 $TT clipboard.exe native <"$D/tin" >"$D/tout" 2>"$D/tt.err" & TP=$!
exec 3>"$D/pin" 4<"$D/pout" 5>"$D/tin" 6<"$D/tout"
cleanup() { kill $PP $TP 2>/dev/null; wait $PP $TP 2>/dev/null; rm -rf -- "$D"; }
trap cleanup EXIT
# peer: one command, one reply line
P() { echo "$1" >&3; R=; read -t 15 -r R <&4 || R=TIMEOUT; }
# Titania: one command, lines up to "DONE cmd n"; FAIL lines count
T() {
    echo "$1" >&5; local l
    while read -t 30 -r l <&6; do
        l=${l%$'\r'}
        case "$l" in FAIL*) echo "titania $1: $l"; fails=$((fails+1));; DONE*) return 0;; esac
    done
    fail "titania $1: no answer"; return 1
}
read -t 15 -r R <&4; [ "$R" = READY ] || { echo "FAIL: wlpeer: $R $(cat "$D/peer.err")"; exit 1; }
read -t 30 -r R <&6; R=${R%$'\r'}; [ "$R" = READY ] || { echo "FAIL: titania: $R"; exit 1; }
winpath() { printf 'Z:%s' "$1" | tr / '\\'; }
has() { case "|$MIMES|" in *"|$1|"*) ;; *) fail "offer lacks $1 ($MIMES)";; esac; }
same() { cmp -s "$1" "$2" || fail "$3: got '$(head -c 200 "$1" | od -c | head -3)'"; }

# ---- Titania -> native ----
printf x >"$D/titania clip file.txt"
T focus
T "set $(winpath "$D/titania clip file.txt")"
P map; [ "$R" = FOCUS ] || fail "peer map: $R"
P mimes; MIMES=${R#MIMES }
for m in 'text/plain;charset=utf-8' UTF8_STRING text/plain image/png image/bmp text/uri-list x-special/gnome-copied-files \
         application/x-kde-cutselection text/html text/rtf 'application/x-titania-cf;name=Titania Late'; do has "$m"; done
P "get text/plain;charset=utf-8 $D/text"; printf 'line1\nline2 \xc3\xbc' >"$D/want"; same "$D/text" "$D/want" "text (UTF-8, LF)"
P "get UTF8_STRING $D/text2"; same "$D/text2" "$D/want" UTF8_STRING
P "get image/png $D/png"; [ "$(head -c 4 "$D/png" | od -An -tx1 | tr -d ' ')" = 89504e47 ] || fail "image/png is no PNG"
P "get image/bmp $D/bmp"; [ "$(head -c 2 "$D/bmp")" = BM ] || fail "image/bmp is no BMP"
uri="file://$(printf '%s' "$D/titania clip file.txt" | sed 's/ /%20/g')"
P "get text/uri-list $D/uris"; printf '%s\r\n' "$uri" >"$D/want"; same "$D/uris" "$D/want" text/uri-list
P "get x-special/gnome-copied-files $D/gnome"; printf 'cut\n%s' "$uri" >"$D/want"; same "$D/gnome" "$D/want" gnome-copied-files
P "get application/x-kde-cutselection $D/kde"; printf 1 >"$D/want"; same "$D/kde" "$D/want" kde-cutselection
P "get text/html $D/html"; printf '<html><body>\r\n<!--StartFragment--><b>bold</b><!--EndFragment-->\r\n</body></html>' >"$D/want"; same "$D/html" "$D/want" "text/html (no header)"
P "get text/rtf $D/rtf"; printf '{\\rtf1 hi}' >"$D/want"; same "$D/rtf" "$D/want" text/rtf
P "get application/x-titania-cf;name=Titania Late $D/late"; printf 'rendered late' | iconv -f utf-8 -t utf-16le >"$D/want"
head -c 26 "$D/late" >"$D/late26"; same "$D/late26" "$D/want" "delayed format (WM_RENDERFORMAT)"

# ---- the focus rule: set without the focus, seen by others once Titania has it ----
T bg
P "get text/plain;charset=utf-8 $D/bgtext"; [ "$(cat "$D/bgtext" 2>/dev/null)" = background ] || fail "our earlier selection does not serve the data set without the focus: '$(cat "$D/bgtext")'"
T focus
T owned
P unmap; P map; [ "$R" = FOCUS ] || fail "peer remap: $R"
P "get text/plain;charset=utf-8 $D/bgtext"; [ "$(cat "$D/bgtext")" = background ] || fail "queued clipboard not set at the focus: '$(cat "$D/bgtext")'"

# ---- native -> Titania ----
printf x >"$D/native file.txt"
nuri="file://$(printf '%s' "$D/native file.txt" | sed 's/ /%20/g')"
printf 'n1\nn2 \xc3\xa9' >"$D/n.txt"; printf '<i>it</i>' >"$D/n.html"; printf '{\\rtf1 native}' >"$D/n.rtf"
printf '%s\r\n' "$nuri" >"$D/n.uri"; printf 'cut\n%s' "$nuri" >"$D/n.gnome"
P "set text/plain;charset=utf-8=$D/n.txt text/html=$D/n.html text/rtf=$D/n.rtf text/uri-list=$D/n.uri x-special/gnome-copied-files=$D/n.gnome image/png=$D/png"
T lost
T focus
# ---- the bridge: before Titania reads the clipboard itself, a process without a Wayland seat (/dev/shm only, as a
# CEF/CoherentUI host) sees the text Titania proactively mirrored from the native selection, which stays the native
# program's; a selection without text withdraws it ----
printf 'n1\r\nn2 \xc3\xa9' >"$D/bridge.want"
H() { env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server $TT wave_1053_clip_shm_bridge.exe expect "$1" 2>&1 | grep -q 'EXPECT OK' || fail "window-less process: $2"; }
H "$(winpath "$D/bridge.want")" "no mirrored native text"
P cancelled; [ "$R" = "CANCELLED no" ] || fail "the bridge took the native program's selection: $R"
T "read $(winpath "$D/native file.txt")"
P unmap; P map; P "set image/png=$D/png"
T focus
H none "the mirrored text outlived a native selection without text"

# ---- the selection the compositor sends again with every focus is no new copy: a later copy of a window-less process
# (/dev/shm only, as BDO's CoherentUI_Host) stays, here and in /dev/shm; a new native copy with the same types wins ----
P unmap; P map
printf 'resent 1116' >"$D/r1.txt"; P "set text/plain;charset=utf-8=$D/r1.txt"
T focus
T "text resent 1116"
env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server $TT wave_1053_clip_shm_bridge.exe copy2 || fail "window-less copy"
T "text child 1053 $(printf '\xc3\xa9')"
P unmap; P map
T focus
T "text child 1053 $(printf '\xc3\xa9')"
printf 'child 1053 \xc3\xa9' >"$D/child.want"
H "$(winpath "$D/child.want")" "the resent native selection was mirrored over a newer window-less copy"
P unmap; P map
printf 'resent 1116 new' >"$D/r2.txt"; P "set text/plain;charset=utf-8=$D/r2.txt"
T focus
T "text resent 1116 new"

# ---- last writer wins: a queued set loses to a newer copy; a queued empty does not wipe another's ----
P unmap; P map
T bg
printf newer >"$D/newer.txt"; P "set text/plain;charset=utf-8=$D/newer.txt"
T focus
T "newer newer"
P unmap; P map; P "get text/plain;charset=utf-8 $D/got"; [ "$(cat "$D/got")" = newer ] || fail "the queued set beat a newer copy: '$(cat "$D/got")'"
T bgempty
T focus
P unmap; P map; P "get text/plain;charset=utf-8 $D/got2"; [ "$(cat "$D/got2" 2>/dev/null)" = newer ] || fail "a queued EmptyClipboard wiped another program's selection: $R"

# ---- two sets with no input between (one serial: Weston and Mutter keep the first): a copy elsewhere still takes it ----
T focus
T "set $(winpath "$D/titania clip file.txt")"
T "set $(winpath "$D/titania clip file.txt")"
P unmap; P map
printf newest >"$D/newest.txt"; P "set text/plain;charset=utf-8=$D/newest.txt"
T focus
T "newer newest"
P unmap; P map

# ---- hostile sources ----
P "set text/plain;charset=utf-8=@drip"
T focus
T drip
P unmap; P map
python3 -I -c 'import struct, sys, zlib
def chunk(t, d): return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
sys.stdout.buffer.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 8192, 8192, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(b"\0" * 64)) + chunk(b"IEND", b""))' >"$D/bomb.png"
P "set image/png=$D/bomb.png"
T focus
T bomb
P unmap; P map
nfile="$D/native file.txt"
printf 'file://elsewhere.invalid%s\r\nfile://%s/a%%00b\r\nfile://%s/bad%%zz\r\nfile://localhost%s\r\n' "${nuri#file://}" "$D" "$D" "${nuri#file://}" >"$D/hostile.uri"
P "set text/uri-list=$D/hostile.uri"
T focus
T "uris $(winpath "$nfile")"

# ---- WM_RENDERALLFORMATS: the owner window goes, its delayed text stays ----
T delayed
P unmap; P map; P "get text/plain;charset=utf-8 $D/all"; [ "$(cat "$D/all")" = "all rendered" ] || fail "WM_RENDERALLFORMATS data: '$(cat "$D/all")'"

T quit
P quit
[ $fails = 0 ] && echo "CLIPNATIVE OK"
exit $fails
