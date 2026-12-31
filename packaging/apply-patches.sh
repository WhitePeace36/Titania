#!/bin/sh
# Strict, idempotent patch series applier for upstream Titania dependencies.
#
# Usage:
#   sh packaging/apply-patches.sh <patch-dir> <src-dir>          # apply series strictly (idempotent via stamp)
#   sh packaging/apply-patches.sh --check <patch-dir> <src-dir>  # dry-run verify against clean checkout
#   sh packaging/apply-patches.sh --hash <patch-dir>             # print deterministic sha256 of series + patches
set -eu

die() { echo "apply-patches.sh: $*" >&2; exit 1; }
usage() {
    echo "usage: sh packaging/apply-patches.sh [--check|--hash] <patch-dir> [<src-dir>]" >&2
    exit 1
}

mode=apply
case ${1-} in
    --check) mode=check; shift ;;
    --hash)  mode=hash; shift ;;
    -h|--help) usage ;;
esac

if [ "$mode" = hash ]; then
    [ $# -eq 1 ] || usage
    patch_dir=$1
    src_dir=
else
    [ $# -eq 2 ] || usage
    patch_dir=$1
    src_dir=$2
fi

series="$patch_dir/series"
if [ ! -f "$series" ]; then
    [ "$mode" = hash ] && echo "none"
    exit 0
fi

# Strip comments and surrounding whitespace, keeping only active patch entries.
active=$(sed 's/#.*//; s/^[[:space:]]*//; s/[[:space:]]*$//; /^$/d' "$series")
if [ -z "$active" ]; then
    [ "$mode" = hash ] && echo "none"
    exit 0
fi

# Resolve absolute patch dir so git -C "$src_dir" always finds the files.
patch_dir=$(CDPATH= cd -- "$patch_dir" && pwd -P)

# Validate every listed patch exists and build positional args in series order.
set --
OLDIFS=$IFS
IFS='
'
for p in $active; do
    [ -f "$patch_dir/$p" ] || die "missing patch listed in $series: $patch_dir/$p"
    set -- "$@" "$patch_dir/$p"
done
IFS=$OLDIFS

hash=$({
    printf '%s\n' "$active"
    for pf in "$@"; do
        printf 'patch:%s\n' "${pf##*/}"
        cat "$pf"
    done
} | sha256sum | cut -d' ' -f1)

if [ "$mode" = hash ]; then
    printf '%s\n' "$hash"
    exit 0
fi

[ -d "$src_dir" ] || die "source directory does not exist: $src_dir"
stamp_file="$src_dir/.titania-patches-applied"

if [ "$mode" = check ]; then
    if [ $# -eq 1 ]; then
        if ! git -C "$src_dir" apply --check --whitespace=nowarn "$1"; then
            rev=$(git -C "$src_dir" rev-parse HEAD 2>/dev/null || echo unknown)
            echo "apply-patches.sh: --check failed for $1 against $src_dir (HEAD=$rev)" >&2
            exit 1
        fi
        exit 0
    fi
    # Multi-patch dry-run: stage only the touched paths into an isolated temp git dir so dependent patches apply sequentially.
    chk=$(mktemp -d)
    trap 'rm -rf "$chk"' EXIT
    git -C "$chk" init -q
    OLDIFS=$IFS
    IFS='
'
    for f in $(sed -n 's|^--- a/||p; s|^+++ b/||p; s|^rename from ||p' "$@" | sed 's|\t.*||' | sort -u); do
        [ -e "$src_dir/$f" ] || continue
        case $f in */*) mkdir -p "$chk/${f%/*}" ;; esac
        cp -p "$src_dir/$f" "$chk/$f"
    done
    IFS=$OLDIFS
    for pf in "$@"; do
        if ! git -C "$chk" apply --whitespace=nowarn "$pf"; then
            rev=$(git -C "$src_dir" rev-parse HEAD 2>/dev/null || echo unknown)
            echo "apply-patches.sh: --check failed on $pf against $src_dir (HEAD=$rev)" >&2
            exit 1
        fi
    done
    exit 0
fi

# Idempotency check for repeated runs (e.g. makepkg -e).
if [ -f "$stamp_file" ]; then
    cur=$(cat "$stamp_file" 2>/dev/null || true)
    if [ "$cur" = "$hash" ]; then
        exit 0
    fi
    die "$src_dir already has different patches applied ($cur != $hash); reset to a clean checkout first"
fi

for pf in "$@"; do
    if ! git -C "$src_dir" apply --whitespace=nowarn "$pf"; then
        rev=$(git -C "$src_dir" rev-parse HEAD 2>/dev/null || echo unknown)
        {
            echo "apply-patches.sh: failed to apply patch: $pf"
            echo "  source dir:    $src_dir"
            echo "  upstream HEAD: $rev"
            echo "  rebase hint:"
            echo "    git -C \"$src_dir\" checkout -B titania-rebase \"$rev\""
            echo "    git -C \"$src_dir\" am --3way \"$pf\""
            echo "    git -C \"$src_dir\" format-patch --no-signature --no-stat --zero-commit -o \"$patch_dir\" \"$rev\"..HEAD"
        } >&2
        exit 1
    fi
done

printf '%s\n' "$hash" >"$stamp_file"
