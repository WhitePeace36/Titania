# Build-tool check shared by packaging/{deps,corelibs,vkd3d}.sh (sourced): prereq_check SCRIPT NEED... exits 1 before
# anything is downloaded or built when one is missing, listing all of them with install commands for Arch and
# Debian/Ubuntu. NEED: a command, m32 (gcc -m32 compiles and links) or static-libstdc++ (libstdc++.a for -m64 and -m32).
# PREREQ_COLLECT=FILE (packaging/deps.sh): append the needs to FILE and exit 0 instead, so deps.sh reports its own and
# its helpers' missing tools in one message.

# prereq_pkg NEED: "<Arch packages>|<Debian packages>"
prereq_pkg() {
    case $1 in
        g++) echo 'gcc|g++' ;;
        m32) echo 'lib32-glibc lib32-gcc-libs|gcc-multilib' ;;
        static-libstdc++) echo 'gcc lib32-gcc-libs|g++ g++-multilib' ;;
        ninja) echo 'ninja|ninja-build' ;;
        xz) echo 'xz|xz-utils' ;;
        python3) echo 'python|python3' ;;
        pkg-config) echo 'pkgconf|pkg-config' ;;
        glslangValidator) echo 'glslang|glslang-tools' ;;
        strip | readelf | nm) echo 'binutils|binutils' ;;
        *-w64-mingw32-*) echo 'mingw-w64-gcc mingw-w64-binutils|mingw-w64' ;;
        *) echo "$1|$1" ;;
    esac
}

# prereq_words WORD...: sorted, each once, space-separated
prereq_words() { printf '%s\n' "$@" | sort -u | tr '\n' ' ' | sed 's/ $//'; }

prereq_check() {
    pq_who=$1
    shift
    if [ -n "${PREREQ_COLLECT:-}" ]; then echo "$*" >>"$PREREQ_COLLECT"; exit 0; fi
    pq_miss= pq_arch= pq_deb=
    for pq_t in $(printf '%s\n' "$@" | sort -u); do
        case $pq_t in
            m32)
                pq_f=$(mktemp)
                pq_ok=0
                printf 'int main(void) { return 0; }\n' | gcc -m32 -x c -o "$pq_f" - >/dev/null 2>&1 && pq_ok=1
                rm -f "$pq_f"
                [ $pq_ok = 0 ] || continue ;;
            static-libstdc++)
                pq_f=$(mktemp)
                pq_ok=0
                printf 'int main(){}\n' | g++ -x c++ - -static-libstdc++ -o "$pq_f" >/dev/null 2>&1 &&
                    printf 'int main(){}\n' | g++ -m32 -x c++ - -static-libstdc++ -o "$pq_f" >/dev/null 2>&1 &&
                    pq_ok=1
                rm -f "$pq_f"
                [ $pq_ok = 0 ] || continue ;;
            *) ! command -v "$pq_t" >/dev/null 2>&1 || continue ;;
        esac
        pq_miss="$pq_miss $pq_t"
        pq_p=$(prereq_pkg "$pq_t")
        pq_arch="$pq_arch ${pq_p%|*}" pq_deb="$pq_deb ${pq_p#*|}"
    done
    [ -n "$pq_miss" ] || return 0
    {
        echo "$pq_who: missing build tools:$pq_miss"
        echo "  Arch:          sudo pacman -S --needed $(prereq_words $pq_arch)"
        echo "  Debian/Ubuntu: sudo apt install $(prereq_words $pq_deb)"
    } >&2
    exit 1
}
