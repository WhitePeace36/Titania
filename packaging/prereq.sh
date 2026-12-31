# Build-tool check shared by packaging/{deps,corelibs,vkd3d}.sh (sourced): prereq_check SCRIPT NEED... exits 1 before
# anything is downloaded or built when one is missing, listing all of them with install commands for Arch, Fedora and
# Debian/Ubuntu. NEED: a command, widl (widl / widl-stable / x86_64-w64-mingw32-widl), m32 (gcc -m32 compiles and links)
# or static-libstdc++ (libstdc++.a for -m64 and -m32).
# PREREQ_COLLECT=FILE (packaging/deps.sh): append the needs to FILE and exit 0 instead, so deps.sh reports its own and
# its helpers' missing tools in one message.

# prereq_pkg NEED: "<Arch packages>|<Fedora packages>|<Debian packages>"
prereq_pkg() {
    case $1 in
        g++) echo 'gcc|gcc-c++|g++' ;;
        m32) echo 'lib32-glibc lib32-gcc-libs|glibc-devel.i686 libgcc.i686|gcc-multilib' ;;
        static-libstdc++) echo 'gcc lib32-gcc-libs|libstdc++-static libstdc++-static.i686|g++ g++-multilib' ;;
        ninja) echo 'ninja|ninja-build|ninja-build' ;;
        xz) echo 'xz|xz|xz-utils' ;;
        python3) echo 'python|python3|python3' ;;
        pkg-config) echo 'pkgconf|pkgconf-pkg-config|pkg-config' ;;
        glslangValidator) echo 'glslang|glslang|glslang-tools' ;;
        strip | readelf | nm) echo 'binutils|binutils|binutils' ;;
        widl) echo 'wine|mingw-w64-tools|mingw-w64-tools' ;;
        *-w64-mingw32-widl) echo 'mingw-w64-tools|mingw-w64-tools|mingw-w64-tools' ;;
        *-w64-mingw32-*) echo 'mingw-w64-gcc mingw-w64-binutils|mingw64-gcc mingw64-gcc-c++ mingw32-gcc mingw32-gcc-c++|mingw-w64' ;;
        *) echo "$1|$1|$1" ;;
    esac
}

# prereq_words WORD...: sorted, each once, space-separated
prereq_words() { printf '%s\n' "$@" | sort -u | tr '\n' ' ' | sed 's/ $//'; }

prereq_check() {
    pq_who=$1
    shift
    if [ -n "${PREREQ_COLLECT:-}" ]; then echo "$*" >>"$PREREQ_COLLECT"; exit 0; fi
    pq_miss= pq_arch= pq_fed= pq_deb=
    for pq_t in $(printf '%s\n' "$@" | sort -u); do
        case $pq_t in
            widl)
                if command -v widl >/dev/null 2>&1 ||
                   command -v widl-stable >/dev/null 2>&1 ||
                   command -v x86_64-w64-mingw32-widl >/dev/null 2>&1; then
                    continue
                fi ;;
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
        pq_arch="$pq_arch ${pq_p%%|*}"
        pq_rest=${pq_p#*|}
        pq_fed="$pq_fed ${pq_rest%%|*}"
        pq_deb="$pq_deb ${pq_rest#*|}"
    done
    [ -n "$pq_miss" ] || return 0
    {
        echo "$pq_who: missing build tools:$pq_miss"
        echo "  Arch:          sudo pacman -S --needed $(prereq_words $pq_arch)"
        echo "  Fedora:        sudo dnf install $(prereq_words $pq_fed)"
        echo "  Debian/Ubuntu: sudo apt install $(prereq_words $pq_deb)"
    } >&2
    exit 1
}
