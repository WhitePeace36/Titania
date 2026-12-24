#!/bin/sh
# Builds tests/cxxeh64.cpp (+ cxxeh64_eha.cpp, /EHa, and its DLL) as MSVC-ABI x64 code in three EH formats (fh3: clang's FuncInfo;
# fh4/fh4sep: rewritten to FuncInfo4 by tests/fh4conv.py) against two runtimes: OUT/b-<fmt>/ imports the
# frame handlers from msvcrt.dll (Titania's builtin src/cxx_eh64.cpp), OUT/n-<fmt>/ from Microsoft's
# vcruntime140.dll/vcruntime140_1.dll (tests/vcredist_native.sh).
# usage: cxxeh64_build.sh OUT CLANG DLLTOOL [i386]
set -e
OUT=$1 CLANG=$2 DLLTOOL=$3 ARCH=${4:-x86_64}
T=$(dirname "$0")
CRT="printf puts free malloc strstr set_terminate memcpy memset longjmp"
if [ "$ARCH" = i386 ]; then      # x86: FH3 only, the builtin in src/msvcrt_eh32.cpp
    CC="$CLANG --target=i686-pc-windows-msvc -fms-extensions -fexceptions -fcxx-exceptions -fno-stack-protector -O1 -Wno-implicit-exception-spec-mismatch"
    EH="_CxxThrowException@8 __CxxFrameHandler3 __std_type_info_compare __processing_throw __std_terminate __CxxLongjmpUnwind@4"
    CRT="$CRT _except_handler3 _setjmp3" FH4= FMTS=fh3 LF=/safeseh:no DK=-k K=/usr/i686-w64-mingw32/lib/libkernel32.a
else
    CC="$CLANG --target=x86_64-pc-windows-msvc -fms-extensions -fexceptions -fcxx-exceptions -fno-stack-protector -O1 -Wno-implicit-exception-spec-mismatch"
    EH="_CxxThrowException __CxxFrameHandler3 __C_specific_handler __std_type_info_compare __current_exception __current_exception_context __processing_throw __std_terminate"
    CRT="$CRT _setjmp" FH4=__CxxFrameHandler4 FMTS="fh3 fh4 fh4sep" LF= DK= K=/usr/x86_64-w64-mingw32/lib/libkernel32.a
fi
mkdir -p "$OUT"
def() { printf 'LIBRARY %s\nEXPORTS\n' "$1"; shift; for n in "$@"; do echo "$n"; done; }
# shellcheck disable=SC2086
{
def msvcrt.dll $CRT $EH $FH4 > "$OUT/b.def"
def msvcrt.dll $CRT > "$OUT/n-msvcrt.def"
def vcruntime140.dll $EH > "$OUT/n-vcruntime140.def"
def vcruntime140_1.dll $FH4 > "$OUT/n-vcruntime140_1.def"
}
for d in b n-msvcrt n-vcruntime140 n-vcruntime140_1; do $DLLTOOL $DK -d "$OUT/$d.def" -l "$OUT/lib$d.a"; done
for src in cxxeh64 cxxeh64_dll; do $CC -S -o "$OUT/$src.s" "$T/$src.cpp"; done
$CC -fasync-exceptions -S -o "$OUT/cxxeh64_eha.s" "$T/cxxeh64_eha.cpp"
for fmt in $FMTS; do
    for src in cxxeh64 cxxeh64_dll cxxeh64_eha; do
        python3 -I "$T/fh4conv.py" "$OUT/$src.s" "$OUT/$src-$fmt.s" $fmt $CC
        $CC -c -o "$OUT/$src-$fmt.o" "$OUT/$src-$fmt.s"
    done
    for rt in b n; do
        D=$OUT/$rt-$fmt; mkdir -p "$D"
        if [ $rt = b ]; then L="$OUT/libb.a"; else L="$OUT/libn-vcruntime140.a $OUT/libn-vcruntime140_1.a $OUT/libn-msvcrt.a"; fi
        # shellcheck disable=SC2086
        lld-link /nologo $LF /dll /out:"$D/cxxeh64_dll.dll" /implib:"$D/cxxeh64_dll.lib" /entry:DllMainCRTStartup /nodefaultlib "$OUT/cxxeh64_dll-$fmt.o" $L $K
        # shellcheck disable=SC2086
        lld-link /nologo $LF /out:"$D/cxxeh64.exe" /entry:mainCRTStartup /subsystem:console /nodefaultlib "$OUT/cxxeh64-$fmt.o" "$OUT/cxxeh64_eha-$fmt.o" "$D/cxxeh64_dll.lib" $L $K
    done
done
