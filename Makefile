# Titania - Wayland-native Windows compatibility runtime (x86-64 Linux)
# Use every CPU core unless the caller chose: an explicit -jN / -j / -l (also inherited by
# sub-makes through the jobserver) wins. JOBS=N overrides the core count.
JOBS    ?= $(shell nproc 2>/dev/null || echo 1)
# make check -jN: N tests at a time (tests/run_tests.sh TITANIA_TEST_JOBS; bare -j: JOBS); TEST_JOBS=N wins; else serial.
# (read before the default -j$(JOBS) below is added: a plain `make check` stays serial)
_TT_J   := $(firstword $(filter -j%,$(MAKEFLAGS)))
TEST_JOBS ?= $(or $(TITANIA_TEST_JOBS),$(if $(_TT_J),$(or $(patsubst -j%,%,$(_TT_J)),$(JOBS)),1))
ifeq ($(filter -j% -l% --jobserver%,$(MAKEFLAGS)),)
MAKEFLAGS += -j$(JOBS)
endif
# QUIET=1 (make check QUIET=1): no command echo (only warnings and errors), and the test runner prints only
# failures (with their log tails), skips and the counts (tests/run_tests.sh, TITANIA_TEST_QUIET)
# (only from the command line: a QUIET variable in the environment does not change make check's output)
TT_QUIET := $(if $(filter command line,$(origin QUIET)),$(filter-out 0,$(QUIET)))
ifneq ($(TT_QUIET),)
MAKEFLAGS += -s
endif
CC      ?= gcc
CXX     ?= g++
# Precedence (highest -> lowest): command line > non-empty env > build.conf.local > build.conf > defaults.
# Only export vars set via command line or non-empty env so `make arch PKG_FLAGS=--portable` is never polluted by build.conf.local.
_TT_BC_VARS := OPT_LEVEL LTO MARCH_X64 MARCH_I386
$(foreach v,$(_TT_BC_VARS),$(eval _TT_BC_ORIG_$(v) := $(origin $(v)))$(eval _TT_BC_ENV_$(v) := $(if $(filter environment%,$(origin $(v))),$($(v)))))
-include build.conf
ifeq ($(TT_BUILD_CONF_PORTABLE),)
-include build.conf.local
endif
$(foreach v,$(_TT_BC_VARS),$(if $(_TT_BC_ENV_$(v)),$(eval $(v) := $(_TT_BC_ENV_$(v)))))
$(foreach v,$(_TT_BC_VARS),$(if $(or $(filter command line,$(_TT_BC_ORIG_$(v))),$(_TT_BC_ENV_$(v))),$(eval export $(v))))
OPT_LEVEL  ?= -O3
LTO        ?= none
MARCH_X64  ?= x86-64
MARCH_I386 ?= i686
ifneq ($(words $(OPT_LEVEL)),1)
$(error OPT_LEVEL=$(OPT_LEVEL): expected a single token (-O0, -O1, -O2, -O3, -Os, or -Oz))
endif
ifeq ($(filter -O0 -O1 -O2 -O3 -Os -Oz,$(OPT_LEVEL)),)
$(error OPT_LEVEL=$(OPT_LEVEL): expected -O0, -O1, -O2, -O3, -Os, or -Oz)
endif
ifneq ($(words $(LTO)),1)
$(error LTO=$(LTO): expected a single token (none, auto, thin, or full))
endif
ifeq ($(filter none auto thin full,$(LTO)),)
$(error LTO=$(LTO): expected none, auto, thin, or full)
endif
_TT_MARCH_BAD := $(shell for kv in 'MARCH_X64=$(subst ','\'',$(MARCH_X64))' 'MARCH_I386=$(subst ','\'',$(MARCH_I386))'; do printf '%s\n' "$${kv#*=}" | LC_ALL=C grep -qxE '[A-Za-z0-9._][A-Za-z0-9._-]*' || printf '%s ' "$${kv%%=*}"; done)
ifneq ($(strip $(_TT_MARCH_BAD)),)
$(error Invalid $(_TT_MARCH_BAD): must match [A-Za-z0-9._-]+ and not start with '-')
endif
IS_CLANG := $(findstring clang,$(shell $(CC) --version 2>/dev/null | head -n1))
# ARCH=i386 builds the 32-bit runtime (build32/titania) for 32-bit PE programs; the 64-bit
# titania starts it for them. Headers are shared, libraries come from /usr/lib32.
ARCH    ?= x86_64
ifeq ($(ARCH),i386)
BUILD   := build32
ARCHFLAGS := -m32 -march=$(MARCH_I386) -msse2 -mfpmath=sse $(if $(IS_CLANG),-mstack-alignment=4,-mincoming-stack-boundary=2) -D_FILE_OFFSET_BITS=64
PKGLIBS32_DIR := $(firstword $(wildcard /usr/lib32/pkgconfig /usr/lib/i386-linux-gnu/pkgconfig $(if $(wildcard /usr/lib64/pkgconfig),$(filter-out $(realpath /usr/lib64/pkgconfig),$(realpath /usr/lib/pkgconfig)))))
PKGLIBS := PKG_CONFIG_PATH= PKG_CONFIG_LIBDIR=$(if $(PKGLIBS32_DIR),$(PKGLIBS32_DIR):)/usr/share/pkgconfig pkg-config
else
BUILD   := build
# -mincoming-stack-boundary=3: Windows inline hooks / packers (AION 2) can call Win32 APIs with RSP 0 mod 16
# (8-byte aligned); Windows DLLs don't spill xmm6..15 in integer APIs, while GCC's ms_abi->sysv_abi prologues do.
# -maccumulate-outgoing-args: works around GCC 16.2.1 LRA -mincoming-stack-boundary=3 + -fdefer-pop SysV->ms_abi negative (%rsp) spill bug
ARCHFLAGS := -march=$(MARCH_X64) -mcx16 $(if $(IS_CLANG),-mstack-alignment=8,-mincoming-stack-boundary=3 -maccumulate-outgoing-args)
PKGLIBS := pkg-config
endif
# SAN=ubsan / SAN=asan / SAN=tsan (make ubsan, make asan, make tsan, tests/san/run_san.sh): the runtime built with GCC's
# UndefinedBehavior-, Address-, or ThreadSanitizer into $(BUILD)-$(SAN) (build-ubsan, build32-asan, build-tsan, ...); docs/arch/sanitizers.md
# only make ubsan/asan/tsan or SAN=... on the command line set it: an exported SAN is ignored
ifneq ($(origin SAN),command line)
SAN     :=
endif
ifneq ($(SAN),)
BUILD   := $(BUILD)-$(SAN)
endif
# both architectures' build directories (for the one link between them, below)
BUILD_64 := build$(if $(SAN),-$(SAN))
BUILD_32 := build32$(if $(SAN),-$(SAN))
ifeq ($(SAN),ubsan)
# alignment: x86 needs none and the runtime reads packed structures in place; vptr needs RTTI; nonnull-attribute:
# memcpy(d, NULL, 0) (an empty buffer: programs pass it, Windows allows it)
SANFLAGS := -fsanitize=undefined -fno-sanitize=alignment,vptr,nonnull-attribute -fno-omit-frame-pointer
else ifeq ($(SAN),asan)
# GCC 16 ASan + -fstack-protector-strong (distro default) + ms_abi emits a mismatched %rsp canary offset
SANFLAGS := -fsanitize=address -fno-omit-frame-pointer -fno-stack-protector
else ifeq ($(SAN),tsan)
ifneq ($(ARCH),x86_64)
$(error SAN=tsan: x86_64 only)
endif
SANFLAGS := -fsanitize=thread -fno-omit-frame-pointer
else ifneq ($(SAN),)
$(error SAN=$(SAN): ubsan, asan, or tsan)
endif
ifeq ($(SAN),asan)
# exception dispatch leaves frames by jumps on stacks ASan does not know (its no-return hook fails a CHECK)
$(BUILD)/seh.o: CXXFLAGS += -fno-sanitize=address
endif
LTO_EFF := $(if $(SAN),none,$(LTO))
ifeq ($(LTO_EFF),none)
LTO_CFLAGS  :=
LTO_LDFLAGS :=
else ifeq ($(IS_CLANG),)
  ifeq ($(LTO_EFF),thin)
  $(error LTO=thin requires clang/clang++ (use LTO=auto or LTO=full with gcc))
  endif
  LTO_CFLAGS  := -flto=auto
  LTO_LDFLAGS := -flto=auto
else
  HAS_LLD     := $(shell command -v ld.lld >/dev/null 2>&1 && echo -fuse-ld=lld)
  LTO_CFLAGS  := -flto=$(if $(filter full,$(LTO_EFF)),full,thin)
  LTO_LDFLAGS := $(LTO_CFLAGS) $(HAS_LLD)
endif
# LTO-unsafe TUs: SEH/suspend signal-frame unwinding, file-scope asm trampolines/tables & local-symbol asm coupling
LTO_NO_TUS := seh seh32 seh_host_unwind hostlibs msvcrt_math32 msvcrt_eh32 msvcrt40_20 process_suspend \
              builtin_programs combase_proxy_ext crt_legacy crt_o cxx_eh64 cxx_throw fiber instrcb \
              loader_api mscoree mshtml_activex ndr_call oleaut32_typelib orpc process rpcproxy syscall vcruntime
$(addprefix $(BUILD)/,$(addsuffix .o,$(LTO_NO_TUS))): CXXFLAGS += -fno-lto
WLPROTO := $(shell pkg-config --variable=pkgdatadir wayland-protocols)
WLSCAN  := $(shell pkg-config --variable=wayland_scanner wayland-scanner 2>/dev/null || echo wayland-scanner)

# DEPS: where make deps puts (and make install takes) everything Titania ships (packaging/deps.sh);
# packaging/arch/PKGBUILD overrides it
DEPS    ?= deps
# Titania's own static OpenSSL and libxkbcommon and its ICU + libxml2 (packaging/corelibs.sh, make deps: the first step
# of make all) when deps/ has them for this ARCH, else the host's (a quick `make` without make deps): their headers
# (-isystem: not Titania's warnings), OpenSSL and libxkbcommon linked in with their symbols kept private (never bound by
# or to a program's or the host's copy; no lib32-libxkbcommon needed), and the ICU/libxml2 sonames hostlibs.cpp loads
# (bundled copy first, then the host's)
DEPS_SSL  := $(wildcard $(DEPS)/openssl/$(ARCH)/lib/libssl.a $(DEPS)/openssl/$(ARCH)/lib/libcrypto.a)
DEPS_LIBS := $(foreach l,libicuuc libicui18n libxml2,$(firstword $(wildcard $(DEPS)/lib/$(ARCH)/$(l).so.*)))
DEPS_XSLT := $(firstword $(wildcard $(DEPS)/lib/$(ARCH)/libxslt.so.*))
SSL_PC    := $(if $(word 2,$(DEPS_SSL)),,libcrypto libssl)
DEPS_XKB  := $(wildcard $(DEPS)/xkbcommon/$(ARCH)/lib/libxkbcommon.a)
XKB_PC    := $(if $(DEPS_XKB),,xkbcommon)
XMLICU_PC := $(if $(word 3,$(DEPS_LIBS)),,libxml-2.0 icu-uc icu-i18n)
DEPS_INC  := $(if $(SSL_PC),,-isystem $(DEPS)/openssl/include) $(if $(XKB_PC),,-isystem $(DEPS)/xkbcommon/include) $(if $(XMLICU_PC),,-DTT_BUNDLED_XML -isystem $(DEPS)/include -isystem $(DEPS)/include/libxml2)
SSL_LIBS  := $(if $(SSL_PC),,$(DEPS)/openssl/$(ARCH)/lib/libssl.a $(DEPS)/openssl/$(ARCH)/lib/libcrypto.a -Wl,--exclude-libs,libssl.a:libcrypto.a)
XKB_LIBS  := $(if $(XKB_PC),,$(DEPS_XKB) -Wl,--exclude-libs,libxkbcommon.a)

CFLAGS  ?= $(OPT_LEVEL) -g
CXXFLAGS ?= $(CFLAGS)
CXXFLAGS := $(CXXFLAGS)
# Probe stack frames in 2 KiB steps so x64 ms_abi (160 B XMM6-15 save + 15 B align) and i386 >= 4 KiB
# frames never skip a 4 KiB Windows PAGE_GUARD; strictly excluded from freestanding PRELOADER_CFLAGS.
STACK_CLASH := -fstack-clash-protection $(if $(IS_CLANG),-mstack-probe-size=2048,--param=stack-clash-protection-probe-interval=11)
CFLAGS  += $(STACK_CLASH)
COMMON  := -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -Wno-misleading-indentation -Wno-missing-braces -Wno-format-truncation -fno-strict-aliasing -ftls-model=local-exec \
           -Iinclude -Ithird_party/vulkan -I$(BUILD) -I$(BUILD)/proto -D_GNU_SOURCE -U_FORTIFY_SOURCE -D_GLIBCXX_ASSERTIONS $(ARCHFLAGS) $(STACK_CLASH) -fasynchronous-unwind-tables \
           $(DEPS_INC) $(shell $(PKGLIBS) --cflags wayland-client $(XKB_PC) $(SSL_PC) $(XMLICU_PC) freetype2 fontconfig pixman-1 libpng zlib)
# C++20 subset: no exceptions/RTTI across the Windows ABI (see docs/LANGUAGE.md)
CXXFLAGS += -std=gnu++20 -fno-exceptions -fno-rtti $(COMMON) $(SANFLAGS) $(LTO_CFLAGS)
# libstdc++ is linked statically, and ICU, libxml2, fontconfig, freetype, pixman, libpng and zlib load with
# dlopen(RTLD_LOCAL) through generated stubs (gen/gen_hostlibs.py, src/hostlibs.cpp): no libstdc++ in the process's
# global symbol scope (EAC, docs/ANTICHEAT.md) and 10 fewer host libraries opened by ld.so on every start (ST2-3)
LDLIBS  += $(ARCHFLAGS) $(SANFLAGS) -static-libstdc++ $(SSL_LIBS) $(XKB_LIBS) -lpthread -lm -ldl $(shell $(PKGLIBS) --libs wayland-client $(XKB_PC) $(SSL_PC))
# no text relocations (hosts with SELinux execmod denied or PaX refuse them; build32 had 27, src/msvcrt_math32.cpp), and
# DT_RELR packed relative relocations where the linker has them (binutils >= 2.38: ~70% of ld.so's start-up work)
LD_RELR := $(shell printf 'int main(void){return 0;}' | $(CC) $(ARCHFLAGS) -x c - -o /dev/null -Wl,-z,pack-relative-relocs -Wl,--fatal-warnings 2>/dev/null && echo -Wl,-z,pack-relative-relocs)
LDLIBS  += -Wl,-z,text $(LD_RELR)
LAZY_HOSTLIBS = $(shell $(PKGLIBS) --variable=libdir fontconfig)/libfontconfig.so \
                $(shell $(PKGLIBS) --variable=libdir freetype2)/libfreetype.so \
                $(shell $(PKGLIBS) --variable=libdir pixman-1)/libpixman-1.so \
                $(shell $(PKGLIBS) --variable=libdir libpng)/$(patsubst -l%,lib%.so,$(firstword $(filter -lpng%,$(shell $(PKGLIBS) --libs-only-l libpng)))) \
                $(shell $(PKGLIBS) --variable=libdir zlib)/libz.so
HOSTLIB_FILES = $(if $(XMLICU_PC),$(addprefix $(shell $(PKGLIBS) --variable=libdir icu-uc)/,libicuuc.so libicui18n.so) $(shell $(PKGLIBS) --variable=libdir libxml-2.0)/libxml2.so,$(DEPS_LIBS)) $(LAZY_HOSTLIBS)
# PipeWire, the only audio backend (src/audio_pw.cpp): headers required, libpipewire is loaded with
# dlopen (without it at run time audio uses the null endpoint)
ifneq ($(filter-out clean uninstall steam-tool-uninstall arch fedora debian,$(or $(MAKECMDGOALS),all)),)
ifneq ($(shell $(PKGLIBS) --exists libpipewire-0.3 && echo y),y)
$(error libpipewire-0.3 headers not found for $(ARCH): install PipeWire's development files (Arch: $(if $(filter i386,$(ARCH)),lib32-libpipewire,libpipewire); Debian/Ubuntu: libpipewire-0.3-dev$(if $(filter i386,$(ARCH)),:i386); Fedora: pipewire-devel$(if $(filter i386,$(ARCH)),.i686)))
endif
endif
# libpipewire-0.3's pkg-config injects -fno-strict-overflow, which silently disables GCC's -fsanitize=signed-integer-overflow
CXXFLAGS += $(filter-out $(if $(filter ubsan,$(SAN)),-fno-strict-overflow),$(shell $(PKGLIBS) --cflags libpipewire-0.3))
# HarfBuzz shapes complex scripts for DirectWrite and Uniscribe (src/harfbuzz.h; loaded with dlopen,
# without it at run time they use the cmap). The code uses the headers exactly when pkg-config finds them
# (TT_HAVE_HARFBUZZ and pkg-config's include directory), so the check and the build cannot disagree. The
# headers are the same for both architectures: i386 asks the host's pkg-config and dlopens lib32-harfbuzz.
# Required for x86_64 so a build cannot silently lose the shaper; optional for i386 (cmap shaper only).
HB_INC := $(filter %/harfbuzz,$(shell pkg-config --cflags-only-I harfbuzz 2>/dev/null))
ifneq ($(HB_INC),)
CXXFLAGS += -DTT_HAVE_HARFBUZZ $(HB_INC)
else ifeq ($(ARCH),x86_64)
ifneq ($(filter-out clean uninstall steam-tool-uninstall arch fedora debian,$(or $(MAKECMDGOALS),all)),)
$(error harfbuzz headers not found: install HarfBuzz's development files (Arch: harfbuzz; Debian/Ubuntu: libharfbuzz-dev; Fedora: harfbuzz-devel))
endif
endif
# Media Foundation's source reader decodes with FFmpeg when this architecture has it (opened at run
# time with the sonames of these headers, so the runtime also works without it)
FFMPEG := libavformat libavcodec libswscale libswresample libavutil
# the headers of Titania's own FFmpeg (packaging/ffmpeg.sh, make deps) first, so the runtime asks for the
# sonames of the copy it ships (and loads first, src/ffmpeg_libs.h); else the system's (i386: a multilib
# FFmpeg's, else the 64-bit system's: FFmpeg's headers are the same for both)
FFMPEG_INC ?= $(DEPS)/ffmpeg/include
ifneq ($(wildcard $(FFMPEG_INC)/libavcodec/avcodec.h),)
CXXFLAGS += -DTT_HAVE_FFMPEG -I$(FFMPEG_INC)
else ifeq ($(shell $(PKGLIBS) --exists $(FFMPEG) && echo y),y)
CXXFLAGS += -DTT_HAVE_FFMPEG $(shell $(PKGLIBS) --cflags $(FFMPEG))
else ifeq ($(ARCH)$(shell pkg-config --exists $(FFMPEG) && echo y),i386y)
CXXFLAGS += -DTT_HAVE_FFMPEG $(shell pkg-config --cflags $(FFMPEG))
endif
# objects rebuild when the bundled headers/libraries change or the build switches between them and the host's (either
# way): the stamp records the active mode and is made again only when it differs, so unchanged builds stay no-ops, for
# make -n too (with FORCE always there, make -n took every object for outdated: 1 s and a list of 700 compiles)
DEPS_MODE := $(SSL_PC)|$(XKB_PC)|$(XMLICU_PC)|$(wildcard $(FFMPEG_INC)/libavcodec/avcodec.h)|$(STACK_CLASH)|$(HB_INC)|$(filter -DTT_HAVE_FFMPEG,$(CXXFLAGS))|$(CFLAGS)|$(ARCHFLAGS)|$(OPT_LEVEL)|$(LTO_EFF)|$(LTO_CFLAGS)|$(LTO_LDFLAGS)|$(CC)|$(CXX)
$(BUILD)/.deps-mode: $(if $(subst x$(DEPS_MODE)x,,x$(file <$(BUILD)/.deps-mode)x),FORCE) | $(BUILD)
	@printf '%s\n' '$(DEPS_MODE)' > $@
FORCE:

# Wayland protocols used by the windowing layer (all standard or staging; see docs/arch/wayland.md)
PROTOCOLS := \
  stable/xdg-shell/xdg-shell.xml \
  stable/viewporter/viewporter.xml \
  stable/presentation-time/presentation-time.xml \
  unstable/xdg-decoration/xdg-decoration-unstable-v1.xml \
  unstable/relative-pointer/relative-pointer-unstable-v1.xml \
  unstable/pointer-constraints/pointer-constraints-unstable-v1.xml \
  unstable/idle-inhibit/idle-inhibit-unstable-v1.xml \
  unstable/xdg-output/xdg-output-unstable-v1.xml \
  staging/fractional-scale/fractional-scale-v1.xml \
  staging/cursor-shape/cursor-shape-v1.xml \
  staging/tearing-control/tearing-control-v1.xml \
  staging/fifo/fifo-v1.xml \
  staging/commit-timing/commit-timing-v1.xml \
  staging/ext-idle-notify/ext-idle-notify-v1.xml \
  unstable/linux-dmabuf/linux-dmabuf-unstable-v1.xml \
  staging/linux-drm-syncobj/linux-drm-syncobj-v1.xml \
  staging/xdg-activation/xdg-activation-v1.xml \
  unstable/text-input/text-input-unstable-v3.xml \
  unstable/tablet/tablet-unstable-v2.xml \
  staging/pointer-warp/pointer-warp-v1.xml \
  staging/content-type/content-type-v1.xml \
  unstable/keyboard-shortcuts-inhibit/keyboard-shortcuts-inhibit-unstable-v1.xml \
  staging/xdg-toplevel-icon/xdg-toplevel-icon-v1.xml \
  staging/xdg-dialog/xdg-dialog-v1.xml \
  staging/alpha-modifier/alpha-modifier-v1.xml \
  staging/color-management/color-management-v1.xml \
  kde-output-order-v1.xml \
  wlr-layer-shell-unstable-v1.xml

PROTO_NAMES := $(basename $(notdir $(PROTOCOLS)))
PROTO_H     := $(PROTO_NAMES:%=$(BUILD)/proto/%-client-protocol.h)
PROTO_C     := $(PROTO_NAMES:%=$(BUILD)/proto/%-protocol.c)

SRCS := $(wildcard src/*.cpp)
# glu32 (src/glu.cpp): SGI's GLU in third_party/glu (README.md there), built as its authors wrote it, with
# Windows calling conventions and GL through opengl32 (compat/glu_build.h); NDEBUG: an assert() on bad input from the
# program would end the process (built as upstream release builds are)
GLU_C   := $(wildcard third_party/glu/wine/*.c)
GLU_CC  := $(wildcard third_party/glu/libnurbs/*/*.cc)
GLU_OBJS := $(GLU_C:third_party/glu/wine/%.c=$(BUILD)/glu/%.o) $(GLU_CC:third_party/glu/libnurbs/%.cc=$(BUILD)/glu/%.o)
OBJS := $(SRCS:src/%.cpp=$(BUILD)/%.o) $(BUILD)/seh_asm.o $(PROTO_C:%.c=%.o) $(GLU_OBJS)
$(OBJS): $(DEPS_SSL) $(DEPS_XKB) $(DEPS_LIBS) $(wildcard $(FFMPEG_INC)/libavcodec/version_major.h) $(BUILD)/.deps-mode
$(BUILD)/msxml.o: $(DEPS_XSLT)

# plain `make` builds the runtime for $(ARCH) (default x86_64); `make all` builds everything
.DEFAULT_GOAL := runtime
UNIXARCH   := $(if $(filter i386,$(ARCH)),i386,x86_64)
PRELOADER  := $(if $(filter i386,$(ARCH)),wine,wine64)-preloader
WINELOADER := $(if $(filter i386,$(ARCH)),wine,wine64)
PRELOADER_CFLAGS := $(ARCHFLAGS) -O2 -fno-lto -Wall -Wextra -fno-stack-protector -fno-builtin -ffreestanding -fno-asynchronous-unwind-tables -fno-unwind-tables $(if $(filter i386,$(ARCH)),-fno-pie -fno-pic,-fPIE)
PRELOADER_LDFLAGS := -static -no-pie -nostdlib -Wl,-e,_start -Wl,--build-id=none -Wl,-z,noexecstack -Wl,-Ttext-segment=$(if $(filter i386,$(ARCH)),0x7d400000,0x7d7d00000000)
# the 32-bit build directory also holds the 64-bit preloader + wine64 hard link (below), made by whichever build runs
# when both runtimes exist
PRE64_IN32 := $(if $(filter i386,$(ARCH)),$(if $(wildcard $(BUILD_64)/wine64-preloader),$(BUILD)/wine64-preloader) $(if $(wildcard $(BUILD_64)/titania),$(BUILD)/wine64),$(if $(wildcard $(BUILD_32)/titania),$(BUILD_32)/wine64-preloader $(BUILD_32)/wine64))
CORE_WIN_DLLS := $(if $(filter x86_64,$(ARCH)),$(addprefix $(BUILD)/lib/wine/x86_64-windows/,ntdll.dll kernel32.dll kernelbase.dll) $(addprefix $(BUILD)/wine/x86_64-windows/,ntdll.dll kernel32.dll kernelbase.dll) $(addprefix $(BUILD)/x86_64-windows/,ntdll.dll kernel32.dll kernelbase.dll))
WINE_UNIX_SO := $(if $(filter x86_64,$(ARCH)),$(BUILD)/lib/wine/x86_64-unix/ntdll.so $(BUILD)/wine/x86_64-unix/ntdll.so)
runtime: $(BUILD)/titania $(BUILD)/ntdll.so $(WINE_UNIX_SO) $(BUILD)/$(UNIXARCH)-unix/ntdll.so $(CORE_WIN_DLLS) $(BUILD)/$(PRELOADER) $(BUILD)/$(WINELOADER) $(PRE64_IN32)
ubsan asan:
	$(MAKE) SAN=$@ runtime test-bins
tsan:
	$(MAKE) ARCH=x86_64 SAN=tsan runtime test-bins
all32:
	$(MAKE) ARCH=i386 runtime

# all in one go: deps/ first (everything Titania ships; up-to-date parts are skipped), so both runtimes are built
# against its headers and link its OpenSSL, then the 64- and 32-bit runtimes and both test suites' programs
all:
	$(MAKE) deps
	$(MAKE) ARCH=x86_64 runtime test-bins
	$(MAKE) ARCH=i386 runtime test-bins

NM := $(if $(filter none,$(LTO_EFF)),nm,$(if $(IS_CLANG),llvm-nm,gcc-nm))
# Serialize only the final titania link across concurrent builds (never .o compiles);
# distinct from legacy /tmp/titania-ld.lock to prevent recursive deadlocks. LINK_LOCK= disables.
LINK_LOCK ?= /tmp/titania-link.lock
LINK_WRAP := $(if $(and $(strip $(LINK_LOCK)),$(shell command -v flock 2>/dev/null)),flock "$(LINK_LOCK)")
$(BUILD)/hostlibs_stubs.S: gen/gen_hostlibs.py $(OBJS) $(HOSTLIB_FILES)
	python3 gen/gen_hostlibs.py $@ $(ARCH) $(NM) $(HOSTLIB_FILES) -- $(OBJS)
$(BUILD)/hostlibs_stubs.o: $(BUILD)/hostlibs_stubs.S
	$(CC) $(ARCHFLAGS) -c -o $@ $<
$(BUILD)/titania: $(OBJS) $(BUILD)/hostlibs_stubs.o src/unixlib.dynlist $(DEPS_SSL) $(DEPS_XKB) gen/sort_peek_table.py gen/gen_base_eat.py
	$(if $(LINK_WRAP),$(LINK_WRAP) )$(CXX) $(LTO_LDFLAGS) $(OPT_LEVEL) $(STACK_CLASH) -o $@.tmp $(OBJS) $(BUILD)/hostlibs_stubs.o -Wl,--dynamic-list=src/unixlib.dynlist $(LDLIBS)
	python3 -I gen/sort_peek_table.py $@.tmp
	python3 -I gen/gen_base_eat.py $@.tmp
	@# glibc carves static TLS out of every thread stack: native threads with 64 KiB stacks
	@# (spawn.cpp's exit monitor, kuser, iocp) fail to start once it grows too far (a 16 KiB
	@# thread_local table, the GIF decoder's LZW codes, made every wait on a child process hang)
	@tls=$$(( $$(LC_ALL=C readelf -lW $@.tmp | awk '$$1 == "TLS" { print $$6 }') + 0 )); \
	if [ "$$tls" -gt 49152 ]; then echo "$@: static TLS is $$tls bytes (limit 48 KiB): avoid big thread_local objects" >&2; exit 1; fi
	mv -f $@.tmp $@

# Static -nostdlib ELF preloader (64-bit wine64-preloader, 32-bit wine-preloader) + wine64/wine hard link to titania,
# for EOS Easy Anti-Cheat (docs/ANTICHEAT.md): PR_SET_NAME runs before ld-linux maps libc.so.6.
$(BUILD)/$(PRELOADER): src/wine_preloader.c Makefile | $(BUILD)
	$(CC) $(PRELOADER_CFLAGS) -o $@.tmp $< $(PRELOADER_LDFLAGS)
	mv -f $@.tmp $@
$(BUILD)/$(WINELOADER): $(BUILD)/titania
	ln -f $< $@
# a 32-bit EOS bootstrapper starts a 64-bit game as "<its directory>/wine64-preloader <its directory>/wine64 Z:\...\game.exe"
# (traced with BattleBit Remastered; Proton's i386-unix holds its 64-bit preloader too): 64-bit preloader + wine64 hard links
$(BUILD_32)/wine64-preloader: $(BUILD_64)/wine64-preloader
	ln -f $< $@
$(BUILD_32)/wine64: $(BUILD_64)/titania
	ln -f $< $@

# Wine/Proton unix libraries need "ntdll.so": a C shared library (src/ntdll_so.c) with soname ntdll.so,
# DT_SYMBOLIC (-Wl,-Bsymbolic), PT_LOAD PF_X .text, DT_NEEDED libc.so.6 (zero libstdc++, zero TEXTREL),
# Proton 11.0's unix ntdll.so export table, and non-tail-called __tt_ntdll_mmap() so libc!mmap return
# addresses stay strictly inside ntdll.so's r-x VMA (EOS EAC v1.9.0); hard-linked under lib/wine/x86_64-unix/,
# wine/x86_64-unix/, and $(UNIXARCH)-unix/ to match Proton/Wine layout.
$(BUILD)/ntdll.so: src/ntdll_so.c src/ntdll_bridge.h src/ntdll_so.map $(if $(filter x86_64,$(ARCH)),src/ntdll_so.ld) src/syscall_table.inc src/win32u_table.inc Makefile | $(BUILD)
	$(CC) $(ARCHFLAGS) -O2 -fno-lto -fno-omit-frame-pointer $(if $(IS_CLANG),,-fno-ipa-icf) -fPIC -shared -Wall -Wextra -Wl,-Bsymbolic,--version-script=src/ntdll_so.map,--as-needed,--hash-style=both,-soname,ntdll.so,-z,relro,-z,lazy,-z,noexecstack $(if $(filter x86_64,$(ARCH)),-Xlinker -T -Xlinker src/ntdll_so.ld) -o $@.tmp $< -ldl
	mv -f $@.tmp $@
$(BUILD)/lib/wine/x86_64-unix/ntdll.so $(BUILD)/wine/x86_64-unix/ntdll.so $(BUILD)/$(UNIXARCH)-unix/ntdll.so: $(BUILD)/ntdll.so
	mkdir -p $(dir $@) && ln -f $< $@
# Sibling lib/wine/x86_64-windows/{ntdll,kernel32,kernelbase}.dll alongside lib/wine/x86_64-unix/ntdll.so (Wine/Proton layout for EOS EAC v1.9.0; wine/x86_64-windows/ and x86_64-windows/ kept as hardlinks)
$(BUILD)/lib/wine/x86_64-windows/ntdll.dll $(BUILD)/lib/wine/x86_64-windows/kernel32.dll $(BUILD)/lib/wine/x86_64-windows/kernelbase.dll &: $(BUILD)/titania
	mkdir -p $(dir $@) && TITANIA_GEN_CORE_DLLS=$(dir $@) ASAN_OPTIONS=detect_leaks=0 LSAN_OPTIONS=detect_leaks=0 $(BUILD)/titania --check-exports
$(BUILD)/wine/x86_64-windows/%.dll: $(BUILD)/lib/wine/x86_64-windows/%.dll
	mkdir -p $(dir $@) && ln -f $< $@
$(BUILD)/x86_64-windows/%.dll: $(BUILD)/lib/wine/x86_64-windows/%.dll
	mkdir -p $(dir $@) && ln -f $< $@

$(BUILD)/audio.o $(BUILD)/audio_pw.o: src/audio_be.h
$(BUILD)/ntdll_syscalls_ext.o $(BUILD)/ntdll_alpc_ext.o: src/ntdll_alpc_internal.h
$(BUILD)/loader.o: src/ordinals.inc
# src/stub_returns.inc is generated by hand (gen/gen_stub_returns.py needs a Wine tree, named in its header): when its
# generator changed, run the generator's self-test and warn if the checked-in table is older than the generator
$(BUILD)/stub_returns.hint: gen/gen_stub_returns.py gen/gen_stub_args.py | $(BUILD)
	@python3 -I gen/gen_stub_returns.py --self-test >/dev/null || { python3 -I gen/gen_stub_returns.py --self-test; exit 1; }
	@for g in $^; do [ src/stub_returns.inc -nt $$g ] || echo "warning: src/stub_returns.inc is older than $$g; regenerate: gen/gen_stub_returns.py <wine-tree> src/stub_returns.inc build/titania build32/titania" >&2; done
	@touch $@
$(BUILD)/loader_builtin.o: $(BUILD)/stub_returns.hint
# widl (mingw-w64-tools' x86_64-w64-mingw32-widl, or Wine's): the type libraries of the tests
WIDL ?= $(shell command -v x86_64-w64-mingw32-widl || command -v widl || echo widl)
# stdole2.tlb (OLE Automation), built into the runtime (src/builtin_programs.cpp): both platforms' type libraries,
# made by widl from Titania's own src/typelib/stdole2.idl and checked in next to it, so the runtime build needs no
# widl; `make stdole2-tlb` regenerates them after a change to the IDL
STDOLE2 := src/typelib/stdole2_win32.tlb src/typelib/stdole2_win64.tlb
# $(1) = output directory
define stdole2_gen
	mkdir -p $(1)
	$(WIDL) -m32 --win32 -t -T $(1)/stdole2_win32.tlb src/typelib/stdole2.idl
	$(WIDL) -m64 --win64 -t -T $(1)/stdole2_win64.tlb src/typelib/stdole2.idl
endef
stdole2-tlb:
	$(call stdole2_gen,src/typelib)
.PHONY: stdole2-tlb
# taskschd.dll's type library (TYPELIB 1 of the stub DLL files, src/builtin_programs.cpp), from src/typelib/taskschd.idl;
# it imports stdole2.tlb (the checked-in one of each platform) and oaidl.idl from WIDLINC; `make taskschd-tlb` regenerates
TASKSCHD_TLB := src/typelib/taskschd_win32.tlb src/typelib/taskschd_win64.tlb
define taskschd_gen
	rm -rf $(BUILD)/tlbgen && mkdir -p $(BUILD)/tlbgen/32 $(BUILD)/tlbgen/64 $(1)
	cp src/typelib/stdole2_win32.tlb $(BUILD)/tlbgen/32/stdole2.tlb
	cp src/typelib/stdole2_win64.tlb $(BUILD)/tlbgen/64/stdole2.tlb
	$(WIDL) -I$(WIDLINC) -L$(BUILD)/tlbgen/32 -m32 --win32 -t -T $(1)/taskschd_win32.tlb src/typelib/taskschd.idl
	$(WIDL) -I$(WIDLINC) -L$(BUILD)/tlbgen/64 -m64 --win64 -t -T $(1)/taskschd_win64.tlb src/typelib/taskschd.idl
endef
taskschd-tlb:
	$(call taskschd_gen,src/typelib)
.PHONY: taskschd-tlb
# check-tlb: the checked-in type libraries match their .idl (regenerated to $(BUILD)/tlbcheck and compared); run by
# check and check-affected, skipped without widl. Fix a mismatch with `make stdole2-tlb taskschd-tlb`.
check-tlb:
	@if ! command -v $(WIDL) >/dev/null 2>&1 || [ ! -d $(WIDLINC) ]; then echo "check-tlb: no widl, skipped"; exit 0; fi; \
	mkdir -p $(BUILD); $(MAKE) --no-print-directory -s tlbcheck-gen >$(BUILD)/tlbcheck.log 2>&1 || { cat $(BUILD)/tlbcheck.log; exit 1; }; \
	for t in $(STDOLE2) $(TASKSCHD_TLB); do cmp -s $$t $(BUILD)/tlbcheck/$${t##*/} || \
	  { echo "check-tlb: $$t is stale (run make stdole2-tlb taskschd-tlb)"; exit 1; }; done
tlbcheck-gen:
	$(call stdole2_gen,$(BUILD)/tlbcheck)
	$(call taskschd_gen,$(BUILD)/tlbcheck)
.PHONY: check-tlb tlbcheck-gen
$(BUILD)/builtin_programs.o: $(STDOLE2) $(TASKSCHD_TLB)
$(BUILD)/builtin_programs.o: CXXFLAGS += -DTT_TYPELIB_DIR='"src/typelib"'
$(BUILD)/msi_db.o $(BUILD)/msi_api.o $(BUILD)/msi_package.o $(BUILD)/msi_product.o $(BUILD)/msi_remote.o $(BUILD)/msi_ext.o: src/msi.h src/cab.h
$(BUILD)/msi_product.o: src/lnk.h
$(BUILD)/cab.o $(BUILD)/cabinet.o: src/cab.h
$(BUILD)/crypto.o: src/crypto_capi_rsa.inc src/crypto_ncrypt.inc src/crypto_cng.inc src/crypto_cng_sym.inc src/crypto_cng_asym.inc src/crypto_cng_props.inc
$(BUILD)/crypto.o $(BUILD)/crypt32.o $(BUILD)/crypt32_ext.o $(BUILD)/crypt_asn1.o $(BUILD)/crypt_cert.o $(BUILD)/crypt_chain.o $(BUILD)/crypt_keys.o $(BUILD)/crypt_msg.o $(BUILD)/crypt_cmsg.o $(BUILD)/crypt_message.o $(BUILD)/wintrust_cat.o $(BUILD)/crypt_sip.o $(BUILD)/cryptnet.o $(BUILD)/cryptdlg.o $(BUILD)/mssign32.o: src/crypt_int.h
$(BUILD)/wic.o $(BUILD)/wic_codecs.o $(BUILD)/wic_convert.o $(BUILD)/wic_formats.o $(BUILD)/wic_meta.o $(BUILD)/wic_proxy.o: src/wic.h src/wic_guids.h
# -MMD -MP: the compiler lists every header an object includes (include/*.h, src/*.h, src/*.inc,
# generated protocol/thunk headers) in $(BUILD)/<obj>.d; $(PROTO_H) is order-only so clean builds
# generate protocol headers first without forcing unrelated objects to rebuild. A missing .d
# rebuilds the object once, so objects built before dependency tracking cannot stay stale.
$(BUILD)/%.o: src/%.cpp $(BUILD)/%.d | $(BUILD) $(PROTO_H)
	$(CXX) $(CXXFLAGS) -MMD -MP -MF $(BUILD)/$*.d.tmp -c -o $@ $< && mv -f $(BUILD)/$*.d.tmp $(BUILD)/$*.d
$(BUILD)/%.d: ;
.PRECIOUS: $(BUILD)/%.d
-include $(wildcard $(BUILD)/*.d)

GLU_FLAGS := $(OPT_LEVEL) -fno-lto -g -w -DNDEBUG -fno-strict-aliasing -D_GNU_SOURCE -U_FORTIFY_SOURCE $(ARCHFLAGS) $(STACK_CLASH) $(SANFLAGS) -fasynchronous-unwind-tables \
             -Ithird_party/glu/compat -Ithird_party/glu/include $(addprefix -Ithird_party/glu/libnurbs/,internals interface nurbtess) \
             -include third_party/glu/compat/glu_build.h -MMD -MP
$(BUILD)/glu/%.o: third_party/glu/wine/%.c $(wildcard third_party/glu/compat/*.h) | $(BUILD)
	@mkdir -p $(dir $@)
	$(CC) $(GLU_FLAGS) -std=gnu11 -c -o $@ $<
$(BUILD)/glu/%.o: third_party/glu/libnurbs/%.cc $(wildcard third_party/glu/compat/*.h) | $(BUILD)
	@mkdir -p $(dir $@)
	$(CXX) $(GLU_FLAGS) -std=gnu++14 -fno-exceptions -fno-rtti -c -o $@ $<
-include $(wildcard $(BUILD)/glu/*.d $(BUILD)/glu/*/*.d)

$(BUILD)/seh_asm.o: src/seh_asm.S | $(BUILD)
	$(CC) $(ARCHFLAGS) -c -o $@ $<

# code page tables from Microsoft's best-fit data (gen/codepages/*.txt, see gen/gen_codepages.py)
$(BUILD)/codepage_tables.inc: gen/gen_codepages.py $(wildcard gen/codepages/*.txt) | $(BUILD)
	python3 gen/gen_codepages.py $@
$(BUILD)/codepage.o: $(BUILD)/codepage_tables.inc

# the Windows skeleton reference list (gen/skeleton.txt: what a fresh Windows 10 has; src/skeleton.cpp)
$(BUILD)/skeleton.inc: gen/gen_skeleton.py gen/skeleton.txt src/registry.cpp | $(BUILD)
	python3 -I gen/gen_skeleton.py $@ gen/skeleton.txt src/registry.cpp
$(BUILD)/skeleton.o: $(BUILD)/skeleton.inc

# Windows' Time Zones keys: CLDR's Windows zones (gen/windows_zones.txt) with the rules of the build host's tzdata
$(BUILD)/timezones.inc: gen/gen_timezones.py gen/windows_zones.txt $(wildcard /usr/share/zoneinfo/tzdata.zi) | $(BUILD)
	python3 -I gen/gen_timezones.py $@ gen/windows_zones.txt
$(BUILD)/timezones.o: $(BUILD)/timezones.inc

# Vulkan bridge thunks are generated from the vendored Vulkan headers (third_party/vulkan)
VK_CORE := third_party/vulkan/vulkan/vulkan_core.h
# i386: stdcall thunks with Windows <-> Linux struct layout conversion (gen_vulkan32.py)
VK_GEN  := $(if $(filter i386,$(ARCH)),gen/gen_vulkan32.py,gen/gen_vulkan.py)
$(BUILD)/vk_thunks.inc: gen/gen_vulkan.py gen/gen_vulkan32.py $(VK_CORE) $(wildcard third_party/vulkan/vk_video/*.h) | $(BUILD)
	python3 $(VK_GEN) $(VK_CORE) $@
$(BUILD)/vulkan.o: $(BUILD)/vk_thunks.inc src/vulkan32.h
GL_H    := /usr/include/GL/gl.h
GLEXT_H := /usr/include/GL/glext.h
$(BUILD)/gl_thunks.inc: gen/gen_opengl.py $(GL_H) $(GLEXT_H) | $(BUILD)
	python3 gen/gen_opengl.py $(GL_H) $(GLEXT_H) $@
$(BUILD)/opengl.o: $(BUILD)/gl_thunks.inc

# protocol XML: prefer vendored third_party/protocols (e.g. color-management-v1 v2 on older wayland-protocols), else system wayland-protocols
proto_xml = $(firstword $(wildcard third_party/protocols/$(1).xml $(WLPROTO)/*/*/$(1).xml))
define proto_dep
$(BUILD)/proto/$(1)-client-protocol.h $(BUILD)/proto/$(1)-protocol.c: $(call proto_xml,$(1))
endef
$(foreach p,$(PROTO_NAMES),$(eval $(call proto_dep,$(p))))
$(BUILD)/proto/%-client-protocol.h: | $(BUILD)/proto
	$(WLSCAN) client-header $(call proto_xml,$*) $@.tmp && mv -f $@.tmp $@
$(BUILD)/proto/%-protocol.c: | $(BUILD)/proto
	$(WLSCAN) private-code $(call proto_xml,$*) $@.tmp && mv -f $@.tmp $@
$(BUILD)/proto/%-protocol.o: $(BUILD)/proto/%-protocol.c
	$(CC) $(OPT_LEVEL) $(ARCHFLAGS) -c -o $@ $<

$(BUILD) $(BUILD)/proto:
	mkdir -p $@

# ---- tests (PE programs built with mingw-w64; seh.exe needs clang for __try/__except) ----
ifeq ($(ARCH),i386)
MINGW   ?= i686-w64-mingw32-gcc
MINGWXX ?= i686-w64-mingw32-g++
WINDRES ?= i686-w64-mingw32-windres
DLLTOOL ?= i686-w64-mingw32-dlltool
CLANG_TARGET := i686-w64-mingw32
else
MINGW   ?= x86_64-w64-mingw32-gcc
MINGWXX ?= x86_64-w64-mingw32-g++
WINDRES ?= x86_64-w64-mingw32-windres
DLLTOOL ?= x86_64-w64-mingw32-dlltool
CLANG_TARGET := x86_64-w64-mingw32
endif
CLANG   ?= clang
TESTS := hello test_int3_way_1440 test_faults_1440 test_pipe_data_1440 test_debug_slow_1440 test_no_gpu_1440 test_pipe_answers_1440 test_stack_room_1440 test_memory_limit_1440 test_exit_waits_1440 test_special_apc_1440 test_late_library_1440 test_start_cost_1440 test_one_object_1440 test_suspend_2_1440 test_crt_recorded_1440 test_vm_edges_1440 test_links_1440 test_vk_submit_1440 test_crt_o_1440 test_actctx_1440 test_remote_start_1440 test_remote_wait_1440 test_guard_page_1440 test_stack_bytes_1440 test_loader_lock_1440 test_pool_timers_1440 test_pool_dll_1440 test_ui_language_1440 test_http_upload_1440 ntdll_file_hooks delguard_590 privinsn_570 seh_parity_577 procscope_581 dwrite2 dwrite3 user32sizes ansicompat codepage codepage_utf8 appmodel urlmon rtl dialog winmm midi mci d3dcompiler proton unixcall steamclient crtext crtconf console comrt dinput cursoricon winhier dbghelp compat atom dirwatch crt pathcch k32conf_584 oleaut32 kernelext security msxml ntdll addrspace vm rpcrt4 shlwapi process iocp pipe shared fiber stackalign dwrite comctl32 user32ext gdi gdifont gdiwl opengl glu threads files comm cxx window vkinfo vkclear vkwsi d3d11clear d3d12clear d3dbench bench mtbench registry sockets sockasync sockmsg sockext sockrobust iphlpapi netprofm winhttpws wininet winhttp schannel authenticode services audio avrt msacm xinput hid display dwm dxcore pace combobox filedlg unload loader_reentrant wldap32 mfplat mfwriter marshal nonclient xaudio2 dsound sync iobench gameinput clipboard ime oledrag imgcache mfsession dllpath repaint formatmsg shelllink shfileop shelldefaults credman httpapi crypt32 bcrypt ncrypt xwindow msi msi_patch builtinprog regedit regexe cmdexe wic wic_conf_603 gdiplus gdiplusext richedit keyboard rawinput wlhints vcredist_fake webview2_fake vcredist_check redist_load redist_import redist_clr redist_physx redist_vc140 redist_sxsdll regenv redist_dx setupapi sxs redist_sxs redist_msxml exelib dpi dpi_pm dpi_sys msgqueue usp10 anticheat steambridge heapexec syscall perflib webview2 comlocal qwave rasapi32 mfengine amdlibs dshow wmvcore activeds icu netcore_apphost gameinput_os nvapi fingerprint skeleton dstorage ddraw d3drm d2d1 d2d1_geom d2d1_effect xusb trayicon wtsapi eventlog dcomp typelib storage tasksched rpcndr debugapi printing d3d10 mmdevapi d3dcompiler_dxbc presentation instrcb wine_names dxva2 etw propsys licensing export_parity wmi fusion rtworkq wintrust_cryptnet nsi_dns netapi32 msctf_scard msasn1 webservices p1_closure_434 p2_ui_435 p2_web_436 fltlib dssenh ntdll_ext_433 p2_sec_439 p2_inst_440 p2_diag_441 p3_shell_443 p3_shell32_444 p3_sec_442 apiset_parity_447 p3_kernel_sat_445 p3_ui_core_446 p3_ui_print_449 p3_com_oleaut_451 p3_ntdll_452 p3_kernel_453 p3_com_450 sibling_sweep_455 p3_crt_456 sibling_com_ipa_457 p4_win32u_458 p4_db_459 p3_legacy_crt_461 p4_other_460 realgame_parity_463 p3_msvcirt_462 realgame_bdo_heap_464 deadlock_smoothness_465 realgame_gw2_cef_466 eat_sparse_p0_467 eat_sparse_p1_468 eat_sparse_p2_469 eat_sparse_p4_471 eat_sparse_grouped_472 eat_sparse_p3_470 wine_impl_cng_dbg_tapi_473 wine_impl_sec_bt_snmp_474 hardening_ovf_lp64_478 wine_impl_storage_icu_wsock_475 stub_burn_476 setupapi_and_stubs_477 netapi_final_sparse_eat_479 hardening_safe_cstrnlen_481 p1_2_audio_dmusic_480 p1_4_video_mf_482 hardening_safe_cstrnlen_part2_485 p1_4_video_dshow_483 p2_1_launcher_ui_classes_484 p2_2_web_mshtml_487 p2_2_web_xml_script_486 p1_game_core_stub_burn_491 p123_com_classes_489 p4_com_classes_490 winrt_classes_closure_488 privacy_leaks_492 p1_stub_zero_ndrmarshal_493 p1_4_video_ifaces_494 p2_2_web_ifaces_495 realgame_arc_probe_496 realgame_aion2_bdo_fp_497 deadlock_mouse_498 realgame_run13_499 i386_user_limit_500 realgame_run14_501 vk_rswap_timing_504 vk_external_win32_502 vk32_tagged_unions_505 vk_keyed_mutex_xproc_503 realgame_run15_507 kmt_keyed_mutex_shm_506 keyed_event_probe_508 seh_noaccess_unwind_509 unmap_pe_image_510 xproc_vm_mapped_name_511 ntdll_pe_cls30_512 ntdll_wcp_timer2_513 user32_docgaps dotted_dll_wmi_515 wine_exports_514 x64_thunk_prologue_516 ntdll_hook_space_518 user32_hooks tray_activation_517 mssip32_lru_521 ac_probes_527 ac_nt_parity_526 manual_map_builtin_525 ac_syscalls_528 ntdll_wave2_529 ntdll_wave1_530 ntdll_wave3_531 arc_ntremoveio_536 comctl32_v6_520 game_blockers_535 ntdll_wave4_533 ntdll_wave5_532 ntdll_wave6_534 base_fwd_538 advapi32_etw_elf_537 ntdll_wave7_539 game_p0_540 ntdll_wave8_541 advapi32_sec_audit_544 kernelbase_w1_542 kernel32_win10_txf_543 advapi32_lsa_efs_546 kernelbase_appmodel_547 siblings_545 kernelbase_state_548 kernelbase_nls_549 kernelbase_internal_550 kernel32_console_vdm_552 kernel32_nls_cal_551 combase_proxy_554 codepage_siblings_553 gdi_opm_icm_555 user32_dwm_band_556 combase_winrt_co_557 gdi_font_emf_558 user32_rim_inject_559 gdi_ddi_local_561 combase_internal_560 user32_mag_desk_ime_562 game_p0_563 user32_shell_legacy_564 wndproc_image_575 ole_wave1_573 hostfault ntdll_conf_583 com_conformance_586 shellns_590 user32_585 followups_589 afd dshow_conf_600 comctl32_conf_602 runtime_av_606 runtime_av_605 guardrail_burndown_608 text_msi_wmi_609 user_gdi_610 guardrail_burndown_613 script_task_612 shell_ui_611 core_ntdll_614 winrt_uia_616 sys_net_misc_617 media_misc_618 net_db_speech_615 com_task_wmi_619 sec_crash_620 gfx_vk_621 sec_crash_622 sec_crash_623 sec_crash_624 sec_crash_626 sec_crash_625 timeouts_627 realgame_631 crash_sweep_634 crash_sweep_632 crash_sweep_633 crash_sweep_635 crash_sweep_636 crash_sweep_639 timeout_sweep_640 crash_sweep_642 realgame_643 realgame_644 realgame_646 realgame_647 realgame_648 win26100_errcodes_749 win26100_errcodes_767 win26100_errcodes_786 wave_810 wave_813 wave_820 wave_825 wave_830 wave_832 wave_833 wave_834 wave_837 wave_836 wave_839 runtime_invariants wave_843 wave_844 wave_845 wave_841 wave_842 wave_846 wave_848 wave_847 wave_852 wave_854 wave_853 wave_850 wave_851 wave_855 wave_849 wave_860 wave_856 wave_857 wave_858 wave_861 wave_862 wave_859 wave_866 wave_864 wave_863 wave_865 wave_859b wave_867 wave_870 wave_868 wave_871 wave_872 wave_869 wave_873 wave_874 wave_876 wave_879 wave_877 wave_875 wave_880a wave_880b wave_881 wave_883 wave_882 wave_884 wave_886a wave_886b wave_887 wave_892 wave_891 wave_893 wave_888 wave_895 wave_890 wave_894 wave_897 wave_889 wave_901 wave_899 wave_896 wave_898 wave_900 wave_903 wave_904 wave_905 wave_907 wave_906 wave_908 wave_909 wave_913 wave_910 wave_912 wave_911 wave_914 wave_902 wave_916 wave_915 wave_919 wave_917 wave_918 wave_921 wave_920 wave_925 wave_924 wave_926 wave_922 wave_923 wave_927 wave_928 wave_932 wave_931 wave_929 wave_930 wave_933 wave_934 wave_937 wave_935 wave_936 wave_939 wave_938 wave_943 wave_941 wave_944 wave_945 wave_947 wave_942 wave_946 wave_948 wave_950 wave_949 wave_951 wave_952 wave_953 wave_955 wave_954 wave_957 wave_958 wave_956 wave_959 wave_960 wave_963 wave_962 wave_961 wave_965 wave_966 wave_967 wave_968 wave_969 wave_970 wave_971 wave_975 wave_974 wave_973 wave_972 wave_977 wave_976 wave_978 wave_979 wave_980 wave_982 wave_983 wave_984 wave_987 wave_988 wave_989 wave_990 wave_992 wave_991 wave_993 wave_994 wave_995 wave_996 wave_998 wave_997 wave_1000 wave_999 wave_1001_sweep53_54 lmdb_env_poe2 rtlheap_growable_aoe3 stubburn_game_core audit_vm_seh wave_1002_ntlm_cab crypt_bigfile wave_1002_sweep57_58 wave_1003_sweep55_56 d2d1_factory7 amstream esent wave_1005_state_oracle wave_1004_proc_oracle wave_1009_sweep59_60 wave_1010_sweep61_63 wave_1008_sweep65_66 wave_1013_sweep67_68 wave_1012_audit15_18 wave_1006_trap_seh wave_1011_go_upstream wave_1007_sweep62_64 wave_1014_abi_loader wave_1017_audit21_22 wave_1015_sweep69_70 wave_1016_sweep71_72 wave_1018_audit23_24 wave_1021_audit25_loader d2d1_ink wave_1020_sweep73_74 wave_1023_go_upstream_v2 wave_1025_audit27_28 wave_1026_stub_burn_p1p2 wave_1028_audit29_31 d2d1_svg wave_1024_sweep75_76 wave_1027_sweep77_78 wave_1029_audit32_33 wave_1031_stub_burn_w2 wave_1030_sweep80_msxml wave_1033_dwrite_textlayout123 wave_1034_d2d1_imgsrc wave_1032_reparse_symlink_junction wave_1037_p1_media_install wave_1036_stub_burn_w4 wave_1038_crt_winrt_diag wave_1035_stub_burn_w3 wave_1039_libuv_v1 wave_1041_sweep75_80_tail wave_1043_wine_conf_k32 wave_1046_exit_small_stack wave_1047_aoe3de_bcast_seh wave_1042_wine_conf_core wave_1040_sweep81_82 wave_1048_mmdevices_svchost wave_1045_ninja_libarchive wave_1050_kb_hook_trampoline wave_1052_bdo_focus_input wave_1053_clip_shm_bridge wave_1044_sweep83_84 wave_1051_sweep83_84_job_sd wave_1049_wine_conf_ui_gdi wave_1055_stub_burn_w5 wave_1058_audit35_com_oleaut wave_1060_audit36_ntdll_reg wave_1056_audit34_vm_heap wave_1062_handle_table_full_siblings wave_1054_wine_conf_net_crypto wave_1059_stub_burn_w6 wave_1064_audit38_audio_media wave_1057_wine_conf_crt wave_1063_wine_conf_http_wic wave_1061_wine_conf_crypt32 wave_1069_bo4_wmi_kuser_diag wave_1067_abseil_dbghelp_pdb wave_1068_audit39_oom_siblings wave_1070_libevent_cares_iocp wave_1065_sweep83_86_gfx_ui wave_1072_dbglog_msgbox wave_1066_sweep85_86_core wave_1074_audit40_runtime_oom wave_1075_aion2_services_wmi wave_1077_tokio_mio_afd_pipe wave_1071_sweep85_sh_mf wave_1078_sweep85_86_tail_ui wave_1073_wine_conf_ole_rpc wave_1080_tokio_x86_namedpipe wave_1076_audit41_objnew_oom wave_1079_audit42_wsi_input wave_1081_audit43_dx_gfx_safety wave_1076_wine_conf_advapi_user wave_1082_wine_conf_setup_msi_dlg wave_1083_wine_conf_audio_dshow wave_1086_wine_conf_storage_rpc_xml wave_1084_user32_mdi_menu wave_1085_wine_conf_nls_locale wave_1092_audit45_file_sync wave_1089_wine_conf_richedit_usp10 wave_1088_audit44_core_heap_seh_vm wave_1090_wine_conf_crypto_trust_sec wave_1096_wine_conf_ucrt_msvcrt wave_1091_wine_conf_net_http_dns wave_1093_wine_conf_comctl32 wave_1087_wine_conf_quartz wave_1094_reactos_gdi_u32 wave_1098_sweep88_console_ole_iocp wave_1099_user32_ansi_subclass_text wave_1095_reactos_nt_k32_ws2 wave_1101_bo4_file_kuser_parity wave_1100_arc_aoe3_callsite_diag wave_1105_bdo_clipboard_input wave_1106_win11_shell_bugp0 wave_1104_cpython_mio_pipe_vol wave_1107_winreg_nt_reg_tx wave_1102_sweep88_ws2_dns_afd wave_1109_sweep88_ws2_sock_udp wave_1097_sweep87_gfx_mf_cng wave_1103_aion2_hw_setupdi_smbios wave_1112_aion2_builtin_rsrc wave_1110_u32_msg_hook_bdo_focus wave_1108_win11_wineisms_core wave_1115_sweep89_sh_pidl wave_1113_sweep90_gdi_job_fiber wave_1117_sweep90_u32_mdi_dlg wave_1116_bdo_clip_kbd wave_1114_win11_wineisms_w2_reparse wave_1119_win11_wineisms_wave3 wave_1111_sweep89_rpc_stg_xml_sec wave_1122_kuser_shared_data_siblings wave_1121_cpython_os_ntpath_findfiles wave_1118_sweep90_crt_ucrt_math wave_1126_msvcrt_dshow_kernelext wave_1125_bo4_uring_shlwapi_parity wave_1127_memfd_exec_shortread_siblings wave_1129_ci_werror_iphlpapi_actctx wave_1123_reactos_font_regclass_imm wave_1128_shortread_file_ntdll_rtlpath wave_1120_cpython_reactos_pipe_async_vol wave_1124_arc_ntcall_guest_stack_iat wave_1130_msvc_struct_layout_parity wave_1131_fuzz_parser_fixes wave_1132_sweep91_u32_gdi wave_1135_sweep92_comctl_lv_tv wave_1133_sweep91_wineism_ole_sec wave_1136_llvm_openssl_curl_parity wave_1138_sweep94_ws_odbc_ldap_avi_wic wave_1134_sweep92_crt_actctx_crypt_sh wave_1140_sweep91_u32_spi_polish wave_1137_winrs_winrt_hstring wave_1139_sweep93_esent_mscms_tlb_ws wave_1141_fuzz_parsers_2 wave_1144_sweep96_asn1_etw_dcomp wave_1143_go_stdlib_os_root wave_1146_sweep95_re_comctl_uia_ktm_ole wave_1142_asan_bughunt wave_1145_tsan_races wave_1148_guardpage_faults wave_1150_go_afunix_acceptex wave_1149_tsan_gp_followups wave_1151_fuzz_parsers_3 wave_1152_anticheat_wmi_net_input wave_1153_anticheat_tls_wintrust_etw_scm wave_1155_wineism_tier1_final wave_1147_ubsan_bughunt wave_1154_anticheat_seh_ldr_vm_sec wave_1156_netio_lock_contention_1 wave_1159_p2_netapi_twin_cm_bt wave_1157_p1_shell_ole_exports wave_1161_netio_pipe_iocp_uring wave_1160_vulkan_poe2_wsi wave_1163_p1_core_net_gfx_stubs wave_1164_p1_p2_final_tail wave_1165_p3_winsta_cld_vss wave_1166_p3_spool_com_url wave_1167_wayland_u32_gdi_clip_repeat wave_1158_p1_p2_rpc_dbg_esent_pdh wave_1162_p2_winrt_storage_msftedit_qmgr wave_1168_p3_crt_atl_vdmdbg_msls wave_1169_audio_pw_mf_deadlocks wave_1172_p3_spool_url_sec wave_1171_sibling_heaplock_condwait wave_1173_reg_file_crypto_com_fixes wave_1170_core_vm_sync_loader_fixes wave_1176_callback_probe_appcall_1 wave_1175_host_free_validation_1 wave_1177_callback_probe_free_2 wave_1179_s98_rpc_dbg_esent_pdh wave_1174_p3_samlib_winbio_sec wave_1180_s98_winrt_storage_d3d wave_1183_rtworkq_fiber_cb_final wave_1178_s97_netapi_bt_cm_twin wave_1182_s98_core_icu_net_sec wave_1181_s97_setup_shell_ole_ac wave_1184_s98_msftedit_win11 wave_1188_w19_udp6_schannel wave_1185_dcomp_effects_100 wave_1190_s100_fwpuclnt_apphelp wave_1191_s100_adv_pwr_misc wave_1186_dwrite_modern_100 wave_1193_s99_media_usb_shcore wave_1189_shell_com_100 wave_1194_uia_com_100 wave_1195_msctf_tsf_aion2 wave_1187_d2d1_complete_100 wave_1196_kb_ntcall_regs_file_opts wave_1197_kuser_vm_tail_hide wave_1192_s99_crypto_sppc_sign wave_1201_msgbox_caller_code wave_1200_p3_stubs_rest wave_1199_p3_stubs_snmp_net wave_1202_w21_s101_com wave_1204_w21_winrt wave_1203_w21_ui_com_tail wave_1205_game_diag_dumps wave_1207_conf_p0_crashes wave_1206_conf_regressions wave_1208_conf_p0_timeouts wave_1210_diag_callee_global wave_1209_host_vma_hide wave_1213_w22_s104_p3 wave_1212_w22_s103_ras_tapi wave_1214_debug_flight_recorder wave_1211_w22_s103_snmp_net wave_1218_w23_s105_ui_sat wave_1216_p3_nobuiltin_b wave_1215_p3_nobuiltin_a wave_1221_mt_flight_callee2 wave_1217_wineism_ntdll_sec_k32 wave_1220_p3_nobuiltin_c wave_1219_peb_crossproc_teb_flags wave_1223_wineism_ui_com wave_1222_w23_s105_core wave_1225_wineism_tail wave_1226_w24_s107_p3 wave_1227_w24_s108_p3 wave_1229_peb_post_process_init wave_1230_heap_peb_antidebug wave_1228_aoe4_veh_flood_perf wave_1224_p3_zero_empty wave_1232_p2p3_safety_nt_out wave_1231_ldr_mem_pe_diag wave_1233_hotpath_perf_debug wave_1234_vk_resize_suboptimal wave_1235_ldr_lifecycle_hooks wave_1236_kb_ntinfo_hook wave_1238_ntdll_internal_qip wave_1239_w25_s109_p3 wave_1237_conf_core_reg wave_1240_kb_rdata_diag_v2 wave_1241_w25_s110_core wave_1246_ntqobj_file_overflow wave_1244_conf_comctl_mid wave_1245_sax_file_url wave_1242_conf_user32 wave_1243_conf_k32_ntdll wave_1249_bo4_diag_hooks wave_1247_path_url_unify wave_1250_kbd_klid wave_1248_path_core_win11 wave_1251_bdo_freeze_fixes wave_1253_bo4_sigint_diag wave_1252_path_reg_winrt wave_1254_arc_ov_diag wave_1255_farever_text_input wave_1256_misc_tail_fixes wave_1257_unify_probe_utf wave_1258_unify_time_crc_pe wave_1259_unify_guid_b64 wave_1260_unify_util_polish wave_1261_arc_ov_grace wave_1262_vp_recent_sleep_diag wave_1263_sax_pos_linear wave_1264_steam_svc_exit wave_1265_vp_jmp_chain_diag wave_1266_wmi_storage_dg wave_1268_quad_data_parsers wave_1269_quad_ui_controls wave_1272_diskdev_vol_open wave_1271_zero_cost_logging wave_1274_ioctl_steam_sibs wave_1275_ncrypt_pcp_stub wave_1276_bo4_antidebug_parity wave_1277_diag_vp_sleep_chains wave_1278_reg_control_parity wave_1279_ws2_conformance wave_1281_stub_pe_text wave_1282_reg_tpm_consistency wave_1283_wininet_vk_conformance wave_1280_ssn_26100 wave_1285_sib_ntquery_probe wave_1284_sib_handles_ctx wave_1286_sib_reg_video wave_1287_gdi32_uxtheme_conformance wave_1289_reg_win11_trees wave_1288_reg_perfdata wave_1291_comctl32_conformance wave_1292_reg_hku_regf wave_1290_kernelbase_conformance wave_1293_wic_gdiplus_conformance wave_1294_display_guid_tname wave_1294_sleep_monotonic wave_1298_sid_dosdev_reg wave_1298_wait_monotonic wave_1297_msxml_conformance wave_1295_controls_parity wave_1299_win11_ac_compliance wave_1296_urlmon_netsec_conformance wave_1300_track4_audit wave_1301_ui_hardening wave_1303_track3_safety_perf wave_1302_track1_safety_abi wave_1304_msi_conformance wave_1305_edit_gdi_conformance wave_1306_urlmon_closure wave_1308_ddraw_conformance wave_1307_ntdll_conformance wave_1309_comctl32_controls wave_1310_net_crypto_conformance wave_1311_d3d_vulkan_conformance wave_1312_track1_pass2_audit wave_1314_track3_pass2_audit wave_1315_track4_pass2_audit wave_1313_track2_pass2_ddraw_ui wave_1317_track3_conformance_closure wave_1316_file_path_volume_conformance wave_1320_scrrun_scrobj_conformance wave_1319_imm32_wayland wave_1318_mf_conformance wave_1323_richedit_conformance wave_1324_track4_pass3_ddraw wave_1325_track2_pass3_winstation_cursor wave_1321_om_pipe_sync_conformance wave_1328_amstream_quartz_conformance wave_1326_track1_pass3_audit wave_1329_d2d1_dwrite_conformance wave_1322_vbscript_conformance wave_1331_msi_closure_conformance wave_1330_vm_heap_conformance wave_1333_ole32_dplayx_closure wave_1332_gdi_gdiplus_closure wave_1334_comctl32_quartz_user32_closure wave_1335_track4_pass4_opengl32 wave_1338_win32u_d3dkmt_closure wave_1327_track3_pass3_jscript_closure wave_1337_msado15_msxml3_closure wave_1339_livegame_regressions wave_1342_ui_pass4_combo_dce wave_1336_track1_pass4_console wave_1341_media_patch_closure wave_1344_siblings_handles_dshow wave_1343_track3_siblings_pass4_sax_hlink wave_1340_siblings_async_locks_xproc wave_1345_winstack_livegame_regressions wave_1347_net_crypto_heap_tp_siblings wave_1346_gfx_wsi_audio_siblings wave_1349_reg_pipe_net_dshow wave_1348_core_handles_iocp_siblings wave_1351_media_tls_p5_siblings wave_1350_core_pass5c_siblings wave_1353_heap_web_mailslot_siblings wave_1352_ui_opengl_reg_p5 wave_1354_arc_imm_apc_final wave_1361_xproc_section_sd wave_1362_bo4_isdebuggerpresent wave_1356_hunt1_net_pipe_reg wave_1357_hunt1_ui_gdi_safety wave_1360_hunt1_safety_unify_abi wave_1355_hunt1_core_perf_locks wave_1358_hunt1_media_audio_kmt wave_1359_hunt1_win11_nt_psapi wave_1363_net_http_tls_reg_sibs wave_1367_abi_probes_io_sibs wave_1364_ui_wsi_disp_sibs wave_1366_loader_seh_ctx_sibs wave_1369_arc_dual_clock wave_1371_conf_msvcirt_com wave_1365_sd_dacl_ipc_sibs wave_1368_peb_fs_kmt_io_sibs wave_1373_hunt2_perf_locks wave_1372_peb_ac_toctou_backlog wave_1370_conf_user32_ui wave_1375_net_tls_rpc_svc wave_1374b_nt_k32_sec_dbg wave_1376_media_mf_audio wave_1379_conf_urlmon_net wave_1377_gfx_com_ole_gdi wave_1378_ui_comctl_richedit wave_1374a_core_io_clocks wave_1382_p4_ui_imm_dde wave_1381_p4_nt_k32_env_eintr wave_1383_p4_net_com_media wave_1384_p4_gfx_ole_ui2 wave_1380_p4_sec_pipe_sync wave_1385_conf_script_xml wave_1387_conf_msi_shell wave_1386_conf_gdi_dwrite wave_1388_conf_crt_crypto wave_1390_vk_child_wsi wave_1391_h3b_core_locks wave_1389_conf_user32_comctl wave_1394_h3b_gdi_dwrite wave_1393_h3c_core_hotpath wave_1392_h3e_core_scale wave_1395_h3_deadlock_vk_leaks wave_1396_sib_recmutex_fl wave_1397_h3d_unify_bugs wave_1400_preexist_urlpct wave_1399_conf_shell_crt wave_1401_titania_h_tls wave_1398_h3_ui_scale_0xmm wave_1402_h4_deadlock_leak wave_1404_h4_ui_gdi_0xmm wave_1403_h4_core_io_scale wave_1407_h4_unify_poll_riff wave_1405_h4_sibs_safety wave_1406_h4_k32_crt_net wave_1408_h4_alloc_unify wave_1409_h4_tls_apc_iocp wave_1411_h4_sibs_reg_io wave_1410_h4_sibs_d2d_dshow_flush wave_1412_preexist_fixes wave_1413_conf_net_ws2 wave_1415_conf_user32 wave_1414_conf_nt_psapi wave_1416_conf_user32_dinput wave_1417_conf_kernel32 wave_1418_conf_url_setup test_hunt5_perf_scale test_hunt5_boundary wave_1419_hunt5_sync test_hunt5_vm_sync test_hunt5_hot_misc test_hunt5_com_spy test_hunt5_fd_pe_nt test_hunt5_teardown_scale test_hunt5_media_spy test_hunt5_unify_lru wave_1429_conf_ldap_print_acc_ddraw wave_1430_conf_kernel32 test_p1p2_misc_1433 test_p2_winrt_1433 test_p3_shell_1433 test_cli_tools_1433 test_missing_dlls_1433 test_dplayx_ws2_1434 test_conf_net_ldap_meta_1434 test_conf_d3d_vk_1434 test_conf_web_sec_wsd_1434 test_conf_dev_dbg_cmd_1434 test_conf_media_sapi_1434 test_conf_gfx_d3dkmt_gl_1434 test_conf_u32_dde_inp_mon_1435 test_conf_midtier_tail_1434 test_conf_smalltail_1435 test_siblings_hardening_a_1435 test_wow64_dbghelp_1435 test_siblings_hardening_d_1435 test_siblings_hardening_c_1435 test_u32_gdi_xproc_sibs_1435 test_conf_phase1_tail_1435 test_conf_phase1_bails_1435 test_user32_win_msg_1434 test_conf_k32_ntdll_psapi_1434 test_siblings_hardening_e1_1436 test_hostile_qi_a_1436 test_conf_wia_sched_advapi_1436 test_conf_combase_media_1436 test_hostile_qi_b_1436 test_marshal_sxs_wmi_sibs_1436 test_conf_menu_input_gdifont_1437 test_services_schedsvc_asn1_1437 test_conf_nls_comctl_gl_1437 test_hostile_qi_d2d_ddraw_1436 test_winrt_cmd_comctl_1437 test_hunt6_p0_io_boundary_1438 test_hunt6_wsi_crt_1438 test_hunt6_toctou_symlink_clocks_1438 test_hunt6_ws2_ntio_gdi_1438 test_hunt6_core_ntdll_perf_1438 test_hunt6_sibs_p0_b1_1438 test_hunt6_sibs_perf_abi_1438 test_hunt6_opus_p0_1439 test_conf_dinput_tail_1436 test_hunt6_wave_l_1439 test_hunt6_sibs_batch3_1438 test_hunt6_wave_m_1439 test_hunt6_wave_n_1439 test_conf_phase1_wave_o_1439 test_wave_s_conf_media_gl_1439 test_hunt6_sibs_p0_b2_1438 test_hunt6_wave_r_1439 test_wave_t_conf_win32u_wsd_1439 test_wave_p_u32_d3d9_1439 test_hunt6_dcomp_sync_com_perf_1438 test_hunt6_wave_q_1439 test_wave_u_conf_shell_cmd_1439 test_user32_clip_msg_p2_1438 test_wave_v_conf_tail_1439 test_wave_x_cow_ntdll_1439 test_wave_y_comctl_advapi_1439 test_wave_ae_k32_vm_loader_1439 test_wave_ac_u32_menu_sys_1439 test_wave_z_k32_preexist_1439 test_wave_ag_ntdll_seh_1439 test_wave_ad_u32_win_msg_1439 test_wave_aj_dinput_1439 test_wave_af_k32_ws2_1439 test_wave_ak_shell_svc_wmi_gl_1439 test_wave_ab_clis_dm_1439 test_wave_ai_ntdll_exc64_1439 test_wave_ah_p1_tail_1439 test_wave_al_psapi_mon_seh32_1439 test_wave_ao_sec_xml_sync_1439 test_wave_aq_loader_tray_1439 test_wave_am_comctl_combo_1439 test_wave_as_svc_prof_1439 test_wave_an_u32_win_msg_1439 test_wave_ap_wow64_dbg_1439 test_wave_au_ui_tail_1439 test_wave_av_shell_trust_1439 test_wave_az_ws2_1439 test_wave_ax_com_skel_1439 test_wave_ba_dbghelp_1439 test_wave_ay_auth_proc_1439 test_wave_bc_com_outer_1439 test_wave_bb_cmd_1439 test_wave_bd_rpm_vq_1439 test_wave_aw_u32_burn_1439 test_wave_be_iphlp_dns_1439 test_wave_bf_shell_vk_1439 test_wave_bi_p1_tail2_1439 test_wave_bg_p1_tail_1439 test_wave_bh_u32_sibs_1439 test_wave_bj_wow64_sxs_1439 test_wave_bl_media_1439 test_wave_bn_nt_k32_1439 test_wave_bk_net_http_1439 test_wave_bo_wmvcore_tail_1439 test_wave_bp_http_com_1439 test_wave_bq_sec_ldap_1439 test_wave_br_mdi_scroll_1439 test_wave_bm_u32_burn2_1439 test_wave_bu_dev_gfx_sys_1439 test_wave_bv_reg_stdctrls_1439 test_wave_bs_threads_rwlock_1439 test_wave_bt_dplay_sapi_mf_1439 test_wave_bw_shell_oa_re_1439 test_wave_bx_comctl_combase_ws2_1439 test_wave_bz_sec_dup_kf_1439 test_wave_cb_p1_tail_1439 test_wave_by_u32_burn3_1439 test_wave_cc_u32_aux_marshal_1439 test_wave_ca_mf_dinput_1439 test_wave_cd_dwp_kbdus_1439 test_wave_ch_ns_blocked_sibs_1439 test_wave_cg_mfplat_1439 test_wave_ce_ddraw_reg_1439 test_wave_cf_dbg_d3dkmt_1439 test_p2_p4_doc_stubs_1440 test_p2_i386_ws2_ctrl_ddraw_1440 test_p2_com_mf_wmv_1440 test_p2_com_dshow_1440 test_p2_com_winrt_1440 test_p2_i386_loader_aslr_1440 test_p2_com_shell_script_1440 test_p2_i386_media_p0_1440 test_p2_mshtml_w1_1440 test_p2_i386_net_sec_1440 test_p2_i386_winmm_msi_1440 test_p2_p4_tail_w1_1440 test_p2_ieframe_w1_1440 test_ieframe_paint_1440 test_p2_i386_pack_sibs_1440 test_p2_i386_gfx_d3dkmt_1440 test_p2_p4_tail_w2_1440 test_p2_i386_core_burn_1440 test_p2_p4_tail_w3_1440 test_p2_i386_misc_burn_1440 test_p2_p4_tail_w4_1440 test_p2_i386_urlmon_shell_1440 test_p2_i386_peb64_sibs_1440 test_p2_com_notimpl_w2_1440 test_p2_com_notimpl_w3_1440 test_p2_com_notimpl_w4_1440 test_p2_com_notimpl_w5_1440 test_p2_unit_triage_1440 test_p2_com_notimpl_w6_1440 test_p2_winrt_uwp_edge_1440 test_p2_mshtml_w2_dom_1440 test_p2_ole32_moniker_1440 test_p2_conhost_tty_heap_1440 test_p3_ring0_boundary_1440 test_p3_eac_battleye_1440 test_p3_drm_integrity_1440 test_p5d_pipewire_audio_1440 test_p5b1_wayland_desktop_1440 test_p2_mf_evr_edge_1440 test_p4_peripherals_1440 test_p5b2_cups_devchange_1440 test_p6c_dstorage_1440 test_p6b_pfr_rm_fs_1440 test_p2_mshtml_w3_1440 test_p6a_oauth_cred_webauthn_1440 test_p5a_wayland_hdr_vrr_dpi_1440 test_p6e_bt_upnp_mdns_1440 test_p5c_hwvideo_capture_1440 test_p6d_mods_locale_1440 test_p7a_gpu_compute_1440 test_p7f1_seq_fuzz_core_1440 test_p7f2_seq_fuzz_sec_1440 test_p7m_realworld_matrix_1440 test_p7b_hybrid_nvapi_gamescope_1440 test_p2_mshtml_w4_1440 test_p7f3_seq_fuzz_tail_1440 test_p7p_packaging_prefix_1440 test_p2_conf_reg_1440 test_p7_win11_fuzz_parity_1440 test_p7f6_seq_fuzz_kern_data_1440 test_p7f5_seq_fuzz_ui_img_1440 test_p7f4_seq_fuzz_gaps_1440 test_p7f_san_fixes_1440 test_apiset_local_ucrt_1440 test_arc_ulw_paint_1440 test_veh_fastpath_1440 test_wwm_layered_clickthrough_1440 test_ww_dup_access_1440 test_perf_storm_seh_vm_1440 test_perf_storm_sync_ipc_1440 test_perf_storm_loader_io_1440 test_perf_storm_ui_com_1440 test_perf_storm_runtime_1440 test_perf_storm_assets_text_1440 test_perf_storm_ui_media_ole_1440 test_perf_storm_present_1440 test_heap_4k_tcache_1440 test_opt_reg_rwlock_1440 test_opt_sync_dup_ntq_1440 test_gdi_blt_lock_stress_1440 test_fs_ci_cache_1440 test_opt_vm_alloc_prot_1440 test_aion2_hotplug_clamp_1440 test_perf_storm_wayland_wsi_1440 test_opt_u32_com_ldr_1440 test_opt_ws2_select_1440 test_perf_storm_pipe_async_1440 test_io_teardown_1440 test_nt_openif_race_1440 test_media_overread_1440 test_secureboot_once_1440 x64_thunk_dispatch_1440 test_audio_lock_faults_1440 lockwait test_opt_env_bcrypt_tp_1440 test_http_curl_share_mt_1440 test_perf_storm_proc_net_wmi_1440 test_ww_layered_noredir_1440 test_sec_read_twice_1440 test_sd_refused_1440 test_opt_gdiplus_font_text_1440 test_opt_startup_exports_1440 wave_1440_media_lock_faults test_file_saves_1440 test_user32_controls_1440 test_perf_storm_net_fs_ldr_1440 test_ws_tls_duplex_1440 test_schannel_fault_1440 test_cryptdll_finish_1440 test_acm_streams_1440 test_ws_channel_end_1440 test_ldap_shared_1440 test_small_batch1_1440 test_registry_save_1440 test_cert_store_save_1440 test_cryptmsg_threads_1440 test_distrust_unreadable_1440 test_fix_services_1440 test_thread_times_1440 test_http_cookies_1440 test_mshtml_https_1440 test_winhttpws_keys_1440 test_live_lists_1440 test_read_twice_1440 test_gdi_guest_memory_1440 test_small_batch2_1440 test_frame_trace_1440 test_trace_budget_1440 test_dcomp_alpha_1440 remote_threads_1440 test_segment_registers_1440 test_reg_lists_1440 test_sd_kept_1440 test_dir_creator_1440 test_sd_ports_1440 test_sd_files_1440 test_suspend_after_unwind_1440 test_context_flags_1440 test_thread_profiling_1440 test_vk32_layout_1440 test_crypto_threads_1440 test_term_locks_1440 remote_state_1440 test_dwrite_reads_1440 test_held_files_1440 test_stack_growth_1440 test_vm_free_unlocked_1440 test_main_stack_1440 test_ansi_paths_1440 test_cancel_stop_1440 test_crt_numbers_1440 com_server_state_1440 test_kernel_loader_1440 test_ldap_rows_1440 test_message_queue_1440 callback_exceptions_1440 test_embedded_paint_1440 test_console_input_1440 test_data_loss_1440 handle_list_1440 test_many_handles_1440 test_rename_handle_1440 test_idle_clock_1440 test_idle_threads_1440 test_clocks_1440 test_ws_rows_1440 test_ws_security_1440 test_winhttprequest_redirect_1440 test_winhttprequest_protocols_1440 test_tls_revocation_1440 test_socket_security_1440 test_net_state_1440 test_heap_threads_1440 test_log_silent_1440 test_stack_layout_1440 test_locked_reads_1440 test_font_lists_1440 wave_1440_control_callbacks test_list_bars_1440 test_sound_mix_1440 test_xaudio_engine_1440 test_sound_wake_1440 test_rswap_ended_1440 test_covered_paint_1440 test_gl_picture_1440 test_readers_1440 test_start_files_1440 test_const_core_1440 test_ini_version_1440 test_ini_long_1440 test_const_media_1440 test_small_objects_1440 test_clipboard_1440 test_window_messages_1440 test_stream_reads_1440 test_rpc_security_1440 test_access_lists_1440 test_heap_big_1440 test_start_steam_1440 test_devices_1440 test_disk_full_1440 test_short_names_1440 test_copy_speed_1440 test_process_start_1440 test_sockets_1440 test_registry_speed_1440 test_suspend_1440 test_name_server_1440 test_pool_1440 test_pool_close_1440 test_fiber_switch_1440 test_embedded_windows_1440 test_com_proxies_1440 test_session_start_1440 test_first_write_1440 test_pipes_1440 test_controllers_1440 test_path_strings_1440 test_media_clock_1440 test_players_1440 test_folders_1440 test_named_objects_1440 test_video_codecs_1440 test_gdi_locks_1440 test_fix_kernel_exports_1440 test_fix_exports_1440 test_dll_headers_1440 test_ww_answers_1440 test_heap_search_1440 test_sound_callbacks_1440 test_messages_1440 test_wheel_paint_1440 test_com_classes_1440 test_zones_1440 com_wait_1440 test_com_sent_1440 test_picture_1440 test_setup_wmi_1440 test_bits_1440 test_script_speed_1440 test_nt_calls_1440 test_graphs_1440 test_loader_speed_1440 test_tls_1440 test_locked_reads_2_1440 test_tokens_1440 test_script_objects_1440 test_wininet_1440 test_sent_messages_1440 test_file_sharing_1440 test_nt_files_1440 test_crt_answers_1440 test_sound_back_1440 test_addresses_1440 test_heap_answers_1440 test_heap_cost_1440 test_thread_memory_1440 test_thread_end_1440 test_timer_waits_1440 test_file_dates_1440 test_ports_1440 test_loaded_modules_1440 test_wwm_log_1440 test_image_bytes_1440 test_storage_loss_1440 test_jobs_1440 test_script_limits_1440 test_big_folders_1440 test_pads_1440 test_pads_feel_1440 test_env_start_1440 test_sound_lost_1440 test_loader_2_1440 test_crt_files_1440 test_hot_calls_1440 test_dinput_replug_1440 test_name_calls_1440 test_told_version_1440 test_told_version10_1440 wave_906_win10 test_debug_answers_1440 test_wake_order_1440 test_conf_b_1440 test_uring_1440 test_lists_1440 test_file_close_1440 test_affinity_1440 test_split_unwind_1440 test_win_ids_1440 test_cpu_topology_1440 test_page_race_1440 test_view_others_1440 test_crt_buffer_1440 test_curdir_1440 test_fiber_stack_1440 test_exit_twice_1440 test_loader_3_1440 test_sockets2_1440 test_gl_current_1440 test_sound_clock_1440 test_thread_cost_1440 test_event_share_1440 test_fp_unmasked_1440 test_crt_env_1440 test_activation_1440 test_present_unseen_1440 test_pads_raw_1440 test_heap_grow_1440 test_loader_search_1440 test_registry_users_1440 test_pipe_whole_1440 test_pipe_ends_1440 test_dsound_pos_1440 test_breakpoints_1440 test_crt_forbidden_1440 test_crt_refused_1440 test_crt_unasked_1440 test_processes_1440 test_suspend_debug_1440 test_vm_places_1440 test_file_attrs_1440 test_install_data_1440 test_env_rundir_1440 test_once_locks_1440 test_processes_2_1440 test_registry_answers_1440 test_tools_data_1440 test_hotplug_1440 test_nt_answers_1440 test_window_geom_1440 test_pipe_bytes_1440 test_schannel_renegotiate_1440 test_port_end_1440 test_power_1440 test_dwm_glass_1440 test_huge_files_1440 test_deco_1440 test_view_cut_1440 test_mvproc_1440 test_dcomp_gfx_1440 test_monitors_1440 test_ww10_1440 test_one_copy_1440 test_wwm_vm_1440 test_audio_fx_1440 test_vk_present_1440 test_xinput_batch_1440 test_pc1_doc_1440 test_ffmpeg_asm_1440 test_start_perf_1440 test_kwin_surface_1440 test_aion2_vm_1440 test_com_marshal_1440 test_dinput_hid_1440 test_tlsc_heap_msi_1440 test_sec8_tokens_1440 test_media_sync_1440 test_gfx_d3d_gdi_1440 test_vbscript_loops_1440 test_export_speed_1440 test_file_ops_1440 test_net_sockets_1440 test_crt_dbghelp_1440 test_spawn_life_1440 test_pipes_iocp_1440 test_audio_legacy_1440 test_focus_xproc_1440 test_input_xproc_1440 test_portal_ui_1440 test_h7_audio_stab_1440 test_h7_vm_perf_1440 test_services_startup_1440 test_h7_net_sock_1440 test_h7_sync_d3dkmt_1440 test_h7_pipe_cancel_1440 test_h7_gfx_d2d_1440 test_h7_sigbus_oom_1440 test_h7_http_rpc_1440 test_h7_media_dshow_1440 test_h7_unify_drift_1440 test_h7_core_p2_perf_1440 test_h7_input_xmm_1440 test_h7_susp_sec_misc_1440 test_proton_crypto_1440 test_launcher_web_mf_1440 test_installers_wmi_1440 test_loader_actctx_nls_1440 test_console_tty_1440 test_cmd_conpty_mailslot_1440 test_rpc_impersonate_1440 test_window_perf_clip_1440 test_sec_acls_shell_1440 test_bits_webservices_1440 test_gamma_1440 test_core_h7_cleanup_1440 test_media_dlls_wmv_1440 test_net_crypto_sspi_1440 test_com_dataloss_1440 test_gaming_sync_p3_1440 test_aion2_live_1440 test_seh_avx512_1440 test_user32_idle_cbk_1440 test_heap_locks_unify_1440 test_startup_perf_p3_1440 test_vm_hbroker_p2p3_1440 test_win11_ordinals_1440 test_tokens_lua_1440 test_unify_cleanup_1440 test_aion2_ft_perf_1440 test_gfx_mf_p2p3_1440 test_vm_start_1440 test_ordinals_iso_1440 test_startup_oom_1440 test_media_xinput_1440 test_crt_tp_pipe_1440 test_mem_isolation_1440 test_hook_bypass_1440 test_h8_w2d_abi_bits_1440 test_h8_w2a_cbk_drain_1440 test_h8_w1a_gfx_1440 test_t3_w1f_netsec_1440 test_t3_w2b_reggpu_1440 test_crtr1b_fullpath_1440 test_h8_w1c_dircache_ipc_1440 test_pipe_crs1_tpn7_1440 test_w2e_nls_fetch_1440 test_h8_w1b_sync_iocp_xmm_1440 test_h8_w2b_rpc_sec_1440 test_h8_w1d_media_teardown_1440 test_h8_w2c_crypto_mmap_1440 test_h8_w3c_hid_cp_con_1440 test_h8_w4c_ldr_ntdll_fs_1440 test_h8_w4d_audiokeep_1440 test_hook_bypass_p2_1440 test_h8_w3b_pipe_ws2_net_1440 test_h8_w5a_perf_unify_1440 test_h8_w3d_opc_y2038_com_1440 test_h8_w5c_tz_tp_guid_1440 test_h8_w4a_fair_clk_conpty_1440 test_h8_w4b_pipe_vdso_1440 test_h8_w5b_bytelock_errno_1440 test_h8_w4a_scm_rights_1440 test_h8_w3a_handle_aba_1440 test_h9_w1a_d3dcompiler_1440 test_h9_w1e_worker_deadlocks_1440 test_h9_w1b_x3d_xmm_vk_1440 test_fix_t3_pipe_reg_1440 test_h9_w1d_input_abi_clk_1440 test_h9_w2e_richedit_sql_cfb_1440 test_h9_w2d_mf_deadlocks_1440 test_h9_w3d_crypt_msi_1440 test_h9_w1c_startup_loader_1440 test_h9_w2c_dwrite_1440 test_h9_w3c_dshow_io_1440 test_h9_w3b_audio_dsp_div_1440 test_fix_t3_int3_rest_1440 test_h9_w3a_xmm_gdi_wl_1440 test_h9_w4b_spool_dbus_1440 test_h9_w4a1_com_lock_1440 test_backlog_p1_perf_1440 test_fix_t3_act_midi_1440 test_thd1_prace2_1440 test_backlog_gaming_1440 test_h9_w2b_d2d1_1440 test_h9_w2a_handle_aba_1440 test_h9_w4a2_mf_com_1440 test_fix_t3_va_vk_1440 test_pic1a_gdi_blit_1440 test_p1_cfb_w18_1440 test_bdo_crt_perf_1440 test_wwm_sock_lfh_1440 test_p2_se2_rem_1440 test_frame_trace_perf_1440 test_p2_sh_ws_zm_snu3_1440 test_p2_ef_eg_errors_1440 test_p2_sd207_sec_1440 test_p2_6b_wl_commit_1440 test_p2_wh1_own8_1440 test_p1_sv1_ts1_1440 test_h9_w5a1_com_probe_1440 test_h9_w5a2_com_probe_1440 test_p2_heap_prot_1440 test_p2_mm1_tl_1440 test_p1_kr35_write_through_1440 test_p2_own3_user32_1440 test_p2_own4_gdi_1440 test_p2_mxv9_logic3_1440 test_p2_own8_ws2_1440 test_p1_fl1b_sibs_1440 test_p2_rwp29a_i386_wait_ctx_1440 test_deadlock_wasapi_cap_1440 test_h10_w1a_gfx_1440 test_h10_w1c_web_1440 test_h10_w1d_storage_1440 test_p2_tl_mfsinks_1440 test_p2_sv11_sch_1440 test_h10_w1b_media_1440 test_p2_batch6_reg_1440 test_h10_w1h_shell_1440 test_h10_w2a_d2d_1440 test_h10_w1g_ui_1440 test_h10_w2b_controls_1440 test_h10_w2d_ole32_1440 test_p2_own1_proc_1440 test_h10_w1e_core_1440 test_h10_w1f_core_io_1440 test_h10_w2e_msi_1440 test_h10_w3a_sys_1440 test_h10_w3c_core_p2_1440 test_h10_w3d_dw_d2d_1440 test_tl_mfclock_1440 test_h10_w3b_audio_xmm_1440 test_h10_w3e_gdi_vk_1440 test_h10_w3h_crypt_1440 test_h10_w3f_web_cb_1440 test_h10_w2c_net_mf_1440 test_h10_w3g_wic_scr_1440 test_p4_siblings_1440 test_h10k11_sib_map_1440 test_h11_w1a_sec_1440 test_h11_w1b_shlwapi_1440 test_h11_w1c_combase_1440 test_h11_w1d_rpc_dlg_1440 test_h11_w1e_winmm_imm_1440 test_h11_w1f_gpu_aud_1440 test_h11_w1g_seh_crt_1440 test_h11_w1h_dwm_ptr_1440 test_h11_w1j_ncrypt_adv_1440 test_h11_w1i_mshtml_1440 test_h11_w3b_vhd_net_1440 test_h11_w3a_msi_ole_1440 test_h11_w2b_p2_sats_1440 test_h11_w2c_p3p4_sat_1440 test_h11_w2a_u32_xproc_1440 test_h10_p4_polish_1440 test_h11_sibs_a_1440 test_h11_w2f_msvcrt_p2_1440 test_h11_w3c_crt_p2_1440 test_h11_w3d_shl_com_1440 test_h12_w1a_http_sql_1440 test_h12_w1b_cfg_net_1440 test_h12_w1c_snmp_dns_1440 test_h12_w1d_prnt_ads_1440 test_h12_w1e_msvcirt_asn_1440 test_h12_w1f_shell_prop_1440 test_h11_w2e_wmi_cert_1440 test_h12_w2a_ddraw_1440 test_h12_w2b_msctf_1440 test_h12_w2c_uia_1440 test_h12_w2d_w32u_gdi_1440 test_h12_w2e_ui_ctrl_1440 test_h12_w3a_dshow_1440 test_h12_w4a_dbghelp_1440 test_h12_w4b_ldr_vm_1440 test_h12_w4c_heap_misc_1440 test_h11_w2d_gpu_xmm_1440 test_h11_p4_sibs_1440 test_opus_p4_unify_1440 test_h12_w5b_tail_p1_1440 test_h12_w5c_usp_dpa_1440 test_h12_w5d_orpc_sam_1440 test_h12_w5a_gaming_1440 test_h12_w5b2_shcore_1440 test_h12_w3b_mf_wmv_1440 test_h12_w3c_avi_dmus_1440 test_h13_w1a_vulkan_1440 test_h13_w1b_dcomp_wl_1440 test_h13_w3b_winsock_1440 test_h13_w3c_file_io_1440 test_h13_w3e_wininet_1440 test_h13_w1c_gl_mfdxgi_1440 test_h13_w2a_audio_1440 test_h13_w3a_tp_fiber_1440 test_h13_w3d_ntdll_k32_1440 test_h13_w4a_dshow_cut_1440 test_h13_w4b_rtworkq_1440 test_h13_w4c_mf_dxva_1440 test_h13_w4d_winmm_1440 test_h13_w5a_d2d_dw_1440 test_h13_w5b_menu_u32_1440 test_h13_w5c_wic_gdi_1440 test_opus_wmi_mshtml_1440 test_h13_w2b_input_1440 test_h13_w6a1_vm_sync_1440 test_h13_w6a3_fs_reg_1440 test_h13_w6b1_scanf_eh_1440 test_h13_w6b2_cp_mbcs_1440 test_h13_w6b3_str_io_1440 test_h13_w6c1_ddraw_1440 test_h13_w6c2_d3dc_gpu_1440 test_h13_w6c3_dsnd_ocl_1440 test_h13_w6c4_app_wer_1440 test_h13_w7a_crypt1_1440 test_h13_w7b_crypt2_1440 test_h13_w7c_dns_net_1440 test_h13_w7d_rpc_1440 test_h13_w8a_com_mar_1440 test_h13_w8b_ole_aut_1440 test_h13_w8c_sh_wrt_1440 test_h13_w8d_ctl_con_1440 test_h13_w9a1_svc_1440 test_h13_w9a2_gdi_1440 test_h13_w9b1_msi_p0_1440 test_h13_w9b2_url_sh_1440 test_h13_w9b3_web_1440 test_h13_w9b4_lnch_1440 test_h13_sib_pack1_1440 test_h13_w6a2_nt_proc_1440 test_h13_w10a2_rtl_pwr_1440 test_h13_w10a3_gdi_sec_1440 test_h13_w10b1_p4com_1440 test_h13_w10b2_hlink_1440 test_h13_w10b3_mshtml_1440 test_h13_w10c1_mapi_cab_1440 test_h13_w10c2_ndr_snmp_1440 test_h13_w11a1_abi_sec_1440 test_h13_w11a3_misc_nt_1440 test_bodycam_gdi_present_1440 test_h13_sib_pack4_1440 test_h13_final_mf_mar_1440 test_h13_w10a1_ses_mf_1440 test_h13_w11b1_ws_ndr_1440 test_h13_w11b3_sh_ole_1440 test_h13_w11b4_ui_ctl_1440 test_h13_w11c1_p0_sat_1440 test_h13_w11c2_p4_sat_1440 test_h13_w11c3_p3_nb_1440 test_h13_w11_def1_1440 test_h13_sib_pack3_1440 test_battlebit_mp4_1440 test_h13_w11b2_gdip_dw_1440 test_h13_w11c4_ze_ui_1440 test_h13_w11c5_tail_1440 test_h13_sib_pack2_1440 test_sib_layered_1440 test_sib_unwind_1440 test_sib_com_ole_1440 test_sib_com_media_1440 test_sib_loader_vk_1440 test_sib_net_http_1440 test_sib_gditext_str_1440 test_h13_w11a2_sys_rt_1440 test_sib_nonlaa_core_1440 test_sib_io_fifo_1440 test_sib_io_core_1440 test_sib_post106_1440 test_sib_com_nx_1440 test_sib_post107_1440 test_newworld_http_1440 test_bbit_mft_sibs_1440 test_sib_wmv_p4_1440 test_h14e_ldrnt_1440 test_h14f_schan_1440 test_h14b_gdi_1440 test_h14b_ddraw_1440 test_h14c_winmm_1440 test_h14_toctou_1440 test_h14a_vkwl_1440 test_h14b_u32win_1440 test_h14b_dcompgl_1440 test_h14b_d3d10_1440 test_h14c_xaudio2_1440 test_h14c_dsound_1440 test_h14d_u32in_1440 test_h14d_dinput_1440 test_h14e_tpiocp_1440 test_h14_oomgfx_1440 test_h14_oomcry_1440 test_h14_dplaymm_1440 test_h14_syscbk_1440 test_h14i_dbg_1440 test_h14f_ws2_1440 test_h14k_uspgdip_1440 test_h14g_mfext_1440 test_h14k_imeui_1440 test_h14g_dstorage_1440 test_h14i_secreg_1440 test_h14j_oleaut_1440 test_h14k_shell_1440 test_h14l_nethw_1440 test_h14h_k32_1440 test_h14f_http_1440 test_h14h_ntdll_1440 test_h14k_ctrls_1440 test_h14l_svcmsi_1440 test_h14j_ole32_1440 test_h14i_crt_1440 test_h14g_mfcore_1440 test_h14k_shext_1440 test_h14g_dshow_1440 test_h14j_rpcwinrt_1440 test_h14l_webxml_1440 test_h14_p111f_1440 test_h14_sibb_1440 test_h14_p112f_1440 test_h14_p6a_uigdi_1440 test_h14_siba4a_1440 test_h14_p6d_sys_1440 test_h14_p6a_shurl_1440 test_h14_p6c_db_1440 test_h14_p6a_webms_1440 test_h14_p113t_1440 test_h14_sibp6_p1_1440 test_h14_sibs6c_1440 test_h14_p6b_d2d_1440 test_h14_sibs6g_1440 test_h14_p6b_cry1_1440 test_h14_p6b_med_1440 test_h14_p6b_sec2_1440 test_h14_p6c_rem_1440 test_h14_sib_rem_1440 test_h14_sib_p0_1440 test_h14_sibs6n_1440 test_h14_p6c_core_1440 test_h14_p115s6_1440 test_h14_p115p0_1440 test_h14_p116s_1440 test_sib_uo_1440 test_h15f_netfs_1440 test_h15b_d2d_1440 test_h15d_input_1440 test_h15e_ldr_1440 test_h15a_vkwl_1440 test_h15c_aud_1440 test_h15e_vm_1440 test_sib_h15_s8b_1440 test_sib_h15_a_1440 test_h15c_ds_1440 test_h15c_mf_1440 test_h15h_cry_1440 test_h15h_sec_1440 test_h15j_crt_1440 test_t3_core_1440 test_h15i_u32_1440 test_h15i_shl_1440 test_h15g_ui_1440 test_h15l_wws_1440 test_h15k_gpwic_1440 test_h15n_a_1440 test_h15l_dom_1440 test_h15m_net_1440 test_h15l_scr_1440 test_h15m_med_1440 test_h15k_ui_1440 test_h15o_a_1440 test_h15b_win_1440 test_h15p_b_1440 test_sib_h15_p46b_1440 test_sib_h15_p46a_1440 test_t3_d2dp_1440 test_h15m_com_1440 test_h15p_a_1440 test_sib_h15_p5a_1440 test_t3_gpu_1440 test_nw_eac_hooks_1440 test_t3_mfds_1440 test_h15_defp4_1440 test_h15_iocp_hdr_1440 test_h15g_com_1440 test_h15n_b_1440 test_h15o_b_1440 test_h15_cln_a_1440 test_h15_cln_b_1440 test_h15_cln_c_1440 test_susp_yield_1440 test_h15_cln_g_1440 test_h15_cln_e_1440 test_h15_cln_d_1440 test_h16b_gfx_1440 test_com_fast_1440 test_h15_cln_f_1440 test_h16a_vk_1440 test_h16d_inp_1440 test_hades_fs_1440 test_hades_hid_1440 test_h16_marshal_1440 test_h16h_sec_1440 test_h16e_core_1440 test_h16f_net_1440 test_h16c_aud_1440 test_h16b_d2d_1440 test_h16c_med_1440 test_h16j_crt_1440 test_nw_perf_crt_1440 test_h16g_com2_1440 test_h16g_com1_1440 test_h16_sib_sp_1440 test_h16f_pipe_1440 test_h16_sib_nx_1440 test_h16c_med2_1440 test_h16_sib_core_1440 test_h16_sib_mal_1440 test_bodycam_hooks_1440 test_nw_vm_1440 test_h16_frames_1440 test_h16_abi_str_1440 test_h16i_shl_1440 test_h16_urlmon_sh_1440 test_h16k_wic_1440 test_h16m_ado_1440 test_h16m_dmus_1440 test_h16l_xml_1440 test_h16k_dw_1440 test_h16l_dom_1440 test_h16l_web_1440 test_h16_sib_p126_1440 test_h16nop_com_1440 test_h16_condwait_1440 test_h16_rawcb_1440 test_h16op_gpu_1440 test_h16_p6sat_1440 test_h16_sib_shl_1440 test_h16_sib_mf_1440 test_h16_rodata_1440 test_h16_hdlcb_1440 test_h16_sibu32_1440 test_nw_ff25_thunks_1440 test_h16_sat2_1440 test_h16_winrt_1440 test_h16_sib_seh_1440 test_h16_mf2_1440 test_h16_orpc_1440 test_h16_rodui_1440 test_h16_rodsec_1440 test_h16_rodgfx_1440 test_sigq_suspend_1440 test_nw_perf_k32_1440 test_ananicy_icon_1440 test_h17_game1_1440 test_h17_hiddc_1440 test_h17_objmm_1440 test_h17_aecore_1440 test_open_sibs_1440 test_h16_hdrs_1440 test_h16_p6cf_1440 test_p128_postio_1440 test_p128_sibtail_1440 test_arc_wvt_1440 test_fcap_pepdb_1440 test_h16_sib_p127_1440 test_h16_rodmf_1440 test_h17_medaud_1440 test_h17_netvk_1440 test_h17_aemed_1440 test_h17_ktmwrt_1440 test_h17_p5ui_1440 test_h17_ibtail_1440 test_h17_incscr_1440 test_h16_p6cj_1440 test_p128_dwdml_1440 test_p128_webui_1440 test_p128_rodsat_1440 test_p128_drmmsi_1440 test_alim_vmgfx_1440 test_alim_xwxml_1440 test_alim_txttbl_1440 test_alim_envldr_1440 test_p130_wrtal_1440 test_alim_subtbl_1440 test_hades_ctrl_map_1440 test_aion2_dbgcore_1440 test_sigq_iocp_1440 test_alim_tebxw_1440 test_h17_synchdl_1440 test_h17_mapiui_1440 test_h17_sehtail_1440 test_h17_hdlflg_1440 test_p132_fcapp_1440 test_p132_oleinst_1440 test_h17_uid2d_1440 test_alim_mfgdi_1440 test_rtwq_geom_1440 test_alim_crrpc_1440 test_p133_gdwrite_1440 test_p133_clipsvc_1440 test_alim_olexml_1440 test_dxsetup_inst_1440 test_dxsetup_dlg_1440 test_aion2_stubs_1440 test_h18_vkwsi_1440 test_h18_vmac_1440 test_h18_inpxa_1440 test_h18_nettp_1440 test_h18_filesync_1440 test_p131_k32m_1440 test_p133_uiaweb_1440 test_h18_comwrt_1440 test_h18_seccry_1440 test_h18_shlweb_1440 test_h18_oomgdi_1440 test_h18_gfxctl_1440 test_alim_w32a_1440 test_h18_oleiid_1440 test_h18_secvmp1_1440 test_h18_msiadv_1440 test_p135_cfblnk_1440 test_p135_msigfx_1440 test_stk64k_cli_1440 test_stk64k_p2u_1440 test_stk64k_p1_1440 test_dxsetup_line_1440 test_p4story_xa2mta_1440 test_h18_xmlrtf_1440 test_p137_stk64k_1440 test_p136_k32file_1440 test_stk64k_p2c_1440 test_p136_supnet_1440 test_clip_paste_1440 test_h19_commta_1440 test_p136_urluia_1440 test_h19_gfxvk_1440 test_h19_coreac_1440 test_p132_mfaud_1440 test_h18_mfaud_1440 test_h18_crycap_1440 test_h18_gdipa19_1440 test_p135_netodbc_1440 test_p135_olecry_1440 test_h18_gfxcap_1440 test_h18_webws2_1440 test_h19_meddw_1440 test_h19_post138a_1440 test_h19_post138b_1440 test_h19_post139a_1440 test_s119_wave1_1440 test_p4story_disp_byref_1440 test_s119_wave2_1440 test_sib_fifo_open_p1_1440 test_sib_elided_malloc_p1_1440 test_sib_fifo_h19p2_1440 test_post140_h19_fifo_1440 test_post141_mopup_1440 test_s120_wsa_sync_1440 test_s119_wave3_1440 test_s120_shl_url_aud_1440 test_sib_disp_byref_b3_1440 test_sib_disp_byref_b4_1440 test_gdi_text_clobber_1440 test_sib_disp_byref_b1_1440 test_sib_disp_byref_b2_1440 test_s121_wsa_sync_1440 test_s121_fs_reg_env_1440 test_s120_e_net_cry_1440 test_s121_prof_gditext_1440 test_s120_e_u32_com_1440 test_s120_d_ole_re_1440 test_sib_partial_p2_1440 test_s121_nt_iocp_1440 test_s121_u32_misc_1440 test_s120_gdi_ui_ctl_1440 test_gdi_s120_s121_1440 test_sib_partial_gdip_1440 test_golden_reds_p0_1440 test_s122_net_cry_1440 test_s122_nls_msi_1440 test_s122_u32_comctl_1440 test_s122_gdip_wic_1440 test_s123_w1_reg_1440 test_s123_w4_sh_gdi_1440 test_s123_w6_mf_path_1440 test_s123_w3_pipe_k32_1440 test_s124_w1_crt_1440 test_s124_w4_pdh_dns_1440 test_s123_w2_com_ole_1440 test_s124_w2_sec_dpapi_1440 test_s124_w5_hid_odbc_1440 test_s124_w6_ui_sys_1440 test_s123_w5_nt_file_1440 test_s124_w3_psapi_1440 test_h20_s1_core_p1_1440 test_h20_s2_gfx_p1_1440 test_h20_s3_ui_p0_1440 test_h20_s5_net_p0_1440 test_h20_s6_media_p0_1440 test_h20_s4_com_p0_1440 test_s125_w4_k32_rtl_1440 test_s125_w6_nt_file_1440 test_s125_w3a_sec_ldr_1440 test_h20_s6_misc_p1_1440 test_h20_s5_cry_p2_1440 test_s125_w5_k32e_dpi_1440 test_s125_w3b_s4a_1440 test_h20_s5_sec_p2_1440 test_h20_s5_net_p2_1440 test_h20_s1_core_b_1440 test_h20_s1_core_c_1440 test_h20_s3_ui_p2_1440 test_h20_s6_p1b_1440 test_h20_s4_p2b_1440 test_s125_w1_gdi_1440 test_h20_s2_wl_disp_1440 test_s125_w2_sh_cab_1440 test_h20_s1_core_d_1440 test_h20_s6_rodata_1440 test_golden_reds_p156_1440 test_s126_w1_1440 test_s126_w3_post158_1440 test_s127_w1_1440 test_sib_oom_a_1440 test_sib_unwind_b_1440 test_sib_oom_c_1440 test_post159_p1_1440 test_post159_com_1440 test_sib_str_cpp_1440 test_sib_util_p2_1440 test_s128_s129_w1_1440 test_s127_s129_w2_1440 test_sib_str_util_1440 test_h21_s5_p0_sec_1440 test_h21_s6_p0_stack_1440 test_h21_s3_p0_ui_1440 test_h21_s6_p1_rodata_1440 test_h20_s6_caps_1440 test_h20_s2_gfx_p2_1440 test_h21_s6_p0_media_1440 test_s130_h21_s1_core_1440 test_h21_s2_p1_gfx_1440 test_h21_s1_stack_1440 test_h21_s4_p1_rodata_1440 test_p4story_wininet_seek_1440 test_h21_s4_p0_com_1440 test_s131_h21_misc_w1_1440 test_s132_w1w2_1440 test_h21_s3_p1_ui_1440 test_h21_s5_p1_net_1440 test_h21_s6_p1_caps_1440 test_h21_s4_p2_locale_1440 test_h21_s1_p1_util_1440 test_h21_s5_p2_caps_1440 test_newworld_frametrace_1440 test_newworld_vm_perf_1440 test_h21_s4s6_tail_1440 test_h21_s3_p2_ui_1440 test_h21_s2s4_s133w1_1440 test_s131_s132_golden_1440 test_s132_s133_close_1440 test_sib_wininet_w2_1440 test_sib_winhttp_httpapi_1440 test_s134_w1_1440 test_h21_s2_close_1440 test_stubs_p0_w1_1440 test_s135_w1_1440 test_stubs_p0_w3_1440 test_stubs_p0_w4_1440 test_h21_final_ft_msi_1440 test_sib_http_urlmon_1440 test_newworld_input_perf_1440 test_stubs_p0_w2_1440 test_s135w34_s136w1_1440 test_stubs_p1_w1_1440 test_sib_try_alloc_o2_1440 test_teb_shell_reds_1440 test_stubs_p0_w6_1440 test_stubs_p1_w3_1440 test_stubs_p1_w2_1440 test_sib_vulkan_probes_1440 test_stubs_p1_w4_1440 test_stubs_p0_w5_1440 test_s137_s139_net_1440 test_stubs_p1_w7_1440 test_stubs_p1_w6_1440 test_stubs_p1_w8_1440 test_stubs_p1_w10_1440 test_stubs_p1_w9_1440 test_stubs_p1_w12_1440 test_stubs_p1_w11_1440 test_stubs_p1_w5_1440 test_p0_final_s141_1440 test_stubs_p2_w1_1440 test_stubs_p2_w2_1440 test_stubs_p1_w13_1440 test_stubs_p2_w3_1440 test_stubs_p2_w4_1440 test_stubs_p2_w5_1440 test_ntdll_body_jmp_1440 test_bodycam_eos_1440 test_s145_reds_tail_1440 test_stubs_p2_w6_1440 test_stubs_p2_w7_1440 test_stubs_p2_w8_1440 test_stubs_p2_w9_1440 test_s147_w1_1440 test_battlebit_menu_1440 test_s147_w2_1440 test_s148_w1_1440 test_s148_w2_1440 test_cmdline_fullpath_1440 test_gfx_handoffs_vk_1440 test_p8s1_fuzz_kern_sec_1440 test_p8s2_fuzz_crypto_auth_1440 test_p8s3_fuzz_gfx_img_1440 test_p8s4_fuzz_com_ole_rt_1440 test_p8s5_fuzz_ui_shell_1440 test_nh_d2_com_1440 test_ubisoft_schannel_1440 test_p8s6_fuzz_web_net_ent_1440 test_p8s7_fuzz_media_inst_diag_1440 test_nh_d1_kern_1440 test_mf_d3d11_handoff_1440 test_dayz_launcher_1440 test_deadlock_axis_hkl_1440 test_tsf_ime_1440 test_nh_d5_net_1440 test_nh_d4_audio_1440 test_nh_d3_clip_1440 test_s150_w23_f2_1440 test_gfx_handoffs_rem_1440 test_s149_w1_1440 test_s149_w3_1440 test_fuzz_f1_1440 test_s149_w2_f3_1440 test_fuzz_f6_1440 test_fuzz_f5_1440 test_dayz_popup_min_1440 test_dayz_perf_1440 test_stubpe_clr_1440 test_fuzz_f7_1440 test_fuzz_f4_1440 test_fuzz_f8_1440 test_s150_tail_1440 test_fuzz_f9_1440 test_p8r2_fuzz_k32_kbase_1440 test_p8r3_fuzz_crt_eh_1440 test_p8r1_fuzz_ntdll_rtl_1440 test_p8r4_fuzz_advapi_sec_1440 test_p8r5_fuzz_user_gdi_1440 test_fuzz_f10_1440 test_battlebit_swapchain_1440 test_p8r6_fuzz_com_ole_sh_1440 test_deadlock_focus_1440 test_p8r7_fuzz_net_dir_1440 test_fuzz_f11_f12_1440 test_p8r8_fuzz_media_gpu_1440 test_p8r9_fuzz_inst_sat_1440 test_fuzz_f13_1440 test_fuzz_f15_1440 test_fuzz_f18_1440 test_fuzz_f16_1440 test_fuzz_f17_1440 test_fuzz_f14_f19_1440 test_fuzz_r1_1440 test_fuzz_r3_1440 test_fuzz_r4_1440 test_fuzz_r7_1440 test_fuzz_r2_1440 test_fuzz_r5_1440 test_fuzz_r8_1440 test_fuzz_f20_f22_1440 test_fuzz_f21_1440 test_fuzz_r6_r9_1440 test_fuzz_f23_f24_1440 test_fuzz_r10_1440 test_fuzz_f26_1440 test_fuzz_f27_1440 test_fuzz_f28_1440 test_fuzz_r11_1440 test_fuzz_r12_1440 test_fuzz_r13_1440 test_fuzz_f30_1440 test_fuzz_r14_1440 test_fuzz_r15_1440 test_fuzz_f25_f29_1440 test_guardrails_base_1440 test_fuzz_f31_1440 test_fuzz_r17_1440 test_fuzz_r18_1440 test_tail_clean_1440 test_fuzz_f32_1440 test_fuzz_r19_1440 test_fuzz_r20_1440 test_fuzz_f33_f34_1440 test_fuzz_f35_r21_1440 test_undoc_u1_1440 test_undoc_u2_1440 test_undoc_u3_1440 test_undoc_u4_1440 test_h16_clash_1440 test_susp_futex_p0_1440 test_h22_s1_1440 test_h22_s2_s3_1440 test_h22_s6_1440 test_h22_s5_1440 test_h22_s4_1440 test_h22_media_slots_1440 test_h22_sax_err_1440 test_h23_rec_a_1440 test_h23_rec_b_1440 test_h23_s4_p0_1440 test_h23_sys_c2_1440 test_h23_s5_p0_1440 test_h23_sys_c1_1440 test_bodycam_eac_1440 test_h23_s2_p0_1440 test_h23_s2_p1_1440 test_h23_s1_core_1440 test_h23_s3_secnet_1440 test_h23_s4_rem_1440 test_h23_s5_rem_1440 test_h23_s6_sat_1440 test_h23_c3b_s5_1440 test_h23_c3b_tail_1440 test_h23_c4_timer_1440 test_p2_ui_seh_1440 test_p2_backlog_a_1440 test_steam_embed_1440 test_steam_tray_1440 test_steam_dwrite_1440 test_oleclip_uninit_1440 test_winrt_sxs_sta_1440 test_h24_recent_1440 test_h24_core_1440 test_h24_wsi_p0_1440 test_h24_com_1440 test_h24_media_1440 test_h24_net_1440 test_h24_com_p14_1440 test_h24_futex_a_1440 test_h24_ui_p1_1440 test_h24_unwind_a_1440 test_h24_futex_b_1440 test_h24_unwind_b1_1440 test_h24_unwind_b2_1440 test_h24_wsi_rem_1440 test_h24_unwind_b4_1440 test_bdo_lfh_walk_1440 test_h24_unwind_b3_1440 test_h25_gfx_p0_1440 test_h25_com_p0_1440 test_h25_net_1440 test_h25_ui_rem_1440 test_steam_url_1440 test_h25_wsi_cloak_1440 test_h25_core_1440 test_h25_media_1440 test_h25_com_p2_1440 test_h25_undo_take_1440 test_h25_tail_1440 test_obj_handle_pin_1440 test_async_log_clip_1440 test_dxsetup_redist_1440 test_h26_recent_1440 test_ea_msiserver_1440 test_h26_wsi_ui_1440 test_h26_media_com_1440 test_h26_d2d1_p0_1440 test_h26_net_tail_1440 test_h26_core_1440 test_p7f_seq_fuzz_services_1440 test_swbf2_session1_1440 test_h27_wsi_gfx_ui_1440 test_h27_net_sec_1440 test_h27_loader_vm_1440 test_h27_com_media_1440 test_h28_wsi_gfx_ui_1440 test_h28_recent_diff_1440 test_h28_core_nt_fs_io_1440 test_h29_ndr_crs1_1440 test_h29_sec_caps_wipe_1440 test_h29_urlmon_hnet_1440 test_swbf2_tok_cert_1440 test_steam_blur_v4_1440 test_h29_dwrite_ui_caps_1440 test_h29_ktm_alpc_1440 test_h29_wmv_mf_sat_1440 test_h29_vk_gdi_ui_1440 test_h29_d2d1_p0_pin_1440 test_h29_core_iocp_nls_1440 test_selfterm_diag_1440 test_cod_alttab_freeze_1440 test_swbf2_stdmodes_1440 test_h28_net_com_media_1440 test_h30_shlw_com_wim_1440 test_h30_sat_caps_oom_1440 test_h30_core_ldr_rtl_1440 test_h30_usp_audio_ui_1440 test_h31_net_winhttp_1440 test_h31_d3d10_wic_1440 test_h31_propsh_ole_ui_1440 test_h31_file_pipe_tp_1440 test_h31_ole_mon_prop_1440 test_h31_quartz_mfe_crt_1440 test_h31_gdi_ui_free_1440 test_h31_sec_rpc_appm_1440 test_h30_sec_misc_1440 test_h30_dshow_mf_base_1440 test_h32_scale_core_1440 test_h32_cont_io_1440 test_h32_abi_crs1_1440 test_h32_p0_av_uaf_1440 test_h32_perf_vk_io_1440 test_h32_perf_gdi_env_1440 test_h32_p0_dlk_misc_1440 test_h32_caps_paths_1440 test_h32_comdat_hdr_1440 test_h32_comdat_misc_1440 test_h31_d2d1_p0_1440 test_h31_sess_dw_u32_1440 test_h32_p0_dshow_ctf_1440 test_h32_net_svc_1440 test_h32_p0_mf_wmv_1440 test_h32_comdat_b1_1440 test_h32_sib_proc_ui_1440 test_h32_p281_unblk_1440 test_h32_comdat_b3_1440 test_h32_p0_mfsess_ptr_1440 test_h32_long_reg_gdi_1440 test_h32_core_perf_io_1440 test_h32_unify_p1p2_1440 test_h32_heap_lock_1440 test_h32_unify_fd_sh_1440 test_h29_marshal_etw_aud_1440 test_h31_p0_comdlg_kmt_1440 test_h32_comdat_b4_1440 test_h32_unify_dup_a_1440 test_h32_unify_fd2_1440 test_h32_perf_ws2_nls_1440 test_h32_unify_sh2_1440 test_h32_unify_trybuf_1440 test_h32_cont_p3_tail_1440 test_h30_wmi_drag_dwm_1440 test_h32_comdat_b2_1440 test_h32_httpapi_core_1440 test_h32_rot_qi_p2_1440 test_h32_perf_d2d_gdi_1440 test_h31_wim_ioring_sat_1440 test_h31_gfx_p2_tail_1440 test_h32_p285_comdat_1440 test_h32_p3_readdir_1440 test_p0_iocp_qwave_rgn_1440 test_h32_comdat_b5_1440 test_h33_p1_wire_str_tdh_1440 test_h33_p1_io_crypto_pw_1440 test_h33_p1_av_lock_aba_1440 test_h33_p1_afd_qmgr_abi_1440 test_h33_p1_av01_rehash1_1440 test_h33_p1_eintr_sat_sc_1440 test_h33_p3_sc12_cfg_assoc_1440 test_h33_p2_cli_vm_dplay_1440 test_h33_p1_pipe_ldr_av05_1440 test_h33_p1_dwt_ese_caps_1440 test_p3_stack_bytes_w1_1440 test_p3_gdi_time_acm_1440 test_h33_p2_pidl_vfw_xml_1440 test_h33_p1_vk_kmt_etw_fib_1440 test_p3_seh_time_crt_1440 test_h33_p3_meta_sec_gp_1440 test_p3_time10_gdidraw_1440 test_h33_p1_winrt_svc_rcu_1440 test_p3_heap_crt_sec_w3u_1440 test_h33_p1_dom_inet_dsh_1440 test_p3_sec24_rep2_u32m_1440 test_h33_p1_mshtml_sc_icm_1440 test_h33_p1_d2e_mft_wmi_1440 test_h33_p1_nt_env_ws2_1440 test_h33_p1_wevt_msi_sat_1440 test_h33_p1_comdat_zero_1440 test_h33_p1_dwt_dcp_rpc_1440 test_h33_p1_iocp_d3d10_p2l_1440 test_h32_test13_gfx_1440 test_h33_p1_abi_http_d2d_1440 test_p3_crs4_scn1_rbv6_1440 test_h33_p1_sh32_uia_sync_1440 test_h33_p1_perf_tp_rtl_1440 test_h33_p1_com_unify_1440 test_p3_stack_bytes_w2_1440 test_p3_stack_bytes_w3_1440 test_h33_p2_dmusic_wicm_1440 test_p3_bcp_uisat_1440 test_p3_unify_diagring_1440 test_p3_stack_bytes_w4_1440 test_h35_p1_perf04_gdi_1440 test_h34_p2_sc06_abi06_1440 test_p3_sm_logcap_env_1440 test_p3_cont16_dd_mfs_1440 test_p0_poke_zero_prim_1440 test_p0_sync_sigfence_1440 test_p0_loader_eac_cod_1440 test_p1_baseline_2fix_1440 test_p3_process_teb_sus_1440 test_h35_p1_dlk_dns_1440 test_h37_p0_crypt_msg_1440 test_h34_p1_d2d_iocp_g_1440 test_p3_stack_bytes_w6_1440 test_p3_ll2_ws1b_ld1_1440 test_p3_reg_cryptmsg_1440 test_h34_p1_perf_blit_wgi_1440 test_p3_hh_ras_task_1440 test_p3_cur_wl_perf16_1440 test_p3_ww1_gdi_paint_1440 test_h34_p0_dxva_mfattr_1440 test_p0_bodycam_eac_p2_1440 test_p0_sud_syscall_1440 test_h37_p1_guest_probe_1440 test_h34_p1_com_h_1440 test_h38_p1_bld_stub_pkg_1440 test_h38_p1_share_cab_ndr_1440 test_h38_p1_wicf_ocl_sec_1440 test_h33_p2_iph_wt_mf_d3d_1440 test_h34_p1_perf_str_prn_1440 test_h34_p1_sc_msi_perf_1440 test_h38_p1_proc_fib_sip_1440 test_h39_p0_iocp_ws2_ac_1440 test_h38_p1_d3d10_cmp_1440 test_p0_sigfence_seh_1440 test_h36_p1_k32ext_nls_1440 test_h37_p1_dshow_dmus_1440 test_h35_p1_fusion_http_1440 test_h37_p1_k32p3_ldapi_1440 test_h40_p0_dxva_dcomp_1440 test_h40_p0_sec_cmsg_1440 test_h39_p2_ldr_seh_crt_1440 test_h40_p1_crt_eh_1440 test_h40_p1_file_dns_proc_1440 test_h40_p1_adv_vk32_1440 test_h40_p1_ncrypt_sip_1440 test_h40_p2_crt_lock_1440 test_h34_p1_cio_evt_net_1440 test_h35_p1_u02_u04_ole_1440 test_h35_p0_av02_toctou_1440 test_h34_p1_dom_winrt_inet_1440 test_p3_stack_bytes_w8_1440 test_p3_lock6_10_crtloc_1440 test_h34_p1_av04_b_1440 test_h40_p0_xinp_wsi_1440 test_h40_p1_sus_sip_iph_1440 test_h41_p0_dbg_wnet_dc_1440 test_h35_p2_abi08_2_1440 test_h35_p1_rtwq_uia_u32_1440 test_h38_p1_p2ws_ddraw_1440 test_p0_sigfence_a_1440 test_h40_p0_orpc_dev_1440 test_h40_p1_sec_http_dsh_1440 test_h34_p0_dshow_mf_1440 test_h35_p0_p4com_mfs_1440 test_h41_p1_rtl_xml_mshe_1440 test_h42_p1_iwa_nt_csr_1440 test_h38_p0_mar_ole_ext_1440 test_h39_p0_ole_shl_cry_1440 test_h42_p1_csp_sync_ws2_1440 test_h42_p0_propsys_wmi_1440 test_h42_p0_uia_rtwq_p2ws_1440 test_p0_bodycam_eac_p3_1440 test_h40_p0_ldr_tls_wl_1440 test_h38_p2_dml_shf_d2d_1440 test_h38_p0_winrt_mshtml_1440 test_h42_p0_sec_safer_cat_1440 test_h41_p0_p123_cryptm_1440 test_h41_p1_file_p3a_drs_1440 test_h41_p1_u32x_sysinfo_1440 test_h43_p1_gfx_xinp_1440 test_h43_p1_cns_iph_ncrypt_1440 test_h43_p1_cns_dcomp_dxva_1440 test_h43_p0_oleole_mfplat_1440 test_h36_p1_wevt_crypt_1440 test_h35_p1_sc_dw_msi_1440 test_h37_p1_wic_sh32ui_1440 test_h34_p1_dlk_abi_1440 test_h36_p0_exp_dlk_fx_1440 test_h43_p1_sni_rpc_cnet_1440 test_h43_p1_plu_vm_uring_1440 test_h43_p1_ldr_share_1440 test_h34_p1_kmt_etw_vk_1440 test_h37_p1_ws2ext_rpc_1440 test_h34_p2_cio06_sc08_1440 test_p0_bodycam_eac_p4_1440 test_h43_p1_wininet_http_1440 test_h42_p1_csp_undo_sus_1440 test_h44_p1_wlclip_bcp_1440 test_h43_p0_secobj_sni01_1440 test_h43_p0_p4com_dshow_1440 test_h43_p1_d3d10_k32p3_1440 test_h44_p1_dlk_dmus_wl_1440 test_h35_p2_perf_abi_mix_1440 test_h35_p1_sch_tp_fp_1440 test_h35_p1_cio_res_gl_1440 test_h34_p1_u01_u03_u04_1440 test_h42_p0_sec_acc_4p0_1440 test_h42_p0_gfx_dw_wic_1440 test_h44_p1_ws_chan_cng_1440 test_h34_p1_av06_u05_1440 test_h34_p1_av04_a_1440 test_h35_p2_av07_mix_1440 test_h36_p1_u02_ntstr_1440 test_h42_p0_orpc_alpc_1440 test_h43_p0_iwa02_ldr_sec_1440 test_h42_p0_rpc_ldap_1440 test_h41_p0_ole32_mshtml_1440 test_h44_p0_csi_oleaut_1440 test_h44_p0_csi_wmi_winrt_1440 test_h36_p1_p2_web_inst_1440 test_h37_p1_sc_vcrt_tdh_1440 test_h42_p0_csp_sleep_term_1440 test_h44_p1_csi_uia_task_sh_1440 test_h44_p1_scw_sock_sec_1440 test_h44_p1_adv_script_ps_1440 test_h36_p2_mf_shell_io_1440 test_h34_p1_pipe_cont_cio_1440 test_h34_p1_reg_perf_cio_1440 test_p0_bodycam_eac_p5_1440 test_h45_p0_com_stor_1440 test_h45_p0_sec_sd_inet_1440 test_h45_p1_iocp_iph_gl_1440 test_h45_p0_wicm_gdip_dwm_1440 test_h45_p1_vk_d3dkmt_perf_1440 test_h45_p0_winhttp_dse_1440 test_h45_p1_unix_http_ac_1440 test_h45_p0_mci_vfw_aud_1440 test_h43_p0_iwa01_c32_msxml_1440 test_h45_p1_d3d10_schannel_1440 test_h45_p1_dsh_mf_dse_1440 test_h41_p0_wbem_loc_siw06_1440 test_h35_p1_xaudio_fx_1440 test_h35_p1_av05_06_free_1440 test_h38_p1_probe_winapi_1440 test_h44_p1_scw_cxml_cat_1440 test_p3_gditext_flk_1440 test_h37_p1_mf_dsh_live_1440 test_h37_p1_dinput_aud_1440 test_h35_p2_perf_wf_usp_1440 test_h34_p2_perf08_gdip_1440 test_h34_p2_sc08_caps_1440 test_p0_bodycam_eac_p6_1440 test_h45_p1_sib_sus_sync_1440 test_h45_p1_pipe_reg_mfw_1440 test_h45_p1_file_kuser_ev_1440 test_h45_p1_siw07_dmus_vm_1440 test_h45_p1_mfsess_dwf_ggu_1440 test_h41_p0_mft_mfr_dw_1440 test_h45_p0_aud_xa2_fx_1440 test_h45_p0_dsh_comdlg_1440 test_h46_p1_dwrite_perf_1440 test_h46_p1_sec_silo_wnf_1440 test_h46_p0_dshcls_memstr_1440 test_h45_p1_shl_mshtml_dhcp_1440 test_h45_p1_ktm_access_1440 test_h34_p2_abi_cont_rpc_1440 test_h35_p1_cont_ds_ags_1440 test_h46_p1_iocp_uring_1440 test_h46_p1_winspool_c32ext_1440 test_h45_p0_dsound_msacm_1440 test_h34_p2_sc07_av07_1440 test_h34_p1_perf06_13_1440 test_h35_p2_cont06_a_1440 test_h38_p1_gdirgn_ief_env_1440 test_h45_p0_gdip_gditext_1440 test_h46_p1_av09_com06_1440 test_h46_p1_uni01_reg_apc_1440 test_h45_p0_rpc_nfi01_1440 test_h46_p1_dlk_all4_1440 test_h46_p0_rtl_sec_av_1440 test_h46_p1_uni02_istrm_1440 test_h46_p1_com_dcomp_mar_1440 test_h34_p1_cio05_08_1440 test_h34_p1_sc01_u04_1440 test_h34_p2_sc09_paths_1440 test_h35_p1_av05_06_qtz_1440 test_h35_p1_dstorage_io_1440 test_h35_p1_heap_crt_gdip_1440 test_h35_p1_nt_obj_2_1440 test_h34_p1_cont_vk_ws2_1440 test_h35_p1_rawinput_wl_1440 test_h35_p1_svc_proc_rstrt_1440 test_h35_p1_web_u32misc_1440 test_h35_p2_cont06_b_1440 test_h35_p2_perf_ux_ole_1440 test_h46_p1_poe2_nls_gdi_1440 test_h46_p1_vm_env_ntdll_1440 test_h45_p1_dshb_dns_hid_1440 test_h35_p1_comrt_dbg_eat_1440 test_h36_p1_av04_u03_1440 test_h36_p1_d2dtgt_sc04_1440 test_h36_p1_dwrite_perf_1440 test_h46_p1_sync_rmw_1440 test_h45_p0_siw01_sec_1440 test_h46_p1_dsto_tlb_uni_1440 test_h36_p1_hooks_perf_1440 test_h36_p1_p2_launcher_1440 test_h36_p1_p4_sat_w4_1440 test_h36_p1_spawn_trace_1440 test_h36_p2_crypto_xmm_1440 test_h46_p0_pko04_rodata_1440 test_h46_p0_av01_02_dsh_rtl_1440 test_h46_p1_dlk01_04_all_1440 test_h46_p1_iocp_spn_apc_1440 test_h46_p1_ntobj_alpc_1440 test_h35_p2_sc10_u10_1440 test_h36_p2_unify_misc_1440 test_h37_p1_dde_xa2_vfw_1440 test_p0_bodycam_eac_p8_1440 test_h37_p1_unify_qi_prb_1440 test_h37_p2_cons_cmd_fp_1440 test_h37_p2_dsds_oar_fm_1440 test_h37_p2_ras_shc_sto_1440 test_h37_p2_rtl_ntth_nl_1440 test_h38_p1_crtleg_prn_mf_1440 test_h38_p1_cry_ssl_asym_1440 test_p3_ole_str_lz_cuda_1440 test_h46_p1_spn01_03_sync_1440 test_h46_p0_sec01_05_il_1440 test_h47_p0_uni01_03_com_1440 test_h46_p1_alc_i386_a_1440 test_h46_p1_alc_i386_b_1440 test_p3_stack_bytes_w5_1440 test_p3_stack_bytes_w7_1440 test_h47_p1_abi01_comdat_1440 test_h47_p0_av_dlk_reg_1440 test_h46_p1_nls_fastpath_1440 test_h47_p1_prf_ws2_reg_1440 test_h46_p1_com01_02_hdr_1440 test_h47_p1_prf_gpu_in_1440 test_p0_bodycam_eac_p9_1440 test_h46_p1_oom03_06_dd_1440 test_h47_p1_com01_05_aba_1440 test_h46_p1_pko03_av5_6_1440 test_h47_p1_uni02_05_av8_1440 test_h46_p1_unw02_05_com_1440 test_h46_p1_unw06_09_com_1440 test_h46_p1_apc06_pko05_1440 test_h47_p1_uni06_dpa_dw_1440 test_h46_p1_oom01_02_04_05_1440 test_h47_p1_com02_03_06_08_1440 test_h47_p1_av03_04_05_07_1440 test_h46_p1_sec06_sd_prb_1440 test_h46_p1_oom08_09_dsto_1440 test_h47_p1_sib02_dw_av2_1440 test_h46_p2_nls11_12_lru_1440 test_h47_p1_com_rem_s1_1440 test_h46_p2_spn05_08_rmw_1440 test_h46_p1_apc09_11_ret_1440 test_p0_bodycam_eac_p10_1440 test_h47_p1_av_rem_sec7_1440 test_h44_p1_hdr_xmm_cl_1440 test_h47_p0_str02_03_w2_1440 test_h46_p1_oom89_sec6_1440 test_h47_p0_peek_str_p0_1440 test_h46_p1_sec3_nls_r9_1440 test_h46_p2_apc08_12_spn_1440 test_h44_p1_prf03_winrt_1440 test_h47_p2_uni08_09_10_1440 test_h47_p2_av09_spn11_1440 test_h46_p1_apc01_05_07_1440 test_h47_p1_secobj_tests_1440 test_h44_p1_prf04_rel_w1_1440 test_h44_p1_prf04_rel_w2_1440 test_h48_p0_valid_access_1440 test_h47_p1_hdr_uni4_s6_1440 test_h48_p0_av01_02_uni1_1440 test_h48_p1_dlk01_08_atend_1440 test_h48_p0_ter_core_p0_1440 test_h48_p1_prf01_06_gdi_1440 test_h48_p0_va_w2_uni1_1440 test_h48_p1_abi01_04_i386_1440 test_h48_p1_com01_07_seh_1440 test_h48_p1_uni02_05_av7_1440 test_h48_p0_gcc_lra_flag_1440 test_h48_p0_ter_core_w2_1440 test_h48_p1_av05_06_uni6_1440 test_h48_p1_av08_stl_w1_1440 test_h48_p1_ter08_com_w2_1440 test_h48_p1_ter08_io_w1_1440 test_h48_p1_p344_follow_1440 test_h48_p1_ter08_p345_w4_1440 test_h48_p1_com5_uni7_10_1440 test_h49_p0_av1_uni1_1440 test_h48_p1_dlk7_ter_p345_1440 test_h48_p1_abi_dlk_rem_1440 test_h49_p1_prf1_5_d2d_1440 test_h49_p1_abi4_dlk1_1440 test_h49_p1_av3_5_uni6_1440 test_h49_p0_uni2_abi_1440 test_h49_p1_dlk4_6_com6_1440 test_h49_p1_prf6_uni6_8_1440 test_h49_p0_com1_nextp_1440 test_h49_p1_av6_com4_5_1440 test_h49_p1_uni4_com5_rem_1440 test_h49_p1_prf7_com2_4_1440 test_h49_p1_uni3_istream_1440 test_h49_p1_com4_5_mshtml_1440 test_h49_p1_tail_abi_uni9_1440 test_h49_p1_tail_com5_uni9_1440 test_h47_p1_str_custom_c_1440 test_h48_p1_prf07_codeptr_1440 test_h47_p1_str_custom_a_1440 test_h47_p1_str_custom_b_1440 test_h47_p1_str_custom_d_1440 test_h50_p0_com2_uni1_1440 test_h50_p1_dlk_core_1440 test_h50_p1_perf_gdi_xa_1440 test_h50_p0_av1_2_1440 test_h50_p1_av6_uni5_istm_1440 test_h50_p0_uni1_ulk1_1440 test_h50_p0_core_io_com3_1440 test_h50_p1_perf5_abi2_1440 test_h50_p1_abi5_av3_caps_1440 test_h50_p1_abi2_rem_1440 test_h50_p1_uni3_selfpin_1440 test_h50_p1_uni3_4_b_1440 test_h50_p2_uni9_caps_1440 test_h50_p0_com1_abi1_1440 test_h50_p1_uni3_c_com9_1440 test_h50_p1_uni8_hash_a_1440 test_h50_p1_d3d10_rem_1440 test_h50_p1_abi5_tail_1440 test_p0_bodycam_eac_p11_1440 test_p0_bodycam_eac_p12_1440 test_h50_p1_dshow_com6_1440 test_h50_p1_uni8_hash_c_1440 test_h50_p1_uni8_hash_b_1440 test_h50_p1_uni8_hash_d_1440 test_h47_p1_str_inline_a_1440 test_h50_p1_uni8_hash_e_1440 test_h51_p0_abi1_uni2_1440 test_h51_p1_perf_abi2_1440 test_h51_p0_com1_av2_1440 test_h51_p1_uni4_caps_1440 test_h51_p1_com5_av8_1440 test_h51_p0_opc_rpc_av2_1440 test_h51_p1_av6_dlk5_perf4_1440 test_h51_p0_spawn_tail_1440 test_h51_p1_uni6_readlink_1440 test_h51_p1_abi4_data_1440 test_h51_p1_perf6_uni8_1440 test_h51_p1_abi3_uni9_caps_1440 test_h51_p0_mfattr_sibs_1440 test_h51_p1_com9_av11_uni8_1440 test_h51_p1_uni7_bstr_rem_1440 test_h52_p1_uni4_5_1440 test_h52_p0_uni1_2_1440 test_h52_p0_av1_3_1440 test_h51_p1_perf2_core_1440 test_h52_p0_dlk1_com1_1440 test_h52_p0_com3_a_1440 test_h52_p1_perf3_6_1440 test_h52_p0_com3_b_1440 test_h52_p1_av6_abi5_1440 test_bdo_steam_perf_1440 test_h52_p1_abi2_crt_1440 test_h52_p1_perf2_perf7_1440 test_p0_bodycam_eac_p13_1440 test_h52_p2_dlk9_com9_1440 test_h52_p1_com4_uni3_1440 test_h52_p2_uni8_dlk8_1440 test_h52_p1_uni7_ft_1440 test_bdo_heapwalk_perf_1440 test_h52_p2_mshtml_uni9_1440 test_aion2_seh_ntdll_perf_1440 test_h52_p2_tail_flock_1440 test_dshow_livelock_sib_1440 test_h53_p0_av1_uni1_1440 test_h53_p1_perf_iocp_tp_1440 test_p0_bodycam_eac_p14_1440 test_aion2_vm_prf1_1440 test_h53_p0_dlk1_com1_1440 test_h53_p1_prf8_av3_1440 test_h53_p1_uni3_uni4_1440 test_h53_p1_com3_xps_1440 test_h53_p2_prf8_av6_1440 test_h53_p2_uni5_com5_1440 test_h53_p2_uni6_stackguid_1440 test_h53_tail_mshtml_net_1440 test_h54_p0_av1_abi1_1440 test_h54_p0_dlk_com1_1440 test_h54_p1_perf_dlk9_1440 test_h54_p0_dlk1_shell_1440 test_h54_p2_uni_misc_1440 test_h54_p1_spawn_vm_uni_1440 test_h54_p0_mf_wic_tail_1440 test_h54_p1_prf_mega_1440 test_h54_p0_p379_tail_1440 test_h54_final_close_1440 test_h54_tail_last_1440 test_cod_ft_hot_1440 test_h55_p0_rpc_crypt_1440 test_h55_p0_uia_winrt_1440 test_h55_p0_abi_msvcrt_1440 test_h55_p0_dlk1_com1_1440 test_h55_p1_mshtml_stl_1440 test_wwm_cms_v3_1440 test_wwm_dosdev_lfh_1440 test_h55_p0_atend_crt_1440 test_h55_p1_perf_locks_1440 test_h55_p1_dlk5_av6_1440 test_h55_p1_com2_tail_1440 test_h55_p1_uni3_uni4_1440 test_h55_p1_prf10_av5_1440 test_h55_p1_d3d_dns_sync_1440 test_h55_p0_proc_idle_av5_1440 test_h55_p0_tks5_rpc_av5_1440 test_h55_p1_final_tail_1440 test_h56_p0_av1_av2_av3_1440 test_h56_p1_perf_dlk45_1440 test_h56_p0_dlk1_dlk2_uaf1_1440 test_h56_p1_prf5_crt_vec_1440 test_h56_p1_d3d10_com1_1440 test_h56_p1_dlk67_av5_1440 test_h56_p1_d3dkmt_av6_1440 test_h56_p1_com1b_av6_1440 test_h56_p0_winrt_drain_1440 test_h56_p0_sib_drain_tail_1440 test_arc_vm_hotpath_1440 test_arc_sigsys_fast_1440 test_d3d_native_bridge_1440 test_h57_p0_av_par_1440 test_h57_p1_perf_1440 test_h57_p0_dlk_1440 test_h57_dlk_tail_1440 test_h57_av_lim_tail_1440 test_sib_fiber_tls_core_1440 test_o3_safety_1440 test_p0_fib_unguarded_1440 test_h58_p0_av_1440 test_h58_p1_perf_1440 test_sib_poke_rollback_1440 test_h58_p0_dlk_1440 test_sib_fiber_p0bc_1440 test_sib_fiber_tail_1440 test_sib_poke_rb_w2_1440 test_h58_p1_av3_1440 test_h59_p0_av_1440 test_h59_p1_perf_1440 test_h59_p0_dlk_1440 test_h59_d3d_native_1440 test_h60_p0_av1_1440 test_h60_p0_av3_1440 test_rtl_eat_parity_1440 test_h60_p1_perf_1440 test_h61_p0_av3_1440 test_h60_p0_dlk_1440 test_h61_p0_av1_1440 test_h61_p0_dlk_1440 test_h61_sib_reent_1440 test_h61_p1_perf_1440 test_bodycam_p22_1440 test_h66_p1_wsi_1440 test_bodycam_p23_1440 test_h62_p0_av1_1440 test_h62_p1_perf_1440 test_h62_p1_av3_1440 test_h63_p0_av2_1440 test_p0_bodycam_eac_p24_1440 test_bdo_vm_reaper_1440 test_sj_p1_time_kuser_1440 test_sj_p1_sync_spin_1440 test_h67_p1_wsi_1440 test_sj_p1_wsi_gl_vk_1440 test_h67_p1_perf1_1440 test_sj_p1_input_msg_1440 test_h62_p0_dlk_1440 test_h63_p0_av1_1440 test_h63_p0_dlk_1440 test_h63_p1_perf_1440 test_h64_wsi_d3dkmt_1440 test_sj_p1_dxvk_vblank_1440 test_h64_wsi_input_1440 test_h64_wsi_audio_1440 test_h64_p0_av1_1440 test_h64_p0_av2_1440 test_h64_p1_av3_1440 test_h64_p0_dlk1_1440 test_h64_p1_dlk2_1440 test_h64_p1_perf1_1440 test_h64_p1_perf2_1440 test_p0_bodycam_eac_p25_1440 test_sj_p0_sched_wl_1440 test_ph1_vml_p0_1440 test_ph1_aud_mci_midi_xa2_1440 test_sib_ph1_cap_bloom_1440 test_sib_undo_left_1440 test_sib_fiber_exit1_1440 test_sib_fiber_exit2_1440 test_h65_p0_av1_1440 test_h65_p0_av2_1440 test_h65_p1_av3_1440 test_h65_p0_dlk1_1440 test_h65_p1_dlk3_1440 test_h65_p2_dlk4_1440 test_h65_p1_perf1_1440 test_h65_p1_perf2_1440 test_h66_p0_av1_1440 test_h66_p0_av2_1440 test_h66_p1_av3_1440 test_h66_p0_dlk1_1440 test_h66_p1_dlk2_1440 test_h66_p2_dlk3_1440 test_h66_p1_perf1_1440 test_h66_p1_perf2_1440 test_h66_p1_perf3_1440 test_h67_p0_av1_1440 test_h67_p0_av2_1440 test_h67_p1_av3_1440 test_h67_p0_dlk1_1440 test_h67_p1_dlk2_1440 test_h67_p2_dlk3_1440 test_h67_p1_perf2_1440 test_sib_ph1_lck1_1440 test_sib_ph1_alc1_1440 test_sib_ph1_cap1_1440 test_ph1_ion_reg_tp_1440 test_ph1_gfx_p1_1440 test_ph1_vml_heap_ldr_1440 test_ph1_aud_mf_wmv_1440 test_ph1_win_p1_1440 test_ph1_com_crypto_1440 test_h63_p0_dlk_rec_1440 test_sib_ph1_cap_env_1440 test_ph1_syn_core_1440 test_ph1_ion_file_net_1440 test_ph1_abi_wf_crypt_1440 test_sib_ph1_alc_rt_xhr_1440 test_sib_ph1_d2d_1440 test_sib_ph1_alc_krb_vk_1440 test_finals_audio_icb_1440 test_bodycam_p26_1440 test_sib_ph1_cap_hs_1440 test_ph1_abi_d3dkmt_1440 test_ph1_abi_dwrite_1440 test_ph1_abi_crypto_1440 test_ph1_abi_iocp_obj_1440 test_ph1_abi_ldr_heap_1440 test_sib_ph1_alc_file_io_1440 test_h68_p1_wsi_1440 test_sib_ph1_cap_bloom2_1440 test_sib_ph1_lck_rem_1440 test_h68_p0_dlk1_1440 test_ph1_com_wmi_async_1440 test_ph1_abi_rng_ddraw_rtwq_1440 test_h68_p1_perf1_1440 test_h68_p0_dlk2_1440 test_sib_ph1_alc_net_1440 test_h65_p0_dlk2_1440 test_h68_dlk5_orpc_1440 test_h68_p0_av1_1440 test_h68_p0_av2_1440 test_h68_p0_oleaut_ext_1440 test_h68_p1_perf2_1440 test_h68_p2_guards_1440 test_h68_rem_misc_1440 test_h68_propsys_mf_1440 test_ph1_abi_p3_ole_1440 test_ph1_ion_p3_scale_1440 test_sib_ph1_lck_p3_1440 test_h66_p3_nt_k32_1440 test_sib_cxa_gfx_ui_1440 test_sib_cxa_core_nt_1440 test_sib_cxa_mf_ole_1440 test_sib_cxa_p2_hi_1440 test_sib_cxa_p2_gfx_1440 test_sib_cxa_winmm_com_1440 test_sib_cxa_p2_core_1440 test_sib_cxa_api_hdrs_1440 test_sib_cxa_api_ext1_1440 test_sib_cxa_p2_ext1_1440 test_sib_cxa_p3_all_1440 test_sib_cxa_api_ext2_1440 test_h66_p3_av_retire_1440 test_h65_p3_av_dlk_1440 test_h63_65_p3_perf_1440 test_h67_p3_perf_1440 test_ph1_p3_aud_ms_1440 test_ph1_p3_dshow_msi_1440 test_sib_cxa_api_core_1440 test_sib_reversed_poke_1440 test_sib_cxa_api_tail_1440 test_sib_cxa_api_ext3_1440 test_h66_p3_winrt_d2d_1440 test_ph1_p3_vml_com_1440 test_sib_cxa_api_direct1_1440 test_h61_62_p3_misc_1440 test_sib_cxa_api_direct2_1440 test_bodycam_p27_1440 test_h69_p0_oom_lim_1440 test_h69_p0_av_vmprobe_1440 test_h69_p1_perf_1440 test_h69_p2_wsi_oom_1440 test_ph1_p3_syn_gfx_1440 test_h59_64_p3_dlk_1440 test_h60_64_p3_misc_1440 test_p3_retire_tail_1440 test_h69_p1_dlk_1440 test_sib_stl_t1a_1440 test_sib_stl_t2a_1440 test_sib_cxa_api_direct5_1440 test_sib_cxa_api_direct6_1440 test_sib_cxa_api_direct3_1440 test_sib_cxa_api_direct4_1440 test_sib_cxa_api_direct8_1440 test_sib_cxa_api_direct9_1440 test_sib_stl_t1b_1440 test_sib_stl_t2b_1440 test_sib_stl_t3a_1440 test_sib_stl_t3b_1440 test_sib_stl_t3c_1440 test_sib_cxa_api_direct11_1440 test_sib_cxa_api_direct10_1440 test_sib_cxa_api_direct7_1440 test_sib_cxa_api_direct12_1440 test_sib_ph1_alc13_ws2_1440 test_sib_stl_t3d_1440 test_sib_stl_t4a_1440 test_h59_64_p3_tail_1440 test_h68_p3_misc_1440 test_sib_cxa_api_direct13_1440 test_h67_p3_hash_probe_1440 test_h65_66_p3_dshow_gdi_1440 test_sib_cxa_api_hdrs2_1440 test_sib_stl_t4b_1440 test_fix_mfengine_evr_1440 test_o3_clone_spills_1440 test_dxvk_vkd3d_p3_1440 test_sib_cxa_api_direct14_1440 test_h65_p3_seh_msg_1440 test_sib_stl_t4c_1440 test_h69_p3_misc_1440 test_bodycam_p28_1440 test_ph1_p3_tail_1440 test_sib_faultvm_1440 test_h65_p1_perf3_1440 test_sib_unwind_regions_1440 test_titania_h_p3_1440 test_h70_p1_perf1_1440 test_h70_p2_perf2_1440 test_h70_p2_wsi_1440 test_h70_p0_stl_lim_1440 test_h70_p0_av_probe_1440 test_h70_dlk_fiber_1440 test_h70_p1_dlk_retire1_1440 test_h70_p1_dlk_audio_1440 test_h70_p1_dlk_retire2_1440 test_h70_p1_ds_mta_1440 test_h71_p1_wsi_1440 test_h71_p2_perf2_1440 test_h71_p0_av_probe_1440 test_h71_p0_stl_lim_1440 test_h71_p1_dlk_1440 test_h71_p1_perf1_1440 test_h72_p1_perf1_1440 test_h72_p2_perf2_1440 test_h72_p2_wsi_1440 test_h72_p1_dlk_1440 test_h72_p0_av_core_1440 test_h72_p0_av_stl_1440 test_h73_p1_wsi_1440 test_h73_p1_perf1_1440 test_h73_p2_perf2_1440 test_h73_p1_dlk_1440 test_h73_p0_av_u8_1440 test_h73_p0_av_stl_1440 test_h74_p1_wsi_1440 test_h74_p1_perf1_1440 test_h74_p2_perf2_1440 test_h74_p1_dlk_1440 test_h74_p0_av_core_1440 test_h74_p1_av_lim_1440 test_h75_p1_wsi_1440 test_h75_p1_perf1_1440 test_h75_p2_perf2_1440 test_h75_p1_dlk_1440 test_h75_p0_av_core_1440 test_h75_p1_av_lim_1440 test_bodycam_p29_1440 test_h76_p1_wsi_1440 test_h76_p0_av_core_1440 test_h76_p1_av_lim_1440 test_bodycam_p30_1440 test_h76_p1_dlk_1440 test_h76_p1_perf_1440 test_h77_p0_av_1440 test_h77_p1_av2_1440 test_h77_p1_wsi_1440 test_h77_p0_dlk_1440 test_h77_p1_perf1_1440 test_h77_p1_perf2_1440 test_h78_p0_av1_1440 test_h78_p1_av2_1440 test_h78_p1_perf2_1440 test_h78_p1_dlk_1440 test_h78_p1_perf1_1440 test_h78_p1_wsi1_1440 test_h79_p1_perf2_1440 test_h79_p1_av1_1440 test_h79_p1_wsi1_1440 test_h79_p0_dlk_1440 test_h79_p1_av2_1440 test_h79_p1_perf1_1440 test_h80_p1_av1_1440 test_h80_p1_perf2_1440 test_h80_p1_av2_1440 test_h80_p1_perf1_1440 test_h80_p1_wsi1_1440 test_h80_p1_dlk_1440 test_h81_p0_av1_1440 test_h81_p1_av2_1440 test_h81_p1_wsi1_1440 test_h81_p1_wsi2_1440 test_h81_p1_perf_1440 test_h81_p1_dlk_1440 test_audio_exit_cutout_1440 test_h82_p0_av1_1440 test_h82_p0_av2_1440 test_h82_p1_perf1_1440 test_h82_p1_dlk1_1440 test_h82_p1_wsi1_1440 test_bodycam_p31_1440 test_h83_p0_wsi1_1440 test_h83_p0_av1_1440 test_h83_p0_av2_1440 test_h83_p0_wsi2_1440 test_h83_p0_dlk1_1440 test_h83_p0_dlk2_1440 test_h83_p1_perf1_1440 test_bodycam_p32_1440 test_wwm_audio_wmi_1440 test_h84_p1_av1_1440 test_h84_p0_wsi1_1440 test_h84_p0_dlk1_1440 test_h84_p1_wsi2_1440 test_h84_p0_dlk2_1440 test_h84_p1_perf2_1440 test_h84_p2_tail_1440 test_bodycam_p33_1440 test_h85_p3_crypto_1440 test_h85_p3_perf1_1440 test_h85_p3_com1_1440 test_h85_p3_com3_1440 test_h85_p3_com4_1440 test_h85_p1_dlk1_1440 test_cod_cw_cfi_1440 test_h85_p3_com2_1440 test_h85_p1_perf2_1440 test_h85_p1_av1_1440 test_h85_p2_wsi2_1440 test_h85_p2_av2_1440 test_h85_p3_perf4_1440 test_h85_p3_perf5_1440 test_h85_p1_dlk2_1440 test_h85_p2_perf3_1440 test_h85_p3_perf6_1440 test_h85_p3_perf7_1440 test_h85_p3_com5_1440 test_h85_p3_com7_1440 test_h85_p3_perf8_1440 test_h85_p3_perf9_1440 test_h85_p3_perf10_1440 test_h85_p3_perf11_1440 test_h86_p1_av1_1440 test_h85_p3_com6_1440 test_h86_p2_perf1_1440 test_h85_p3_com8_1440 test_h86_p1_dlk1_1440 test_h86_p1_wsi1_1440 test_h86_p2_perf2_1440 test_h86_p1_av2_1440 test_h86_p3_perf3_1440 test_h86_p2_dlk2_1440 test_h86_p3_perf4_1440 test_h86_p3_com9_1440 test_h86_p3_com10_1440 test_h86_p3_perf5_1440 test_h86_p3_com13_1440 test_h86_p3_com12_1440 test_h86_p3_com11_1440 test_h86_p3_com14_1440 test_h87_p0_abi1_1440 test_h87_p1_av2_1440 test_h87_p1_dlk1_1440 test_h87_p2_perf1_1440 test_h87_p3_perf2_1440 test_h87_p3_perf3_1440 test_h87_p2_dlk2_1440 test_h87_p3_perf4_1440 test_h87_p1_av5_1440 test_h87_p3_com16_1440 test_h87_p3_perf5_1440 test_h87_p3_com17_1440 test_h87_p0_abi2_1440 test_h87_p3_perf6_1440 test_h87_p3_com18_1440 test_h87_p3_com19_1440 test_h87_p3_com22_1440 test_h87_p3_com20_1440 test_h87_p3_com21_1440 test_h87_p3_com23_1440 test_h87_p3_com24_1440 test_h88_p0_av1_1440 test_h88_p2_wsi1_1440 test_h88_p1_dlk1_1440 test_h88_p1_dlk11_1440 test_h88_p2_perf2_1440 test_h88_p2_perf1_1440 test_h88_p3_com25_1440 test_h88_p3_perf7_1440 test_h88_p3_com28_1440 test_h88_p3_com27_1440 test_h88_p3_com29_1440 test_h88_p3_com30_1440 test_h88_p1_tail_1440 test_h88_p3_com26_1440 test_h88_p3_perf8_1440 test_h88_p3_com31_1440 test_h88_p3_com32_1440 test_h88_p3_com36_1440 test_h88_p3_com34_1440 test_h89_p1_dlk1_1440 test_h89_winrt_getmany_1440 test_h88_p3_com38_1440 test_h88_p3_com33_1440 test_h88_p3_com37_1440 test_h89_p2_perf2_1440 test_h88_p3_com35_1440 test_h89_p1_perf1_1440 test_h89_p2_prf04_1440 test_h89_p1_av1_1440 test_h89_p2_av2_1440 test_h89_p2_dlk2_1440 test_h89_p2_wsi1_1440 test_h89_p2_perf3_1440 test_h88_p3_com39_1440 test_h88_p3_com40_1440 test_h89_p3_com42_1440 test_h89_p3_com41_1440 test_h89_p3_com43_1440 test_h89_p3_com44_1440 test_h89_p3_com45_1440 test_h89_p3_com46_1440 test_h89_p3_com47_1440 test_h89_p2_winrt2_1440 test_vrr_present_mode_1440 test_h90_p0_av1_1440 test_h90_p1_wsi1_1440 test_h90_p1_perf1_1440 test_h90_p1_perf2_1440 test_h90_p1_perf3_1440 test_h90_p1_perf4_1440 test_h90_p1_av2_1440 test_h90_p1_av3_1440 test_h90_p1_dlk1_1440 test_h90_p1_dlk2_1440 test_h90_p1_tail_1440 test_h90_p2_dlk3_1440 test_h91_p1_perf2_1440 test_h91_p1_perf3_1440 test_h91_p1_av4_1440 test_h91_p2_perf5_1440 test_h91_p2_perf7_1440 test_cod_cw_ctxpin_1440 test_h91_p0_av1a_1440 test_h91_p0_av1b_1440 test_h91_p0_av2_1440 test_h91_p0_av3_1440 test_h91_p0_dlk1_1440 test_h91_p1_av67_1440 test_h91_p1_dlk2_1440 test_h91_p1_perf1_1440 test_h91_p1_perf4_1440 test_h91_p1_wsi1_1440 test_h91_p2_dlk3_1440 test_h91_p2_perf6_1440 test_h91_p2_wsi2_1440
TEST_LIBS := -lqwave -llz32 -lshell32 -limm32 -lwininet -lwinhttp -lsecur32 -lwintrust -lopengl32 -lpdh -lversion -lmsimg32 -lmswsock -liphlpapi -lcomctl32 -ldwrite -lrpcrt4 -lshlwapi -loleaut32 -lpsapi -lbcrypt -ladvapi32 -lcrypt32 -lwinmm -lxinput -lpathcch -lole32 -lavrt -lhttpapi -lws2_32 -lsynchronization -luser32 -lgdi32 -ld3d11 -ld3d12 -ldxgi -lwbemuuid -luuid
test-bins: $(TESTS:%=$(BUILD)/tests/%.exe) $(BUILD)/tests/wlpeer $(if $(filter i386,$(ARCH)),$(BUILD)/tests/msvceh32.exe $(BUILD)/tests/seh32.exe $(BUILD)/tests/cxxeh64/b-fh3/cxxeh64.exe $(BUILD)/tests/addrspace_laa.exe $(BUILD)/tests/addrspace_gui.exe,$(BUILD)/tests/seh.exe $(BUILD)/tests/vm_lowva.exe $(BUILD)/tests/msvceh64.exe $(BUILD)/tests/cxxeh64/b-fh3/cxxeh64.exe $(BUILD)/tests/msvcp.exe $(BUILD)/tests/msvcp_native/msvcp_native.exe)
# a native Wayland client standing in for a native application in the clipboard tests (host build for any ARCH)
$(BUILD)/tests/wlpeer: tests/wlpeer.c $(BUILD)/proto/xdg-shell-client-protocol.h $(BUILD)/proto/xdg-shell-protocol.c | $(BUILD)/tests
	cc -O1 -I$(BUILD)/proto -o $@ $< $(BUILD)/proto/xdg-shell-protocol.c `pkg-config --cflags --libs wayland-client`
# MSVC-ABI exception handling through msvcrt's x86 helpers: clang for i686-pc-windows-msvc + lld-link, no CRT
# MSVC-ABI C++ on x64 through vcruntime140.dll (Microsoft's, tests/vcredist_native.sh): clang for x86_64-pc-windows-msvc + lld-link
$(BUILD)/tests/msvceh64.exe: tests/msvceh64.cpp tests/msvceh_rtti.h tests/msvceh_eha.cpp | $(BUILD)/tests
	@if command -v $(CLANG) >/dev/null 2>&1 && command -v lld-link >/dev/null 2>&1; then \
	  printf 'LIBRARY vcruntime140.dll\nEXPORTS\n__CxxFrameHandler3\n_CxxThrowException\n__RTDynamicCast\n__RTtypeid\n__RTCastToVoid\n__C_specific_handler\n__std_terminate\n__std_type_info_compare\nmemcpy\nmemset\n??_7type_info@@6B@ DATA\n' > $(BUILD)/tests/vcruntime140.def && \
	  $(DLLTOOL) -d $(BUILD)/tests/vcruntime140.def -l $(BUILD)/tests/libvcruntime140.a && \
	  $(CLANG) --target=x86_64-pc-windows-msvc -fms-extensions -fexceptions -fcxx-exceptions -fno-stack-protector -O1 \
	    -Wno-implicit-exception-spec-mismatch -c -o $(BUILD)/tests/msvceh64.o $< && \
	  $(CLANG) --target=x86_64-pc-windows-msvc -fms-extensions -fexceptions -fcxx-exceptions -fasync-exceptions -fno-stack-protector -O1 \
	    -c -o $(BUILD)/tests/msvceh64_eha.o tests/msvceh_eha.cpp && \
	  lld-link /nologo /out:$@ /entry:mainCRTStartup /subsystem:console /nodefaultlib $(BUILD)/tests/msvceh64.o $(BUILD)/tests/msvceh64_eha.o \
	    $(BUILD)/tests/libvcruntime140.a /usr/x86_64-w64-mingw32/lib/libmsvcrt.a /usr/x86_64-w64-mingw32/lib/libkernel32.a; \
	else echo "clang/lld-link not found: skipping msvceh64.exe"; fi
# MSVC-ABI C++ through the builtin FH3/FH4 handlers (b-*) and Microsoft's vcruntime140 (n-*, tests/vcredist_native.sh):
# clang's FH3 output, also rewritten to FH4 by tests/fh4conv.py (x64; i386: FH3 only, the builtin src/msvcrt_eh32.cpp)
$(BUILD)/tests/cxxeh64/b-fh3/cxxeh64.exe: tests/cxxeh64.cpp tests/cxxeh64_eha.cpp tests/cxxeh64_dll.cpp tests/cxxeh64.h tests/fh4conv.py tests/cxxeh64_build.sh | $(BUILD)/tests
	@if command -v $(CLANG) >/dev/null 2>&1 && command -v lld-link >/dev/null 2>&1; then \
	  sh tests/cxxeh64_build.sh $(BUILD)/tests/cxxeh64 $(CLANG) $(DLLTOOL) $(filter i386,$(ARCH)); \
	else echo "clang/lld-link not found: skipping cxxeh64"; fi
# msvcp140.dll as MSVC-compiled C++ uses it (run on Microsoft's, tests/vcredist_native.sh): clang for x86_64-pc-windows-msvc + lld-link
$(BUILD)/tests/msvcp.exe: tests/msvcp.cpp tests/msvcp140.def tests/msvcp140_1.def tests/msvcp140_atomic_wait.def | $(BUILD)/tests
	@if command -v $(CLANG) >/dev/null 2>&1 && command -v lld-link >/dev/null 2>&1; then \
	  printf 'LIBRARY vcruntime140.dll\nEXPORTS\n__CxxFrameHandler3\n_CxxThrowException\n__RTDynamicCast\n__RTtypeid\n__C_specific_handler\n__std_terminate\n__std_type_info_compare\n__std_type_info_name\n__std_exception_copy\n__std_exception_destroy\n_purecall\n??_7type_info@@6B@ DATA\n' > $(BUILD)/tests/vcruntime140_p.def && \
	  $(DLLTOOL) -d $(BUILD)/tests/vcruntime140_p.def -l $(BUILD)/tests/libvcruntime140_p.a && \
	  $(DLLTOOL) -d tests/msvcp140.def -l $(BUILD)/tests/libmsvcp140.a && \
	  $(DLLTOOL) -d tests/msvcp140_1.def -l $(BUILD)/tests/libmsvcp140_1.a && \
	  $(DLLTOOL) -d tests/msvcp140_atomic_wait.def -l $(BUILD)/tests/libmsvcp140_atomic_wait.a && \
	  $(CLANG) --target=x86_64-pc-windows-msvc -std=c++20 -fms-extensions -fexceptions -fcxx-exceptions -fno-stack-protector -O1 \
	    -Wno-implicit-exception-spec-mismatch -Wno-undefined-var-template -c -o $(BUILD)/tests/msvcp.o $< && \
	  lld-link /nologo /out:$@ /entry:mainCRTStartup /subsystem:console /nodefaultlib $(BUILD)/tests/msvcp.o \
	    $(BUILD)/tests/libmsvcp140.a $(BUILD)/tests/libmsvcp140_1.a $(BUILD)/tests/libmsvcp140_atomic_wait.a $(BUILD)/tests/libvcruntime140_p.a /usr/x86_64-w64-mingw32/lib/libmsvcrt.a /usr/x86_64-w64-mingw32/lib/libkernel32.a; \
	else echo "clang/lld-link not found: skipping msvcp.exe"; fi
# a program shipping its own msvcp140.dll (Titania has no builtin of it)
$(BUILD)/tests/msvcp_native/msvcp_native.exe: tests/msvcp_native.c tests/msvcp_native_dll.c | $(BUILD)/tests
	mkdir -p $(dir $@)
	printf 'LIBRARY msvcp140.dll\nEXPORTS\n?_Random_device@std@@YAIXZ=fake_random_device\n' > $(dir $@)msvcp140.def
	$(MINGW) -O2 -shared -static -o $(dir $@)msvcp140.dll tests/msvcp_native_dll.c $(dir $@)msvcp140.def
	$(MINGW) -O2 -static -o $@ tests/msvcp_native.c
$(BUILD)/tests/msvceh32.exe: tests/msvceh32.cpp tests/msvceh_rtti.h tests/msvceh_eha.cpp | $(BUILD)/tests
	@if command -v $(CLANG) >/dev/null 2>&1 && command -v lld-link >/dev/null 2>&1; then \
	  $(CLANG) --target=i686-pc-windows-msvc -fms-extensions -fexceptions -fcxx-exceptions -fno-stack-protector -O1 \
	    -Wno-implicit-exception-spec-mismatch -c -o $(BUILD)/tests/msvceh32.o $< && \
	  $(CLANG) --target=i686-pc-windows-msvc -fms-extensions -fexceptions -fcxx-exceptions -fasync-exceptions -fno-stack-protector -O1 \
	    -c -o $(BUILD)/tests/msvceh32_eha.o tests/msvceh_eha.cpp && \
	  lld-link /nologo /out:$@ /entry:mainCRTStartup /subsystem:console /nodefaultlib /safeseh:no $(BUILD)/tests/msvceh32.o $(BUILD)/tests/msvceh32_eha.o \
	    /usr/i686-w64-mingw32/lib/libmsvcrt.a /usr/i686-w64-mingw32/lib/libkernel32.a; \
	else echo "clang/lld-link not found: skipping msvceh32.exe"; fi
# the address-space test as a large-address-aware 32-bit program (4 GiB of user space instead of 2) with an 8 MiB stack reservation
# vm.c without /HIGHENTROPYVA (64-bit): allocations start below 4 GiB, as on Windows
$(BUILD)/tests/vm_lowva.exe: tests/vm.c | $(BUILD)/tests
	$(MINGW) -O2 -static -Wl,--disable-high-entropy-va -o $@ $< -lpsapi
$(BUILD)/tests/addrspace_laa.exe: tests/addrspace.c | $(BUILD)/tests
	$(MINGW) -O2 -static -Wl,--large-address-aware -Wl,--stack,8388608 -o $@ $<
# ... and as a GUI-subsystem program (host GPU libraries are loaded before the 2 GiB reservation without being asked)
$(BUILD)/tests/addrspace_gui.exe: tests/addrspace.c | $(BUILD)/tests
	$(MINGW) -O2 -static -mwindows -o $@ $<
# its frame values are Windows 26100's for a program marked for Vista or later, as the oracle's (MinGW marks 5.2: no padded border)
$(BUILD)/tests/dpi.exe: TEST_LIBS += -Wl,--major-subsystem-version=6,--minor-subsystem-version=0
$(BUILD)/tests/test_p5a_wayland_hdr_vrr_dpi_1440.exe: TEST_LIBS += -Wl,--major-subsystem-version=6,--minor-subsystem-version=0 -lgdi32 -lole32 -luuid
$(BUILD)/tests/wave_871.exe: TEST_LIBS += -Wl,--major-subsystem-version=6,--minor-subsystem-version=0
$(BUILD)/tests/wave_1140_sweep91_u32_spi_polish.exe: TEST_LIBS += -Wl,--major-subsystem-version=6,--minor-subsystem-version=0
$(BUILD)/tests/test_com_dataloss_1440.exe: TEST_LIBS += -municode -lole32 -loleaut32 -lshell32 -lcrypt32 -lws2_32 -ladvapi32 -luuid
$(BUILD)/tests/test_user32_controls_1440.exe: TEST_LIBS += -Wl,--major-subsystem-version=6,--minor-subsystem-version=0
$(BUILD)/tests/dsound.exe: TEST_LIBS += -ldsound -lwinmm
$(BUILD)/tests/wave_1346_gfx_wsi_audio_siblings.exe: TEST_LIBS += -ldsound -lwinmm -lopengl32 -lole32 -luuid
$(BUILD)/tests/wave_1083_wine_conf_audio_dshow.exe: TEST_LIBS += -lstrmiids
$(BUILD)/tests/test_loader_actctx_nls_1440.exe: TEST_LIBS += -ldcomp
$(BUILD)/tests/test_bits_webservices_1440.exe: TEST_LIBS += -lwebservices -lcrypt32 -lsecur32 -lws2_32 -lole32 -luuid -ladvapi32
$(BUILD)/tests/test_h32_unify_fd2_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lwebservices -lrasapi32 -lgdi32 -luser32 -ladvapi32
$(BUILD)/tests/test_p3_hh_ras_task_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/test_h8_w3b_pipe_ws2_net_1440.exe: TEST_LIBS += -lwebservices
$(BUILD)/tests/test_h10_w1c_web_1440.exe: TEST_LIBS += -lwebservices
$(BUILD)/tests/test_h47_p1_av03_04_05_07_1440.exe: TEST_LIBS += -lws2_32 -lole32 -luuid
$(BUILD)/tests/test_h32_comdat_hdr_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lshell32 -luuid -lwebservices
$(BUILD)/tests/test_h51_p1_uni6_readlink_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lwebservices -lws2_32 -ladvapi32 -lversion
$(BUILD)/tests/test_h61_sib_reent_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lstrmiids -lwinhttp -lws2_32
$(BUILD)/tests/test_h64_wsi_input_1440.exe: TEST_LIBS += -luser32 -lwinmm -ldinput8 -ldxguid
$(BUILD)/tests/test_h69_p2_wsi_oom_1440.exe: TEST_LIBS += -luser32 -lgdi32 -lopengl32 -lwinmm -ldinput8 -ldxguid -lole32
$(BUILD)/tests/test_h70_p2_wsi_1440.exe: TEST_LIBS += -luser32 -lgdi32 -lwinmm -ldsound -lddraw -ldinput8 -ldxguid -lole32 -luuid
$(BUILD)/tests/test_h70_p1_dlk_audio_1440.exe: TEST_LIBS += -lole32 -luuid -ladvapi32
$(BUILD)/tests/test_h71_p1_dlk_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lws2_32 -lwinmm -lcomctl32 -luser32 -lgdi32
$(BUILD)/tests/test_h72_p1_dlk_1440.exe: TEST_LIBS += -lrpcrt4 -lwebservices -lole32 -loleaut32 -luuid -lws2_32 -lwinmm -luser32
$(BUILD)/tests/test_h73_p1_dlk_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lurlmon -luuid -lws2_32 -luser32 -lgdi32
$(BUILD)/tests/test_sib_stl_t3d_1440.exe: TEST_LIBS += -luser32 -lgdi32 -lole32 -loleaut32 -luuid -lwbemuuid -lwldap32 -lws2_32
$(BUILD)/tests/test_h65_66_p3_dshow_gdi_1440.exe: TEST_LIBS += -lole32 -luuid -lstrmiids -lgdi32 -luser32
$(BUILD)/tests/test_h64_p1_dlk2_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h65_p1_av3_1440.exe: TEST_LIBS += -lole32 -loleaut32 -ladvapi32
$(BUILD)/tests/test_h67_p0_dlk1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lstrmiids -luser32
$(BUILD)/tests/test_h65_p0_dlk2_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lstrmiids -luser32
$(BUILD)/tests/test_h68_dlk5_orpc_1440.exe: TEST_LIBS += -lole32 -luuid -luser32
$(BUILD)/tests/test_sib_reversed_poke_1440.exe: TEST_LIBS += -lws2_32 -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h52_p0_com3_b_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lshlwapi -lurlmon
$(BUILD)/tests/test_h52_p1_perf2_perf7_1440.exe: TEST_LIBS += -lws2_32 -loleaut32 -lgdi32 -luser32
$(BUILD)/tests/test_ph1_com_crypto_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lcrypt32 -ladvapi32 -lrpcrt4
$(BUILD)/tests/test_h32_comdat_b3_1440.exe: TEST_LIBS += -lurlmon
$(BUILD)/tests/test_stk64k_p2u_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_p3_gditext_flk_1440.exe: TEST_LIBS += -lgdi32 -lole32 -lshell32 -luuid
$(BUILD)/tests/test_h19_post138b_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lwbemuuid -lsetupapi -lmsi
$(BUILD)/tests/test_sib_stl_t4a_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32 -ladvapi32 -lshlwapi -lshell32 -lsetupapi -lmsi
$(BUILD)/tests/test_h20_s2_gfx_p2_1440.exe: TEST_LIBS += -lole32 -luuid -lwindowscodecs
$(BUILD)/tests/test_post141_mopup_1440.exe: TEST_LIBS += -lcrypt32 -ladvapi32 -lbcrypt -lole32 -lgdi32 -luuid
$(BUILD)/tests/test_startup_perf_p3_1440.exe: TEST_LIBS += -lgdi32 -lole32 -luuid
$(BUILD)/tests/test_nh_d4_audio_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfreadwrite -lmfuuid -lstrmiids
$(BUILD)/tests/test_h82_p1_wsi1_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfreadwrite -lmfuuid -lstrmiids
$(BUILD)/tests/test_h83_p0_wsi1_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfreadwrite -lmfuuid -lstrmiids
$(BUILD)/tests/test_h84_p0_dlk2_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfreadwrite -lmfuuid -lstrmiids -lvfw32 -lole32 -loleaut32 -luuid -lgdi32 -luser32
$(BUILD)/tests/test_h83_p0_wsi2_1440.exe: TEST_LIBS += -lwinmm -lole32 -luuid -ldxguid
$(BUILD)/tests/test_wwm_audio_wmi_1440.exe: TEST_LIBS += -lwinmm -lws2_32 -lole32 -loleaut32 -luuid -lwbemuuid
$(BUILD)/tests/test_h84_p0_wsi1_1440.exe: TEST_LIBS += -lole32 -luuid -lgdi32 -lopengl32 -ld2d1 -ldwrite
$(BUILD)/tests/test_h85_p1_dlk1_1440.exe: TEST_LIBS += -lole32 -luuid -lgdi32 -luser32 -lopengl32 -ld2d1
$(BUILD)/tests/test_h86_p1_dlk1_1440.exe: TEST_LIBS += -lole32 -luuid -lgdi32 -luser32 -ld2d1
$(BUILD)/tests/test_h85_p1_dlk2_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfreadwrite -lmfuuid -lstrmiids -lvfw32 -lole32 -loleaut32 -luuid -lgdi32 -luser32
$(BUILD)/tests/test_h86_p1_wsi1_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfreadwrite -lmfuuid -lstrmiids -lole32 -loleaut32 -luuid -lgdi32 -luser32
$(BUILD)/tests/test_h84_p1_wsi2_1440.exe: TEST_LIBS += -lgdi32 -lole32 -luuid
$(BUILD)/tests/test_h85_p3_com4_1440.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/test_h85_p3_com6_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h86_p2_perf1_1440.exe: TEST_LIBS += -ld2d1 -lgdi32 -luser32 -lole32 -loleaut32 -luuid -lwbemuuid -lws2_32
$(BUILD)/tests/test_h87_p2_perf1_1440.exe: TEST_LIBS += -ld2d1 -ldwrite -lgdi32 -luser32 -lole32 -luuid -lopengl32
$(BUILD)/tests/wave_1169_audio_pw_mf_deadlocks.exe: TEST_LIBS += -ldsound -lstrmiids
$(BUILD)/tests/wave_1183_rtworkq_fiber_cb_final.exe: TEST_LIBS += -lmfuuid
$(BUILD)/tests/wave_1126_msvcrt_dshow_kernelext.exe: TEST_LIBS += -lstrmiids
$(BUILD)/tests/wave_1402_h4_deadlock_leak.exe: TEST_LIBS += -lstrmiids
$(BUILD)/tests/wave_1405_h4_sibs_safety.exe: TEST_LIBS += -lcrypt32 -lole32 -loleaut32 -luuid -lmfuuid -lgdi32
$(BUILD)/tests/wave_1410_h4_sibs_d2d_dshow_flush.exe: TEST_LIBS += -lstrmiids -lddraw -lole32 -loleaut32 -luuid -ldwrite -lcrypt32 -lpsapi
$(BUILD)/tests/p1_2_audio_dmusic_480.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h20_s6_caps_1440.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/test_wave_ab_clis_dm_1439.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/rasapi32.exe: TEST_LIBS += -lrasapi32
$(BUILD)/tests/test_stubs_p1_w13_1440.exe: TEST_LIBS += -lwebservices
$(BUILD)/tests/test_small_batch2_1440.exe: TEST_LIBS += -lstrmiids -lmf -lmfplat -lmfuuid
$(BUILD)/tests/test_h35_p0_av02_toctou_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lshlwapi -lshell32 -ladvapi32
$(BUILD)/tests/test_h39_p0_ole_shl_cry_1440.exe: TEST_LIBS += -lole32 -luuid -lshell32 -lcrypt32 -lbcrypt -ladvapi32
$(BUILD)/tests/test_p2_backlog_a_1440.exe: TEST_LIBS += -lsetupapi
$(BUILD)/tests/test_h23_c3b_tail_1440.exe: TEST_LIBS += -lole32 -luuid -lwinspool -lstrmiids -lmfplat -lmf -lmfreadwrite -lmfuuid
$(BUILD)/tests/test_p1_sv1_ts1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lrpcrt4 -lshell32 -ladvapi32
$(BUILD)/tests/wave_1037_p1_media_install.exe: TEST_LIBS += -lmsi
$(BUILD)/tests/delguard_590.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/ddraw.exe: TEST_LIBS += -lddraw -lole32 -luuid
$(BUILD)/tests/wave_1308_ddraw_conformance.exe: TEST_LIBS += -lddraw -lole32 -luuid -lgdi32
$(BUILD)/tests/test_wave_t_conf_win32u_wsd_1439.exe: TEST_LIBS += -lddraw -lole32 -luuid -lgdi32
$(BUILD)/tests/amstream.exe: TEST_LIBS += -lstrmiids -lddraw -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h12_w3a_dshow_1440.exe: TEST_LIBS += -lstrmiids -lddraw -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/test_h13_w4a_dshow_cut_1440.exe: TEST_LIBS += -lstrmiids -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/test_h13_w9a2_gdi_1440.exe: TEST_LIBS += -lstrmiids -lole32 -loleaut32 -luuid -lgdi32 -luser32
$(BUILD)/tests/test_wave_s_conf_media_gl_1439.exe: TEST_LIBS += -lstrmiids -lddraw -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_wave_y_comctl_advapi_1439.exe: TEST_LIBS += -lcomctl32
$(BUILD)/tests/wave_909.exe: TEST_LIBS += -lddraw -ldinput8 -ldxguid -lole32 -luuid
$(BUILD)/tests/test_live_lists_1440.exe: TEST_LIBS += -lws2_32 -liphlpapi -lpsapi -ldbghelp -ladvapi32 -lole32
$(BUILD)/tests/test_video_codecs_1440.exe: TEST_LIBS += -lvfw32 -lole32 -luuid -lstrmiids -lmfplat -lmfuuid -lgdi32
$(BUILD)/tests/test_mvproc_1440.exe: TEST_LIBS += -lole32 -luuid -lmfplat -lmfuuid
$(BUILD)/tests/test_read_twice_1440.exe: TEST_LIBS += -loleaut32 -lole32 -luuid -lsetupapi
$(BUILD)/tests/com_server_state_1440.exe: TEST_LIBS += -lws2_32
$(BUILD)/tests/test_com_classes_1440.exe: TEST_LIBS += -luser32 -lshell32 -lole32 -loleaut32 -loleacc -luuid
$(BUILD)/tests/test_bits_1440.exe: TEST_LIBS += -lws2_32 -lole32 -luuid
$(BUILD)/tests/wave_914.exe: TEST_LIBS += -lws2_32 -liphlpapi -ldnsapi
$(BUILD)/tests/test_wave_be_iphlp_dns_1439.exe: TEST_LIBS += -lws2_32 -liphlpapi -ldnsapi
$(BUILD)/tests/wave_915.exe: TEST_LIBS += -lrpcrt4 -lsecur32 -lcrypt32 -ladvapi32
$(BUILD)/tests/wave_920.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/wave_922.exe: TEST_LIBS += -lsetupapi -ldbghelp -ladvapi32
$(BUILD)/tests/test_perf_storm_proc_net_wmi_1440.exe: TEST_LIBS += -lsetupapi
$(BUILD)/tests/test_sib_ph1_lck1_1440.exe: TEST_LIBS += -lsetupapi
$(BUILD)/tests/test_h77_p0_dlk_1440.exe: TEST_LIBS += -lws2_32 -lcrypt32 -ladvapi32
$(BUILD)/tests/test_h78_p1_dlk_1440.exe: TEST_LIBS += -lole32 -luuid -lwininet -lwinmm -lgdi32 -luser32 -lstrmiids
$(BUILD)/tests/test_h89_p1_dlk1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32 -lstrmiids -lmfplat -lmfuuid
$(BUILD)/tests/wave_1067_abseil_dbghelp_pdb.exe: TEST_LIBS += -ldbghelp
$(BUILD)/tests/ole_wave1_573.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_887.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/d3drm.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/urlmon.exe: TEST_LIBS += -lurlmon
$(BUILD)/tests/p2_web_436.exe: TEST_LIBS += -lurlmon
$(BUILD)/tests/p2_2_web_mshtml_487.exe: TEST_LIBS += -lurlmon -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_sib_stl_t4c_1440.exe: TEST_LIBS += -lurlmon -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_p2_mshtml_w1_1440.exe: TEST_LIBS += -lurlmon -lole32 -loleaut32 -lws2_32 -luuid
$(BUILD)/tests/test_p2_mshtml_w2_dom_1440.exe: TEST_LIBS += -lurlmon -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h85_p3_com3_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_p2_mshtml_w3_1440.exe: TEST_LIBS += -lurlmon -lole32 -loleaut32 -lws2_32 -luuid
$(BUILD)/tests/test_p2_mshtml_w4_1440.exe: TEST_LIBS += -lurlmon -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h11_w1i_mshtml_1440.exe: TEST_LIBS += -lurlmon -lole32 -loleaut32 -lws2_32 -luuid
$(BUILD)/tests/test_h55_p1_mshtml_stl_1440.exe: TEST_LIBS += -lurlmon -lole32 -loleaut32 -lshlwapi -luser32 -ladvapi32 -luuid
$(BUILD)/tests/test_h55_p1_prf10_av5_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luser32 -luuid -lws2_32
$(BUILD)/tests/test_h57_p1_perf_1440.exe: TEST_LIBS += -lws2_32 -lgdi32 -luser32 -ladvapi32 -lpsapi
$(BUILD)/tests/test_h58_p1_perf_1440.exe: TEST_LIBS += -lws2_32 -lgdi32 -luser32 -ladvapi32
$(BUILD)/tests/test_h60_p1_perf_1440.exe: TEST_LIBS += -lws2_32 -lgdi32 -luser32 -ladvapi32 -lole32 -lcomctl32 -lbcrypt
$(BUILD)/tests/test_h64_p1_perf2_1440.exe: TEST_LIBS += -lws2_32 -luser32
$(BUILD)/tests/test_sib_ph1_alc_rt_xhr_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lws2_32 -lrpcrt4 -luser32
$(BUILD)/tests/test_sib_ph1_alc_krb_vk_1440.exe: TEST_LIBS += -lws2_32
$(BUILD)/tests/test_opus_p4_unify_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h36_p1_p2_web_inst_1440.exe: TEST_LIBS += -lurlmon -lole32 -loleaut32 -luuid -lws2_32
$(BUILD)/tests/test_h41_p0_wbem_loc_siw06_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_sib_uo_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/test_sib_disp_byref_b4_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/p2_2_web_ifaces_495.exe: TEST_LIBS += -lurlmon -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h32_abi_crs1_1440.exe: TEST_LIBS += -lws2_32 -ladvapi32 -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h32_core_perf_io_1440.exe: TEST_LIBS += -lws2_32 -ladvapi32
$(BUILD)/tests/wave_1134_sweep92_crt_actctx_crypt_sh.exe: TEST_LIBS += -lurlmon
$(BUILD)/tests/test_s123_w4_sh_gdi_1440.exe: TEST_LIBS += -lurlmon
$(BUILD)/tests/test_h20_s4_p2b_1440.exe: TEST_LIBS += -lurlmon -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_1296_urlmon_netsec_conformance.exe: TEST_LIBS += -lwinhttp -lwininet -lurlmon -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_1306_urlmon_closure.exe: TEST_LIBS += -lurlmon -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_1363_net_http_tls_reg_sibs.exe: TEST_LIBS += -lurlmon -ldnsapi -lwininet -lwinhttp -lsecur32 -lcrypt32 -lbcrypt -lws2_32 -ladvapi32 -lole32 -luuid
$(BUILD)/tests/test_sib_http_urlmon_1440.exe: TEST_LIBS += -lws2_32 -lole32 -loleaut32 -luuid -lwininet -lwinhttp -lurlmon -lcrypt32 -lmsxml6
$(BUILD)/tests/wave_1375_net_tls_rpc_svc.exe: TEST_LIBS += -lws2_32 -lsecur32 -lcrypt32 -ladvapi32 -ldnsapi -lwininet -lwinhttp -lrpcrt4 -liphlpapi
$(BUILD)/tests/wave_1395_h3_deadlock_vk_leaks.exe: TEST_LIBS += -ldsound -ldbghelp -lwinspool -lstrmiids -lole32 -loleaut32 -lcrypt32 -luuid
$(BUILD)/tests/wave_1379_conf_urlmon_net.exe: TEST_LIBS += -lwinspool -liphlpapi -lurlmon -lole32 -lws2_32 -lcrypt32
$(BUILD)/tests/wave_1382_p4_ui_imm_dde.exe: TEST_LIBS += -lcomdlg32 -ladvapi32
$(BUILD)/tests/wave_1383_p4_net_com_media.exe: TEST_LIBS += -lws2_32 -lsecur32 -lcrypt32 -ladvapi32 -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_1385_conf_script_xml.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lurlmon -lddraw -luser32 -lgdi32 -ladvapi32
$(BUILD)/tests/wave_1387_conf_msi_shell.exe: TEST_LIBS += -lshell32 -lshlwapi -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/wave_1399_conf_shell_crt.exe: TEST_LIBS += -lshell32 -lole32 -luuid -luser32
$(BUILD)/tests/wave_1388_conf_crt_crypto.exe: TEST_LIBS += -lws2_32 -lcrypt32 -ladvapi32
$(BUILD)/tests/test_conf_phase1_tail_1435.exe: TEST_LIBS += -luser32 -lgdi32 -lole32 -lcomctl32 -ladvapi32 -luuid
$(BUILD)/tests/wave_1391_h3b_core_locks.exe: TEST_LIBS += -loleaut32 -lwinhttp -lwininet -lrpcrt4 -lgdi32
$(BUILD)/tests/wave_1392_h3e_core_scale.exe: TEST_LIBS += -lws2_32 -ldbghelp
$(BUILD)/tests/wave_1396_sib_recmutex_fl.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_1397_h3d_unify_bugs.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -ladvapi32 -lbcrypt -lrpcrt4 -lwinhttp -lversion
$(BUILD)/tests/wave_1310_net_crypto_conformance.exe: TEST_LIBS += -lws2_32 -ladvapi32 -liphlpapi
$(BUILD)/tests/wave_1314_track3_pass2_audit.exe: TEST_LIBS += -lurlmon -lwininet -liphlpapi -lole32 -loleaut32 -luuid -lwbemuuid -lcrypt32 -lwintrust
$(BUILD)/tests/wave_1317_track3_conformance_closure.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/wave_1320_scrrun_scrobj_conformance.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_sib_disp_byref_b3_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -Wl,--add-stdcall-alias
$(BUILD)/tests/wave_1322_vbscript_conformance.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_1327_track3_pass3_jscript_closure.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lrpcrt4 -lws2_32
$(BUILD)/tests/wave_1303_track3_safety_perf.exe: TEST_LIBS += -lws2_32 -lhttpapi -ladvapi32 -lole32 -luuid
$(BUILD)/tests/shellns_590.exe: TEST_LIBS += -lshell32 -lole32 -lshlwapi -luuid -lgdi32
$(BUILD)/tests/p3_shell32_444.exe: TEST_LIBS += -lshell32 -lole32 -lshlwapi -luuid -lcomctl32
$(BUILD)/tests/test_p3_shell_1433.exe: TEST_LIBS += -lshell32 -lole32 -lshlwapi -luuid -lcomctl32
$(BUILD)/tests/test_conf_k32_ntdll_psapi_1434.exe: TEST_LIBS += -lpsapi -lnormaliz
$(BUILD)/tests/wave_888.exe: TEST_LIBS += -lshell32 -lole32 -loleaut32 -lshlwapi -luuid -lgdi32 -luser32
$(BUILD)/tests/p3_sec_442.exe: TEST_LIBS += -lcrypt32 -ladvapi32
$(BUILD)/tests/p3_ui_print_449.exe: TEST_LIBS += -lwinspool -lcomdlg32 -lole32
$(BUILD)/tests/wave_1325_track2_pass3_winstation_cursor.exe: TEST_LIBS += -lwinspool
$(BUILD)/tests/wave_1329_d2d1_dwrite_conformance.exe: TEST_LIBS += -ld2d1 -lwindowscodecs -ldxguid
$(BUILD)/tests/test_nh_d1_kern_1440.exe: TEST_LIBS += -lws2_32 -ladvapi32
$(BUILD)/tests/shell_ui_611.exe: TEST_LIBS += -lcomdlg32
# native ddraw.dlls wrapping the builtin (tests/ddraw.c "wrap"): ddwrap/ with d7vk's version resource gets the
# Direct3D shells, ddwrap_other/ (another wrapper) does not
$(BUILD)/tests/ddraw.exe: $(BUILD)/tests/ddwrap/ddraw.dll $(BUILD)/tests/ddwrap_other/ddraw.dll
$(BUILD)/tests/ddwrap/ddraw.dll: tests/ddwrap_dll.c tests/ddwrap_dll.rc | $(BUILD)/tests
	mkdir -p $(BUILD)/tests/ddwrap
	$(WINDRES) -o $(BUILD)/tests/ddwrap/rc.o tests/ddwrap_dll.rc
	$(MINGW) -O2 -shared -static -fno-optimize-sibling-calls -Wl,--kill-at -o $@ $< $(BUILD)/tests/ddwrap/rc.o
$(BUILD)/tests/ddwrap_other/ddraw.dll: tests/ddwrap_dll.c | $(BUILD)/tests
	mkdir -p $(BUILD)/tests/ddwrap_other
	$(MINGW) -O2 -shared -static -fno-optimize-sibling-calls -Wl,--kill-at -o $@ $<
$(BUILD)/tests/test_p6d_mods_locale_1440.exe: $(BUILD)/tests/p6d_proxy/version.dll
$(BUILD)/tests/p6d_proxy/version.dll: tests/p6d_version_proxy_dll.c | $(BUILD)/tests
	mkdir -p $(BUILD)/tests/p6d_proxy
	$(MINGW) -O2 -shared -static -Wl,--kill-at -o $@ $<
$(BUILD)/tests/msacm.exe: TEST_LIBS += -lmsacm32
$(BUILD)/tests/glu.exe: TEST_LIBS += -lglu32
$(BUILD)/tests/crypt32.exe: TEST_LIBS += -lncrypt
$(BUILD)/tests/test_h43_p0_iwa01_c32_msxml_1440.exe: TEST_LIBS += -lcrypt32 -ladvapi32 -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h46_p1_winspool_c32ext_1440.exe: TEST_LIBS += -lwinspool -lcrypt32
$(BUILD)/tests/test_h46_p1_pko03_av5_6_1440.exe: TEST_LIBS += -liphlpapi -ladvapi32 -lole32 -luuid -lwinspool -lcrypt32 -lws2_32
$(BUILD)/tests/ncrypt.exe: TEST_LIBS += -lncrypt
$(BUILD)/tests/wave_1275_ncrypt_pcp_stub.exe: TEST_LIBS += -lncrypt
$(BUILD)/tests/test_h18_seccry_1440.exe: TEST_LIBS += -lncrypt
$(BUILD)/tests/wave_1027_sweep77_78.exe: TEST_LIBS += -lncrypt -lmsacm32 -loleacc
$(BUILD)/tests/wave_1040_sweep81_82.exe: TEST_LIBS += -lmsi -lstrmiids -lurlmon
$(BUILD)/tests/wave_1082_wine_conf_setup_msi_dlg.exe: TEST_LIBS += -lmsi -lcabinet -lsetupapi -lwinspool
$(BUILD)/tests/wave_1304_msi_conformance.exe: TEST_LIBS += -lmsi
$(BUILD)/tests/test_jobs_1440.exe: private TEST_LIBS += -lmsi
$(BUILD)/tests/test_jobs_1440.exe: | $(BUILD)/tests/msi.exe   # msi_ca32.dll, msi_ca64.dll
$(BUILD)/tests/wave_1318_mf_conformance.exe: TEST_LIBS += -lmf -lmfplat -lmfuuid -lole32 -loleaut32 -luuid -lmsdmo -lwmcodecdspuuid
$(BUILD)/tests/wave_1341_media_patch_closure.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lvfw32 -lmf -lmfplat -lmfreadwrite -lmfuuid
$(BUILD)/tests/wave_1324_track4_pass3_ddraw.exe: TEST_LIBS += -lole32 -loleaut32 -lgdi32 -luser32 -lddraw -luuid -lwinmm
$(BUILD)/tests/wave_1328_amstream_quartz_conformance.exe: TEST_LIBS += -lole32 -loleaut32 -lgdi32 -luser32 -lddraw -luuid -lstrmiids
$(BUILD)/tests/wave_1331_msi_closure_conformance.exe: TEST_LIBS += -lmsi -lole32 -luuid -ladvapi32 -lcabinet
$(BUILD)/tests/test_missing_dlls_1433.exe: TEST_LIBS += -lole32 -loleaut32 -lurlmon -lgdi32 -luuid
$(BUILD)/tests/test_h11_w3a_msi_ole_1440.exe: TEST_LIBS += -lole32 -luuid -ladvapi32
$(BUILD)/tests/wave_1333_ole32_dplayx_closure.exe: TEST_LIBS += -lole32 -luuid -luser32
$(BUILD)/tests/wave_1344_siblings_handles_dshow.exe: TEST_LIBS += -lole32 -luuid -luser32 -lgdi32 -lstrmiids
$(BUILD)/tests/wave_1349_reg_pipe_net_dshow.exe: TEST_LIBS += -lws2_32 -lurlmon -lole32 -luuid -lstrmiids
$(BUILD)/tests/wave_1351_media_tls_p5_siblings.exe: TEST_LIBS += -lmsacm32 -lvfw32 -lcomctl32 -lole32 -loleaut32 -luuid -lstrmiids -lmf -lmfplat -lmfuuid -lcrypt32 -lsecur32 -lws2_32 -lgdi32 -luser32
$(BUILD)/tests/wave_1356_hunt1_net_pipe_reg.exe: TEST_LIBS += -lws2_32 -lwinhttp -lcrypt32 -lbcrypt -ladvapi32 -lole32 -luuid
$(BUILD)/tests/wave_1401_titania_h_tls.exe: TEST_LIBS += -lws2_32 -lcrypt32 -lole32 -luuid -lstrmiids -luser32 -lgdi32
$(BUILD)/tests/wave_1358_hunt1_media_audio_kmt.exe: TEST_LIBS += -lwinmm -lmsacm32 -lole32 -luuid -lgdi32 -luser32
$(BUILD)/tests/test_h24_media_1440.exe: TEST_LIBS += -ldinput8 -ldsound -lhid -lole32 -luuid -lstrmiids -lmfplat -lmfuuid -lgdi32 -luser32 -ldxguid
$(BUILD)/tests/test_h25_media_1440.exe: TEST_LIBS += -lwinmm -lmsacm32 -lhid -lole32 -luuid -lmfplat -lmfuuid -lgdi32 -luser32
$(BUILD)/tests/wic.exe: TEST_LIBS += -lwindowscodecs
$(BUILD)/tests/wic_conf_603.exe: TEST_LIBS += -lwindowscodecs -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_899.exe: TEST_LIBS += -lwindowscodecs -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_1063_wine_conf_http_wic.exe: TEST_LIBS += -lwindowscodecs
$(BUILD)/tests/wave_1068_audit39_oom_siblings.exe: TEST_LIBS += -lmfplat -lmfuuid -lwindowscodecs
$(BUILD)/tests/wave_1081_audit43_dx_gfx_safety.exe: TEST_LIBS += -lwindowscodecs -ld2d1 -lole32 -luuid
$(BUILD)/tests/wave_1097_sweep87_gfx_mf_cng.exe: TEST_LIBS += -lwindowscodecs -ld2d1 -lmf -lmfplat -lmfuuid -lole32 -luuid
$(BUILD)/tests/gdiplus.exe: TEST_LIBS += -lgdiplus -lole32
$(BUILD)/tests/gdiplusext.exe: TEST_LIBS += -lgdiplus -lole32
$(BUILD)/tests/test_perf_storm_assets_text_1440.exe: TEST_LIBS += -lgdiplus -lole32
$(BUILD)/tests/test_ws_security_1440.exe: TEST_LIBS += -lwebservices -lcrypt32 -lws2_32
$(BUILD)/tests/test_ws_tls_duplex_1440.exe: TEST_LIBS += -lwebservices -lsecur32 -lcrypt32 -lws2_32
$(BUILD)/tests/test_ws_channel_end_1440.exe: TEST_LIBS += -lwebservices -lws2_32
$(BUILD)/tests/test_h44_p1_ws_chan_cng_1440.exe: TEST_LIBS += -lbcrypt -lwebservices -lws2_32
$(BUILD)/tests/test_tls_revocation_1440.exe: TEST_LIBS += -lwebservices -lcryptnet
$(BUILD)/tests/test_name_server_1440.exe: TEST_LIBS += -lcryptnet
$(BUILD)/tests/test_const_core_1440.exe: TEST_LIBS += -lcrypt32 -ladvapi32
$(BUILD)/tests/test_media_clock_1440.exe: TEST_LIBS += -lmsacm32 -lole32 -luuid -lstrmiids
$(BUILD)/tests/test_h13_w4d_winmm_1440.exe: TEST_LIBS += -lmsacm32
$(BUILD)/tests/test_const_media_1440.exe: TEST_LIBS += -lwinmm -lstrmiids -lmf -lmfplat -lmfuuid -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_dsound_pos_1440.exe: TEST_LIBS += -ldsound -ldmoguids -lole32 -luuid
$(BUILD)/tests/test_h45_p0_aud_xa2_fx_1440.exe: TEST_LIBS += -ldsound -ldmoguids -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h46_p1_dlk_all4_1440.exe: TEST_LIBS += -lstrmiids -lmf -lmfplat -lmfuuid -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h46_p1_dlk01_04_all_1440.exe: TEST_LIBS += -lstrmiids -lmf -lmfplat -lmfuuid -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h46_p1_com_dcomp_mar_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_sound_clock_1440.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/test_sound_wake_1440.exe: TEST_LIBS += -ldsound -lwinmm -lole32 -luuid
$(BUILD)/tests/test_sound_lost_1440.exe: TEST_LIBS += -ldsound -lwinmm -lmf -lmfplat -lmfuuid -lole32 -luuid
$(BUILD)/tests/test_ldap_shared_1440.exe: TEST_LIBS += -lwldap32 -lws2_32
$(BUILD)/tests/test_ldap_rows_1440.exe: TEST_LIBS += -lwldap32 -lws2_32
$(BUILD)/tests/test_ws_rows_1440.exe: TEST_LIBS += -lwebservices -lws2_32
$(BUILD)/tests/test_tls_1440.exe: TEST_LIBS += -lsecur32 -lcrypt32 -ladvapi32 -lws2_32
$(BUILD)/tests/test_h35_p1_sch_tp_fp_1440.exe: TEST_LIBS += -lsecur32 -lcrypt32 -ladvapi32
$(BUILD)/tests/test_h45_p1_d3d10_schannel_1440.exe: TEST_LIBS += -lsecur32 -lcrypt32 -ladvapi32
$(BUILD)/tests/test_schannel_fault_1440.exe: TEST_LIBS += -lsecur32 -lcrypt32 -ladvapi32
$(BUILD)/tests/test_ubisoft_schannel_1440.exe: TEST_LIBS += -lsecur32 -lcrypt32 -ladvapi32
$(BUILD)/tests/test_h14f_schan_1440.exe: TEST_LIBS += -lsecur32 -lcrypt32 -ladvapi32
$(BUILD)/tests/test_net_crypto_sspi_1440.exe: TEST_LIBS += -lws2_32 -lsecur32 -lcrypt32 -ladvapi32
$(BUILD)/tests/test_media_overread_1440.exe: tests/wave_1351_media_tls_p5_siblings.c   # included
$(BUILD)/tests/test_media_overread_1440.exe: TEST_LIBS += -lmsacm32 -lvfw32 -lcomctl32 -lole32 -loleaut32 -luuid -lstrmiids -lmf -lmfplat -lmfreadwrite -lmfuuid -lcrypt32 -lsecur32 -lws2_32 -lgdi32 -luser32 -lwindowscodecs -ldxguid
$(BUILD)/tests/test_ffmpeg_asm_1440.exe: TEST_LIBS += -lole32 -luuid -lstrmiids -lmfplat -lmfreadwrite -lmfuuid
$(BUILD)/tests/test_gfx_d3d_gdi_1440.exe: TEST_LIBS += -lgdi32 -lsetupapi -lole32 -loleaut32 -luuid -lwbemuuid
$(BUILD)/tests/test_http_upload_1440.exe: TEST_LIBS += -lwininet -lwinhttp -lurlmon -lole32 -luuid -lws2_32 -ladvapi32
$(BUILD)/tests/test_wininet_1440.exe: TEST_LIBS += -lwininet -lwinhttp -lws2_32 -lcrypt32 -ladvapi32
$(BUILD)/tests/test_h7_http_rpc_1440.exe: TEST_LIBS += -lwininet -lole32 -loleaut32 -luuid -lws2_32 -liphlpapi -lrpcrt4
$(BUILD)/tests/test_h8_w2a_cbk_drain_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lws2_32 -lsetupapi -lcfgmgr32
$(BUILD)/tests/test_fix_t3_act_midi_1440.exe: private TEST_LIBS += -lwinmm -lsetupapi -lcfgmgr32 -lm
$(BUILD)/tests/test_fix_t3_act_midi_1440.exe: | $(BUILD)/tests/test_frame_trace_1440.exe
$(BUILD)/tests/test_w2e_nls_fetch_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lws2_32
$(BUILD)/tests/test_file_saves_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lvfw32 -lcrypt32 -lwininet -lgdi32 -lshell32 -ladvapi32
$(BUILD)/tests/test_held_files_1440.exe: private TEST_LIBS += -municode -lmscms -lmsi -ladvapi32
$(BUILD)/tests/test_held_files_1440.exe: | $(BUILD)/tests/held_sync.so $(BUILD)/tests/msi.exe   # msi_ca32.dll, msi_ca64.dll; private: msi.exe must not get -municode
$(BUILD)/tests/test_file_sharing_1440.exe: private TEST_LIBS += -municode
$(BUILD)/tests/test_services_startup_1440.exe: private TEST_LIBS += -municode
$(BUILD)/tests/test_file_sharing_1440.exe: | $(BUILD)/tests/file_calls.so
$(BUILD)/tests/test_pc1_doc_1440.exe: private TEST_LIBS += -municode
$(BUILD)/tests/test_env_start_1440.exe: | $(BUILD)/tests/env_start_faults.so
$(BUILD)/tests/test_perf_storm_ui_media_ole_1440.exe: TEST_LIBS += -lwindowscodecs -lmfplat -lmfuuid
$(BUILD)/tests/test_perf_storm_wayland_wsi_1440.exe: TEST_LIBS += -ldwmapi
$(BUILD)/tests/test_opt_gdiplus_font_text_1440.exe: TEST_LIBS += -lgdiplus -lole32
$(BUILD)/tests/test_font_lists_1440.exe: TEST_LIBS += -lgdiplus
$(BUILD)/tests/test_gdi_guest_memory_1440.exe: TEST_LIBS += -lusp10 -lgdi32
$(BUILD)/tests/test_suspend_after_unwind_1440.exe: TEST_LIBS += -lrpcrt4
$(BUILD)/tests/test_idle_threads_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfuuid -lstrmiids -lole32
# the loader order of gdiplus (tests/gdiplus_order.c): a fake of Wine's PE gdiplus.dll in its own directory
$(BUILD)/tests/gdiplus.exe: $(BUILD)/tests/gdiplus_order.exe $(BUILD)/tests/gdiplus_wine/gdiplus.dll
$(BUILD)/tests/gdiplus_wine/gdiplus.dll: tests/gdiplus_fake_dll.c | $(BUILD)/tests
	mkdir -p $(BUILD)/tests/gdiplus_wine
	$(MINGW) -O2 -shared -static -Wl,--kill-at -o $@ $<
# a game under the Steam dir's steamapps/ (old libraries: SteamApps/) (tests/wine_names.c): the Steam-helper rule does not cover it
$(BUILD)/tests/wine_names.exe: $(BUILD)/tests/steamapps/common/game/wine_names.exe $(BUILD)/tests/SteamApps/common/game/wine_names.exe
$(BUILD)/tests/steamapps/common/game/wine_names.exe $(BUILD)/tests/SteamApps/common/game/wine_names.exe: tests/wine_names.c | $(BUILD)/tests
	mkdir -p $(dir $@)
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/d2d1.exe: TEST_LIBS += -ld2d1 -lwindowscodecs -ldxguid
$(BUILD)/tests/test_h7_gfx_d2d_1440.exe: TEST_LIBS += -ld2d1 -ldxguid
$(BUILD)/tests/test_h15b_d2d_1440.exe: TEST_LIBS += -ld2d1 -ldxguid
$(BUILD)/tests/test_h16b_d2d_1440.exe: TEST_LIBS += -ld2d1 -ldxguid
$(BUILD)/tests/test_h17_uid2d_1440.exe: TEST_LIBS += -ld2d1 -ldwrite -ldxguid -luuid -lole32 -luser32
$(BUILD)/tests/test_h91_p1_dlk2_1440.exe: TEST_LIBS += -lmfplat -lmf -lmfuuid -ldwrite -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h16_rodgfx_1440.exe: TEST_LIBS += -ldwrite -ld2d1 -lwindowscodecs -ldxguid -luuid -lole32 -lsetupapi -lcfgmgr32 -luser32
$(BUILD)/tests/test_h17_hdlflg_1440.exe: TEST_LIBS += -ld2d1 -ldxguid -lwinmm -Wl,--kill-at
$(BUILD)/tests/test_h18_comwrt_1440.exe: TEST_LIBS += -lwebservices
$(BUILD)/tests/test_h9_w2b_d2d1_1440.exe: TEST_LIBS += -ld2d1 -lwindowscodecs -ldxguid -luuid
$(BUILD)/tests/test_h21_s2_p1_gfx_1440.exe: TEST_LIBS += -ld2d1 -ldwrite -lwindowscodecs -lddraw -ldxguid -luuid -lgdi32 -lole32
$(BUILD)/tests/test_h21_s2s4_s133w1_1440.exe: TEST_LIBS += -ldwrite -lwindowscodecs -luuid -lgdi32 -lole32 -luser32
$(BUILD)/tests/test_h10_w2a_d2d_1440.exe: TEST_LIBS += -ld2d1 -ldwrite -lwindowscodecs -luuid -lgdi32 -lole32
$(BUILD)/tests/test_h13_w5a_d2d_dw_1440.exe: TEST_LIBS += -ld2d1 -ldwrite -lwindowscodecs -ldxguid -luuid -lgdi32 -lole32
$(BUILD)/tests/test_h12_w2d_w32u_gdi_1440.exe: TEST_LIBS += -ld2d1 -ldxguid -luuid -lgdi32 -luser32
$(BUILD)/tests/test_h10_w3d_dw_d2d_1440.exe: TEST_LIBS += -ldwrite -ld2d1 -lwindowscodecs -ldxguid -luuid
$(BUILD)/tests/test_h10_p4_polish_1440.exe: TEST_LIBS += -ldwrite -ld2d1 -lwindowscodecs -ldxguid -luuid -lole32 -lcomdlg32 -lgdi32 -luser32
$(BUILD)/tests/test_h12_w5b_tail_p1_1440.exe: TEST_LIBS += -lole32 -luuid -luser32
$(BUILD)/tests/test_h12_w3c_avi_dmus_1440.exe: TEST_LIBS += -Wl,--kill-at
$(BUILD)/tests/test_h14_p113t_1440.exe: TEST_LIBS += -Wl,--kill-at -lole32 -loleaut32 -luuid -limm32 -ladvapi32
$(BUILD)/tests/test_wave_bu_dev_gfx_sys_1439.exe: TEST_LIBS += -ld2d1 -ldxguid
$(BUILD)/tests/test_wave_v_conf_tail_1439.exe: TEST_LIBS += -ld2d1 -lwindowscodecs -ldxguid
$(BUILD)/tests/test_wave_ah_p1_tail_1439.exe: TEST_LIBS += -lmfplat -lmfuuid -lole32 -luuid
$(BUILD)/tests/test_wave_bt_dplay_sapi_mf_1439.exe: TEST_LIBS += -lmf -lmfplat -lmfuuid -lole32 -luuid
$(BUILD)/tests/test_wave_cb_p1_tail_1439.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_wave_cc_u32_aux_marshal_1439.exe: TEST_LIBS += -lole32 -luuid -ladvapi32
$(BUILD)/tests/test_wave_ca_mf_dinput_1439.exe: TEST_LIBS += -lmf -lmfplat -lmfuuid -lole32 -luuid
$(BUILD)/tests/test_wave_cg_mfplat_1439.exe: TEST_LIBS += -lmfplat -lmfuuid -lole32 -luuid
$(BUILD)/tests/test_wave_cd_dwp_kbdus_1439.exe: TEST_LIBS += -ladvapi32
$(BUILD)/tests/test_wave_ce_ddraw_reg_1439.exe: TEST_LIBS += -lddraw -lole32 -luuid -lgdi32
$(BUILD)/tests/test_p2_i386_ws2_ctrl_ddraw_1440.exe: TEST_LIBS += -lddraw -ldxguid -lole32 -luuid -lgdi32
$(BUILD)/tests/test_p2_com_mf_wmv_1440.exe: TEST_LIBS += -lmfplat -lmfreadwrite -lmfuuid
$(BUILD)/tests/test_p2_mf_evr_edge_1440.exe: TEST_LIBS += -lmfplat -lmf -lmfuuid
$(BUILD)/tests/test_fix_mfengine_evr_1440.exe: TEST_LIBS += -lmfplat -lmf -lmfuuid
$(BUILD)/tests/test_battlebit_mp4_1440.exe: TEST_LIBS += -lmfplat -lmf -lmfreadwrite -lmfuuid -lole32
$(BUILD)/tests/test_battlebit_menu_1440.exe: TEST_LIBS += -lmfplat -lmf -lmfreadwrite -lmfuuid -lole32 -luuid
$(BUILD)/tests/test_s150_tail_1440.exe: TEST_LIBS += -lmfplat -lmf -lmfreadwrite -lmfuuid -lole32 -lshlwapi -limm32 -luuid
$(BUILD)/tests/test_mf_d3d11_handoff_1440.exe: TEST_LIBS += -lmfplat -lmf -lmfreadwrite -lmfuuid -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_ph1_aud_mf_wmv_1440.exe: TEST_LIBS += -lmfplat -lmf -lmfreadwrite -lmfuuid -lole32 -loleaut32 -lstrmiids -luuid
$(BUILD)/tests/test_h68_propsys_mf_1440.exe: TEST_LIBS += -lmfplat -lmf -lmfuuid -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_sib_cxa_api_ext2_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lversion -lwinspool -lcrypt32 -lshell32 -lgdi32 -luser32
$(BUILD)/tests/test_ph1_p3_aud_ms_1440.exe: TEST_LIBS += -lwinmm -lopengl32 -lgdi32 -luser32
$(BUILD)/tests/test_ph1_p3_dshow_msi_1440.exe: TEST_LIBS += -lole32 -lgdi32 -luser32 -lstrmiids -luuid
$(BUILD)/tests/test_sib_cxa_api_ext3_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lurlmon -lcomdlg32 -lshell32 -lgdi32 -luser32
$(BUILD)/tests/test_h59_64_p3_dlk_1440.exe: TEST_LIBS += -lws2_32 -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_p5c_hwvideo_capture_1440.exe: TEST_LIBS += -lmfplat -lmf -lmfuuid -ldxva2 -lole32 -loleaut32 -lstrmiids -luuid
$(BUILD)/tests/test_ports_1440.exe: TEST_LIBS += -lws2_32
$(BUILD)/tests/test_cancel_stop_1440.exe: TEST_LIBS += -lsetupapi -lcfgmgr32 -lhid
$(BUILD)/tests/test_h10_w3a_sys_1440.exe: TEST_LIBS += -lsetupapi -lole32 -loleaut32 -luuid -lstrmiids -luser32
$(BUILD)/tests/test_devices_1440.exe: TEST_LIBS += -lsetupapi -lcfgmgr32
$(BUILD)/tests/test_controllers_1440.exe: TEST_LIBS += -lsetupapi -lhid -lwinmm
$(BUILD)/tests/test_pads_1440.exe: TEST_LIBS += -lwinmm
$(BUILD)/tests/test_pads_raw_1440.exe: TEST_LIBS += -lhid
$(BUILD)/tests/test_hotplug_1440.exe: TEST_LIBS += -lhid -lsetupapi -lxinput
$(BUILD)/tests/test_h13_w2b_input_1440.exe: TEST_LIBS += -lhid -lsetupapi -lxinput -lruntimeobject
$(BUILD)/tests/test_h14d_dinput_1440.exe: TEST_LIBS += -ldinput8 -ldxguid -lhid -lsetupapi -lxinput -lruntimeobject -lole32 -luuid
$(BUILD)/tests/test_h17_hiddc_1440.exe: TEST_LIBS += -ldinput8 -ldxguid -lhid -lsetupapi -lole32 -luuid
$(BUILD)/tests/test_h15d_input_1440.exe: TEST_LIBS += -ldinput8 -ldxguid -lhid -lsetupapi -lruntimeobject -lole32 -luuid -limm32 -lgdi32 -luser32
$(BUILD)/tests/test_h16d_inp_1440.exe: $(BUILD)/tests/gameinput_fake.dll
$(BUILD)/tests/test_h16d_inp_1440.exe: TEST_LIBS += -ldinput8 -ldxguid -lhid -lsetupapi -lruntimeobject -lole32 -luuid -lgdi32 -luser32
$(BUILD)/tests/test_h16l_web_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -ladvapi32
$(BUILD)/tests/test_hotplug_1440.exe: tests/thread_wakes.h
$(BUILD)/tests/test_pads_raw_1440.exe: tests/thread_wakes.h
$(BUILD)/tests/test_pads_feel_1440.exe: TEST_LIBS += -lwinmm -ldinput8 -ldxguid
$(BUILD)/tests/test_pads_feel_1440.exe: tests/thread_wakes.h | $(BUILD)/tests/fake_evdev.so $(BUILD)/tests/fake_asound/libasound.so.2
$(BUILD)/tests/fake_asound/libasound.so.2: tests/fake_asound.c | $(BUILD)/tests
	mkdir -p $(dir $@)
	$(UNIXCC) -O2 -shared -fPIC -o $@ $< -ldl
$(BUILD)/tests/test_h14a_vkwl_1440.exe: | $(BUILD)/tests/stub_vk_nogipa/libvulkan.so.1
$(BUILD)/tests/stub_vk_nogipa/libvulkan.so.1: tests/stub_vk_nogipa.c | $(BUILD)/tests
	mkdir -p $(dir $@)
	$(UNIXCC) -O2 -shared -fPIC -o $@ $<
$(BUILD)/tests/test_dinput_replug_1440.exe: TEST_LIBS += -lsetupapi -lhid -lwinmm -ldinput8 -ldxguid
$(BUILD)/tests/test_h19_post138a_1440.exe: TEST_LIBS += -lole32 -lgdi32 -lsetupapi
$(BUILD)/tests/test_dinput_hid_1440.exe: TEST_LIBS += -lsetupapi -lhid -lwinmm -ldinput8 -ldxguid
$(BUILD)/tests/test_hades_hid_1440.exe: TEST_LIBS += -lsetupapi -lhid
$(BUILD)/tests/test_hades_ctrl_map_1440.exe: TEST_LIBS += -lsetupapi -lhid -lwinmm -ldinput8 -ldxguid -lruntimeobject
$(BUILD)/tests/test_input_xproc_1440.exe: TEST_LIBS += -ldinput8 -ldinput -ldxguid
$(BUILD)/tests/test_portal_ui_1440.exe: TEST_LIBS += -lcomdlg32 -lcomctl32 -lole32 -luuid
$(BUILD)/tests/test_controllers_1440.exe $(BUILD)/tests/test_p6c_dstorage_1440.exe: tests/thread_wakes.h
$(BUILD)/tests/test_p2_mm1_tl_1440.exe: TEST_LIBS += -lwinmm
$(BUILD)/tests/test_p2_mm1_tl_1440.exe: tests/thread_wakes.h tests/linux_id.h
$(BUILD)/tests/test_p7f2_seq_fuzz_sec_1440.exe: TEST_LIBS += -lncrypt -ld2d1 -ldwrite -lwindowscodecs -lmf -lmfplat -lmfuuid -lstrmiids -lmmdevapi -ldinput8 -ldxguid -lhid -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_p2_com_notimpl_w5_1440.exe: TEST_LIBS += -lmfplat -lmfuuid -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_p2_conf_reg_1440.exe: TEST_LIBS += -lgdi32 -luser32 -lole32 -luuid
$(BUILD)/tests/test_players_1440.exe: TEST_LIBS += -lole32 -luuid -lmfreadwrite -lmf -lmfplat -lmfuuid -luser32
$(BUILD)/tests/test_media_sync_1440.exe: TEST_LIBS += -lole32 -luuid -lstrmiids -lmfreadwrite -lmf -lmfplat -lmfuuid -luser32
$(BUILD)/tests/test_h7_media_dshow_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lstrmiids -lmfreadwrite -lmf -lmfplat -lmfuuid -luser32
$(BUILD)/tests/test_h22_s5_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lstrmiids -lmfreadwrite -lmf -lmfplat -lmfuuid -luser32
$(BUILD)/tests/test_proton_crypto_1440.exe: TEST_LIBS += -lcrypt32 -lws2_32 -lsetupapi -lwinusb -ladvapi32
$(BUILD)/tests/test_proton_crypto_1440.exe: tests/crypt32_trust_fixtures.h | $(BUILD)/tests/proton_crypto_hooks.so
$(BUILD)/tests/wave_1440_media_lock_faults.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lstrmiids -lshlwapi -lmfreadwrite -lmf -lmfplat -lmfuuid -luser32
$(BUILD)/tests/test_sib_com_media_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lstrmiids -lmf -lmfplat -lmfuuid -luser32
$(BUILD)/tests/test_p2_com_dshow_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lstrmiids
$(BUILD)/tests/test_h22_media_slots_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lstrmiids
$(BUILD)/tests/test_h23_s2_p1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -ldxguid
$(BUILD)/tests/test_h23_s5_rem_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfuuid -lole32 -loleaut32 -luuid -lwininet
$(BUILD)/tests/test_h23_c3b_s5_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_graphs_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lstrmiids -lwinmm
$(BUILD)/tests/test_p2_i386_media_p0_1440.exe: TEST_LIBS += -lmfplat -lmfuuid
$(BUILD)/tests/d2d1_geom.exe: TEST_LIBS += -ld2d1 -ldxguid
$(BUILD)/tests/d2d1_effect.exe: TEST_LIBS += -ld2d1 -ldxguid
$(BUILD)/tests/d2d1_factory7.exe: TEST_LIBS += -ld2d1 -ldxguid
$(BUILD)/tests/d2d1_ink.exe: TEST_LIBS += -ld2d1 -lwindowscodecs -ldxguid
$(BUILD)/tests/d2d1_svg.exe: TEST_LIBS += -ld2d1 -ldxguid
$(BUILD)/tests/test_sib_ph1_d2d_1440.exe: TEST_LIBS += -ld2d1 -ldwrite -lwindowscodecs -lole32 -luser32 -ldxguid
$(BUILD)/tests/test_stubs_p1_w9_1440.exe: TEST_LIBS += -lole32 -lshlwapi -lwindowscodecs -ldxguid
$(BUILD)/tests/test_fuzz_f7_1440.exe: TEST_LIBS += -lole32 -lwindowscodecs -luuid
$(BUILD)/tests/test_stubs_p2_w5_1440.exe: TEST_LIBS += -lws2_32 -lole32 -ladvapi32 -lwinmm
$(BUILD)/tests/test_s148_w1_1440.exe: TEST_LIBS += -lws2_32 -ladvapi32
$(BUILD)/tests/wave_1034_d2d1_imgsrc.exe: TEST_LIBS += -ld2d1 -lwindowscodecs -ldxguid
$(BUILD)/tests/wave_1187_d2d1_complete_100.exe: TEST_LIBS += -ld2d1 -ldxguid
$(BUILD)/tests/gameinput.exe: TEST_LIBS += -lruntimeobject
$(BUILD)/tests/mmdevapi.exe: TEST_LIBS += -lmmdevapi -lruntimeobject
$(BUILD)/tests/test_window_messages_1440.exe: TEST_LIBS += -lwinmm
$(BUILD)/tests/test_p5d_pipewire_audio_1440.exe: TEST_LIBS += -lole32 -lwinmm -luuid -lmmdevapi
$(BUILD)/tests/test_term_locks_1440.exe: TEST_LIBS += -lmsacm32
$(BUILD)/tests/callback_exceptions_1440.exe: tests/test_hooks.h
$(BUILD)/tests/callback_exceptions_1440.exe: TEST_LIBS += -lmsacm32 -loleaut32 -luuid -ladvapi32
$(BUILD)/tests/test_audio_lock_faults_1440.exe: TEST_LIBS += -lmmdevapi -lruntimeobject -ldsound -lmsacm32 -ldmoguids
$(BUILD)/tests/test_h11_w1f_gpu_aud_1440.exe: TEST_LIBS += -ldxva2 -ldsound -lole32 -luuid -ldmoguids
$(BUILD)/tests/propsys.exe: TEST_LIBS += -lpropsys -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h71_p0_av_probe_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h72_p0_av_core_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lshell32 -lgdi32 -ladvapi32
$(BUILD)/tests/wave_1189_shell_com_100.exe: TEST_LIBS += -lpropsys -lshell32 -lole32 -loleaut32 -luuid -lcomdlg32
$(BUILD)/tests/wmi.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_ph1_com_wmi_async_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_1266_wmi_storage_dg.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_1359_hunt1_win11_nt_psapi.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/game_p0_540.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/wtsapi.exe $(BUILD)/tests/test_fix_services_1440.exe: TEST_LIBS += -lwtsapi32
$(BUILD)/tests/test_fix_services_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lwbemuuid
$(BUILD)/tests/test_swbf2_session1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lwbemuuid -lshell32 -ladvapi32 -lwtsapi32
$(BUILD)/tests/test_swbf2_tok_cert_1440.exe: TEST_LIBS += -lcrypt32 -lws2_32 -ladvapi32 -lwtsapi32 -municode
# the OS pieces of the GameInput redistributable (tests/gameinput_os.c); a fake GameInputRedist.dll and an empty DLL
$(BUILD)/tests/gameinput_os.exe: tests/gameinput_os.c $(BUILD)/tests/gameinput_fake.dll $(BUILD)/tests/fakedll.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< -lwtsapi32 -lruntimeobject $(TEST_LIBS)
$(BUILD)/tests/gameinput_fake.dll: tests/gameinput_fake_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -Wl,--kill-at -o $@ $<
# an installable driver for OpenDriver (tests/winmm.c)
# a DLL that frees itself while its CRT thread runs (tests/crtconf.c)
$(BUILD)/tests/crtconf.exe: $(BUILD)/tests/crtconf_dll.dll
$(BUILD)/tests/crtconf_dll.dll: tests/crtconf_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -Wl,--kill-at -o $@ $<
$(BUILD)/tests/winmm.exe: $(BUILD)/tests/drvtest.dll
$(BUILD)/tests/drvtest.dll: tests/drvtest_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -Wl,--kill-at -o $@ $< -lwinmm
$(BUILD)/tests/test_spawn_life_dll_1440.dll: tests/test_spawn_life_dll_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -Wl,--kill-at -o $@ $<
$(BUILD)/tests/test_spawn_life_1440.exe: | $(BUILD)/tests/test_spawn_life_dll_1440.dll $(BUILD)/tests/anticheat.exe
$(BUILD)/tests/test_winrt_sxs_sta_dll_1440.dll: tests/test_winrt_sxs_sta_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -DWINRT_TEST_DLL -Wl,--kill-at -o $@ $<
$(BUILD)/tests/test_winrt_sxs_sta_1440.exe: TEST_LIBS += -lole32 -luser32 -ladvapi32 -luuid
$(BUILD)/tests/test_winrt_sxs_sta_1440.exe: | $(BUILD)/tests/test_winrt_sxs_sta_dll_1440.dll
$(BUILD)/tests/test_h24_com_1440.exe: | $(BUILD)/tests/test_winrt_sxs_sta_dll_1440.dll
$(BUILD)/tests/test_h24_futex_a_1440.exe: TEST_LIBS += -luser32 -lgdi32 -ladvapi32
$(BUILD)/tests/test_h24_ui_p1_1440.exe: TEST_LIBS += -luser32 -limm32 -ladvapi32
$(BUILD)/tests/test_h24_wsi_rem_1440.exe: TEST_LIBS += -luser32 -lgdi32
$(BUILD)/tests/test_h24_unwind_b3_1440.exe: TEST_LIBS += -luser32 -lole32 -loleaut32 -lws2_32 -ladvapi32
$(BUILD)/tests/redist_dx.exe: TEST_LIBS += -ld3dx9_43 -ld3dcompiler_43
$(BUILD)/tests/activeds.exe: TEST_LIBS += -lactiveds -ladsiid
$(BUILD)/tests/netapi32.exe: TEST_LIBS += -lnetapi32 -lmpr
$(BUILD)/tests/eat_sparse_p3_470.exe: TEST_LIBS += -loleaut32
$(BUILD)/tests/usp10.exe: TEST_LIBS += -lusp10
$(BUILD)/tests/test_h48_p1_prf01_06_gdi_1440.exe: TEST_LIBS += -lusp10
$(BUILD)/tests/wave_1406_h4_k32_crt_net.exe: TEST_LIBS += -lws2_32 -lole32 -loleaut32 -lcrypt32 -lwininet -lusp10 -lgdi32
$(BUILD)/tests/test_hunt5_com_spy.exe: TEST_LIBS += -Wl,--kill-at -lstrmiids -lurlmon -lole32 -loleaut32 -lshlwapi -lwinmm -luuid
$(BUILD)/tests/test_hunt5_unify_lru.exe: TEST_LIBS += -lole32 -lws2_32 -lrpcrt4 -ladvapi32 -luuid
$(BUILD)/tests/wave_1411_h4_sibs_reg_io.exe: TEST_LIBS += -lole32 -loleaut32 -lshlwapi
$(BUILD)/tests/wave_1412_preexist_fixes.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/wave_1413_conf_net_ws2.exe: TEST_LIBS += -lws2_32 -lwinhttp -lwininet
$(BUILD)/tests/test_dplayx_ws2_1434.exe: TEST_LIBS += -lws2_32
$(BUILD)/tests/test_h20_s1_core_c_1440.exe: TEST_LIBS += -lws2_32 -lole32 -loleaut32 -ladvapi32 -luser32
$(BUILD)/tests/test_post159_p1_1440.exe: TEST_LIBS += -lws2_32 -lstrmiids -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/test_hunt6_ws2_ntio_gdi_1438.exe: TEST_LIBS += -lws2_32 -lgdi32 -luser32
$(BUILD)/tests/test_hunt6_wave_n_1439.exe: TEST_LIBS += -lole32 -luser32 -lcomctl32 -luuid
$(BUILD)/tests/test_conf_smalltail_1435.exe: TEST_LIBS += -lole32 -loleaut32 -lgdi32 -luser32 -lshlwapi
$(BUILD)/tests/test_marshal_sxs_wmi_sibs_1436.exe: TEST_LIBS += -lole32 -loleaut32 -lshlwapi -luser32 -luuid
$(BUILD)/tests/wave_1415_conf_user32.exe: TEST_LIBS += -luser32 -lgdi32
$(BUILD)/tests/wave_1416_conf_user32_dinput.exe: TEST_LIBS += -luser32 -lgdi32 -ldinput8 -ldxguid
$(BUILD)/tests/test_h47_p1_prf_gpu_in_1440.exe: TEST_LIBS += -luser32 -lgdi32
$(BUILD)/tests/test_wave_aj_dinput_1439.exe: TEST_LIBS += -ldinput8 -ldinput -ldxguid
$(BUILD)/tests/wave_1418_conf_url_setup.exe: TEST_LIBS += -luser32 -lgdi32 -lcomdlg32 -lole32 -lsetupapi -lurlmon -lws2_32 -luuid
$(BUILD)/tests/wave_1429_conf_ldap_print_acc_ddraw.exe: TEST_LIBS += -luser32 -lole32 -loleaut32 -loleacc -lcomctl32 -lwinspool -lwldap32 -ldxguid -luuid
$(BUILD)/tests/test_hunt6_opus_p0_1439.exe: TEST_LIBS += -lwinspool -lcomctl32 -lshlwapi -lole32 -lcrypt32 -lrpcrt4
$(BUILD)/tests/test_wave_u_conf_shell_cmd_1439.exe: TEST_LIBS += -lshell32 -lole32 -loleaut32 -luuid -lwinhttp -llz32
$(BUILD)/tests/test_wave_ak_shell_svc_wmi_gl_1439.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -ladvapi32
$(BUILD)/tests/test_wave_bg_p1_tail_1439.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -ldinput8 -ldxguid
$(BUILD)/tests/wave_1419_hunt5_sync.exe: TEST_LIBS += -luser32 -lgdi32 -ladvapi32 -lole32 -luuid
$(BUILD)/tests/wave_1409_h4_tls_apc_iocp.exe: TEST_LIBS += -lws2_32 -lhttpapi -liphlpapi
$(BUILD)/tests/test_wave_ao_sec_xml_sync_1439.exe: TEST_LIBS += -ladvapi32 -lole32 -luser32 -luuid
$(BUILD)/tests/test_wave_bc_com_outer_1439.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_wave_bi_p1_tail2_1439.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_wave_bl_media_1439.exe: TEST_LIBS += -lstrmiids -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_wave_bk_net_http_1439.exe: TEST_LIBS += -lws2_32 -liphlpapi -lwininet -lurlmon -lole32 -luuid
$(BUILD)/tests/test_wave_bo_wmvcore_tail_1439.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/test_media_dlls_wmv_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lwinmm -lgdi32 -luser32 -lmfplat
$(BUILD)/tests/test_wave_bp_http_com_1439.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lwinhttp -lwininet -lurlmon -lws2_32
$(BUILD)/tests/test_wave_bq_sec_ldap_1439.exe: TEST_LIBS += -luser32 -lole32 -luuid -lwldap32 -lws2_32
$(BUILD)/tests/test_distrust_unreadable_1440.exe: TEST_LIBS += -lwldap32
$(BUILD)/tests/test_sib_undo_left_1440.exe: TEST_LIBS += -lwldap32 -lmsi
$(BUILD)/tests/test_locked_reads_1440.exe: TEST_LIBS += -ladvapi32 -lcrypt32 -lws2_32 -lrpcrt4 -lole32 -luuid
$(BUILD)/tests/test_locked_reads_2_1440.exe: TEST_LIBS += -ladvapi32 -lws2_32 -liphlpapi -lole32
$(BUILD)/tests/wave_1440_control_callbacks.exe: TEST_LIBS += -luser32 -lgdi32 -lcomctl32 -lole32 -loleaut32 -ladvapi32 -luuid
$(BUILD)/tests/test_stubs_p1_w2_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -ldxguid
$(BUILD)/tests/test_stubs_p1_w11_1440.exe: TEST_LIBS += -lws2_32 -lole32 -loleaut32 -luuid -lshell32 -lshlwapi -lgdi32 -luser32 -luxtheme
$(BUILD)/tests/test_fuzz_f27_1440.exe: TEST_LIBS += -lws2_32 -lole32 -loleaut32 -luuid -lshell32 -lshlwapi -luser32
$(BUILD)/tests/test_fuzz_r14_1440.exe: TEST_LIBS += -ladvapi32 -lcrypt32
$(BUILD)/tests/test_tail_clean_1440.exe: TEST_LIBS += -ladvapi32 -lcrypt32
$(BUILD)/tests/test_teb_shell_reds_1440.exe: TEST_LIBS += -lshell32 -lole32 -luuid
$(BUILD)/tests/test_setup_wmi_1440.exe: TEST_LIBS += -lsetupapi -lshell32 -lole32 -loleaut32 -lwbemuuid -luuid -ladvapi32
$(BUILD)/tests/test_installers_wmi_1440.exe: TEST_LIBS += -lmsi -lsetupapi -lversion -lshell32 -lole32 -loleaut32 -lwbemuuid -luuid -ladvapi32
$(BUILD)/tests/test_ea_msiserver_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lwbemuuid -luuid -ladvapi32
$(BUILD)/tests/test_sec_acls_shell_1440.exe: TEST_LIBS += -ladvapi32 -lnetapi32 -lshell32 -lole32 -luuid
$(BUILD)/tests/test_list_bars_1440.exe: TEST_LIBS += -luser32 -lgdi32 -lcomctl32
$(BUILD)/tests/test_reg_lists_1440.exe: TEST_LIBS += -lmsi -lsetupapi -lshlwapi -lurlmon -lmsdmo -lmfplat -lstrmiids -lwbemuuid -luuid
$(BUILD)/tests/test_p2_sh_ws_zm_snu3_1440.exe: TEST_LIBS += -luser32 -lole32 -luuid -lurlmon -lwebservices -lws2_32 -ladvapi32
$(BUILD)/tests/test_p2_tl_mfsinks_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfuuid -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h70_p2_perf2_1440.exe: TEST_LIBS += -lole32 -luuid -lws2_32 -lwinmm -liphlpapi -luser32
$(BUILD)/tests/test_h71_p2_perf2_1440.exe: TEST_LIBS += -lole32 -luuid -luser32 -ldxguid
$(BUILD)/tests/test_h72_p1_perf1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/test_h72_p2_perf2_1440.exe: TEST_LIBS += -lole32 -luuid -luser32 -ldxguid
$(BUILD)/tests/test_h72_p2_wsi_1440.exe: TEST_LIBS += -lole32 -luuid -luser32 -lgdi32
$(BUILD)/tests/test_h73_p1_wsi_1440.exe: TEST_LIBS += -lole32 -luuid -luser32 -lgdi32 -lwinmm -ldxguid
$(BUILD)/tests/test_h74_p1_wsi_1440.exe: TEST_LIBS += -lole32 -luuid -luser32 -lgdi32 -lwinmm -ldxguid -lopengl32
$(BUILD)/tests/test_h75_p1_wsi_1440.exe: TEST_LIBS += -lole32 -luuid -luser32 -lgdi32 -lwinmm -ldxguid -lopengl32
$(BUILD)/tests/test_h76_p1_wsi_1440.exe: TEST_LIBS += -lole32 -luuid -luser32 -lgdi32 -lwinmm -ldxguid
$(BUILD)/tests/test_h77_p1_wsi_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lwinmm -lmf -lmfplat -lmfuuid
$(BUILD)/tests/test_h78_p1_wsi1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lwinmm -lmf -lmfplat -lmfuuid -ldxguid -luser32 -ladvapi32
$(BUILD)/tests/test_h79_p1_av1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h80_p1_av2_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lurlmon -lwininet -lshlwapi -lcomctl32 -luser32
$(BUILD)/tests/test_h79_p1_wsi1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lwinmm -lmf -lmfplat -lmfuuid -ladvapi32 -lstrmiids
$(BUILD)/tests/test_h80_p1_perf1_1440.exe: TEST_LIBS += -lole32 -luuid -lgdi32 -luser32 -lm
$(BUILD)/tests/test_h81_p1_perf_1440.exe: TEST_LIBS += -lole32 -luuid -lgdi32 -luser32 -lwinmm -lmfuuid
$(BUILD)/tests/test_h82_p1_perf1_1440.exe: TEST_LIBS += -lole32 -luuid -lgdi32 -luser32 -ladvapi32
$(BUILD)/tests/test_h83_p0_dlk1_1440.exe: TEST_LIBS += -lole32 -luuid -lgdi32 -luser32 -ladvapi32 -lwinmm
$(BUILD)/tests/test_h80_p1_wsi1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lwinmm -lmf -lmfplat -lmfuuid -ladvapi32 -lstrmiids -luser32
$(BUILD)/tests/test_h81_p1_wsi1_1440.exe: TEST_LIBS += -lole32 -luuid -luser32 -lgdi32 -ldinput8 -ldxguid
$(BUILD)/tests/test_h81_p1_wsi2_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lmf -lmfplat -lmfreadwrite -lmfuuid -lstrmiids -luser32
$(BUILD)/tests/test_h73_p2_perf2_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lshlwapi -lws2_32
$(BUILD)/tests/test_h74_p2_perf2_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lshlwapi -luser32 -lgdi32
$(BUILD)/tests/test_h75_p2_perf2_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -ladvapi32 -luser32 -lgdi32
$(BUILD)/tests/test_h75_p0_av_core_1440.exe: TEST_LIBS += -lcrypt32 -lws2_32 -ladvapi32 -luser32
# i386: large-address-aware, as Rust links its programs (memory below 2 GiB first, as on Windows)
$(BUILD)/tests/wave_1080_tokio_x86_namedpipe.exe: TEST_LIBS += $(if $(filter i386,$(ARCH)),-Xlinker --large-address-aware)
$(BUILD)/tests/test_vm_edges_1440.exe: tests/vm_edges_1440.inc
$(BUILD)/tests/test_memory_limit_1440.exe: TEST_LIBS += -ldbghelp
$(BUILD)/tests/test_vm_places_1440.exe: TEST_LIBS += $(if $(filter i386,$(ARCH)),-Xlinker --large-address-aware)
$(BUILD)/tests/test_alim_tebxw_1440.exe: TEST_LIBS += -Wl,--stack,262144 $(if $(filter i386,$(ARCH)),-Xlinker --large-address-aware)
# not large-address-aware on x64 too, where ld has no switch for it: bit 0x20 of the file header's flags taken out
$(BUILD)/tests/test_addresses_1440.exe: tests/test_addresses_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -o $@ $< -lgdi32
	python3 -I -c 'import sys; f = open(sys.argv[1], "r+b"); f.seek(60); at = int.from_bytes(f.read(4), "little") + 22; f.seek(at); b = f.read(1)[0]; f.seek(at); f.write(bytes([b & ~0x20]))' $@
$(BUILD)/tests/test_vm_hbroker_p2p3_1440.exe: tests/test_vm_hbroker_p2p3_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -o $@ $<
	python3 -I -c 'import sys; f = open(sys.argv[1], "r+b"); f.seek(60); at = int.from_bytes(f.read(4), "little") + 22; f.seek(at); b = f.read(1)[0]; f.seek(at); f.write(bytes([b & ~0x20]))' $@
$(BUILD)/tests/test_p7f1_seq_fuzz_core_1440.exe: tests/seq_fuzz/seq_fuzz_core.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< -lws2_32 -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/test_p7f_seq_fuzz_services_1440.exe: tests/test_p7f_seq_fuzz_services_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS) -ladvapi32
$(BUILD)/tests/test_p8s1_fuzz_kern_sec_1440.exe: tests/test_p8s1_fuzz_kern_sec_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p8s2_fuzz_crypto_auth_1440.exe: tests/test_p8s2_fuzz_crypto_auth_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS) -lncrypt
$(BUILD)/tests/test_p8s3_fuzz_gfx_img_1440.exe: tests/test_p8s3_fuzz_gfx_img_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS) -ld2d1 -ldwrite -lwindowscodecs -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_p8s4_fuzz_com_ole_rt_1440.exe: tests/test_p8s4_fuzz_com_ole_rt_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p8s5_fuzz_ui_shell_1440.exe: tests/test_p8s5_fuzz_ui_shell_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p8s6_fuzz_web_net_ent_1440.exe: tests/test_p8s6_fuzz_web_net_ent_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p8s7_fuzz_media_inst_diag_1440.exe: tests/test_p8s7_fuzz_media_inst_diag_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS) -lmf -lmfplat -lmfuuid -lstrmiids -lmmdevapi
$(BUILD)/tests/test_p8r2_fuzz_k32_kbase_1440.exe: tests/test_p8r2_fuzz_k32_kbase_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p8r3_fuzz_crt_eh_1440.exe: tests/test_p8r3_fuzz_crt_eh_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p8r1_fuzz_ntdll_rtl_1440.exe: tests/test_p8r1_fuzz_ntdll_rtl_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p8r4_fuzz_advapi_sec_1440.exe: tests/test_p8r4_fuzz_advapi_sec_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p8r5_fuzz_user_gdi_1440.exe: tests/test_p8r5_fuzz_user_gdi_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p8r6_fuzz_com_ole_sh_1440.exe: tests/test_p8r6_fuzz_com_ole_sh_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p8r7_fuzz_net_dir_1440.exe: tests/test_p8r7_fuzz_net_dir_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p8r8_fuzz_media_gpu_1440.exe: tests/test_p8r8_fuzz_media_gpu_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p8r9_fuzz_inst_sat_1440.exe: tests/test_p8r9_fuzz_inst_sat_1440.c tests/seq_fuzz/seq_fuzz_common.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Itests/seq_fuzz -o $@ $< $(TEST_LIBS)
# no C runtime: a program that has only ntdll, kernel32 and kernelbase at its start
$(BUILD)/tests/test_loaded_modules_1440.exe: tests/test_loaded_modules_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -Wno-cast-function-type -nostdlib -fno-builtin -fno-stack-protector -fno-tree-loop-distribute-patterns -Wl,-e,$(if $(filter i386,$(ARCH)),_entry,entry) -o $@ $< -lkernel32
$(BUILD)/tests/test_crt_buffer_1440.exe: tests/crt_buffer_1440.h
$(BUILD)/tests/%.exe: tests/%.c tests/vk_common.h tests/strict_stream.h tests/abi32.h | $(BUILD)/tests
	$(MINGW) -O2 -static -Ithird_party/vulkan -o $@ $< $(TEST_LIBS)
# review S1: a plain Linux program of the user that asks a Titania process's handle broker for handles (refused)
$(BUILD)/tests/hbroker_intruder: tests/hbroker_intruder_unix.c | $(BUILD)/tests
	$(CC) -O2 -o $@ $<
# the thread and child list steam.cpp reads, in a host program (threads that end hide living ones)
$(BUILD)/tests/task_children: tests/task_children_unix.cpp src/util/task_children.h | $(BUILD)/tests
	$(CXX) $(if $(filter i386,$(ARCH)),-m32,) -O2 -std=gnu++20 -Wall -Wextra -Isrc -o $@ $< -lpthread
$(BUILD)/tests/dump_union: tests/dump_union_unix.cpp src/util/dump_union.h | $(BUILD)/tests
	$(CXX) $(if $(filter i386,$(ARCH)),-m32,) -O2 -std=gnu++20 -Wall -Wextra -Isrc -o $@ $<
$(BUILD)/tests/proc_table: tests/proc_table_unix.cpp src/util/proc_table.h | $(BUILD)/tests
	$(CXX) $(if $(filter i386,$(ARCH)),-m32,) -O2 -std=gnu++20 -Wall -Wextra -Isrc -o $@ $<
$(BUILD)/tests/cpu_topo: tests/cpu_topo_unix.cpp src/util/cpu_topo.h | $(BUILD)/tests
	$(CXX) $(if $(filter i386,$(ARCH)),-m32,) -O2 -std=gnu++20 -Wall -Wextra -Isrc -o $@ $<
$(BUILD)/tests/nl_dump: tests/nl_dump_unix.cpp src/util/nl_dump.h | $(BUILD)/tests
	$(CXX) $(if $(filter i386,$(ARCH)),-m32,) -O2 -std=gnu++20 -Wall -Wextra -Isrc -o $@ $<
# the PE checksum of src/util/pe_view.h against the loop it replaced, in a host program
$(BUILD)/tests/pe_checksum: tests/pe_checksum_unix.cpp src/util/pe_view.h | $(BUILD)/tests
	$(CXX) $(if $(filter i386,$(ARCH)),-m32,) -O2 -std=gnu++20 -Wall -Wextra -Isrc -o $@ $<
$(BUILD)/tests/muldiv64: tests/muldiv64_unix.cpp src/util/muldiv64.h | $(BUILD)/tests
	$(CXX) $(if $(filter i386,$(ARCH)),-m32,) -O2 -std=gnu++20 -Wall -Wextra -o $@ $<
$(BUILD)/tests/test_hot_calls_1440.exe: | $(BUILD)/tests/muldiv64 $(BUILD)/tests/winmm_timer_dll.dll
$(BUILD)/tests/test_live_lists_1440.exe: | $(BUILD)/tests/task_children $(BUILD)/tests/dump_union $(BUILD)/tests/proc_table $(BUILD)/tests/nl_dump
$(BUILD)/tests/test_start_files_1440.exe: | $(BUILD)/tests/pe_checksum
$(BUILD)/tests/test_cpu_topology_1440.exe: | $(BUILD)/tests/cpu_topo
# the loops of src/util/utf16.h against those they replaced, in a host program
$(BUILD)/tests/utf16: tests/utf16_unix.cpp src/util/utf16.h src/util/page_scan.h | $(BUILD)/tests
	$(CXX) $(if $(filter i386,$(ARCH)),-m32,) -O2 -std=gnu++20 -Wall -Wextra -Isrc -o $@ $<
$(BUILD)/tests/test_name_calls_1440.exe: | $(BUILD)/tests/utf16
# DllMain, a TLS callback, the entry point and main clear the main thread's stack (64 MB, its header says)
$(BUILD)/tests/main_stack_dll.dll: tests/test_main_stack_1440.c tests/stack_wipe.h | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -shared -static -DMAIN_STACK_DLL -o $@ $<
$(BUILD)/tests/test_main_stack_1440.exe: tests/test_main_stack_1440.c tests/stack_wipe.h $(BUILD)/tests/main_stack_dll.dll | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Wl,--stack,67108864 -Wl,-e,$(if $(filter i386,$(ARCH)),_program_entry@4,program_entry) -o $@ $< $(BUILD)/tests/main_stack_dll.dll
# a DLL whose own FLS callback runs while it is unloaded
$(BUILD)/tests/thread_end_dll.dll: tests/test_thread_end_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -shared -static -DTHREAD_END_DLL -o $@ $<
$(BUILD)/tests/test_thread_end_1440.exe: | $(BUILD)/tests/thread_end_dll.dll
# looks at its stack from the entry point on
$(BUILD)/tests/test_stack_layout_1440.exe: tests/test_stack_layout_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Wl,-e,$(if $(filter i386,$(ARCH)),_program_entry@4,program_entry) -o $@ $<
# linked with a reserve of 8 MB: the stacks of its threads and fibers
$(BUILD)/tests/test_fiber_stack_1440.exe: tests/test_fiber_stack_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -static -Wl,--stack,8388608 -o $@ $<
$(BUILD)/tests/hbroker_stall.so: tests/hbroker_stall_unix.c | $(BUILD)/tests
	$(UNIXCC) -O2 -shared -fPIC -o $@ $<
# review S2: a DLL importing kernel32!TtNoSuchExportS2, which nothing exports (an unimplemented-import stub)
$(BUILD)/tests/stubpage_dll.dll: tests/stubpage_dll.c | $(BUILD)/tests
	printf 'LIBRARY kernel32.dll\nEXPORTS\nTtNoSuchExportS2\n$(if $(filter i386,$(ARCH)),TtNoSuchStdcallS2@8\n,)' > $(BUILD)/tests/stubpage.def
	$(DLLTOOL) -d $(BUILD)/tests/stubpage.def -l $(BUILD)/tests/libstubpage.a
	printf 'LIBRARY kernel32.dll\nEXPORTS\nDosFileHandleToWin32Handle$(if $(filter i386,$(ARCH)),@4,)\nGetProcessDword$(if $(filter i386,$(ARCH)),@8,)\nDisposeLZ32Handle$(if $(filter i386,$(ARCH)),@4,)\n' > $(BUILD)/tests/stubpage_k32.def
	$(DLLTOOL) -k -d $(BUILD)/tests/stubpage_k32.def -l $(BUILD)/tests/libstubpage_k32.a
	printf 'LIBRARY SHELL32.dll\nEXPORTS\nSHCreateDefClassObject$(if $(filter i386,$(ARCH)),@20,)\n' > $(BUILD)/tests/stubpage_shell.def
	$(DLLTOOL) -k -d $(BUILD)/tests/stubpage_shell.def -l $(BUILD)/tests/libstubpage_shell.a
	printf 'LIBRARY ntdll.dll\nEXPORTS\nNtWow64AllocateVirtualMemory64$(if $(filter i386,$(ARCH)),@28,)\n' > $(BUILD)/tests/stubpage_nt.def
	$(DLLTOOL) -k -d $(BUILD)/tests/stubpage_nt.def -l $(BUILD)/tests/libstubpage_nt.a
	printf 'LIBRARY msi.dll\nEXPORTS\n__wine_msi_call_dll_function\n' > $(BUILD)/tests/stubpage_msi.def
	$(DLLTOOL) -d $(BUILD)/tests/stubpage_msi.def -l $(BUILD)/tests/libstubpage_msi.a
	printf 'LIBRARY api-ms-win-core-kernel32-legacy-l1-1-0.dll\nEXPORTS\nTtApisetDosHandle$(if $(filter i386,$(ARCH)),@4,) == DosFileHandleToWin32Handle\n' > $(BUILD)/tests/stubpage_apiset.def
	$(DLLTOOL) -d $(BUILD)/tests/stubpage_apiset.def -l $(BUILD)/tests/libstubpage_apiset.a
	$(MINGW) -O2 -shared -static -o $@ $< -L$(BUILD)/tests -lstubpage -lstubpage_k32 -lstubpage_shell -lstubpage_nt -lstubpage_msi -lstubpage_apiset
$(BUILD)/tests/stackalign.exe: tests/stackalign.h
$(patsubst %,$(BUILD)/tests/%.exe,audio dpi dwm i386_user_limit_500 test_h68_rem_misc_1440 ime iocp msgqueue oledrag process repaint sync syscall test_kernel_loader_1440 test_p5d_pipewire_audio_1440 test_perf_storm_wayland_wsi_1440 test_p2_6b_wl_commit_1440 test_ww_layered_noredir_1440 test_wwm_layered_clickthrough_1440 test_sib_layered_1440 vkclear vkwsi wave_1123_reactos_font_regclass_imm wave_1147_ubsan_bughunt wave_1250_kbd_klid wave_1392_h3e_core_scale wave_999 wlhints xwindow): tests/test_hooks.h
$(BUILD)/tests/dshow.exe $(BUILD)/tests/files.exe $(BUILD)/tests/debugapi.exe $(BUILD)/tests/sync.exe $(BUILD)/tests/process.exe $(BUILD)/tests/test_small_batch2_1440.exe: tests/parts.h
$(BUILD)/tests/wave_1012_audit15_18.exe: tests/wave_1012_fx_blobs.h
# a Wine-style split DLL for the unix-library host (<arch>-windows/unixtest.dll + <arch>-unix/unixtest.so)
UNIXCC   := $(CC) $(if $(filter i386,$(ARCH)),-m32,)
$(BUILD)/tests/unixcall.exe: tests/unixcall.c $(BUILD)/tests/$(UNIXARCH)-windows/unixtest.dll $(BUILD)/tests/$(UNIXARCH)-unix/unixtest.so $(BUILD)/tests/$(UNIXARCH)-unix/oncelib.so $(BUILD)/tests/forkprobe.so | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_registry_save_1440.exe $(BUILD)/tests/test_registry_speed_1440.exe $(BUILD)/tests/test_backlog_p1_perf_1440.exe: $(BUILD)/tests/regfault.so
# a Vulkan driver that looks at the structures it is given
$(BUILD)/tests/test_vk32_layout_1440.exe: tests/vk32_layout.h $(BUILD)/vk_thunks.inc | $(BUILD)/tests/vk32_layout_icd.so
$(BUILD)/tests/test_vk32_layout_1440.exe: TEST_LIBS += -I$(BUILD)
$(BUILD)/tests/vk32_layout_icd.so: tests/vk32_layout_icd.c tests/vk32_layout.h | $(BUILD)/tests
	$(UNIXCC) -O2 -Wall -Wextra -Ithird_party/vulkan -shared -fPIC -fvisibility=hidden -o $@ $<
	printf '{"file_format_version":"1.0.0","ICD":{"library_path":"./vk32_layout_icd.so","api_version":"1.3.0"}}\n' > $(BUILD)/tests/vk32_layout_icd.json
$(BUILD)/tests/test_no_gpu_1440.exe $(BUILD)/tests/test_vk_submit_1440.exe $(BUILD)/tests/test_h16a_vk_1440.exe $(BUILD)/tests/test_s127_s129_w2_1440.exe: | $(BUILD)/tests/env_gpu_icd.so
$(BUILD)/tests/vk_watch.so: tests/vk_watch.c | $(BUILD)/tests
	$(UNIXCC) -O2 -Wall -Wextra -shared -fPIC -Ithird_party/vulkan -o $@ $< -ldl
$(BUILD)/tests/env_gpu_icd.so: tests/env_gpu_icd.c | $(BUILD)/tests
	$(UNIXCC) -O2 -Wall -Wextra -Ithird_party/vulkan -shared -fPIC -fvisibility=hidden -o $@ $< -ldl
	printf '{"file_format_version":"1.0.0","ICD":{"library_path":"./env_gpu_icd.so","api_version":"1.3.0"}}\n' > $(BUILD)/tests/env_gpu_icd.json
$(BUILD)/tests/regfault.so: tests/regfault_unix.c | $(BUILD)/tests
	$(UNIXCC) -O2 -Wall -Wextra -shared -fPIC -o $@ $< -ldl
$(BUILD)/tests/d3d_native_mock.so: tests/d3d_native_mock.c include/titania_d3d_host.h | $(BUILD)/tests
	$(UNIXCC) -std=c99 -O2 -Wall -Wextra $(if $(filter i386,$(ARCH)),-mincoming-stack-boundary=2,-mincoming-stack-boundary=3) -Iinclude -Ithird_party/vulkan -shared -fPIC -fvisibility=hidden -Wl,-z,relro,-z,now -o $@ $<
$(BUILD)/tests/d3d12_local_override_1440.dll: tests/d3d12_local_override_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -Wl,--kill-at -o $@ $<
$(BUILD)/tests/test_d3d_native_bridge_1440.exe: | $(BUILD)/tests/d3d_native_mock.so $(BUILD)/tests/d3d12_local_override_1440.dll
$(BUILD)/tests/test_h59_d3d_native_1440.exe: | $(BUILD)/tests/d3d_native_mock.so
$(BUILD)/tests/test_sj_p1_dxvk_vblank_1440.exe: | $(BUILD)/tests/d3d_native_mock.so
$(BUILD)/tests/test_h64_wsi_audio_1440.exe: | $(BUILD)/tests/d3d_native_mock.so
$(BUILD)/tests/test_h68_p1_wsi_1440.exe: | $(BUILD)/tests/d3d_native_mock.so
$(BUILD)/tests/test_dxvk_vkd3d_p3_1440.exe: | $(BUILD)/tests/d3d_native_mock.so
$(BUILD)/tests/files.exe $(BUILD)/tests/test_small_objects_1440.exe $(BUILD)/tests/imgcache.exe $(BUILD)/tests/wave_912.exe $(BUILD)/tests/test_p1_fl1b_sibs_1440.exe: | $(BUILD)/tests/syncfail.so
$(BUILD)/tests/test_small_objects_1440.exe: TEST_LIBS += -lcomdlg32 -lurlmon
$(BUILD)/tests/test_disk_full_1440.exe: TEST_LIBS += -lole32 -lsetupapi -lshell32 -luuid
$(BUILD)/tests/test_disk_full_1440.exe: | $(BUILD)/tests/norename.so
$(BUILD)/tests/test_short_names_1440.exe: | $(BUILD)/tests/dir_reads.so
$(BUILD)/tests/forkprobe.so $(BUILD)/tests/syncfail.so $(BUILD)/tests/norename.so $(BUILD)/tests/load_pause.so $(BUILD)/tests/dir_reads.so $(BUILD)/tests/force_comma_locale.so: $(BUILD)/tests/%.so: tests/%.c | $(BUILD)/tests
	$(UNIXCC) -O2 -shared -fPIC -o $@ $< -ldl
$(BUILD)/tests/test_big_folders_1440.exe: | $(BUILD)/tests/folder_during.so
$(BUILD)/tests/test_folders_1440.exe: | $(BUILD)/tests/dir_reads.so $(BUILD)/tests/one_dirent.so $(BUILD)/tests/folder_faults.so
$(BUILD)/tests/test_file_dates_1440.exe: | $(BUILD)/tests/name_race.so
$(BUILD)/tests/test_file_attrs_1440.exe: | $(BUILD)/tests/fs_faces.so
$(BUILD)/tests/test_file_ops_1440.exe: | $(BUILD)/tests/xattr_count.so
$(BUILD)/tests/test_file_attrs_1440.exe: TEST_LIBS += -lsetupapi
$(BUILD)/tests/test_start_perf_1440.exe: TEST_LIBS += -lsetupapi
$(BUILD)/tests/test_lists_1440.exe: TEST_LIBS += -lrasapi32 -lmsi
$(BUILD)/tests/test_lists_1440.exe: | $(BUILD)/tests/list_faults.so
$(BUILD)/tests/test_tools_data_1440.exe: TEST_LIBS += -lwininet -lws2_32 -lshell32 -ladvapi32
$(BUILD)/tests/test_tools_data_1440.exe: | $(BUILD)/tests/list_faults.so
$(BUILD)/tests/test_affinity_1440.exe: | $(BUILD)/tests/affinity_faults.so
$(BUILD)/tests/test_curdir_1440.exe: | $(BUILD)/tests/cwd_race.so
$(BUILD)/tests/test_gl_current_1440.exe: | $(BUILD)/tests/gl_watch.so
$(BUILD)/tests/test_gamma_1440.exe: TEST_LIBS += -ldxguid
$(BUILD)/tests/test_gamma_1440.exe: | $(BUILD)/tests/vk_watch.so
$(BUILD)/tests/test_view_cut_1440.exe: private TEST_LIBS += -municode
$(BUILD)/tests/test_view_cut_1440.exe: | $(BUILD)/tests/view_cut_hooks.so
$(BUILD)/tests/test_actctx_1440.exe: | $(BUILD)/tests/slow_open.so $(BUILD)/tests/test_loader_2_dep.dll $(BUILD)/tests/test_loader_2_dll.dll $(BUILD)/tests/test_actctx_own_dll.dll
$(BUILD)/tests/test_actctx_own_dll.dll: tests/test_actctx_own_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -s -shared -nostdlib -Wl,-e,$(if $(filter i386,$(ARCH)),_DllMain@12,DllMain) -o $@ $< -lkernel32
$(BUILD)/tests/test_file_close_1440.exe: TEST_LIBS += -lsetupapi -lshell32 -lurlmon -llz32 -lmsi -lcrypt32 -lgdi32 -lole32 -loleaut32
$(BUILD)/tests/test_file_close_1440.exe: | $(BUILD)/tests/list_faults.so $(BUILD)/tests/folder_during.so
$(BUILD)/tests/test_install_data_1440.exe: TEST_LIBS += -lmsi
$(BUILD)/tests/test_h58_p0_av_1440.exe: TEST_LIBS += -lole32
$(BUILD)/tests/test_links_1440.exe: | $(BUILD)/tests/list_faults.so
$(BUILD)/tests/test_install_data_1440.exe: | $(BUILD)/tests/list_faults.so $(BUILD)/tests/msi.exe
$(BUILD)/tests/test_bits_1440.exe $(BUILD)/tests/test_wininet_1440.exe: | $(BUILD)/tests/list_faults.so
$(BUILD)/tests/test_p2_ef_eg_errors_1440.exe: | $(BUILD)/tests/ef_eg_faults.so
$(BUILD)/tests/one_dirent.so $(BUILD)/tests/folder_faults.so $(BUILD)/tests/list_faults.so $(BUILD)/tests/file_calls.so $(BUILD)/tests/name_race.so $(BUILD)/tests/fs_faces.so $(BUILD)/tests/folder_during.so $(BUILD)/tests/env_start_faults.so $(BUILD)/tests/affinity_faults.so $(BUILD)/tests/fake_evdev.so $(BUILD)/tests/cwd_race.so $(BUILD)/tests/gl_watch.so $(BUILD)/tests/no_fifo.so $(BUILD)/tests/slow_open.so $(BUILD)/tests/view_cut_hooks.so $(BUILD)/tests/xattr_count.so $(BUILD)/tests/ef_eg_faults.so: $(BUILD)/tests/%.so: tests/%.c | $(BUILD)/tests
	$(UNIXCC) -O2 -shared -fPIC -o $@ $< -ldl
$(BUILD)/tests/held_sync.so: tests/held_sync.c | $(BUILD)/tests
	$(UNIXCC) -O2 -shared -fPIC -o $@ $<
$(BUILD)/tests/test_frame_trace_1440.exe: | $(BUILD)/tests/own_wait.so
$(BUILD)/tests/own_wait.so: tests/own_wait.c | $(BUILD)/tests
	$(UNIXCC) -O2 -shared -fPIC -o $@ $<
$(BUILD)/tests/test_newworld_frametrace_1440.exe: | $(BUILD)/tests/own_wait.so $(BUILD)/tests/nw_ft_memfd.so $(BUILD)/tests/nw_own_sym_test
$(BUILD)/tests/nw_ft_memfd.so: tests/nw_ft_memfd.c | $(BUILD)/tests
	$(UNIXCC) -O2 -shared -fPIC -o $@ $< -ldl
$(BUILD)/tests/nw_own_sym_test: tests/nw_own_sym_test.cpp src/util/own_symbols.h | $(BUILD)/tests
	$(CXX) $(if $(filter i386,$(ARCH)),-m32,) -std=c++20 -O2 -fno-exceptions -fno-rtti -Isrc -rdynamic -o $@ $< -ldl && strip --strip-all $@
$(BUILD)/tests/proton_crypto_hooks.so: tests/proton_crypto_hooks.c | $(BUILD)/tests
	$(UNIXCC) -O2 -shared -fPIC -o $@ $< -lpthread -ldl
$(BUILD)/tests/$(UNIXARCH)-windows/unixtest.dll: tests/unixtest_pe.c tests/stackalign.h tests/stack_wipe.h tests/test_hooks.h | $(BUILD)/tests
	mkdir -p $(dir $@) && $(MINGW) -O2 -shared -static -o $@ $<
$(BUILD)/tests/$(UNIXARCH)-unix/unixtest.so: tests/unixtest_unix.c $(BUILD)/ntdll.so | $(BUILD)/tests
	mkdir -p $(dir $@) && $(UNIXCC) -O2 -shared -fPIC -o $@ $< -L$(BUILD) -l:ntdll.so -lpthread -ldl
$(BUILD)/tests/$(UNIXARCH)-unix/oncelib.so: tests/unixtest_once.cpp tests/unixtest_once.map | $(BUILD)/tests
	mkdir -p $(dir $@) && $(CXX) $(if $(filter i386,$(ARCH)),-m32,) -O2 -shared -fPIC -static-libstdc++ -Wl,--version-script=tests/unixtest_once.map -o $@ $<
# a game's amd_ags DLL per AGS release (the builtin stands in for it and reads its version resource; 4.0.3 and
# 6.0 have none: judged by their exports; "proton" is Proton's own DLL, which tells nothing)
AGSFIX := $(BUILD)/tests/amdlibs
AGSDLL := amd_ags_$(if $(filter i386,$(ARCH)),x86,x64).dll
$(BUILD)/tests/amdlibs.exe: tests/amdlibs.c tests/amdlibs_dll.c tests/amdlibs_dll.rc | $(BUILD)/tests
	for v in 320,3,2,0 505,5,0,5 511,5,1,1 521,5,2,1 530,5,3,0 540,5,4,0 541,5,4,1 542,5,4,2 620,6,2,0 630,6,3,0; do \
	  set -- $$(echo $$v | tr , ' '); mkdir -p $(AGSFIX)/$$1 && \
	  $(WINDRES) -DAGS_MA=$$2 -DAGS_MI=$$3 -DAGS_PA=$$4 -o $(AGSFIX)/$$1/rc.o tests/amdlibs_dll.rc && \
	  $(MINGW) -O2 -shared -static $$([ $$2 = 6 ] && echo -DAGS_V6) -o $(AGSFIX)/$$1/$(AGSDLL) tests/amdlibs_dll.c $(AGSFIX)/$$1/rc.o || exit 1; \
	done
	mkdir -p $(AGSFIX)/403 $(AGSFIX)/600 $(AGSFIX)/proton
	$(MINGW) -O2 -shared -static -DAGS_V4 -o $(AGSFIX)/403/$(AGSDLL) tests/amdlibs_dll.c
	$(MINGW) -O2 -shared -static -DAGS_V6 -o $(AGSFIX)/600/$(AGSDLL) tests/amdlibs_dll.c
	$(MINGW) -O2 -shared -static -DAGS_V6 -DAGS_BOTH -o $(AGSFIX)/proton/$(AGSDLL) tests/amdlibs_dll.c
	mkdir -p $(AGSFIX)/ffx && $(MINGW) -O2 -shared -static -DFFX -o $(AGSFIX)/ffx/amdxcffx64.dll tests/amdlibs_dll.c
	$(MINGW) -O2 -static -Ithird_party/vulkan -o $@ $< $(TEST_LIBS)
# anti-cheat runtimes (tests/anticheat.sh lays the files out): stand-ins for a game's client DLL and Linux library,
# the Proton runtime's bridge (PE + Linux half), and the program with the launchers' version resources
ACFIX := $(BUILD)/tests/anticheat_fix
$(BUILD)/tests/anticheat.exe: tests/anticheat.c tests/anticheat_dll.c tests/anticheat_unix.c tests/anticheat_launcher.rc tests/anticheat_eos.rc tests/anticheat_other.rc tests/anticheat_belauncher.rc $(BUILD)/ntdll.so | $(BUILD)/tests
	mkdir -p $(ACFIX)
	$(MINGW) -O2 -shared -static -DROLE=1 -o $(ACFIX)/game.dll tests/anticheat_dll.c
	$(MINGW) -O2 -shared -static -DROLE=2 -o $(ACFIX)/bridge.dll tests/anticheat_dll.c
	$(UNIXCC) -O2 -shared -fPIC -DROLE=1 -o $(ACFIX)/client.so tests/anticheat_unix.c
	$(UNIXCC) -O2 -shared -fPIC -DROLE=2 -DCLIENT_SO='"easyanticheat_$(if $(filter i386,$(ARCH)),x86,x64).so"' -o $(ACFIX)/bridge.so tests/anticheat_unix.c -L$(BUILD) -l:ntdll.so -ldl
	$(UNIXCC) -O2 -shared -fPIC -DROLE=3 -DCLIENT_SO='"BEClient$(if $(filter i386,$(ARCH)),,_x64).so"' -o $(ACFIX)/be_bridge.so tests/anticheat_unix.c -L$(BUILD) -l:ntdll.so -ldl
	$(UNIXCC) -O2 -shared -fPIC -DROLE=4 -o $(ACFIX)/dlopen_hook.so tests/anticheat_unix.c -ldl
	$(UNIXCC) -O2 -shared -fPIC -DROLE=5 -o $(ACFIX)/eac_v19_hook.so tests/anticheat_unix.c -ldl
	for r in launcher eos other belauncher; do $(WINDRES) -o $(ACFIX)/$${r}_rc.o tests/anticheat_$$r.rc && $(MINGW) -O2 -static -o $(ACFIX)/anticheat_$$r.exe $< $(ACFIX)/$${r}_rc.o || exit 1; done
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_bodycam_eos_1440.exe: | $(BUILD)/tests/anticheat.exe
$(BUILD)/tests/test_bodycam_eac_1440.exe: | $(BUILD)/tests/anticheat.exe
$(BUILD)/tests/test_p0_bodycam_eac_p2_1440.exe: | $(BUILD)/tests/anticheat.exe
$(BUILD)/tests/test_p0_bodycam_eac_p5_1440.exe: | $(BUILD)/tests/anticheat.exe
$(BUILD)/tests/test_p0_bodycam_eac_p6_1440.exe: | $(BUILD)/tests/anticheat.exe
$(BUILD)/tests/test_bodycam_p32_1440.exe: | $(BUILD)/tests/anticheat.exe
$(BUILD)/tests/test_bodycam_p33_1440.exe: | $(BUILD)/tests/anticheat.exe
$(BUILD)/tests/test_cod_cw_cfi_1440.exe: | $(BUILD)/tests/anticheat.exe
$(BUILD)/tests/test_p0_bodycam_eac_p8_1440.exe: tests/test_p0_bodycam_eac_p8_1440.c | $(BUILD)/tests/anticheat.exe
	$(MINGW) -O2 -Wall -Wextra -shared -static -DP8_DEP_DLL -o $(BUILD)/tests/p8_static_dep_1440.dll $<
	$(MINGW) -O2 -Wall -Wextra -static -Wl,--file-alignment,4096 -o $@ $< $(BUILD)/tests/p8_static_dep_1440.dll $(TEST_LIBS)
$(BUILD)/tests/test_p0_bodycam_eac_p9_1440.exe: tests/test_p0_bodycam_eac_p9_1440.c | $(BUILD)/tests/anticheat.exe
	$(MINGW) -O2 -Wall -Wextra -shared -static -DP9_DEP_DLL -o $(BUILD)/tests/p9_static_dep_1440.dll $<
	$(MINGW) -O2 -Wall -Wextra -static -Wl,--file-alignment,4096 -o $@ $< $(BUILD)/tests/p9_static_dep_1440.dll $(TEST_LIBS)
$(BUILD)/tests/test_p0_bodycam_eac_p10_1440.exe: tests/test_p0_bodycam_eac_p10_1440.c | $(BUILD)/tests/anticheat.exe
	$(MINGW) -O2 -Wall -Wextra -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p0_bodycam_eac_p11_1440.exe: tests/test_p0_bodycam_eac_p11_1440.c | $(BUILD)/tests/anticheat.exe
	$(MINGW) -O2 -Wall -Wextra -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p0_bodycam_eac_p12_1440.exe: tests/test_p0_bodycam_eac_p12_1440.c | $(BUILD)/tests/anticheat.exe
	$(MINGW) -O2 -Wall -Wextra -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p0_bodycam_eac_p13_1440.exe: tests/test_p0_bodycam_eac_p13_1440.c | $(BUILD)/tests/anticheat.exe
	$(MINGW) -O2 -Wall -Wextra -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_p0_bodycam_eac_p25_1440.exe: tests/test_p0_bodycam_eac_p25_1440.c | $(BUILD)/tests/anticheat.exe
	$(MINGW) -O2 -Wall -Wextra -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_bodycam_p27_1440.exe: tests/test_bodycam_p27_1440.c | $(BUILD)/tests/anticheat.exe
	$(MINGW) -O2 -Wall -Wextra -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_bodycam_p28_1440.exe: tests/test_bodycam_p28_1440.c | $(BUILD)/tests/anticheat.exe
	$(MINGW) -O2 -Wall -Wextra -static -o $@ $< $(TEST_LIBS)
# Phase 3.3 EAC + BattlEye bridge mock fixtures (real PE DLLs + Linux ELF .so bridges)
P3ACFIX := $(BUILD)/tests/p3_ac_fix_1440
$(BUILD)/tests/test_p3_eac_battleye_1440.exe: tests/test_p3_eac_battleye_1440.c tests/p3_ac_bridge_pe.c tests/p3_ac_bridge_unix.c $(BUILD)/ntdll.so | $(BUILD)/tests
	mkdir -p $(P3ACFIX)
	$(MINGW) -O2 -Wall -Wextra -shared -static -Wl,--kill-at -DROLE=1 -o $(P3ACFIX)/game_native.dll tests/p3_ac_bridge_pe.c
	$(MINGW) -O2 -Wall -Wextra -shared -static -Wl,--kill-at -DROLE=2 -o $(P3ACFIX)/eac_bridge.dll tests/p3_ac_bridge_pe.c
	$(MINGW) -O2 -Wall -Wextra -shared -static -Wl,--kill-at -DROLE=3 -o $(P3ACFIX)/be_bridge.dll tests/p3_ac_bridge_pe.c
	$(UNIXCC) -O2 -Wall -Wextra -shared -fPIC -DROLE=1 -o $(P3ACFIX)/eac_client.so tests/p3_ac_bridge_unix.c
	$(UNIXCC) -O2 -Wall -Wextra -shared -fPIC -DROLE=2 -DCLIENT_SO='"easyanticheat_$(if $(filter i386,$(ARCH)),x86,x64).so"' -o $(P3ACFIX)/eac_bridge.so tests/p3_ac_bridge_unix.c -L$(BUILD) -l:ntdll.so -ldl
	$(UNIXCC) -O2 -Wall -Wextra -shared -fPIC -DROLE=3 -o $(P3ACFIX)/be_client.so tests/p3_ac_bridge_unix.c
	$(UNIXCC) -O2 -Wall -Wextra -shared -fPIC -DROLE=4 -DCLIENT_SO='"BEClient$(if $(filter i386,$(ARCH)),,_x64).so"' -o $(P3ACFIX)/be_bridge.so tests/p3_ac_bridge_unix.c -L$(BUILD) -l:ntdll.so -ldl
	$(MINGW) -O2 -Wall -Wextra -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/dbghelp.exe: tests/dbghelp.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -ldbghelp
$(BUILD)/tests/debugapi.exe: tests/debugapi.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -ldbghelp
# icons and cursors: generated .ico/.cur/.ani files as resources and for LR_LOADFROMFILE
$(BUILD)/tests/test.ico: tests/make_icons.py | $(BUILD)/tests
	python3 -I tests/make_icons.py $(BUILD)/tests
$(BUILD)/tests/cursoricon.exe: tests/cursoricon.c tests/cursoricon.rc $(BUILD)/tests/test.ico | $(BUILD)/tests
	$(WINDRES) -I $(BUILD)/tests -o $(BUILD)/tests/cursoricon_rc.o tests/cursoricon.rc
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/cursoricon_rc.o $(TEST_LIBS)
$(BUILD)/tests/test_ananicy_icon_1440.exe: tests/test_ananicy_icon_1440.c $(BUILD)/tests/test.ico | $(BUILD)/tests
	printf '100 ICON "test.ico"\n' | $(WINDRES) -I $(BUILD)/tests -o $(BUILD)/tests/test_ananicy_icon_1440_rc.o
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/test_ananicy_icon_1440_rc.o $(TEST_LIBS)
# PlaySound: a WAVE file, also linked in as a resource
$(BUILD)/tests/midi.exe: tests/midi.c tests/make_sf2.py | $(BUILD)/tests
	python3 -I tests/make_sf2.py $(BUILD)/tests/midi_test.sf2
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/winmm_timer_dll.dll: tests/winmm_timer_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -o $@ $< -lwinmm
$(BUILD)/tests/winmm.exe: tests/winmm.c tests/winmm.rc tests/make_wav.py $(BUILD)/tests/winmm_timer_dll.dll | $(BUILD)/tests
	python3 -I tests/make_wav.py $(BUILD)/tests/winmm_tone.wav
	$(WINDRES) -I $(BUILD)/tests -o $(BUILD)/tests/winmm_rc.o tests/winmm.rc
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/winmm_rc.o $(TEST_LIBS)
# HID: setupapi, cfgmgr32 and hid.dll import libraries
$(BUILD)/tests/hid.exe: tests/hid.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lsetupapi -lcfgmgr32 -lhid
$(BUILD)/tests/test_p4_peripherals_1440.exe: tests/test_p4_peripherals_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lsetupapi -lhid -lwinmm -ldinput8 -ldxguid -luuid
$(BUILD)/tests/test_fix_kernel_exports_1440.exe: tests/kernel_exports_26100.inc
$(BUILD)/tests/test_fix_exports_1440.exe: tests/eat_forwarders_26100.inc
$(BUILD)/tests/test_opt_startup_exports_1440.exe: tests/test_opt_startup_exports_1440.c | $(BUILD)/tests
	printf 'LIBRARY api-ms-win-appmodel-runtime-l1-1-1.dll\nEXPORTS\nGetCurrentPackageFullName$(if $(filter i386,$(ARCH)),@8,)\n' > $(BUILD)/tests/delay_appmodel.def
	$(DLLTOOL) -k -d $(BUILD)/tests/delay_appmodel.def -y $(BUILD)/tests/libdelay_appmodel.a
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/libdelay_appmodel.a
$(BUILD)/tests/ansicompat.exe: tests/ansicompat.c tests/stubpop.def | $(BUILD)/tests
	$(DLLTOOL) -k -d tests/stubpop.def -l $(BUILD)/tests/libstubpop.a
	$(MINGW) -O2 -static -o $@ $< $(if $(filter i386,$(ARCH)),-DSTUBPOP $(BUILD)/tests/libstubpop.a) $(TEST_LIBS)
$(BUILD)/tests/xusb.exe: tests/xusb.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lsetupapi -lcfgmgr32 -ldinput8 -ldxguid
$(BUILD)/tests/display.exe: tests/display.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lsetupapi -lcfgmgr32
$(BUILD)/tests/dwm.exe: tests/dwm.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -ldwmapi
$(BUILD)/tests/pace.exe: tests/pace.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -ldwmapi
$(BUILD)/tests/printing.exe: tests/printing.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lwinspool -lcomdlg32
$(BUILD)/tests/test_p5b2_cups_devchange_1440.exe: tests/test_p5b2_cups_devchange_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lwinspool -lcomdlg32
$(BUILD)/tests/test_p6a_oauth_cred_webauthn_1440.exe: tests/test_p6a_oauth_cred_webauthn_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lcrypt32 -lshell32 -ladvapi32 -lbcrypt
$(BUILD)/tests/filedlg.exe: tests/filedlg.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lcomdlg32 -lshell32
# setupapi INF engine, advpack, sfc, regsvr32, WOW64 redirection; a DLL with DllRegisterServer/DllInstall next to it
$(BUILD)/tests/setupapi.exe: tests/setupapi.c tests/setupapi_reg.c $(BUILD)/tests/uacchild_admin_rc.o | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -Wl,--kill-at -o $(BUILD)/tests/setupapi_reg.dll tests/setupapi_reg.c -ladvapi32 -lole32
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/uacchild_admin_rc.o $(TEST_LIBS) -lsetupapi -lcfgmgr32
$(BUILD)/tests/p2_inst_440.exe: tests/p2_inst_440.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lsetupapi
# installing services needs an administrator: the program asks for it in its manifest (UAC)
$(BUILD)/tests/services.exe: tests/services.c $(BUILD)/tests/uacchild_admin_rc.o | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/uacchild_admin_rc.o $(TEST_LIBS)
# Windows Installer: cabinet fixtures (tests/make_cab.py)
# custom action DLLs of both architectures (msi.exe caserver: the other one runs in a custom action server)
$(BUILD)/tests/msi.exe: tests/msi.c tests/make_cab.py tests/make_clr.py tests/msi_ca.c | $(BUILD)/tests
	python3 -I tests/make_cab.py $(BUILD)/tests
	i686-w64-mingw32-gcc -O2 -shared -static -Wl,--kill-at -o $(BUILD)/tests/msi_ca32.dll tests/msi_ca.c -lmsi -lole32
	x86_64-w64-mingw32-gcc -O2 -shared -static -o $(BUILD)/tests/msi_ca64.dll tests/msi_ca.c -lmsi -lole32
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lmsi -lcabinet
# Windows Installer transforms and patches: fixtures from tests/make_msp.py
$(BUILD)/tests/msi_patch.exe: tests/msi_patch.c tests/make_msp.py | $(BUILD)/tests
	python3 -I tests/make_msp.py $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lmsi
$(BUILD)/tests/test_h21_final_ft_msi_1440.exe: tests/test_h21_final_ft_msi_1440.c tests/make_msp.py | $(BUILD)/tests
	python3 -I tests/make_msp.py $(BUILD)/tests
	$(MINGW) -O2 -static -Ithird_party/vulkan -o $@ $< $(TEST_LIBS) -lmsi
$(BUILD)/tests/test_p0_final_s141_1440.exe: tests/test_p0_final_s141_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lmsi -lole32 -lshlwapi -lcomdlg32
$(BUILD)/tests/test_stubs_p2_w8_1440.exe: tests/test_stubs_p2_w8_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -loleaut32 -luuid -ladvapi32 -luser32 -lgdi32
$(BUILD)/tests/test_s150_w23_f2_1440.exe: tests/test_s150_w23_f2_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -loleaut32 -luuid -ladvapi32 -luser32 -lgdi32 -lshell32 -ldinput8 -ldxguid
$(BUILD)/tests/test_s147_w1_1440.exe: tests/test_s147_w1_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lcrypt32 -lbcrypt -lole32 -lmsi -ladvapi32
$(BUILD)/tests/wave_842.exe: tests/wave_842.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lmsi
$(BUILD)/tests/wave_854.exe: tests/wave_854.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -lwinmm
$(BUILD)/tests/wave_855.exe: tests/wave_855.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -loleaut32
$(BUILD)/tests/wave_859.exe: tests/wave_859.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_868.exe: tests/wave_868.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_901.exe: tests/wave_901.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_907.exe: tests/wave_907.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_912.exe: tests/wave_912.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_916.exe: tests/wave_916.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -ladvapi32 -luser32 -lgdi32
$(BUILD)/tests/wave_917.exe: tests/wave_917.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_925.exe: tests/wave_925.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_930.exe: tests/wave_930.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_924.exe: tests/wave_924.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lwldap32 -lole32 -loleaut32 -luser32 -luuid
$(BUILD)/tests/wave_923.exe: tests/wave_923.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -loleaut32 -luuid -lgdi32 -luser32
$(BUILD)/tests/wave_931.exe: tests/wave_931.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_938.exe: tests/wave_938.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -luser32 -lgdi32 -lole32 -loleaut32
$(BUILD)/tests/wave_944.exe: tests/wave_944.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -luser32 -lwinmm
$(BUILD)/tests/wave_947.exe: tests/wave_947.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -loleaut32
$(BUILD)/tests/wave_946.exe: tests/wave_946.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -luser32 -lgdi32
$(BUILD)/tests/wave_948.exe: tests/wave_948.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lwinmm -lws2_32 -lole32
$(BUILD)/tests/wave_951.exe: tests/wave_951.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -luser32 -lgdi32
$(BUILD)/tests/wave_953.exe: tests/wave_953.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lshell32 -lshlwapi -lole32 -luuid -lcomctl32
$(BUILD)/tests/wave_955.exe: tests/wave_955.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lwindowscodecs -lmfplat -lmfuuid
$(BUILD)/tests/wave_954.exe: tests/wave_954.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_958.exe: tests/wave_958.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lgdi32 -luser32 -lrpcrt4
$(BUILD)/tests/wave_959.exe: tests/wave_959.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -luser32 -lgdi32 -lole32 -loleaut32 -lwinmm -ldsound -lwindowscodecs -lstrmiids -luuid
$(BUILD)/tests/wave_960.exe: tests/wave_960.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lbcrypt -lcrypt32 -lsecur32 -lws2_32
$(BUILD)/tests/wave_963.exe: tests/wave_963.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -loleaut32 -luuid -lmsi -ladvapi32
$(BUILD)/tests/test_s131_s132_golden_1440.exe: tests/test_s131_s132_golden_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lgdi32 -lole32 -luuid -ladvapi32
$(BUILD)/tests/wave_962.exe: tests/wave_962.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lws2_32 -lwinhttp
$(BUILD)/tests/wave_961.exe: tests/wave_961.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -ladvapi32
$(BUILD)/tests/wave_965.exe: tests/wave_965.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_966.exe: tests/wave_966.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -ldinput8 -ldinput -ldxguid -lws2_32
$(BUILD)/tests/wave_967.exe: tests/wave_967.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_969.exe: tests/wave_969.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -limm32
$(BUILD)/tests/wave_971.exe: tests/wave_971.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_975.exe: tests/wave_975.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -loleaut32 -lstrmiids -luuid -lwinhttp
$(BUILD)/tests/wave_972.exe: tests/wave_972.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -lstrmiids -luuid
$(BUILD)/tests/wave_977.exe: tests/wave_977.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lshell32 -lshlwapi
$(BUILD)/tests/wave_976.exe: tests/wave_976.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lrpcrt4 -lole32 -luuid
$(BUILD)/tests/wave_979.exe: tests/wave_979.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lpropsys -lmsi -lole32 -luuid
$(BUILD)/tests/wave_980.exe: tests/wave_980.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_982.exe: tests/wave_982.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_983.exe: tests/wave_983.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_984.exe: tests/wave_984.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_987.exe: tests/wave_987.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lws2_32 -luser32
$(BUILD)/tests/wave_988.exe: tests/wave_988.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_989.exe: tests/wave_989.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -luuid -lmfplat -lmfuuid
$(BUILD)/tests/wave_990.exe: tests/wave_990.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_992.exe: tests/wave_992.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lwindowscodecs -ldsound
$(BUILD)/tests/wave_991.exe: tests/wave_991.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_993.exe: tests/wave_993.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -ladvapi32
$(BUILD)/tests/wave_994.exe: tests/wave_994.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -ldsound -lole32 -luuid
$(BUILD)/tests/wave_995.exe: tests/wave_995.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lmf -lmfplat -lmfreadwrite -lmfuuid -lole32 -luuid
$(BUILD)/tests/wave_996.exe: tests/wave_996.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lddraw -ld2d1 -lwindowscodecs -lole32 -loleaut32 -luuid -ldxguid
$(BUILD)/tests/wave_997.exe: tests/wave_997.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -luuid
$(BUILD)/tests/wave_1000.exe: tests/wave_1000.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -loleaut32 -luuid -ladvapi32 -lmsi
$(BUILD)/tests/wave_1002_ntlm_cab.exe: tests/wave_1002_ntlm_cab.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lcabinet -lsecur32
$(BUILD)/tests/wave_1090_wine_conf_crypto_trust_sec.exe: tests/wave_1090_wine_conf_crypto_trust_sec.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lsecur32 -lbcrypt
$(BUILD)/tests/wave_1095_reactos_nt_k32_ws2.exe: tests/wave_1095_reactos_nt_k32_ws2.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lntdll
$(BUILD)/tests/wave_1107_winreg_nt_reg_tx.exe: tests/wave_1107_winreg_nt_reg_tx.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_1108_win11_wineisms_core.exe: tests/wave_1108_win11_wineisms_core.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lnetapi32 -luserenv -lurlmon
$(BUILD)/tests/wave_999.exe: tests/wave_999.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -luuid -luser32 -lgdi32
$(BUILD)/tests/wave_1003_sweep55_56.exe: tests/wave_1003_sweep55_56.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -luuid -lcomdlg32 -lwinspool -lnetapi32 -lnormaliz
# the resources of test_ui_language_1440 in a program and in a DLL
$(BUILD)/tests/test_ui_language_1440.exe: tests/test_ui_language_1440.c tests/test_ui_language_1440.inc tests/test_ui_language_1440.rc | $(BUILD)/tests
	$(WINDRES) -o $(BUILD)/tests/test_ui_language_1440_rc.o tests/test_ui_language_1440.rc
	$(MINGW) -O2 -shared -nostdlib -Wl,-e,0 -o $(BUILD)/tests/test_ui_language_1440_dll.dll $(BUILD)/tests/test_ui_language_1440_rc.o
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/test_ui_language_1440_rc.o $(TEST_LIBS) -lversion
# a resource section without RT_VERSION (GetFileVersionInfoSize: ERROR_RESOURCE_TYPE_NOT_FOUND)
$(BUILD)/tests/wave_1017_audit21_22.exe: tests/wave_1017_audit21_22.c tests/wave_1017_audit21_22.rc | $(BUILD)/tests
	$(WINDRES) -o $(BUILD)/tests/wave_1017_rc.o tests/wave_1017_audit21_22.rc
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/wave_1017_rc.o $(TEST_LIBS)
$(BUILD)/tests/wave_1010_sweep61_63.exe: tests/wave_1010_sweep61_63.c tests/wave_1010_sweep61_63.rc | $(BUILD)/tests
	$(WINDRES) -o $(BUILD)/tests/wave_1010_rc.o tests/wave_1010_sweep61_63.rc
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/wave_1010_rc.o $(TEST_LIBS) -lstrmiids -lmsi -lcabinet -lsetupapi
$(BUILD)/tests/wave_1008_sweep65_66.exe: tests/wave_1008_sweep65_66.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lxmllite -luxtheme -ldwmapi
$(BUILD)/tests/wave_1007_sweep62_64.exe: tests/wave_1007_sweep62_64.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
# wave_1021: wave_1021_dll.dll is the target of a manually mapped image's forwarders and the TLS-using DLL it copies
$(BUILD)/tests/wave_1021_audit25_loader.exe: tests/wave_1021_audit25_loader.c $(BUILD)/tests/wave_1021_dll.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_1021_dll.dll: tests/wave_1021_audit25_loader.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -DWAVE1021_DLL -o $@ $<
$(BUILD)/tests/wave_1020_sweep73_74.exe: tests/wave_1020_sweep73_74.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_1029_audit32_33.exe: tests/wave_1029_audit32_33.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lsetupapi -lhid -lwindowscodecs
$(BUILD)/tests/wave_1031_stub_burn_w2.exe: tests/wave_1031_stub_burn_w2.c | $(BUILD)/tests
$(BUILD)/tests/wave_1030_sweep80_msxml.exe: tests/wave_1030_sweep80_msxml.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_1086_wine_conf_storage_rpc_xml.exe: tests/wave_1086_wine_conf_storage_rpc_xml.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lxmllite
$(BUILD)/tests/wave_1111_sweep89_rpc_stg_xml_sec.exe: tests/wave_1111_sweep89_rpc_stg_xml_sec.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lxmllite
$(BUILD)/tests/wave_1039_libuv_v1.exe: tests/wave_1039_libuv_v1.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_1041_sweep75_80_tail.exe: tests/wave_1041_sweep75_80_tail.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_1048_mmdevices_svchost.exe: tests/wave_1048_mmdevices_svchost.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_1075_aion2_services_wmi.exe: tests/wave_1075_aion2_services_wmi.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lsetupapi
$(BUILD)/tests/wave_1103_aion2_hw_setupdi_smbios.exe: tests/wave_1103_aion2_hw_setupdi_smbios.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lsetupapi
$(BUILD)/tests/wave_1064_audit38_audio_media.exe: tests/wave_1064_audit38_audio_media.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lmfplat -lmfuuid
$(BUILD)/tests/wave_1052_bdo_focus_input.exe: tests/wave_1052_bdo_focus_input.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -ldinput8 -ldxguid
$(BUILD)/tests/wave_1105_bdo_clipboard_input.exe: tests/wave_1105_bdo_clipboard_input.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -ldinput8 -ldxguid
$(BUILD)/tests/wave_1049_wine_conf_ui_gdi.exe: tests/wave_1049_wine_conf_ui_gdi.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
# FormatMessage: a message table in two languages (windmc)
$(BUILD)/tests/formatmsg.exe: tests/formatmsg.c tests/formatmsg.mc | $(BUILD)/tests
	mkdir -p $(BUILD)/tests/formatmsg_mc
	$(WINDRES:windres=windmc) -h $(BUILD)/tests/formatmsg_mc -r $(BUILD)/tests/formatmsg_mc tests/formatmsg.mc
	$(WINDRES) -I $(BUILD)/tests/formatmsg_mc -o $(BUILD)/tests/formatmsg_rc.o $(BUILD)/tests/formatmsg_mc/formatmsg.rc
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/formatmsg_rc.o $(TEST_LIBS)
# the image cache: a DLL above its size threshold
$(BUILD)/tests/imgcache.exe: tests/imgcache.c $(BUILD)/tests/imgcache_dll.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/imgcache_dll.dll: tests/imgcache_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -o $@ $<
# loader search order: an empty DLL copied under system DLL names (tests/install.sh)
$(BUILD)/tests/dllpath.exe: tests/dllpath.c $(BUILD)/tests/fakedll.dll $(BUILD)/tests/altdir/altmain.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
# LoadLibraryEx(LOAD_WITH_ALTERED_SEARCH_PATH): a DLL and the DLL it imports, outside the program's directory
$(BUILD)/tests/altdir/altmain.dll: tests/altsearch.c $(BUILD)/tests/fakedll.dll | $(BUILD)/tests
	mkdir -p $(BUILD)/tests/altdir
	$(MINGW) -O2 -shared -static -DDEP -o $(BUILD)/tests/altdir/altdep.dll $<
	$(MINGW) -O2 -shared -static -o $@ $< $(BUILD)/tests/altdir/altdep.dll
	$(MINGW) -O2 -shared -static -DAPP -o $(BUILD)/tests/altdir/altapp.dll $< $(BUILD)/tests/fakedll.dll
$(BUILD)/tests/fakedll.dll: tests/fakedll_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -o $@ $<
# k32conf_584: a DLL whose entry point faults, and fakedll.dll as the file whose resources it updates
$(BUILD)/tests/k32conf_584.exe: tests/k32conf_584.c $(BUILD)/tests/k32conf_584_static.exe $(BUILD)/tests/k32conf_584_thread.dll $(BUILD)/tests/fakedll.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/k32conf_584_fault.dll: tests/k32conf_584_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -o $@ $<
$(BUILD)/tests/k32conf_584_thread.dll: tests/k32conf_584_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -DK32CONF_THREAD -o $@ $<
$(BUILD)/tests/k32conf_584_static.exe: tests/k32conf_584_static.c $(BUILD)/tests/k32conf_584_fault.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/k32conf_584_fault.dll
# files: a loaded DLL is a running image (share modes, tests/files.c)
$(BUILD)/tests/files.exe: tests/files.c $(BUILD)/tests/fakedll.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
# rtl: resources for the Ldr resource calls; unload_dep.dll for the DLL notifications; gpahook.dll for the wine names
# behind a GetProcAddress hook
$(BUILD)/tests/rtl.exe: tests/rtl.c tests/rtl.rc $(BUILD)/tests/unload_dep.dll $(BUILD)/tests/gpahook.dll | $(BUILD)/tests
	$(WINDRES) -o $(BUILD)/tests/rtl_rc.o tests/rtl.rc
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/rtl_rc.o $(TEST_LIBS)
# programs whose manifest names Windows 10: they are told the real Windows version (test_told_version_1440.exe has none)
$(BUILD)/tests/windows10_manifest.o: tests/windows10_manifest.rc | $(BUILD)/tests
	$(WINDRES) -o $@ $<
$(BUILD)/tests/test_told_version_1440.exe: tests/test_told_version_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -Wall -Wextra -Wno-cast-function-type -static -o $@ $< -lversion
$(BUILD)/tests/test_told_version10_1440.exe: tests/test_told_version_1440.c $(BUILD)/tests/windows10_manifest.o
	$(MINGW) -O2 -Wall -Wextra -Wno-cast-function-type -static -o $@ $^ -lversion
$(BUILD)/tests/wave_906_win10.exe: tests/wave_906.c $(BUILD)/tests/windows10_manifest.o
	$(MINGW) -O2 -static -o $@ $^ $(TEST_LIBS)
$(BUILD)/tests/kernelext.exe: tests/kernelext.c $(BUILD)/tests/windows10_manifest.o
	$(MINGW) -O2 -static -o $@ $^ $(TEST_LIBS)
# layered child windows require a Windows 8+ compatibility manifest on Windows 11 (WI-1, sweep147/235)
$(BUILD)/tests/test_ww_layered_noredir_1440.exe: tests/test_ww_layered_noredir_1440.c $(BUILD)/tests/windows10_manifest.o
	$(MINGW) -O2 -static -Ithird_party/vulkan -o $@ $< $(BUILD)/tests/windows10_manifest.o $(TEST_LIBS)
$(BUILD)/tests/test_p3_ww1_gdi_paint_1440.exe: tests/test_p3_ww1_gdi_paint_1440.c $(BUILD)/tests/windows10_manifest.o
	$(MINGW) -O2 -static -Ithird_party/vulkan -o $@ $< $(BUILD)/tests/windows10_manifest.o $(TEST_LIBS)
$(BUILD)/tests/test_arc_ulw_paint_1440.exe: tests/test_arc_ulw_paint_1440.c $(BUILD)/tests/windows10_manifest.o
	$(MINGW) -O2 -static -Ithird_party/vulkan -o $@ $< $(BUILD)/tests/windows10_manifest.o $(TEST_LIBS)
$(BUILD)/tests/test_dwm_glass_1440.exe: tests/test_dwm_glass_1440.c $(BUILD)/tests/windows10_manifest.o
	$(MINGW) -O2 -static -Ithird_party/vulkan -o $@ $< $(BUILD)/tests/windows10_manifest.o $(TEST_LIBS)
$(BUILD)/tests/realgame_run15_507.exe: tests/realgame_run15_507.c $(BUILD)/tests/windows10_manifest.o
	$(MINGW) -O2 -static -Ithird_party/vulkan -o $@ $< $(BUILD)/tests/windows10_manifest.o $(TEST_LIBS)
# codepage.exe with a manifest that asks for the UTF-8 ANSI code page
$(BUILD)/tests/codepage_utf8.exe: tests/codepage.c tests/codepage_utf8.rc tests/codepage_utf8.manifest | $(BUILD)/tests
	$(WINDRES) -I tests -o $(BUILD)/tests/codepage_utf8_rc.o tests/codepage_utf8.rc
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/codepage_utf8_rc.o $(TEST_LIBS)
# the VC++ redistributable stand-in (tests/vcredist.sh), with a version resource
$(BUILD)/tests/vcredist_fake.exe: tests/vcredist_fake.c tests/vcredist_fake.rc | $(BUILD)/tests
	$(WINDRES) -o $(BUILD)/tests/vcredist_fake_rc.o tests/vcredist_fake.rc
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/vcredist_fake_rc.o $(TEST_LIBS)
$(BUILD)/tests/webview2_fake.exe: tests/vcredist_fake.c tests/webview2_fake.rc | $(BUILD)/tests
	$(WINDRES) -o $(BUILD)/tests/webview2_fake_rc.o tests/webview2_fake.rc
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/webview2_fake_rc.o $(TEST_LIBS)
# the loader asking for a redistributable (tests/vcredist.sh): a program importing msvcr100.dll and msvcp100.dll, and
# the DLL the stand-in installer installs under those names (in a directory of its own: not found next to the program)
$(BUILD)/tests/redist_import.exe: tests/redist_import.c tests/redist_fix.c tests/redist_fix_dx.rc | $(BUILD)/tests
	mkdir -p $(BUILD)/tests/redist_fix
	$(MINGW) -O2 -shared -static -o $(BUILD)/tests/redist_fix/redist_fix.dll tests/redist_fix.c
	$(WINDRES) -o $(BUILD)/tests/redist_fix/redist_fix_dx_rc.o tests/redist_fix_dx.rc
	$(MINGW) -O2 -shared -static -o $(BUILD)/tests/redist_fix/redist_fix_dx.dll tests/redist_fix.c $(BUILD)/tests/redist_fix/redist_fix_dx_rc.o
	printf 'LIBRARY msvcr100.dll\nEXPORTS\nredist_r\n' > $(BUILD)/tests/redist_fix/msvcr100.def
	printf 'LIBRARY msvcp100.dll\nEXPORTS\nredist_p\n' > $(BUILD)/tests/redist_fix/msvcp100.def
	$(DLLTOOL) -d $(BUILD)/tests/redist_fix/msvcr100.def -l $(BUILD)/tests/redist_fix/libredist_r.a
	$(DLLTOOL) -d $(BUILD)/tests/redist_fix/msvcp100.def -l $(BUILD)/tests/redist_fix/libredist_p.a
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/redist_fix/libredist_r.a $(BUILD)/tests/redist_fix/libredist_p.a
# a program importing vcruntime140.dll and a DLL of its own that imports d3dx9_43.dll (tests/redist_ui.sh); rvvc.dll imports
# vcruntime140.dll (a game's plugin that LoadLibrary maps later)
$(BUILD)/tests/redist_vc140.exe: tests/redist_vc140.c tests/redist_vc140_dep.c $(BUILD)/tests/redist_import.exe | $(BUILD)/tests
	mkdir -p $(BUILD)/tests/redist_vc140
	printf 'LIBRARY vcruntime140.dll\nEXPORTS\nredist_r\n' > $(BUILD)/tests/redist_fix/vcruntime140.def
	printf 'LIBRARY d3dx9_43.dll\nEXPORTS\nredist_r\n' > $(BUILD)/tests/redist_fix/d3dx9_43.def
	$(DLLTOOL) -d $(BUILD)/tests/redist_fix/vcruntime140.def -l $(BUILD)/tests/redist_fix/libredist_vc140.a
	$(DLLTOOL) -d $(BUILD)/tests/redist_fix/d3dx9_43.def -l $(BUILD)/tests/redist_fix/libredist_d3dx9.a
	$(MINGW) -O2 -shared -static -o $(BUILD)/tests/redist_vc140/rvdep.dll -Wl,--out-implib,$(BUILD)/tests/redist_fix/librvdep.a tests/redist_vc140_dep.c $(BUILD)/tests/redist_fix/libredist_d3dx9.a
	$(MINGW) -O2 -static -o $(BUILD)/tests/redist_vc140/redist_vc140.exe $< $(BUILD)/tests/redist_fix/libredist_vc140.a $(BUILD)/tests/redist_fix/librvdep.a
	$(MINGW) -O2 -shared -static -o $(BUILD)/tests/redist_vc140/rvvc.dll tests/redist_vc140_dep.c $(BUILD)/tests/redist_fix/libredist_vc140.a
	cp $(BUILD)/tests/redist_vc140/redist_vc140.exe $@
# a program importing rvsxs.dll, which binds msvcr90.dll through its own manifest (resource 2) to a private
# Microsoft.VC90.CRT folder (tests/redist_ui.sh puts tests/redist_fix.c there)
$(BUILD)/tests/redist_sxsdll.exe: tests/redist_sxsdll.c tests/redist_vc140_dep.c $(BUILD)/tests/redist_import.exe | $(BUILD)/tests
	mkdir -p $(BUILD)/tests/redist_sxsdll
	printf 'LIBRARY msvcr90.dll\nEXPORTS\nredist_r\n' > $(BUILD)/tests/redist_fix/msvcr90.def
	$(DLLTOOL) -d $(BUILD)/tests/redist_fix/msvcr90.def -l $(BUILD)/tests/redist_fix/libredist_msvcr90.a
	printf '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.VC90.CRT" version="9.0.30729.6161" processorArchitecture="*" publicKeyToken="1fc8b3b9a1e18e3b"/></dependentAssembly></dependency></assembly>\n' > $(BUILD)/tests/redist_fix/rvsxs.manifest
	printf '2 24 "$(BUILD)/tests/redist_fix/rvsxs.manifest"\n' > $(BUILD)/tests/redist_fix/rvsxs.rc
	$(WINDRES) -o $(BUILD)/tests/redist_fix/rvsxs_rc.o $(BUILD)/tests/redist_fix/rvsxs.rc
	$(MINGW) -O2 -shared -static -o $(BUILD)/tests/redist_sxsdll/rvsxs.dll -Wl,--out-implib,$(BUILD)/tests/redist_fix/librvsxs.a tests/redist_vc140_dep.c $(BUILD)/tests/redist_fix/rvsxs_rc.o $(BUILD)/tests/redist_fix/libredist_msvcr90.a
	$(MINGW) -O2 -static -o $(BUILD)/tests/redist_sxsdll/redist_sxsdll.exe $< $(BUILD)/tests/redist_fix/librvsxs.a
	cp $(BUILD)/tests/redist_sxsdll/redist_sxsdll.exe $@
# ...and one importing PhysXLoader.dll (the entry physx; its stand-in package is tests/redist_physx.wxs)
$(BUILD)/tests/redist_physx.exe: tests/redist_physx.c $(BUILD)/tests/redist_import.exe | $(BUILD)/tests
	printf 'LIBRARY PhysXLoader.dll\nEXPORTS\nredist_r\n' > $(BUILD)/tests/redist_fix/physxloader.def
	$(DLLTOOL) -d $(BUILD)/tests/redist_fix/physxloader.def -l $(BUILD)/tests/redist_fix/libredist_physx.a
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/redist_fix/libredist_physx.a
# the .NET Framework entry (tests/redist_dotnet.sh): a stand-in mscoree.dll (in a directory of its own: the stand-in
# installer's package installs it), a native CLR host, and minimal .NET executables (AnyCPU, 32-bit required, v2.0)
$(BUILD)/tests/redist_clr.exe: tests/redist_clr.c tests/make_clr.py | $(BUILD)/tests
	mkdir -p $(BUILD)/tests/redist_clr/fake
	$(MINGW) -O2 -shared -static -Wl,--kill-at -DFAKE_MSCOREE -o $(BUILD)/tests/redist_clr/fake/mscoree.dll tests/redist_clr.c
	python3 -I tests/make_clr.py $(BUILD)/tests/redist_clr/clr_any.exe anycpu
	python3 -I tests/make_clr.py $(BUILD)/tests/redist_clr/clr_x86.exe x86
	python3 -I tests/make_clr.py $(BUILD)/tests/redist_clr/clr_v2.exe anycpu v2.0.50727
	python3 -I tests/make_clr.py $(BUILD)/tests/redist_clr/clr_badmd.exe badmd
	$(MINGW) -O2 -static -o $@ tests/redist_clr.c -lversion -lole32
# side-by-side assemblies (tests/sxs.sh): a program with a manifest naming an assembly, importing the assembly's DLL
# (kept in a directory of its own: only winsxs has it at run time), and a DLL with a manifest of its own (resource 2)
$(BUILD)/tests/sxs.exe: tests/sxs.c tests/sxs_fix.c tests/sxs_mod.c tests/sxs.manifest | $(BUILD)/tests
	mkdir -p $(BUILD)/tests/sxs_fix
	$(MINGW) -O2 -shared -static -o $(BUILD)/tests/sxs_fix/sxs_fix.dll tests/sxs_fix.c
	printf 'LIBRARY sxsfix.dll\nEXPORTS\nsxs_answer\n' > $(BUILD)/tests/sxs_fix/sxsfix.def
	printf 'LIBRARY sxsmod.dll\nEXPORTS\nsxs_answer\n' > $(BUILD)/tests/sxs_fix/sxsmod.def
	$(DLLTOOL) -d $(BUILD)/tests/sxs_fix/sxsfix.def -l $(BUILD)/tests/sxs_fix/libsxsfix.a
	$(DLLTOOL) -d $(BUILD)/tests/sxs_fix/sxsmod.def -l $(BUILD)/tests/sxs_fix/libsxsmod.a
	printf '1 24 "tests/sxs.manifest"\n' > $(BUILD)/tests/sxs_fix/sxs.rc
	printf '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><dependency><dependentAssembly><assemblyIdentity type="win32" name="Titania.Test.Module" version="3.0.0.0" processorArchitecture="*"/></dependentAssembly></dependency></assembly>\n' > $(BUILD)/tests/sxs_fix/mod.manifest
	printf '2 24 "$(BUILD)/tests/sxs_fix/mod.manifest"\n' > $(BUILD)/tests/sxs_fix/mod.rc
	$(WINDRES) -o $(BUILD)/tests/sxs_fix/sxs_rc.o $(BUILD)/tests/sxs_fix/sxs.rc
	$(WINDRES) -o $(BUILD)/tests/sxs_fix/mod_rc.o $(BUILD)/tests/sxs_fix/mod.rc
	$(MINGW) -O2 -shared -static -o $(BUILD)/tests/sxs_fix/sxs_mod.dll tests/sxs_mod.c $(BUILD)/tests/sxs_fix/mod_rc.o $(BUILD)/tests/sxs_fix/libsxsmod.a
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/sxs_fix/sxs_rc.o $(BUILD)/tests/sxs_fix/libsxsfix.a $(TEST_LIBS)
# tests/redist_load.c with the VC90 manifest of tests/sxs.manifest: the loader asks for the VC++ 2008 runtime's assembly
$(BUILD)/tests/redist_sxs.exe: tests/redist_load.c $(BUILD)/tests/sxs.exe | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/sxs_fix/sxs_rc.o $(TEST_LIBS)
# ss_scan.dll imports 24 DLLs that do not exist; its own manifest (resource 2) names a shared assembly the test makes
$(BUILD)/tests/test_start_steam_1440.exe: tests/test_start_steam_1440.c | $(BUILD)/tests
	mkdir -p $(BUILD)/tests/ss_fix
	for i in 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33; do \
	    printf "LIBRARY ssnone$$i.dll\nEXPORTS\nssnone$$i\n" > $(BUILD)/tests/ss_fix/n.def && \
	    $(DLLTOOL) -d $(BUILD)/tests/ss_fix/n.def -l $(BUILD)/tests/ss_fix/libss$$i.a || exit 1; done
	printf '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><dependency><dependentAssembly><assemblyIdentity type="win32" name="Titania.Test.Scan" version="1.0.0.0" processorArchitecture="*" publicKeyToken="0123456789abcdef"/></dependentAssembly></dependency></assembly>\n' > $(BUILD)/tests/ss_fix/scan.manifest
	printf '2 24 "$(BUILD)/tests/ss_fix/scan.manifest"\n' > $(BUILD)/tests/ss_fix/scan.rc
	$(WINDRES) -o $(BUILD)/tests/ss_fix/scan_rc.o $(BUILD)/tests/ss_fix/scan.rc
	$(MINGW) -O2 -shared -static -DSCAN_DLL -o $(BUILD)/tests/ss_fix/ss_scan.dll $< $(BUILD)/tests/ss_fix/scan_rc.o $(BUILD)/tests/ss_fix/libss*.a
	$(MINGW) -O2 -Wall -static -o $@ $< $(TEST_LIBS)
# LoadLibrary of a program file (exe_as_library) and a DLL wiping its header (tests/exelib.c)
$(BUILD)/tests/exelib.exe: tests/exelib.c tests/exelib_wipe.c tests/exelib_prog.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -o $(BUILD)/tests/exelib_wipe.dll tests/exelib_wipe.c
	printf 'LIBRARY exelib_none.dll\nEXPORTS\nexelib_none_fn\n' > $(BUILD)/tests/exelib_none.def
	$(DLLTOOL) -d $(BUILD)/tests/exelib_none.def -l $(BUILD)/tests/libexelib_none.a
	$(MINGW) -O2 -static -o $(BUILD)/tests/exelib_prog.exe tests/exelib_prog.c $(BUILD)/tests/libexelib_none.a
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
# the msxml4 entry's COM side (tests/redist_msxml.sh): the program, and a stand-in msxml4.dll whose class factory says 0x8004DEAD
$(BUILD)/tests/redist_msxml.exe: tests/redist_msxml.c tests/redist_msxml_srv.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -Wl,--kill-at -o $(BUILD)/tests/redist_msxml_srv.dll tests/redist_msxml_srv.c
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
# DLL unloading: a DLL importing another one, a DLL forwarding exports to it
$(BUILD)/tests/unload.exe: tests/unload.c $(BUILD)/tests/unload_dll.dll $(BUILD)/tests/unload_fwd.dll $(BUILD)/tests/unload_cyc_a.dll $(BUILD)/tests/unload_cyc_b.dll $(BUILD)/tests/unload_fc_a.dll $(BUILD)/tests/unload_fc_b.dll $(BUILD)/tests/unload_fc_c.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
# a cycle: unload_cyc_a.dll and unload_cyc_b.dll import each other, through import libraries dlltool makes first
$(BUILD)/tests/libunload_cyc_%.a: Makefile | $(BUILD)/tests
	printf 'LIBRARY unload_cyc_%s.dll\nEXPORTS\ncyc_%s\n' $* $* > $(@:.a=.def) && $(DLLTOOL) -d $(@:.a=.def) -l $@
$(BUILD)/tests/unload_cyc_a.dll: tests/unload_cyc.c $(BUILD)/tests/libunload_cyc_b.a | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -DSELF=a -DPEER=b -o $@ $< -L$(BUILD)/tests -lunload_cyc_b
$(BUILD)/tests/unload_cyc_b.dll: tests/unload_cyc.c $(BUILD)/tests/libunload_cyc_a.a | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -DSELF=b -DPEER=a -o $@ $< -L$(BUILD)/tests -lunload_cyc_a
# a failed load in a cycle: unload_fc_a.dll imports b and the missing x (b first), b imports a and c, c imports b
$(BUILD)/tests/libunload_fc_%.a: Makefile | $(BUILD)/tests
	printf 'LIBRARY unload_fc_%s.dll\nEXPORTS\nfc_%s\n' $* $* > $(@:.a=.def) && $(DLLTOOL) -d $(@:.a=.def) -l $@
$(BUILD)/tests/unload_fc_a.dll: tests/unload_fc.c $(BUILD)/tests/libunload_fc_b.a $(BUILD)/tests/libunload_fc_x.a | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -DSELF=a -DIMP1=b -DIMP2=x -o $@ $< -L$(BUILD)/tests -lunload_fc_b -lunload_fc_x
$(BUILD)/tests/unload_fc_b.dll: tests/unload_fc.c $(BUILD)/tests/libunload_fc_a.a $(BUILD)/tests/libunload_fc_c.a | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -DSELF=b -DIMP1=a -DIMP2=c -o $@ $< -L$(BUILD)/tests -lunload_fc_a -lunload_fc_c
$(BUILD)/tests/unload_fc_c.dll: tests/unload_fc.c $(BUILD)/tests/libunload_fc_b.a | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -DSELF=c -DIMP1=b -o $@ $< -L$(BUILD)/tests -lunload_fc_b
# wave_1014_abi_loader: CRT-free helper DLLs from one source (DllMain is the entry: a failing DllMain gets no CRT-made
# DETACH); a forwarder chain fsrc -> fmid -> fdst, fpar importing fdep and finit (whose DllMain fails), an SxS-only DLL
$(BUILD)/tests/wave_1014_abi_loader.exe: tests/wave_1014_abi_loader.c $(BUILD)/tests/w1014_fsrc.dll $(BUILD)/tests/w1014_fpar.dll $(BUILD)/tests/w1014.asm/w1014_sxs.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/w1014_fdst.dll: tests/wave_1014_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -nostdlib -fno-stack-protector -fno-tree-loop-distribute-patterns -Wl,-e,$(if $(filter i386,$(ARCH)),_DllMain@12,DllMain) -DW=w1014_fdst -DDST -o $@ $< -lkernel32
$(BUILD)/tests/w1014_fmid.dll: tests/wave_1014_dll.c $(BUILD)/tests/w1014_fdst.dll | $(BUILD)/tests
	printf 'LIBRARY w1014_fmid.dll\nEXPORTS\nmid_fn = w1014_fdst.dst_fn2\n' > $(@:.dll=.def)
	$(MINGW) -O2 -shared -nostdlib -fno-stack-protector -fno-tree-loop-distribute-patterns -Wl,-e,$(if $(filter i386,$(ARCH)),_DllMain@12,DllMain) -DW=w1014_fmid -o $@ $< $(@:.dll=.def) -lkernel32
$(BUILD)/tests/w1014_fsrc.dll: tests/wave_1014_dll.c $(BUILD)/tests/w1014_fmid.dll | $(BUILD)/tests
	printf 'LIBRARY w1014_fsrc.dll\nEXPORTS\nf_name = w1014_fdst.dst_fn\nf_chain = w1014_fmid.mid_fn\n' > $(@:.dll=.def)
	$(MINGW) -O2 -shared -nostdlib -fno-stack-protector -fno-tree-loop-distribute-patterns -Wl,-e,$(if $(filter i386,$(ARCH)),_DllMain@12,DllMain) -DW=w1014_fsrc -o $@ $< $(@:.dll=.def) -lkernel32
$(BUILD)/tests/w1014_fdep.dll: tests/wave_1014_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -nostdlib -fno-stack-protector -fno-tree-loop-distribute-patterns -Wl,-e,$(if $(filter i386,$(ARCH)),_DllMain@12,DllMain) -DW=w1014_fdep -DEXP=dep_fn -o $@ $< -lkernel32
$(BUILD)/tests/w1014_finit.dll: tests/wave_1014_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -nostdlib -fno-stack-protector -fno-tree-loop-distribute-patterns -Wl,-e,$(if $(filter i386,$(ARCH)),_DllMain@12,DllMain) -DW=w1014_finit -DEXP=init_fn -DFAIL_INIT -o $@ $< -lkernel32
$(BUILD)/tests/w1014_fpar.dll: tests/wave_1014_dll.c $(BUILD)/tests/w1014_fdep.dll $(BUILD)/tests/w1014_finit.dll | $(BUILD)/tests
	$(MINGW) -O2 -shared -nostdlib -fno-stack-protector -fno-tree-loop-distribute-patterns -Wl,-e,$(if $(filter i386,$(ARCH)),_DllMain@12,DllMain) -DW=w1014_fpar -DPAR -o $@ $< $(BUILD)/tests/w1014_fdep.dll $(BUILD)/tests/w1014_finit.dll -lkernel32
$(BUILD)/tests/w1014.asm/w1014_sxs.dll: tests/wave_1014_dll.c | $(BUILD)/tests
	mkdir -p $(@D)
	$(MINGW) -O2 -shared -nostdlib -fno-stack-protector -fno-tree-loop-distribute-patterns -Wl,-e,$(if $(filter i386,$(ARCH)),_DllMain@12,DllMain) -DW=w1014_sxs -o $@ $< -lkernel32
$(BUILD)/tests/user32_hooks.exe: tests/user32_hooks.c $(BUILD)/tests/unload_dep.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wndproc_image_575.exe: tests/wndproc_image_575.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/unmap_pe_image_510.exe: tests/unmap_pe_image_510.c $(BUILD)/tests/unload_dep.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_h83_p0_dlk2_1440.exe: tests/test_h83_p0_dlk2_1440.c $(BUILD)/tests/unload_dep.dll $(BUILD)/tests/unload_fwd.dll $(BUILD)/tests/unload_cyc_a.dll $(BUILD)/tests/unload_cyc_b.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/gpahook.dll: tests/gpahook_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -fno-omit-frame-pointer -shared -static -Wl,--kill-at -o $@ $<
$(BUILD)/tests/unload_dep.dll $(BUILD)/tests/libunload_dep.a &: tests/unload_dep.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -o $(BUILD)/tests/unload_dep.dll $< -Wl,--out-implib,$(BUILD)/tests/libunload_dep.a
$(BUILD)/tests/unload_dll.dll: tests/unload_dll.c $(BUILD)/tests/unload_dep.dll $(BUILD)/tests/libunload_dep.a | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -o $@ $< -L$(BUILD)/tests -lunload_dep
$(BUILD)/tests/unload_fwd.dll $(BUILD)/tests/libunload_fwd.a &: tests/unload_fwd.c tests/unload_fwd.def $(BUILD)/tests/unload_dep.dll | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -o $(BUILD)/tests/unload_fwd.dll tests/unload_fwd.c tests/unload_fwd.def -Wl,--out-implib,$(BUILD)/tests/libunload_fwd.a
$(BUILD)/tests/fwd_late_imp.dll: tests/fwd_late_imp.c $(BUILD)/tests/unload_fwd.dll $(BUILD)/tests/libunload_fwd.a | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -o $@ $< -L$(BUILD)/tests -lunload_fwd
# PE loader re-entrancy regression: reent_a.dll calls LoadLibraryExW inside DllMain while reent_b.dll depends on it
$(BUILD)/tests/reent_a.dll $(BUILD)/tests/libreent_a.a &: tests/reent_a.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -o $(BUILD)/tests/reent_a.dll $< -Wl,--out-implib,$(BUILD)/tests/libreent_a.a
$(BUILD)/tests/reent_b.dll $(BUILD)/tests/libreent_b.a &: tests/reent_b.c $(BUILD)/tests/reent_a.dll $(BUILD)/tests/libreent_a.a | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -o $(BUILD)/tests/reent_b.dll $< -L$(BUILD)/tests -lreent_a -Wl,--out-implib,$(BUILD)/tests/libreent_b.a
$(BUILD)/tests/loader_reentrant.exe: tests/loader_reentrant.c $(BUILD)/tests/reent_a.dll $(BUILD)/tests/libreent_a.a $(BUILD)/tests/reent_b.dll $(BUILD)/tests/libreent_b.a $(BUILD)/tests/unload_dep.dll $(BUILD)/tests/unload_fwd.dll $(BUILD)/tests/fwd_late_imp.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< -L$(BUILD)/tests -lreent_b -lreent_a $(TEST_LIBS)
$(BUILD)/tests/p2_sec_439.exe: TEST_LIBS += -lcrypt32
$(BUILD)/tests/test_fcap_pepdb_1440.exe: TEST_LIBS += -lcrypt32 -lole32 -lshell32 -luuid
$(BUILD)/tests/apiset_parity_447.exe: TEST_LIBS += -lwintrust -lcrypt32 -lole32 -loleaut32 -luuid
$(BUILD)/tests/p3_kernel_sat_445.exe: TEST_LIBS += -lole32 -ladvapi32
$(BUILD)/tests/wave_1216_p3_nobuiltin_b.exe: TEST_LIBS += -lole32
$(BUILD)/tests/wave_1227_w24_s108_p3.exe: TEST_LIBS += -lole32
$(BUILD)/tests/wave_1165_p3_winsta_cld_vss.exe: TEST_LIBS += -ladvapi32
$(BUILD)/tests/wave_1168_p3_crt_atl_vdmdbg_msls.exe: TEST_LIBS += -lole32 -loleaut32
$(BUILD)/tests/wave_1174_p3_samlib_winbio_sec.exe: TEST_LIBS += -lole32 -loleaut32 -ladvapi32
$(BUILD)/tests/eat_sparse_p2_469.exe: TEST_LIBS += -lole32 -loleaut32 -lshell32 -lshlwapi -lurlmon -luuid -lgdi32 -luser32
$(BUILD)/tests/stub_burn_476.exe: TEST_LIBS += -lole32 -luser32 -lgdi32 -luuid
$(BUILD)/tests/p2_1_launcher_ui_classes_484.exe: TEST_LIBS += -lole32 -loleaut32 -lshell32 -lgdi32 -luuid
$(BUILD)/tests/test_wave_bz_sec_dup_kf_1439.exe: TEST_LIBS += -lole32 -lshell32 -ladvapi32 -luuid
$(BUILD)/tests/winrt_classes_closure_488.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/test_p2_winrt_1433.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/winrt_uia_616.exe: TEST_LIBS += -lole32 -luuid -luser32
$(BUILD)/tests/wave_1194_uia_com_100.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/wave_1202_w21_s101_com.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/p4_other_460.exe: TEST_LIBS += -lole32 -loleaut32 -lgdi32
$(BUILD)/tests/p1_stub_zero_ndrmarshal_493.exe: TEST_LIBS += -lole32 -loleaut32 -lgdi32
$(BUILD)/tests/com_conformance_586.exe: TEST_LIBS += -lole32 -loleaut32 -lrpcrt4 -luuid -lgdi32
$(BUILD)/tests/runtime_av_606.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lgdi32 -luser32
$(BUILD)/tests/script_task_612.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_833.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -ldsound
$(BUILD)/tests/wave_844.exe: TEST_LIBS += -lrpcrt4 -lsetupapi -lcfgmgr32 -ladvapi32
$(BUILD)/tests/wave_845.exe: TEST_LIBS += -luxtheme -lgdi32 -luser32 -ladvapi32
$(BUILD)/tests/wave_913.exe: TEST_LIBS += -lurlmon -lole32 -luuid -lgdi32 -luser32
$(BUILD)/tests/wave_919.exe: TEST_LIBS += -lcomdlg32 -lmsi -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/wave_918.exe: TEST_LIBS += -lusp10 -lole32 -loleaut32 -luuid -lgdi32 -luser32
$(BUILD)/tests/wave_927.exe: TEST_LIBS += -lusp10 -ldbghelp -lole32 -loleaut32 -luuid -lgdi32 -luser32
$(BUILD)/tests/wave_847.exe: $(BUILD)/tests/unload_dep.dll
$(BUILD)/tests/test_opt_u32_com_ldr_1440.exe: $(BUILD)/tests/unload_dep.dll
$(BUILD)/tests/test_remote_start_1440.exe $(BUILD)/tests/test_remote_wait_1440.exe: $(BUILD)/tests/unload_dll.dll
$(BUILD)/tests/test_loader_speed_1440.exe: $(BUILD)/tests/unload_dll.dll $(BUILD)/tests/unload_cyc_a.dll $(BUILD)/tests/unload_cyc_b.dll
$(BUILD)/tests/test_h12_w4b_ldr_vm_1440.exe: $(BUILD)/tests/imgcache_dll.dll
# test_loader_2_dep.dll: a few KB, no C runtime
$(BUILD)/tests/test_loader_2_dep.dll $(BUILD)/tests/libtest_loader_2_dep.a &: tests/test_loader_2_dep.c tests/test_loader_2_dep.def | $(BUILD)/tests
	$(MINGW) -O2 -s -shared -nostdlib -Wl,-e,$(if $(filter i386,$(ARCH)),_DllMain@12,DllMain) -o $(BUILD)/tests/test_loader_2_dep.dll $^ -Wl,--out-implib,$(BUILD)/tests/libtest_loader_2_dep.a
$(BUILD)/tests/test_loader_2_dll.dll: tests/test_loader_2_dll.c $(BUILD)/tests/libtest_loader_2_dep.a | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -o $@ $^
$(BUILD)/tests/test_loader_2_1440.exe: TEST_LIBS := $(BUILD)/tests/libtest_loader_2_dep.a
$(BUILD)/tests/test_dwm_glass_1440.exe: TEST_LIBS += -ldwmapi
$(BUILD)/tests/test_h8_w1a_gfx_1440.exe: TEST_LIBS += -ldwmapi -ldxguid
$(BUILD)/tests/test_h10_w1a_gfx_1440.exe: TEST_LIBS += -lwindowscodecs -lole32 -luuid -lopengl32 -lgdi32 -luser32
$(BUILD)/tests/test_gfx_mf_p2p3_1440.exe: TEST_LIBS += -ldwmapi -lole32 -luuid -lmfuuid -lmfplat -lmf -lgdi32 -luser32 -lopengl32
$(BUILD)/tests/test_media_xinput_1440.exe: TEST_LIBS += -lole32 -luuid -lmfplat -lmf -lmfreadwrite -lmfuuid -lsetupapi -lwinmm -ldinput8
$(BUILD)/tests/test_deadlock_focus_1440.exe: TEST_LIBS += -lsetupapi
$(BUILD)/tests/test_kwin_surface_1440.exe: TEST_LIBS += -ldwmapi
$(BUILD)/tests/test_loader_2_1440.exe: $(BUILD)/tests/test_loader_2_dll.dll $(BUILD)/tests/libtest_loader_2_dep.a
$(BUILD)/tests/test_loader_3_dll.dll: tests/test_loader_3_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -o $@ $<
$(BUILD)/tests/test_loader_3_1440.exe: $(BUILD)/tests/test_loader_2_dll.dll $(BUILD)/tests/test_loader_2_dep.dll $(BUILD)/tests/test_loader_3_dll.dll
$(BUILD)/tests/test_once_locks_dll.dll: tests/test_once_locks_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -Wl,--kill-at -o $@ $<
$(BUILD)/tests/test_once_locks_1440.exe: $(BUILD)/tests/test_once_locks_dll.dll
$(BUILD)/tests/test_loader_search_1440.exe: $(BUILD)/tests/test_loader_2_dep.dll | $(BUILD)/tests/dir_reads.so
$(BUILD)/tests/test_loader_lock_dll.dll $(BUILD)/tests/test_loader_lock_fix.dll: tests/test_loader_lock_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -s -shared -nostdlib -Wl,-e,$(if $(filter i386,$(ARCH)),_DllMain@12,DllMain) -Wl,--kill-at $(if $(findstring _fix,$@),-Xlinker --image-base=0x6a000000) -o $@ $< -lversion -lkernel32
$(BUILD)/tests/test_loader_lock_1440.exe: $(BUILD)/tests/test_loader_lock_dll.dll $(BUILD)/tests/test_loader_lock_fix.dll $(BUILD)/tests/test_loader_2_dep.dll | $(BUILD)/tests/load_pause.so
$(BUILD)/tests/test_p0_fib_unguarded_1440.exe: $(BUILD)/tests/test_loader_lock_dll.dll
$(BUILD)/tests/test_h59_p0_dlk_1440.exe: TEST_LIBS += -lmsacm32 -lwinmm -lgdi32
$(BUILD)/tests/test_h59_p0_dlk_1440.exe: | $(BUILD)/tests/test_loader_2_dep.dll
$(BUILD)/tests/test_h62_p0_dlk_1440.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/test_h61_62_p3_misc_1440.exe: TEST_LIBS += -lole32 -luuid -luser32
$(BUILD)/tests/test_h60_p0_av1_1440.exe: TEST_LIBS += -lole32 -lshlwapi -lcrypt32 -lwinmm -lurlmon -lusp10 -lwinspool -lgdi32 -luser32 -lshell32 -ladvapi32
$(BUILD)/tests/test_h62_p0_av1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lshlwapi -ladvapi32
$(BUILD)/tests/test_h63_p0_av2_1440.exe: TEST_LIBS += -lws2_32 -lole32 -loleaut32 -ladvapi32
$(BUILD)/tests/test_h66_p0_dlk1_1440.exe: TEST_LIBS += -lole32 -luuid -limm32 -lddraw -ld2d1 -ldwrite -ldxguid -lgdi32 -luser32 -lwldap32 -lcrypt32 -lws2_32
$(BUILD)/tests/test_pool_dll_1440.exe: | $(BUILD)/tests/test_loader_2_dep.dll $(BUILD)/tests/unload_cyc_a.dll $(BUILD)/tests/unload_cyc_b.dll
$(BUILD)/tests/test_h8_w1c_dircache_ipc_1440.exe: | $(BUILD)/tests/test_loader_2_dep.dll
$(BUILD)/tests/test_backlog_gaming_1440.exe: | $(BUILD)/tests/test_loader_2_dep.dll
$(BUILD)/tests/test_dll_headers_1440.exe: $(BUILD)/tests/unload_dll.dll | $(BUILD)/tests/msi.exe   # msi_ca32.dll, msi_ca64.dll
$(BUILD)/tests/media_misc_618.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/com_task_wmi_619.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -ladvapi32 -lwintrust -lwbemuuid
$(BUILD)/tests/sec_crash_620.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lgdi32 -luser32
$(BUILD)/tests/sec_crash_624.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/sec_crash_625.exe: TEST_LIBS += -lole32 -loleaut32 -lurlmon -luuid
$(BUILD)/tests/crash_sweep_633.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lgdi32
$(BUILD)/tests/crash_sweep_636.exe: TEST_LIBS += -lole32 -loleaut32 -lurlmon -luuid -lgdi32
$(BUILD)/tests/realgame_643.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/p3_kernel_453.exe: TEST_LIBS += -ladvapi32
$(BUILD)/tests/eat_sparse_grouped_472.exe: TEST_LIBS += -loleaut32 -ladvapi32 -lole32
$(BUILD)/tests/wave_1162_p2_winrt_storage_msftedit_qmgr.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/wave_1180_s98_winrt_storage_d3d.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/wave_1203_w21_ui_com_tail.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_1214_debug_flight_recorder.exe: TEST_LIBS += -lole32
$(BUILD)/tests/test_u32_gdi_xproc_sibs_1435.exe: TEST_LIBS += -lole32 -lurlmon -luuid -lgdi32 -luser32
$(BUILD)/tests/test_launcher_web_mf_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lshlwapi -lws2_32 -lgdi32 -lpsapi
$(BUILD)/tests/test_h10_w2e_msi_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lmsi -luuid
$(BUILD)/tests/test_h13_w9b1_msi_p0_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lmsi -luuid -ladvapi32
$(BUILD)/tests/test_h10_w3g_wic_scr_1440.exe: TEST_LIBS += -lwindowscodecs -lole32 -loleaut32 -luuid -ladvapi32
$(BUILD)/tests/test_h10_w2c_net_mf_1440.exe: TEST_LIBS += -lws2_32 -lwinhttp -lmf -lmfplat -lmfuuid -lole32 -luuid
$(BUILD)/tests/test_stubs_p1_w4_1440.exe: TEST_LIBS += -lws2_32 -ladvapi32 -luser32 -lsetupapi
$(BUILD)/tests/test_fuzz_f5_1440.exe: TEST_LIBS += -lws2_32
$(BUILD)/tests/test_fuzz_f10_1440.exe: TEST_LIBS += -ladvapi32
$(BUILD)/tests/test_fuzz_f13_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lgdi32
$(BUILD)/tests/test_fuzz_f16_1440.exe: TEST_LIBS += -ladvapi32
$(BUILD)/tests/test_stubs_p1_w12_1440.exe: TEST_LIBS += -luser32 -lgdi32 -lcomctl32 -lshlwapi -lole32 -loleaut32 -luuid -lurlmon -ladvapi32
$(BUILD)/tests/test_fuzz_f8_1440.exe: TEST_LIBS += -luser32 -lgdi32 -lcomctl32 -lole32 -luuid
$(BUILD)/tests/test_s149_w2_f3_1440.exe: TEST_LIBS += -luser32 -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_stubs_p2_w1_1440.exe: TEST_LIBS += -lcrypt32 -lole32 -loleaut32 -luuid -lws2_32 -lgdi32 -luser32 -ladvapi32
$(BUILD)/tests/test_h12_w3b_mf_wmv_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfuuid -lole32 -luuid
$(BUILD)/tests/test_h10_w3f_web_cb_1440.exe: TEST_LIBS += -lwebservices -lurlmon -lws2_32 -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_tl_mfclock_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfuuid -lole32 -luuid
$(BUILD)/tests/test_tl_mfclock_1440.exe: tests/thread_wakes.h tests/linux_id.h
$(BUILD)/tests/test_h12_w1b_cfg_net_1440.exe: TEST_LIBS += -lwldap32 -lcrypt32 -lnetapi32 -lwinspool -lws2_32
$(BUILD)/tests/test_h12_w1e_msvcirt_asn_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h12_w1f_shell_prop_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lpropsys -luuid
$(BUILD)/tests/test_h13_w2a_audio_1440.exe: TEST_LIBS += -lole32 -ldsound -lruntimeobject -luuid
$(BUILD)/tests/test_h13_w5c_wic_gdi_1440.exe: TEST_LIBS += -lwindowscodecs -lole32 -luuid -lgdi32
$(BUILD)/tests/test_s122_gdip_wic_1440.exe: TEST_LIBS += -lwindowscodecs -lole32 -luuid
$(BUILD)/tests/test_h13_w9b2_url_sh_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lurlmon -lpropsys -luuid
$(BUILD)/tests/test_h13_w10b3_mshtml_1440.exe: TEST_LIBS += -lurlmon -lole32 -loleaut32 -lws2_32 -luuid
$(BUILD)/tests/test_h18_xmlrtf_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_p137_stk64k_1440.exe: TEST_LIBS += -lncrypt -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h15l_dom_1440.exe: TEST_LIBS += -lurlmon -lole32 -loleaut32 -lws2_32 -luuid -ladvapi32
$(BUILD)/tests/test_sib_com_ole_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h20_s4_com_p0_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lshlwapi
$(BUILD)/tests/test_s125_w3b_s4a_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lrpcrt4 -luuid
$(BUILD)/tests/test_h21_s4_p2_locale_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h21_s4_p2_locale_1440.exe: | $(BUILD)/tests/force_comma_locale.so
$(BUILD)/tests/test_s126_w3_post158_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_sib_str_cpp_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -ldsound
$(BUILD)/tests/test_s131_h21_misc_w1_1440.exe: TEST_LIBS += -lmsi
$(BUILD)/tests/test_newworld_http_1440.exe: TEST_LIBS += -lwininet -lwinhttp -lws2_32
$(BUILD)/tests/test_p4story_wininet_seek_1440.exe: TEST_LIBS += -lwininet -lws2_32
$(BUILD)/tests/test_sib_wininet_w2_1440.exe: TEST_LIBS += -lwininet -lws2_32 -luser32
$(BUILD)/tests/test_bbit_mft_sibs_1440.exe: TEST_LIBS += -lole32 -luuid -lmfuuid -lgdi32 -luser32 -lws2_32
$(BUILD)/tests/test_h14_oomgfx_1440.exe: TEST_LIBS += -ld2d1 -lwindowscodecs -ldxguid -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h14k_uspgdip_1440.exe: TEST_LIBS += -lgdi32 -lole32 -luuid
$(BUILD)/tests/test_h14g_mfext_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lmf -lmfplat -lmfuuid
$(BUILD)/tests/test_h33_p1_dom_inet_dsh_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lws2_32 -ldsound
$(BUILD)/tests/test_h34_p0_dshow_mf_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h14f_http_1440.exe: TEST_LIBS += -lwininet -lwinhttp -lws2_32 -lbcrypt -lcrypt32
$(BUILD)/tests/test_h14g_dshow_1440.exe: TEST_LIBS += -lstrmiids -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/test_h14_p6b_d2d_1440.exe: TEST_LIBS += -ld2d1 -ldwrite -lwindowscodecs -ldxguid -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_sib_h15_p5a_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -ld2d1 -ldxguid -lruntimeobject
$(BUILD)/tests/test_t3_d2dp_1440.exe: TEST_LIBS += -ld2d1 -lstrmiids -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h15c_mf_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfreadwrite -lmfuuid -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h16c_med_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfreadwrite -lmfuuid -lstrmiids -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h16op_gpu_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfuuid -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h16_sib_mf_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfreadwrite -lmfuuid -lstrmiids -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h17_medaud_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfreadwrite -lmfuuid -ldsound -lstrmiids -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h15k_gpwic_1440.exe: TEST_LIBS += -lwindowscodecs -lgdi32 -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_t3_mfds_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfuuid -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h15_defp4_1440.exe: TEST_LIBS += -Wl,--kill-at -lole32 -loleaut32 -ladvapi32 -lsetupapi -lmsi -luuid
$(BUILD)/tests/test_stubs_p0_w3_1440.exe: TEST_LIBS += -Wl,--kill-at -lole32 -loleaut32 -ladvapi32 -lws2_32 -lgdi32 -luuid
$(BUILD)/tests/test_h15_cln_b_1440.exe: TEST_LIBS += -lwindowscodecs -lgdi32 -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h15_cln_c_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfuuid -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h16_marshal_1440.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/test_h16g_com2_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/test_h16_sib_nx_1440.exe: TEST_LIBS += -lddraw -lgdi32 -lmf -lmfplat -lmfuuid -lole32 -loleaut32 -luuid -lversion
$(BUILD)/tests/test_h16c_med2_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfuuid -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h16_sib_core_1440.exe: TEST_LIBS += -lhttpapi -lktmw32 -lsetupapi -ladvapi32 -lole32 -luuid
$(BUILD)/tests/test_h16_abi_str_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/test_h16i_shl_1440.exe: TEST_LIBS += -lmsi
$(BUILD)/tests/test_h16k_wic_1440.exe: TEST_LIBS += -lwindowscodecs -lwinspool -lusp10 -lgdi32 -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h16m_ado_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h16m_dmus_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h16l_xml_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lws2_32
$(BUILD)/tests/test_h41_p1_rtl_xml_mshe_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h16l_dom_1440.exe: TEST_LIBS += -lurlmon -lole32 -loleaut32 -lws2_32 -luuid
$(BUILD)/tests/test_h16_sib_shl_1440.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/test_h16_mf2_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfuuid -lstrmiids -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h17_game1_1440.exe: TEST_LIBS += -lsetupapi
$(BUILD)/tests/test_h16_hdrs_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_p128_postio_1440.exe: TEST_LIBS += -lcomdlg32 -lcomctl32 -lwinspool -lgdi32 -luser32 -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h17_ibtail_1440.exe: TEST_LIBS += -lstrmiids -lwindowscodecs -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_p128_rodsat_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lgdi32 -luser32 -luuid
$(BUILD)/tests/test_p128_drmmsi_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lmsi -luuid
$(BUILD)/tests/test_alim_xwxml_1440.exe: TEST_LIBS += -lgdi32 -lole32 -loleaut32 -luuid -lws2_32 -lwebservices
$(BUILD)/tests/test_h17_mapiui_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h17_sehtail_1440.exe: TEST_LIBS += -Wl,--add-stdcall-alias
$(BUILD)/tests/test_h18_shlweb_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lshell32 -luuid
$(BUILD)/tests/test_sib_elided_malloc_p1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lws2_32 -ldxguid
$(BUILD)/tests/test_sib_fifo_h19p2_1440.exe: TEST_LIBS += -ldsound -lole32 -loleaut32 -luuid -ladvapi32 -lcrypt32 -lwintrust
$(BUILD)/tests/test_sib_unwind_b_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lws2_32 -ladvapi32 -lpsapi
$(BUILD)/tests/test_s127_s129_w2_1440.exe: TEST_LIBS += -lshell32 -lgdi32 -luser32 -lole32 -loleaut32 -luuid -lpsapi
$(BUILD)/tests/test_h21_s4_p0_com_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lurlmon -luuid
$(BUILD)/tests/test_h22_s4_1440.exe: tests/test_h22_s4_1440.c | $(BUILD)/tests
	printf 'STRINGTABLE { 101 "h22s4 ok" }\n' | $(WINDRES) -o $(BUILD)/tests/test_h22_s4_1440_rc.o
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/test_h22_s4_1440_rc.o $(TEST_LIBS) -lurlmon -lpropsys
$(BUILD)/tests/test_h23_s4_p0_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lshell32 -luuid -ladvapi32 -Wl,--add-stdcall-alias
$(BUILD)/tests/test_h23_sys_c2_1440.exe: TEST_LIBS += -lole32 -luuid -lmfplat -lmfreadwrite -lmfuuid -lwldap32 -lcrypt32 -luser32
$(BUILD)/tests/test_stubs_p0_w1_1440.exe: TEST_LIBS += -lole32 -luuid -lmfplat -lmf -lmfuuid -lwinhttp -lcrypt32 -ladvapi32
$(BUILD)/tests/test_stubs_p1_w5_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lstrmiids -lws2_32 -lwinmm -lmfplat -lmf -lmfuuid -ldbghelp
$(BUILD)/tests/test_stubs_p2_w6_1440.exe: TEST_LIBS += -lole32 -lshlwapi -limm32 -ldinput8 -ldxguid -lhid -lsetupapi -lruntimeobject -luuid
$(BUILD)/tests/test_stubs_p2_w7_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lgdi32 -luser32 -ladvapi32 -lshell32 -lshlwapi -lurlmon
$(BUILD)/tests/test_s147_w2_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lshell32 -lgdi32 -luser32 -ldbghelp -ladvapi32
$(BUILD)/tests/test_nh_d2_com_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32 -ladvapi32
$(BUILD)/tests/test_fuzz_f9_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lstrmiids -lws2_32 -lmfplat -lmf -lmfuuid
$(BUILD)/tests/test_fuzz_f11_f12_1440.exe: TEST_LIBS += -lbcrypt -lcrypt32 -lwintrust -ladvapi32
$(BUILD)/tests/test_fuzz_f18_1440.exe: TEST_LIBS += -luser32 -lgdi32 -lole32 -lshlwapi -luuid -lm
$(BUILD)/tests/test_fuzz_f17_1440.exe: TEST_LIBS += -lole32 -lcrypt32 -lwintrust
$(BUILD)/tests/test_fuzz_f14_f19_1440.exe: TEST_LIBS += -lws2_32 -lole32 -luuid -ladvapi32
$(BUILD)/tests/test_fuzz_r6_r9_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_fuzz_f26_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lshell32 -luuid -luser32
$(BUILD)/tests/test_fuzz_r12_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lshlwapi -lrpcrt4 -ladvapi32 -luuid
$(BUILD)/tests/test_h27_net_sec_1440.exe: TEST_LIBS += -lurlmon -lsetupapi -lwldap32 -lnetapi32
$(BUILD)/tests/test_h29_urlmon_hnet_1440.exe: TEST_LIBS += -lurlmon
$(BUILD)/tests/test_fuzz_r13_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_fuzz_f32_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_fuzz_f35_r21_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lws2_32
$(BUILD)/tests/test_fuzz_r20_1440.exe: TEST_LIBS += -lshlwapi
$(BUILD)/tests/test_h31_ole_mon_prop_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h30_sec_misc_1440.exe: TEST_LIBS += -lws2_32 -lole32 -loleaut32 -lcrypt32 -lmsi -ladvapi32 -luser32
$(BUILD)/tests/test_h31_gfx_p2_tail_1440.exe: TEST_LIBS += -ld2d1 -ldwrite -ldxguid -luuid -luser32 -lgdi32
$(BUILD)/tests/test_h33_p1_abi_http_d2d_1440.exe: TEST_LIBS += -ld2d1 -ldwrite -lole32 -ldxguid -luuid -luser32 -lgdi32 -lwindowscodecs
$(BUILD)/tests/test_h35_p1_fusion_http_1440.exe: TEST_LIBS += -ldwrite -lole32 -luuid
$(BUILD)/tests/test_h35_p0_p4com_mfs_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h43_p1_sni_rpc_cnet_1440.exe: TEST_LIBS += -ladvapi32 -lole32 -luuid
$(BUILD)/tests/test_h36_p1_av04_u03_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32 -ladvapi32 -Wl,--add-stdcall-alias
$(BUILD)/tests/test_h36_p1_d2dtgt_sc04_1440.exe: TEST_LIBS += -ld2d1 -ldwrite -lole32 -ldxguid -luuid -luser32 -lgdi32 -lwindowscodecs
$(BUILD)/tests/test_h66_p3_winrt_d2d_1440.exe: TEST_LIBS += -ld2d1 -ldwrite -lole32 -ldxguid -luuid -luser32 -lgdi32
$(BUILD)/tests/test_h47_p1_abi01_comdat_1440.exe: TEST_LIBS += -ld2d1 -ldwrite -lole32 -ldxguid -luuid -luser32 -lgdi32 -lshell32 -lcomctl32
$(BUILD)/tests/test_h32_p0_mf_wmv_1440.exe: TEST_LIBS += -lole32 -luuid -lws2_32 -luser32 -lsetupapi -lmfuuid
$(BUILD)/tests/test_h32_comdat_b1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h32_p281_unblk_1440.exe: TEST_LIBS += -lws2_32 -lole32 -loleaut32 -luser32
$(BUILD)/tests/test_h32_p285_comdat_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lmfuuid
$(BUILD)/tests/test_h32_p3_readdir_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_p0_iocp_qwave_rgn_1440.exe: TEST_LIBS += -lws2_32 -lgdi32
$(BUILD)/tests/test_h33_p1_iocp_d3d10_p2l_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h32_comdat_b5_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lshell32 -luuid
$(BUILD)/tests/test_h33_p2_dmusic_wicm_1440.exe: TEST_LIBS += -lwindowscodecs -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h33_p1_pipe_ldr_av05_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lstrmiids -lmfuuid
$(BUILD)/tests/test_h33_p1_com_unify_1440.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/test_p3_sm_logcap_env_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lws2_32
$(BUILD)/tests/test_p0_poke_zero_prim_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lpropsys -lwbemuuid
$(BUILD)/tests/test_h34_p1_d2d_iocp_g_1440.exe: TEST_LIBS += -ld2d1 -lole32 -luuid -luser32
$(BUILD)/tests/test_h37_p1_dshow_dmus_1440.exe: TEST_LIBS += -lole32 -luuid -lstrmiids -luser32
$(BUILD)/tests/test_h35_p2_abi08_2_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h38_p1_p2ws_ddraw_1440.exe: $(BUILD)/tests/ddwrap/ddraw.dll
$(BUILD)/tests/test_h42_p0_orpc_alpc_1440.exe: TEST_LIBS += -lole32 -luuid
$(BUILD)/tests/test_h38_p1_p2ws_ddraw_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lavrt
$(BUILD)/tests/test_h40_p1_sec_http_dsh_1440.exe: TEST_LIBS += -lstrmiids
$(BUILD)/tests/test_h42_p0_propsys_wmi_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lpropsys -lwbemuuid
$(BUILD)/tests/test_h44_p1_scw_sock_sec_1440.exe: TEST_LIBS += -lws2_32 -ladvapi32
$(BUILD)/tests/test_h44_p1_adv_script_ps_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -ladvapi32
$(BUILD)/tests/test_h45_p1_file_kuser_ev_1440.exe: TEST_LIBS += -ladvapi32
$(BUILD)/tests/test_h36_p2_mf_shell_io_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32 -lgdi32 -lmf -lmfplat -lmfreadwrite -lmfuuid
$(BUILD)/tests/test_h45_p1_pipe_reg_mfw_1440.exe: TEST_LIBS += -ladvapi32 -lole32 -luuid -lmf -lmfplat -lmfreadwrite -lmfuuid
$(BUILD)/tests/test_h45_p1_siw07_dmus_vm_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lmf -lmfplat -lmfuuid
$(BUILD)/tests/test_h45_p1_mfsess_dwf_ggu_1440.exe: TEST_LIBS += -lole32 -luuid -luser32 -lgdi32 -lshell32 -lmf -lmfplat -lmfuuid
$(BUILD)/tests/test_h46_p1_dwrite_perf_1440.exe: TEST_LIBS += -ldwrite -lole32 -luuid
$(BUILD)/tests/test_ph1_abi_dwrite_1440.exe: TEST_LIBS += -ldwrite -lole32 -luuid -luser32 -lgdi32
$(BUILD)/tests/test_h65_p3_seh_msg_1440.exe: TEST_LIBS += -lmf -lmfplat -lmfuuid -lole32 -luuid
$(BUILD)/tests/test_h38_p1_gdirgn_ief_env_1440.exe: TEST_LIBS += -lgdi32 -luser32 -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h46_p1_uni01_reg_apc_1440.exe: TEST_LIBS += -ladvapi32 -lole32 -luuid -lmf -lmfplat -lmfreadwrite -lmfuuid
$(BUILD)/tests/test_h34_p1_sc01_u04_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h34_p1_cont_vk_ws2_1440.exe: TEST_LIBS += -lws2_32 -lgdi32 -luser32
$(BUILD)/tests/test_h46_p1_iocp_spn_apc_1440.exe: TEST_LIBS += -lws2_32 -ladvapi32
$(BUILD)/tests/test_h46_p1_spn01_03_sync_1440.exe: TEST_LIBS += -lgdi32 -luser32
$(BUILD)/tests/test_h47_p0_uni01_03_com_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -ladvapi32
$(BUILD)/tests/test_h46_p1_alc_i386_b_1440.exe: TEST_LIBS += -lcomdlg32
$(BUILD)/tests/test_h47_p1_prf_ws2_reg_1440.exe: TEST_LIBS += -lws2_32 -ladvapi32
$(BUILD)/tests/test_h46_p1_oom03_06_dd_1440.exe: TEST_LIBS += -lddraw -lole32 -luuid -lws2_32
$(BUILD)/tests/test_h46_p2_spn05_08_rmw_1440.exe: TEST_LIBS += -lgdi32 -luser32 -ladvapi32
$(BUILD)/tests/test_h48_p0_gcc_lra_flag_1440.exe: TEST_LIBS += -lsetupapi
$(BUILD)/tests/test_h49_p0_av1_uni1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lgdi32 -luser32
$(BUILD)/tests/test_h49_p0_com1_nextp_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/test_h50_p0_com2_uni1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32 -lws2_32
$(BUILD)/tests/test_h52_p2_tail_flock_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32 -lcomctl32
$(BUILD)/tests/test_h53_p0_av1_uni1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/test_h53_p1_perf_iocp_tp_1440.exe: TEST_LIBS += -lws2_32 -lole32 -lgdi32 -luser32 -lm
$(BUILD)/tests/test_h53_tail_mshtml_net_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid
$(BUILD)/tests/test_h54_p0_av1_abi1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32 -lcomctl32
$(BUILD)/tests/test_h54_final_close_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32
$(BUILD)/tests/test_h55_p0_dlk1_com1_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32 -lwinmm -ladvapi32
$(BUILD)/tests/test_h58_p0_dlk_1440.exe: TEST_LIBS += -lole32 -luuid -lrpcrt4 -lws2_32 -lwinhttp -ladvapi32 -lcrypt32
$(BUILD)/tests/test_h60_p0_dlk_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lws2_32 -luser32
$(BUILD)/tests/test_h66_p0_av1_1440.exe: TEST_LIBS += -lole32 -lgdi32 -luser32
$(BUILD)/tests/test_sib_ph1_lck_rem_1440.exe: TEST_LIBS += -lole32 -luser32
$(BUILD)/tests/test_h68_p0_av2_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lgdi32 -luser32
$(BUILD)/tests/test_h68_p1_perf2_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -lgdi32 -luser32 -lwinmm -ladvapi32
$(BUILD)/tests/test_h68_p2_guards_1440.exe: TEST_LIBS += -lcomctl32 -lgdi32 -luser32 -lwinmm -ladvapi32
$(BUILD)/tests/test_h68_rem_misc_1440.exe: TEST_LIBS += -lole32 -loleaut32 -lshell32 -luser32 -luuid
$(BUILD)/tests/test_sib_ph1_lck_p3_1440.exe: TEST_LIBS += -lgdi32 -luser32 -lpsapi
$(BUILD)/tests/test_h69_p0_av_vmprobe_1440.exe: TEST_LIBS += -lole32 -lwinmm -lmsacm32 -lws2_32 -lpsapi -ladvapi32
$(BUILD)/tests/test_h69_p1_dlk_1440.exe: TEST_LIBS += -lole32 -loleaut32 -luuid -luser32 -lgdi32 -ladvapi32
$(BUILD)/tests/realgame_463_dll.dll: tests/realgame_463_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -o $@ $<
$(BUILD)/tests/realgame_parity_463.exe: tests/realgame_parity_463.c $(BUILD)/tests/realgame_463_dll.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wave_1235_static.dll: tests/wave_1235_ldr_lifecycle_hooks.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -DW1235_STATIC_DLL -Wl,--out-implib,$(BUILD)/tests/libwave_1235_static.a -o $@ $<
$(BUILD)/tests/wave_1235_dyn.dll: tests/wave_1235_ldr_lifecycle_hooks.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -DW1235_DYN_DLL -o $@ $<
$(BUILD)/tests/wave_1235_ldr_lifecycle_hooks.exe: tests/wave_1235_ldr_lifecycle_hooks.c $(BUILD)/tests/wave_1235_static.dll $(BUILD)/tests/wave_1235_dyn.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/libwave_1235_static.a $(TEST_LIBS)
$(BUILD)/tests/wave_1238_static.dll: tests/wave_1238_ntdll_internal_qip.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -DW1238_STATIC_DLL -Wl,--out-implib,$(BUILD)/tests/libwave_1238_static.a -o $@ $<
$(BUILD)/tests/wave_1238_ntdll_internal_qip.exe: tests/wave_1238_ntdll_internal_qip.c $(BUILD)/tests/wave_1238_static.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/libwave_1238_static.a $(TEST_LIBS)
$(BUILD)/tests/wave_1237_helper.dll: tests/wave_1237_conf_core_reg.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -DW1237_HELPER_DLL -o $@ $<
$(BUILD)/tests/wave_1237_conf_core_reg.exe: tests/wave_1237_conf_core_reg.c $(BUILD)/tests/wave_1237_helper.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/wldap32.exe: tests/wldap32.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lwldap32 -lws2_32
$(BUILD)/tests/webservices.exe: tests/webservices.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lwebservices -lws2_32
$(BUILD)/tests/wave_921.exe: tests/wave_921.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lwebservices -lws2_32
$(BUILD)/tests/mfplat.exe: tests/mfplat.c tests/strict_stream.h | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lmfplat -lmfreadwrite -lmfuuid -lpropsys
$(BUILD)/tests/p1_4_video_mf_482.exe: tests/p1_4_video_mf_482.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -lmf -lmfplat -lmfreadwrite -lmfuuid
$(BUILD)/tests/p1_4_video_ifaces_494.exe: tests/p1_4_video_ifaces_494.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lole32 -loleaut32 -ldxva2 -lmf -lmfplat -lmfreadwrite -lmfuuid -luuid
$(BUILD)/tests/rtworkq.exe: tests/rtworkq.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lmfuuid
$(BUILD)/tests/dxva2.exe: tests/dxva2.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -ldxva2
$(BUILD)/tests/h91_hook_dll.dll: tests/test_h91_p0_dlk1_hook_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -Wl,--kill-at -o $@ $<
$(BUILD)/tests/test_h91_p0_dlk1_1440.exe: tests/test_h91_p0_dlk1_1440.c $(BUILD)/tests/h91_hook_dll.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -ldxva2
$(BUILD)/tests/mfwriter.exe: tests/mfwriter.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lmf -lmfplat -lmfreadwrite -lmfuuid -lstrmiids
$(BUILD)/tests/mfsession.exe: tests/mfsession.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lmf -lmfplat -lmfreadwrite -lmfuuid -lstrmiids -lwmcodecdspuuid
$(BUILD)/tests/wave_846.exe: tests/wave_846.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lmf -lmfplat -lmfuuid
$(BUILD)/tests/wave_852.exe: tests/wave_852.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lsecur32 -lbcrypt -lcrypt32 -lwintrust
$(BUILD)/tests/mfengine.exe: tests/mfengine.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lmfplat -lmfreadwrite -lmfuuid -lole32 -loleaut32 -lwindowscodecs -ldxguid
$(BUILD)/tests/dshow.exe: tests/dshow.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lstrmiids -lquartz -ld3d9 -ldxguid -luuid
$(BUILD)/tests/p1_4_video_dshow_483.exe: tests/p1_4_video_dshow_483.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lstrmiids -lole32 -loleaut32 -luuid
$(BUILD)/tests/dshow_conf_600.exe: tests/dshow_conf_600.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lstrmiids -lvfw32 -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_908.exe: tests/wave_908.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lstrmiids -lole32 -loleaut32 -luuid
$(BUILD)/tests/wave_1087_wine_conf_quartz.exe: tests/wave_1087_wine_conf_quartz.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lstrmiids -lole32 -loleaut32 -luuid
# DirectInput: c_dfDI* and the GUIDs come from the SDK's static libraries
$(BUILD)/tests/test_h67_p1_wsi_1440.exe: TEST_LIBS += -ldinput8 -ldxguid -luuid -lole32
$(BUILD)/tests/dinput.exe: tests/dinput.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -ldinput8 -ldinput -ldxguid
$(BUILD)/tests/keyboard.exe: tests/keyboard.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -ldinput8 -ldxguid
$(BUILD)/tests/wave_1152_anticheat_wmi_net_input.exe: tests/wave_1152_anticheat_wmi_net_input.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS) -lsetupapi -lhid -ldinput8 -ldxguid
# UAC run levels (tests/security.c): one child program with requireAdministrator / highestAvailable
# manifests, without one, and under an installer's name (UAC's installer detection)
UACFIX := $(BUILD)/tests/uacchild.exe $(BUILD)/tests/uacchild_admin.exe $(BUILD)/tests/uacchild_high.exe $(BUILD)/tests/uacchild_setup.exe
$(BUILD)/tests/security.exe: $(UACFIX)
$(BUILD)/tests/uacchild.exe: tests/uacchild.c | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< -ladvapi32
$(BUILD)/tests/uacchild_setup.exe: $(BUILD)/tests/uacchild.exe
	command cp -f $< $@
$(BUILD)/tests/uacchild_admin_rc.o: $(BUILD)/tests/uacchild_admin.exe
$(BUILD)/tests/uacchild_%.exe: tests/uacchild.c | $(BUILD)/tests
	printf '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="%s" uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>\n' \
	  $(if $(filter admin,$*),requireAdministrator,highestAvailable) > $(BUILD)/tests/uacchild_$*.manifest
	printf '1 24 "uacchild_%s.manifest"\n' $* > $(BUILD)/tests/uacchild_$*.rc
	$(WINDRES) -I $(BUILD)/tests -o $(BUILD)/tests/uacchild_$*_rc.o $(BUILD)/tests/uacchild_$*.rc
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/uacchild_$*_rc.o -ladvapi32
# out-of-process COM: widl makes the header, the type library and the proxy/stub DLL from tests/comlocal.idl
WIDLINC ?= /usr/include/wine/windows
# importlib("stdole2.tlb") in the test IDLs resolves to Titania's checked-in one (-Lwidl), not to a Wine install's;
# in a subdirectory, not beside the tests, where LoadTypeLibEx("stdole2.tlb") would find it before system32's (typelib test)
$(BUILD)/tests/widl/stdole2.tlb: src/typelib/stdole2_$(if $(filter i386,$(ARCH)),win32,win64).tlb | $(BUILD)/tests
	mkdir -p $(@D)
	rm -f $(BUILD)/tests/stdole2.tlb   # the copy d800a457 put beside the tests
	cp $< $@
CLT := $(BUILD)/tests/comlocal
$(CLT)_imp.h $(CLT)_imp.tlb &: tests/comlocal_imp.idl | $(BUILD)/tests
	cd $(BUILD)/tests && $(WIDL) -I$(WIDLINC) $(if $(filter i386,$(ARCH)),-m32 --win32,-m64 --win64) -h -H comlocal_imp.h -t -T comlocal_imp.tlb $(CURDIR)/$<
$(CLT).h $(CLT)_p.c $(CLT)_i.c $(CLT).tlb &: tests/comlocal.idl tests/comlocal_imp.idl $(CLT)_imp.tlb $(BUILD)/tests/widl/stdole2.tlb | $(BUILD)/tests
	cd $(BUILD)/tests && $(WIDL) -I$(WIDLINC) -I$(CURDIR)/tests -L. -Lwidl $(if $(filter i386,$(ARCH)),-m32 --win32,-m64 --win64) -h -H comlocal.h -p -P comlocal_p.c -u -U comlocal_i.c -t -T comlocal.tlb $(CURDIR)/$<
$(BUILD)/tests/comlocal_ps.dll: $(CLT)_p.c tests/comlocal_dlldata.c $(CLT)_i.c
	printf 'EXPORTS\nDllGetClassObject\nDllCanUnloadNow\n' > $(CLT)_ps.def
	$(MINGW) -O2 -shared -static -Wl,--kill-at -I$(BUILD)/tests -DPROXY_DELEGATION -DPROXY_CLSID_IS='{0x7a3c1e24,0x5b2d,0x4c8e,{0x9f,0x61,0x0d,0x2b,0x3a,0x4c,0x5e,0x01}}' \
	  -o $@ $(CLT)_p.c tests/comlocal_dlldata.c $(CLT)_i.c $(CLT)_ps.def -lrpcrt4 -loleaut32 -lole32 -luuid
$(BUILD)/tests/comlocal_server.exe: tests/comlocal_server.c $(CLT).h $(CLT)_i.c $(CLT).tlb
	printf '1 TYPELIB "comlocal.tlb"\n' > $(CLT)_server.rc
	$(WINDRES) -I $(BUILD)/tests -o $(CLT)_server_rc.o $(CLT)_server.rc
	$(MINGW) -O2 -static -I$(BUILD)/tests -o $@ $< $(CLT)_i.c $(CLT)_server_rc.o $(TEST_LIBS)
$(BUILD)/tests/comlocal.exe: tests/comlocal.c $(CLT).h $(CLT)_i.c $(BUILD)/tests/comlocal_server.exe $(BUILD)/tests/comlocal_ps.dll
	$(MINGW) -O2 -static -I$(BUILD)/tests -o $@ $< $(CLT)_i.c $(TEST_LIBS)
# type libraries: tests/typelib.idl as a .tlb next to the test and as its TYPELIB resources 1 and 2
TLT := $(BUILD)/tests/typelib_test
$(TLT).h $(TLT).tlb &: tests/typelib.idl $(BUILD)/tests/widl/stdole2.tlb | $(BUILD)/tests
	cd $(BUILD)/tests && $(WIDL) -I$(WIDLINC) -Lwidl $(if $(filter i386,$(ARCH)),-m32 --win32,-m64 --win64) -h -H typelib_test.h -u -U typelib_test_i.c -t -T typelib_test.tlb $(CURDIR)/$<
$(BUILD)/tests/typelib.exe: tests/typelib.c $(TLT).h $(TLT).tlb
	printf '1 TYPELIB "typelib_test.tlb"\n2 TYPELIB "typelib_test.tlb"\n' > $(TLT).rc
	$(WINDRES) -I $(BUILD)/tests -o $(TLT)_rc.o $(TLT).rc
	$(MINGW) -O2 -static -I$(BUILD)/tests -o $@ $< $(TLT)_i.c $(TLT)_rc.o $(TEST_LIBS)
# the NDR engine and plain RPC: widl -Oif client and server stubs (server routines prefixed s_) and a stubless proxy/stub DLL
RNT := $(BUILD)/tests/rpcndr_test
$(RNT).h $(RNT)_c.c $(RNT)_s.c $(RNT)_p.c $(RNT)_i.c &: tests/rpcndr_test.idl | $(BUILD)/tests
	cd $(BUILD)/tests && $(WIDL) -I$(WIDLINC) $(if $(filter i386,$(ARCH)),-m32 --win32,-m64 --win64) -Oif --prefix-server=s_ -h -H rpcndr_test.h -c -C rpcndr_test_c.c -s -S rpcndr_test_s.c -p -P rpcndr_test_p.c -u -U rpcndr_test_i.c $(CURDIR)/$<
$(BUILD)/tests/rpcndr_ps.dll: $(RNT)_p.c tests/rpcndr_dlldata.c $(RNT)_i.c
	printf 'EXPORTS\nDllGetClassObject\nDllCanUnloadNow\n' > $(RNT)_ps.def
	$(MINGW) -O2 -shared -static -Wl,--kill-at -I$(BUILD)/tests -DPROXY_DELEGATION -DPROXY_CLSID_IS='{0x5d2f6a44,0x8b1c,0x4e7a,{0x9c,0x3d,0x2e,0x1f,0x0a,0x9b,0x8c,0x71}}' \
	  -o $@ $(RNT)_p.c tests/rpcndr_dlldata.c $(RNT)_i.c $(RNT)_ps.def -lrpcrt4 -loleaut32 -lole32 -luuid
$(BUILD)/tests/rpcndr.exe: tests/rpcndr.c $(RNT).h $(RNT)_c.c $(RNT)_s.c $(RNT)_i.c $(BUILD)/tests/rpcndr_ps.dll
	$(MINGW) -O2 -static -I$(BUILD)/tests -o $@ $< $(RNT)_c.c $(RNT)_s.c $(RNT)_i.c $(TEST_LIBS) -lrpcrt4 -loleaut32
# an in-process COM server registered at run time
$(BUILD)/tests/comrt.exe: tests/comrt.c $(BUILD)/tests/comserver.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_h35_p1_comrt_dbg_eat_1440.exe: tests/test_h35_p1_comrt_dbg_eat_1440.c $(BUILD)/tests/comserver.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_com_marshal_1440.exe: tests/test_com_marshal_1440.c $(BUILD)/tests/comserver.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -Wl,--kill-at -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/test_h14_p6c_db_1440.exe: tests/test_h14_p6c_db_1440.c | $(BUILD)/tests
	$(MINGW) -O2 -static -Wl,--kill-at -Wl,--dynamicbase -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/comserver.dll: tests/comserver_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -Wl,--kill-at -o $@ $< -lole32 -luuid
# Proton's Steam client bridge: stand-ins for Valve's steamclient(64).dll and Proton's lsteamclient.dll
SC_NAME := $(if $(filter i386,$(ARCH)),steamclient,steamclient64)
$(BUILD)/tests/steamclient.exe: tests/steamclient.c $(BUILD)/tests/$(SC_NAME).dll $(BUILD)/tests/lsteamclient.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/steambridge.exe: tests/steambridge.c $(BUILD)/tests/$(SC_NAME).dll $(BUILD)/tests/lsteamclient.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/$(SC_NAME).dll: tests/steamclient_dll.c | $(BUILD)/tests
	printf 'LIBRARY tier0_s64.dll\nEXPORTS\nPlat_DebugString\n' > $(BUILD)/tests/tier0_s64.def
	$(DLLTOOL) -d $(BUILD)/tests/tier0_s64.def -l $(BUILD)/tests/libtier0_s64.a
	printf 'LIBRARY ttnosuch.dll\nEXPORTS\nTtNoSuchImport\n' > $(BUILD)/tests/ttnosuch.def
	$(DLLTOOL) -d $(BUILD)/tests/ttnosuch.def -l $(BUILD)/tests/libttnosuch.a
	$(MINGW) -O2 -shared -static -o $@ $< $(if $(filter i386,$(ARCH)),,$(BUILD)/tests/libtier0_s64.a $(BUILD)/tests/libttnosuch.a)
$(BUILD)/tests/lsteamclient.dll: tests/lsteamclient_dll.c | $(BUILD)/tests
	$(MINGW) -O2 -shared -static -o $@ $<
$(BUILD)/tests/dialog.exe: tests/dialog.c tests/dialog.rc | $(BUILD)/tests
	$(WINDRES) -o $(BUILD)/tests/dialog_rc.o tests/dialog.rc
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/dialog_rc.o $(TEST_LIBS)
# the DPI test with an application manifest (RT_MANIFEST 1) declaring the awareness
$(BUILD)/tests/dpi_pm.exe $(BUILD)/tests/dpi_sys.exe: $(BUILD)/tests/dpi_%.exe: tests/dpi.c tests/dpi_%.manifest | $(BUILD)/tests
	printf '1 24 "tests/dpi_$*.manifest"\n' > $(BUILD)/tests/dpi_$*.rc
	$(WINDRES) -o $(BUILD)/tests/dpi_$*_rc.o $(BUILD)/tests/dpi_$*.rc
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/dpi_$*_rc.o $(TEST_LIBS)
$(BUILD)/tests/user32ext.exe: tests/user32ext.c tests/user32ext.rc tests/abi32.h | $(BUILD)/tests
	$(WINDRES) -o $(BUILD)/tests/user32ext_rc.o tests/user32ext.rc
	$(MINGW) -O2 -static -o $@ $< $(BUILD)/tests/user32ext_rc.o $(TEST_LIBS)
$(BUILD)/tests/d3dbench.exe: tests/d3dbench.c tests/d3dbench_d3d8.c tests/d3dbench_d3d9.c tests/d3dbench.h tests/d3dbench_shaders.h | $(BUILD)/tests
	$(MINGW) -O2 -static -Itests -o $@ tests/d3dbench.c tests/d3dbench_d3d8.c tests/d3dbench_d3d9.c -ldxguid -luuid
$(BUILD)/tests/process.exe: tests/process.c $(BUILD)/tests/unload_dll.dll $(BUILD)/tests/hbroker_intruder $(BUILD)/tests/hbroker_stall.so $(BUILD)/tests/stubpage_dll.dll | $(BUILD)/tests
	$(MINGW) -O2 -static -municode -o $@ $< $(TEST_LIBS)
$(BUILD)/tests/dcomp.exe: tests/dcomp.cpp tests/test_hooks.h tests/parts.h | $(BUILD)/tests
	$(MINGWXX) -O2 -static -o $@ $< -ldcomp -ld3d11 -ldxgi -luser32 -luuid
$(BUILD)/tests/test_dcomp_alpha_1440.exe: tests/test_dcomp_alpha_1440.cpp | $(BUILD)/tests
	$(MINGWXX) -O2 -static -o $@ $< -ldcomp -ld3d11 -ldxgi -lopengl32 -lgdi32 -luser32 -luuid
$(BUILD)/tests/test_present_unseen_1440.exe: tests/test_present_unseen_1440.cpp | $(BUILD)/tests $(BUILD)/tests/no_fifo.so
	$(MINGWXX) -O2 -static -o $@ $< -ld3d11 -ld3d12 -ldxgi -lgdi32 -luser32 -luuid
$(BUILD)/tests/test_vk_present_1440.exe: tests/test_vk_present_1440.cpp | $(BUILD)/tests $(BUILD)/tests/no_fifo.so
	$(MINGWXX) -O2 -static -Ithird_party/vulkan -o $@ $< -lgdi32 -luser32 -luuid
$(BUILD)/tests/cxx.exe $(BUILD)/tests/test_split_unwind_1440.exe: $(BUILD)/tests/%.exe: tests/%.cpp | $(BUILD)/tests
	$(MINGWXX) -O2 -static -o $@ $<
$(BUILD)/tests/test_faults_1440.exe: tests/test_faults_1440.cpp | $(BUILD)/tests
	$(MINGWXX) -O2 -static -o $@ $< -lgdi32 -lole32 -luuid
# 32-bit SEH: fs:[0] frames and hardware faults (i386 only)
$(BUILD)/tests/seh32.exe: tests/seh32.c tests/test_hooks.h | $(BUILD)/tests
	$(MINGW) -O1 -static -o $@ $<
$(BUILD)/tests/seh.exe: tests/seh.c tests/test_hooks.h | $(BUILD)/tests
	@if command -v $(CLANG) >/dev/null; then \
	  $(CLANG) --target=$(CLANG_TARGET) --sysroot=/usr/$(CLANG_TARGET) -fms-extensions -O1 -c -o $(BUILD)/tests/seh.o $< && \
	  $(MINGW) -o $@ $(BUILD)/tests/seh.o; else echo "clang not found: skipping seh.exe"; fi
$(BUILD)/tests:
	mkdir -p $@
# check-cc: the i386 calling-convention audit (tools/ccaudit.py: bytes each export pops vs Wine's i386 DLLs), run by
# the i386 checks after their tests (check32-affected: only for a full selection; a mismatch fails the check, not the run); skipped on x86_64 and without Wine's i386 DLLs (WINE_I386: a Wine or Proton
# lib/wine/i386-windows directory with symbols: distributions strip theirs, which the audit cannot read)
WINE_I386 ?= $(firstword $(wildcard /usr/lib/wine/i386-windows /usr/lib32/wine/i386-windows /usr/local/lib/wine/i386-windows /opt/wine*/lib/wine/i386-windows))
check-cc:
	@if [ "$(ARCH)" != i386 ] || [ ! -f $(BUILD)/titania ]; then exit 0; fi; \
	if [ -z "$(WINE_I386)" ] || [ ! -f "$(WINE_I386)/kernel32.dll" ]; then echo "check-cc: no Wine i386 DLLs (WINE_I386), skipped"; exit 0; fi; \
	python3 -I tools/ccaudit.py $(BUILD)/titania "$(WINE_I386)" >$(BUILD)/ccaudit.log 2>&1; r=$$?; \
	if [ $$r = 3 ]; then echo "check-cc: $(WINE_I386) has no symbols (stripped), skipped; set WINE_I386 to a Wine build"; exit 0; fi; \
	[ $$r = 0 ] || { grep '^MISMATCH' $(BUILD)/ccaudit.log || tail -5 $(BUILD)/ccaudit.log; echo "check-cc: failed, see $(BUILD)/ccaudit.log"; exit 1; }
.PHONY: check-cc
# audit-guardrails: mechanical regression checks (tools/audit_guardrails.py); passes --obj $(BUILD) on non-sanitizer x86_64 builds
# ... and that src/stub_returns.inc matches what the two built runtimes leave as stubs (needs build/, build32/, a Wine tree)
WINE_SRC ?= $(HOME)/Projects/titania-deps/wine-upstream/src
audit-guardrails:
	$(if $(filter-out none,$(LTO_EFF)),@echo "audit-guardrails: LTO=$(LTO_EFF) enabled (slim LTO objects have no .text disassembly), passing --no-obj")
	python3 -I tools/audit_guardrails.py $(if $(and $(filter x86_64,$(ARCH)),$(if $(SAN),,1),$(filter none,$(LTO_EFF)),$(wildcard $(BUILD)/sync.o)),--obj $(BUILD),--no-obj)
	@if [ -x build/titania ] && [ -x build32/titania ] && [ -d $(WINE_SRC)/dlls ]; then \
		python3 -I gen/gen_stub_returns.py --check $(WINE_SRC) src/stub_returns.inc build/titania build32/titania; \
	else echo "SKIPPED: stub table check (src/stub_returns.inc): needs build/titania, build32/titania and WINE_SRC=$(WINE_SRC)"; fi
.PHONY: audit-guardrails
# a filter given on the command line keeps its `$` (make would expand it and select nothing)
ifeq ($(origin TITANIA_TEST_ONLY),command line)
override TITANIA_TEST_ONLY := $(value TITANIA_TEST_ONLY)
export TITANIA_TEST_ONLY
endif
check: runtime test-bins check-tlb
	@r=0; TITANIA_TEST_BUILD=$(BUILD) TITANIA_TEST_JOBS=$(TEST_JOBS) $(if $(TT_QUIET),TITANIA_TEST_QUIET=1 )./tests/run_tests.sh || r=1; \
	$(MAKE) --no-print-directory check-cc || r=1; exit $$r
check32:
	$(MAKE) ARCH=i386 TEST_JOBS=$(TEST_JOBS) check
# make check-affected [BASE=origin/main]: only the run() tests the changes since BASE (commits, uncommitted and
# untracked files) can reach: tests/affected.py, tests/affected.map; AFFECTED_EXPLAIN=1 lists file -> tests.
# Quiet unless QUIET=0; nothing at all (no build) for a change no test sees, such as docs.
BASE ?= origin/main
CA_QUIET := $(if $(filter command line,$(origin QUIET)),$(filter-out 0,$(QUIET)),1)
check-affected: check-tlb
	@sel=$$(python3 -I tests/affected.py --base '$(BASE)') || exit 1; [ "$$sel" = NONE ] && exit 0; \
	$(MAKE) --no-print-directory $(if $(CA_QUIET),QUIET=1) runtime test-bins || exit 1; [ "$$sel" = FULL ] && sel=; \
	r=0; TITANIA_TEST_BUILD=$(BUILD) TITANIA_TEST_JOBS=$(TEST_JOBS) TITANIA_TEST_ONLY="$$sel" TITANIA_TEST_MAYBE_NONE=1 $(if $(CA_QUIET),TITANIA_TEST_QUIET=1 )./tests/run_tests.sh || r=1; \
	[ -n "$$sel" ] || $(MAKE) --no-print-directory check-cc || r=1; exit $$r
check32-affected:
	$(MAKE) ARCH=i386 TEST_JOBS=$(TEST_JOBS) check-affected

# ---- conformance tests: Wine's and Titania's own (tests/conformance/, docs/CONFORMANCE.md) ----
# make conformance-bins [DLL="ntdll user32"]; make conformance DLL=ntdll [UNIT=rtl] [REPEAT=4] [ARCH=i386] [-jN];
# DLL=all is everything, DLL=changed what the changed source files can affect
CONFORMANCE := python3 -I gen/conformance/conformance.py
CONFORMANCE_JOBS ?= $(or $(if $(_TT_J),$(or $(patsubst -j%,%,$(_TT_J)),$(JOBS))),4)
CONFORMANCE_MAKE = $(MAKE) --no-print-directory -k -f $(BUILD)/conformance/rules.mk WIDL=$(WIDL)
# the runtime is not built here: TITANIA=path/to/titania (default: this build directory's) is what is tested
CONFORMANCE_TITANIA = $(if $(TITANIA),--titania $(TITANIA))
conformance-bins:
	@mkdir -p $(BUILD)/conformance
	@python3 -I gen/conformance/mk.py $(ARCH) $(BUILD)/conformance $(DLL)
	@+$(CONFORMANCE_MAKE) all > $(BUILD)/conformance/make.log 2>&1 || (echo "log: $(BUILD)/conformance/make.log"; $(CONFORMANCE_MAKE) -s check; exit 1)
conformance:
ifeq ($(DLL),)
	@echo 'make conformance DLL="ntdll user32" [UNIT=rtl] [ARCH=i386]; DLL=changed: what your change can affect; DLL=all: the whole suite (an hour)'
	@exit 2
else ifeq ($(DLL),changed)
	@sel=$$($(CONFORMANCE) select --base '$(BASE)') || exit 1; \
	if [ -z "$$sel" ]; then echo "conformance: no test to run"; exit 0; fi; \
	bins=$$(for s in $$sel; do echo "$${s%%:*}"; done | sort -u); \
	$(MAKE) --no-print-directory conformance-bins DLL="$$(echo $$bins)" && \
	$(if $(findstring n,$(firstword -$(MAKEFLAGS))),echo ,)$(CONFORMANCE) run $(ARCH) $(BUILD) $(CONFORMANCE_TITANIA) -j $(CONFORMANCE_JOBS) $(if $(UNIT),--unit $(UNIT)) $(if $(REPEAT),--repeat $(REPEAT)) $$sel
else
	@+$(MAKE) --no-print-directory conformance-bins DLL="$(sort $(foreach s,$(DLL),$(firstword $(subst :, ,$(s)))))"
	@$(CONFORMANCE) run $(ARCH) $(BUILD) $(CONFORMANCE_TITANIA) -j $(CONFORMANCE_JOBS) $(if $(UNIT),--unit $(UNIT)) $(if $(REPEAT),--repeat $(REPEAT)) $(DLL)
endif
conformance-update:
	@$(CONFORMANCE) update $(ARCH) $(BUILD) $(DLL)
conformance-doc:
	@$(CONFORMANCE) table
# which exports the tests call (docs/conformance/<dll>.txt): runs the tests of DLL (or all) with a call counter
conformance-coverage:
	@+$(MAKE) --no-print-directory conformance-bins DLL="$(DLL)"
	@python3 -I gen/conformance/coverage.py run $(ARCH) $(BUILD) $(CONFORMANCE_TITANIA) -j $(CONFORMANCE_JOBS) $(or $(DLL),all)
	@python3 -I gen/conformance/coverage.py report $(ARCH) $(BUILD) $(CONFORMANCE_TITANIA) $(filter-out all,$(DLL))
.PHONY: conformance-bins conformance conformance-update conformance-doc conformance-coverage

# ---- install (packaging/install.sh: manifest-based, `make uninstall` removes exactly what it lists) ----
PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
LIBDIR  ?= $(PREFIX)/lib
DATADIR ?= $(PREFIX)/share
INSTALL_ENV = DESTDIR="$(DESTDIR)" PREFIX="$(PREFIX)" BINDIR="$(BINDIR)" LIBDIR="$(LIBDIR)" DATADIR="$(DATADIR)" \
              BUILD=build BUILD32=build32 DEPS="$(DEPS)"
# everything Titania ships, pinned in packaging/deps.sh -> deps/
deps:
	JOBS="$(or $(patsubst -j%,%,$(_TT_J)),$(JOBS))" sh packaging/deps.sh $(DEPS)
# installs build32/titania too when it exists (make all32 first), and deps/ when it exists (make deps)
install: runtime
	$(INSTALL_ENV) sh packaging/install.sh install
uninstall:
	$(INSTALL_ENV) sh packaging/install.sh uninstall
# Steam compatibility tool (packaging/steam/build.sh, docs/STEAM.md): build/steam/Titania-<version>/ from
# build/, build32/ and deps/. Builds the 64-bit runtime itself; build32/ (make all32) and deps/ (make deps)
# are packaged when they exist (make all builds both). steam-tool-install re-assembles the package first;
# STEAM_TOOLS_DIR defaults to ~/.local/share/Steam/compatibilitytools.d
STEAM_ENV = BUILD=build BUILD32=build32 DEPS="$(DEPS)"
steam-tool: runtime
	$(STEAM_ENV) sh packaging/steam/build.sh build
steam-tool-install: steam-tool
	$(STEAM_ENV) sh packaging/steam/build.sh install $(if $(STEAM_TOOLS_DIR),"$(STEAM_TOOLS_DIR)")
steam-tool-uninstall:
	$(STEAM_ENV) sh packaging/steam/build.sh uninstall $(if $(STEAM_TOOLS_DIR),"$(STEAM_TOOLS_DIR)")

# Distro packages (packaging/build-pkg.sh): builds directly from the local tree; pass PKG_FLAGS="--out DIR --clean-build --clean-deps" etc.
arch fedora debian:
	sh packaging/build-pkg.sh $@ $(PKG_FLAGS)

# Direct2D's shaders: SM4 DXBC checked in as src/d2d1_shaders.h and src/d2d1_effect_shaders.h (vkd3d-compiler; run after
# editing an .hlsl)
# d2d1_header: the header, the .hlsl, the shaders' names
define d2d1_header
	python3 -I -c 'import sys; o=["/* generated by make d2d1-shaders from $(2) (vkd3d-compiler, SM4.0) */"]; \
	[o.extend(["static const unsigned char d2d1_%s[%d] = {" % (n, len(b))] + ["    " + "".join("0x%02x," % c for c in b[i:i+16]) for i in range(0, len(b), 16)] + ["};"]) for n, b in ((n, open(p, "rb").read()) for n, p in zip("$(3)".split(), sys.argv[1:]))]; \
	open("$(1)", "w").write("\n".join(o) + "\n")' $(patsubst %,$(BUILD)/d2d1_%.dxbc,$(3))
endef
d2d1-shaders: src/d2d1_shaders.hlsl src/d2d1_effects.hlsl
	vkd3d-compiler -x hlsl -p vs_4_0 -e vs -b dxbc-tpf -o $(BUILD)/d2d1_vs.dxbc $<
	vkd3d-compiler -x hlsl -p ps_4_0 -e ps -b dxbc-tpf -o $(BUILD)/d2d1_ps.dxbc $<
	vkd3d-compiler -x hlsl -p ps_4_0 -e ps_op -b dxbc-tpf -o $(BUILD)/d2d1_ps_op.dxbc $<
	$(call d2d1_header,src/d2d1_shaders.h,src/d2d1_shaders.hlsl,vs ps ps_op)
	vkd3d-compiler -x hlsl -p ps_4_0 -e ps_fx -b dxbc-tpf -o $(BUILD)/d2d1_ps_fx.dxbc src/d2d1_effects.hlsl
	vkd3d-compiler -x hlsl -p ps_4_0 -e ps_kernel -b dxbc-tpf -o $(BUILD)/d2d1_ps_kernel.dxbc src/d2d1_effects.hlsl
	$(call d2d1_header,src/d2d1_effect_shaders.h,src/d2d1_effects.hlsl,ps_fx ps_kernel)

# the gamma ramp's shaders: SPIR-V checked in as src/gamma_shaders.h (glslc; run after editing src/gamma.vert or src/gamma.frag)
gamma-shaders: src/gamma.vert src/gamma.frag
	{ echo '/* generated by make gamma-shaders from src/gamma.vert and src/gamma.frag */'; \
	for s in vert frag; do echo "static const uint32_t gamma_$$s[] ="; glslc --target-env=vulkan1.0 -O -mfmt=c -o - src/gamma.$$s; echo ';'; done; } > src/gamma_shaders.h

# compile_commands.json for clangd (go to definition, references): the real flags of this ARCH; the
# generated headers it needs are built first
compile-commands: $(PROTO_H) $(BUILD)/codepage_tables.inc $(BUILD)/skeleton.inc $(BUILD)/timezones.inc $(BUILD)/vk_thunks.inc $(BUILD)/gl_thunks.inc
	python3 -I gen/compile_commands.py compile_commands.json $(BUILD) '$(CXX)' '$(CXXFLAGS)' $(SRCS)

clean:
	rm -rf $(BUILD)
.PHONY: FORCE all runtime ubsan asan tsan all32 clean compile-commands d2d1-shaders check check32 check-affected check32-affected test-bins install uninstall deps steam-tool steam-tool-install steam-tool-uninstall arch fedora debian
include tests/fuzz/fuzz.mk
