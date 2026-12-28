# libFuzzer harnesses for the parsers of untrusted files (included by the Makefile; docs/arch/sanitizers.md)
#   make fuzz            builds every harness into build-fuzz/<name>_fuzz (clang, ASan + UBSan, x86-64)
#   make fuzz-regress    runs each harness once over tests/fuzz/corpus/<name> and tests/fuzz/regress/<name>
#   tests/fuzz/run_fuzz.sh [SECONDS] [NAME...]   fuzzes (nice, CPUs 0-3) with the committed seeds
FUZZ_BUILD := build-fuzz
FUZZ_CXX   ?= clang++
FUZZERS    := cab lzx msi_db msi_sql inf rtf lnk asn1 cmsg authenticode wic metafile registry pe zip dotnet usrmarshal security_sd dnsapi cursoricon version xml ws_xml http_url winhttp_pac wldap_ber cfb_esent typelib mscms_icc avi_mf asf lzms_lzexpand d3dcompiler_dxbc schannel_ntlm msacm_codec mmio_riff vfw_codecs d2d1_svg d3drm_xfile regedit_file wmi_wql cabinet_compress dmusic_riff t2embed_eot apphelp_sdb websocket_wire msasn1_ber msi_patch profile_ini cryptxml_dsig actctx_manifest wintrust_cat ndr_ext dwrite_tables taskschd_xml pdh_path
FUZZ_PKGS  := libcrypto libpng zlib freetype2 fontconfig pixman-1 icu-uc libxml-2.0 wayland-client xkbcommon
# -fno-sanitize=alignment: x86 loads need no alignment and the parsers read packed structures in place;
# nonnull-attribute: memcpy(dst, NULL, 0) and the like (an empty vector's data()) are harmless (defined in C2y)
FUZZ_FLAGS = -std=gnu++20 -fno-exceptions -fno-rtti -g -O1 -fno-omit-frame-pointer -Iinclude -Isrc -Ithird_party/vulkan -Itests/fuzz \
              -D_GNU_SOURCE -U_FORTIFY_SOURCE -D_GLIBCXX_ASSERTIONS -mcx16 -fno-strict-aliasing -ffunction-sections -fdata-sections \
              -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-sanitize=function,vptr,alignment,nonnull-attribute -Wno-everything \
              $(shell pkg-config --cflags $(FUZZ_PKGS) 2>/dev/null)
FUZZ_LIBS  = -Wl,--gc-sections $(shell pkg-config --libs libcrypto libpng zlib 2>/dev/null) -lpthread -ldl -lm
# the sources each harness links (the others #include theirs)
FUZZ_OBJS_cab          := cab lzx
FUZZ_OBJS_lzx          := lzx
FUZZ_OBJS_msi_db       := msi_db cfb
FUZZ_OBJS_msi_sql      := msi_db cfb
FUZZ_OBJS_inf          := msi_db cfb cab lzx
FUZZ_OBJS_rtf          := richedit_rtf
FUZZ_OBJS_lnk          := lnk
FUZZ_OBJS_asn1         :=
FUZZ_OBJS_cmsg         := crypt_asn1
FUZZ_OBJS_authenticode := crypt_asn1 msi_db cfb
FUZZ_OBJS_wic          := wic_formats wic_convert wic_meta wic
FUZZ_OBJS_metafile     :=
FUZZ_OBJS_registry     :=
FUZZ_OBJS_pe           := ntdll_ldr
FUZZ_OBJS_usrmarshal   := usrmarshal oleaut32 ndr
FUZZ_OBJS_security_sd  := security security_sd security_aclapi security_access
FUZZ_OBJS_dnsapi       :=
FUZZ_OBJS_cursoricon   :=
FUZZ_OBJS_version      :=
FUZZ_OBJS_xml          :=
FUZZ_OBJS_ws_xml       := webservices
FUZZ_OBJS_http_url     := http
FUZZ_OBJS_winhttp_pac  := http wininet
FUZZ_OBJS_wldap_ber    :=
FUZZ_OBJS_cfb_esent    := cfb
FUZZ_OBJS_typelib      := oleaut32 oleaut32_hash
FUZZ_OBJS_mscms_icc    :=
FUZZ_OBJS_avi_mf       :=
FUZZ_OBJS_asf          := mfplat mfformat
FUZZ_OBJS_lzms_lzexpand := lzms
FUZZ_OBJS_d3dcompiler_dxbc := d3dcompiler
FUZZ_OBJS_schannel_ntlm :=
FUZZ_OBJS_msacm_codec  :=
FUZZ_OBJS_mmio_riff    :=
FUZZ_OBJS_vfw_codecs   :=
FUZZ_OBJS_d2d1_svg     :=
FUZZ_OBJS_d3drm_xfile  :=
FUZZ_OBJS_regedit_file :=
FUZZ_OBJS_wmi_wql      := wmiutils
FUZZ_OBJS_cabinet_compress := cab lzx lzms
FUZZ_OBJS_dmusic_riff  :=
FUZZ_OBJS_t2embed_eot  :=
FUZZ_OBJS_apphelp_sdb  :=
FUZZ_OBJS_websocket_wire :=
FUZZ_OBJS_msasn1_ber   :=
FUZZ_OBJS_msi_patch    := msi_db cfb
FUZZ_OBJS_profile_ini  :=
FUZZ_OBJS_cryptxml_dsig :=
FUZZ_OBJS_actctx_manifest :=
FUZZ_OBJS_wintrust_cat := crypt_asn1
FUZZ_OBJS_ndr_ext      := ndr
FUZZ_OBJS_dwrite_tables :=
FUZZ_OBJS_taskschd_xml :=
FUZZ_OBJS_pdh_path     :=
# the loader references most of the runtime from code the harness never reaches (process start, Proton,
# anti-cheat, redistributables): left unresolved, a call there would jump to 0 and show as a crash
FUZZ_LDFLAGS_pe          := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_zip         := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_registry    := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_usrmarshal  := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_security_sd := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_dnsapi      :=
FUZZ_LDFLAGS_cursoricon  :=
FUZZ_LDFLAGS_version     := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_xml         := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_ws_xml      := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_http_url    := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_winhttp_pac := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_wldap_ber   := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_cfb_esent   := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_typelib     := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_mscms_icc   := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_avi_mf      := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_asf         := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_lzms_lzexpand := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_d3dcompiler_dxbc := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_schannel_ntlm := -Wl,--unresolved-symbols=ignore-all -lssl
FUZZ_LDFLAGS_msacm_codec := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_mmio_riff   := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_vfw_codecs  := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_d2d1_svg    := -Wl,--unresolved-symbols=ignore-all $(shell pkg-config --libs libxml-2.0 2>/dev/null)
FUZZ_LDFLAGS_d3drm_xfile := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_regedit_file := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_wmi_wql     := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_cabinet_compress := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_dmusic_riff := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_t2embed_eot := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_apphelp_sdb := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_websocket_wire := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_msasn1_ber  := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_msi_patch   := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_profile_ini := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_cryptxml_dsig := -Wl,--unresolved-symbols=ignore-all $(shell pkg-config --libs libxml-2.0 2>/dev/null)
FUZZ_LDFLAGS_actctx_manifest := -Wl,--unresolved-symbols=ignore-all $(shell pkg-config --libs libxml-2.0 2>/dev/null)
FUZZ_LDFLAGS_wintrust_cat := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_ndr_ext     := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_dwrite_tables := -Wl,--unresolved-symbols=ignore-all $(shell pkg-config --libs freetype2 2>/dev/null)
FUZZ_LDFLAGS_taskschd_xml := -Wl,--unresolved-symbols=ignore-all
FUZZ_LDFLAGS_pdh_path  := -Wl,--unresolved-symbols=ignore-all
# safe_util: tt_safe_strnlen and the other helpers of include/titania.h's inlines, in every harness
fuzz_objs = $(patsubst %,$(FUZZ_BUILD)/obj/%.o,$(FUZZ_OBJS_$(1)) safe_util)

fuzz: $(FUZZERS:%=$(FUZZ_BUILD)/%_fuzz) $(FUZZ_BUILD)/safe_util_test
$(FUZZ_BUILD)/obj:
	mkdir -p $@
$(FUZZ_BUILD)/obj/%.o: src/%.cpp $(wildcard include/*.h src/*.h) | $(FUZZ_BUILD)/obj
	$(FUZZ_CXX) $(FUZZ_FLAGS) -fsanitize=fuzzer-no-link -MMD -MP -c -o $@ $<
$(FUZZ_BUILD)/obj/fuzz_stubs.o: tests/fuzz/fuzz_stubs.cpp tests/fuzz/fuzz_common.h | $(FUZZ_BUILD)/obj
	$(FUZZ_CXX) $(FUZZ_FLAGS) -MMD -MP -c -o $@ $<
.SECONDEXPANSION:
$(FUZZ_BUILD)/%_fuzz: tests/fuzz/%_fuzz.cpp tests/fuzz/fuzz_common.h $(FUZZ_BUILD)/obj/fuzz_stubs.o $$(call fuzz_objs,$$*) $(wildcard include/*.h src/*.h)
	$(FUZZ_CXX) $(FUZZ_FLAGS) -fsanitize=fuzzer -MMD -MP -MF $@.d -o $@ $< $(call fuzz_objs,$*) $(FUZZ_BUILD)/obj/fuzz_stubs.o $(FUZZ_LDFLAGS_$*) $(FUZZ_LIBS)
-include $(wildcard $(FUZZ_BUILD)/*.d $(FUZZ_BUILD)/obj/*.d)
SAFE_UTIL_FLAGS := -std=gnu++20 -fno-exceptions -fno-rtti -g -O1 -Iinclude -Isrc -D_GNU_SOURCE -D_GLIBCXX_ASSERTIONS -Wall -Wextra
SAFE_UTIL_SAN   := -fsanitize=address,undefined -fno-sanitize-recover=undefined
$(FUZZ_BUILD)/obj/safe_util_test.o: tests/fuzz/safe_util_test.cpp | $(FUZZ_BUILD)/obj
	$(FUZZ_CXX) $(SAFE_UTIL_FLAGS) $(SAFE_UTIL_SAN) -MMD -MP -c -o $@ $<
$(FUZZ_BUILD)/obj/safe_util_t.o: src/safe_util.cpp | $(FUZZ_BUILD)/obj
	$(FUZZ_CXX) $(SAFE_UTIL_FLAGS) $(SAFE_UTIL_SAN) -MMD -MP -c -o $@ $<
$(FUZZ_BUILD)/safe_util_test: $(FUZZ_BUILD)/obj/safe_util_test.o $(FUZZ_BUILD)/obj/safe_util_t.o
	$(FUZZ_CXX) $(SAFE_UTIL_FLAGS) $(SAFE_UTIL_SAN) -o $@ $^ -lpthread
safe-util-test: $(FUZZ_BUILD)/safe_util_test
	@ASAN_OPTIONS=detect_leaks=1 $(FUZZ_BUILD)/safe_util_test
	@if printf 'int main(){return 0;}\n' | $(CXX) -m32 -x c++ - -o /dev/null 2>/dev/null; then \
		$(CXX) -m32 $(SAFE_UTIL_FLAGS) -o $(FUZZ_BUILD)/safe_util_test32 tests/fuzz/safe_util_test.cpp src/safe_util.cpp -lpthread && \
		$(FUZZ_BUILD)/safe_util_test32; \
	fi
# every committed input once (the regression inputs of fixed crashes and the seeds), with the harnesses rebuilt first
fuzz-regress: fuzz safe-util-test
	@sh tests/fuzz/run_fuzz.sh regress $(FUZZERS)
fuzz-clean:
	rm -rf $(FUZZ_BUILD)
.PHONY: fuzz fuzz-regress fuzz-clean safe-util-test
