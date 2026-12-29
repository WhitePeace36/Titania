/*
 * Regression test for Bug Hunt 20 Slice 1 Batch B fixes:
 *   - H20-S1-08: ntdll_nls_ext unprobed exports, partial clobber, TOCTOU heap leak
 *   - H20-S1-07/10/11/13/26: < 4 KiB guest stack frames in ntdll_vm, msvcrt_io, wnf, ntdll_rtl_ext, registry
 *   - H20-S1-11: WNF NtUpdateWnfStateData heap staging + NtQueryWnfStateNameInformation poke safety
 *   - H20-S1-13: LZNT1 heap scratch + NtAlertMultipleThreadByThreadId > 65536 cap removal + TOCTOU copy
 *   - H20-S1-25: registry set_value/set_value_sz/from_ansi_try OOM & TOCTOU safety
 *   - H20-S1-30: kernelbase_nls_ext reg_read_sz_guest > 1024 chars + IoRing > 65536 cap removal + probe_copy_wstr_n
 *   - H20-S1-44/46: call_refs.h & guest_probe.h safety
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <io.h>
#include <fcntl.h>
#include <setjmp.h>

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s: ", __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        fails++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} US_;

typedef struct {
    ULONG Version;
    ULONG Flags;
} IORING_CREATE_FLAGS_;

typedef struct {
    void *Address;
    UINT32 Length;
} IORING_BUFFER_INFO_;

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005L)
#endif

static void *ro_page = NULL;
static void *noacc_page = NULL;

static void test_ntdll_nls_ext(HMODULE ntdll)
{
    typedef NTSTATUS (WINAPI *pRtlGetSystemTimeAndBias)(ULONG64 *, ULONG64 *, ULONG *);
    typedef NTSTATUS (WINAPI *pRtlConvertLCIDToString)(ULONG, ULONG, ULONG, WCHAR *, ULONG);
    typedef NTSTATUS (WINAPI *pRtlGetParentLocaleName)(const WCHAR *, US_ *, ULONG, BOOLEAN);
    typedef NTSTATUS (WINAPI *pRtlGetUILanguageInfo)(ULONG, const WCHAR *, WCHAR *, ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *pRtlGetThreadLangIdByIndex)(void *, USHORT, USHORT *, ULONG);
    typedef NTSTATUS (WINAPI *pRtlpOutPtr)(void **);
    typedef void     (WINAPI *pRtlpGetDeviceFamilyInfoEnum)(ULONG64 *, ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *pRtlpGetLCIDFromLangInfoNode)(const void *, ULONG *, void *);
    typedef NTSTATUS (WINAPI *pRtlpGetUserOrMachineUILanguage4NLS)(BOOLEAN, ULONG, ULONG *);
    typedef BOOLEAN  (WINAPI *pRtlpIsQualifiedLanguage)(const void *, const WCHAR *, BOOLEAN *);
    typedef NTSTATUS (WINAPI *pRtlpLoadUIByPolicy)(void *, ULONG, void **);
    typedef NTSTATUS (WINAPI *pRtlpSetPrefUILangs)(ULONG, const WCHAR *, ULONG *);
    typedef NTSTATUS (WINAPI *pRtlStringFromGUIDEx)(const void *, US_ *, BOOLEAN);
    typedef BOOLEAN  (WINAPI *pRtlGetIntegerAtom)(const WCHAR *, USHORT *);
    typedef void     (WINAPI *pRtlFreeUnicodeString)(US_ *);

    pRtlGetSystemTimeAndBias fnTimeBias = (pRtlGetSystemTimeAndBias)GetProcAddress(ntdll, "RtlGetSystemTimeAndBias");
    pRtlConvertLCIDToString fnLcidStr = (pRtlConvertLCIDToString)GetProcAddress(ntdll, "RtlConvertLCIDToString");
    pRtlGetParentLocaleName fnParentLoc = (pRtlGetParentLocaleName)GetProcAddress(ntdll, "RtlGetParentLocaleName");
    pRtlGetUILanguageInfo fnUiInfo = (pRtlGetUILanguageInfo)GetProcAddress(ntdll, "RtlGetUILanguageInfo");
    pRtlGetThreadLangIdByIndex fnThreadLang = (pRtlGetThreadLangIdByIndex)GetProcAddress(ntdll, "RtlGetThreadLangIdByIndex");
    pRtlpOutPtr fnCreateProcReg = (pRtlpOutPtr)GetProcAddress(ntdll, "RtlpCreateProcessRegistryInfo");
    pRtlpOutPtr fnInitLangReg = (pRtlpOutPtr)GetProcAddress(ntdll, "RtlpInitializeLangRegistryInfo");
    pRtlpGetDeviceFamilyInfoEnum fnDevFam = (pRtlpGetDeviceFamilyInfoEnum)GetProcAddress(ntdll, "RtlpGetDeviceFamilyInfoEnum");
    pRtlpGetLCIDFromLangInfoNode fnLcidNode = (pRtlpGetLCIDFromLangInfoNode)GetProcAddress(ntdll, "RtlpGetLCIDFromLangInfoNode");
    pRtlpGetUserOrMachineUILanguage4NLS fnUiLang4Nls = (pRtlpGetUserOrMachineUILanguage4NLS)GetProcAddress(ntdll, "RtlpGetUserOrMachineUILanguage4NLS");
    pRtlpIsQualifiedLanguage fnQualLang = (pRtlpIsQualifiedLanguage)GetProcAddress(ntdll, "RtlpIsQualifiedLanguage");
    pRtlpLoadUIByPolicy fnLoadMach = (pRtlpLoadUIByPolicy)GetProcAddress(ntdll, "RtlpLoadMachineUIByPolicy");
    pRtlpLoadUIByPolicy fnLoadUser = (pRtlpLoadUIByPolicy)GetProcAddress(ntdll, "RtlpLoadUserUIByPolicy");
    pRtlpSetPrefUILangs fnSetPref = (pRtlpSetPrefUILangs)GetProcAddress(ntdll, "RtlpSetPreferredUILanguages");
    pRtlpSetPrefUILangs fnSetUserPref = (pRtlpSetPrefUILangs)GetProcAddress(ntdll, "RtlpSetUserPreferredUILanguages");
    pRtlStringFromGUIDEx fnGuidEx = (pRtlStringFromGUIDEx)GetProcAddress(ntdll, "RtlStringFromGUIDEx");
    pRtlGetIntegerAtom fnIntAtom = (pRtlGetIntegerAtom)GetProcAddress(ntdll, "RtlGetIntegerAtom");
    pRtlFreeUnicodeString fnFreeUs = (pRtlFreeUnicodeString)GetProcAddress(ntdll, "RtlFreeUnicodeString");

    CHECK(fnTimeBias && fnLcidStr && fnParentLoc && fnUiInfo && fnThreadLang, "core ntdll_nls_ext exports present");
    CHECK(fnCreateProcReg && fnInitLangReg && fnDevFam && fnLcidNode && fnUiLang4Nls, "Rtlp* exports present");
    CHECK(fnQualLang && fnLoadMach && fnLoadUser && fnSetPref && fnSetUserPref && fnGuidEx && fnIntAtom, "extra ntdll_nls_ext exports present");

    /* RtlGetSystemTimeAndBias: no partial clobber on bad bias or bias_type */
    if (fnTimeBias) {
        const ULONG64 kSent64 = 0xDEADBEEF12345678ULL;
        const ULONG kSent32 = 0xCAFEBABEu;
        ULONG64 st = kSent64, b = kSent64;
        ULONG bt = kSent32;
        NTSTATUS r = fnTimeBias(&st, (ULONG64 *)ro_page, &bt);
        CHECK(r == STATUS_ACCESS_VIOLATION, "TimeBias bad bias -> 0x%08lX", (unsigned long)r);
        CHECK(st == kSent64 && bt == kSent32, "TimeBias no partial clobber on bad bias");

        r = fnTimeBias(&st, &b, (ULONG *)ro_page);
        CHECK(r == STATUS_ACCESS_VIOLATION, "TimeBias bad bias_type -> 0x%08lX", (unsigned long)r);
        CHECK(st == kSent64 && b == kSent64, "TimeBias no partial clobber on bad bias_type");

        r = fnTimeBias(&st, &b, &bt);
        CHECK(r == STATUS_SUCCESS && st != 0 && b == 0 && bt == 0, "TimeBias valid -> 0x%08lX", (unsigned long)r);
    }

    /* RtlConvertLCIDToString */
    if (fnLcidStr) {
        NTSTATUS r = fnLcidStr(0x0409, 16, 4, (WCHAR *)ro_page, 16);
        CHECK(r == STATUS_ACCESS_VIOLATION, "ConvertLCIDToString ro -> 0x%08lX", (unsigned long)r);
        WCHAR buf[16] = { 0 };
        r = fnLcidStr(0x0409, 16, 4, buf, 16);
        CHECK(r == STATUS_SUCCESS && wcscmp(buf, L"0409") == 0, "ConvertLCIDToString valid -> 0x%08lX", (unsigned long)r);
    }

    /* RtlGetParentLocaleName: bad locale_name, ro parent (alloc=TRUE/FALSE), ro buffer, valid */
    if (fnParentLoc) {
        WCHAR pbuf[32];
        for (int i = 0; i < 32; i++) pbuf[i] = L'X';
        US_ us = { 0, sizeof(pbuf), pbuf };

        NTSTATUS r = fnParentLoc((const WCHAR *)noacc_page, &us, 0, FALSE);
        CHECK(r == STATUS_ACCESS_VIOLATION, "ParentLocaleName bad src -> 0x%08lX", (unsigned long)r);
        CHECK(pbuf[0] == L'X', "ParentLocaleName bad src did not clobber buf");

        r = fnParentLoc(L"en-US", (US_ *)ro_page, 0, TRUE);
        CHECK(r == STATUS_ACCESS_VIOLATION, "ParentLocaleName alloc ro parent -> 0x%08lX", (unsigned long)r);

        /* Make a read-only UNICODE_STRING pointing to writable pbuf */
        DWORD oldp = 0;
        CHECK(VirtualProtect(ro_page, 4096, PAGE_READWRITE, &oldp), "unprotect ro_page");
        US_ *ro_us = (US_ *)ro_page;
        ro_us->Length = 0x1234;
        ro_us->MaximumLength = sizeof(pbuf);
        ro_us->Buffer = pbuf;
        CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "reprotect ro_page");

        r = fnParentLoc(L"en-US", ro_us, 0, FALSE);
        CHECK(r == STATUS_ACCESS_VIOLATION, "ParentLocaleName non-alloc ro parent -> 0x%08lX", (unsigned long)r);
        CHECK(pbuf[0] == L'X', "ParentLocaleName ro parent did not clobber Buffer");

        US_ ro_buf_us = { 0x1234, 64, (WCHAR *)ro_page };
        r = fnParentLoc(L"en-US", &ro_buf_us, 0, FALSE);
        CHECK(r == STATUS_ACCESS_VIOLATION, "ParentLocaleName ro Buffer -> 0x%08lX", (unsigned long)r);
        CHECK(ro_buf_us.Length == 0x1234, "ParentLocaleName ro Buffer did not clobber Length");

        r = fnParentLoc(L"en-US", &us, 0, FALSE);
        CHECK(r == STATUS_SUCCESS && us.Length == 4 && wcscmp(us.Buffer, L"en") == 0, "ParentLocaleName valid non-alloc -> 0x%08lX", (unsigned long)r);

        US_ alloc_us = { 0, 0, NULL };
        r = fnParentLoc(L"zh-Hans-CN", &alloc_us, 0, TRUE);
        CHECK(r == STATUS_SUCCESS && alloc_us.Buffer && wcscmp(alloc_us.Buffer, L"zh-Hans") == 0, "ParentLocaleName valid alloc -> 0x%08lX", (unsigned long)r);
        if (alloc_us.Buffer && fnFreeUs) fnFreeUs(&alloc_us);
    }

    /* RtlGetUILanguageInfo: no partial clobber */
    if (fnUiInfo) {
        ULONG fc = 0x55555555u, attrs = 0x66666666u;
        NTSTATUS r = fnUiInfo(0, L"en-US\0", NULL, &fc, (ULONG *)ro_page);
        CHECK(r == STATUS_ACCESS_VIOLATION && fc == 0x55555555u, "UiLangInfo bad attrs no clobber -> 0x%08lX fc=0x%lX", (unsigned long)r, (unsigned long)fc);
        r = fnUiInfo(0, L"en-US\0", NULL, &fc, &attrs);
        CHECK(r == STATUS_SUCCESS && fc == 0 && attrs == 0x171u, "UiLangInfo valid -> 0x%08lX", (unsigned long)r);
    }

    /* RtlGetThreadLangIdByIndex */
    if (fnThreadLang) {
        NTSTATUS r = fnThreadLang(NULL, 0, (USHORT *)ro_page, 0);
        CHECK(r == STATUS_ACCESS_VIOLATION, "ThreadLangId ro -> 0x%08lX", (unsigned long)r);
        USHORT lid = 0;
        r = fnThreadLang(NULL, 0, &lid, 0);
        CHECK(r == STATUS_SUCCESS && lid != 0, "ThreadLangId valid -> 0x%08lX lid=0x%X", (unsigned long)r, lid);
    }

    /* Remaining Rtlp* exports */
    if (fnCreateProcReg) {
        CHECK(fnCreateProcReg((void **)ro_page) == STATUS_ACCESS_VIOLATION, "CreateProcessRegistryInfo ro");
        void *p = (void *)(ULONG_PTR)1;
        CHECK(fnCreateProcReg(&p) == STATUS_SUCCESS && p == NULL, "CreateProcessRegistryInfo valid");
    }
    if (fnInitLangReg) {
        CHECK(fnInitLangReg((void **)ro_page) == STATUS_ACCESS_VIOLATION, "InitializeLangRegistryInfo ro");
        void *p = (void *)(ULONG_PTR)1;
        CHECK(fnInitLangReg(&p) == STATUS_SUCCESS && p == NULL, "InitializeLangRegistryInfo valid");
    }
    if (fnDevFam) {
        ULONG64 ov = 0x1122334455667788ULL;
        ULONG fam = 0x99u, form = 0xAAu;
        fnDevFam(&ov, (ULONG *)ro_page, &form);
        CHECK(ov == 0x1122334455667788ULL && form == 0xAAu, "DevFam bad dev_family no clobber");
        fnDevFam(&ov, &fam, &form);
        CHECK(ov != 0 && fam == 3 && form == 0, "DevFam valid");
    }
    if (fnLcidNode) {
        CHECK(fnLcidNode(NULL, (ULONG *)ro_page, NULL) == STATUS_ACCESS_VIOLATION, "LcidFromLangInfoNode ro");
        ULONG l = 0;
        CHECK(fnLcidNode(NULL, &l, NULL) == STATUS_SUCCESS && l != 0, "LcidFromLangInfoNode valid");
    }
    if (fnUiLang4Nls) {
        CHECK(fnUiLang4Nls(FALSE, 0, (ULONG *)ro_page) == STATUS_ACCESS_VIOLATION, "UiLang4Nls ro");
        ULONG l = 0;
        CHECK(fnUiLang4Nls(FALSE, 0, &l) == STATUS_SUCCESS && l != 0, "UiLang4Nls valid");
    }
    if (fnQualLang) {
        BOOLEAN q = 0x77;
        CHECK(fnQualLang(NULL, (const WCHAR *)noacc_page, &q) == FALSE && q == 0x77, "IsQualifiedLanguage bad src no clobber");
        CHECK(fnQualLang(NULL, L"en-US", (BOOLEAN *)ro_page) == FALSE, "IsQualifiedLanguage ro out");
        q = FALSE;
        CHECK(fnQualLang(NULL, L"en-US", &q) == TRUE && q == TRUE, "IsQualifiedLanguage valid");
    }
    if (fnLoadMach) {
        CHECK(fnLoadMach(NULL, 0, (void **)ro_page) == STATUS_ACCESS_VIOLATION, "LoadMachineUIByPolicy ro");
        void *p = (void *)(ULONG_PTR)1;
        CHECK(fnLoadMach(NULL, 0, &p) == STATUS_SUCCESS && p == NULL, "LoadMachineUIByPolicy valid");
    }
    if (fnLoadUser) {
        CHECK(fnLoadUser(NULL, 0, (void **)ro_page) == STATUS_ACCESS_VIOLATION, "LoadUserUIByPolicy ro");
        void *p = (void *)(ULONG_PTR)1;
        CHECK(fnLoadUser(NULL, 0, &p) == STATUS_SUCCESS && p == NULL, "LoadUserUIByPolicy valid");
    }
    if (fnSetPref) {
        CHECK(fnSetPref(0, NULL, (ULONG *)ro_page) == STATUS_ACCESS_VIOLATION, "SetPreferredUILanguages ro");
        ULONG n = 0;
        CHECK(fnSetPref(0, NULL, &n) == STATUS_SUCCESS && n == 1, "SetPreferredUILanguages valid");
    }
    if (fnSetUserPref) {
        CHECK(fnSetUserPref(0, NULL, (ULONG *)ro_page) == STATUS_ACCESS_VIOLATION, "SetUserPreferredUILanguages ro");
        ULONG n = 0;
        CHECK(fnSetUserPref(0, NULL, &n) == STATUS_SUCCESS && n == 1, "SetUserPreferredUILanguages valid");
    }
    if (fnGuidEx) {
        GUID g = { 0x12345678u, 0x9ABCu, 0xDEF0u, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        US_ u = { 0, 0, NULL };
        CHECK(fnGuidEx(noacc_page, &u, TRUE) == STATUS_ACCESS_VIOLATION, "StringFromGUIDEx bad guid");
        CHECK(fnGuidEx(&g, (US_ *)ro_page, TRUE) == STATUS_ACCESS_VIOLATION, "StringFromGUIDEx ro out");
        CHECK(fnGuidEx(&g, &u, TRUE) == STATUS_SUCCESS && u.Buffer && u.Length == 76, "StringFromGUIDEx valid");
        if (u.Buffer && fnFreeUs) fnFreeUs(&u);
    }
    if (fnIntAtom) {
        USHORT a = 0x5555;
        CHECK(fnIntAtom((const WCHAR *)noacc_page, &a) == FALSE && a == 0x5555, "GetIntegerAtom bad name");
        CHECK(fnIntAtom(L"#42", (USHORT *)ro_page) == FALSE, "GetIntegerAtom ro atom");
        CHECK(fnIntAtom(L"#42", &a) == TRUE && a == 42, "GetIntegerAtom valid");
    }
}

static void test_ntdll_rtl_and_wnf(HMODULE ntdll)
{
    /* H20-S1-13: LZNT1 compress/decompress + fragment with non-zero offset + NtAlertMultipleThreadByThreadId > 65536 */
    typedef NTSTATUS (WINAPI *pRtlGetCompressionWorkSpaceSize)(USHORT, ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *pRtlCompressBuffer)(USHORT, const BYTE *, ULONG, BYTE *, ULONG, ULONG, ULONG *, void *);
    typedef NTSTATUS (WINAPI *pRtlDecompressBuffer)(USHORT, BYTE *, ULONG, const BYTE *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *pRtlDecompressFragment)(USHORT, BYTE *, ULONG, const BYTE *, ULONG, ULONG, ULONG *, void *);
    typedef NTSTATUS (WINAPI *pNtAlertMulti)(HANDLE *, ULONG, void *, void *);

    pRtlGetCompressionWorkSpaceSize fnWs = (pRtlGetCompressionWorkSpaceSize)GetProcAddress(ntdll, "RtlGetCompressionWorkSpaceSize");
    pRtlCompressBuffer fnComp = (pRtlCompressBuffer)GetProcAddress(ntdll, "RtlCompressBuffer");
    pRtlDecompressBuffer fnDecomp = (pRtlDecompressBuffer)GetProcAddress(ntdll, "RtlDecompressBuffer");
    pRtlDecompressFragment fnFrag = (pRtlDecompressFragment)GetProcAddress(ntdll, "RtlDecompressFragment");
    pNtAlertMulti fnAlertMulti = (pNtAlertMulti)GetProcAddress(ntdll, "NtAlertMultipleThreadByThreadId");

    if (fnWs && fnComp && fnDecomp && fnFrag) {
        ULONG ws_c = 0, ws_f = 0;
        CHECK(fnWs(2 /* COMPRESSION_FORMAT_LZNT1 */, &ws_c, &ws_f) == STATUS_SUCCESS, "GetCompressionWorkSpaceSize");
        void *ws = malloc(ws_c > ws_f ? ws_c : ws_f);
        BYTE *src = (BYTE *)malloc(8192);
        BYTE *comp = (BYTE *)malloc(16384);
        BYTE *out = (BYTE *)malloc(8192);
        CHECK(ws && src && comp && out, "lznt1 malloc");
        if (ws && src && comp && out) {
            for (int i = 0; i < 8192; i++) src[i] = (BYTE)((i % 37) < 30 ? 'A' + (i % 4) : (i & 0xFF));
            ULONG clen = 0, dlen = 0, flen = 0;
            NTSTATUS st = fnComp(2, src, 8192, comp, 16384, 4096, &clen, ws);
            CHECK(st == STATUS_SUCCESS && clen > 0 && clen < 8192, "LZNT1 compress st=0x%08lX clen=%lu", (unsigned long)st, (unsigned long)clen);
            st = fnDecomp(2, out, 8192, comp, clen, &dlen);
            CHECK(st == STATUS_SUCCESS && dlen == 8192 && memcmp(out, src, 8192) == 0, "LZNT1 decompress st=0x%08lX", (unsigned long)st);
            memset(out, 0, 8192);
            st = fnFrag(2, out, 2000, comp, clen, 17, &flen, ws);
            CHECK(st == STATUS_SUCCESS && flen == 2000 && memcmp(out, src + 17, 2000) == 0, "LZNT1 fragment offset=17 st=0x%08lX", (unsigned long)st);
        }
        free(ws); free(src); free(comp); free(out);
    }

    if (fnAlertMulti) {
        CHECK(fnAlertMulti((HANDLE *)noacc_page, 4, NULL, NULL) == STATUS_ACCESS_VIOLATION, "AlertMulti bad ptr -> AV");
        /* Exceed old artificial 65536 cap */
        const ULONG cnt = 65537u;
        HANDLE *tids = (HANDLE *)malloc((size_t)cnt * sizeof(HANDLE));
        CHECK(tids != NULL, "tids malloc");
        if (tids) {
            HANDLE me = (HANDLE)(ULONG_PTR)GetCurrentThreadId();
            for (ULONG i = 0; i < cnt; i++) tids[i] = me;
            NTSTATUS st = fnAlertMulti(tids, cnt, NULL, NULL);
            CHECK(st == STATUS_SUCCESS, "AlertMulti count=65537 -> 0x%08lX", (unsigned long)st);
            free(tids);
        }
    }

    /* H20-S1-11: WNF NtUpdateWnfStateData (4096-byte heap staging + 128-byte stack fast path) & QueryInfo ro */
    typedef NTSTATUS (WINAPI *pNtCreateWnfStateName)(uint64_t *, ULONG, ULONG, BOOLEAN, const void *, ULONG, const void *);
    typedef NTSTATUS (WINAPI *pNtUpdateWnfStateData)(const uint64_t *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *pNtQueryWnfStateData)(const uint64_t *, const void *, const void *, ULONG *, void *, ULONG *);
    typedef NTSTATUS (WINAPI *pNtQueryWnfStateNameInfo)(const uint64_t *, ULONG, const void *, void *, ULONG);
    typedef NTSTATUS (WINAPI *pNtDeleteWnfStateName)(const uint64_t *);

    pNtCreateWnfStateName fnWnfCreate = (pNtCreateWnfStateName)GetProcAddress(ntdll, "NtCreateWnfStateName");
    pNtUpdateWnfStateData fnWnfUpdate = (pNtUpdateWnfStateData)GetProcAddress(ntdll, "NtUpdateWnfStateData");
    pNtQueryWnfStateData fnWnfQuery = (pNtQueryWnfStateData)GetProcAddress(ntdll, "NtQueryWnfStateData");
    pNtQueryWnfStateNameInfo fnWnfInfo = (pNtQueryWnfStateNameInfo)GetProcAddress(ntdll, "NtQueryWnfStateNameInformation");
    pNtDeleteWnfStateName fnWnfDel = (pNtDeleteWnfStateName)GetProcAddress(ntdll, "NtDeleteWnfStateName");

    if (fnWnfCreate && fnWnfUpdate && fnWnfQuery && fnWnfInfo && fnWnfDel) {
        BYTE sd[64];
        memset(sd, 0, sizeof(sd));
        sd[0] = 1; /* SECURITY_DESCRIPTOR_REVISION */
        sd[2] = 0x04; /* SE_DACL_PRESENT */
        uint64_t sname = 0;
        NTSTATUS st = fnWnfCreate(&sname, 3 /* Temporary */, 0 /* System */, FALSE, NULL, 4096, sd);
        CHECK(st == STATUS_SUCCESS && sname != 0, "NtCreateWnfStateName st=0x%08lX", (unsigned long)st);
        if (st == STATUS_SUCCESS) {
            BYTE *big = (BYTE *)malloc(4096);
            BYTE *got = (BYTE *)malloc(4096);
            CHECK(big && got, "wnf malloc");
            if (big && got) {
                for (int i = 0; i < 4096; i++) big[i] = (BYTE)((i * 7 + 3) & 0xFF);
                st = fnWnfUpdate(&sname, big, 4096, NULL, NULL, 0, 0);
                CHECK(st == STATUS_SUCCESS, "NtUpdateWnfStateData 4096 st=0x%08lX", (unsigned long)st);
                ULONG stamp = 0, sz = 4096;
                st = fnWnfQuery(&sname, NULL, NULL, &stamp, got, &sz);
                CHECK(st == STATUS_SUCCESS && stamp >= 1 && sz == 4096 && memcmp(got, big, 4096) == 0, "NtQueryWnfStateData 4096 st=0x%08lX sz=%lu", (unsigned long)st, (unsigned long)sz);

                BYTE small_buf[128];
                memset(small_buf, 0x5A, sizeof(small_buf));
                st = fnWnfUpdate(&sname, small_buf, sizeof(small_buf), NULL, NULL, 0, 0);
                CHECK(st == STATUS_SUCCESS, "NtUpdateWnfStateData 128 st=0x%08lX", (unsigned long)st);
                sz = 4096;
                st = fnWnfQuery(&sname, NULL, NULL, &stamp, got, &sz);
                CHECK(st == STATUS_SUCCESS && sz == sizeof(small_buf) && memcmp(got, small_buf, sizeof(small_buf)) == 0, "NtQueryWnfStateData 128");

                st = fnWnfInfo(&sname, 0, NULL, ro_page, sizeof(ULONG));
                CHECK(st == STATUS_ACCESS_VIOLATION, "NtQueryWnfStateNameInformation ro -> 0x%08lX", (unsigned long)st);
                ULONG exist = 0;
                st = fnWnfInfo(&sname, 0, NULL, &exist, sizeof(exist));
                CHECK(st == STATUS_SUCCESS && exist == 1, "NtQueryWnfStateNameInformation valid");
            }
            free(big); free(got);
            fnWnfDel(&sname);
        }
    }
}

static void test_registry_and_kb_nls(void)
{
    /* H20-S1-25: registry set_value / set_value_sz / from_ansi_try */
    HKEY hk = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H20_S1_CoreB", 0, NULL,
                             REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW r=%ld", r);
    if (r == ERROR_SUCCESS && hk) {
        r = RegSetValueExW(hk, L"BadBin", 0, REG_BINARY, (const BYTE *)noacc_page, 64);
        CHECK(r == ERROR_NOACCESS, "RegSetValueExW bad bin -> %ld", r);
        r = RegSetValueExA(hk, "BadAnsi", 0, REG_SZ, (const BYTE *)noacc_page, 16);
        CHECK(r == ERROR_NOACCESS, "RegSetValueExA bad ansi -> %ld", r);

        const char astr[] = "hello-h20-s1-core-b";
        r = RegSetValueExA(hk, "OkAnsi", 0, REG_SZ, (const BYTE *)astr, (DWORD)strlen(astr));
        CHECK(r == ERROR_SUCCESS, "RegSetValueExA ok -> %ld", r);
        WCHAR wbuf[64] = { 0 };
        DWORD cb = sizeof(wbuf), typ = 0;
        r = RegQueryValueExW(hk, L"OkAnsi", NULL, &typ, (BYTE *)wbuf, &cb);
        CHECK(r == ERROR_SUCCESS && typ == REG_SZ && wcscmp(wbuf, L"hello-h20-s1-core-b") == 0, "RegQueryValueExW OkAnsi r=%ld", r);

        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H20_S1_CoreB");
    }

    /* H20-S1-30: kernelbase_nls_ext reg_read_sz_guest (> 1024 chars), IoRing (> 65536), probe_copy_wstr_n */
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    if (!kb) kb = LoadLibraryW(L"kernelbase.dll");
    CHECK(kb != NULL, "kernelbase.dll loaded");
    if (kb) {
        typedef int (WINAPI *pGetStringScripts)(DWORD, const WCHAR *, int, WCHAR *, int);
        pGetStringScripts fnScripts = (pGetStringScripts)GetProcAddress(kb, "GetStringScripts");
        if (fnScripts) {
            WCHAR sbuf[64] = { 0 };
            SetLastError(0);
            int n = fnScripts(0, (const WCHAR *)noacc_page, 16, sbuf, 64);
            CHECK(n == 0 && GetLastError() == ERROR_NOACCESS, "GetStringScripts bad ptr -> n=%d err=%lu", n, GetLastError());
            n = fnScripts(0, L"Hello", 5, sbuf, 64);
            CHECK(n > 0 && wcscmp(sbuf, L"Latn;") == 0, "GetStringScripts valid -> n=%d", n);
        }

        /* reg_read_sz_guest > 1024 chars via GetUserOverrideString(LOCALE_SLIST) */
        typedef void *(WINAPI *pGetNamedLocaleHashNode)(const WCHAR *, DWORD);
        typedef BOOL (WINAPI *pGetUserOverrideString)(void *, DWORD, WCHAR *, int, DWORD, void *);
        pGetNamedLocaleHashNode fnNode = (pGetNamedLocaleHashNode)GetProcAddress(kb, "GetNamedLocaleHashNode");
        pGetUserOverrideString fnOvStr = (pGetUserOverrideString)GetProcAddress(kb, "GetUserOverrideString");
        if (fnNode && fnOvStr) {
            HKEY ik = NULL;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Control Panel\\International", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &ik, NULL) == ERROR_SUCCESS) {
                WCHAR saved[256] = { 0 };
                DWORD saved_cb = sizeof(saved), saved_t = 0;
                BOOL had_saved = (RegQueryValueExW(ik, L"sList", NULL, &saved_t, (BYTE *)saved, &saved_cb) == ERROR_SUCCESS);

                WCHAR long_val[1501];
                for (int i = 0; i < 1500; i++) long_val[i] = (WCHAR)(L'A' + (i % 26));
                long_val[1500] = 0;
                CHECK(RegSetValueExW(ik, L"sList", 0, REG_SZ, (const BYTE *)long_val, sizeof(long_val)) == ERROR_SUCCESS, "set long sList");

                void *node = fnNode(L"en-US", 0);
                CHECK(node != NULL, "GetNamedLocaleHashNode(en-US)");
                if (node) {
                    WCHAR out_val[2048];
                    memset(out_val, 0, sizeof(out_val));
                    BOOL ok = fnOvStr(node, LOCALE_SLIST, out_val, 2048, 0, NULL);
                    CHECK(ok && wcslen(out_val) == 1500 && memcmp(out_val, long_val, sizeof(long_val)) == 0,
                          "GetUserOverrideString > 1024 chars ok=%d len=%lu err=%lu", ok, (unsigned long)wcslen(out_val), GetLastError());
                }

                if (had_saved) RegSetValueExW(ik, L"sList", 0, saved_t, (const BYTE *)saved, saved_cb);
                else RegDeleteValueW(ik, L"sList");
                RegCloseKey(ik);
            }
        }

        /* IoRing > 65536 cap removal + invalid pointer handling */
        typedef HRESULT (WINAPI *pCreateIoRing)(DWORD, IORING_CREATE_FLAGS_, UINT32, UINT32, HANDLE *);
        typedef HRESULT (WINAPI *pCloseIoRing)(HANDLE);
        typedef HRESULT (WINAPI *pBuildRegFiles)(HANDLE, UINT32, const HANDLE *, UINT_PTR);
        typedef HRESULT (WINAPI *pBuildRegBufs)(HANDLE, UINT32, const IORING_BUFFER_INFO_ *, UINT_PTR);

        pCreateIoRing fnCreateRing = (pCreateIoRing)GetProcAddress(kb, "CreateIoRing");
        pCloseIoRing fnCloseRing = (pCloseIoRing)GetProcAddress(kb, "CloseIoRing");
        pBuildRegFiles fnRegFiles = (pBuildRegFiles)GetProcAddress(kb, "BuildIoRingRegisterFileHandles");
        pBuildRegBufs fnRegBufs = (pBuildRegBufs)GetProcAddress(kb, "BuildIoRingRegisterBuffers");
        if (fnCreateRing && fnCloseRing && fnRegFiles && fnRegBufs) {
            HANDLE ring = NULL;
            IORING_CREATE_FLAGS_ fl = { 0, 0 };
            HRESULT hr = fnCreateRing(3, fl, 64, 128, &ring);
            CHECK(SUCCEEDED(hr) && ring != NULL, "CreateIoRing hr=0x%08lX", (unsigned long)hr);
            if (SUCCEEDED(hr) && ring) {
                CHECK(fnRegFiles(ring, 4, (const HANDLE *)noacc_page, 1) == (HRESULT)0x80070057, "IoRing reg files bad ptr");
                CHECK(fnRegBufs(ring, 4, (const IORING_BUFFER_INFO_ *)noacc_page, 2) == (HRESULT)0x80070057, "IoRing reg bufs bad ptr");

                const UINT32 cnt = 65537u;
                HANDLE *hs = (HANDLE *)calloc(cnt, sizeof(HANDLE));
                IORING_BUFFER_INFO_ *bs = (IORING_BUFFER_INFO_ *)calloc(cnt, sizeof(IORING_BUFFER_INFO_));
                CHECK(hs && bs, "ioring calloc");
                if (hs && bs) {
                    hr = fnRegFiles(ring, cnt, hs, 3);
                    CHECK(SUCCEEDED(hr), "IoRing reg files count=65537 hr=0x%08lX", (unsigned long)hr);
                    hr = fnRegBufs(ring, cnt, bs, 4);
                    CHECK(SUCCEEDED(hr), "IoRing reg bufs count=65537 hr=0x%08lX", (unsigned long)hr);
                }
                free(hs); free(bs);
                fnCloseRing(ring);
            }
        }
    }
}

/* H20-S1-10: text-mode _write with 4096-byte multi-line buffer (heap-allocated so run_near_guard
 * does not advance StackLimit via ___chkstk_ms), plus CRTR-4 _O_U8TEXT single-write check and SEH unwind check */
static jmp_buf g_av_jmp;
static volatile int g_av_armed = 0;
static volatile DWORD g_av_code = 0;
static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_av_armed && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        g_av_armed = 0;
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_av_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_msvcrt_write_text(void)
{
    char path[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(path), path);
    CHECK(n > 0 && n < sizeof(path) - 32, "GetTempPathA");
    strcat(path, "tt_h20_s1_core_b_txt.tmp");

    int fd = _open(path, _O_CREAT | _O_TRUNC | _O_RDWR | _O_TEXT, 0600);
    CHECK(fd >= 0, "_open text mode");
    if (fd >= 0) {
        char *buf = (char *)malloc(4096);
        BYTE *raw = (BYTE *)malloc(5120);
        CHECK(buf && raw, "write_text malloc");
        if (buf && raw) {
            for (int i = 0; i < 4096; i++) buf[i] = (i % 16 == 15) ? '\n' : (char)('a' + (i % 26));
            int w = _write(fd, buf, 4096);
            CHECK(w == 4096, "_write 4096 text -> %d", w);

            /* SEH unwind on large text-mode _write with unreadable guest buffer: must catch AV, free heap_buf, unlock fd */
            PVOID vh = AddVectoredExceptionHandler(1, av_veh);
            g_av_code = 0;
            if (setjmp(g_av_jmp) == 0) {
                g_av_armed = 1;
                (void)_write(fd, noacc_page, 2048);
                g_av_armed = 0;
            }
            if (vh) RemoveVectoredExceptionHandler(vh);
            CHECK(g_av_code == STATUS_ACCESS_VIOLATION, "_write(noacc, 2048) raised AV (code=0x%08lX)", (unsigned long)g_av_code);

            /* fd must remain unlocked and usable after SEH unwind */
            w = _write(fd, "ok", 2);
            CHECK(w == 2, "_write after SEH unwind -> %d", w);
            _close(fd);
            fd = -1;

            HANDLE hf = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "reopen raw");
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD got = 0;
                CHECK(ReadFile(hf, raw, 5120, &got, NULL) && got == 4096 + 256 + 2, "raw size with CRLF got=%lu", (unsigned long)got);
                CloseHandle(hf);
            }
        }
        if (fd >= 0) _close(fd);
        free(buf); free(raw);
        DeleteFileA(path);
    }

    /* CRTR-4 _O_U8TEXT single-write check: 200 L'\n' (400 bytes -> 400 expanded WCHARs -> 400 UTF-8 bytes)
     * must be emitted in ONE WriteFile message on a message-mode named pipe. */
    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\tt_h20_u8txt_%lu_%lu", (unsigned long)GetCurrentProcessId(), (unsigned long)GetCurrentThreadId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_INBOUND,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                  1, 8192, 8192, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA u8text");
    if (srv != INVALID_HANDLE_VALUE) {
        HANDLE cli = CreateFileA(pname, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA pipe client");
        if (cli != INVALID_HANDLE_VALUE) {
            int pfd = _open_osfhandle((intptr_t)cli, _O_WRONLY | _O_TEXT);
            CHECK(pfd >= 0, "_open_osfhandle pipe");
            if (pfd >= 0) {
                int prev_mode = _setmode(pfd, 0x40000 /* _O_U8TEXT */);
                CHECK(prev_mode != -1, "_setmode(_O_U8TEXT)");
                WCHAR *nls = (WCHAR *)malloc(200 * sizeof(WCHAR));
                BYTE *msg = (BYTE *)malloc(1024);
                CHECK(nls && msg, "u8text pipe malloc");
                if (nls && msg) {
                    for (int i = 0; i < 200; i++) nls[i] = L'\n';
                    int w = _write(pfd, nls, 200 * sizeof(WCHAR));
                    CHECK(w == 200 * (int)sizeof(WCHAR), "_write _O_U8TEXT 200 newlines -> %d", w);
                    DWORD got = 0;
                    BOOL rok = ReadFile(srv, msg, 1024, &got, NULL);
                    CHECK(rok && got == 400, "_O_U8TEXT 200 newlines single ReadFile message got=%lu (err=%lu)", (unsigned long)got, GetLastError());
                }
                free(nls); free(msg);
                _close(pfd);
            } else {
                CloseHandle(cli);
            }
        }
        CloseHandle(srv);
    }
}

/* H20-S1-07/10/11/13/26: invoke core paths near StackLimit (guard page growth) without crashing */
static __attribute__((noinline)) void run_near_guard(void)
{
    volatile char pad[512];
    pad[0] = 1;
    ULONG_PTR sp = (ULONG_PTR)&pad[0];
    ULONG_PTR lim = (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit;
    if (sp > lim + 2048) {
        run_near_guard();
        return;
    }
    /* Now within ~1.5 KiB of StackLimit! Exercise paths that previously had >= 4 KiB stack frames. */
    MEMORY_BASIC_INFORMATION mbi;
    CHECK(VirtualQuery((void *)sp, &mbi, sizeof(mbi)) == sizeof(mbi), "VirtualQuery near guard");

    HANDLE hmap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    CHECK(hmap != NULL, "CreateFileMappingW near guard");
    if (hmap) CloseHandle(hmap);

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    test_ntdll_rtl_and_wnf(ntdll);
    test_msvcrt_write_text();

    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &hk) == ERROR_SUCCESS)
        RegCloseKey(hk);
}

static DWORD WINAPI guard_thread_proc(LPVOID arg)
{
    (void)arg;
    run_near_guard();
    return 0;
}

int main(void)
{
    ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page && noacc_page, "guard pages allocated");

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    CHECK(ntdll != NULL, "ntdll handle");
    if (ntdll) {
        test_ntdll_nls_ext(ntdll);
        test_ntdll_rtl_and_wnf(ntdll);
    }
    test_registry_and_kb_nls();
    test_msvcrt_write_text();

    HANDLE th = CreateThread(NULL, 16384, guard_thread_proc, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION ? 0 : 0, NULL);
    CHECK(th != NULL, "CreateThread guard_thread");
    if (th) {
        CHECK(WaitForSingleObject(th, 15000) == WAIT_OBJECT_0, "guard_thread joined");
        CloseHandle(th);
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(noacc_page, 0, MEM_RELEASE);

    if (fails) {
        printf("TEST_H20_S1_CORE_B_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H20_S1_CORE_B_1440 OK\n");
    return 0;
}
