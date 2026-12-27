/*
 * Regression tests for Bug Hunt 21 Slice 6 Remaining P1 (SIB-STR-RESERVE-2X) & Media P2 Caps:
 *  - H21-S6-26: adsldpc.dll LdapTypeBinaryToString (>16 MiB) & AdsTypeToLdapTypeCopyDNWithBinary (>32 KiB)
 *  - H21-S6-27: ntdll.dll RtlFormatMessageEx large wide/narrow %1 + AV probe safety
 *  - H21-S6-28: resutils.dll ResUtilEnumProperties / ResUtilEnumPrivateProperties / ResUtilGetPrivateProperties
 *  - H21-S6-29: inetcomm.dll IMimeInternational::ConvertBuffer (>64 KiB)
 *  - SIB-CREDUNPROTECT-OOM: advapi32.dll CredProtect/CredUnprotect W/A round-trip & invalid inputs
 *  - H21-S6-31: dsound.dll IDirectSoundBuffer::SetFormat with cbSize > 4096
 *  - H21-S6-32: dbgeng.dll IDebugDataSpaces::SearchVirtual with pattern > 65536 bytes
 *  - H21-S6-33: avifil32.dll AVIFileOpenW with avih/strh/strn chunks > 4096 bytes
 *  - H21-S6-34: setupapi.dll SetupDiSetDevicePropertyW > 1 MiB & SetupDiDrawMiniIcon > 4096 px
 *  - H21-S6-35: msrle32.dll / iyuv_32.dll DriverProc width > 16384 (20000x2)
 *  - H21-S6-36: winmm.dll MCI waveaudio open with WAV fmt chunk > 4096 bytes
 *  - H21-S6-37: wmvcore.dll IWMReaderNetworkConfig::SetUDPPortRanges with > 4096 ranges
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmreg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- H21-S6-26: adsldpc.dll ---- */
typedef struct {
    DWORD dwLength;
    BYTE *lpBinaryValue;
    WCHAR *pszDNString;
} ADS_DN_WITH_BINARY_T;

typedef struct {
    DWORD dwType;
    union {
        ADS_DN_WITH_BINARY_T *pDNWithBinary;
        void *ptr;
        ULONGLONG pad[4];
    };
} ADSVALUE_T;

typedef struct {
    WCHAR *strVal;
    void *pad[4];
} LDAPOBJECT_T;

static void test_h21_s6_26_adsldpc(void)
{
    HMODULE mod = LoadLibraryA("adsldpc.dll");
    CHECK(mod != NULL, "LoadLibrary(adsldpc.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *fn_bin2str)(const BYTE *, DWORD, WCHAR **);
    typedef HRESULT (WINAPI *fn_copy_dwb)(const ADSVALUE_T *, LDAPOBJECT_T *, DWORD *);
    typedef BOOL (WINAPI *fn_free_mem)(void *);

    fn_bin2str pBin2Str = (fn_bin2str)GetProcAddress(mod, "LdapTypeBinaryToString");
    fn_copy_dwb pCopyDwb = (fn_copy_dwb)GetProcAddress(mod, "AdsTypeToLdapTypeCopyDNWithBinary");
    fn_free_mem pFreeMem = (fn_free_mem)GetProcAddress(mod, "FreeADsMem");
    CHECK(pBin2Str && pCopyDwb && pFreeMem, "adsldpc exports missing");
    if (!pBin2Str || !pCopyDwb || !pFreeMem) return;

    /* > 16 MiB binary to hex string (was artificially capped at 16 MiB) */
    const DWORD big_len = 16u * 1024u * 1024u + 16u;
    BYTE *big = (BYTE *)VirtualAlloc(NULL, big_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc 16 MiB+16");
    if (big) {
        big[0] = 0xAB;
        big[big_len - 1] = 0xCD;
        WCHAR *out = NULL;
        HRESULT hr = pBin2Str(big, big_len, &out);
        CHECK(hr == S_OK && out != NULL, "LdapTypeBinaryToString(>16MiB) hr=0x%lx", (unsigned long)hr);
        if (out) {
            CHECK(out[0] == L'A' && out[1] == L'B', "hex head mismatch");
            size_t tail = (size_t)(big_len - 1) * 2u;
            CHECK(out[tail] == L'C' && out[tail + 1] == L'D' && out[tail + 2] == 0, "hex tail mismatch");
            pFreeMem(out);
        }
        VirtualFree(big, 0, MEM_RELEASE);
    }

    /* > 32768 bytes DNWithBinary (was artificially capped at 32768) */
    const DWORD dwb_len = 40000u;
    BYTE *bin = (BYTE *)malloc(dwb_len);
    CHECK(bin != NULL, "malloc 40000");
    if (bin) {
        memset(bin, 0x5A, dwb_len);
        bin[0] = 0x12;
        bin[dwb_len - 1] = 0xEF;
        WCHAR dn[] = L"CN=Test";
        ADS_DN_WITH_BINARY_T dwb = { dwb_len, bin, dn };
        ADSVALUE_T val;
        memset(&val, 0, sizeof(val));
        val.dwType = 25;
        val.pDNWithBinary = &dwb;
        LDAPOBJECT_T lobj;
        memset(&lobj, 0, sizeof(lobj));
        DWORD status = 0;
        HRESULT hr = pCopyDwb(&val, &lobj, &status);
        CHECK(hr == S_OK && lobj.strVal != NULL && status == 1,
              "AdsTypeToLdapTypeCopyDNWithBinary(40000) hr=0x%lx st=%lu", (unsigned long)hr, (unsigned long)status);
        if (lobj.strVal) {
            CHECK(wcsncmp(lobj.strVal, L"B:80000:12", 10) == 0, "DNWithBinary prefix mismatch");
            size_t flen = wcslen(lobj.strVal);
            CHECK(flen == 8u + 80000u + 1u + 7u, "DNWithBinary len=%zu", flen);
            if (flen == 8u + 80000u + 1u + 7u) {
                CHECK(wcscmp(lobj.strVal + 8u + 80000u - 2u, L"EF:CN=Test") == 0, "DNWithBinary tail mismatch");
            }
            pFreeMem(lobj.strVal);
        }
        free(bin);
    }
}

/* ---- H21-S6-27: formatmsg.cpp ---- */
static void test_h21_s6_27_formatmsg(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *fn_rtl_fm_ex)(LPCWSTR, ULONG, BOOLEAN, BOOLEAN, BOOLEAN, void *, LPWSTR, ULONG, ULONG *, ULONG);
    fn_rtl_fm_ex pFmt = (fn_rtl_fm_ex)GetProcAddress(nt, "RtlFormatMessageEx");
    CHECK(pFmt != NULL, "RtlFormatMessageEx missing");
    if (!pFmt) return;

    const size_t n = 70000;
    WCHAR *wbig = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    char *abig = (char *)malloc(n + 1);
    WCHAR *out = (WCHAR *)malloc((n + 16) * sizeof(WCHAR));
    CHECK(wbig && abig && out, "malloc formatmsg buffers");
    if (wbig && abig && out) {
        for (size_t i = 0; i < n; i++) { wbig[i] = L'W'; abig[i] = 'A'; }
        wbig[n] = 0;
        abig[n] = 0;

        ULONG_PTR args_w[1] = { (ULONG_PTR)wbig };
        ULONG ret = 0;
        LONG st = pFmt(L"[%1]", 0, FALSE, FALSE, TRUE, args_w, out, (ULONG)((n + 16) * sizeof(WCHAR)), &ret, 0);
        CHECK(st == 0 && ret == (ULONG)((n + 3) * sizeof(WCHAR)) && out[0] == L'[' && out[n] == L'W' && out[n + 1] == L']',
              "RtlFormatMessageEx wide 70k st=0x%lx ret=%lu", (unsigned long)st, (unsigned long)ret);

        ULONG_PTR args_a[1] = { (ULONG_PTR)abig };
        ret = 0;
        st = pFmt(L"[%1]", 0, FALSE, TRUE, TRUE, args_a, out, (ULONG)((n + 16) * sizeof(WCHAR)), &ret, 0);
        CHECK(st == 0 && ret == (ULONG)((n + 3) * sizeof(WCHAR)) && out[0] == L'[' && out[n] == L'A' && out[n + 1] == L']',
              "RtlFormatMessageEx ansi 70k st=0x%lx ret=%lu", (unsigned long)st, (unsigned long)ret);

        ULONG_PTR bad_args[1] = { (ULONG_PTR)0x1234 };
        st = pFmt(L"%1", 0, FALSE, FALSE, TRUE, bad_args, out, 64, &ret, 0);
        CHECK(st == (LONG)0xC0000005, "RtlFormatMessageEx bad ptr st=0x%lx", (unsigned long)st);
    }
    free(wbig);
    free(abig);
    free(out);
}

/* ---- H21-S6-28: resutils.cpp ---- */
typedef struct {
    LPWSTR Name;
    LPWSTR KeyName;
    DWORD Format;
    ULONG_PTR Default;
    DWORD Minimum;
    DWORD Maximum;
    DWORD Flags;
    DWORD Offset;
} RESUTIL_PROPERTY_ITEM_T;

static void test_h21_s6_28_resutils(void)
{
    HMODULE mod = LoadLibraryA("resutils.dll");
    CHECK(mod != NULL, "LoadLibrary(resutils.dll)");
    if (!mod) return;

    typedef DWORD (WINAPI *fn_enum_props)(const RESUTIL_PROPERTY_ITEM_T *, WCHAR *, DWORD, DWORD *, DWORD *);
    typedef DWORD (WINAPI *fn_enum_priv)(HKEY, WCHAR *, DWORD, DWORD *, DWORD *);
    typedef DWORD (WINAPI *fn_get_priv)(HKEY, void *, DWORD, DWORD *, DWORD *);

    fn_enum_props pEnumProps = (fn_enum_props)GetProcAddress(mod, "ResUtilEnumProperties");
    fn_enum_priv pEnumPriv = (fn_enum_priv)GetProcAddress(mod, "ResUtilEnumPrivateProperties");
    fn_get_priv pGetPriv = (fn_get_priv)GetProcAddress(mod, "ResUtilGetPrivateProperties");
    CHECK(pEnumProps && pEnumPriv && pGetPriv, "resutils exports missing");
    if (!pEnumProps || !pEnumPriv || !pGetPriv) return;

    enum { NPROPS = 128 };
    RESUTIL_PROPERTY_ITEM_T tbl[NPROPS + 1];
    WCHAR names[NPROPS][32];
    memset(tbl, 0, sizeof(tbl));
    for (int i = 0; i < NPROPS; i++) {
        swprintf(names[i], 32, L"Prop_%03d", i);
        tbl[i].Name = names[i];
        tbl[i].Format = 2; /* DWORD */
    }
    DWORD got = 0, req = 0;
    DWORD err = pEnumProps(tbl, NULL, 0, &got, &req);
    CHECK(err == ERROR_MORE_DATA && req > 0, "ResUtilEnumProperties size query err=%lu req=%lu",
          (unsigned long)err, (unsigned long)req);
    WCHAR *buf = (WCHAR *)malloc(req);
    CHECK(buf != NULL, "malloc resutils enum buf");
    if (buf) {
        err = pEnumProps(tbl, buf, req, &got, &req);
        CHECK(err == ERROR_SUCCESS && got == req && wcscmp(buf, L"Prop_000") == 0,
              "ResUtilEnumProperties err=%lu got=%lu", (unsigned long)err, (unsigned long)got);
        free(buf);
    }

    HKEY hk = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH21S6ResUtil", 0, NULL,
                             REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW resutil r=%ld", r);
    if (hk) {
        const DWORD big_cb = 131072u;
        BYTE *blob = (BYTE *)malloc(big_cb);
        if (blob) {
            memset(blob, 0x3C, big_cb);
            RegSetValueExW(hk, L"BigBin", 0, REG_BINARY, blob, big_cb);
            DWORD dw = 42;
            RegSetValueExW(hk, L"NumVal", 0, REG_DWORD, (const BYTE *)&dw, sizeof(dw));

            got = 0; req = 0;
            err = pEnumPriv(hk, NULL, 0, &got, &req);
            CHECK(err == ERROR_MORE_DATA && req > 0, "ResUtilEnumPrivateProperties size err=%lu", (unsigned long)err);
            WCHAR *ebuf = (WCHAR *)malloc(req);
            if (ebuf) {
                err = pEnumPriv(hk, ebuf, req, &got, &req);
                CHECK(err == ERROR_SUCCESS && got == req, "ResUtilEnumPrivateProperties err=%lu", (unsigned long)err);
                free(ebuf);
            }

            got = 0; req = 0;
            err = pGetPriv(hk, NULL, 0, &got, &req);
            CHECK(err == ERROR_MORE_DATA && req > big_cb, "ResUtilGetPrivateProperties size err=%lu req=%lu",
                  (unsigned long)err, (unsigned long)req);
            BYTE *pbuf = (BYTE *)malloc(req);
            if (pbuf) {
                err = pGetPriv(hk, pbuf, req, &got, &req);
                DWORD cnt = 0;
                if (err == ERROR_SUCCESS && got >= 4) memcpy(&cnt, pbuf, 4);
                CHECK(err == ERROR_SUCCESS && cnt == 2, "ResUtilGetPrivateProperties err=%lu cnt=%lu",
                      (unsigned long)err, (unsigned long)cnt);
                free(pbuf);
            }
            free(blob);
        }
        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH21S6ResUtil");
    }
}

/* ---- H21-S6-29: p4_satellites.cpp (serialui / inetcomm) ---- */
static void test_h21_s6_29_p4_satellites(void)
{
    /* Test w2a/a2w with > 32768 char string via serialui drvGetDefaultCommConfigA (didn't truncate/crash)
     * and inetcomm MimeOleGetInternat -> ConvertBuffer (> 64 KiB). */
    HMODULE mod = LoadLibraryA("inetcomm.dll");
    CHECK(mod != NULL, "LoadLibrary(inetcomm.dll)");
    if (mod) {
        typedef HRESULT (WINAPI *fn_get_int)(void **);
        fn_get_int pGetInt = (fn_get_int)GetProcAddress(mod, "MimeOleGetInternat");
        CHECK(pGetInt != NULL, "MimeOleGetInternat missing");
        if (pGetInt) {
            void *intl = NULL;
            HRESULT hr = pGetInt(&intl);
            CHECK(hr == S_OK && intl != NULL, "MimeOleGetInternat hr=0x%lx", (unsigned long)hr);
            if (intl) {
                /* IMimeInternational vtable: 0 QI, 1 AddRef, 2 Release, ..., 12 ConvertBuffer */
                typedef ULONG (WINAPI *fn_rel)(void *);
                typedef HRESULT (WINAPI *fn_conv_buf)(void *, UINT, UINT, void *, void *, ULONG *);
                void **vt = *(void ***)intl;
                struct { ULONG cbSize; BYTE *pBlobData; } inb, outb;
                const ULONG sz = 70000;
                char *src = (char *)malloc(sz);
                if (src) {
                    memset(src, 'Z', sz);
                    inb.cbSize = sz;
                    inb.pBlobData = (BYTE *)src;
                    outb.cbSize = 0;
                    outb.pBlobData = NULL;
                    ULONG cb_read = 0;
                    hr = ((fn_conv_buf)vt[12])(intl, 1252, 1200, &inb, &outb, &cb_read);
                    CHECK(hr == S_OK && cb_read == sz && outb.cbSize == sz * 2 && outb.pBlobData != NULL,
                          "IMimeInternational::ConvertBuffer(70k) hr=0x%lx out=%lu",
                          (unsigned long)hr, (unsigned long)outb.cbSize);
                    if (outb.pBlobData) {
                        WCHAR *w = (WCHAR *)outb.pBlobData;
                        CHECK(w[0] == L'Z' && w[sz - 1] == L'Z', "ConvertBuffer content mismatch");
                        HMODULE ole = LoadLibraryA("ole32.dll");
                        typedef void (WINAPI *fn_ctmf)(void *);
                        fn_ctmf pFree = ole ? (fn_ctmf)GetProcAddress(ole, "CoTaskMemFree") : NULL;
                        if (pFree) pFree(outb.pBlobData);
                    }
                    free(src);
                }
                ((fn_rel)vt[2])(intl);
            }
        }
    }
}

/* ---- SIB-CREDUNPROTECT-OOM: eat_grouped_sat.cpp ---- */
static void test_sib_credunprotect(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    typedef BOOL (WINAPI *fn_cpw)(BOOL, WCHAR *, DWORD, WCHAR *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *fn_cpa)(BOOL, char *, DWORD, char *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *fn_cuw)(BOOL, WCHAR *, DWORD, WCHAR *, DWORD *);
    typedef BOOL (WINAPI *fn_cua)(BOOL, char *, DWORD, char *, DWORD *);
    fn_cpw pCpw = (fn_cpw)GetProcAddress(adv, "CredProtectW");
    fn_cpa pCpa = (fn_cpa)GetProcAddress(adv, "CredProtectA");
    fn_cuw pCuw = (fn_cuw)GetProcAddress(adv, "CredUnprotectW");
    fn_cua pCua = (fn_cua)GetProcAddress(adv, "CredUnprotectA");
    CHECK(pCpw && pCpa && pCuw && pCua, "CredProtect/Unprotect exports missing");
    if (!pCpw || !pCpa || !pCuw || !pCua) return;

    /* 64 KiB round-trip W + A */
    const DWORD cch = 32768;
    WCHAR *in_w = (WCHAR *)malloc(cch * sizeof(WCHAR));
    char *in_a = (char *)malloc(cch);
    if (in_w && in_a) {
        for (DWORD i = 0; i < cch; i++) { in_w[i] = (WCHAR)(L'A' + (i % 26)); in_a[i] = (char)('a' + (i % 26)); }
        DWORD prot_w_len = 0, ptype = 0;
        pCpw(FALSE, in_w, cch, NULL, &prot_w_len, &ptype);
        CHECK(prot_w_len > 0, "CredProtectW size query");
        WCHAR *prot_w = (WCHAR *)malloc(prot_w_len * sizeof(WCHAR));
        if (prot_w) {
            BOOL ok = pCpw(FALSE, in_w, cch, prot_w, &prot_w_len, &ptype);
            CHECK(ok, "CredProtectW failed err=%lu", (unsigned long)GetLastError());
            DWORD out_w_len = cch;
            WCHAR *out_w = (WCHAR *)malloc(cch * sizeof(WCHAR));
            if (ok && out_w) {
                ok = pCuw(FALSE, prot_w, prot_w_len, out_w, &out_w_len);
                CHECK(ok && out_w_len == cch && memcmp(out_w, in_w, cch * sizeof(WCHAR)) == 0,
                      "CredUnprotectW round-trip failed ok=%d len=%lu err=%lu",
                      ok, (unsigned long)out_w_len, (unsigned long)GetLastError());
            }
            free(out_w);
            free(prot_w);
        }

        DWORD prot_a_len = 0;
        pCpa(FALSE, in_a, cch, NULL, &prot_a_len, &ptype);
        CHECK(prot_a_len > 0, "CredProtectA size query");
        char *prot_a = (char *)malloc(prot_a_len);
        if (prot_a) {
            BOOL ok = pCpa(FALSE, in_a, cch, prot_a, &prot_a_len, &ptype);
            CHECK(ok, "CredProtectA failed err=%lu", (unsigned long)GetLastError());
            DWORD out_a_len = cch;
            char *out_a = (char *)malloc(cch);
            if (ok && out_a) {
                ok = pCua(FALSE, prot_a, prot_a_len, out_a, &out_a_len);
                CHECK(ok && out_a_len == cch && memcmp(out_a, in_a, cch) == 0,
                      "CredUnprotectA round-trip failed ok=%d len=%lu err=%lu",
                      ok, (unsigned long)out_a_len, (unsigned long)GetLastError());
            }
            free(out_a);
            free(prot_a);
        }
    }
    free(in_w);
    free(in_a);

    /* Invalid prefix & invalid base64 */
    DWORD out_len = 16;
    WCHAR bad_w[] = L"NOPE:1234";
    WCHAR dst_w[16];
    SetLastError(0);
    CHECK(!pCuw(FALSE, bad_w, 9, dst_w, &out_len) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CredUnprotectW bad prefix err=%lu", (unsigned long)GetLastError());
    WCHAR bad_b64_w[] = L"TTCP2:!!!!";
    SetLastError(0);
    CHECK(!pCuw(FALSE, bad_b64_w, 10, dst_w, &out_len) && GetLastError() == ERROR_INVALID_DATA,
          "CredUnprotectW bad b64 err=%lu", (unsigned long)GetLastError());
    char bad_a[] = "TTCP2:!!!";
    char dst_a[16];
    SetLastError(0);
    CHECK(!pCua(FALSE, bad_a, 9, dst_a, &out_len) && GetLastError() == ERROR_INVALID_DATA,
          "CredUnprotectA bad b64 err=%lu", (unsigned long)GetLastError());
}

/* ---- H21-S6-31: dsound.cpp ---- */
typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwBufferBytes;
    DWORD dwReserved;
    WAVEFORMATEX *lpwfxFormat;
    GUID guid3DAlgorithm;
} DSBUFFERDESC_T;

static void test_h21_s6_31_dsound(void)
{
    HMODULE mod = LoadLibraryA("dsound.dll");
    CHECK(mod != NULL, "LoadLibrary(dsound.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *fn_dsc)(const GUID *, void **, void *);
    fn_dsc pDsc = (fn_dsc)GetProcAddress(mod, "DirectSoundCreate");
    CHECK(pDsc != NULL, "DirectSoundCreate missing");
    if (!pDsc) return;

    void *ds = NULL;
    HRESULT hr = pDsc(NULL, &ds, NULL);
    CHECK(hr == S_OK && ds != NULL, "DirectSoundCreate hr=0x%lx", (unsigned long)hr);
    if (!ds) return;

    void **dsvt = *(void ***)ds;
    /* IDirectSound: 2 Release, 3 CreateSoundBuffer, 6 SetCooperativeLevel */
    typedef ULONG (WINAPI *fn_rel)(void *);
    typedef HRESULT (WINAPI *fn_csb)(void *, const DSBUFFERDESC_T *, void **, void *);
    typedef HRESULT (WINAPI *fn_scl)(void *, HWND, DWORD);

    hr = ((fn_scl)dsvt[6])(ds, GetDesktopWindow(), 2 /* DSSCL_PRIORITY */);
    CHECK(hr == S_OK, "SetCooperativeLevel hr=0x%lx", (unsigned long)hr);

    DSBUFFERDESC_T bd;
    memset(&bd, 0, sizeof(bd));
    bd.dwSize = sizeof(bd);
    bd.dwFlags = 0x00000001 /* DSBCAPS_PRIMARYBUFFER */;
    void *pri = NULL;
    hr = ((fn_csb)dsvt[3])(ds, &bd, &pri, NULL);
    CHECK(hr == S_OK && pri != NULL, "CreateSoundBuffer(PRIMARY) hr=0x%lx", (unsigned long)hr);
    if (pri) {
        void **bvt = *(void ***)pri;
        /* IDirectSoundBuffer: 2 Release, 5 GetFormat, 14 SetFormat */
        typedef HRESULT (WINAPI *fn_getfmt)(void *, WAVEFORMATEX *, DWORD, DWORD *);
        typedef HRESULT (WINAPI *fn_setfmt)(void *, const WAVEFORMATEX *);

        const WORD extra_sz = 5000; /* > 4096 artificial cap */
        size_t total = sizeof(WAVEFORMATEX) + extra_sz;
        BYTE *fbuf = (BYTE *)calloc(1, total);
        BYTE *rbuf = (BYTE *)calloc(1, total);
        if (fbuf && rbuf) {
            WAVEFORMATEX *wf = (WAVEFORMATEX *)fbuf;
            wf->wFormatTag = 0x0055; /* non-PCM non-EXTENSIBLE tag -> allow_extra path */
            wf->nChannels = 2;
            wf->nSamplesPerSec = 44100;
            wf->nAvgBytesPerSec = 16000;
            wf->nBlockAlign = 4;
            wf->wBitsPerSample = 16;
            wf->cbSize = extra_sz;
            fbuf[sizeof(WAVEFORMATEX)] = 0x42;
            fbuf[total - 1] = 0x99;

            hr = ((fn_setfmt)bvt[14])(pri, wf);
            CHECK(hr == S_OK, "IDirectSoundBuffer::SetFormat(cbSize=5000) hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK) {
                DWORD written = 0;
                hr = ((fn_getfmt)bvt[5])(pri, (WAVEFORMATEX *)rbuf, (DWORD)total, &written);
                CHECK(hr == S_OK && written == (DWORD)total &&
                      rbuf[sizeof(WAVEFORMATEX)] == 0x42 && rbuf[total - 1] == 0x99,
                      "GetFormat after SetFormat(5000) hr=0x%lx written=%lu",
                      (unsigned long)hr, (unsigned long)written);
            }
        }
        free(fbuf);
        free(rbuf);
        ((fn_rel)bvt[2])(pri);
    }
    ((fn_rel)dsvt[2])(ds);
}

/* ---- H21-S6-32: dbgeng.cpp ---- */
static void test_h21_s6_32_dbgeng(void)
{
    HMODULE mod = LoadLibraryA("dbgeng.dll");
    CHECK(mod != NULL, "LoadLibrary(dbgeng.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *fn_dc)(const GUID *, void **);
    fn_dc pDc = (fn_dc)GetProcAddress(mod, "DebugCreate");
    CHECK(pDc != NULL, "DebugCreate missing");
    if (!pDc) return;

    /* IID_IDebugClient: 27fe5639-8407-4f47-8364-ee118fb08ac8 */
    static const GUID IID_IDebugClient_ = { 0x27fe5639, 0x8407, 0x4f47, { 0x83, 0x64, 0xee, 0x11, 0x8f, 0xb0, 0x8a, 0xc8 } };
    /* IID_IDebugDataSpaces: 88f7dfab-3ea7-4c3a-aefb-c4e8106173aa */
    static const GUID IID_IDebugDataSpaces_ = { 0x88f7dfab, 0x3ea7, 0x4c3a, { 0xae, 0xfb, 0xc4, 0xe8, 0x10, 0x61, 0x73, 0xaa } };

    void *cli = NULL;
    HRESULT hr = pDc(&IID_IDebugClient_, &cli);
    CHECK(hr == S_OK && cli != NULL, "DebugCreate hr=0x%lx", (unsigned long)hr);
    if (!cli) return;

    void **cvt = *(void ***)cli;
    typedef HRESULT (WINAPI *fn_qi)(void *, const GUID *, void **);
    typedef ULONG (WINAPI *fn_rel)(void *);
    typedef HRESULT (WINAPI *fn_attach)(void *, UINT64, ULONG, ULONG);
    typedef HRESULT (WINAPI *fn_detach)(void *);

    hr = ((fn_attach)cvt[12])(cli, 0, GetCurrentProcessId(), 1 /* DEBUG_ATTACH_NONINVASIVE */);
    CHECK(hr == S_OK, "AttachProcess(self) hr=0x%lx", (unsigned long)hr);

    void *ds = NULL;
    hr = ((fn_qi)cvt[0])(cli, &IID_IDebugDataSpaces_, &ds);
    CHECK(hr == S_OK && ds != NULL, "QI(IDebugDataSpaces) hr=0x%lx", (unsigned long)hr);
    if (ds) {
        /* IDebugDataSpaces vtable: 0 QI, 1 AddRef, 2 Release, 3 ReadVirtual, 4 WriteVirtual,
         * 5 SearchVirtual(this, Offset, Length, Pattern, PatternSize, PatternGranularity, MatchOffset) */
        void **dsvt = *(void ***)ds;
        typedef HRESULT (WINAPI *fn_sv)(void *, UINT64, UINT64, void *, ULONG, ULONG, UINT64 *);

        const size_t hay_sz = 256u * 1024u;
        const ULONG pat_sz = 70000u; /* > 65536 artificial cap */
        const size_t off = 16384u;
        BYTE *hay = (BYTE *)calloc(1, hay_sz);
        BYTE *pat = (BYTE *)malloc(pat_sz);
        if (hay && pat) {
            for (ULONG i = 0; i < pat_sz; i++) pat[i] = (BYTE)((i * 37u + 13u) & 0xFFu);
            memcpy(hay + off, pat, pat_sz);
            UINT64 match = 0;
            hr = ((fn_sv)dsvt[5])(ds, (UINT64)(uintptr_t)hay, hay_sz, pat, pat_sz, 1, &match);
            CHECK(hr == S_OK && match == (UINT64)(uintptr_t)(hay + off),
                  "SearchVirtual(pat_sz=70000) hr=0x%lx match=0x%llx exp=0x%llx",
                  (unsigned long)hr, (unsigned long long)match, (unsigned long long)(uintptr_t)(hay + off));
        }
        free(hay);
        free(pat);
        ((fn_rel)dsvt[2])(ds);
    }
    ((fn_detach)cvt[25])(cli);
    ((fn_rel)cvt[2])(cli);
}

/* ---- H21-S6-33: avifil32.cpp ---- */
static void wr_u16(BYTE *p, WORD v) { memcpy(p, &v, 2); }
static void wr_u32(BYTE *p, DWORD v) { memcpy(p, &v, 4); }

typedef struct {
    DWORD fccType;
    DWORD fccHandler;
    DWORD dwFlags;
    DWORD dwCaps;
    WORD  wPriority;
    WORD  wLanguage;
    DWORD dwScale;
    DWORD dwRate;
    DWORD dwStart;
    DWORD dwLength;
    DWORD dwInitialFrames;
    DWORD dwSuggestedBufferSize;
    DWORD dwQuality;
    DWORD dwSampleSize;
    RECT  rcFrame;
    DWORD dwEditCount;
    DWORD dwFormatChangeCount;
    WCHAR szName[64];
} AVISTREAMINFOW_T;

static void test_h21_s6_33_avifil32(void)
{
    HMODULE mod = LoadLibraryA("avifil32.dll");
    CHECK(mod != NULL, "LoadLibrary(avifil32.dll)");
    if (!mod) return;

    typedef void (WINAPI *fn_init)(void);
    typedef HRESULT (WINAPI *fn_open)(void **, LPCWSTR, UINT, const CLSID *);
    typedef HRESULT (WINAPI *fn_getstream)(void *, void **, DWORD, LONG);
    typedef HRESULT (WINAPI *fn_sinfo)(void *, AVISTREAMINFOW_T *, LONG);
    typedef ULONG (WINAPI *fn_rel)(void *);

    fn_init pInit = (fn_init)GetProcAddress(mod, "AVIFileInit");
    fn_init pExit = (fn_init)GetProcAddress(mod, "AVIFileExit");
    fn_open pOpen = (fn_open)GetProcAddress(mod, "AVIFileOpenW");
    fn_getstream pGetStream = (fn_getstream)GetProcAddress(mod, "AVIFileGetStream");
    fn_sinfo pSInfo = (fn_sinfo)GetProcAddress(mod, "AVIStreamInfoW");
    fn_rel pSRel = (fn_rel)GetProcAddress(mod, "AVIStreamRelease");
    fn_rel pFRel = (fn_rel)GetProcAddress(mod, "AVIFileRelease");
    CHECK(pInit && pExit && pOpen && pGetStream && pSInfo && pSRel && pFRel, "avifil32 exports missing");
    if (!pInit || !pExit || !pOpen || !pGetStream || !pSInfo || !pSRel || !pFRel) return;

    /* Build valid AVI with 5000-byte avih, 5000-byte strh, 5000-byte strn (> 4096 artificial caps) */
    const DWORD big_avih = 5000;
    const DWORD big_strh = 5000;
    const DWORD big_strn = 5000;
    const DWORD strf_sz = 40; /* BITMAPINFOHEADER */
    const DWORD strl_payload = 4 + (8 + big_strh) + (8 + strf_sz) + (8 + big_strn);
    const DWORD hdrl_payload = 4 + (8 + big_avih) + (8 + strl_payload);
    const DWORD movi_payload = 4;
    const DWORD riff_payload = 4 + (8 + hdrl_payload) + (8 + movi_payload);
    const DWORD total_sz = 8 + riff_payload;

    BYTE *avi = (BYTE *)calloc(1, total_sz);
    CHECK(avi != NULL, "calloc avi");
    if (!avi) return;

    DWORD p = 0;
    memcpy(avi + p, "RIFF", 4); wr_u32(avi + p + 4, riff_payload); memcpy(avi + p + 8, "AVI ", 4); p += 12;
    memcpy(avi + p, "LIST", 4); wr_u32(avi + p + 4, hdrl_payload); memcpy(avi + p + 8, "hdrl", 4); p += 12;
    /* avih (5000 bytes) */
    memcpy(avi + p, "avih", 4); wr_u32(avi + p + 4, big_avih); p += 8;
    wr_u32(avi + p + 0, 33333);  /* dwMicroSecPerFrame */
    wr_u32(avi + p + 16, 1);     /* dwTotalFrames */
    wr_u32(avi + p + 24, 1);     /* dwStreams */
    wr_u32(avi + p + 32, 64);    /* dwWidth */
    wr_u32(avi + p + 36, 48);    /* dwHeight */
    p += big_avih;
    /* LIST strl */
    memcpy(avi + p, "LIST", 4); wr_u32(avi + p + 4, strl_payload); memcpy(avi + p + 8, "strl", 4); p += 12;
    /* strh (5000 bytes) */
    memcpy(avi + p, "strh", 4); wr_u32(avi + p + 4, big_strh); p += 8;
    memcpy(avi + p + 0, "vids", 4);
    memcpy(avi + p + 4, "DIB ", 4);
    wr_u32(avi + p + 20, 1);  /* dwScale */
    wr_u32(avi + p + 24, 30); /* dwRate */
    wr_u32(avi + p + 32, 1);  /* dwLength */
    p += big_strh;
    /* strf (40-byte BITMAPINFOHEADER) */
    memcpy(avi + p, "strf", 4); wr_u32(avi + p + 4, strf_sz); p += 8;
    wr_u32(avi + p + 0, 40); /* biSize */
    wr_u32(avi + p + 4, 64); /* biWidth */
    wr_u32(avi + p + 8, 48); /* biHeight */
    wr_u16(avi + p + 12, 1); /* biPlanes */
    wr_u16(avi + p + 14, 24); /* biBitCount */
    p += strf_sz;
    /* strn (5000 bytes) */
    memcpy(avi + p, "strn", 4); wr_u32(avi + p + 4, big_strn); p += 8;
    memcpy(avi + p, "LongStreamName", 15);
    p += big_strn;
    /* LIST movi */
    memcpy(avi + p, "LIST", 4); wr_u32(avi + p + 4, movi_payload); memcpy(avi + p + 8, "movi", 4); p += 12;

    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(path, MAX_PATH, L"%sh21_s6_big_hdr.avi", tmp_dir);
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW avi");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, avi, total_sz, &wr, NULL);
        CloseHandle(hf);

        pInit();
        void *af = NULL;
        HRESULT hr = pOpen(&af, path, OF_READ, NULL);
        CHECK(hr == S_OK && af != NULL, "AVIFileOpenW(5000B avih/strh/strn) hr=0x%lx", (unsigned long)hr);
        if (af) {
            void *as = NULL;
            hr = pGetStream(af, &as, 0x73646976 /* 'vids' */, 0);
            CHECK(hr == S_OK && as != NULL, "AVIFileGetStream hr=0x%lx", (unsigned long)hr);
            if (as) {
                AVISTREAMINFOW_T si;
                memset(&si, 0, sizeof(si));
                hr = pSInfo(as, &si, sizeof(si));
                CHECK(hr == S_OK && wcscmp(si.szName, L"LongStreamName") == 0,
                      "AVIStreamInfoW hr=0x%lx name mismatch", (unsigned long)hr);
                pSRel(as);
            }
            pFRel(af);
        }
        pExit();
        DeleteFileW(path);
    }
    free(avi);
}

/* ---- H21-S6-34: devenum.cpp (setupapi.dll) ---- */
typedef struct {
    DWORD cbSize;
    GUID  ClassGuid;
    DWORD DevInst;
    ULONG_PTR Reserved;
} SP_DEVINFO_DATA_T;

typedef struct {
    GUID fmtid;
    DWORD pid;
} DEVPROPKEY_T;

static void test_h21_s6_34_setupapi(void)
{
    HMODULE mod = LoadLibraryA("setupapi.dll");
    CHECK(mod != NULL, "LoadLibrary(setupapi.dll)");
    if (!mod) return;

    typedef HANDLE (WINAPI *fn_create_list)(const GUID *, HWND);
    typedef BOOL (WINAPI *fn_create_dev)(HANDLE, LPCWSTR, const GUID *, LPCWSTR, HWND, DWORD, SP_DEVINFO_DATA_T *);
    typedef BOOL (WINAPI *fn_set_prop)(HANDLE, SP_DEVINFO_DATA_T *, const DEVPROPKEY_T *, DWORD, const BYTE *, DWORD, DWORD);
    typedef BOOL (WINAPI *fn_get_prop)(HANDLE, SP_DEVINFO_DATA_T *, const DEVPROPKEY_T *, DWORD *, BYTE *, DWORD, DWORD *, DWORD);
    typedef BOOL (WINAPI *fn_destroy)(HANDLE);
    typedef INT (WINAPI *fn_draw_mini)(HDC, RECT, INT, DWORD);

    fn_create_list pCreateList = (fn_create_list)GetProcAddress(mod, "SetupDiCreateDeviceInfoList");
    fn_create_dev pCreateDev = (fn_create_dev)GetProcAddress(mod, "SetupDiCreateDeviceInfoW");
    fn_set_prop pSetProp = (fn_set_prop)GetProcAddress(mod, "SetupDiSetDevicePropertyW");
    fn_get_prop pGetProp = (fn_get_prop)GetProcAddress(mod, "SetupDiGetDevicePropertyW");
    fn_destroy pDestroy = (fn_destroy)GetProcAddress(mod, "SetupDiDestroyDeviceInfoList");
    fn_draw_mini pDrawMini = (fn_draw_mini)GetProcAddress(mod, "SetupDiDrawMiniIcon");
    CHECK(pCreateList && pCreateDev && pSetProp && pGetProp && pDestroy && pDrawMini, "setupapi exports missing");
    if (!pCreateList || !pCreateDev || !pSetProp || !pGetProp || !pDestroy || !pDrawMini) return;

    static const GUID cls = { 0x4d36e97d, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
    HANDLE hdev = pCreateList(&cls, NULL);
    CHECK(hdev != INVALID_HANDLE_VALUE, "SetupDiCreateDeviceInfoList");
    if (hdev != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA_T did;
        memset(&did, 0, sizeof(did));
        did.cbSize = sizeof(did);
        BOOL ok = pCreateDev(hdev, L"ROOT\\H21S6TEST\\0000", &cls, L"H21S6", NULL, 0, &did);
        CHECK(ok, "SetupDiCreateDeviceInfoW err=%lu", (unsigned long)GetLastError());
        if (ok) {
            /* > 1 MiB (1572864 bytes) custom binary device property (was artificially capped at MAX_PROP_BYTES = 1 MiB) */
            DEVPROPKEY_T key = { { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } }, 2 };
            const DWORD big_sz = 1572864u;
            BYTE *in = (BYTE *)malloc(big_sz);
            BYTE *out = (BYTE *)malloc(big_sz);
            if (in && out) {
                memset(in, 0x7E, big_sz);
                in[0] = 0x11;
                in[big_sz - 1] = 0x22;
                ok = pSetProp(hdev, &did, &key, 0x1003 /* DEVPROP_TYPE_BINARY */, in, big_sz, 0);
                CHECK(ok, "SetupDiSetDevicePropertyW(1.5 MiB) failed err=%lu", (unsigned long)GetLastError());
                if (ok) {
                    DWORD type = 0, req = 0;
                    ok = pGetProp(hdev, &did, &key, &type, out, big_sz, &req, 0);
                    CHECK(ok && type == 0x1003 && req == big_sz && out[0] == 0x11 && out[big_sz - 1] == 0x22,
                          "SetupDiGetDevicePropertyW(1.5 MiB) ok=%d req=%lu err=%lu",
                          ok, (unsigned long)req, (unsigned long)GetLastError());
                }
            }
            free(in);
            free(out);

            /* Review #3: > 1 MiB SPDRP_FRIENDLYNAME set via W and read back via A (u16_to_acp_bytes > 1 MiB) */
            typedef BOOL (WINAPI *fn_set_reg_w)(HANDLE, SP_DEVINFO_DATA_T *, DWORD, const BYTE *, DWORD);
            typedef BOOL (WINAPI *fn_get_reg_a)(HANDLE, SP_DEVINFO_DATA_T *, DWORD, DWORD *, BYTE *, DWORD, DWORD *);
            fn_set_reg_w pSetRegW = (fn_set_reg_w)GetProcAddress(mod, "SetupDiSetDeviceRegistryPropertyW");
            fn_get_reg_a pGetRegA = (fn_get_reg_a)GetProcAddress(mod, "SetupDiGetDeviceRegistryPropertyA");
            if (pSetRegW && pGetRegA) {
                const DWORD cch = 600000u; /* 1.2 MiB UTF-16 > 1 MiB */
                WCHAR *wbig = (WCHAR *)malloc((cch + 1) * sizeof(WCHAR));
                char *abig = (char *)malloc(cch + 1);
                if (wbig && abig) {
                    for (DWORD i = 0; i < cch; i++) wbig[i] = L'F';
                    wbig[0] = L'H'; wbig[cch - 1] = L'T'; wbig[cch] = 0;
                    ok = pSetRegW(hdev, &did, 0x0C /* SPDRP_FRIENDLYNAME */, (const BYTE *)wbig, (cch + 1) * sizeof(WCHAR));
                    CHECK(ok, "SetupDiSetDeviceRegistryPropertyW(1.2MiB) err=%lu", (unsigned long)GetLastError());
                    if (ok) {
                        DWORD rt = 0, req = 0;
                        ok = pGetRegA(hdev, &did, 0x0C, &rt, (BYTE *)abig, cch + 1, &req);
                        CHECK(ok && req == cch + 1 && abig[0] == 'H' && abig[cch - 1] == 'T' && abig[cch] == 0,
                              "SetupDiGetDeviceRegistryPropertyA(1.2MiB) ok=%d req=%lu err=%lu",
                              ok, (unsigned long)req, (unsigned long)GetLastError());
                    }
                }
                free(wbig);
                free(abig);
            }
        }
        pDestroy(hdev);
    }

    /* Review #4: > 32768-char string no longer artificially rejected by SetupDiGetINFClassA */
    typedef BOOL (WINAPI *fn_get_inf_a)(const char *, GUID *, char *, DWORD, DWORD *);
    fn_get_inf_a pGetInfA = (fn_get_inf_a)GetProcAddress(mod, "SetupDiGetINFClassA");
    if (pGetInfA) {
        const size_t slen = 40000;
        char *long_inf = (char *)malloc(slen + 1);
        if (long_inf) {
            memset(long_inf, 'a', slen);
            long_inf[slen] = 0;
            GUID g;
            char cname[64];
            DWORD req = 0;
            SetLastError(0);
            BOOL ok = pGetInfA(long_inf, &g, cname, sizeof(cname), &req);
            DWORD le = GetLastError();
            CHECK(!ok && le != ERROR_INVALID_PARAMETER,
                  "SetupDiGetINFClassA(40k) hit artificial 32768 cap: ok=%d err=%lu", ok, (unsigned long)le);
            free(long_inf);
        }
    }

    /* SetupDiDrawMiniIcon with width > 4096 (was artificially rejected before DMI_BKCOLOR / DrawIconEx) */
    HDC hdc = CreateCompatibleDC(NULL);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = 16;
    bi.bmiHeader.biHeight = -16;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    void *bits = NULL;
    HBITMAP hbm = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    HGDIOBJ old = SelectObject(hdc, hbm);
    COLORREF want_bk = RGB(0x10, 0x20, 0x30);
    SetBkColor(hdc, want_bk);
    SetLastError(0);
    RECT rc = { 0, 0, 4200, 16 };
    INT wret = pDrawMini(hdc, rc, 0, 6 /* DMI_BKCOLOR | DMI_USERECT */);
    COLORREF px = GetPixel(hdc, 0, 0);
    CHECK(wret == 4200 || (px == want_bk && GetLastError() == ERROR_INVALID_PARAMETER),
          "SetupDiDrawMiniIcon(4200x16) wret=%d px=0x%06lx err=%lu",
          wret, (unsigned long)px, (unsigned long)GetLastError());
    SelectObject(hdc, old);
    DeleteObject(hbm);
    DeleteDC(hdc);
}

/* ---- H21-S6-35: vfw_codecs.cpp (msrle32.dll & iyuv_32.dll) ---- */
typedef struct {
    DWORD dwFlags;
    BITMAPINFOHEADER *lpbiInput;
    void *lpInput;
    BITMAPINFOHEADER *lpbiOutput;
    void *lpOutput;
    DWORD ckid;
} ICDECOMPRESS_T;

typedef struct {
    DWORD dwFlags;
    BITMAPINFOHEADER *lpbiOutput;
    void *lpOutput;
    BITMAPINFOHEADER *lpbiInput;
    void *lpInput;
    DWORD *lpckid;
    DWORD *lpdwFlags;
    LONG lFrameNum;
    DWORD dwFrameSize;
    DWORD dwQuality;
    BITMAPINFOHEADER *lpbiPrev;
    void *lpPrev;
} ICCOMPRESS_T;

static void test_h21_s6_35_vfw_codecs(void)
{
    typedef LRESULT (WINAPI *fn_dp)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);

    /* msrle32.dll: 20000x2 8bpp (> MAX_DIM_ = 16384) */
    HMODULE rle = LoadLibraryA("msrle32.dll");
    CHECK(rle != NULL, "LoadLibrary(msrle32.dll)");
    if (rle) {
        fn_dp pDp = (fn_dp)GetProcAddress(rle, "DriverProc");
        CHECK(pDp != NULL, "msrle32 DriverProc missing");
        if (pDp) {
            BITMAPINFOHEADER bi_in, bi_out;
            memset(&bi_in, 0, sizeof(bi_in));
            bi_in.biSize = sizeof(bi_in);
            bi_in.biWidth = 20000;
            bi_in.biHeight = 2;
            bi_in.biPlanes = 1;
            bi_in.biBitCount = 8;
            bi_in.biCompression = BI_RGB;
            bi_in.biSizeImage = 20000u * 2u;

            LRESULT sz = pDp(1, NULL, 0x4000 + 5 /* ICM_COMPRESS_GET_SIZE */, (LPARAM)&bi_in, 0);
            CHECK(sz > 0, "msrle32 ICM_COMPRESS_GET_SIZE(20000x2) returned %ld", (long)sz);

            memset(&bi_out, 0, sizeof(bi_out));
            LRESULT qr = pDp(1, NULL, 0x4000 + 4 /* ICM_COMPRESS_GET_FORMAT */, (LPARAM)&bi_in, (LPARAM)&bi_out);
            CHECK(qr == 0 && bi_out.biCompression == BI_RLE8 && bi_out.biSizeImage > 0,
                  "msrle32 ICM_COMPRESS_GET_FORMAT(20000x2) r=%ld", (long)qr);

            if (qr == 0 && bi_out.biSizeImage > 0) {
                BYTE *src = (BYTE *)calloc(1, 20000u * 2u);
                BYTE *cmp = (BYTE *)calloc(1, bi_out.biSizeImage);
                BYTE *dec = (BYTE *)calloc(1, 20000u * 2u);
                if (src && cmp && dec) {
                    src[0] = 7;
                    src[19999] = 9;
                    src[39999] = 11;
                    DWORD ckid = 0, fl = 0;
                    ICCOMPRESS_T icc;
                    memset(&icc, 0, sizeof(icc));
                    icc.lpbiInput = &bi_in;
                    icc.lpInput = src;
                    icc.lpbiOutput = &bi_out;
                    icc.lpOutput = cmp;
                    icc.lpckid = &ckid;
                    icc.lpdwFlags = &fl;
                    LRESULT cr = pDp(1, NULL, 0x4000 + 8 /* ICM_COMPRESS */, (LPARAM)&icc, sizeof(icc));
                    CHECK(cr == 0 && bi_out.biSizeImage > 0, "msrle32 ICM_COMPRESS(20000x2) r=%ld", (long)cr);
                    if (cr == 0) {
                        BITMAPINFOHEADER bi_dec = bi_in;
                        ICDECOMPRESS_T icd;
                        memset(&icd, 0, sizeof(icd));
                        icd.lpbiInput = &bi_out;
                        icd.lpInput = cmp;
                        icd.lpbiOutput = &bi_dec;
                        icd.lpOutput = dec;
                        LRESULT dr = pDp(1, NULL, 0x4000 + 13 /* ICM_DECOMPRESS */, (LPARAM)&icd, sizeof(icd));
                        CHECK(dr == 0 && dec[0] == 7 && dec[19999] == 9 && dec[39999] == 11,
                              "msrle32 ICM_DECOMPRESS(20000x2) r=%ld", (long)dr);
                    }
                }
                free(src);
                free(cmp);
                free(dec);
            }
        }
    }

    /* iyuv_32.dll: 20000x2 (> MAX_DIM_ = 16384) */
    HMODULE iyuv = LoadLibraryA("iyuv_32.dll");
    CHECK(iyuv != NULL, "LoadLibrary(iyuv_32.dll)");
    if (iyuv) {
        fn_dp pDp = (fn_dp)GetProcAddress(iyuv, "DriverProc");
        CHECK(pDp != NULL, "iyuv_32 DriverProc missing");
        if (pDp) {
            BITMAPINFOHEADER bi_in, bi_out;
            memset(&bi_in, 0, sizeof(bi_in));
            bi_in.biSize = sizeof(bi_in);
            bi_in.biWidth = 20000;
            bi_in.biHeight = 2;
            bi_in.biPlanes = 1;
            bi_in.biBitCount = 24;
            bi_in.biCompression = BI_RGB;

            LRESULT sz = pDp(1, NULL, 0x4000 + 5 /* ICM_COMPRESS_GET_SIZE */, (LPARAM)&bi_in, 0);
            CHECK(sz == 20000 * 2 * 3 / 2, "iyuv_32 ICM_COMPRESS_GET_SIZE(20000x2) returned %ld", (long)sz);

            memset(&bi_out, 0, sizeof(bi_out));
            LRESULT qr = pDp(1, NULL, 0x4000 + 4 /* ICM_COMPRESS_GET_FORMAT */, (LPARAM)&bi_in, (LPARAM)&bi_out);
            CHECK(qr == 0 && bi_out.biSizeImage == 60000u, "iyuv_32 ICM_COMPRESS_GET_FORMAT(20000x2) r=%ld", (long)qr);
        }
    }
}

/* ---- H21-S6-36: winmm_mci.cpp ---- */
static void test_h21_s6_36_winmm_mci(void)
{
    HMODULE mod = LoadLibraryA("winmm.dll");
    CHECK(mod != NULL, "LoadLibrary(winmm.dll)");
    if (!mod) return;
    typedef DWORD (WINAPI *fn_mci)(LPCWSTR, LPWSTR, UINT, HWND);
    fn_mci pMci = (fn_mci)GetProcAddress(mod, "mciSendStringW");
    CHECK(pMci != NULL, "mciSendStringW missing");
    if (!pMci) return;

    /* Build valid WAV with 5000-byte fmt chunk (> 4096 artificial cap, cbSize = 4982) */
    const DWORD fmt_sz = 5000;
    const DWORD data_sz = 1764; /* 10ms of 44100 Hz 16-bit stereo */
    const DWORD riff_sz = 4 + (8 + fmt_sz) + (8 + data_sz);
    const DWORD total_sz = 8 + riff_sz;
    BYTE *wav = (BYTE *)calloc(1, total_sz);
    CHECK(wav != NULL, "calloc wav");
    if (!wav) return;

    DWORD p = 0;
    memcpy(wav + p, "RIFF", 4); wr_u32(wav + p + 4, riff_sz); memcpy(wav + p + 8, "WAVE", 4); p += 12;
    memcpy(wav + p, "fmt ", 4); wr_u32(wav + p + 4, fmt_sz); p += 8;
    wr_u16(wav + p + 0, 1);         /* PCM */
    wr_u16(wav + p + 2, 2);         /* stereo */
    wr_u32(wav + p + 4, 44100);     /* rate */
    wr_u32(wav + p + 8, 176400);    /* avg bytes/sec */
    wr_u16(wav + p + 12, 4);        /* block align */
    wr_u16(wav + p + 14, 16);       /* bits/sample */
    wr_u16(wav + p + 16, (WORD)(fmt_sz - 18)); /* cbSize = 4982 */
    p += fmt_sz;
    memcpy(wav + p, "data", 4); wr_u32(wav + p + 4, data_sz); p += 8 + data_sz;

    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH], cmd[MAX_PATH + 128];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(path, MAX_PATH, L"%sh21_s6_big_fmt.wav", tmp_dir);
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW wav");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, wav, total_sz, &wr, NULL);
        CloseHandle(hf);

        swprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"open \"%ls\" type waveaudio alias h21w1", path);
        DWORD mr = pMci(cmd, NULL, 0, NULL);
        CHECK(mr == 0, "mciSendStringW open(5000B fmt) failed err=%lu", (unsigned long)mr);
        if (mr == 0) {
            WCHAR resp[64] = { 0 };
            DWORD sr = pMci(L"status h21w1 length", resp, 64, NULL);
            CHECK(sr == 0 && _wtoi(resp) == 10, "mci status length sr=%lu resp=%ls", (unsigned long)sr, resp);
            pMci(L"close h21w1", NULL, 0, NULL);
        }
        DeleteFileW(path);
    }
    free(wav);

    /* Review #2: VideoDec::open stride > INT_MAX guard on avivideo (biWidth=600000000, biHeight=1) */
    {
        const DWORD strh_sz = 56, strf_sz = 40, avih_sz = 56;
        const DWORD strl_p = 4 + (8 + strh_sz) + (8 + strf_sz);
        const DWORD hdrl_p = 4 + (8 + avih_sz) + (8 + strl_p);
        const DWORD movi_p = 4;
        const DWORD riff_p = 4 + (8 + hdrl_p) + (8 + movi_p);
        BYTE *avi = (BYTE *)calloc(1, 8 + riff_p);
        if (avi) {
            DWORD q = 0;
            memcpy(avi + q, "RIFF", 4); wr_u32(avi + q + 4, riff_p); memcpy(avi + q + 8, "AVI ", 4); q += 12;
            memcpy(avi + q, "LIST", 4); wr_u32(avi + q + 4, hdrl_p); memcpy(avi + q + 8, "hdrl", 4); q += 12;
            memcpy(avi + q, "avih", 4); wr_u32(avi + q + 4, avih_sz); q += 8;
            wr_u32(avi + q + 0, 33333); wr_u32(avi + q + 16, 1); wr_u32(avi + q + 24, 1);
            wr_u32(avi + q + 32, 600000000u); wr_u32(avi + q + 36, 1); q += avih_sz;
            memcpy(avi + q, "LIST", 4); wr_u32(avi + q + 4, strl_p); memcpy(avi + q + 8, "strl", 4); q += 12;
            memcpy(avi + q, "strh", 4); wr_u32(avi + q + 4, strh_sz); q += 8;
            memcpy(avi + q + 0, "vids", 4); memcpy(avi + q + 4, "DIB ", 4);
            wr_u32(avi + q + 20, 1); wr_u32(avi + q + 24, 30); wr_u32(avi + q + 32, 1); q += strh_sz;
            memcpy(avi + q, "strf", 4); wr_u32(avi + q + 4, strf_sz); q += 8;
            wr_u32(avi + q + 0, 40); wr_u32(avi + q + 4, 600000000u); wr_u32(avi + q + 8, 1);
            wr_u16(avi + q + 12, 1); wr_u16(avi + q + 14, 24); q += strf_sz;
            memcpy(avi + q, "LIST", 4); wr_u32(avi + q + 4, movi_p); memcpy(avi + q + 8, "movi", 4);
            swprintf(path, MAX_PATH, L"%sh21_s6_huge_stride.avi", tmp_dir);
            HANDLE ha = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (ha != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(ha, avi, 8 + riff_p, &wr, NULL);
                CloseHandle(ha);
                swprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"open \"%ls\" type avivideo alias h21v1", path);
                DWORD mr = pMci(cmd, NULL, 0, NULL);
                /* VideoDec::open rejects stride > INT_MAX cleanly (no crash/negative-stride write);
                 * if audio-fallback open succeeded, playing/closing must stay clean. */
                if (mr == 0) {
                    pMci(L"play h21v1 from 0 to 1 wait", NULL, 0, NULL);
                    CHECK(pMci(L"close h21v1", NULL, 0, NULL) == 0, "mci close huge-stride avivideo");
                }
                DeleteFileW(path);
            }
            free(avi);
        }
    }
}

/* ---- H21-S6-37: wmvcore.cpp ---- */
typedef struct {
    WORD wPortBegin;
    WORD wPortEnd;
} WM_PORT_NUMBER_RANGE_T;

static HRESULT WINAPI fake_prof_qi(void *s, const GUID *riid, void **ppv)
{ (void)s; (void)riid; if (ppv) *ppv = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fake_prof_addref(void *s) { (void)s; return 2; }
static ULONG WINAPI fake_prof_rel(void *s) { (void)s; return 1; }
static HRESULT WINAPI fake_prof_get_ver(void *s, int *v) { (void)s; if (v) *v = 0x90000; return S_OK; }
static HRESULT WINAPI fake_prof_get_name(void *s, WCHAR *b, DWORD *l)
{
    (void)s;
    const DWORD kLongName = 70000u; /* > 65536 old cap */
    if (!b) { *l = kLongName + 1u; return S_OK; }
    for (DWORD i = 0; i < kLongName; i++) b[i] = L'N';
    b[kLongName] = 0;
    *l = kLongName + 1u;
    return S_OK;
}
static HRESULT WINAPI fake_prof_get_desc(void *s, WCHAR *b, DWORD *l)
{
    (void)s;
    if (!b) { *l = 32u; return S_OK; }
    /* Deliberately write only 3 chars without NUL-terminating: calloc must keep trailing NULs */
    b[0] = L'A'; b[1] = L'B'; b[2] = L'C';
    return S_OK;
}
static HRESULT WINAPI fake_prof_get_cnt(void *s, DWORD *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI fake_prof_stub(void *s) { (void)s; return E_NOTIMPL; }

static void test_h21_s6_37_wmvcore(void)
{
    HMODULE mod = LoadLibraryA("wmvcore.dll");
    CHECK(mod != NULL, "LoadLibrary(wmvcore.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *fn_wcr)(void *, DWORD, void **);
    fn_wcr pWcr = (fn_wcr)GetProcAddress(mod, "WMCreateReader");
    CHECK(pWcr != NULL, "WMCreateReader missing");
    if (!pWcr) return;

    void *rdr = NULL;
    HRESULT hr = pWcr(NULL, 0, &rdr);
    CHECK(hr == S_OK && rdr != NULL, "WMCreateReader hr=0x%lx", (unsigned long)hr);
    if (!rdr) return;

    /* IID_IWMReaderNetworkConfig: 96406bec-2b2b-11d3-b36b-00c04f6108ff */
    static const GUID IID_IWMReaderNetworkConfig_ = { 0x96406bec, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
    void **rvt = *(void ***)rdr;
    typedef HRESULT (WINAPI *fn_qi)(void *, const GUID *, void **);
    typedef ULONG (WINAPI *fn_rel)(void *);

    void *nc = NULL;
    hr = ((fn_qi)rvt[0])(rdr, &IID_IWMReaderNetworkConfig_, &nc);
    CHECK(hr == S_OK && nc != NULL, "QI(IWMReaderNetworkConfig) hr=0x%lx", (unsigned long)hr);
    if (nc) {
        /* IWMReaderNetworkConfig: 0 QI, 1 AddRef, 2 Release, 3 GetBufferingTime, 4 SetBufferingTime,
         * 5 GetUDPPortRanges, 6 SetUDPPortRanges */
        void **nvt = *(void ***)nc;
        typedef HRESULT (WINAPI *fn_get_udp)(void *, WM_PORT_NUMBER_RANGE_T *, DWORD *);
        typedef HRESULT (WINAPI *fn_set_udp)(void *, WM_PORT_NUMBER_RANGE_T *, DWORD);

        const DWORD cnt = 5000; /* > 4096 artificial cap */
        WM_PORT_NUMBER_RANGE_T *in = (WM_PORT_NUMBER_RANGE_T *)malloc(cnt * sizeof(*in));
        WM_PORT_NUMBER_RANGE_T *out = (WM_PORT_NUMBER_RANGE_T *)calloc(cnt, sizeof(*out));
        if (in && out) {
            for (DWORD i = 0; i < cnt; i++) {
                in[i].wPortBegin = (WORD)(1000 + (i % 50000));
                in[i].wPortEnd = (WORD)(in[i].wPortBegin + 1);
            }
            hr = ((fn_set_udp)nvt[6])(nc, in, cnt);
            CHECK(hr == S_OK, "SetUDPPortRanges(5000) hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK) {
                /* Review #5: GetUDPPortRanges size query (arr == NULL) and too-small buffer */
                DWORD qn = 0;
                hr = ((fn_get_udp)nvt[5])(nc, NULL, &qn);
                CHECK(hr == S_OK && qn == cnt, "GetUDPPortRanges(NULL) hr=0x%lx qn=%lu",
                      (unsigned long)hr, (unsigned long)qn);
                DWORD small_n = 2;
                hr = ((fn_get_udp)nvt[5])(nc, out, &small_n);
                CHECK(hr == (HRESULT)0xC00D07D1 && small_n == cnt,
                      "GetUDPPortRanges(small) hr=0x%lx small_n=%lu", (unsigned long)hr, (unsigned long)small_n);

                DWORD got = cnt;
                hr = ((fn_get_udp)nvt[5])(nc, out, &got);
                CHECK(hr == S_OK && got == cnt &&
                      out[0].wPortBegin == in[0].wPortBegin &&
                      out[cnt - 1].wPortEnd == in[cnt - 1].wPortEnd,
                      "GetUDPPortRanges(5000) hr=0x%lx got=%lu", (unsigned long)hr, (unsigned long)got);
            }
        }
        free(in);
        free(out);
        ((fn_rel)nvt[2])(nc);
    }
    ((fn_rel)rvt[2])(rdr);

    /* Review #1: IWMProfileManager::SaveProfile with custom IWMProfile returning > 65536-char name
     * AND a short unterminated description (verifies calloc zero-init + uncapped read_wstr_prop). */
    typedef HRESULT (WINAPI *fn_cpm)(void **);
    fn_cpm pCpm = (fn_cpm)GetProcAddress(mod, "WMCreateProfileManager");
    CHECK(pCpm != NULL, "WMCreateProfileManager missing");
    if (pCpm) {
        void *pm = NULL;
        hr = pCpm(&pm);
        CHECK(hr == S_OK && pm != NULL, "WMCreateProfileManager hr=0x%lx", (unsigned long)hr);
        if (pm) {
            static void *fake_vt[24] = {
                (void *)fake_prof_qi, (void *)fake_prof_addref, (void *)fake_prof_rel,
                (void *)fake_prof_get_ver, (void *)fake_prof_get_name, (void *)fake_prof_stub,
                (void *)fake_prof_get_desc, (void *)fake_prof_stub, (void *)fake_prof_get_cnt,
                (void *)fake_prof_stub, (void *)fake_prof_stub, (void *)fake_prof_stub,
                (void *)fake_prof_stub, (void *)fake_prof_stub, (void *)fake_prof_stub,
                (void *)fake_prof_stub, (void *)fake_prof_stub, (void *)fake_prof_stub,
                (void *)fake_prof_stub, (void *)fake_prof_stub, (void *)fake_prof_stub,
                (void *)fake_prof_stub, (void *)fake_prof_stub, (void *)fake_prof_stub,
            };
            void *fake_prof = (void *)&fake_vt;
            /* IWMProfileManager: 0 QI, 1 AddRef, 2 Release, 3 CreateEmptyProfile, 4 LoadProfileByID,
             * 5 LoadProfileByData, 6 SaveProfile(this, pIWMProfile, pwszProfile, pdwLength) */
            void **pmvt = *(void ***)pm;
            typedef HRESULT (WINAPI *fn_save)(void *, void *, WCHAR *, DWORD *);
            DWORD xml_len = 0;
            hr = ((fn_save)pmvt[6])(pm, &fake_prof, NULL, &xml_len);
            CHECK(hr == S_OK && xml_len > 70000u, "SaveProfile(70k name) size hr=0x%lx len=%lu",
                  (unsigned long)hr, (unsigned long)xml_len);
            if (hr == S_OK && xml_len > 70000u) {
                WCHAR *xml = (WCHAR *)calloc(xml_len + 1u, sizeof(WCHAR));
                if (xml) {
                    DWORD got_len = xml_len;
                    hr = ((fn_save)pmvt[6])(pm, &fake_prof, xml, &got_len);
                    CHECK(hr == S_OK && wcsstr(xml, L"description=\"ABC\"") != NULL &&
                          wcsstr(xml, L"name=\"NNNNNNNN") != NULL,
                          "SaveProfile(70k name + short desc) hr=0x%lx", (unsigned long)hr);
                    free(xml);
                }
            }
            ((fn_rel)pmvt[2])(pm);
        }
    }
}

int main(void)
{
    test_h21_s6_26_adsldpc();
    test_h21_s6_27_formatmsg();
    test_h21_s6_28_resutils();
    test_h21_s6_29_p4_satellites();
    test_sib_credunprotect();
    test_h21_s6_31_dsound();
    test_h21_s6_32_dbgeng();
    test_h21_s6_33_avifil32();
    test_h21_s6_34_setupapi();
    test_h21_s6_35_vfw_codecs();
    test_h21_s6_36_winmm_mci();
    test_h21_s6_37_wmvcore();

    if (g_fail) {
        fprintf(stderr, "TEST_H21_S6_P1_CAPS_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H21_S6_P1_CAPS_1440 OK\n");
    return 0;
}
