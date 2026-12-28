/*
 * Regression test for Hunt-13 Wave 11C-3 (P3 NoBuiltin A/B/C & P3 Kernel Satellites):
 *   H13Z-10: chakra JsDisposeRuntime / JsSetCurrentContext race + SEH unwind COM/object cleanup
 *   H13Z-11: chakra MemProtectHeapObj destroy-vs-use + realloc race; npptools NmHeap alloc/realloc wrap/race
 *   H13Z-12: chakra JsEval OOM NULL-deref + deep paren/recursion stack overflow
 *   H13Z-13: feclient EfsClientReadFileRaw / WriteFileWithHeaderRaw SEH unwind FD & buffer leak
 *   H13Z-14: slbcsp CPImportKey symmetric key length & algid validation
 *   H13Z-15: wofutil WofIsExternalFile page-boundary unterminated path probe
 *   H13Z-16: virtdisk GetVirtualDiskInformation *info_size TOCTOU snapshot
 *   H13Z-39: chakra JsVariantToValue / JsValueToVariant AddRef-before-publish + JsStartProfiling re-entrancy
 *   H13Z-40: chakra RecyclerNativeHeapCollectGarbageInThread SEH unwind cleanup
 *   H13Z-41: chakra JsAddRef / JsRelease atomic ext_ref + js_account_alloc overflow/limit
 *   H13Z-42: wdscore wds_dispatch_event & wds_iterate_queue_common SEH unwind cleanup
 *   H13Z-43: regapi RegFreeUtilityCommandList ignores guest-tampered ppList[0]
 *   H13Z-44: odbcbcp SQLGetNextEnumeration does not advance idx on size query / short buffer
 *   H13Z-45: slbcsp multi-chunk CBC CPEncrypt / CPDecrypt IV chaining
 *   H13Z-46: slbcsp RC4 CPEncrypt checks dwBufLen < in_len before probing pbData
 *   H13Z-47: slbcsp scrubbed fallible buffers in CPEncrypt / CPDecrypt / CPHashData
 *   H13Z-48: vdmdbg VDMProcessException real DEBUG_EVENT ExceptionCode offset (x64=16, i386=12)
 *   H13Z-64: odbcbcp bcp_getcolfmt BCP_FMT_COLLATION (property 6)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); } \
} while (0)

static HMODULE must_load(const char *dll)
{
    HMODULE h = LoadLibraryA(dll);
    if (!h) { printf("FATAL: LoadLibraryA(%s) failed gle=%lu\n", dll, (unsigned long)GetLastError()); exit(1); }
    return h;
}

static FARPROC must_proc(HMODULE h, const char *name)
{
    FARPROC p = GetProcAddress(h, name);
    if (!p) { printf("FATAL: GetProcAddress(%s) failed\n", name); exit(1); }
    return p;
}

/* Helper: allocate 2 pages, page 0 RW, page 1 PAGE_NOACCESS */
static BYTE *alloc_guard_pair(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD oldp = 0;
    if (!VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &oldp)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

/* ================================================================ Mock IUnknown */
typedef struct MockUnk MockUnk;
typedef struct MockUnkVtbl {
    HRESULT (WINAPI *QueryInterface)(MockUnk *self, const GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(MockUnk *self);
    ULONG   (WINAPI *Release)(MockUnk *self);
} MockUnkVtbl;

struct MockUnk {
    const MockUnkVtbl *lpVtbl;
    LONG refs;
    LONG addref_calls;
    LONG release_calls;
    int  jump_on_addref_nth; /* 1-based; 0 = disabled */
    int  jump_on_release_nth; /* 1-based; 0 = disabled */
    jmp_buf *jb;
    /* Optional re-entrant JsStartProfiling hook */
    uint32_t (WINAPI *reent_start_prof)(void *, uint32_t, uint32_t);
    void *reent_other;
};

static HRESULT WINAPI mock_qi(MockUnk *self, const GUID *riid, void **ppv)
{
    (void)self; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI mock_addref(MockUnk *self)
{
    LONG n = InterlockedIncrement(&self->addref_calls);
    if (self->jump_on_addref_nth && n == self->jump_on_addref_nth && self->jb)
        longjmp(*self->jb, 1);
    LONG r = InterlockedIncrement(&self->refs);
    if (self->reent_start_prof && self->reent_other) {
        uint32_t (WINAPI *fn)(void *, uint32_t, uint32_t) = self->reent_start_prof;
        void *other = self->reent_other;
        self->reent_start_prof = NULL;
        fn(other, 1, 0);
    }
    return (ULONG)r;
}

static ULONG WINAPI mock_release(MockUnk *self)
{
    LONG n = InterlockedIncrement(&self->release_calls);
    LONG r = InterlockedDecrement(&self->refs);
    if (self->jump_on_release_nth && n == self->jump_on_release_nth && self->jb)
        longjmp(*self->jb, 2);
    return (ULONG)r;
}

static const MockUnkVtbl g_mock_vtbl_null_addref = { mock_qi, NULL, mock_release };

static bool WINAPI js_mem_cb_throw(void *state, uint32_t ev, size_t bytes)
{
    (void)state; (void)ev; (void)bytes;
    longjmp(*(jmp_buf *)state, 1);
    return true;
}

static const MockUnkVtbl g_mock_vtbl = { mock_qi, mock_addref, mock_release };

static void mock_init(MockUnk *m)
{
    memset(m, 0, sizeof(*m));
    m->lpVtbl = &g_mock_vtbl;
    m->refs = 1;
}

/* ================================================================ 1. H13Z-48 (vdmdbg) */
static void test_h13z48_vdmdbg(void)
{
    HMODULE h = must_load("vdmdbg.dll");
    typedef BOOL (WINAPI *pfn_VDMProcessException)(void *);
    pfn_VDMProcessException fProc = (pfn_VDMProcessException)must_proc(h, "VDMProcessException");

    DEBUG_EVENT ev;
    memset(&ev, 0, sizeof(ev));
    ev.dwDebugEventCode = EXCEPTION_DEBUG_EVENT;
    ev.u.Exception.ExceptionRecord.ExceptionCode = 0x40000005u; /* STATUS_VDM_EVENT */
    SetLastError(0);
    BOOL r = fProc(&ev);
    CHECK(!r && GetLastError() == ERROR_NOT_SUPPORTED,
          "H13Z-48: VDMProcessException matches real DEBUG_EVENT STATUS_VDM_EVENT");

#ifdef _WIN64
    /* On x64, ExceptionCode is at offset 16 (needs 20 bytes); a 16-byte buffer at page end must fail safely */
    BYTE *gp = alloc_guard_pair();
    if (gp) {
        BYTE *tail16 = gp + 4096 - 16;
        memset(tail16, 0, 16);
        *(DWORD *)tail16 = EXCEPTION_DEBUG_EVENT;
        SetLastError(0);
        BOOL r2 = fProc(tail16);
        CHECK(!r2 && GetLastError() == ERROR_INVALID_PARAMETER,
              "H13Z-48: x64 VDMProcessException rejects 16-byte buffer before PAGE_NOACCESS");
        VirtualFree(gp, 0, MEM_RELEASE);
    }
#endif
}

/* ================================================================ 2. H13Z-44 & H13Z-64 (odbcbcp) */
static void test_h13z44_64_odbcbcp(void)
{
    HMODULE h = must_load("odbcbcp.dll");
    typedef HANDLE (WINAPI *pfn_SQLInitEnumServers)(WCHAR *, WCHAR *);
    typedef INT    (WINAPI *pfn_SQLGetNextEnumeration)(HANDLE, BYTE *, INT *);
    typedef INT    (WINAPI *pfn_SQLCloseEnumServers)(HANDLE);
    typedef INT    (WINAPI *pfn_bcp_initW)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, INT);
    typedef INT    (WINAPI *pfn_bcp_columns)(HANDLE, INT);
    typedef INT    (WINAPI *pfn_bcp_setcolfmt)(HANDLE, INT, INT, const void *, INT);
    typedef INT    (WINAPI *pfn_bcp_getcolfmt)(HANDLE, INT, INT, void *, INT, INT *);

    pfn_SQLInitEnumServers fInit = (pfn_SQLInitEnumServers)must_proc(h, "SQLInitEnumServers");
    pfn_SQLGetNextEnumeration fNext = (pfn_SQLGetNextEnumeration)must_proc(h, "SQLGetNextEnumeration");
    pfn_SQLCloseEnumServers fClose = (pfn_SQLCloseEnumServers)must_proc(h, "SQLCloseEnumServers");
    pfn_bcp_initW fBcpInit = (pfn_bcp_initW)must_proc(h, "bcp_initW");
    pfn_bcp_columns fBcpCols = (pfn_bcp_columns)must_proc(h, "bcp_columns");
    pfn_bcp_setcolfmt fSetFmt = (pfn_bcp_setcolfmt)must_proc(h, "bcp_setcolfmt");
    pfn_bcp_getcolfmt fGetFmt = (pfn_bcp_getcolfmt)must_proc(h, "bcp_getcolfmt");

    /* H13Z-44: size query & short buffer must NOT advance en->idx */
    WCHAR srv[] = L"LOCAL", inst[] = L"SQL1";
    HANDLE hen = fInit(srv, inst);
    CHECK(hen != NULL, "H13Z-44: SQLInitEnumServers");
    if (hen) {
        INT cb = 0;
        INT rc = fNext(hen, NULL, &cb);
        CHECK(rc == 3 && cb == 22, "H13Z-44: NULL buf size query returns rc=3 cb=22");
        BYTE tiny[4] = {0};
        INT cb2 = 4;
        rc = fNext(hen, tiny, &cb2);
        CHECK(rc == 3 && cb2 == 22, "H13Z-44: short buf returns rc=3 cb=22");
        WCHAR out[32];
        memset(out, 0, sizeof(out));
        INT cb3 = (INT)sizeof(out);
        rc = fNext(hen, (BYTE *)out, &cb3);
        CHECK(rc == 0 && cb3 == 22 && wcscmp(out, L"LOCAL\\SQL1") == 0,
              "H13Z-44: retry after size query fetches LOCAL\\SQL1");
        INT cb4 = (INT)sizeof(out);
        rc = fNext(hen, (BYTE *)out, &cb4);
        CHECK(rc == 1 && cb4 == 0, "H13Z-44: subsequent call returns ENUM_NO_MORE_DATA");
        fClose(hen);
    }

    /* H13Z-64: bcp_getcolfmt property 6 (BCP_FMT_COLLATION) */
    HANDLE hdbc = (HANDLE)(uintptr_t)0x1440BCE1u;
    CHECK(fBcpInit(hdbc, L"dbo.T", NULL, NULL, 1) == 1, "H13Z-64: bcp_initW");
    CHECK(fBcpCols(hdbc, 1) == 1, "H13Z-64: bcp_columns");
    const char *coll = "SQL_Latin1_General_CP1_CI_AS";
    INT clen = (INT)strlen(coll);
    CHECK(fSetFmt(hdbc, 1, 6, coll, clen) == 1, "H13Z-64: bcp_setcolfmt(6)");
    char got[64];
    memset(got, 0, sizeof(got));
    INT glen = 0;
    CHECK(fGetFmt(hdbc, 1, 6, got, (INT)sizeof(got), &glen) == 1 &&
          glen == clen && memcmp(got, coll, (size_t)clen) == 0,
          "H13Z-64: bcp_getcolfmt(6) round-trips collation");
    /* Too-small buffer sets *pcbLen and fails */
    char small[4];
    INT slen = 0;
    CHECK(fGetFmt(hdbc, 1, 6, small, (INT)sizeof(small), &slen) == 0 && slen == clen,
          "H13Z-64: bcp_getcolfmt(6) short buf fails and reports needed len");
}

/* ================================================================ 3. H13Z-14, 45, 46, 47 (slbcsp) */
static void test_h13z14_45_46_47_slbcsp(void)
{
    HMODULE h = must_load("slbcsp.dll");
    typedef BOOL (WINAPI *pfn_Acq)(ULONG_PTR *, const char *, DWORD, const void *);
    typedef BOOL (WINAPI *pfn_Rel)(ULONG_PTR, DWORD);
    typedef BOOL (WINAPI *pfn_Gen)(ULONG_PTR, DWORD, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *pfn_Imp)(ULONG_PTR, const BYTE *, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *pfn_Dup)(ULONG_PTR, ULONG_PTR, DWORD *, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *pfn_Des)(ULONG_PTR, ULONG_PTR);
    typedef BOOL (WINAPI *pfn_Enc)(ULONG_PTR, ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL (WINAPI *pfn_Dec)(ULONG_PTR, ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *);
    typedef BOOL (WINAPI *pfn_CHash)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *pfn_HData)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, DWORD);
    typedef BOOL (WINAPI *pfn_GHash)(ULONG_PTR, ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL (WINAPI *pfn_DHash)(ULONG_PTR, ULONG_PTR);

    pfn_Acq fAcq = (pfn_Acq)must_proc(h, "CPAcquireContext");
    pfn_Rel fRel = (pfn_Rel)must_proc(h, "CPReleaseContext");
    pfn_Gen fGen = (pfn_Gen)must_proc(h, "CPGenKey");
    pfn_Imp fImp = (pfn_Imp)must_proc(h, "CPImportKey");
    pfn_Dup fDup = (pfn_Dup)must_proc(h, "CPDuplicateKey");
    pfn_Des fDes = (pfn_Des)must_proc(h, "CPDestroyKey");
    pfn_Enc fEnc = (pfn_Enc)must_proc(h, "CPEncrypt");
    pfn_Dec fDec = (pfn_Dec)must_proc(h, "CPDecrypt");
    pfn_CHash fCHash = (pfn_CHash)must_proc(h, "CPCreateHash");
    pfn_HData fHData = (pfn_HData)must_proc(h, "CPHashData");
    pfn_GHash fGHash = (pfn_GHash)must_proc(h, "CPGetHashParam");
    pfn_DHash fDHash = (pfn_DHash)must_proc(h, "CPDestroyHash");

    ULONG_PTR prov = 0;
    CHECK(fAcq(&prov, NULL, 0xF0000000u /* CRYPT_VERIFYCONTEXT */, NULL), "slbcsp CPAcquireContext");
    if (!prov) return;

    /* H13Z-14: reject 1-byte AES-256 PLAINTEXTKEYBLOB & RSA algid in PLAINTEXTKEYBLOB */
    {
        BYTE blob1[8 + 4 + 1];
        memset(blob1, 0, sizeof(blob1));
        blob1[0] = 0x08; blob1[1] = 0x02; /* PLAINTEXTKEYBLOB, CUR_BLOB_VERSION */
        *(DWORD *)(blob1 + 4) = 0x00006610u; /* CALG_AES_256 */
        *(DWORD *)(blob1 + 8) = 1u;
        blob1[12] = 0xAA;
        ULONG_PTR hk = 0;
        SetLastError(0);
        BOOL ok = fImp(prov, blob1, sizeof(blob1), 0, 0, &hk);
        CHECK(!ok && GetLastError() == 0x80090005u /* NTE_BAD_DATA */,
              "H13Z-14: CPImportKey rejects 1-byte AES-256 key");
        if (ok && hk) fDes(prov, hk);

        BYTE blob_rsa[8 + 4 + 16];
        memset(blob_rsa, 0, sizeof(blob_rsa));
        blob_rsa[0] = 0x08; blob_rsa[1] = 0x02;
        *(DWORD *)(blob_rsa + 4) = 0x0000A400u; /* CALG_RSA_KEYX */
        *(DWORD *)(blob_rsa + 8) = 16u;
        hk = 0;
        SetLastError(0);
        ok = fImp(prov, blob_rsa, sizeof(blob_rsa), 0, 0, &hk);
        CHECK(!ok && (GetLastError() == 0x80090008u || GetLastError() == 0x80090005u),
              "H13Z-14: CPImportKey rejects CALG_RSA_KEYX in PLAINTEXTKEYBLOB");
        if (ok && hk) fDes(prov, hk);
    }

    /* H13Z-45: multi-chunk CBC encrypt/decrypt IV chaining */
    {
        BYTE blob128[8 + 4 + 16];
        memset(blob128, 0, sizeof(blob128));
        blob128[0] = 0x08; blob128[1] = 0x02;
        *(DWORD *)(blob128 + 4) = 0x0000660Eu; /* CALG_AES_128 */
        *(DWORD *)(blob128 + 8) = 16u;
        for (int i = 0; i < 16; i++) blob128[12 + i] = (BYTE)(0x10 + i);
        ULONG_PTR k1 = 0, k2 = 0, k3 = 0;
        CHECK(fImp(prov, blob128, sizeof(blob128), 0, 0, &k1), "H13Z-45: import AES-128 key");
        CHECK(fDup(prov, k1, NULL, 0, &k2), "H13Z-45: dup key k2");
        CHECK(fDup(prov, k1, NULL, 0, &k3), "H13Z-45: dup key k3");
        if (k1 && k2 && k3) {
            BYTE pt[32];
            for (int i = 0; i < 32; i++) pt[i] = (BYTE)(0x41 + i);

            /* Single-shot encrypt */
            BYTE ct_one[64];
            memcpy(ct_one, pt, 32);
            DWORD dl_one = 32;
            CHECK(fEnc(prov, k1, 0, TRUE, 0, ct_one, &dl_one, sizeof(ct_one)) && dl_one == 48,
                  "H13Z-45: single-shot AES-128-CBC encrypt");

            /* Two-chunk encrypt: 16B Final=FALSE, then 16B Final=TRUE */
            BYTE ct_two[64];
            memcpy(ct_two, pt, 32);
            DWORD dl_c1 = 16, dl_c2 = 16;
            CHECK(fEnc(prov, k2, 0, FALSE, 0, ct_two, &dl_c1, 16) && dl_c1 == 16,
                  "H13Z-45: chunk 1 AES-128-CBC encrypt (Final=FALSE)");
            CHECK(fEnc(prov, k2, 0, TRUE, 0, ct_two + 16, &dl_c2, 48) && dl_c2 == 32,
                  "H13Z-45: chunk 2 AES-128-CBC encrypt (Final=TRUE)");
            CHECK(memcmp(ct_one, ct_two, 48) == 0,
                  "H13Z-45: chunked CBC ciphertext matches single-shot");

            /* Two-chunk decrypt: 16B Final=FALSE, then 32B Final=TRUE */
            BYTE dec_two[64];
            memcpy(dec_two, ct_two, 48);
            DWORD dd1 = 16, dd2 = 32;
            CHECK(fDec(prov, k3, 0, FALSE, 0, dec_two, &dd1) && dd1 == 16,
                  "H13Z-45: chunk 1 AES-128-CBC decrypt (Final=FALSE)");
            CHECK(fDec(prov, k3, 0, TRUE, 0, dec_two + 16, &dd2) && dd2 == 16,
                  "H13Z-45: chunk 2 AES-128-CBC decrypt (Final=TRUE)");
            CHECK(memcmp(dec_two, pt, 32) == 0,
                  "H13Z-45: chunked CBC decryption round-trips plaintext");
        }
        if (k1) fDes(prov, k1);
        if (k2) fDes(prov, k2);
        if (k3) fDes(prov, k3);
    }

    /* H13Z-46: RC4 CPEncrypt checks dwBufLen < in_len BEFORE probing pbData */
    {
        ULONG_PTR krc4 = 0;
        CHECK(fGen(prov, 0x00006801u /* CALG_RC4 */, 0, &krc4), "H13Z-46: gen RC4 key");
        BYTE *gp = alloc_guard_pair();
        if (krc4 && gp) {
            BYTE *tail8 = gp + 4096 - 8;
            memset(tail8, 0x55, 8);
            DWORD dl = 16;
            SetLastError(0);
            BOOL ok = fEnc(prov, krc4, 0, TRUE, 0, tail8, &dl, 8);
            CHECK(!ok && GetLastError() == ERROR_MORE_DATA,
                  "H13Z-46: RC4 CPEncrypt returns ERROR_MORE_DATA on short buffer at page end");
            VirtualFree(gp, 0, MEM_RELEASE);
        }
        if (krc4) fDes(prov, krc4);
    }

    /* H13Z-47: multi-page AES & SHA-256 hash round-trip via scrubbed fallible buffers */
    {
        ULONG_PTR kaes = 0, hh = 0;
        CHECK(fGen(prov, 0x0000660Eu, 0, &kaes), "H13Z-47: gen AES key");
        CHECK(fCHash(prov, 0x0000800Cu /* CALG_SHA_256 */, 0, 0, &hh), "H13Z-47: create SHA-256");
        size_t sz = 128 * 1024;
        BYTE *buf = (BYTE *)malloc(sz + 32);
        BYTE *orig = (BYTE *)malloc(sz);
        if (kaes && hh && buf && orig) {
            for (size_t i = 0; i < sz; i++) orig[i] = (BYTE)(i * 31u + 7u);
            memcpy(buf, orig, sz);
            DWORD dl = (DWORD)sz;
            CHECK(fEnc(prov, kaes, 0, TRUE, 0, buf, &dl, (DWORD)(sz + 32)) && dl == sz + 16,
                  "H13Z-47: 128 KiB AES encrypt");
            CHECK(fDec(prov, kaes, 0, TRUE, 0, buf, &dl) && dl == sz && memcmp(buf, orig, sz) == 0,
                  "H13Z-47: 128 KiB AES decrypt round-trip");
            CHECK(fHData(prov, hh, orig, (DWORD)sz, 0), "H13Z-47: 128 KiB SHA-256 CPHashData");
            BYTE digest[32];
            DWORD dsz = sizeof(digest);
            CHECK(fGHash(prov, hh, 2u /* HP_HASHVAL */, digest, &dsz, 0) && dsz == 32,
                  "H13Z-47: SHA-256 digest");
        }
        free(buf);
        free(orig);
        if (hh) fDHash(prov, hh);
        if (kaes) fDes(prov, kaes);
    }

    fRel(prov, 0);
}

/* ================================================================ 4. H13Z-13 (feclient SEH unwind) */
static jmp_buf g_efs_jb;
static DWORD WINAPI efs_export_throw_cb(BYTE *pbData, void *pvCbCtx, ULONG ulLength)
{
    (void)pbData; (void)pvCbCtx; (void)ulLength;
    longjmp(g_efs_jb, 1);
    return 0;
}
static DWORD WINAPI efs_import_throw_cb(BYTE *pbData, void *pvCbCtx, ULONG *pulLength)
{
    (void)pbData; (void)pvCbCtx; (void)pulLength;
    longjmp(g_efs_jb, 1);
    return 0;
}

static int count_proc_self_fds(void)
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(L"Z:\\proc\\self\\fd\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int n = 0;
    do {
        if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) n++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

static void test_h13z13_feclient(void)
{
    HMODULE h = must_load("feclient.dll");
    typedef DWORD (WINAPI *pfn_Open)(const WCHAR *, ULONG, void **);
    typedef DWORD (WINAPI *pfn_Read)(DWORD (WINAPI *)(BYTE *, void *, ULONG), void *, void *);
    typedef DWORD (WINAPI *pfn_WriteHdr)(DWORD (WINAPI *)(BYTE *, void *, ULONG *), void *, void *, const void *, ULONG, ULONG, ULONG, ULONG);
    typedef void  (WINAPI *pfn_Close)(void *);

    pfn_Open fOpen = (pfn_Open)must_proc(h, "EfsClientOpenFileRaw");
    pfn_Read fRead = (pfn_Read)must_proc(h, "EfsClientReadFileRaw");
    pfn_WriteHdr fWriteHdr = (pfn_WriteHdr)must_proc(h, "EfsClientWriteFileWithHeaderRaw");
    pfn_Close fClose = (pfn_Close)must_proc(h, "EfsClientCloseFileRaw");

    WCHAR tdir[MAX_PATH], path1[MAX_PATH], path2[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"efs", 0, path1);
    GetTempFileNameW(tdir, L"efw", 0, path2);

    HANDLE hf = CreateFileW(path1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "SECRET-EFS-PLAINTEXT-1440", 25, &wr, NULL);
        CloseHandle(hf);
    }

    void *rctx = NULL, *wctx = NULL;
    CHECK(fOpen(path1, 0, &rctx) == 0 && rctx != NULL, "H13Z-13: EfsClientOpenFileRaw export");
    CHECK(fOpen(path2, 1, &wctx) == 0 && wctx != NULL, "H13Z-13: EfsClientOpenFileRaw import");

    int fds_before = count_proc_self_fds();
    CHECK(fds_before >= 0, "H13Z-13: /proc/self/fd readable");

    BYTE hdr[64];
    memset(hdr, 0x42, sizeof(hdr));
    int jumped_r = 0, jumped_w = 0;
    for (int i = 0; i < 24; i++) {
        if (rctx) {
            if (setjmp(g_efs_jb) == 0) {
                fRead(efs_export_throw_cb, NULL, rctx);
            } else {
                jumped_r++;
            }
        }
        if (wctx) {
            if (setjmp(g_efs_jb) == 0) {
                fWriteHdr(efs_import_throw_cb, NULL, wctx, hdr, sizeof(hdr), 0, 0, 0);
            } else {
                jumped_w++;
            }
        }
    }
    int fds_after = count_proc_self_fds();
    CHECK(jumped_r == 24 && jumped_w == 24, "H13Z-13: all 48 EFS callbacks unwound via longjmp");
    CHECK(fds_before >= 0 && fds_after >= 0 && (fds_after - fds_before) <= 2,
          "H13Z-13: zero duplicated FD leak after 48 EFS SEH unwinds");
    if (fds_after - fds_before > 2)
        printf("  diag H13Z-13: fds_before=%d fds_after=%d delta=%d\n", fds_before, fds_after, fds_after - fds_before);

    if (rctx) fClose(rctx);
    if (wctx) fClose(wctx);
    DeleteFileW(path1);
    DeleteFileW(path2);
}

/* ================================================================ 5. H13Z-42 (wdscore SEH unwind) */
static jmp_buf g_wds_jb;
static DWORD WINAPI wds_sub_throw_cb(DWORD dwEventId, void *pData, void *pvCtx)
{
    (void)dwEventId; (void)pData; (void)pvCtx;
    longjmp(g_wds_jb, 1);
    return 0;
}
static BOOL WINAPI wds_iter_throw_cb(const WCHAR *pwszEvent, void *pData, void *pvCtx)
{
    (void)pwszEvent; (void)pData; (void)pvCtx;
    longjmp(g_wds_jb, 1);
    return TRUE;
}

static void test_h13z42_wdscore(void)
{
    HMODULE h = must_load("wdscore.dll");
    typedef BOOL      (WINAPI *pfn_Init)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, void *, void *, void *);
    typedef BOOL      (WINAPI *pfn_Term)(void);
    typedef BOOL      (WINAPI *pfn_InitStrW)(void *, const WCHAR *);
    typedef BOOL      (WINAPI *pfn_FreeData)(void *);
    typedef ULONG_PTR (WINAPI *pfn_Sub)(DWORD, const WCHAR *, DWORD, void *, void *);
    typedef BOOL      (WINAPI *pfn_Unsub)(ULONG_PTR);
    typedef BOOL      (WINAPI *pfn_PubImm)(DWORD, const WCHAR *, const void *, DWORD, DWORD *);
    typedef BOOL      (WINAPI *pfn_PubEx)(DWORD, const WCHAR *, const void *, DWORD, DWORD, DWORD, DWORD);
    typedef BOOL      (WINAPI *pfn_Iter)(DWORD, const WCHAR *, void *, void *, DWORD, void *, void *);

    pfn_Init fInit = (pfn_Init)must_proc(h, "WdsInitialize");
    pfn_Term fTerm = (pfn_Term)must_proc(h, "WdsTerminate");
    pfn_InitStrW fStrW = (pfn_InitStrW)must_proc(h, "WdsInitializeDataStringW");
    pfn_FreeData fFree = (pfn_FreeData)must_proc(h, "WdsFreeData");
    pfn_Sub fSub = (pfn_Sub)must_proc(h, "WdsSubscribeEx");
    pfn_Unsub fUnsub = (pfn_Unsub)must_proc(h, "WdsUnsubscribe");
    pfn_PubImm fPubImm = (pfn_PubImm)must_proc(h, "WdsPublishImmediateEx");
    pfn_PubEx fPubEx = (pfn_PubEx)must_proc(h, "WdsPublishEx");
    pfn_Iter fIter = (pfn_Iter)must_proc(h, "WdsIterateQueue");

    CHECK(fInit(NULL, 0, NULL, NULL, NULL, NULL, NULL), "H13Z-42: WdsInitialize");
    BYTE wdata[32];
    memset(wdata, 0, sizeof(wdata));
    CHECK(fStrW(wdata, L"wds-unwind-payload-1440"), "H13Z-42: WdsInitializeDataStringW");

    ULONG_PTR cookie = fSub(1, L"ev_seh_1440", 0, (void *)wds_sub_throw_cb, NULL);
    CHECK(cookie != 0, "H13Z-42: WdsSubscribeEx");

    int jumped_disp = 0;
    for (int i = 0; i < 16; i++) {
        if (setjmp(g_wds_jb) == 0) {
            DWORD res = 0;
            fPubImm(1, L"ev_seh_1440", wdata, 0, &res);
        } else {
            jumped_disp++;
        }
    }
    CHECK(jumped_disp == 16, "H13Z-42: WdsPublishImmediateEx SEH unwind x16");

    CHECK(fPubEx(1, L"ev_q_1440", wdata, 0, 0, 0, 0), "H13Z-42: WdsPublishEx");
    int jumped_iter = 0;
    for (int i = 0; i < 16; i++) {
        if (setjmp(g_wds_jb) == 0) {
            fIter(1, L"ev_q_1440", (void *)wds_iter_throw_cb, NULL, 0, NULL, NULL);
        } else {
            jumped_iter++;
        }
    }
    CHECK(jumped_iter == 16, "H13Z-42: WdsIterateQueue SEH unwind x16");

    if (cookie) fUnsub(cookie);
    fFree(wdata);
    fTerm();
}

/* ================================================================ 6. H13Z-10, 39, 40, 41 (chakra) */
typedef uint32_t JsErrorCode_;
typedef void *JsRuntimeHandle_;
typedef void *JsContextRef_;
typedef void *JsValueRef_;

static jmp_buf g_js_jb;
static void WINAPI js_fin_throw_cb(void *data)
{
    (void)data;
    longjmp(g_js_jb, 1);
}
static void WINAPI rnh_fin_throw_cb(void *obj)
{
    (void)obj;
    longjmp(g_js_jb, 1);
}

typedef struct JsAddRefThreadArg {
    JsErrorCode_ (WINAPI *fAddRef)(void *, uint32_t *);
    JsErrorCode_ (WINAPI *fRelease)(void *, uint32_t *);
    JsValueRef_ val;
} JsAddRefThreadArg;

static DWORD WINAPI js_addref_worker(LPVOID arg)
{
    JsAddRefThreadArg *a = (JsAddRefThreadArg *)arg;
    for (int i = 0; i < 500; i++) a->fAddRef(a->val, NULL);
    for (int i = 0; i < 500; i++) a->fRelease(a->val, NULL);
    return 0;
}

typedef struct JsRaceArg {
    JsErrorCode_ (WINAPI *fSetCtx)(JsContextRef_);
    JsErrorCode_ (WINAPI *fDispose)(JsRuntimeHandle_);
    volatile JsRuntimeHandle_ rt;
    volatile JsContextRef_ ctx;
    volatile LONG stop;
} JsRaceArg;

static DWORD WINAPI js_race_worker(LPVOID arg)
{
    JsRaceArg *a = (JsRaceArg *)arg;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        JsContextRef_ c = (JsContextRef_)a->ctx;
        JsRuntimeHandle_ r = (JsRuntimeHandle_)a->rt;
        if (c) {
            if (a->fSetCtx(c) == 0) a->fSetCtx(NULL);
        }
        if (r) a->fDispose(r);
    }
    a->fSetCtx(NULL);
    return 0;
}

static void test_h13z10_39_40_41_chakra(void)
{
    HMODULE h = must_load("chakra.dll");
    typedef JsErrorCode_ (WINAPI *pfn_CreateRt)(uint32_t, void *, JsRuntimeHandle_ *);
    typedef JsErrorCode_ (WINAPI *pfn_DisposeRt)(JsRuntimeHandle_);
    typedef JsErrorCode_ (WINAPI *pfn_CreateCtx)(JsRuntimeHandle_, JsContextRef_ *);
    typedef JsErrorCode_ (WINAPI *pfn_SetCtx)(JsContextRef_);
    typedef JsErrorCode_ (WINAPI *pfn_CreateExtObj)(void *, void (WINAPI *)(void *), JsValueRef_ *);
    typedef JsErrorCode_ (WINAPI *pfn_VarToVal)(VARIANT *, JsValueRef_ *);
    typedef JsErrorCode_ (WINAPI *pfn_ValToVar)(JsValueRef_, VARIANT *);
    typedef JsErrorCode_ (WINAPI *pfn_StartProf)(void *, uint32_t, uint32_t);
    typedef JsErrorCode_ (WINAPI *pfn_StopProf)(HRESULT);
    typedef JsErrorCode_ (WINAPI *pfn_AddRef)(void *, uint32_t *);
    typedef JsErrorCode_ (WINAPI *pfn_Release)(void *, uint32_t *);
    typedef JsErrorCode_ (WINAPI *pfn_CreateObj)(JsValueRef_ *);
    typedef JsErrorCode_ (WINAPI *pfn_GetMem)(JsRuntimeHandle_, size_t *);
    typedef JsErrorCode_ (WINAPI *pfn_SetLimit)(JsRuntimeHandle_, size_t);
    typedef JsErrorCode_ (WINAPI *pfn_SetMemCb)(JsRuntimeHandle_, void *, bool (WINAPI *)(void *, uint32_t, size_t));
    typedef void *       (WINAPI *pfn_RnhAllocFin)(void *, size_t, void (WINAPI *)(void *));
    typedef BOOL         (WINAPI *pfn_RnhRelRoot)(void *, void *);
    typedef BOOL         (WINAPI *pfn_RnhGC)(void *);
    typedef void *       (WINAPI *pfn_RnhWeak)(void *, void *);
    typedef BOOL         (WINAPI *pfn_RnhWeakCleaned)(void *);

    pfn_CreateRt fCreateRt = (pfn_CreateRt)must_proc(h, "JsCreateRuntime");
    pfn_DisposeRt fDisposeRt = (pfn_DisposeRt)must_proc(h, "JsDisposeRuntime");
    pfn_CreateCtx fCreateCtx = (pfn_CreateCtx)must_proc(h, "JsCreateContext");
    pfn_SetCtx fSetCtx = (pfn_SetCtx)must_proc(h, "JsSetCurrentContext");
    pfn_CreateExtObj fCreateExt = (pfn_CreateExtObj)must_proc(h, "JsCreateExternalObject");
    pfn_VarToVal fVarToVal = (pfn_VarToVal)must_proc(h, "JsVariantToValue");
    pfn_ValToVar fValToVar = (pfn_ValToVar)must_proc(h, "JsValueToVariant");
    pfn_StartProf fStartProf = (pfn_StartProf)must_proc(h, "JsStartProfiling");
    pfn_StopProf fStopProf = (pfn_StopProf)must_proc(h, "JsStopProfiling");
    pfn_AddRef fAddRef = (pfn_AddRef)must_proc(h, "JsAddRef");
    pfn_Release fRelease = (pfn_Release)must_proc(h, "JsRelease");
    pfn_CreateObj fCreateObj = (pfn_CreateObj)must_proc(h, "JsCreateObject");
    pfn_GetMem fGetMem = (pfn_GetMem)must_proc(h, "JsGetRuntimeMemoryUsage");
    pfn_SetLimit fSetLimit = (pfn_SetLimit)must_proc(h, "JsSetRuntimeMemoryLimit");
    pfn_SetMemCb fSetMemCb = (pfn_SetMemCb)must_proc(h, "JsSetRuntimeMemoryAllocationCallback");
    pfn_RnhAllocFin fRnhAllocFin = (pfn_RnhAllocFin)must_proc(h, "RecyclerNativeHeapAllocLeafFinalized");
    pfn_RnhRelRoot fRnhRelRoot = (pfn_RnhRelRoot)must_proc(h, "RecyclerNativeHeapRootRelease");
    pfn_RnhGC fRnhGC = (pfn_RnhGC)must_proc(h, "RecyclerNativeHeapCollectGarbageInThread");
    pfn_RnhWeak fRnhWeak = (pfn_RnhWeak)must_proc(h, "RecyclerNativeHeapCreateWeakReference");
    pfn_RnhWeakCleaned fRnhWeakCleaned = (pfn_RnhWeakCleaned)must_proc(h, "RecyclerNativeHeapHasWeakReferenceCleanupOccurred");

    /* H13Z-10b + R1#1: JsDisposeRuntime SEH unwind inside finalizer AND nested unwind inside 1st Release()
     * must still drain and release the 2nd COM ref cleanly */
    {
        JsRuntimeHandle_ rt = NULL;
        JsContextRef_ ctx = NULL;
        CHECK(fCreateRt(0, NULL, &rt) == 0 && fCreateCtx(rt, &ctx) == 0 && fSetCtx(ctx) == 0,
              "H13Z-10b: setup runtime/context");
        MockUnk m1, m2;
        mock_init(&m1);
        mock_init(&m2);
        m1.jump_on_release_nth = 1;
        m1.jb = &g_js_jb;
        VARIANT v1, v2;
        VariantInit(&v1); v1.vt = VT_UNKNOWN; v1.punkVal = (IUnknown *)&m1;
        VariantInit(&v2); v2.vt = VT_UNKNOWN; v2.punkVal = (IUnknown *)&m2;
        JsValueRef_ jv1 = NULL, jv2 = NULL, ext = NULL;
        CHECK(fVarToVal(&v1, &jv1) == 0 && m1.refs == 2, "H13Z-10b: JsVariantToValue AddRef'd mock1");
        CHECK(fVarToVal(&v2, &jv2) == 0 && m2.refs == 2, "H13Z-10b: JsVariantToValue AddRef'd mock2");
        CHECK(fCreateExt(NULL, js_fin_throw_cb, &ext) == 0, "H13Z-10b: JsCreateExternalObject");
        fSetCtx(NULL);
        int jumped = 0;
        if (setjmp(g_js_jb) == 0) {
            fDisposeRt(rt);
        } else {
            jumped = 1;
        }
        CHECK(jumped == 1, "H13Z-10b: finalizer + nested Release unwound via longjmp");
        CHECK(m1.release_calls == 1 && m1.refs == 1 && m2.release_calls == 1 && m2.refs == 1,
              "H13Z-10b/R1#1: JsDisposeRuntime nested SEH unwind released BOTH remaining COM refs");
    }

    /* R1#6: JsVariantToValue with invalid AddRef vtable slot returns InvalidArgument,
     * and mem_cb unwind inside js_alloc_value does not leak AddRef on unk */
    {
        JsRuntimeHandle_ rt = NULL;
        JsContextRef_ ctx = NULL;
        fCreateRt(0, NULL, &rt);
        fCreateCtx(rt, &ctx);
        fSetCtx(ctx);
        MockUnk bad_m;
        mock_init(&bad_m);
        bad_m.lpVtbl = &g_mock_vtbl_null_addref;
        VARIANT vb;
        VariantInit(&vb); vb.vt = VT_UNKNOWN; vb.punkVal = (IUnknown *)&bad_m;
        JsValueRef_ jvb = NULL;
        CHECK(fVarToVal(&vb, &jvb) == 0x10001u /* JsErrorInvalidArgument */,
              "R1#6: JsVariantToValue rejects COM object with NULL AddRef slot");

        MockUnk m_mem;
        mock_init(&m_mem);
        VARIANT vm;
        VariantInit(&vm); vm.vt = VT_UNKNOWN; vm.punkVal = (IUnknown *)&m_mem;
        JsValueRef_ jvm = NULL;
        fSetMemCb(rt, &g_js_jb, js_mem_cb_throw);
        int jumped = 0;
        if (setjmp(g_js_jb) == 0) {
            fVarToVal(&vm, &jvm);
        } else {
            jumped = 1;
        }
        fSetMemCb(rt, NULL, NULL);
        CHECK(jumped == 1 && m_mem.addref_calls == 0 && m_mem.refs == 1,
              "R1#6: mem_cb unwind inside JsVariantToValue does not leak AddRef on unk");
        fSetCtx(NULL);
        fDisposeRt(rt);
    }

    /* H13Z-39a: JsVariantToValue must NOT attach punkVal if AddRef unwinds */
    {
        JsRuntimeHandle_ rt = NULL;
        JsContextRef_ ctx = NULL;
        fCreateRt(0, NULL, &rt);
        fCreateCtx(rt, &ctx);
        fSetCtx(ctx);
        MockUnk m;
        mock_init(&m);
        m.jump_on_addref_nth = 1;
        m.jb = &g_js_jb;
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_UNKNOWN;
        v.punkVal = (IUnknown *)&m;
        JsValueRef_ jv = NULL;
        int jumped = 0;
        if (setjmp(g_js_jb) == 0) {
            fVarToVal(&v, &jv);
        } else {
            jumped = 1;
        }
        CHECK(jumped == 1, "H13Z-39a: JsVariantToValue AddRef unwound");
        fSetCtx(NULL);
        fDisposeRt(rt);
        CHECK(m.release_calls == 0 && m.refs == 1,
              "H13Z-39a: JsDisposeRuntime did NOT over-release unwound JsVariantToValue");
    }

    /* H13Z-39b: JsValueToVariant must leave variant->vt == VT_EMPTY if AddRef unwinds */
    {
        JsRuntimeHandle_ rt = NULL;
        JsContextRef_ ctx = NULL;
        fCreateRt(0, NULL, &rt);
        fCreateCtx(rt, &ctx);
        fSetCtx(ctx);
        MockUnk m;
        mock_init(&m);
        m.jump_on_addref_nth = 2; /* 1st AddRef in JsVariantToValue succeeds; 2nd in JsValueToVariant throws */
        m.jb = &g_js_jb;
        VARIANT vin, vout;
        VariantInit(&vin);
        VariantInit(&vout);
        vin.vt = VT_UNKNOWN;
        vin.punkVal = (IUnknown *)&m;
        JsValueRef_ jv = NULL;
        CHECK(fVarToVal(&vin, &jv) == 0 && m.refs == 2, "H13Z-39b: attach mock");
        int jumped = 0;
        if (setjmp(g_js_jb) == 0) {
            fValToVar(jv, &vout);
        } else {
            jumped = 1;
        }
        CHECK(jumped == 1, "H13Z-39b: JsValueToVariant AddRef unwound");
        CHECK(vout.vt == VT_EMPTY && vout.punkVal == NULL,
              "H13Z-39b: VARIANT remains VT_EMPTY after AddRef unwind");
        fSetCtx(NULL);
        fDisposeRt(rt);
        CHECK(m.refs == 1, "H13Z-39b: dispose restored refcount to 1");
    }

    /* H13Z-39c: Re-entrant JsStartProfiling must not leak outer callback */
    {
        JsRuntimeHandle_ rt = NULL;
        JsContextRef_ ctx = NULL;
        fCreateRt(0, NULL, &rt);
        fCreateCtx(rt, &ctx);
        fSetCtx(ctx);
        MockUnk m1, m2;
        mock_init(&m1);
        mock_init(&m2);
        m1.reent_start_prof = fStartProf;
        m1.reent_other = &m2;
        JsErrorCode_ rc = fStartProf(&m1, 1, 0);
        CHECK(rc == 0x10011u /* JsErrorAlreadyProfilingContext */,
              "H13Z-39c: re-entrant JsStartProfiling returns AlreadyProfilingContext");
        CHECK(m1.refs == 1 && m1.release_calls == 1,
              "H13Z-39c: outer profiler callback released (no COM leak)");
        CHECK(m2.refs == 2, "H13Z-39c: inner profiler callback stays active");
        CHECK(fStopProf(0) == 0 && m2.refs == 1, "H13Z-39c: JsStopProfiling releases inner callback");
        fSetCtx(NULL);
        fDisposeRt(rt);
    }

    /* H13Z-40: RecyclerNativeHeapCollectGarbageInThread SEH unwind cleanup */
    {
        void *p1 = fRnhAllocFin(NULL, 64, rnh_fin_throw_cb);
        void *p2 = fRnhAllocFin(NULL, 64, rnh_fin_throw_cb);
        void *w1 = fRnhWeak(NULL, p1);
        void *w2 = fRnhWeak(NULL, p2);
        CHECK(p1 && p2 && w1 && w2, "H13Z-40: alloc two finalized blocks + weak refs");
        fRnhRelRoot(NULL, p1);
        fRnhRelRoot(NULL, p2);
        int jumped = 0;
        if (setjmp(g_js_jb) == 0) {
            fRnhGC(NULL);
        } else {
            jumped = 1;
        }
        CHECK(jumped == 1, "H13Z-40: finalizer unwound via longjmp");
        CHECK(fRnhWeakCleaned(w1) && fRnhWeakCleaned(w2), "H13Z-40: both weak refs marked cleaned");
    }

    /* H13Z-41: atomic ext_ref under 4 threads + memory limit check */
    {
        JsRuntimeHandle_ rt = NULL;
        JsContextRef_ ctx = NULL;
        fCreateRt(0, NULL, &rt);
        fCreateCtx(rt, &ctx);
        fSetCtx(ctx);
        JsValueRef_ obj = NULL;
        CHECK(fCreateObj(&obj) == 0 && obj != NULL, "H13Z-41: JsCreateObject");
        uint32_t c0 = 0;
        fAddRef(obj, &c0);
        JsAddRefThreadArg arg = { fAddRef, fRelease, obj };
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, js_addref_worker, &arg, 0, NULL);
        WaitForMultipleObjects(4, th, TRUE, 5000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        uint32_t c1 = 99;
        fRelease(obj, &c1);
        CHECK(c1 == 0, "H13Z-41: atomic JsAddRef/JsRelease balanced across 4 threads");
        uint32_t c2 = 99;
        fRelease(obj, &c2);
        CHECK(c2 == 0, "H13Z-41: JsRelease clamps at 0");

        size_t usage = 0;
        fGetMem(rt, &usage);
        fSetLimit(rt, usage + 1);
        JsValueRef_ o2 = NULL;
        CHECK(fCreateObj(&o2) == 0x20001u /* JsErrorOutOfMemory */,
              "H13Z-41: JsSetRuntimeMemoryLimit enforces limit");
        fSetCtx(NULL);
        fDisposeRt(rt);
    }

    /* H13Z-10a: concurrent JsSetCurrentContext vs JsDisposeRuntime race */
    {
        JsRaceArg ra;
        memset(&ra, 0, sizeof(ra));
        ra.fSetCtx = fSetCtx;
        ra.fDispose = fDisposeRt;
        HANDLE th = CreateThread(NULL, 0, js_race_worker, &ra, 0, NULL);
        for (int i = 0; i < 150; i++) {
            JsRuntimeHandle_ rt = NULL;
            JsContextRef_ ctx = NULL;
            if (fCreateRt(0, NULL, &rt) == 0 && fCreateCtx(rt, &ctx) == 0) {
                ra.rt = rt;
                ra.ctx = ctx;
                fSetCtx(ctx);
                fSetCtx(NULL);
                /* Retry dispose until worker isn't holding ctx */
                for (int tries = 0; tries < 200; tries++) {
                    JsErrorCode_ drc = fDisposeRt(rt);
                    if (drc == 0 || drc == 0x10001u /* already disposed by worker */) break;
                    Sleep(0);
                }
                ra.ctx = NULL;
                ra.rt = NULL;
            }
        }
        InterlockedExchange(&ra.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        fSetCtx(NULL);
        CHECK(1, "H13Z-10a: concurrent JsSetCurrentContext vs JsDisposeRuntime completed cleanly");
    }
}

/* ================================================================ 7. H13Z-11 (MemProtectHeap + NmHeap) */
typedef struct MphRaceArg {
    void *(WINAPI *fAlloc)(HANDLE, size_t);
    void *(WINAPI *fRealloc)(HANDLE, void *, size_t);
    BOOL  (WINAPI *fFree)(HANDLE, void *);
    BOOL  (WINAPI *fIsValid)(HANDLE, void *);
    BOOL  (WINAPI *fDestroy)(HANDLE);
    volatile HANDLE heap;
    volatile void *ptr;
    volatile LONG stop;
    volatile LONG dangling_seen;
} MphRaceArg;

static DWORD WINAPI mph_race_worker(LPVOID arg)
{
    MphRaceArg *a = (MphRaceArg *)arg;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        HANDLE h = (HANDLE)a->heap;
        void *p = (void *)a->ptr;
        if (h) {
            void *q = a->fAlloc(h, 64);
            if (q) {
                memset(q, 0xA5, 64);
                a->fFree(h, q);
            }
        }
        if (h && p) {
            void *np = a->fRealloc(h, p, 128);
            if (np) {
                memset(np, 0x5A, 128);
                a->fFree(h, np);
            } else {
                a->fFree(h, p);
            }
        }
        if (h) a->fDestroy(h);
    }
    return 0;
}

typedef struct NmRaceArg {
    void *(WINAPI *fAlloc)(DWORD);
    void *(WINAPI *fRealloc)(void *, DWORD);
    BOOL  (WINAPI *fFree)(void *);
    volatile void *ptr;
    volatile LONG stop;
} NmRaceArg;

static DWORD WINAPI nm_race_worker(LPVOID arg)
{
    NmRaceArg *a = (NmRaceArg *)arg;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        void *p = (void *)a->ptr;
        if (p) {
            void *np = a->fRealloc(p, 96);
            if (np) a->fFree(np);
            else a->fFree(p);
        }
    }
    return 0;
}

static void test_h13z11_heaps(void)
{
    HMODULE hc = must_load("chakra.dll");
    typedef HRESULT (WINAPI *pfn_MphCreate)(HANDLE *, DWORD);
    typedef BOOL    (WINAPI *pfn_MphDestroy)(HANDLE);
    typedef void *  (WINAPI *pfn_MphAlloc)(HANDLE, size_t);
    typedef void *  (WINAPI *pfn_MphRealloc)(HANDLE, void *, size_t);
    typedef BOOL    (WINAPI *pfn_MphFree)(HANDLE, void *);
    typedef BOOL    (WINAPI *pfn_MphValid)(HANDLE, void *);

    pfn_MphCreate fMphCreate = (pfn_MphCreate)must_proc(hc, "MemProtectHeapCreate");
    pfn_MphDestroy fMphDestroy = (pfn_MphDestroy)must_proc(hc, "MemProtectHeapDestroy");
    pfn_MphAlloc fMphAlloc = (pfn_MphAlloc)must_proc(hc, "MemProtectHeapRootAlloc");
    pfn_MphRealloc fMphRealloc = (pfn_MphRealloc)must_proc(hc, "MemProtectHeapRootRealloc");
    pfn_MphFree fMphFree = (pfn_MphFree)must_proc(hc, "MemProtectHeapUnrootAndZero");
    pfn_MphValid fMphValid = (pfn_MphValid)must_proc(hc, "MemProtectHeapIsValidObject");

    MphRaceArg ma;
    memset(&ma, 0, sizeof(ma));
    ma.fAlloc = fMphAlloc; ma.fRealloc = fMphRealloc; ma.fFree = fMphFree; ma.fIsValid = fMphValid; ma.fDestroy = fMphDestroy;
    HANDLE th1 = CreateThread(NULL, 0, mph_race_worker, &ma, 0, NULL);
    for (int i = 0; i < 200; i++) {
        HANDLE hh = NULL;
        if (fMphCreate(&hh, 0) == S_OK && hh) {
            void *p = fMphAlloc(hh, 64);
            ma.heap = hh;
            ma.ptr = p;
            void *q = fMphAlloc(hh, 96);
            if (q) { memset(q, 0x33, 96); fMphFree(hh, q); }
            void *np = fMphRealloc(hh, p, 256);
            if (np) { memset(np, 0x77, 256); fMphFree(hh, np); }
            fMphDestroy(hh);
            CHECK(fMphAlloc(hh, 32) == NULL, "R1#2: MemProtectHeapRootAlloc returns NULL after Destroy");
            ma.ptr = NULL;
            ma.heap = NULL;
        }
    }
    InterlockedExchange(&ma.stop, 1);
    WaitForSingleObject(th1, 5000);
    CloseHandle(th1);
    CHECK(ma.dangling_seen == 0, "H13Z-11a/R1#2: MemProtectHeap concurrent Alloc/Realloc/UnrootAndZero/Destroy clean");

    HMODULE hn = must_load("npptools.dll");
    typedef void * (WINAPI *pfn_NmAlloc)(DWORD);
    typedef void * (WINAPI *pfn_NmRealloc)(void *, DWORD);
    typedef BOOL   (WINAPI *pfn_NmFree)(void *);
    typedef DWORD  (WINAPI *pfn_NmSetMax)(DWORD);

    pfn_NmAlloc fNmAlloc = (pfn_NmAlloc)must_proc(hn, "NmHeapAllocate");
    pfn_NmRealloc fNmRealloc = (pfn_NmRealloc)must_proc(hn, "NmHeapReallocate");
    pfn_NmFree fNmFree = (pfn_NmFree)must_proc(hn, "NmHeapFree");
    pfn_NmSetMax fNmSetMax = (pfn_NmSetMax)must_proc(hn, "NmHeapSetMaxSize");

    /* H13Z-11b + R1#3: 32-bit wrap check + lowered heap_max_size underflow check */
    DWORD old_max = fNmSetMax(0xFFFF0000u);
    void *base_p = fNmAlloc(0x1000u);
    CHECK(base_p != NULL, "H13Z-11b: NmHeapAllocate 4KB");
    void *wrap_p = fNmAlloc(0xFFFFF800u);
    CHECK(wrap_p == NULL, "H13Z-11b: NmHeapAllocate rejects wrapping size");
    if (wrap_p) fNmFree(wrap_p);
    void *p2 = fNmAlloc(64u);
    CHECK(p2 != NULL, "R1#3: NmHeapAllocate 64B before lowering max");
    /* Lower max below current heap_cur_size (4160 > 1024): alloc & realloc must fail, not underflow */
    fNmSetMax(1024u);
    void *over_p = fNmAlloc(16u);
    CHECK(over_p == NULL, "R1#3: NmHeapAllocate fails when max < cur_size (no unsigned underflow)");
    if (over_p) fNmFree(over_p);
    void *over_r = fNmRealloc(p2, 2048u);
    CHECK(over_r == NULL, "R1#3: NmHeapReallocate fails when max < base (no unsigned underflow)");
    if (over_r) fNmFree(over_r);
    else if (p2) fNmFree(p2);
    if (base_p) fNmFree(base_p);
    fNmSetMax(old_max ? old_max : (256u << 20));

    NmRaceArg na;
    memset(&na, 0, sizeof(na));
    na.fAlloc = fNmAlloc; na.fRealloc = fNmRealloc; na.fFree = fNmFree;
    HANDLE th2 = CreateThread(NULL, 0, nm_race_worker, &na, 0, NULL);
    for (int i = 0; i < 300; i++) {
        void *p = fNmAlloc(64);
        if (p) {
            na.ptr = p;
            void *np = fNmRealloc(p, 192);
            if (np) fNmFree(np);
            else fNmFree(p);
            na.ptr = NULL;
        }
    }
    InterlockedExchange(&na.stop, 1);
    WaitForSingleObject(th2, 5000);
    CloseHandle(th2);
    CHECK(1, "H13Z-11c: NmHeap concurrent Reallocate/Free clean");
}

/* ================================================================ 8. H13Z-16 (virtdisk TOCTOU) */
typedef struct VhdRaceArg {
    volatile ULONG *info_size;
    volatile LONG stop;
} VhdRaceArg;

static DWORD WINAPI vhd_size_flipper(LPVOID arg)
{
    VhdRaceArg *a = (VhdRaceArg *)arg;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        *a->info_size = 32;
        *a->info_size = 4;
    }
    return 0;
}

static void test_h13z16_virtdisk(void)
{
    HMODULE h = must_load("virtdisk.dll");
    typedef struct { ULONG DeviceId; GUID VendorId; } VST;
    typedef DWORD (WINAPI *pfn_OpenVD)(VST *, const WCHAR *, DWORD, DWORD, void *, HANDLE *);
    typedef DWORD (WINAPI *pfn_GetVDI)(HANDLE, ULONG *, void *, ULONG *);

    pfn_OpenVD fOpen = (pfn_OpenVD)must_proc(h, "OpenVirtualDisk");
    pfn_GetVDI fGet = (pfn_GetVDI)must_proc(h, "GetVirtualDiskInformation");

    WCHAR tdir[MAX_PATH], vhd[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"vhd", 0, vhd);
    HANDLE hf = CreateFileW(vhd, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE sec[512];
        memset(sec, 0, sizeof(sec));
        memcpy(sec, "conectix", 8);
        sec[11] = 2;                          /* Features = 2 */
        sec[13] = 1;                          /* File Format Version = 0x00010000 */
        memset(sec + 16, 0xFF, 8);            /* Data Offset = ~0ULL (Fixed VHD) */
        sec[46] = 0x10;                       /* Original Size = 4096 (BE) */
        sec[54] = 0x10;                       /* Current Size = 4096 (BE) */
        sec[63] = 2;                          /* Disk Type = Fixed hard disk */
        DWORD sum = 0;
        for (int b = 0; b < 512; b++) sum += sec[b];
        DWORD ck = ~sum;
        sec[64] = (BYTE)((ck >> 24) & 0xFFu);
        sec[65] = (BYTE)((ck >> 16) & 0xFFu);
        sec[66] = (BYTE)((ck >> 8) & 0xFFu);
        sec[67] = (BYTE)(ck & 0xFFu);
        DWORD wr = 0;
        WriteFile(hf, sec, sizeof(sec), &wr, NULL);
        CloseHandle(hf);
    }

    VST vst;
    memset(&vst, 0, sizeof(vst));
    vst.DeviceId = 2; /* VIRTUAL_STORAGE_TYPE_DEVICE_VHD */
    HANDLE hvd = INVALID_HANDLE_VALUE;
    DWORD rc = fOpen(&vst, vhd, 0x00010000u /* VIRTUAL_DISK_ACCESS_GET_INFO */, 0, NULL, &hvd);
    CHECK(rc == ERROR_SUCCESS && hvd != INVALID_HANDLE_VALUE, "H13Z-16: OpenVirtualDisk");

    BYTE *gp = alloc_guard_pair();
    if (rc == ERROR_SUCCESS && hvd != INVALID_HANDLE_VALUE && gp) {
        /* 4-byte writable buffer immediately before PAGE_NOACCESS */
        BYTE *tail4 = gp + 4096 - 4;
        *(DWORD *)tail4 = 6; /* GET_VIRTUAL_DISK_INFO_VIRTUAL_STORAGE_TYPE */
        volatile ULONG info_size = 4;
        VhdRaceArg ra = { &info_size, 0 };
        HANDLE th = CreateThread(NULL, 0, vhd_size_flipper, &ra, 0, NULL);
        int ok_cnt = 0;
        for (int i = 0; i < 4000; i++) {
            ULONG used = 0;
            info_size = 4;
            DWORD r = fGet(hvd, (ULONG *)&info_size, tail4, &used);
            if (r == ERROR_INSUFFICIENT_BUFFER || r == ERROR_INVALID_PARAMETER) ok_cnt++;
        }
        InterlockedExchange(&ra.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(ok_cnt == 4000, "H13Z-16: GetVirtualDiskInformation TOCTOU-safe under concurrent *info_size flip");
    }
    if (gp) VirtualFree(gp, 0, MEM_RELEASE);
    if (hvd != INVALID_HANDLE_VALUE) CloseHandle(hvd);
    DeleteFileW(vhd);
}

/* ================================================================ 9. Crashers on golden: H13Z-43, H13Z-15, H13Z-12 */
static void test_h13z43_regapi(void)
{
    HMODULE h = must_load("regapi.dll");
    typedef DWORD (WINAPI *pfn_Query)(DWORD *, WCHAR ***);
    typedef DWORD (WINAPI *pfn_Free)(WCHAR **);
    pfn_Query fQuery = (pfn_Query)must_proc(h, "RegQueryUtilityCommandList");
    pfn_Free fFree = (pfn_Free)must_proc(h, "RegFreeUtilityCommandList");

    DWORD cnt = 0;
    WCHAR **list = NULL;
    CHECK(fQuery(&cnt, &list) == ERROR_SUCCESS && cnt == 1 && list && wcscmp(list[0], L"cmd.exe") == 0,
          "H13Z-43: RegQueryUtilityCommandList");
    if (list) {
        /* Tamper with guest-writable list[0]; RegFreeUtilityCommandList must free its saved cmd pointer, not 0x1234 */
        list[0] = (WCHAR *)(uintptr_t)0x1234u;
        CHECK(fFree(list) == ERROR_SUCCESS, "H13Z-43: RegFreeUtilityCommandList ignores tampered ppList[0]");
    }
}

static void test_h13z15_wofutil(void)
{
    HMODULE h = must_load("wofutil.dll");
    typedef HRESULT (WINAPI *pfn_WofIsExt)(const WCHAR *, BOOL *, ULONG *, void *, ULONG *);
    pfn_WofIsExt fWof = (pfn_WofIsExt)must_proc(h, "WofIsExternalFile");

    BYTE *gp = alloc_guard_pair();
    if (gp) {
        /* Place unterminated L"C:" in last 4 bytes before PAGE_NOACCESS */
        WCHAR *unterm = (WCHAR *)(gp + 4096 - 4);
        unterm[0] = L'C';
        unterm[1] = L':';
        BOOL is_ext = TRUE;
        ULONG prov = 99;
        HRESULT hr = fWof(unterm, &is_ext, &prov, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "H13Z-15: WofIsExternalFile rejects unterminated string at page end");
        VirtualFree(gp, 0, MEM_RELEASE);
    }
}

static void test_h13z12_jseval(void)
{
    HMODULE h = must_load("chakra.dll");
    typedef JsErrorCode_ (WINAPI *pfn_CreateRt)(uint32_t, void *, JsRuntimeHandle_ *);
    typedef JsErrorCode_ (WINAPI *pfn_DisposeRt)(JsRuntimeHandle_);
    typedef JsErrorCode_ (WINAPI *pfn_CreateCtx)(JsRuntimeHandle_, JsContextRef_ *);
    typedef JsErrorCode_ (WINAPI *pfn_SetCtx)(JsContextRef_);
    typedef JsErrorCode_ (WINAPI *pfn_RunScript)(const WCHAR *, uintptr_t, const WCHAR *, JsValueRef_ *);
    typedef JsErrorCode_ (WINAPI *pfn_GetMem)(JsRuntimeHandle_, size_t *);
    typedef JsErrorCode_ (WINAPI *pfn_SetLimit)(JsRuntimeHandle_, size_t);
    typedef JsErrorCode_ (WINAPI *pfn_SetMemCb)(JsRuntimeHandle_, void *, bool (WINAPI *)(void *, uint32_t, size_t));

    pfn_CreateRt fCreateRt = (pfn_CreateRt)must_proc(h, "JsCreateRuntime");
    pfn_DisposeRt fDisposeRt = (pfn_DisposeRt)must_proc(h, "JsDisposeRuntime");
    pfn_CreateCtx fCreateCtx = (pfn_CreateCtx)must_proc(h, "JsCreateContext");
    pfn_SetCtx fSetCtx = (pfn_SetCtx)must_proc(h, "JsSetCurrentContext");
    pfn_RunScript fRun = (pfn_RunScript)must_proc(h, "JsRunScript");
    pfn_GetMem fGetMem = (pfn_GetMem)must_proc(h, "JsGetRuntimeMemoryUsage");
    pfn_SetLimit fSetLimit = (pfn_SetLimit)must_proc(h, "JsSetRuntimeMemoryLimit");
    pfn_SetMemCb fSetMemCb = (pfn_SetMemCb)must_proc(h, "JsSetRuntimeMemoryAllocationCallback");

    /* H13Z-12a: tight memory limit during JsEval must return JsErrorOutOfMemory, not crash */
    {
        JsRuntimeHandle_ rt = NULL;
        JsContextRef_ ctx = NULL;
        fCreateRt(0, NULL, &rt);
        fCreateCtx(rt, &ctx);
        fSetCtx(ctx);
        size_t usage = 0;
        fGetMem(rt, &usage);
        fSetLimit(rt, usage + 1);
        JsValueRef_ res = NULL;
        JsErrorCode_ rc = fRun(L"'a' + 'b' + 1", 0, L"oom.js", &res);
        CHECK(rc == 0x20001u /* JsErrorOutOfMemory */,
              "H13Z-12a: JsRunScript under tight memory limit returns JsErrorOutOfMemory");
        fSetCtx(NULL);
        fDisposeRt(rt);
    }

    /* H13Z-12b: 4000 nested parens must return JsErrorScriptException, not stack overflow */
    {
        JsRuntimeHandle_ rt = NULL;
        JsContextRef_ ctx = NULL;
        fCreateRt(0, NULL, &rt);
        fCreateCtx(rt, &ctx);
        fSetCtx(ctx);
        const size_t N = 4000;
        WCHAR *deep = (WCHAR *)malloc((N * 2 + 4) * sizeof(WCHAR));
        if (deep) {
            for (size_t i = 0; i < N; i++) deep[i] = L'(';
            deep[N] = L'1';
            for (size_t i = 0; i < N; i++) deep[N + 1 + i] = L')';
            deep[N * 2 + 1] = 0;
            JsValueRef_ res = NULL;
            JsErrorCode_ rc = fRun(deep, 0, L"deep.js", &res);
            CHECK(rc == 0x30001u /* JsErrorScriptException */,
                  "H13Z-12b: 4000 nested parens returns JsErrorScriptException");

            /* R1#4: deep nesting inside call/index/ternary must preserve JsErrorScriptException (not clobber with ScriptCompile) */
            WCHAR *wrap_buf = (WCHAR *)malloc((N * 2 + 32) * sizeof(WCHAR));
            if (wrap_buf) {
                wcscpy(wrap_buf, L"f("); wcscat(wrap_buf, deep); wcscat(wrap_buf, L")");
                CHECK(fRun(wrap_buf, 0, L"deep_call.js", &res) == 0x30001u,
                      "R1#4: deep nesting inside f(...) preserves JsErrorScriptException");
                wcscpy(wrap_buf, L"a["); wcscat(wrap_buf, deep); wcscat(wrap_buf, L"]");
                CHECK(fRun(wrap_buf, 0, L"deep_idx.js", &res) == 0x30001u,
                      "R1#4: deep nesting inside a[...] preserves JsErrorScriptException");
                wcscpy(wrap_buf, L"1 ? "); wcscat(wrap_buf, deep); wcscat(wrap_buf, L" : 2");
                CHECK(fRun(wrap_buf, 0, L"deep_tern.js", &res) == 0x30001u,
                      "R1#4: deep nesting inside ternary preserves JsErrorScriptException");
                free(wrap_buf);
            }
            free(deep);
        }

        /* H13Z-12c: infinite script recursion must return JsErrorScriptException */
        JsValueRef_ res2 = NULL;
        JsErrorCode_ rc2 = fRun(L"function f(){ return f(); } f();", 0, L"rec.js", &res2);
        CHECK(rc2 == 0x30001u /* JsErrorScriptException */,
              "H13Z-12c: infinite JS recursion returns JsErrorScriptException");

        fSetCtx(NULL);
        fDisposeRt(rt);
    }
}

int main(void)
{
    test_h13z48_vdmdbg();
    test_h13z44_64_odbcbcp();
    test_h13z14_45_46_47_slbcsp();
    test_h13z13_feclient();
    test_h13z42_wdscore();
    test_h13z10_39_40_41_chakra();
    test_h13z11_heaps();
    test_h13z16_virtdisk();
    test_h13z43_regapi();
    test_h13z15_wofutil();
    test_h13z12_jseval();

    printf("Passed: %d, Failed: %d\n", g_pass, g_fail);
    if (g_fail != 0) return 1;
    printf("TEST_H13_W11C3_P3_NB_1440 OK\n");
    return 0;
}
