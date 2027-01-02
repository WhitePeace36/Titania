/*
 * SIB-ALIM-13 / SIB-ALIM-16 + H17D-5 Regression Test:
 *   Removes artificial Win32 allocator/stream/buffer caps across 12 files:
 *     1. activeds.cpp      : AllocADsMem / ReallocADsMem (>256 MiB on i386),
 *                            ADsDecodeBinaryData (>1 MiB WCHARs), ADsEncodeBinaryData overflow
 *     2. coremessaging.cpp : MsgBlobCreateShared (>64 MiB), MsgStringCreateShared (>32M WCHARs)
 *     3. dpa.cpp           : DPA_Grow / DPA_SetPtr / DPA_Sort / DPA_SaveStream (>1<<24 items),
 *                            DPA_LoadStream truncated stream (no blind pre-alloc OOM)
 *     4. imm.cpp           : ImmCreateIMCC (>256 MiB), ImmSetCompositionStringW (>1 MiB),
 *                            H17D-5 ImmNotifyIME propagates FALSE from installed IME NotifyIME
 *     5. netapi32.cpp      : NetApiBufferAllocate / NetApiBufferReallocate (>256 MiB)
 *     6. rstrtmgr.cpp      : RmReserveHeap (>256 MiB)
 *     7. shlwapi.cpp       : SHCreateMemStream (>256 MiB)
 *     8. shlwapi_misc.cpp  : SHAllocShared (>256 MiB, no 32-bit header-size wrap)
 *     9. shlwapi_stream.cpp: SHReadDataBlockList (>256 MiB + truncated stream safety)
 *    10. wlanapi.cpp       : WlanAllocateMemory (>256 MiB on i386)
 *    11. xps.cpp           : CreateSeekableBuffer SetSize/Write (>256 MiB + fallible OOM)
 *    12. wmvcore.cpp       : IWMWriter::AllocateSample & WriteSample (>64 MiB)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <shlwapi.h>
#include <imm.h>
#include <limits.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* =========================================================================
 * Self-exported IME entry points for H17D-5 (ImmNotifyIME FALSE propagation)
 * ========================================================================= */
typedef struct {
    DWORD dwPrivateDataSize, fdwProperty, fdwConversionCaps, fdwSentenceCaps;
    DWORD fdwUICaps, fdwSCSCaps, fdwSelectCaps;
} T_IMEINFO;

#ifdef __i386__
#define EXP_SYM(n) "_" n
#else
#define EXP_SYM(n) n
#endif

static volatile LONG g_notify_calls = 0;
static volatile LONG g_notify_ret = 0;

BOOL WINAPI alim_ImeInquire(T_IMEINFO *info, WCHAR *cls, DWORD flags) __asm__(EXP_SYM("ImeInquire"));
BOOL WINAPI alim_ImeDestroy(UINT force) __asm__(EXP_SYM("ImeDestroy"));
BOOL WINAPI alim_ImeSelect(HIMC himc, BOOL sel) __asm__(EXP_SYM("ImeSelect"));
BOOL WINAPI alim_NotifyIME(HIMC himc, DWORD action, DWORD index, DWORD value) __asm__(EXP_SYM("NotifyIME"));

__asm__(
    ".section .drectve\n"
    ".ascii \" -export:ImeInquire -export:ImeDestroy -export:ImeSelect -export:NotifyIME\"\n"
    ".text\n"
);

BOOL WINAPI alim_ImeInquire(T_IMEINFO *info, WCHAR *cls, DWORD flags)
{
    (void)flags;
    memset(info, 0, sizeof *info);
    info->fdwProperty = IME_PROP_UNICODE;
    wcscpy(cls, L"Alim1440_ImeUI");
    return TRUE;
}
BOOL WINAPI alim_ImeDestroy(UINT force) { (void)force; return TRUE; }
BOOL WINAPI alim_ImeSelect(HIMC himc, BOOL sel) { (void)himc; (void)sel; return TRUE; }
BOOL WINAPI alim_NotifyIME(HIMC himc, DWORD action, DWORD index, DWORD value)
{
    (void)himc; (void)action; (void)index; (void)value;
    InterlockedIncrement(&g_notify_calls);
    return (BOOL)g_notify_ret;
}

/* =========================================================================
 * 1. activeds.cpp
 * ========================================================================= */
static void test_activeds(void)
{
    HMODULE m = LoadLibraryA("activeds.dll");
    CHECK(m != NULL, "load activeds.dll");
    if (!m) return;
    void *(WINAPI *pAlloc)(DWORD) = (void *)GetProcAddress(m, "AllocADsMem");
    BOOL (WINAPI *pFree)(void *) = (void *)GetProcAddress(m, "FreeADsMem");
    void *(WINAPI *pRealloc)(void *, DWORD, DWORD) = (void *)GetProcAddress(m, "ReallocADsMem");
    HRESULT (WINAPI *pEncode)(const BYTE *, DWORD, WCHAR **) = (void *)GetProcAddress(m, "ADsEncodeBinaryData");
    HRESULT (WINAPI *pDecode)(const WCHAR *, BYTE **, ULONG *) = (void *)GetProcAddress(m, "ADsDecodeBinaryData");
    CHECK(pAlloc && pFree && pRealloc && pEncode && pDecode, "activeds exports");
    if (!pAlloc || !pFree || !pRealloc || !pEncode || !pDecode) { FreeLibrary(m); return; }

    const DWORD over256 = (256u << 20) + 4096u;
    BYTE *p = (BYTE *)pAlloc(over256);
    CHECK(p != NULL, "AllocADsMem(>256 MiB) returned NULL gle=%lu", GetLastError());
    if (p) {
        CHECK(p[0] == 0 && p[over256 - 1] == 0, "AllocADsMem(>256 MiB) zeroed");
        CHECK(pFree(p), "FreeADsMem(>256 MiB)");
    }

    BYTE *small = (BYTE *)pAlloc(32);
    CHECK(small != NULL, "AllocADsMem(32)");
    if (small) {
        memcpy(small, "ActiveDS-Test-16", 16);
        BYTE *grown = (BYTE *)pRealloc(small, 16, over256);
        CHECK(grown != NULL, "ReallocADsMem(>256 MiB) returned NULL gle=%lu", GetLastError());
        if (grown) {
            CHECK(memcmp(grown, "ActiveDS-Test-16", 16) == 0 && grown[over256 - 1] == 0,
                  "ReallocADsMem(>256 MiB) preserved prefix & zeroed tail");
            CHECK(pFree(grown), "FreeADsMem(grown)");
        } else {
            pFree(small);
        }
    }

    /* ADsDecodeBinaryData > 1M WCHARs */
    const size_t nchars = (1024u * 1024u) + 128u;
    WCHAR *wsrc = (WCHAR *)VirtualAlloc(NULL, (nchars + 1) * sizeof(WCHAR), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(wsrc != NULL, "VirtualAlloc wsrc for ADsDecodeBinaryData");
    if (wsrc) {
        for (size_t i = 0; i < nchars; i++) wsrc[i] = L'A';
        wsrc[nchars] = 0;
        BYTE *dec = NULL;
        ULONG dlen = 0;
        HRESULT hr = pDecode(wsrc, &dec, &dlen);
        CHECK(hr == S_OK && dec != NULL && dlen == (ULONG)nchars && dec[0] == 'A' && dec[nchars - 1] == 'A',
              "ADsDecodeBinaryData(>1M chars) hr=0x%lx len=%lu", (unsigned long)hr, (unsigned long)dlen);
        if (dec) pFree(dec);
        VirtualFree(wsrc, 0, MEM_RELEASE);
    }

    /* ADsEncodeBinaryData integer overflow guard (len * 3 + 1) * 2 > UINT32_MAX */
    BYTE b4[4] = { 1, 2, 3, 4 };
    WCHAR *enc = (WCHAR *)(uintptr_t)0x1;
    HRESULT ehr = pEncode(b4, 0x2AAAAAABu, &enc);
    CHECK(FAILED(ehr), "ADsEncodeBinaryData(overflow len) must fail hr=0x%lx", (unsigned long)ehr);

    /* R1 #6: PropVariantToAdsType with >1M-WCHAR VT_BSTR */
    HRESULT (WINAPI *pPvToAds)(VARIANT *, DWORD, void **, DWORD *) = (void *)GetProcAddress(m, "PropVariantToAdsType");
    void (WINAPI *pAdsFreeVals)(void *, DWORD) = (void *)GetProcAddress(m, "AdsFreeAdsValues");
    CHECK(pPvToAds && pAdsFreeVals, "PropVariantToAdsType exports");
    if (pPvToAds && pAdsFreeVals) {
        const UINT big_cch = (1024u * 1024u) + 128u;
        BSTR bs = SysAllocStringLen(NULL, big_cch);
        CHECK(bs != NULL, "SysAllocStringLen(>1M WCHARs)");
        if (bs) {
            for (UINT i = 0; i < big_cch; i++) bs[i] = L'Z';
            bs[big_cch] = 0;
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_BSTR;
            v.bstrVal = bs;
            void *vals = NULL;
            DWORD vcnt = 0;
            HRESULT hr = pPvToAds(&v, 1, &vals, &vcnt);
            CHECK(hr == S_OK && vals != NULL && vcnt == 1,
                  "R1 #6 PropVariantToAdsType(>1M BSTR) hr=0x%lx cnt=%lu", (unsigned long)hr, (unsigned long)vcnt);
            if (vals) {
                pAdsFreeVals(vals, vcnt);
                pFree(vals);
            }
            SysFreeString(bs);
        }
    }

    FreeLibrary(m);
}

/* =========================================================================
 * 2. coremessaging.cpp
 * ========================================================================= */
static void test_coremessaging(void)
{
    HMODULE m = LoadLibraryA("coremessaging.dll");
    CHECK(m != NULL, "load coremessaging.dll");
    if (!m) return;
    HRESULT (WINAPI *pBlob)(const void *, DWORD, void **) = (void *)GetProcAddress(m, "MsgBlobCreateShared");
    HRESULT (WINAPI *pStr)(const WCHAR *, DWORD, void **) = (void *)GetProcAddress(m, "MsgStringCreateShared");
    HRESULT (WINAPI *pRel)(void *) = (void *)GetProcAddress(m, "MsgRelease");
    CHECK(pBlob && pStr && pRel, "coremessaging exports");
    if (!pBlob || !pStr || !pRel) { FreeLibrary(m); return; }

    const DWORD over64 = (64u << 20) + 4096u;
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, over64, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc >64 MiB for coremessaging");
    if (buf) {
        buf[0] = 0x5A;
        buf[over64 - 1] = 0xA5;
        void *mb = NULL;
        HRESULT hr = pBlob(buf, over64, &mb);
        CHECK(hr == S_OK && mb != NULL, "MsgBlobCreateShared(>64 MiB) hr=0x%lx mb=%p", (unsigned long)hr, mb);
        if (mb) CHECK(pRel(mb) == S_OK, "MsgRelease(blob)");

        /* MsgStringCreateShared > 32M WCHARs (reuse same >64 MiB buffer) */
        const DWORD over32m = (32u << 20) + 2048u;
        void *ms = NULL;
        hr = pStr((const WCHAR *)buf, over32m, &ms);
        CHECK(hr == S_OK && ms != NULL, "MsgStringCreateShared(>32M WCHARs) hr=0x%lx ms=%p", (unsigned long)hr, ms);
        if (ms) CHECK(pRel(ms) == S_OK, "MsgRelease(str)");

        /* Overflow / unreadable probe check */
        ms = (void *)(uintptr_t)0x1;
        hr = pStr((const WCHAR *)buf, 0x80000000u, &ms);
        CHECK(FAILED(hr) && ms == NULL, "MsgStringCreateShared(0x80000000) must fail hr=0x%lx", (unsigned long)hr);

        VirtualFree(buf, 0, MEM_RELEASE);
    }
    FreeLibrary(m);
}

/* =========================================================================
 * 3. dpa.cpp
 * ========================================================================= */
typedef struct { int iPos; void *pvItem; } T_DPASTREAMINFO;
typedef struct { DWORD dwSize; DWORD dwVersion; DWORD dwItems; } T_DPA_HDR;
typedef int (WINAPI *pfn_dpa_cmp)(void *, void *, LPARAM);
typedef HRESULT (WINAPI *pfn_dpa_stream)(T_DPASTREAMINFO *, void *, void *);

static int g_dpa_save_calls = 0;
static HRESULT WINAPI dpa_save_stop_cb(T_DPASTREAMINFO *info, void *stm, void *inst)
{
    (void)info; (void)stm; (void)inst;
    g_dpa_save_calls++;
    return E_FAIL; /* stop on item 0 so we don't iterate 16M times */
}

static jmp_buf g_dpa_sort_jb;
static int g_dpa_sort_calls = 0;
static int WINAPI dpa_sort_abort_cb(void *a, void *b, LPARAM lp)
{
    (void)a; (void)b; (void)lp;
    g_dpa_sort_calls++;
    longjmp(g_dpa_sort_jb, 1);
    return 0;
}

static int g_dpa_load_calls = 0;
static HRESULT WINAPI dpa_load_eof_cb(T_DPASTREAMINFO *info, void *stm, void *inst)
{
    (void)info; (void)stm; (void)inst;
    g_dpa_load_calls++;
    return E_FAIL;
}

static int g_dpa_load_ok_calls = 0;
static HRESULT WINAPI dpa_load_ok_cb(T_DPASTREAMINFO *info, void *stm, void *inst)
{
    (void)stm; (void)inst;
    g_dpa_load_ok_calls++;
    info->pvItem = (void *)(uintptr_t)(info->iPos + 1);
    return S_OK;
}

typedef struct {
    const IStreamVtbl *lpVtbl;
    BYTE buf[64];
    DWORD len;
    DWORD pos;
} MiniStream;

static HRESULT WINAPI ms_qi(IStream *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG WINAPI ms_add(IStream *s) { (void)s; return 1; }
static ULONG WINAPI ms_rel(IStream *s) { (void)s; return 1; }
static HRESULT WINAPI ms_read(IStream *s, void *pv, ULONG cb, ULONG *rd)
{
    MiniStream *m = (MiniStream *)s;
    ULONG avail = m->pos < m->len ? (m->len - m->pos) : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, m->buf + m->pos, n);
    m->pos += n;
    if (rd) *rd = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI ms_write(IStream *s, const void *pv, ULONG cb, ULONG *wr)
{
    MiniStream *m = (MiniStream *)s;
    ULONG n = cb;
    if (m->pos + n > sizeof(m->buf)) n = m->pos < sizeof(m->buf) ? (ULONG)(sizeof(m->buf) - m->pos) : 0;
    if (n) memcpy(m->buf + m->pos, pv, n);
    m->pos += n;
    if (m->pos > m->len) m->len = m->pos;
    if (wr) *wr = cb;
    return S_OK;
}
static HRESULT WINAPI ms_seek(IStream *s, LARGE_INTEGER dlib, DWORD orig, ULARGE_INTEGER *np)
{
    MiniStream *m = (MiniStream *)s;
    LONGLONG base = orig == STREAM_SEEK_SET ? 0 : (orig == STREAM_SEEK_CUR ? (LONGLONG)m->pos : (LONGLONG)m->len);
    LONGLONG dst = base + dlib.QuadPart;
    if (dst < 0) return STG_E_INVALIDFUNCTION;
    m->pos = (DWORD)dst;
    if (np) np->QuadPart = m->pos;
    return S_OK;
}
static const IStreamVtbl g_ms_vtbl = { ms_qi, ms_add, ms_rel, ms_read, ms_write, ms_seek, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };

static void test_dpa(void)
{
    HMODULE m = LoadLibraryA("comctl32.dll");
    CHECK(m != NULL, "load comctl32.dll");
    if (!m) return;
    void *(WINAPI *pCreate)(int) = (void *)GetProcAddress(m, (LPCSTR)328);
    BOOL (WINAPI *pDestroy)(void *) = (void *)GetProcAddress(m, (LPCSTR)329);
    BOOL (WINAPI *pGrow)(void *, int) = (void *)GetProcAddress(m, (LPCSTR)330);
    void *(WINAPI *pGet)(void *, INT_PTR) = (void *)GetProcAddress(m, (LPCSTR)332);
    BOOL (WINAPI *pSet)(void *, int, void *) = (void *)GetProcAddress(m, (LPCSTR)335);
    BOOL (WINAPI *pSort)(void *, pfn_dpa_cmp, LPARAM) = (void *)GetProcAddress(m, (LPCSTR)338);
    HRESULT (WINAPI *pLoad)(void **, pfn_dpa_stream, void *, void *) = (void *)GetProcAddress(m, (LPCSTR)9);
    HRESULT (WINAPI *pSave)(void *, pfn_dpa_stream, void *, void *) = (void *)GetProcAddress(m, (LPCSTR)10);
    CHECK(pCreate && pDestroy && pGrow && pGet && pSet && pSort && pLoad && pSave, "comctl32 DPA exports");
    if (!pCreate || !pDestroy || !pGrow || !pGet || !pSet || !pSort || !pLoad || !pSave) { FreeLibrary(m); return; }

    void *d = pCreate(8);
    CHECK(d != NULL, "DPA_Create");
    if (d) {
        const int over16m = (1 << 24) + 16;
        CHECK(pGrow(d, over16m) == TRUE, "DPA_Grow(>1<<24) failed gle=%lu", GetLastError());
        CHECK(pSet(d, (1 << 24) + 1, (void *)(uintptr_t)0x1440) == TRUE, "DPA_SetPtr((1<<24)+1) failed");
        CHECK(pGet(d, (1 << 24) + 1) == (void *)(uintptr_t)0x1440, "DPA_GetPtr((1<<24)+1) mismatch");
        CHECK(pSet(d, INT_MAX, (void *)1) == FALSE, "DPA_SetPtr(INT_MAX) must fail");

        /* DPA_SaveStream with count > 1<<24 must not hit artificial E_OUTOFMEMORY */
        MiniStream ms;
        memset(&ms, 0, sizeof ms);
        ms.lpVtbl = &g_ms_vtbl;
        g_dpa_save_calls = 0;
        HRESULT hr = pSave(d, dpa_save_stop_cb, &ms, NULL);
        CHECK(hr == S_FALSE && g_dpa_save_calls == 1,
              "DPA_SaveStream(>1<<24) hr=0x%lx calls=%d", (unsigned long)hr, g_dpa_save_calls);

        /* DPA_Sort with count > 1<<24 must enter sort (and unwind cleanly on longjmp) */
        g_dpa_sort_calls = 0;
        if (setjmp(g_dpa_sort_jb) == 0) {
            BOOL sr = pSort(d, dpa_sort_abort_cb, 0);
            CHECK(0, "DPA_Sort(>1<<24) did not invoke comparator (sr=%d)", sr);
        }
        CHECK(g_dpa_sort_calls == 1, "DPA_Sort(>1<<24) invoked comparator calls=%d", g_dpa_sort_calls);

        pDestroy(d);
    }

    /* DPA_LoadStream on a 12-byte truncated stream claiming 200M items must NOT blind-prealloc OOM */
    {
        MiniStream ms;
        memset(&ms, 0, sizeof ms);
        ms.lpVtbl = &g_ms_vtbl;
        T_DPA_HDR hdr = { sizeof(hdr), 1, 200000000u };
        memcpy(ms.buf, &hdr, sizeof hdr);
        ms.len = sizeof hdr;
        void *loaded = (void *)(uintptr_t)0x1;
        g_dpa_load_calls = 0;
        HRESULT hr = pLoad(&loaded, dpa_load_eof_cb, &ms, NULL);
        CHECK(hr == S_FALSE && loaded != NULL && g_dpa_load_calls == 1,
              "DPA_LoadStream truncated 200M-hdr hr=0x%lx loaded=%p calls=%d",
              (unsigned long)hr, loaded, g_dpa_load_calls);
        if (loaded && loaded != (void *)(uintptr_t)0x1) pDestroy(loaded);
    }

    /* R1 #3: DPA_LoadStream 20,000-item geometric growth (O(N), not O(N^2)) */
    {
        MiniStream ms;
        memset(&ms, 0, sizeof ms);
        ms.lpVtbl = &g_ms_vtbl;
        T_DPA_HDR hdr = { sizeof(hdr), 1, 20000u };
        memcpy(ms.buf, &hdr, sizeof hdr);
        ms.len = sizeof hdr;
        void *loaded = NULL;
        g_dpa_load_ok_calls = 0;
        HRESULT hr = pLoad(&loaded, dpa_load_ok_cb, &ms, NULL);
        CHECK(hr == S_OK && loaded != NULL && g_dpa_load_ok_calls == 20000,
              "R1 #3 DPA_LoadStream(20000) hr=0x%lx calls=%d", (unsigned long)hr, g_dpa_load_ok_calls);
        if (loaded) {
            CHECK(pGet(loaded, 0) == (void *)(uintptr_t)1 &&
                  pGet(loaded, 19999) == (void *)(uintptr_t)20000,
                  "R1 #3 DPA_LoadStream(20000) first+last item");
            pDestroy(loaded);
        }
    }

    FreeLibrary(m);
}

/* =========================================================================
 * 4. imm.cpp (SIB-ALIM-13 + H17D-5)
 * ========================================================================= */
static void test_imm(void)
{
    HMODULE m = LoadLibraryA("imm32.dll");
    CHECK(m != NULL, "load imm32.dll");
    if (!m) return;
    HANDLE (WINAPI *pCreateIMCC)(DWORD) = (void *)GetProcAddress(m, "ImmCreateIMCC");
    HANDLE (WINAPI *pDestroyIMCC)(HANDLE) = (void *)GetProcAddress(m, "ImmDestroyIMCC");
    DWORD  (WINAPI *pGetIMCCSize)(HANDLE) = (void *)GetProcAddress(m, "ImmGetIMCCSize");
    CHECK(pCreateIMCC && pDestroyIMCC && pGetIMCCSize, "imm32 IMCC exports");
    if (pCreateIMCC && pDestroyIMCC && pGetIMCCSize) {
        const DWORD over256 = (256u << 20) + 4096u;
        HANDLE h = pCreateIMCC(over256);
        CHECK(h != NULL, "ImmCreateIMCC(>256 MiB) failed gle=%lu", GetLastError());
        if (h) {
            DWORD sz = pGetIMCCSize(h);
            CHECK(sz >= over256, "ImmGetIMCCSize(>256 MiB) got %lu", (unsigned long)sz);
            CHECK(pDestroyIMCC(h) == NULL, "ImmDestroyIMCC(>256 MiB)");
        }
    }

    /* R1 #1 & #2: hCompStr IMCC > 16 MiB (read_comp_imcc) + ImmSetCompositionStringW/A > 1 MiB */
    HIMC himc = ImmCreateContext();
    CHECK(himc != NULL, "ImmCreateContext");
    if (himc) {
        typedef struct {
            HWND hWnd; BOOL fOpen; POINT ptStatusWndPos; POINT ptSoftKbdPos;
            DWORD fdwConversion; DWORD fdwSentence; BYTE lfFont[92];
            COMPOSITIONFORM cfCompForm; CANDIDATEFORM cfCandForm[4];
            HIMCC hCompStr; HIMCC hCandInfo; HIMCC hGuideLine; HIMCC hPrivate;
            DWORD dwNumMsgBuf; HIMCC hMsgBuf; DWORD fdwInit; DWORD dwReserve[3];
        } T_INPUTCONTEXT;
        typedef struct {
            DWORD dwSize, dwCompReadAttrLen, dwCompReadAttrOffset, dwCompReadClauseLen, dwCompReadClauseOffset;
            DWORD dwCompReadStrLen, dwCompReadStrOffset, dwCompAttrLen, dwCompAttrOffset, dwCompClauseLen;
            DWORD dwCompClauseOffset, dwCompStrLen, dwCompStrOffset, dwCursorPos, dwDeltaStart;
            DWORD dwResultReadClauseLen, dwResultReadClauseOffset, dwResultReadStrLen, dwResultReadStrOffset;
            DWORD dwResultClauseLen, dwResultClauseOffset, dwResultStrLen, dwResultStrOffset;
            DWORD dwPrivateSize, dwPrivateOffset;
        } T_COMPOSITIONSTRING;
        void *(WINAPI *pLockIMC)(HIMC) = (void *)GetProcAddress(m, "ImmLockIMC");
        BOOL  (WINAPI *pUnlockIMC)(HIMC) = (void *)GetProcAddress(m, "ImmUnlockIMC");
        void *(WINAPI *pLockIMCC)(HIMCC) = (void *)GetProcAddress(m, "ImmLockIMCC");
        BOOL  (WINAPI *pUnlockIMCC)(HIMCC) = (void *)GetProcAddress(m, "ImmUnlockIMCC");
        if (pCreateIMCC && pDestroyIMCC && pLockIMC && pUnlockIMC && pLockIMCC && pUnlockIMCC) {
            HWND w = CreateWindowA("STATIC", "", 0, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
            CHECK(w != NULL, "R1 #1 dummy HWND for ImmLockIMC");
            const DWORD over16 = (16u << 20) + 4096u;
            HIMCC big_cs = (HIMCC)pCreateIMCC(over16);
            CHECK(big_cs != NULL, "R1 #1 ImmCreateIMCC(>16 MiB) for hCompStr");
            if (big_cs) {
                BYTE *csbuf = (BYTE *)pLockIMCC(big_cs);
                if (csbuf) {
                    T_COMPOSITIONSTRING cs;
                    memset(&cs, 0, sizeof cs);
                    cs.dwSize = over16;
                    cs.dwCompStrLen = 4;
                    cs.dwCompStrOffset = sizeof(T_COMPOSITIONSTRING);
                    memcpy(csbuf, &cs, sizeof cs);
                    memcpy(csbuf + sizeof(T_COMPOSITIONSTRING), L"TEST", 4 * sizeof(WCHAR));
                    pUnlockIMCC(big_cs);
                }
                T_INPUTCONTEXT *ic = (T_INPUTCONTEXT *)pLockIMC(himc);
                CHECK(ic != NULL, "R1 #1 ImmLockIMC");
                HIMCC old_cs = NULL;
                if (ic) {
                    old_cs = ic->hCompStr;
                    ic->hCompStr = big_cs;
                    pUnlockIMC(himc);
                }
                WCHAR wout[8] = { 0 };
                LONG wn = ImmGetCompositionStringW(himc, GCS_COMPSTR, wout, sizeof wout);
                CHECK(wn == 8 && memcmp(wout, L"TEST", 8) == 0,
                      "R1 #1 ImmGetCompositionStringW(hCompStr >16 MiB) wn=%ld", (long)wn);
                char aout[8] = { 0 };
                LONG an = ImmGetCompositionStringA(himc, GCS_COMPSTR, aout, sizeof aout);
                CHECK(an == 4 && memcmp(aout, "TEST", 4) == 0,
                      "R1 #1 ImmGetCompositionStringA(hCompStr >16 MiB) an=%ld", (long)an);
                ic = (T_INPUTCONTEXT *)pLockIMC(himc);
                if (ic) { ic->hCompStr = old_cs; pUnlockIMC(himc); }
                pDestroyIMCC(big_cs);
            }
            if (w) DestroyWindow(w);
        }

        const DWORD over1m = (1u << 20) + 4096u;
        WCHAR *comp = (WCHAR *)VirtualAlloc(NULL, over1m, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(comp != NULL, "VirtualAlloc >1 MiB comp");
        if (comp) {
            for (DWORD i = 0; i < over1m / sizeof(WCHAR); i++) comp[i] = L'X';
            BOOL ok = ImmSetCompositionStringW(himc, SCS_SETSTR, comp, over1m, NULL, 0);
            CHECK(ok == TRUE, "ImmSetCompositionStringW(>1 MiB) failed gle=%lu", GetLastError());
            memset(comp, 'A', over1m);
            BOOL oka = ImmSetCompositionStringA(himc, SCS_SETSTR, comp, over1m, NULL, 0);
            CHECK(oka == TRUE, "R1 #2 ImmSetCompositionStringA(>1 MiB) failed gle=%lu", GetLastError());
            VirtualFree(comp, 0, MEM_RELEASE);
        }

        /* H17D-5 + R1 #5: ImmNotifyIME must propagate FALSE, TRUE, and (BOOL)-1 from installed IME's NotifyIME */
        WCHAR self_path[MAX_PATH] = { 0 };
        DWORD n = GetModuleFileNameW(NULL, self_path, MAX_PATH);
        CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
        if (n > 0 && n < MAX_PATH) {
            HKL orig_hkl = GetKeyboardLayout(0);
            HKL ime_hkl = ImmInstallIMEW(self_path, L"Alim1440_TestIME");
            CHECK(ime_hkl != NULL, "ImmInstallIMEW failed gle=%lu", GetLastError());
            if (ime_hkl) {
                HKL prev = ActivateKeyboardLayout(ime_hkl, 0);
                CHECK(prev != NULL, "ActivateKeyboardLayout(ime_hkl)");
                g_notify_calls = 0;
                g_notify_ret = 0;
                BOOL r0 = ImmNotifyIME(himc, NI_COMPOSITIONSTR, CPS_COMPLETE, 0);
                CHECK(r0 == FALSE && g_notify_calls == 1,
                      "H17D-5 ImmNotifyIME must propagate FALSE (r0=%d calls=%ld)", r0, (long)g_notify_calls);
                g_notify_ret = 1;
                BOOL r1 = ImmNotifyIME(himc, NI_COMPOSITIONSTR, CPS_COMPLETE, 0);
                CHECK(r1 == TRUE && g_notify_calls == 2,
                      "H17D-5 ImmNotifyIME must propagate TRUE (r1=%d calls=%ld)", r1, (long)g_notify_calls);
                g_notify_ret = -1;
                BOOL rm1 = ImmNotifyIME(himc, NI_COMPOSITIONSTR, CPS_COMPLETE, 0);
                CHECK(rm1 == (BOOL)-1 && g_notify_calls == 3,
                      "R1 #5 ImmNotifyIME must propagate (BOOL)-1 without fallback (rm1=%d calls=%ld)", rm1, (long)g_notify_calls);
                ActivateKeyboardLayout(orig_hkl, 0);
                UnloadKeyboardLayout(ime_hkl);
            }
        }
        ImmDestroyContext(himc);
    }
    FreeLibrary(m);
}

/* =========================================================================
 * 5. netapi32.cpp
 * ========================================================================= */
static void test_netapi32(void)
{
    HMODULE m = LoadLibraryA("netapi32.dll");
    CHECK(m != NULL, "load netapi32.dll");
    if (!m) return;
    DWORD (WINAPI *pAlloc)(DWORD, void **) = (void *)GetProcAddress(m, "NetApiBufferAllocate");
    DWORD (WINAPI *pRealloc)(void *, DWORD, void **) = (void *)GetProcAddress(m, "NetApiBufferReallocate");
    DWORD (WINAPI *pFree)(void *) = (void *)GetProcAddress(m, "NetApiBufferFree");
    DWORD (WINAPI *pSize)(void *, DWORD *) = (void *)GetProcAddress(m, "NetApiBufferSize");
    CHECK(pAlloc && pRealloc && pFree && pSize, "netapi32 buffer exports");
    if (!pAlloc || !pRealloc || !pFree || !pSize) { FreeLibrary(m); return; }

    const DWORD over256 = (256u << 20) + 4096u;
    void *p = NULL;
    DWORD r = pAlloc(over256, &p);
    CHECK(r == 0 && p != NULL, "NetApiBufferAllocate(>256 MiB) r=%lu p=%p", (unsigned long)r, p);
    if (p) {
        DWORD sz = 0;
        CHECK(pSize(p, &sz) == 0 && sz >= over256, "NetApiBufferSize(>256 MiB) sz=%lu", (unsigned long)sz);
        CHECK(pFree(p) == 0, "NetApiBufferFree(>256 MiB)");
    }

    void *p2 = NULL, *p3 = NULL;
    CHECK(pAlloc(64, &p2) == 0 && p2 != NULL, "NetApiBufferAllocate(64)");
    if (p2) {
        memcpy(p2, "NetApi-Realloc!", 16);
        r = pRealloc(p2, over256 + 4096u, &p3);
        CHECK(r == 0 && p3 != NULL, "NetApiBufferReallocate(>256 MiB) r=%lu p3=%p", (unsigned long)r, p3);
        if (p3) {
            CHECK(memcmp(p3, "NetApi-Realloc!", 16) == 0, "NetApiBufferReallocate preserved data");
            CHECK(pFree(p3) == 0, "NetApiBufferFree(p3)");
        } else {
            pFree(p2);
        }
    }
    FreeLibrary(m);
}

/* =========================================================================
 * 6. rstrtmgr.cpp
 * ========================================================================= */
static void test_rstrtmgr(void)
{
    HMODULE m = LoadLibraryA("rstrtmgr.dll");
    CHECK(m != NULL, "load rstrtmgr.dll");
    if (!m) return;
    DWORD (WINAPI *pRes)(DWORD *) = (void *)GetProcAddress(m, "RmReserveHeap");
    CHECK(pRes != NULL, "RmReserveHeap export");
    if (pRes) {
        DWORD sz = (256u << 20) + 65536u;
        DWORD r = pRes(&sz);
        CHECK(r == ERROR_SUCCESS, "RmReserveHeap(>256 MiB) r=%lu", (unsigned long)r);
        sz = 0;
        CHECK(pRes(&sz) == ERROR_SUCCESS, "RmReserveHeap(0 release)");
    }
    FreeLibrary(m);
}

/* =========================================================================
 * 7 & 8. shlwapi.cpp & shlwapi_misc.cpp
 * ========================================================================= */
static void test_shlwapi_and_misc(void)
{
    HMODULE m = LoadLibraryA("shlwapi.dll");
    CHECK(m != NULL, "load shlwapi.dll");
    if (!m) return;

    /* SHCreateMemStream > 256 MiB */
    const DWORD over256 = (256u << 20) + 4096u;
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, over256, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc >256 MiB for SHCreateMemStream");
    if (buf) {
        buf[0] = 0x11;
        buf[over256 - 1] = 0xEE;
        IStream *st = SHCreateMemStream(buf, over256);
        CHECK(st != NULL, "SHCreateMemStream(>256 MiB) returned NULL");
        if (st) {
            STATSTG sg;
            memset(&sg, 0, sizeof sg);
            CHECK(IStream_Stat(st, &sg, STATFLAG_NONAME) == S_OK && sg.cbSize.QuadPart == over256,
                  "SHCreateMemStream(>256 MiB) Stat cbSize=%llu", (unsigned long long)sg.cbSize.QuadPart);
            BYTE b0 = 0, b1 = 0;
            ULONG got = 0;
            CHECK(IStream_Read(st, &b0, 1, &got) == S_OK && got == 1 && b0 == 0x11, "SHCreateMemStream read first");
            LARGE_INTEGER end_off;
            end_off.QuadPart = (LONGLONG)(over256 - 1);
            CHECK(IStream_Seek(st, end_off, STREAM_SEEK_SET, NULL) == S_OK, "SHCreateMemStream seek last");
            CHECK(IStream_Read(st, &b1, 1, &got) == S_OK && got == 1 && b1 == 0xEE, "SHCreateMemStream read last");
            IStream_Release(st);
        }
        VirtualFree(buf, 0, MEM_RELEASE);
    }

    /* SHAllocShared > 256 MiB + header-size wrap guard */
    HANDLE (WINAPI *pShAlloc)(const void *, DWORD, DWORD) = (void *)GetProcAddress(m, (LPCSTR)7);
    void *(WINAPI *pShLock)(HANDLE, DWORD) = (void *)GetProcAddress(m, (LPCSTR)8);
    BOOL (WINAPI *pShUnlock)(void *) = (void *)GetProcAddress(m, (LPCSTR)9);
    BOOL (WINAPI *pShFree)(HANDLE, DWORD) = (void *)GetProcAddress(m, (LPCSTR)10);
    CHECK(pShAlloc && pShLock && pShUnlock && pShFree, "SHAllocShared exports");
    if (pShAlloc && pShLock && pShUnlock && pShFree) {
        DWORD pid = GetCurrentProcessId();
        HANDLE sh = pShAlloc(NULL, over256, pid);
        CHECK(sh != NULL, "SHAllocShared(>256 MiB) failed gle=%lu", GetLastError());
        if (sh) {
            BYTE *v = (BYTE *)pShLock(sh, pid);
            CHECK(v != NULL, "SHLockShared(>256 MiB)");
            if (v) {
                v[0] = 0x33;
                v[over256 - 1] = 0xCC;
                CHECK(v[0] == 0x33 && v[over256 - 1] == 0xCC, "SHAllocShared(>256 MiB) rw");
                CHECK(pShUnlock(v) == TRUE, "SHUnlockShared(>256 MiB)");
            }
            CHECK(pShFree(sh, pid) == TRUE, "SHFreeShared(>256 MiB)");
        }
        /* Wrap guard: size = 0xFFFFFFFC must not wrap size+sizeof(SharedHeader) to 0 */
        HANDLE wrap = pShAlloc(NULL, 0xFFFFFFFCu, pid);
#if defined(_WIN64)
        if (wrap) CHECK(pShFree(wrap, pid) == TRUE, "SHFreeShared(0xFFFFFFFC)");
        CHECK(1, "SHAllocShared(0xFFFFFFFC) safe on x64");
#else
        CHECK(wrap == NULL, "SHAllocShared(0xFFFFFFFC) must fail cleanly on i386");
#endif
    }
    FreeLibrary(m);
}

/* =========================================================================
 * 9. shlwapi_stream.cpp (SHReadDataBlockList > 256 MiB + truncated safety)
 * ========================================================================= */
typedef struct { DWORD cbSize; DWORD dwSignature; } T_DBH;

typedef struct {
    const IStreamVtbl *lpVtbl;
    DWORD num_blocks;
    DWORD cur_block;
    DWORD block_size;
    DWORD phase; /* 0 = header, 1 = body */
    DWORD body_off;
    BOOL  truncate_body;
} BigBlockStream;

static HRESULT WINAPI bbs_qi(IStream *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG WINAPI bbs_add(IStream *s) { (void)s; return 1; }
static ULONG WINAPI bbs_rel(IStream *s) { (void)s; return 1; }
static HRESULT WINAPI bbs_read(IStream *s, void *pv, ULONG cb, ULONG *rd)
{
    BigBlockStream *b = (BigBlockStream *)s;
    if (rd) *rd = 0;
    if (b->cur_block >= b->num_blocks) {
        if (cb >= 4) {
            DWORD z = 0;
            memcpy(pv, &z, 4);
            if (rd) *rd = 4;
            return S_OK;
        }
        return S_FALSE;
    }
    if (b->phase == 0 && cb == 4) {
        memcpy(pv, &b->block_size, 4);
        b->phase = 1;
        b->body_off = 0;
        if (rd) *rd = 4;
        return S_OK;
    }
    if (b->phase == 1 && cb > 0) {
        if (b->truncate_body) {
            if (rd) *rd = 0;
            return S_FALSE;
        }
        DWORD body_len = b->block_size - 4;
        DWORD rem = body_len - b->body_off;
        ULONG take = cb < rem ? cb : rem;
        memset(pv, 0, take);
        if (b->body_off < 4) {
            DWORD sig = 0x10000000u + b->cur_block;
            DWORD sig_copy = 4 - b->body_off;
            if (sig_copy > take) sig_copy = take;
            memcpy(pv, (const BYTE *)&sig + b->body_off, sig_copy);
        }
        b->body_off += take;
        if (b->body_off >= body_len) {
            b->body_off = 0;
            b->phase = 0;
            b->cur_block++;
        }
        if (rd) *rd = take;
        return S_OK;
    }
    return S_FALSE;
}
static HRESULT WINAPI bbs_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n)
{
    (void)s; (void)d; (void)o;
    if (n) n->QuadPart = 0;
    return S_OK;
}
static const IStreamVtbl g_bbs_vtbl = { bbs_qi, bbs_add, bbs_rel, bbs_read, NULL, bbs_seek, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };

static void test_shlwapi_stream(void)
{
    HMODULE m = LoadLibraryA("shlwapi.dll");
    CHECK(m != NULL, "load shlwapi.dll (stream)");
    if (!m) return;
    HRESULT (WINAPI *pRead)(IStream *, T_DBH **) = (void *)GetProcAddress(m, (LPCSTR)18);
    void (WINAPI *pFree)(T_DBH *) = (void *)GetProcAddress(m, (LPCSTR)19);
    T_DBH *(WINAPI *pFind)(T_DBH *, DWORD) = (void *)GetProcAddress(m, (LPCSTR)22);
    CHECK(pRead && pFree && pFind, "SHReadDataBlockList exports");
    if (pRead && pFree && pFind) {
        /* 4097 * 65532 = 268,484,604 bytes (> 256 MiB) */
        BigBlockStream bbs;
        memset(&bbs, 0, sizeof bbs);
        bbs.lpVtbl = &g_bbs_vtbl;
        bbs.block_size = 0xfffc;
        bbs.num_blocks = 4097;
        T_DBH *list = NULL;
        HRESULT hr = pRead((IStream *)&bbs, &list);
        CHECK(hr == S_OK && list != NULL, "SHReadDataBlockList(>256 MiB) hr=0x%lx list=%p", (unsigned long)hr, (void *)list);
        if (list) {
            CHECK(pFind(list, 0x10000000u) != NULL && pFind(list, 0x10000000u + 4096u) != NULL,
                  "SHReadDataBlockList(>256 MiB) first+last block found");
            pFree(list);
        }

        /* Truncated stream must stop cleanly with S_OK/S_FALSE and NULL list */
        memset(&bbs, 0, sizeof bbs);
        bbs.lpVtbl = &g_bbs_vtbl;
        bbs.block_size = 0xfffc;
        bbs.num_blocks = 100000;
        bbs.truncate_body = TRUE;
        list = NULL;
        hr = pRead((IStream *)&bbs, &list);
        CHECK(SUCCEEDED(hr) && list == NULL, "SHReadDataBlockList(truncated) hr=0x%lx list=%p", (unsigned long)hr, (void *)list);
        if (list) pFree(list);
    }
    FreeLibrary(m);
}

/* =========================================================================
 * 10. wlanapi.cpp
 * ========================================================================= */
static void test_wlanapi(void)
{
    HMODULE m = LoadLibraryA("wlanapi.dll");
    CHECK(m != NULL, "load wlanapi.dll");
    if (!m) return;
    void *(WINAPI *pAlloc)(DWORD) = (void *)GetProcAddress(m, "WlanAllocateMemory");
    void (WINAPI *pFree)(void *) = (void *)GetProcAddress(m, "WlanFreeMemory");
    CHECK(pAlloc && pFree, "wlanapi alloc exports");
    if (pAlloc && pFree) {
        const DWORD over256 = (256u << 20) + 4096u;
        BYTE *p = (BYTE *)pAlloc(over256);
        CHECK(p != NULL, "WlanAllocateMemory(>256 MiB) failed gle=%lu", GetLastError());
        if (p) {
            CHECK(p[0] == 0 && p[over256 - 1] == 0, "WlanAllocateMemory(>256 MiB) zeroed");
            pFree(p);
        }
    }
    FreeLibrary(m);
}

/* =========================================================================
 * 11. xps.cpp (CreateSeekableBuffer > 256 MiB + fallible OOM)
 * ========================================================================= */
static void test_xps(void)
{
    HMODULE m = LoadLibraryA("xpssvcs.dll");
    CHECK(m != NULL, "load xpssvcs.dll");
    if (!m) return;
    HRESULT (WINAPI *pSeekBuf)(void *, IStream **) = (void *)GetProcAddress(m, "CreateSeekableBuffer");
    CHECK(pSeekBuf != NULL, "CreateSeekableBuffer export");
    if (pSeekBuf) {
        IStream *stm = NULL;
        HRESULT hr = pSeekBuf(NULL, &stm);
        CHECK(hr == S_OK && stm != NULL, "CreateSeekableBuffer hr=0x%lx", (unsigned long)hr);
        if (stm) {
            ULARGE_INTEGER sz;
            sz.QuadPart = (256ULL << 20) + 4096ULL;
            hr = IStream_SetSize(stm, sz);
            CHECK(hr == S_OK, "SeekableBuffer SetSize(>256 MiB) hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK) {
                LARGE_INTEGER pos;
                pos.QuadPart = (LONGLONG)(256ULL << 20);
                CHECK(IStream_Seek(stm, pos, STREAM_SEEK_SET, NULL) == S_OK, "SeekableBuffer Seek(256 MiB)");
                ULONG wr = 0, rd = 0;
                CHECK(IStream_Write(stm, "XPS!", 4, &wr) == S_OK && wr == 4, "SeekableBuffer Write at 256 MiB");
                CHECK(IStream_Seek(stm, pos, STREAM_SEEK_SET, NULL) == S_OK, "SeekableBuffer Seek back");
                char out[4] = { 0 };
                CHECK(IStream_Read(stm, out, 4, &rd) == S_OK && rd == 4 && memcmp(out, "XPS!", 4) == 0,
                      "SeekableBuffer Read at 256 MiB");
                STATSTG st;
                memset(&st, 0, sizeof st);
                CHECK(IStream_Stat(stm, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == sz.QuadPart,
                      "SeekableBuffer Stat cbSize=%llu", (unsigned long long)st.cbSize.QuadPart);
            }
            /* Fallible OOM check: impossible size must return E_OUTOFMEMORY, never SIGABRT */
            ULARGE_INTEGER huge;
            huge.QuadPart = 0xFFFFFFFFFFFF0000ULL;
            CHECK(IStream_SetSize(stm, huge) == E_OUTOFMEMORY, "SeekableBuffer SetSize(huge) -> E_OUTOFMEMORY");
            IStream_Release(stm);
        }
    }
    FreeLibrary(m);
}

/* =========================================================================
 * 12. wmvcore.cpp (IWMWriter::AllocateSample & WriteSample > 64 MiB)
 * ========================================================================= */
typedef struct T_INSSBuffer T_INSSBuffer;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_INSSBuffer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_INSSBuffer *);
    ULONG   (WINAPI *Release)(T_INSSBuffer *);
    HRESULT (WINAPI *GetLength)(T_INSSBuffer *, DWORD *);
    HRESULT (WINAPI *SetLength)(T_INSSBuffer *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(T_INSSBuffer *, DWORD *);
    HRESULT (WINAPI *GetBuffer)(T_INSSBuffer *, BYTE **);
    HRESULT (WINAPI *GetBufferAndLength)(T_INSSBuffer *, BYTE **, DWORD *);
} T_INSSBufferVtbl;
struct T_INSSBuffer { const T_INSSBufferVtbl *lpVtbl; };

typedef struct T_IWMWriter T_IWMWriter;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWMWriter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMWriter *);
    ULONG   (WINAPI *Release)(T_IWMWriter *);
    HRESULT (WINAPI *SetProfileByID)(T_IWMWriter *, REFGUID);
    HRESULT (WINAPI *SetProfile)(T_IWMWriter *, void *);
    HRESULT (WINAPI *SetOutputFilename)(T_IWMWriter *, const WCHAR *);
    HRESULT (WINAPI *GetInputCount)(T_IWMWriter *, DWORD *);
    HRESULT (WINAPI *GetInputProps)(T_IWMWriter *, DWORD, void **);
    HRESULT (WINAPI *SetInputProps)(T_IWMWriter *, DWORD, void *);
    HRESULT (WINAPI *GetInputFormatCount)(T_IWMWriter *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputFormat)(T_IWMWriter *, DWORD, DWORD, void **);
    HRESULT (WINAPI *BeginWriting)(T_IWMWriter *);
    HRESULT (WINAPI *EndWriting)(T_IWMWriter *);
    HRESULT (WINAPI *AllocateSample)(T_IWMWriter *, DWORD, T_INSSBuffer **);
    HRESULT (WINAPI *WriteSample)(T_IWMWriter *, DWORD, UINT64, DWORD, T_INSSBuffer *);
    HRESULT (WINAPI *Flush)(T_IWMWriter *);
} T_IWMWriterVtbl;
struct T_IWMWriter { const T_IWMWriterVtbl *lpVtbl; };

static void test_wmvcore(void)
{
    HMODULE m = LoadLibraryA("wmvcore.dll");
    CHECK(m != NULL, "load wmvcore.dll");
    if (!m) return;
    HRESULT (WINAPI *pCreateWriter)(IUnknown *, T_IWMWriter **) = (void *)GetProcAddress(m, "WMCreateWriter");
    CHECK(pCreateWriter != NULL, "WMCreateWriter export");
    if (pCreateWriter) {
        T_IWMWriter *wr = NULL;
        HRESULT hr = pCreateWriter(NULL, &wr);
        CHECK(hr == S_OK && wr != NULL, "WMCreateWriter hr=0x%lx", (unsigned long)hr);
        if (wr) {
            const DWORD over64 = (64u << 20) + 4096u;
            T_INSSBuffer *samp = NULL;
            hr = wr->lpVtbl->AllocateSample(wr, over64, &samp);
            CHECK(hr == S_OK && samp != NULL, "IWMWriter::AllocateSample(>64 MiB) hr=0x%lx", (unsigned long)hr);
            if (samp) {
                DWORD maxl = 0;
                CHECK(samp->lpVtbl->GetMaxLength(samp, &maxl) == S_OK && maxl == over64,
                      "INSSBuffer GetMaxLength=%lu", (unsigned long)maxl);
                CHECK(wr->lpVtbl->BeginWriting(wr) == S_OK, "IWMWriter::BeginWriting");
                hr = wr->lpVtbl->WriteSample(wr, 0, 10000000ULL, 0, samp);
                CHECK(hr == S_OK, "IWMWriter::WriteSample(>64 MiB) hr=0x%lx", (unsigned long)hr);
                CHECK(wr->lpVtbl->EndWriting(wr) == S_OK, "IWMWriter::EndWriting");
                samp->lpVtbl->Release(samp);
            }
            wr->lpVtbl->Release(wr);
        }
    }
    FreeLibrary(m);
}

int main(void)
{
    test_activeds();
    test_coremessaging();
    test_dpa();
    test_imm();
    test_netapi32();
    test_rstrtmgr();
    test_shlwapi_and_misc();
    test_shlwapi_stream();
    test_wlanapi();
    test_xps();
    test_wmvcore();

    if (g_fails == 0) {
        printf("TEST_ALIM_W32A_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_ALIM_W32A_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
