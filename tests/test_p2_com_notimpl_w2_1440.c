/*
 * Regression test for Phase 2 Wave 2O (w1440-p2-com-notimpl-w2):
 * Deep COM E_NOTIMPL burn-down across:
 *   - src/dbgeng.cpp
 *   - src/msctf.cpp
 *   - src/wbemdisp.cpp
 *   - src/msxml.cpp
 *   - src/p123_com_classes.cpp
 *
 * Dual-arch clean (x86_64 + i386), exercises newly implemented functional COM
 * semantics, invalid-arg/NULL/bad-pointer edge cases, and verifies Win11-required
 * E_NOTIMPL methods remain intact.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* =========================================================================
 * Minimal C vtable definitions (exact SDK layouts, dual-arch safe)
 * ========================================================================= */

static const GUID kIID_IUnknown          = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDispatch         = { 0x00020400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ITypeInfo         = { 0x00020401, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IStream           = { 0x0000000C, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IMoniker          = { 0x0000000F, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPersistStreamInit= { 0x7FD52380, 0x4E07, 0x101B, { 0xAE,0x2D,0x08,0x00,0x2B,0x2E,0xC7,0x13 } };
static const GUID kIID_IPersistMoniker   = { 0x79EAC9C9, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IOleObject        = { 0x00000112, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleClientSite    = { 0x00000118, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPSFactoryBuffer  = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };
static const GUID kIID_IProvideClassInfo = { 0xB196B283, 0xBAB4, 0x101A, { 0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID kIID_ICPC              = { 0xB196B284, 0xBAB4, 0x101A, { 0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07 } };

/* =========================================================================
 * 1. DBGENG TESTS
 * ========================================================================= */
static const GUID kIID_IDebugClient7       = { 0x13586BE3, 0x542E, 0x481E, { 0xB1,0xF2,0x84,0x97,0xBA,0x74,0xF9,0xA9 } };
static const GUID kIID_IDebugControl4      = { 0x94E60CE9, 0x9B41, 0x4B19, { 0x9F,0xC0,0x6D,0x9E,0xB3,0x52,0x72,0xB3 } };
static const GUID kIID_IDebugDataSpaces    = { 0x88F7DFAB, 0x3EA7, 0x4C3A, { 0xAE,0xFB,0xC4,0xE8,0x10,0x61,0x73,0xAA } };
static const GUID kIID_IDebugSymbols3      = { 0xF02FBECC, 0x50AC, 0x4F36, { 0x9A,0xD9,0xC9,0x75,0xE8,0xF3,0x2F,0xF8 } };
static const GUID kIID_IDebugSystemObjects = { 0x6B86FE2C, 0x2C4F, 0x4F0C, { 0x9D,0xA2,0x17,0x43,0x11,0xAC,0xC3,0x27 } };

typedef HRESULT (WINAPI *fn_DebugCreate)(const GUID *iid, void **out);
typedef HRESULT (WINAPI *fn_QIFn)(void *, const GUID *, void **);
typedef ULONG   (WINAPI *fn_RelFn)(void *);

static void test_dbgeng(void)
{
    HMODULE mod = LoadLibraryA("dbgeng.dll");
    CHECK(mod != NULL, "LoadLibraryA(dbgeng.dll)");
    if (!mod) return;
    fn_DebugCreate pDebugCreate = (fn_DebugCreate)GetProcAddress(mod, "DebugCreate");
    CHECK(pDebugCreate != NULL, "GetProcAddress(DebugCreate)");
    if (!pDebugCreate) return;

    void *client = NULL;
    HRESULT hr = pDebugCreate(&kIID_IDebugClient7, &client);
    CHECK(hr == S_OK && client != NULL, "DebugCreate(IDebugClient7) hr=0x%08lx", (unsigned long)hr);
    if (!client) return;

    void **cv = *(void ***)client;

    /* IDebugClient7: [37] GetOtherOutputMask, [38] SetOtherOutputMask */
    typedef HRESULT (WINAPI *fn_GetOtherMask)(void *, void *, ULONG *);
    typedef HRESULT (WINAPI *fn_SetOtherMask)(void *, void *, ULONG);
    ULONG mask = 0;
    hr = ((fn_SetOtherMask)cv[38])(client, client, 0x15);
    CHECK(hr == S_OK, "SetOtherOutputMask hr=0x%08lx", (unsigned long)hr);
    hr = ((fn_GetOtherMask)cv[37])(client, client, &mask);
    CHECK(hr == S_OK && mask == 0x15, "GetOtherOutputMask hr=0x%08lx mask=0x%lx", (unsigned long)hr, (unsigned long)mask);
    CHECK(((fn_GetOtherMask)cv[37])(client, NULL, &mask) == E_INVALIDARG, "GetOtherOutputMask NULL client");

    /* IDebugClient7: [41] GetOutputLinePrefix, [42] SetOutputLinePrefix, [43] GetIdentity */
    typedef HRESULT (WINAPI *fn_GetStrA)(void *, char *, ULONG, ULONG *);
    typedef HRESULT (WINAPI *fn_SetStrA)(void *, const char *);
    typedef HRESULT (WINAPI *fn_GetStrW)(void *, WCHAR *, ULONG, ULONG *);
    typedef HRESULT (WINAPI *fn_SetStrW)(void *, const WCHAR *);
    hr = ((fn_SetStrA)cv[42])(client, "[DBG] ");
    CHECK(hr == S_OK, "SetOutputLinePrefix hr=0x%08lx", (unsigned long)hr);
    char bufA[128] = {0}; ULONG sz = 0;
    hr = ((fn_GetStrA)cv[41])(client, bufA, sizeof(bufA), &sz);
    CHECK(hr == S_OK && strcmp(bufA, "[DBG] ") == 0 && sz == 7, "GetOutputLinePrefix '%s' sz=%lu", bufA, (unsigned long)sz);

    /* Wide prefix [75]/[76] and Identity [43]/[77] */
    hr = ((fn_SetStrW)cv[76])(client, L"WIDE> ");
    CHECK(hr == S_OK, "SetOutputLinePrefixWide hr=0x%08lx", (unsigned long)hr);
    WCHAR bufW[128] = {0}; sz = 0;
    hr = ((fn_GetStrW)cv[75])(client, bufW, 128, &sz);
    CHECK(hr == S_OK && wcscmp(bufW, L"WIDE> ") == 0 && sz == 7, "GetOutputLinePrefixWide sz=%lu", (unsigned long)sz);
    hr = ((fn_GetStrA)cv[43])(client, bufA, sizeof(bufA), &sz);
    CHECK(hr == S_OK && bufA[0] != 0, "GetIdentity '%s'", bufA);
    hr = ((fn_GetStrW)cv[77])(client, bufW, 128, &sz);
    CHECK(hr == S_OK && bufW[0] != 0, "GetIdentityWide");

    /* Attach non-invasively to current process so IDebugDataSpaces virtual ops succeed */
    typedef HRESULT (WINAPI *fn_AttachProcess)(void *, ULONGLONG, ULONG, ULONG);
    hr = ((fn_AttachProcess)cv[12])(client, 0, GetCurrentProcessId(), 1 /* DEBUG_ATTACH_NONINVASIVE */);
    CHECK(hr == S_OK, "AttachProcess(self, NONINVASIVE) hr=0x%08lx", (unsigned long)hr);

    /* IDebugDataSpaces: [5] SearchVirtual, [9] WritePointersVirtual */
    void *ds = NULL;
    hr = ((fn_QIFn)cv[0])(client, &kIID_IDebugDataSpaces, &ds);
    CHECK(hr == S_OK && ds != NULL, "QI IDebugDataSpaces");
    if (ds) {
        void **dv = *(void ***)ds;
        typedef HRESULT (WINAPI *fn_SearchVirtual)(void *, ULONGLONG, ULONGLONG, void *, ULONG, ULONG, ULONGLONG *);
        typedef HRESULT (WINAPI *fn_WritePtrs)(void *, ULONG, ULONGLONG, const ULONGLONG *);
        char hay[64];
        memset(hay, 'A', sizeof(hay));
        memcpy(hay + 20, "NEEDLE", 6);
        ULONGLONG found = 0;
        hr = ((fn_SearchVirtual)dv[5])(ds, (ULONGLONG)(uintptr_t)hay, sizeof(hay), (void *)"NEEDLE", 6, 1, &found);
        CHECK(hr == S_OK && found == (ULONGLONG)(uintptr_t)(hay + 20), "SearchVirtual found hr=0x%08lx", (unsigned long)hr);
        hr = ((fn_SearchVirtual)dv[5])(ds, (ULONGLONG)(uintptr_t)hay, sizeof(hay), (void *)"NOPE99", 6, 1, &found);
        CHECK(hr == E_FAIL, "SearchVirtual miss hr=0x%08lx", (unsigned long)hr);
        CHECK(((fn_SearchVirtual)dv[5])(ds, 0, 16, (void *)"AA", 2, 0, &found) == E_INVALIDARG, "SearchVirtual gran=0");

        /* Review fix #1: SearchVirtual across mapped page followed by unmapped page (length > 64 KiB) */
        BYTE *rsv = (BYTE *)VirtualAlloc(NULL, 0x20000, MEM_RESERVE, PAGE_NOACCESS);
        if (rsv) {
            BYTE *pg = (BYTE *)VirtualAlloc(rsv, 4096, MEM_COMMIT, PAGE_READWRITE);
            if (pg) {
                memset(pg, 'B', 4096);
                memcpy(pg + 4080, "EDGE!!", 6);
                ULONGLONG edge_found = 0;
                hr = ((fn_SearchVirtual)dv[5])(ds, (ULONGLONG)(uintptr_t)pg, 0x20000, (void *)"EDGE!!", 6, 1, &edge_found);
                CHECK(hr == S_OK && edge_found == (ULONGLONG)(uintptr_t)(pg + 4080),
                      "SearchVirtual across unmapped boundary hr=0x%08lx", (unsigned long)hr);
            }
            VirtualFree(rsv, 0, MEM_RELEASE);
        }

        void *ptr_buf[2] = { NULL, NULL };
        ULONGLONG ptr_in[2] = { 0x11223344ULL, 0x55667788ULL };
        hr = ((fn_WritePtrs)dv[9])(ds, 2, (ULONGLONG)(uintptr_t)ptr_buf, ptr_in);
        CHECK(hr == S_OK && (uintptr_t)ptr_buf[0] == (uintptr_t)0x11223344ULL &&
              (uintptr_t)ptr_buf[1] == (uintptr_t)0x55667788ULL, "WritePointersVirtual hr=0x%08lx", (unsigned long)hr);
        ((fn_RelFn)dv[2])(ds);
    }

    /* IDebugSymbols3: [46] GetSourcePath, [48] SetSourcePath, [49] AppendSourcePath, [77..85] Wide paths */
    void *sym = NULL;
    hr = ((fn_QIFn)cv[0])(client, &kIID_IDebugSymbols3, &sym);
    CHECK(hr == S_OK && sym != NULL, "QI IDebugSymbols3");
    if (sym) {
        void **sv = *(void ***)sym;
        hr = ((fn_SetStrA)sv[48])(sym, "C:\\src1");
        CHECK(hr == S_OK, "SetSourcePath");
        hr = ((fn_SetStrA)sv[49])(sym, "C:\\src2");
        CHECK(hr == S_OK, "AppendSourcePath");
        memset(bufA, 0, sizeof(bufA));
        hr = ((fn_GetStrA)sv[46])(sym, bufA, sizeof(bufA), &sz);
        CHECK(hr == S_OK && strcmp(bufA, "C:\\src1;C:\\src2") == 0, "GetSourcePath '%s'", bufA);

        hr = ((fn_SetStrW)sv[84])(sym, L"D:\\wsrc");
        CHECK(hr == S_OK, "SetSourcePathWide");
        hr = ((fn_SetStrW)sv[85])(sym, L"D:\\wsrc2");
        CHECK(hr == S_OK, "AppendSourcePathWide");
        memset(bufW, 0, sizeof(bufW));
        hr = ((fn_GetStrW)sv[82])(sym, bufW, 128, &sz);
        CHECK(hr == S_OK && wcscmp(bufW, L"D:\\wsrc;D:\\wsrc2") == 0, "GetSourcePathWide");

        hr = ((fn_SetStrW)sv[77])(sym, L"C:\\sym");
        CHECK(hr == S_OK, "SetSymbolPathWide");
        hr = ((fn_SetStrW)sv[78])(sym, L"C:\\sym2");
        CHECK(hr == S_OK, "AppendSymbolPathWide");
        hr = ((fn_SetStrW)sv[80])(sym, L"C:\\img");
        CHECK(hr == S_OK, "SetImagePathWide");
        hr = ((fn_SetStrW)sv[81])(sym, L"C:\\img2");
        CHECK(hr == S_OK, "AppendImagePathWide");
        ((fn_RelFn)sv[2])(sym);
    }

    /* IDebugControl4: [40] GetSystemVersion, [51]/[52] CodeLevel, [61]/[62] Radix */
    void *ctrl = NULL;
    hr = ((fn_QIFn)cv[0])(client, &kIID_IDebugControl4, &ctrl);
    CHECK(hr == S_OK && ctrl != NULL, "QI IDebugControl4");
    if (ctrl) {
        void **kv = *(void ***)ctrl;
        typedef HRESULT (WINAPI *fn_GetSysVer)(void *, ULONG *, ULONG *, ULONG *, char *, ULONG, ULONG *, ULONG *, char *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *fn_GetU32)(void *, ULONG *);
        typedef HRESULT (WINAPI *fn_SetU32)(void *, ULONG);
        ULONG plat = 0, maj = 0, min = 0, sp = 0;
        hr = ((fn_GetSysVer)kv[40])(ctrl, &plat, &maj, &min, bufA, sizeof(bufA), &sz, &sp, NULL, 0, NULL);
        CHECK(hr == S_OK && plat == 2 && maj >= 10, "GetSystemVersion plat=%lu maj=%lu", (unsigned long)plat, (unsigned long)maj);

        ULONG lvl = 0;
        hr = ((fn_SetU32)kv[52])(ctrl, 1);
        CHECK(hr == S_OK, "SetCodeLevel");
        hr = ((fn_GetU32)kv[51])(ctrl, &lvl);
        CHECK(hr == S_OK && lvl == 1, "GetCodeLevel=%lu", (unsigned long)lvl);

        ULONG rdx = 0;
        hr = ((fn_SetU32)kv[62])(ctrl, 10);
        CHECK(hr == S_OK, "SetRadix(10)");
        hr = ((fn_GetU32)kv[61])(ctrl, &rdx);
        CHECK(hr == S_OK && rdx == 10, "GetRadix=%lu", (unsigned long)rdx);
        CHECK(((fn_SetU32)kv[62])(ctrl, 7) == E_INVALIDARG, "SetRadix(7) E_INVALIDARG");
        ((fn_RelFn)kv[2])(ctrl);
    }

    /* IDebugSystemObjects: [9] GetNumberThreads, [10] GetTotalNumberThreads, [11] GetThreadIdsByIndex,
     * [18] GetThreadIdBySystemId, [19] GetCurrentThreadHandle, [22] GetProcessIdsByIndex,
     * [28] GetProcessIdBySystemId, [30] GetProcessIdByHandle */
    void *so = NULL;
    hr = ((fn_QIFn)cv[0])(client, &kIID_IDebugSystemObjects, &so);
    CHECK(hr == S_OK && so != NULL, "QI IDebugSystemObjects");
    if (so) {
        void **ov = *(void ***)so;
        typedef HRESULT (WINAPI *fn_GetU32)(void *, ULONG *);
        typedef HRESULT (WINAPI *fn_Get2U32)(void *, ULONG *, ULONG *);
        typedef HRESULT (WINAPI *fn_GetIdsByIdx)(void *, ULONG, ULONG, ULONG *, ULONG *);
        typedef HRESULT (WINAPI *fn_GetIdBySys)(void *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *fn_GetU64)(void *, ULONGLONG *);
        typedef HRESULT (WINAPI *fn_GetIdByH)(void *, ULONGLONG, ULONG *);
        ULONG nt = 0, tot = 0, lg = 0;
        CHECK(((fn_GetU32)ov[9])(so, &nt) == S_OK && nt >= 1, "GetNumberThreads=%lu", (unsigned long)nt);
        CHECK(((fn_Get2U32)ov[10])(so, &tot, &lg) == S_OK && tot >= 1, "GetTotalNumberThreads=%lu", (unsigned long)tot);
        ULONG eid = 99, sid = 0;
        CHECK(((fn_GetIdsByIdx)ov[11])(so, 0, 1, &eid, &sid) == S_OK && eid == 0 && sid == GetCurrentThreadId(), "GetThreadIdsByIndex");
        CHECK(((fn_GetIdBySys)ov[18])(so, GetCurrentThreadId(), &eid) == S_OK && eid == 0, "GetThreadIdBySystemId");
        ULONGLONG th = 0;
        CHECK(((fn_GetU64)ov[19])(so, &th) == S_OK && th != 0, "GetCurrentThreadHandle");
        ULONG peid = 99, psid = 0;
        CHECK(((fn_GetIdsByIdx)ov[22])(so, 0, 1, &peid, &psid) == S_OK && peid == 0 && psid == GetCurrentProcessId(), "GetProcessIdsByIndex");
        CHECK(((fn_GetIdBySys)ov[28])(so, GetCurrentProcessId(), &peid) == S_OK && peid == 0, "GetProcessIdBySystemId");
        CHECK(((fn_GetIdByH)ov[30])(so, (ULONGLONG)(uintptr_t)GetCurrentProcess(), &peid) == S_OK && peid == 0, "GetProcessIdByHandle");
        ((fn_RelFn)ov[2])(so);
    }

    ((fn_RelFn)cv[2])(client);
}

/* =========================================================================
 * 2. MSCTF TESTS
 * ========================================================================= */
static const GUID kIID_ITfThreadMgr                   = { 0xAA80E801, 0x2021, 0x11D2, { 0x93,0xE0,0x00,0x60,0xB0,0x67,0xB8,0x6E } };
static const GUID kIID_ITfContextComposition          = { 0xD40C8AAE, 0xAC92, 0x4FC7, { 0x9A,0x11,0x0E,0xE0,0xE2,0x3A,0xA3,0x9B } };
static const GUID kIID_ITfContextOwnerCompositionSvcs = { 0x86462810, 0x593B, 0x4916, { 0x97,0x64,0x19,0xC0,0x8E,0x9C,0xE1,0x10 } };
static const GUID kIID_ITfContextOwnerServices        = { 0xB23EB630, 0x3E1C, 0x11D3, { 0xA7,0x45,0x00,0x50,0x04,0x0A,0xB4,0x07 } };
static const GUID kIID_ITfLangBarMgr                  = { 0x87955690, 0xE627, 0x11D2, { 0x8D,0xDB,0x00,0x10,0x5A,0x27,0x99,0xB5 } };
static const GUID kCLSID_TF_LangBarMgr                = { 0xEBB08C45, 0x6C4A, 0x4FDC, { 0xAE,0x53,0x4E,0xB8,0xC4,0xC7,0xDB,0x8E } };
static const GUID kGUID_PROP_TEST                     = { 0x11112222, 0x3333, 0x4444, { 0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC } };

typedef struct MockCompSink {
    void **vtbl;
    LONG refs;
    int terminated;
} MockCompSink;

static HRESULT WINAPI mcs_QI(MockCompSink *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown)) { InterlockedIncrement(&s->refs); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mcs_AddRef(MockCompSink *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mcs_Release(MockCompSink *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mcs_OnTerminated(MockCompSink *s, DWORD ec, void *comp)
{
    (void)ec; (void)comp;
    s->terminated++;
    return S_OK;
}
static void *g_mcs_vtbl[] = { (void *)mcs_QI, (void *)mcs_AddRef, (void *)mcs_Release, (void *)mcs_OnTerminated };

static void test_msctf(void)
{
    HMODULE mod = LoadLibraryA("msctf.dll");
    CHECK(mod != NULL, "LoadLibraryA(msctf.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *fn_TF_CreateThreadMgr)(void **);
    fn_TF_CreateThreadMgr pCreate = (fn_TF_CreateThreadMgr)GetProcAddress(mod, "TF_CreateThreadMgr");
    CHECK(pCreate != NULL, "TF_CreateThreadMgr export");
    if (!pCreate) return;

    void *tm = NULL;
    HRESULT hr = pCreate(&tm);
    CHECK(hr == S_OK && tm != NULL, "TF_CreateThreadMgr hr=0x%08lx", (unsigned long)hr);
    if (!tm) return;

    void **tv = *(void ***)tm;
    typedef HRESULT (WINAPI *fn_Activate)(void *, DWORD *);
    typedef HRESULT (WINAPI *fn_Deactivate)(void *);
    typedef HRESULT (WINAPI *fn_CreateDocMgr)(void *, void **);
    DWORD cid = 0;
    hr = ((fn_Activate)tv[3])(tm, &cid);
    CHECK(hr == S_OK && cid != 0, "ITfThreadMgr::Activate");

    void *dm = NULL;
    hr = ((fn_CreateDocMgr)tv[5])(tm, &dm);
    CHECK(hr == S_OK && dm != NULL, "CreateDocumentMgr");
    if (dm) {
        void **dv = *(void ***)dm;
        typedef HRESULT (WINAPI *fn_CreateCtx)(void *, DWORD, DWORD, void *, void **, DWORD *);
        typedef HRESULT (WINAPI *fn_Push)(void *, void *);
        typedef HRESULT (WINAPI *fn_Pop)(void *, DWORD);
        void *ctx = NULL; DWORD ec = 0;
        hr = ((fn_CreateCtx)dv[3])(dm, cid, 0, NULL, &ctx, &ec);
        CHECK(hr == S_OK && ctx != NULL, "CreateContext");
        if (ctx) {
            hr = ((fn_Push)dv[4])(dm, ctx);
            CHECK(hr == S_OK, "Push context");
            void **xv = *(void ***)ctx;

            /* ITfContextOwnerServices::CreateRange */
            void *cos = NULL;
            hr = ((fn_QIFn)xv[0])(ctx, &kIID_ITfContextOwnerServices, &cos);
            CHECK(hr == S_OK && cos != NULL, "QI ITfContextOwnerServices");
            void *rng = NULL;
            if (cos) {
                void **osv = *(void ***)cos;
                typedef HRESULT (WINAPI *fn_CreateRange)(void *, LONG, LONG, void **);
                hr = ((fn_CreateRange)osv[9])(cos, 0, 5, &rng);
                CHECK(hr == S_OK && rng != NULL, "CreateRange hr=0x%08lx", (unsigned long)hr);
                CHECK(((fn_CreateRange)osv[9])(cos, 5, 2, &rng) == E_INVALIDARG, "CreateRange bad span");
            }

            /* ITfContextComposition + ITfContextOwnerCompositionServices */
            void *cc = NULL, *cocs = NULL;
            hr = ((fn_QIFn)xv[0])(ctx, &kIID_ITfContextComposition, &cc);
            CHECK(hr == S_OK && cc != NULL, "QI ITfContextComposition");
            hr = ((fn_QIFn)xv[0])(ctx, &kIID_ITfContextOwnerCompositionSvcs, &cocs);
            CHECK(hr == S_OK && cocs != NULL, "QI ITfContextOwnerCompositionServices");
            if (cc && cocs && rng) {
                void **ccv = *(void ***)cc;
                void **ocv = *(void ***)cocs;
                MockCompSink sink = { g_mcs_vtbl, 1, 0 };
                typedef HRESULT (WINAPI *fn_StartComp)(void *, DWORD, void *, void *, void **);
                typedef HRESULT (WINAPI *fn_EnumComp)(void *, void **);
                typedef HRESULT (WINAPI *fn_FindComp)(void *, DWORD, void *, void **);
                typedef HRESULT (WINAPI *fn_TermComp)(void *, void *);
                void *comp = NULL;
                hr = ((fn_StartComp)ccv[3])(cc, ec, rng, &sink, &comp);
                CHECK(hr == S_OK && comp != NULL, "StartComposition hr=0x%08lx", (unsigned long)hr);
                /* Review fix #9b: FindComposition must reject invalid ecRead with TF_E_NOLOCK */
                void *bad_en = NULL;
                hr = ((fn_FindComp)ccv[5])(cc, 0xDEADBEEFu, rng, &bad_en);
                CHECK(hr == (HRESULT)0x80040201L && bad_en == NULL, "FindComposition bad ecRead hr=0x%08lx", (unsigned long)hr);
                void *good_en = NULL;
                hr = ((fn_FindComp)ccv[5])(cc, ec, rng, &good_en);
                CHECK(hr == S_OK && good_en != NULL, "FindComposition valid ecRead hr=0x%08lx", (unsigned long)hr);
                if (good_en) ((fn_RelFn)(*(void ***)good_en)[2])(good_en);
                void *en = NULL;
                hr = ((fn_EnumComp)ccv[4])(cc, &en);
                CHECK(hr == S_OK && en != NULL, "EnumCompositions hr=0x%08lx", (unsigned long)hr);
                if (en) {
                    void **ev = *(void ***)en;
                    typedef HRESULT (WINAPI *fn_Next)(void *, ULONG, void **, ULONG *);
                    void *view = NULL; ULONG got = 0;
                    hr = ((fn_Next)ev[4])(en, 1, &view, &got);
                    CHECK(hr == S_OK && got == 1 && view != NULL, "IEnumITfCompositionView::Next");
                    if (view) ((fn_RelFn)(*(void ***)view)[2])(view);
                    ((fn_RelFn)ev[2])(en);
                }
                if (comp) {
                    hr = ((fn_TermComp)ocv[3])(cocs, comp);
                    CHECK(hr == S_OK && sink.terminated == 1, "TerminateComposition callback=%d", sink.terminated);
                    ((fn_RelFn)(*(void ***)comp)[2])(comp);
                }
            }
            if (cc) ((fn_RelFn)(*(void ***)cc)[2])(cc);
            if (cocs) ((fn_RelFn)(*(void ***)cocs)[2])(cocs);

            /* ITfContext::GetProperty [12], GetAppProperty [13], TrackProperties [14], EnumProperties [15], CreateRangeBackup [17] */
            typedef HRESULT (WINAPI *fn_GetProp)(void *, const GUID *, void **);
            typedef HRESULT (WINAPI *fn_EnumProps)(void *, void **);
            typedef HRESULT (WINAPI *fn_CreateBackup)(void *, DWORD, void *, void **);
            void *prop = NULL;
            hr = ((fn_GetProp)xv[12])(ctx, &kGUID_PROP_TEST, &prop);
            CHECK(hr == S_OK && prop != NULL, "ITfContext::GetProperty hr=0x%08lx", (unsigned long)hr);
            if (prop && rng) {
                void **pv = *(void ***)prop;
                typedef HRESULT (WINAPI *fn_SetVal)(void *, DWORD, void *, const VARIANT *);
                typedef HRESULT (WINAPI *fn_GetVal)(void *, DWORD, void *, VARIANT *);
                VARIANT vset, vget;
                VariantInit(&vset); VariantInit(&vget);
                vset.vt = VT_I4; vset.lVal = 42;
                hr = ((fn_SetVal)pv[9])(prop, ec, rng, &vset);
                CHECK(hr == S_OK, "ITfProperty::SetValue hr=0x%08lx", (unsigned long)hr);
                hr = ((fn_GetVal)pv[5])(prop, ec, rng, &vget);
                CHECK(hr == S_OK && vget.vt == VT_I4 && vget.lVal == 42, "ITfProperty::GetValue vt=%d val=%ld", vget.vt, vget.lVal);
                /* Review fix #9a: empty-span [3, 3] overwrite and Clear */
                if (cos) {
                    void **osv = *(void ***)cos;
                    typedef HRESULT (WINAPI *fn_CreateRange)(void *, LONG, LONG, void **);
                    typedef HRESULT (WINAPI *fn_Clear)(void *, DWORD, void *);
                    void *erng = NULL;
                    if (((fn_CreateRange)osv[9])(cos, 3, 3, &erng) == S_OK && erng) {
                        vset.vt = VT_I4; vset.lVal = 11;
                        CHECK(((fn_SetVal)pv[9])(prop, ec, erng, &vset) == S_OK, "Empty-span SetValue(11)");
                        vset.lVal = 22;
                        CHECK(((fn_SetVal)pv[9])(prop, ec, erng, &vset) == S_OK, "Empty-span overwrite SetValue(22)");
                        VariantInit(&vget);
                        CHECK(((fn_GetVal)pv[5])(prop, ec, erng, &vget) == S_OK && vget.lVal == 22,
                              "Empty-span GetValue==22 got=%ld", vget.lVal);
                        CHECK(((fn_Clear)pv[10])(prop, ec, erng) == S_OK, "Empty-span Clear");
                        VariantInit(&vget);
                        CHECK(((fn_GetVal)pv[5])(prop, ec, erng, &vget) == S_FALSE, "Empty-span GetValue after Clear");
                        ((fn_RelFn)(*(void ***)erng)[2])(erng);
                    }
                }
                ((fn_RelFn)pv[2])(prop);
            }
            void *ep = NULL;
            hr = ((fn_EnumProps)xv[15])(ctx, &ep);
            CHECK(hr == S_OK && ep != NULL, "ITfContext::EnumProperties hr=0x%08lx", (unsigned long)hr);
            if (ep) ((fn_RelFn)(*(void ***)ep)[2])(ep);

            if (rng) {
                void *bak = NULL;
                hr = ((fn_CreateBackup)xv[17])(ctx, ec, rng, &bak);
                CHECK(hr == S_OK && bak != NULL, "ITfContext::CreateRangeBackup hr=0x%08lx", (unsigned long)hr);
                if (bak) {
                    void **bv = *(void ***)bak;
                    typedef HRESULT (WINAPI *fn_Restore)(void *, DWORD, void *);
                    hr = ((fn_Restore)bv[3])(bak, ec, rng);
                    CHECK(hr == S_OK, "ITfRangeBackup::Restore hr=0x%08lx", (unsigned long)hr);
                    ((fn_RelFn)bv[2])(bak);
                }
                ((fn_RelFn)(*(void ***)rng)[2])(rng);
            }
            if (cos) ((fn_RelFn)(*(void ***)cos)[2])(cos);

            ((fn_Pop)dv[5])(dm, 0);
            ((fn_RelFn)xv[2])(ctx);
        }
        ((fn_RelFn)dv[2])(dm);
    }

    /* ITfLangBarMgr::GetThreadMarshalInterface */
    void *lbm = NULL;
    hr = CoCreateInstance(&kCLSID_TF_LangBarMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_ITfLangBarMgr, &lbm);
    CHECK(hr == S_OK && lbm != NULL, "CoCreateInstance(LangBarMgr) hr=0x%08lx", (unsigned long)hr);
    if (lbm) {
        void **lv = *(void ***)lbm;
        typedef HRESULT (WINAPI *fn_GetTMI)(void *, DWORD, DWORD, const GUID *, IUnknown **);
        IUnknown *marsh = NULL;
        hr = ((fn_GetTMI)lv[5])(lbm, GetCurrentThreadId(), 0, &kIID_ITfThreadMgr, &marsh);
        CHECK(hr == S_OK && marsh != NULL, "GetThreadMarshalInterface(0) hr=0x%08lx", (unsigned long)hr);
        if (marsh) IUnknown_Release(marsh);
        hr = ((fn_GetTMI)lv[5])(lbm, GetCurrentThreadId(), 99, &kIID_ITfThreadMgr, &marsh);
        CHECK(hr == E_INVALIDARG, "GetThreadMarshalInterface bad type hr=0x%08lx", (unsigned long)hr);
        ((fn_RelFn)lv[2])(lbm);
    }

    ((fn_Deactivate)tv[4])(tm);
    ((fn_RelFn)tv[2])(tm);
}

/* =========================================================================
 * 3. WBEMDISP TESTS
 * ========================================================================= */
static const GUID kCLSID_SWbemLocator  = { 0x76A64158, 0xCB41, 0x11D1, { 0x8B,0x02,0x00,0x60,0x08,0x06,0xD9,0xB6 } };
static const GUID kIID_ISWbemLocator   = { 0x76A6415B, 0xCB41, 0x11D1, { 0x8B,0x02,0x00,0x60,0x08,0x06,0xD9,0xB6 } };

typedef struct MockWbemSink {
    IDispatchVtbl *vtbl;
    LONG refs;
    int obj_ready;
    int completed;
    HANDLE rel_ev;
} MockWbemSink;

static HRESULT WINAPI mws_QI(IDispatch *iface, REFIID iid, void **out)
{
    MockWbemSink *s = (MockWbemSink *)iface;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IDispatch)) {
        InterlockedIncrement(&s->refs); *out = iface; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mws_AddRef(IDispatch *iface) { return (ULONG)InterlockedIncrement(&((MockWbemSink *)iface)->refs); }
static ULONG WINAPI mws_Release(IDispatch *iface)
{
    MockWbemSink *s = (MockWbemSink *)iface;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 1 && s->rel_ev) SetEvent(s->rel_ev);
    return (ULONG)r;
}
static HRESULT WINAPI mws_GetTIC(IDispatch *iface, UINT *n) { (void)iface; *n = 0; return S_OK; }
static HRESULT WINAPI mws_GetTI(IDispatch *iface, UINT i, LCID l, ITypeInfo **t) { (void)iface; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mws_GetIDs(IDispatch *iface, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)iface; (void)r; (void)n; (void)c; (void)l; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI mws_Invoke(IDispatch *iface, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ex, UINT *ae)
{
    static const GUID kNullGuid = { 0 };
    MockWbemSink *s = (MockWbemSink *)iface;
    (void)l; (void)f; (void)dp; (void)res; (void)ex; (void)ae;
    /* Review fix #3: COM requires riid == IID_NULL */
    if (!IsEqualGUID(r, &kNullGuid)) return DISP_E_UNKNOWNINTERFACE;
    if (id == 1) s->obj_ready++;
    else if (id == 2) s->completed++;
    return S_OK;
}
static IDispatchVtbl g_mws_vtbl = { mws_QI, mws_AddRef, mws_Release, mws_GetTIC, mws_GetTI, mws_GetIDs, mws_Invoke };

static void check_dispatch_typeinfo(IDispatch *d, const char *label)
{
    UINT cnt = 0;
    HRESULT hr = IDispatch_GetTypeInfoCount(d, &cnt);
    CHECK(hr == S_OK && cnt == 1, "%s GetTypeInfoCount hr=0x%08lx cnt=%u", label, (unsigned long)hr, cnt);
    ITypeInfo *ti = NULL;
    hr = IDispatch_GetTypeInfo(d, 1, 0, &ti);
    CHECK(hr == DISP_E_BADINDEX && ti == NULL, "%s GetTypeInfo(1) hr=0x%08lx", label, (unsigned long)hr);
    hr = IDispatch_GetTypeInfo(d, 0, 0, &ti);
    CHECK(hr == S_OK && ti != NULL, "%s GetTypeInfo(0) hr=0x%08lx", label, (unsigned long)hr);
    if (ti) {
        TYPEATTR *ta = NULL;
        hr = ITypeInfo_GetTypeAttr(ti, &ta);
        CHECK(hr == S_OK && ta != NULL, "%s GetTypeAttr", label);
        if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);
        BSTR mops = (BSTR)(uintptr_t)1;
        hr = ITypeInfo_GetMops(ti, -1, &mops);
        CHECK(hr == S_OK && mops == NULL, "%s GetMops hr=0x%08lx", label, (unsigned long)hr);
        ITypeInfo_Release(ti);
    }
}

static void test_wbemdisp(void)
{
    void *loc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SWbemLocator, NULL, CLSCTX_INPROC_SERVER, &kIID_ISWbemLocator, &loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance(SWbemLocator) hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;

    check_dispatch_typeinfo((IDispatch *)loc, "SWbemLocator");

    void **lv = *(void ***)loc;
    /* ISWbemLocator: [7] ConnectServer, [8] get_Security_ */
    typedef HRESULT (WINAPI *fn_GetSec)(void *, void **);
    void *sec = NULL;
    hr = ((fn_GetSec)lv[8])(loc, &sec);
    CHECK(hr == S_OK && sec != NULL, "SWbemLocator::get_Security_");
    if (sec) {
        check_dispatch_typeinfo((IDispatch *)sec, "SWbemSecurity");
        void **sv = *(void ***)sec;
        /* ISWbemSecurity: [11] get_Privileges */
        void *pset = NULL;
        hr = ((fn_GetSec)sv[11])(sec, &pset);
        CHECK(hr == S_OK && pset != NULL, "SWbemSecurity::get_Privileges hr=0x%08lx", (unsigned long)hr);
        if (pset) {
            check_dispatch_typeinfo((IDispatch *)pset, "SWbemPrivilegeSet");
            void **pv = *(void ***)pset;
            /* ISWbemPrivilegeSet: [7] get__NewEnum, [8] Item, [9] get_Count, [10] Add, [11] Remove, [12] DeleteAll, [13] AddAsString */
            typedef HRESULT (WINAPI *fn_Add)(void *, LONG, VARIANT_BOOL, void **);
            typedef HRESULT (WINAPI *fn_AddStr)(void *, BSTR, VARIANT_BOOL, void **);
            typedef HRESULT (WINAPI *fn_GetCnt)(void *, LONG *);
            typedef HRESULT (WINAPI *fn_Item)(void *, LONG, void **);
            typedef HRESULT (WINAPI *fn_Remove)(void *, LONG);
            typedef HRESULT (WINAPI *fn_DelAll)(void *);
            typedef HRESULT (WINAPI *fn_NewEnum)(void *, IUnknown **);
            void *p1 = NULL, *p2 = NULL;
            hr = ((fn_Add)pv[10])(pset, 19 /* wbemPrivilegeDebug */, VARIANT_TRUE, &p1);
            CHECK(hr == S_OK && p1 != NULL, "PrivilegeSet::Add(19) hr=0x%08lx", (unsigned long)hr);
            BSTR bname = SysAllocString(L"SeSecurityPrivilege");
            hr = ((fn_AddStr)pv[13])(pset, bname, VARIANT_TRUE, &p2);
            SysFreeString(bname);
            CHECK(hr == S_OK && p2 != NULL, "PrivilegeSet::AddAsString hr=0x%08lx", (unsigned long)hr);
            LONG cnt = 0;
            CHECK(((fn_GetCnt)pv[9])(pset, &cnt) == S_OK && cnt == 2, "PrivilegeSet::get_Count=%ld", cnt);
            IUnknown *en = NULL;
            CHECK(((fn_NewEnum)pv[7])(pset, &en) == S_OK && en != NULL, "PrivilegeSet::get__NewEnum");
            if (en) IUnknown_Release(en);
            void *pget = NULL;
            CHECK(((fn_Item)pv[8])(pset, 19, &pget) == S_OK && pget != NULL, "PrivilegeSet::Item(19)");
            if (pget) {
                check_dispatch_typeinfo((IDispatch *)pget, "SWbemPrivilege");
                ((fn_RelFn)(*(void ***)pget)[2])(pget);
            }
            CHECK(((fn_Remove)pv[11])(pset, 19) == S_OK, "PrivilegeSet::Remove(19)");
            CHECK(((fn_DelAll)pv[12])(pset) == S_OK, "PrivilegeSet::DeleteAll");
            CHECK(((fn_GetCnt)pv[9])(pset, &cnt) == S_OK && cnt == 0, "PrivilegeSet::get_Count after DeleteAll=%ld", cnt);
            if (p1) ((fn_RelFn)(*(void ***)p1)[2])(p1);
            if (p2) ((fn_RelFn)(*(void ***)p2)[2])(p2);
            ((fn_RelFn)pv[2])(pset);
        }
        ((fn_RelFn)sv[2])(sec);
    }

    /* ConnectServer & test async / ExecQueryAsync / SubclassesOf / ExecNotificationQuery */
    typedef HRESULT (WINAPI *fn_Connect)(void *, BSTR, BSTR, BSTR, BSTR, BSTR, BSTR, LONG, IDispatch *, void **);
    BSTR ns = SysAllocString(L"root\\cimv2");
    void *svc = NULL;
    hr = ((fn_Connect)lv[7])(loc, NULL, ns, NULL, NULL, NULL, NULL, 0, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL, "SWbemLocator::ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (svc) {
        check_dispatch_typeinfo((IDispatch *)svc, "SWbemServices");
        void **sv = *(void ***)svc;
        /* ISWbemServices: [13] SubclassesOf, [16] ExecQueryAsync, [21] ExecNotificationQuery */
        MockWbemSink wsink = { &g_mws_vtbl, 1, 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
        typedef HRESULT (WINAPI *fn_ExecQueryAsync)(void *, IDispatch *, BSTR, BSTR, LONG, IDispatch *, IDispatch *);
        BSTR q = SysAllocString(L"SELECT * FROM Win32_OperatingSystem");
        BSTR ql = SysAllocString(L"WQL");
        hr = ((fn_ExecQueryAsync)sv[16])(svc, (IDispatch *)&wsink, q, ql, 0, NULL, NULL);
        if (hr == S_OK && wsink.rel_ev) WaitForSingleObject(wsink.rel_ev, 5000);
        if (wsink.rel_ev) CloseHandle(wsink.rel_ev);
        CHECK(hr == S_OK && wsink.completed >= 1, "ExecQueryAsync hr=0x%08lx ready=%d done=%d",
              (unsigned long)hr, wsink.obj_ready, wsink.completed);
        SysFreeString(q); SysFreeString(ql);

        typedef HRESULT (WINAPI *fn_SubclassesOf)(void *, BSTR, LONG, IDispatch *, void **);
        void *sub = NULL;
        hr = ((fn_SubclassesOf)sv[13])(svc, NULL, 0, NULL, &sub);
        CHECK(hr == S_OK && sub != NULL, "SubclassesOf hr=0x%08lx", (unsigned long)hr);
        if (sub) ((fn_RelFn)(*(void ***)sub)[2])(sub);

        typedef HRESULT (WINAPI *fn_ExecNotif)(void *, BSTR, BSTR, LONG, IDispatch *, void **);
        BSTR nq = SysAllocString(L"SELECT * FROM __InstanceCreationEvent");
        void *esrc = NULL;
        hr = ((fn_ExecNotif)sv[21])(svc, nq, NULL, 0, NULL, &esrc);
        CHECK(hr == (HRESULT)0x80041008L && esrc == NULL, "ExecNotificationQuery(iFlags=0) expected WBEM_E_INVALID_PARAMETER, hr=0x%08lx", (unsigned long)hr);
        hr = ((fn_ExecNotif)sv[21])(svc, nq, NULL, 0x30 /* WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY */, NULL, &esrc);
        SysFreeString(nq);
        CHECK(hr == S_OK && esrc != NULL, "ExecNotificationQuery(0x30) hr=0x%08lx", (unsigned long)hr);
        if (esrc) {
            check_dispatch_typeinfo((IDispatch *)esrc, "SWbemEventSource");
            ((fn_RelFn)(*(void ***)esrc)[2])(esrc);
        }
        /* Review fix #5: bad guest BSTR pointer must return WBEM_E_INVALID_PARAMETER, not crash */
        BSTR bad_bstr = (BSTR)(uintptr_t)0x1234;
        void *bad_set = NULL;
        typedef HRESULT (WINAPI *fn_ExecQuery)(void *, BSTR, BSTR, LONG, IDispatch *, void **);
        CHECK(((fn_ExecQuery)sv[15])(svc, bad_bstr, NULL, 0, NULL, &bad_set) == (HRESULT)0x80041008L,
              "ExecQuery bad guest BSTR");
        CHECK(((fn_ExecNotif)sv[21])(svc, bad_bstr, NULL, 0, NULL, &bad_set) == (HRESULT)0x80041008L,
              "ExecNotificationQuery bad guest BSTR");
        ((fn_RelFn)sv[2])(svc);
    }

    ((fn_RelFn)lv[2])(loc);
}

/* =========================================================================
 * 4. MSXML TESTS
 * ========================================================================= */
static const GUID kCLSID_DOMDocument60        = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kCLSID_XMLSchemaCache60     = { 0x88D96A07, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kIID_IXMLDOMDocument2       = { 0x2933BF95, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };
static const GUID kIID_IXMLDOMSelection       = { 0xAA634FC7, 0x5888, 0x44A7, { 0xA2,0x57,0x3A,0x47,0x15,0x0D,0x3A,0x0E } };
static const GUID kIID_IXMLDOMSchemaCollection= { 0x373984C8, 0xB845, 0x449B, { 0x91,0xE7,0x45,0xAC,0x83,0x03,0x6A,0xDE } };

/* Minimal mock IMoniker backed by an IStream for testing IPersistMoniker::Load/Save */
typedef struct MockStreamMoniker {
    void **vtbl;
    LONG refs;
    IStream *stm;
} MockStreamMoniker;

static HRESULT WINAPI msm_QI(MockStreamMoniker *m, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IMoniker)) {
        InterlockedIncrement(&m->refs); *out = m; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msm_AddRef(MockStreamMoniker *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI msm_Release(MockStreamMoniker *m) { return (ULONG)InterlockedDecrement(&m->refs); }
static HRESULT WINAPI msm_NotImpl(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI msm_BindToStorage(MockStreamMoniker *m, void *pbc, void *left, const GUID *iid, void **out)
{
    (void)pbc; (void)left; (void)iid;
    if (!out) return E_POINTER;
    if (!m->stm) { *out = NULL; return E_FAIL; }
    IStream_AddRef(m->stm);
    *out = m->stm;
    return S_OK;
}
static void *g_msm_vtbl[23] = {
    (void *)msm_QI, (void *)msm_AddRef, (void *)msm_Release,
    (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl,
    (void *)msm_NotImpl, (void *)msm_BindToStorage,
    (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl,
    (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl,
    (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl
};

/* Partial-write IStream (writes at most 5 bytes per Write() call) for Review fix #13 */
typedef struct PartialWriteStream {
    void **vtbl;
    LONG refs;
    ULONG total_written;
    int write_calls;
} PartialWriteStream;

static HRESULT WINAPI pws_QI(PartialWriteStream *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IStream)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pws_AddRef(PartialWriteStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI pws_Release(PartialWriteStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI pws_Read(PartialWriteStream *s, void *pv, ULONG cb, ULONG *rd)
{
    (void)s; (void)pv; (void)cb; if (rd) *rd = 0; return S_FALSE;
}
static HRESULT WINAPI pws_Write(PartialWriteStream *s, const void *pv, ULONG cb, ULONG *wr)
{
    (void)pv;
    ULONG take = cb > 5 ? 5 : cb;
    s->total_written += take;
    s->write_calls++;
    if (wr) *wr = take;
    return S_OK;
}
static void *g_pws_vtbl[14] = {
    (void *)pws_QI, (void *)pws_AddRef, (void *)pws_Release,
    (void *)pws_Read, (void *)pws_Write,
    (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl,
    (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl
};

/* Mock moniker returning S_OK with *out = NULL for Review fix #10d */
static HRESULT WINAPI msm_BindNullOk(MockStreamMoniker *m, void *pbc, void *left, const GUID *iid, void **out)
{
    (void)m; (void)pbc; (void)left; (void)iid;
    if (out) *out = NULL;
    return S_OK;
}
static void *g_msm_nullok_vtbl[23] = {
    (void *)msm_QI, (void *)msm_AddRef, (void *)msm_Release,
    (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl,
    (void *)msm_NotImpl, (void *)msm_BindNullOk,
    (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl,
    (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl,
    (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl, (void *)msm_NotImpl
};

static IStream *make_mem_stream(const char *data)
{
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, strlen(data) + 1);
    if (!hg) return NULL;
    void *p = GlobalLock(hg);
    memcpy(p, data, strlen(data));
    GlobalUnlock(hg);
    IStream *stm = NULL;
    if (CreateStreamOnHGlobal(hg, TRUE, &stm) != S_OK) { GlobalFree(hg); return NULL; }
    ULARGE_INTEGER sz; sz.QuadPart = strlen(data);
    IStream_SetSize(stm, sz);
    LARGE_INTEGER z; z.QuadPart = 0;
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    return stm;
}

static void test_msxml(void)
{
    void *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLDOMDocument2, &doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(DOMDocument60) hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    check_dispatch_typeinfo((IDispatch *)doc, "DOMDocument60");
    void **dv = *(void ***)doc;

    /* IProvideClassInfo::GetClassInfo */
    IProvideClassInfo *pci = NULL;
    hr = ((fn_QIFn)dv[0])(doc, &kIID_IProvideClassInfo, (void **)&pci);
    CHECK(hr == S_OK && pci != NULL, "QI IProvideClassInfo");
    if (pci) {
        ITypeInfo *ti = NULL;
        hr = IProvideClassInfo_GetClassInfo(pci, &ti);
        CHECK(hr == S_OK && ti != NULL, "GetClassInfo hr=0x%08lx", (unsigned long)hr);
        if (ti) ITypeInfo_Release(ti);
        IProvideClassInfo_Release(pci);
    }

    /* IConnectionPointContainer::EnumConnectionPoints + IConnectionPoint::EnumConnections */
    IConnectionPointContainer *cpc = NULL;
    hr = ((fn_QIFn)dv[0])(doc, &kIID_ICPC, (void **)&cpc);
    CHECK(hr == S_OK && cpc != NULL, "QI IConnectionPointContainer");
    if (cpc) {
        IEnumConnectionPoints *ecp = NULL;
        hr = IConnectionPointContainer_EnumConnectionPoints(cpc, &ecp);
        CHECK(hr == S_OK && ecp != NULL, "EnumConnectionPoints hr=0x%08lx", (unsigned long)hr);
        if (ecp) {
            IConnectionPoint *cp = NULL; ULONG got = 0;
            hr = IEnumConnectionPoints_Next(ecp, 1, &cp, &got);
            CHECK(hr == S_OK && got == 1 && cp != NULL, "EnumConnectionPoints::Next");
            if (cp) {
                IEnumConnections *ec = NULL;
                hr = IConnectionPoint_EnumConnections(cp, &ec);
                CHECK(hr == S_OK && ec != NULL, "EnumConnections hr=0x%08lx", (unsigned long)hr);
                if (ec) IEnumConnections_Release(ec);
                IConnectionPoint_Release(cp);
            }
            IEnumConnectionPoints_Release(ecp);
        }
        IConnectionPointContainer_Release(cpc);
    }

    /* IPersistMoniker::Load + GetCurMoniker + SaveCompleted + Save
     * Keep mk alive until after doc->Release() since doc retains cur_moniker! */
    IStream *in_stm = make_mem_stream("<root><item id='1'>a</item><item id='2'>b</item></root>");
    IStream *out_stm = make_mem_stream("");
    MockStreamMoniker mk = { g_msm_vtbl, 1, in_stm };
    MockStreamMoniker mk_out = { g_msm_vtbl, 1, out_stm };
    void *pm = NULL;
    hr = ((fn_QIFn)dv[0])(doc, &kIID_IPersistMoniker, &pm);
    CHECK(hr == S_OK && pm != NULL, "QI IPersistMoniker");
    if (pm) {
        void **pv = *(void ***)pm;
        typedef HRESULT (WINAPI *fn_PMLoad)(void *, BOOL, void *, void *, DWORD);
        typedef HRESULT (WINAPI *fn_PMSave)(void *, void *, void *, BOOL);
        typedef HRESULT (WINAPI *fn_PMSaveDone)(void *, void *, void *);
        typedef HRESULT (WINAPI *fn_PMGetCur)(void *, void **);
        hr = ((fn_PMLoad)pv[5])(pm, TRUE, &mk, NULL, 0);
        CHECK(hr == S_OK, "MSXML IPersistMoniker::Load hr=0x%08lx", (unsigned long)hr);
        void *cur = NULL;
        hr = ((fn_PMGetCur)pv[8])(pm, &cur);
        CHECK(hr == S_OK && cur == &mk, "MSXML IPersistMoniker::GetCurMoniker hr=0x%08lx", (unsigned long)hr);
        if (cur) ((fn_RelFn)(*(void ***)cur)[2])(cur);
        CHECK(((fn_PMSaveDone)pv[7])(pm, &mk, NULL) == S_OK, "MSXML IPersistMoniker::SaveCompleted");
        hr = ((fn_PMSave)pv[6])(pm, &mk_out, NULL, FALSE);
        CHECK(hr == S_OK, "MSXML IPersistMoniker::Save hr=0x%08lx", (unsigned long)hr);
        /* Review fix #10d: Save with S_OK+NULL stream must return E_FAIL */
        MockStreamMoniker mk_nullok = { g_msm_nullok_vtbl, 1, NULL };
        CHECK(((fn_PMSave)pv[6])(pm, &mk_nullok, NULL, TRUE) == E_FAIL, "MSXML Save NULL stream returns E_FAIL");
        ((fn_RelFn)pv[2])(pm);
    }

    /* IStream::CopyTo on DOMDocument */
    IStream *doc_stm = NULL;
    hr = ((fn_QIFn)dv[0])(doc, &kIID_IStream, (void **)&doc_stm);
    CHECK(hr == S_OK && doc_stm != NULL, "QI IStream on DOMDocument");
    if (doc_stm) {
        PartialWriteStream pws = { g_pws_vtbl, 1, 0, 0 };
        ULARGE_INTEGER cb, rd, wr;
        cb.QuadPart = 4096; rd.QuadPart = 0; wr.QuadPart = 0;
        /* Review fix #13: DocStream::CopyTo loops cleanly over partial Write() calls */
        hr = IStream_CopyTo(doc_stm, (IStream *)&pws, cb, &rd, &wr);
        CHECK(hr == S_OK && rd.QuadPart > 10 && wr.QuadPart == rd.QuadPart && pws.write_calls > 2,
              "DocStream::CopyTo partial write hr=0x%08lx rd=%llu wr=%llu calls=%d",
              (unsigned long)hr, (unsigned long long)rd.QuadPart, (unsigned long long)wr.QuadPart, pws.write_calls);
        IStream_Release(doc_stm);
    }

    /* Win11-required E_NOTIMPL: IPersistStreamInit::GetSizeMax */
    void *psi = NULL;
    hr = ((fn_QIFn)dv[0])(doc, &kIID_IPersistStreamInit, &psi);
    if (psi) {
        void **pv = *(void ***)psi;
        typedef HRESULT (WINAPI *fn_GetSizeMax)(void *, ULARGE_INTEGER *);
        ULARGE_INTEGER sz; sz.QuadPart = 0;
        CHECK(((fn_GetSizeMax)pv[7])(psi, &sz) == E_NOTIMPL, "MSXML IPersistStreamInit::GetSizeMax must stay E_NOTIMPL");
        ((fn_RelFn)pv[2])(psi);
    }

    /* IXMLDOMSelection: selectNodes -> expr, context, matches, getProperty/setProperty, removeNext, removeAll */
    /* IXMLDOMNode::selectNodes is vtable slot 36 */
    typedef HRESULT (WINAPI *fn_SelectNodes)(void *, BSTR, void **);
    BSTR xp = SysAllocString(L"//item");
    void *nl = NULL;
    hr = ((fn_SelectNodes)dv[36])(doc, xp, &nl);
    SysFreeString(xp);
    CHECK(hr == S_OK && nl != NULL, "selectNodes(//item) hr=0x%08lx", (unsigned long)hr);
    if (nl) {
        void *sel = NULL;
        hr = ((fn_QIFn)(*(void ***)nl)[0])(nl, &kIID_IXMLDOMSelection, &sel);
        CHECK(hr == S_OK && sel != NULL, "QI IXMLDOMSelection");
        if (sel) {
            void **sv = *(void ***)sel;
            /* IXMLDOMSelection extends IXMLDOMNodeList (slots 0..11):
             * [12] get_expr, [13] put_expr, [14] get_context, [15] putref_context,
             * [16] peekNode, [17] matches, [18] removeNext, [19] removeAll,
             * [20] clone, [21] getProperty, [22] setProperty */
            typedef HRESULT (WINAPI *fn_GetExpr)(void *, BSTR *);
            typedef HRESULT (WINAPI *fn_PutExpr)(void *, BSTR);
            typedef HRESULT (WINAPI *fn_GetCtx)(void *, void **);
            typedef HRESULT (WINAPI *fn_GetLen)(void *, LONG *);
            typedef HRESULT (WINAPI *fn_RemNext)(void *, void **);
            typedef HRESULT (WINAPI *fn_RemAll)(void *);
            typedef HRESULT (WINAPI *fn_GetProp)(void *, BSTR, VARIANT *);
            typedef HRESULT (WINAPI *fn_SetProp)(void *, BSTR, VARIANT);
            BSTR expr = NULL;
            hr = ((fn_GetExpr)sv[12])(sel, &expr);
            CHECK(hr == S_OK && expr != NULL && wcscmp(expr, L"//item") == 0, "Selection::get_expr");
            if (expr) SysFreeString(expr);
            void *ctx_node = NULL;
            hr = ((fn_GetCtx)sv[14])(sel, &ctx_node);
            CHECK(hr == S_OK && ctx_node != NULL, "Selection::get_context");
            if (ctx_node) ((fn_RelFn)(*(void ***)ctx_node)[2])(ctx_node);
            BSTR pname = SysAllocString(L"SelectionLanguage");
            VARIANT pv; VariantInit(&pv); pv.vt = VT_BSTR; pv.bstrVal = SysAllocString(L"XPath");
            CHECK(((fn_SetProp)sv[22])(sel, pname, pv) == S_OK, "Selection::setProperty");
            VariantClear(&pv);
            CHECK(((fn_GetProp)sv[21])(sel, pname, &pv) == S_OK && pv.vt == VT_BSTR, "Selection::getProperty");
            VariantClear(&pv);
            SysFreeString(pname);

            void *removed = NULL;
            hr = ((fn_RemNext)sv[18])(sel, &removed);
            CHECK(hr == S_OK && removed != NULL, "Selection::removeNext hr=0x%08lx", (unsigned long)hr);
            if (removed) ((fn_RelFn)(*(void ***)removed)[2])(removed);
            hr = ((fn_RemAll)sv[19])(sel);
            CHECK(hr == S_OK, "Selection::removeAll hr=0x%08lx", (unsigned long)hr);
            BSTR xp2 = SysAllocString(L"//item");
            hr = ((fn_PutExpr)sv[13])(sel, xp2);
            SysFreeString(xp2);
            CHECK(hr == S_OK, "Selection::put_expr");
            LONG rem_len = -1;
            CHECK(((fn_GetLen)sv[8])(sel, &rem_len) == S_OK && rem_len == 0, "Selection after removeAll len=%ld", rem_len);
            /* Review fix #11: putref_context must reject a node from a foreign Document */
            void *doc2 = NULL;
            if (CoCreateInstance(&kCLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLDOMDocument2, &doc2) == S_OK && doc2) {
                typedef HRESULT (WINAPI *fn_PutCtx)(void *, void *);
                CHECK(((fn_PutCtx)sv[15])(sel, doc2) == E_INVALIDARG, "Selection::putref_context foreign doc E_INVALIDARG");
                ((fn_RelFn)(*(void ***)doc2)[2])(doc2);
            }
            ((fn_RelFn)sv[2])(sel);
        }
        ((fn_RelFn)(*(void ***)nl)[2])(nl);
    }

    /* SchemaCache60: get__newEnum implemented, get/remove remain Win11-required E_NOTIMPL */
    void *sc = NULL;
    hr = CoCreateInstance(&kCLSID_XMLSchemaCache60, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLDOMSchemaCollection, &sc);
    CHECK(hr == S_OK && sc != NULL, "CoCreateInstance(XMLSchemaCache60)");
    if (sc) {
        void **scv = *(void ***)sc;
        /* [8] get, [9] remove, [13] get__newEnum */
        typedef HRESULT (WINAPI *fn_NewEnum)(void *, IUnknown **);
        typedef HRESULT (WINAPI *fn_ScGet)(void *, BSTR, void **);
        IUnknown *en = NULL;
        hr = ((fn_NewEnum)scv[13])(sc, &en);
        CHECK(hr == S_OK && en != NULL, "SchemaCache60::get__newEnum hr=0x%08lx", (unsigned long)hr);
        if (en) IUnknown_Release(en);
        void *node_out = NULL;
        CHECK(((fn_ScGet)scv[8])(sc, NULL, &node_out) == E_NOTIMPL, "SchemaCache60::get stays E_NOTIMPL");
        ((fn_RelFn)scv[2])(sc);
    }

    ((fn_RelFn)dv[2])(doc);
    if (in_stm) IStream_Release(in_stm);
    if (out_stm) IStream_Release(out_stm);
}

/* =========================================================================
 * 5. P123_COM_CLASSES TESTS
 * ========================================================================= */
static const GUID kCLSID_WinHttpRequest    = { 0x2087C2F4, 0x2CEF, 0x4953, { 0xA8,0xAB,0x66,0x77,0x9B,0x67,0x04,0x95 } };
static const GUID kCLSID_XMLDocument       = { 0xCFC399AF, 0xD876, 0x11D0, { 0x9C,0x10,0x00,0xC0,0x4F,0xC9,0x9C,0x8E } };
static const GUID kCLSID_MsiInstaller      = { 0x000C1090, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_DNWithBinary      = { 0x7E99C0A3, 0xF935, 0x11D2, { 0xBA,0x96,0x00,0xC0,0x4F,0xB6,0xD0,0xD1 } };
static const GUID kCLSID_DNWithString      = { 0x334857CC, 0xF934, 0x11D2, { 0xBA,0x96,0x00,0xC0,0x4F,0xB6,0xD0,0xD1 } };
static const GUID kCLSID_Pathname          = { 0x080D0D78, 0xF421, 0x11D0, { 0xA3,0x6E,0x00,0xC0,0x4F,0xB9,0x50,0xDC } };
static const GUID kCLSID_ADSystemInfo      = { 0x50B6327F, 0xAFD1, 0x11D2, { 0x9C,0xB9,0x00,0x00,0xF8,0x7A,0x36,0x9E } };
static const GUID kCLSID_ADs               = { 0x228D9A82, 0xC302, 0x11CF, { 0x9A,0xA4,0x00,0xAA,0x00,0x4A,0x56,0x91 } };
static const GUID kCLSID_PackagerMoniker   = { 0x00000308, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_StdOleLink        = { 0x00000300, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_PSEnumVariant     = { 0x00020421, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_NewMoniker        = { 0xECABAFC6, 0x7F19, 0x11D2, { 0x97,0x8E,0x00,0x00,0xF8,0x75,0x7E,0x2A } };
static const GUID kCLSID_SharedPropMgr     = { 0x2A005C11, 0xA5DE, 0x11CF, { 0x9E,0x66,0x00,0xAA,0x00,0xA3,0xF4,0x64 } };
static const GUID kCLSID_Package           = { 0xF20DA720, 0xC02F, 0x11CE, { 0x92,0x7B,0x08,0x00,0x09,0x5A,0xE3,0x40 } };
static const GUID kIID_IADs                = { 0xFD8256D0, 0xFD15, 0x11CE, { 0xAB,0xC4,0x02,0x60,0x8C,0x9E,0x75,0x53 } };
static const GUID kIID_IXMLDocument        = { 0xF52E2B61, 0x18A1, 0x11D1, { 0xB1,0x05,0x00,0x80,0x5F,0x49,0x91,0x6B } };

typedef struct MockClientSite {
    void **vtbl;
    LONG refs;
    int get_moniker_calls;
} MockClientSite;

static HRESULT WINAPI mcsite_QI(MockClientSite *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IOleClientSite)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mcsite_AddRef(MockClientSite *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mcsite_Release(MockClientSite *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mcsite_SaveObj(MockClientSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI mcsite_GetMoniker(MockClientSite *s, DWORD assign, DWORD which, IUnknown **ppmk)
{
    (void)assign; (void)which;
    s->get_moniker_calls++;
    if (ppmk) *ppmk = NULL;
    return MK_E_UNAVAILABLE;
}
static void *g_mcsite_vtbl[] = {
    (void *)mcsite_QI, (void *)mcsite_AddRef, (void *)mcsite_Release,
    (void *)mcsite_SaveObj, (void *)mcsite_GetMoniker, (void *)mcsite_SaveObj,
    (void *)mcsite_SaveObj, (void *)mcsite_SaveObj, (void *)mcsite_SaveObj
};

typedef struct MockAdvSink {
    void **vtbl;
    LONG refs;
} MockAdvSink;
static HRESULT WINAPI mas_QI(MockAdvSink *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown)) { InterlockedIncrement(&s->refs); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mas_AddRef(MockAdvSink *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mas_Release(MockAdvSink *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static void WINAPI mas_Noop(MockAdvSink *s) { (void)s; }
static void *g_mas_vtbl[] = {
    (void *)mas_QI, (void *)mas_AddRef, (void *)mas_Release,
    (void *)mas_Noop, (void *)mas_Noop, (void *)mas_Noop, (void *)mas_Noop, (void *)mas_Noop
};

static void test_ole_object_common(const GUID *clsid, const char *label)
{
    void *obj = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_IOleObject, &obj);
    CHECK(hr == S_OK && obj != NULL, "%s CoCreateInstance(IOleObject) hr=0x%08lx", label, (unsigned long)hr);
    if (!obj) return;
    void **v = *(void ***)obj;
    /* IOleObject: [3] SetClientSite, [8] GetMoniker, [9] InitFromData, [10] GetClipboardData,
     * [12] EnumVerbs, [17] SetExtent, [18] GetExtent, [19] Advise, [20] Unadvise, [21] EnumAdvise, [23] SetColorScheme */
    typedef HRESULT (WINAPI *fn_SetSite)(void *, void *);
    typedef HRESULT (WINAPI *fn_GetMk)(void *, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *fn_InitData)(void *, void *, BOOL, DWORD);
    typedef HRESULT (WINAPI *fn_GetClip)(void *, DWORD, void **);
    typedef HRESULT (WINAPI *fn_EnumVerbs)(void *, void **);
    typedef HRESULT (WINAPI *fn_Extent)(void *, DWORD, SIZEL *);
    typedef HRESULT (WINAPI *fn_Advise)(void *, void *, DWORD *);
    typedef HRESULT (WINAPI *fn_Unadvise)(void *, DWORD);
    typedef HRESULT (WINAPI *fn_EnumAdv)(void *, void **);
    typedef HRESULT (WINAPI *fn_Color)(void *, void *);

    void *mk = NULL;
    CHECK(((fn_GetMk)v[8])(obj, 0, 0, &mk) == OLE_E_CANT_GETMONIKER, "%s GetMoniker no site", label);
    MockClientSite cs = { g_mcsite_vtbl, 1, 0 };
    CHECK(((fn_SetSite)v[3])(obj, &cs) == S_OK, "%s SetClientSite", label);
    CHECK(((fn_GetMk)v[8])(obj, 0, 0, &mk) == MK_E_UNAVAILABLE && cs.get_moniker_calls == 1, "%s GetMoniker delegates", label);
    CHECK(((fn_SetSite)v[3])(obj, NULL) == S_OK, "%s clear site", label);

    CHECK(((fn_InitData)v[9])(obj, NULL, TRUE, 0) == S_FALSE, "%s InitFromData", label);
    void *clip = NULL;
    CHECK(((fn_GetClip)v[10])(obj, 0, &clip) == OLE_E_NOTRUNNING && clip == NULL, "%s GetClipboardData", label);

    void *verbs = NULL;
    hr = ((fn_EnumVerbs)v[12])(obj, &verbs);
    CHECK(hr != E_NOTIMPL, "%s EnumVerbs not E_NOTIMPL (hr=0x%08lx)", label, (unsigned long)hr);
    if (verbs) ((fn_RelFn)(*(void ***)verbs)[2])(verbs);

    SIZEL sz_get = { 0, 0 }, sz_set = { 1234, 5678 };
    CHECK(((fn_Extent)v[18])(obj, 1, &sz_get) == OLE_E_BLANK, "%s GetExtent before SetExtent", label);
    CHECK(((fn_Extent)v[17])(obj, 1, &sz_set) == S_OK, "%s SetExtent", label);
    CHECK(((fn_Extent)v[18])(obj, 1, &sz_get) == S_OK && sz_get.cx == 1234 && sz_get.cy == 5678, "%s GetExtent round-trip", label);
    /* Review fix #14: unaligned guest SIZEL pointer via memcpy */
    unsigned char raw_sz[sizeof(SIZEL) + 2];
    memset(raw_sz, 0, sizeof(raw_sz));
    SIZEL sz_u = { 777, 888 };
    memcpy(raw_sz + 1, &sz_u, sizeof(SIZEL));
    CHECK(((fn_Extent)v[17])(obj, 1, (SIZEL *)(raw_sz + 1)) == S_OK, "%s SetExtent unaligned", label);
    memset(raw_sz, 0, sizeof(raw_sz));
    CHECK(((fn_Extent)v[18])(obj, 1, (SIZEL *)(raw_sz + 1)) == S_OK, "%s GetExtent unaligned", label);
    SIZEL sz_out = { 0, 0 };
    memcpy(&sz_out, raw_sz + 1, sizeof(SIZEL));
    CHECK(sz_out.cx == 777 && sz_out.cy == 888, "%s GetExtent unaligned round-trip", label);

    MockAdvSink as = { g_mas_vtbl, 1 };
    DWORD cookie = 0;
    CHECK(((fn_Advise)v[19])(obj, &as, &cookie) == S_OK && cookie != 0, "%s Advise", label);
    void *eadv = NULL;
    CHECK(((fn_EnumAdv)v[21])(obj, &eadv) == E_NOTIMPL && eadv == NULL, "%s EnumAdvise", label);
    CHECK(((fn_Unadvise)v[20])(obj, cookie) == S_OK, "%s Unadvise", label);

    DWORD pal = 0x00010300;
    CHECK(((fn_Color)v[23])(obj, NULL) == E_INVALIDARG, "%s SetColorScheme(NULL)", label);
    CHECK(((fn_Color)v[23])(obj, &pal) == S_OK, "%s SetColorScheme", label);

    ((fn_RelFn)v[2])(obj);
}

static void test_p123_com_classes(void)
{
    /* TypeInfo across P1-P3 IDispatch classes */
    static const struct { const GUID *clsid; const char *name; } disp_classes[] = {
        { &kCLSID_WinHttpRequest, "WinHttpRequest" },
        { &kCLSID_MsiInstaller,   "MsiInstaller" },
        { &kCLSID_DNWithBinary,   "DNWithBinary" },
        { &kCLSID_DNWithString,   "DNWithString" },
        { &kCLSID_Pathname,       "Pathname" },
        { &kCLSID_ADSystemInfo,   "ADSystemInfo" },
        { &kCLSID_SharedPropMgr,  "SharedPropertyGroupManager" },
    };
    for (size_t i = 0; i < sizeof(disp_classes) / sizeof(disp_classes[0]); i++) {
        IDispatch *d = NULL;
        HRESULT hr = CoCreateInstance(disp_classes[i].clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&d);
        CHECK(hr == S_OK && d != NULL, "%s CoCreateInstance hr=0x%08lx", disp_classes[i].name, (unsigned long)hr);
        if (d) {
            check_dispatch_typeinfo(d, disp_classes[i].name);
            /* Exercise ITypeInfo::GetTypeComp + GetFuncDesc + GetNames */
            ITypeInfo *ti = NULL;
            if (IDispatch_GetTypeInfo(d, 0, 0, &ti) == S_OK && ti) {
                FUNCDESC *fd = NULL;
                hr = ITypeInfo_GetFuncDesc(ti, 0, &fd);
                CHECK(hr == S_OK && fd != NULL, "%s GetFuncDesc(0)", disp_classes[i].name);
                if (fd) {
                    BSTR nm = NULL; UINT got = 0;
                    CHECK(ITypeInfo_GetNames(ti, fd->memid, &nm, 1, &got) == S_OK && got == 1 && nm != NULL,
                          "%s GetNames", disp_classes[i].name);
                    if (nm) SysFreeString(nm);
                    ITypeInfo_ReleaseFuncDesc(ti, fd);
                }
                ITypeComp *tc = NULL;
                CHECK(ITypeInfo_GetTypeComp(ti, &tc) == S_OK && tc != NULL, "%s GetTypeComp", disp_classes[i].name);
                if (tc) ITypeComp_Release(tc);
                ITypeInfo_Release(ti);
            }
            IDispatch_Release(d);
        }
    }

    /* CLSID_XMLDocument: IPersistMoniker + Win11-required E_NOTIMPL preserved */
    void *xdoc = NULL;
    IStream *xstm = make_mem_stream("<hello>world</hello>");
    MockStreamMoniker xmk = { g_msm_vtbl, 1, xstm };
    HRESULT hr = CoCreateInstance(&kCLSID_XMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLDocument, &xdoc);
    CHECK(hr == S_OK && xdoc != NULL, "CoCreateInstance(XMLDocument)");
    if (xdoc) {
        void **xv = *(void ***)xdoc;
        void *pm = NULL;
        hr = ((fn_QIFn)xv[0])(xdoc, &kIID_IPersistMoniker, &pm);
        CHECK(hr == S_OK && pm != NULL, "XMLDocument QI IPersistMoniker");
        if (pm) {
            void **pv = *(void ***)pm;
            typedef HRESULT (WINAPI *fn_PMLoad)(void *, BOOL, void *, void *, DWORD);
            typedef HRESULT (WINAPI *fn_PMGetCur)(void *, void **);
            CHECK(((fn_PMLoad)pv[5])(pm, TRUE, &xmk, NULL, 0) == S_OK, "XMLDocument IPersistMoniker::Load");
            void *cur = NULL;
            CHECK(((fn_PMGetCur)pv[8])(pm, &cur) == S_OK && cur == &xmk, "XMLDocument GetCurMoniker");
            if (cur) ((fn_RelFn)(*(void ***)cur)[2])(cur);
            ((fn_RelFn)pv[2])(pm);
        }
        /* Win11-required E_NOTIMPL: IPersistStreamInit::GetSizeMax + createElement(-1) */
        void *psi = NULL;
        if (((fn_QIFn)xv[0])(xdoc, &kIID_IPersistStreamInit, &psi) == S_OK && psi) {
            typedef HRESULT (WINAPI *fn_GetSizeMax)(void *, ULARGE_INTEGER *);
            ULARGE_INTEGER sz; sz.QuadPart = 0;
            CHECK(((fn_GetSizeMax)(*(void ***)psi)[7])(psi, &sz) == E_NOTIMPL, "XMLDocument GetSizeMax stays E_NOTIMPL");
            ((fn_RelFn)(*(void ***)psi)[2])(psi);
        }
        typedef HRESULT (WINAPI *fn_CreateElem)(void *, VARIANT, VARIANT, void **);
        VARIANT vt, vn; VariantInit(&vt); VariantInit(&vn); vt.vt = VT_I4; vt.lVal = -1;
        void *bad_el = NULL;
        CHECK(((fn_CreateElem)xv[20])(xdoc, vt, vn, &bad_el) == E_NOTIMPL, "XMLDocument createElement(-1) stays E_NOTIMPL");
        ((fn_RelFn)xv[2])(xdoc);
    }
    if (xstm) IStream_Release(xstm);

    /* CLSID_ADs (IADs): GetInfo, SetInfo, GetInfoEx, Put/Get/GetEx/PutEx */
    void *ads = NULL;
    hr = CoCreateInstance(&kCLSID_ADs, NULL, CLSCTX_INPROC_SERVER, &kIID_IADs, &ads);
    CHECK(hr == S_OK && ads != NULL, "CoCreateInstance(ADs, IADs)");
    if (ads) {
        check_dispatch_typeinfo((IDispatch *)ads, "ADsNamespace");
        void **av = *(void ***)ads;
        /* IADs: [13] GetInfo, [14] SetInfo, [15] Get, [16] Put, [17] GetEx, [18] PutEx, [19] GetInfoEx */
        typedef HRESULT (WINAPI *fn_NoArg)(void *);
        typedef HRESULT (WINAPI *fn_Get)(void *, BSTR, VARIANT *);
        typedef HRESULT (WINAPI *fn_Put)(void *, BSTR, VARIANT);
        typedef HRESULT (WINAPI *fn_PutEx)(void *, LONG, BSTR, VARIANT);
        typedef HRESULT (WINAPI *fn_GetInfoEx)(void *, VARIANT, LONG);
        CHECK(((fn_NoArg)av[13])(ads) == S_OK, "IADs::GetInfo");
        CHECK(((fn_NoArg)av[14])(ads) == S_OK, "IADs::SetInfo");
        VARIANT empty; VariantInit(&empty);
        CHECK(((fn_GetInfoEx)av[19])(ads, empty, 0) == S_OK, "IADs::GetInfoEx");
        CHECK(((fn_GetInfoEx)av[19])(ads, empty, 1) == E_INVALIDARG, "IADs::GetInfoEx reserved!=0");

        BSTR prop = SysAllocString(L"description");
        VARIANT vput, vget, vex; VariantInit(&vput); VariantInit(&vget); VariantInit(&vex);
        vput.vt = VT_BSTR; vput.bstrVal = SysAllocString(L"Titania");
        CHECK(((fn_Put)av[16])(ads, prop, vput) == S_OK, "IADs::Put");
        CHECK(((fn_Get)av[15])(ads, prop, &vget) == S_OK && vget.vt == VT_BSTR && wcscmp(vget.bstrVal, L"Titania") == 0, "IADs::Get");
        CHECK(((fn_Get)av[17])(ads, prop, &vex) == S_OK && vex.vt == (VT_ARRAY | VT_VARIANT), "IADs::GetEx SAFEARRAY");
        VariantClear(&vput); VariantClear(&vget); VariantClear(&vex);

        CHECK(((fn_PutEx)av[18])(ads, 1 /* ADS_PROPERTY_CLEAR */, prop, empty) == S_OK, "IADs::PutEx(CLEAR)");
        CHECK(((fn_Get)av[15])(ads, prop, &vget) == (HRESULT)0x8000500D, "IADs::Get after CLEAR");
        SysFreeString(prop);
        ((fn_RelFn)av[2])(ads);
    }

    /* PackagerMoniker & NewMoniker: BindToStorage, ComposeWith, RelativePathTo */
    static const struct { const GUID *clsid; const char *name; } mk_classes[] = {
        { &kCLSID_PackagerMoniker, "PackagerMoniker" },
        { &kCLSID_NewMoniker,      "NewMoniker" },
    };
    for (size_t i = 0; i < 2; i++) {
        IMoniker *mk = NULL, *mk2 = NULL;
        hr = CoCreateInstance(mk_classes[i].clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_IMoniker, (void **)&mk);
        CHECK(hr == S_OK && mk != NULL, "%s CoCreateInstance", mk_classes[i].name);
        if (mk) {
            void *stm = NULL;
            CHECK(IMoniker_BindToStorage(mk, NULL, NULL, &kIID_IStream, &stm) == MK_E_NOSTORAGE,
                  "%s BindToStorage MK_E_NOSTORAGE", mk_classes[i].name);
            CoCreateInstance(mk_classes[i].clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_IMoniker, (void **)&mk2);
            if (mk2) {
                IMoniker *comp = NULL, *rel = NULL;
                CHECK(IMoniker_ComposeWith(mk, mk2, TRUE, &comp) == MK_E_NEEDGENERIC, "%s ComposeWith(onlyNotGeneric)", mk_classes[i].name);
                CHECK(IMoniker_ComposeWith(mk, mk2, FALSE, &comp) == S_OK && comp != NULL, "%s ComposeWith(generic)", mk_classes[i].name);
                if (comp) IMoniker_Release(comp);
                CHECK(IMoniker_RelativePathTo(mk, mk2, &rel) == MK_S_HIM && rel == mk2, "%s RelativePathTo", mk_classes[i].name);
                if (rel) IMoniker_Release(rel);
                IMoniker_Release(mk2);
            }
            IMoniker_Release(mk);
        }
    }

    /* StdOleLink & Package IOleObject */
    test_ole_object_common(&kCLSID_StdOleLink, "StdOleLink");
    test_ole_object_common(&kCLSID_Package,    "Package");

    /* OleAutPSFactoryObj (CLSID_PSEnumVariant) */
    void *psfb = NULL;
    hr = CoCreateInstance(&kCLSID_PSEnumVariant, NULL, CLSCTX_INPROC_SERVER, &kIID_IPSFactoryBuffer, &psfb);
    CHECK(hr == S_OK && psfb != NULL, "CoCreateInstance(PSEnumVariant, IPSFactoryBuffer)");
    if (psfb) {
        void **pv = *(void ***)psfb;
        typedef HRESULT (WINAPI *fn_CreateProxy)(void *, void *, const GUID *, void **, void **);
        typedef HRESULT (WINAPI *fn_CreateStub)(void *, const GUID *, void *, void **);
        void *prx = NULL, *ppv = NULL, *stb = NULL;
        CHECK(((fn_CreateProxy)pv[3])(psfb, NULL, &kIID_IDispatch, NULL, &ppv) == E_POINTER, "CreateProxy NULL out");
        hr = ((fn_CreateProxy)pv[3])(psfb, NULL, &kGUID_PROP_TEST, &prx, &ppv);
        CHECK(FAILED(hr) && hr != E_NOTIMPL, "CreateProxy delegates unknown IID (hr=0x%08lx)", (unsigned long)hr);
        if (ppv) ((fn_RelFn)(*(void ***)ppv)[2])(ppv);
        if (prx) ((fn_RelFn)(*(void ***)prx)[2])(prx);
        hr = ((fn_CreateStub)pv[4])(psfb, &kIID_IDispatch, NULL, &stb);
        CHECK(hr == S_OK && stb != NULL, "CreateStub delegates IID_IDispatch (hr=0x%08lx)", (unsigned long)hr);
        if (stb) ((fn_RelFn)(*(void ***)stb)[2])(stb);
        ((fn_RelFn)pv[2])(psfb);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_dbgeng();
    test_msctf();
    test_wbemdisp();
    test_msxml();
    test_p123_com_classes();

    CoUninitialize();

    printf("test_p2_com_notimpl_w2_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_P2_COM_NOTIMPL_W2_1440 OK\n");
        return 0;
    }
    return 1;
}
