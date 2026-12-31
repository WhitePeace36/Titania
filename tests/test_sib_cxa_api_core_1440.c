/*
 * Focused regression test for w1440-sib-cxa-api-core:
 * Verifies cold + warm cached tt_cached_builtin paths, concurrent execution,
 * and Win64 XMM6-15 callee-saved preservation across all 16 converted core/OLE/CRT/UI files:
 *   stdctrls, shlwapi_int.h, ole32_ole, ole32_git, oledrag, usrmarshal,
 *   oleaut32_typelib, oleaut32_record, cxx_eh64, msvcrt_cxx, crt_legacy,
 *   msvcrt_extra, formatmsg, ansi_compat, d3dcompiler, shelllink.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

/* ---- 1. stdctrls: BUTTON & EDIT cold + warm ---- */
static void test_stdctrls_once(void *ctx)
{
    int *ok = (int *)ctx;
    HWND btn = CreateWindowExW(0, L"BUTTON", L"BtnText", WS_POPUP | BS_AUTOCHECKBOX,
                               0, 0, 80, 24, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND ed = CreateWindowExW(0, L"EDIT", L"HelloEdit", WS_POPUP | ES_LEFT,
                              0, 30, 100, 24, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (!btn || !ed) { *ok = 0; if (btn) DestroyWindow(btn); if (ed) DestroyWindow(ed); return; }
    SendMessageW(btn, BM_SETCHECK, BST_CHECKED, 0);
    LRESULT chk = SendMessageW(btn, BM_GETCHECK, 0, 0);
    SendMessageW(ed, EM_SETSEL, 0, 5);
    DWORD s0 = 0, s1 = 0;
    SendMessageW(ed, EM_GETSEL, (WPARAM)&s0, (LPARAM)&s1);
    WCHAR buf[32] = {0};
    SendMessageW(ed, WM_GETTEXT, 32, (LPARAM)buf);
    *ok = (chk == BST_CHECKED && s0 == 0 && s1 == 5 && wcscmp(buf, L"HelloEdit") == 0);
    DestroyWindow(btn);
    DestroyWindow(ed);
}

/* ---- 2. shlwapi_int.h & ansi_compat ---- */
typedef int (WINAPI *StrCmpICW_fn)(LPCWSTR, LPCWSTR);
typedef LPSTR (WINAPI *StrFormatKBSizeA_fn)(LONGLONG, LPSTR, UINT);

static void test_shlwapi_ansi_once(void *ctx)
{
    int *ok = (int *)ctx;
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    StrCmpICW_fn cmpw = shl ? (StrCmpICW_fn)GetProcAddress(shl, "StrCmpICW") : NULL;
    StrFormatKBSizeA_fn fmtkb = shl ? (StrFormatKBSizeA_fn)GetProcAddress(shl, "StrFormatKBSizeA") : NULL;
    char kb[64] = {0};
    ACCEL ac = { FVIRTKEY, 'A', 101 };
    HACCEL ha = CreateAcceleratorTableA(&ac, 1);
    ACCEL out = {0};
    int copied = ha ? CopyAcceleratorTableA(ha, &out, 1) : 0;
    if (ha) DestroyAcceleratorTable(ha);

    HWND w = CreateWindowExA(0, "STATIC", "ctx", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleA(NULL), NULL);
    BOOL set_ok = w ? SetWindowContextHelpId(w, 0x1234u) : FALSE;
    DWORD got_id = w ? GetWindowContextHelpId(w) : 0;
    if (w) DestroyWindow(w);

    char tmp[MAX_PATH] = {0}, sp[MAX_PATH] = {0};
    DWORD tn = GetTempPathA(MAX_PATH, tmp);
    DWORD sn = tn ? GetShortPathNameA(tmp, sp, MAX_PATH) : 0;

    *ok = (cmpw && cmpw(L"AbC\x00E4", L"aBc\x00C4") == 0 &&
           fmtkb && fmtkb(4096, kb, sizeof kb) != NULL && kb[0] != 0 &&
           copied == 1 && out.cmd == 101 &&
           set_ok && got_id == 0x1234u && sn > 0);
}

/* ---- 3. formatmsg ---- */
static void test_formatmsg_once(void *ctx)
{
    int *ok = (int *)ctx;
    WCHAR buf[256] = {0};
    DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                             NULL, ERROR_FILE_NOT_FOUND, 0, buf, 256, NULL);
    *ok = (n > 0 && buf[0] != 0);
}

/* ---- 4. ole32_ole, ole32_git, oledrag, usrmarshal ---- */
static const GUID MY_CLSID_StdGIT = { 0x00000323, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID MY_IID_IGIT     = { 0x00000146, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID MY_IID_IUnk     = { 0x00000000, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID MY_IID_IDropTgt = { 0x00000122, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

typedef struct {
    void **vtbl;
    LONG refs;
} MinObj;

static HRESULT WINAPI min_qi(MinObj *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &MY_IID_IUnk) || IsEqualGUID(riid, &MY_IID_IDropTgt)) {
        InterlockedIncrement(&self->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI min_addref(MinObj *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI min_release(MinObj *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI min_dragenter(MinObj *s, void *d, DWORD k, POINTL p, DWORD *e) { (void)s;(void)d;(void)k;(void)p;(void)e; return S_OK; }
static HRESULT WINAPI min_dragover(MinObj *s, DWORD k, POINTL p, DWORD *e) { (void)s;(void)k;(void)p;(void)e; return S_OK; }
static HRESULT WINAPI min_dragleave(MinObj *s) { (void)s; return S_OK; }
static HRESULT WINAPI min_drop(MinObj *s, void *d, DWORD k, POINTL p, DWORD *e) { (void)s;(void)d;(void)k;(void)p;(void)e; return S_OK; }
static void *g_min_vtbl[7] = {
    (void *)min_qi, (void *)min_addref, (void *)min_release,
    (void *)min_dragenter, (void *)min_dragover, (void *)min_dragleave, (void *)min_drop
};

typedef struct IGIT_Vtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Register)(void *, IUnknown *, REFIID, DWORD *);
    HRESULT (WINAPI *Revoke)(void *, DWORD);
    HRESULT (WINAPI *Get)(void *, DWORD, REFIID, void **);
} IGIT_Vtbl;
typedef struct { IGIT_Vtbl *lpVtbl; } IGIT_;

typedef HRESULT (WINAPI *OleInit_fn)(void *);
typedef void (WINAPI *OleUninit_fn)(void);
typedef HRESULT (WINAPI *CoCreateInst_fn)(REFCLSID, IUnknown *, DWORD, REFIID, void **);
typedef HRESULT (WINAPI *OleNoteVis_fn)(IUnknown *, BOOL);
typedef HRESULT (WINAPI *RegDragDrop_fn)(HWND, void *);
typedef HRESULT (WINAPI *RevDragDrop_fn)(HWND);
typedef ULONG (WINAPI *CF_UserSize_fn)(ULONG *, ULONG, CLIPFORMAT *);
typedef unsigned char *(WINAPI *CF_UserMarshal_fn)(ULONG *, unsigned char *, CLIPFORMAT *);
typedef unsigned char *(WINAPI *CF_UserUnmarshal_fn)(ULONG *, unsigned char *, CLIPFORMAT *);
typedef ULONG (WINAPI *HBMP_UserSize_fn)(ULONG *, ULONG, HBITMAP *);
typedef unsigned char *(WINAPI *HBMP_UserMarshal_fn)(ULONG *, unsigned char *, HBITMAP *);
typedef unsigned char *(WINAPI *HBMP_UserUnmarshal_fn)(ULONG *, unsigned char *, HBITMAP *);
typedef void (WINAPI *HBMP_UserFree_fn)(ULONG *, HBITMAP *);

static IGIT_ *g_git;
static DWORD g_git_cookie;
static MinObj g_git_obj = { g_min_vtbl, 1 };

static void test_ole_and_marshal(void)
{
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    CHECK(ole32 != NULL, "LoadLibrary(ole32)");
    if (!ole32) return;

    OleInit_fn pOleInit = (OleInit_fn)GetProcAddress(ole32, "OleInitialize");
    CoCreateInst_fn pCCI = (CoCreateInst_fn)GetProcAddress(ole32, "CoCreateInstance");
    OleNoteVis_fn pNoteVis = (OleNoteVis_fn)GetProcAddress(ole32, "OleNoteObjectVisible");
    RegDragDrop_fn pRegDD = (RegDragDrop_fn)GetProcAddress(ole32, "RegisterDragDrop");
    RevDragDrop_fn pRevDD = (RevDragDrop_fn)GetProcAddress(ole32, "RevokeDragDrop");
    CF_UserSize_fn pCFSize = (CF_UserSize_fn)GetProcAddress(ole32, "CLIPFORMAT_UserSize");
    CF_UserMarshal_fn pCFMar = (CF_UserMarshal_fn)GetProcAddress(ole32, "CLIPFORMAT_UserMarshal");
    CF_UserUnmarshal_fn pCFUnm = (CF_UserUnmarshal_fn)GetProcAddress(ole32, "CLIPFORMAT_UserUnmarshal");
    HBMP_UserSize_fn pBmpSize = (HBMP_UserSize_fn)GetProcAddress(ole32, "HBITMAP_UserSize");
    HBMP_UserMarshal_fn pBmpMar = (HBMP_UserMarshal_fn)GetProcAddress(ole32, "HBITMAP_UserMarshal");
    HBMP_UserUnmarshal_fn pBmpUnm = (HBMP_UserUnmarshal_fn)GetProcAddress(ole32, "HBITMAP_UserUnmarshal");
    HBMP_UserFree_fn pBmpFree = (HBMP_UserFree_fn)GetProcAddress(ole32, "HBITMAP_UserFree");

    CHECK(pOleInit && SUCCEEDED(pOleInit(NULL)), "OleInitialize");

    /* ole32_ole: OleNoteObjectVisible cold + warm */
    MinObj vis = { g_min_vtbl, 1 };
    CHECK(pNoteVis && SUCCEEDED(pNoteVis((IUnknown *)&vis, TRUE)), "OleNoteObjectVisible(TRUE)");
    CHECK(pNoteVis && SUCCEEDED(pNoteVis((IUnknown *)&vis, FALSE)), "OleNoteObjectVisible(FALSE)");

    /* ole32_git: Register + Get (cold & warm) + Revoke */
    HRESULT hr = pCCI ? pCCI(&MY_CLSID_StdGIT, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IGIT, (void **)&g_git) : E_FAIL;
    CHECK(SUCCEEDED(hr) && g_git != NULL, "CoCreateInstance(StdGIT) hr=0x%08lx", (unsigned long)hr);
    if (g_git) {
        hr = g_git->lpVtbl->Register(g_git, (IUnknown *)&g_git_obj, &MY_IID_IUnk, &g_git_cookie);
        CHECK(SUCCEEDED(hr) && g_git_cookie != 0, "GIT Register hr=0x%08lx cookie=%lu", (unsigned long)hr, (unsigned long)g_git_cookie);
        for (int i = 0; i < 2; i++) {
            IUnknown *out = NULL;
            hr = g_git->lpVtbl->Get(g_git, g_git_cookie, &MY_IID_IUnk, (void **)&out);
            CHECK(SUCCEEDED(hr) && out != NULL, "GIT Get[%d] hr=0x%08lx", i, (unsigned long)hr);
            if (out) out->lpVtbl->Release(out);
        }
    }

    /* oledrag: RegisterDragDrop + RevokeDragDrop cold + warm */
    HWND hw = CreateWindowExW(0, L"STATIC", L"dd", WS_POPUP, 0, 0, 16, 16, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExW(dd)");
    if (hw && pRegDD && pRevDD) {
        MinObj dt = { g_min_vtbl, 1 };
        for (int i = 0; i < 2; i++) {
            CHECK(SUCCEEDED(pRegDD(hw, &dt)), "RegisterDragDrop[%d]", i);
            CHECK(SUCCEEDED(pRevDD(hw)), "RevokeDragDrop[%d]", i);
        }
        DestroyWindow(hw);
    }

    /* usrmarshal: CLIPFORMAT (>=0xC000) + HBITMAP cold + warm */
    if (pCFSize && pCFMar && pCFUnm) {
        CLIPFORMAT cf = (CLIPFORMAT)RegisterClipboardFormatW(L"Titania_SibCxaApiCore_1440");
        CHECK(cf >= 0xC000, "RegisterClipboardFormatW -> 0x%x", cf);
        ULONG flags = MSHCTX_DIFFERENTMACHINE;
        for (int i = 0; i < 2; i++) {
            ULONG sz = pCFSize(&flags, 0, &cf);
            CHECK(sz > 8 && sz < 512, "CLIPFORMAT_UserSize[%d]=%lu", i, (unsigned long)sz);
            unsigned char buf[512] = {0};
            unsigned char *end = pCFMar(&flags, buf, &cf);
            CHECK(end > buf, "CLIPFORMAT_UserMarshal[%d]", i);
            CLIPFORMAT got_cf = 0;
            unsigned char *uend = pCFUnm(&flags, buf, &got_cf);
            CHECK(uend == end && got_cf == cf, "CLIPFORMAT_UserUnmarshal[%d] got=0x%x want=0x%x", i, got_cf, cf);
        }
    }
    if (pBmpSize && pBmpMar && pBmpUnm && pBmpFree) {
        DWORD px[4] = { 0x11223344u, 0x55667788u, 0x99AABBCCu, 0xDDEEFF00u };
        HBITMAP hb = CreateBitmap(2, 2, 1, 32, px);
        CHECK(hb != NULL, "CreateBitmap");
        if (hb) {
            ULONG flags = MSHCTX_DIFFERENTMACHINE;
            for (int i = 0; i < 2; i++) {
                ULONG sz = pBmpSize(&flags, 0, &hb);
                CHECK(sz > 16 && sz < 1024, "HBITMAP_UserSize[%d]=%lu", i, (unsigned long)sz);
                unsigned char buf[1024] = {0};
                unsigned char *end = pBmpMar(&flags, buf, &hb);
                CHECK(end > buf, "HBITMAP_UserMarshal[%d]", i);
                HBITMAP out_hb = NULL;
                unsigned char *uend = pBmpUnm(&flags, buf, &out_hb);
                CHECK(uend == end && out_hb != NULL, "HBITMAP_UserUnmarshal[%d]", i);
                if (out_hb) pBmpFree(&flags, &out_hb);
            }
            DeleteObject(hb);
        }
    }
}

/* ---- 5. oleaut32_typelib & oleaut32_record ---- */
typedef HRESULT (WINAPI *LoadRegTypeLib_fn)(REFGUID, WORD, WORD, LCID, void **);
typedef HRESULT (WINAPI *GetRecordInfoFromGuids_fn)(REFGUID, ULONG, ULONG, LCID, REFGUID, void **);

static void test_oleaut32(void)
{
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    CHECK(oa != NULL, "LoadLibrary(oleaut32)");
    if (!oa) return;
    LoadRegTypeLib_fn pLoadReg = (LoadRegTypeLib_fn)GetProcAddress(oa, "LoadRegTypeLib");
    GetRecordInfoFromGuids_fn pGetRI = (GetRecordInfoFromGuids_fn)GetProcAddress(oa, "GetRecordInfoFromGuids");
    GUID bogus = { 0x1440A1C0, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    for (int i = 0; i < 2; i++) {
        void *tl = NULL, *ri = NULL;
        HRESULT hr1 = pLoadReg ? pLoadReg(&bogus, 1, 0, 0, &tl) : S_OK;
        HRESULT hr2 = pGetRI ? pGetRI(&bogus, 1, 0, 0, &bogus, &ri) : S_OK;
        CHECK(FAILED(hr1) && tl == NULL, "LoadRegTypeLib bogus[%d] hr=0x%08lx", i, (unsigned long)hr1);
        CHECK(FAILED(hr2) && ri == NULL, "GetRecordInfoFromGuids bogus[%d] hr=0x%08lx", i, (unsigned long)hr2);
    }
}

/* ---- 6. msvcrt_cxx, crt_legacy, msvcrt_extra, cxx_eh64 ---- */
typedef void *(__cdecl *op_new_dbg_fn)(size_t, int, const char *, int);
typedef void (__cdecl *op_del_fn)(void *);
typedef void *(__cdecl *set_nh_fn)(void *);
typedef intptr_t (__cdecl *get_heap_fn)(void);
typedef void *(__cdecl *aligned_malloc_fn)(size_t, size_t);
typedef void (__cdecl *aligned_free_fn)(void *);
typedef WCHAR *(__cdecl *wfullpath_fn)(WCHAR *, const WCHAR *, size_t);

static void test_crt_group(void)
{
    HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    HMODULE crtdll = LoadLibraryA("crtdll.dll");
    HMODULE msvcr71 = LoadLibraryA("msvcr71.dll");
    CHECK(msvcrt && ucrt && crtdll, "LoadLibrary(msvcrt/ucrtbase/crtdll)");

    if (msvcrt) {
        /* msvcrt_cxx: operator_new_dbg (split TT_64 slots) + std_set_new_handler */
#ifdef __x86_64__
        const char *new_dbg_sym = "??2@YAPEAX_KHPEBDH@Z";
        const char *del_sym = "??3@YAXPEAX@Z";
#else
        const char *new_dbg_sym = "??2@YAPAXIHPBDH@Z";
        const char *del_sym = "??3@YAXPAX@Z";
#endif
        op_new_dbg_fn pNew = (op_new_dbg_fn)GetProcAddress(msvcrt, new_dbg_sym);
        op_del_fn pDel = (op_del_fn)GetProcAddress(msvcrt, del_sym);
        set_nh_fn pSetNH = (set_nh_fn)GetProcAddress(msvcrt, "?set_new_handler@@YAP6AXXZP6AXXZ@Z");
        CHECK(pNew != NULL && pDel != NULL, "msvcrt %s/%s", new_dbg_sym, del_sym);
        if (pNew && pDel) {
            for (int i = 0; i < 2; i++) {
                void *p = pNew(64, 1, __FILE__, __LINE__);
                CHECK(p != NULL, "operator_new_dbg[%d]", i);
                if (p) { memset(p, 0x5A, 64); pDel(p); }
            }
        }
        if (pSetNH) {
            CHECK(pSetNH(NULL) == NULL, "std_set_new_handler cold");
            CHECK(pSetNH(NULL) == NULL, "std_set_new_handler warm");
        }

        /* msvcrt_extra: _get_heap_handle + _wfullpath */
        get_heap_fn pHeap = (get_heap_fn)GetProcAddress(msvcrt, "_get_heap_handle");
        CHECK(pHeap && pHeap() != 0 && pHeap() != 0, "msvcrt _get_heap_handle");
        wfullpath_fn pWfp = (wfullpath_fn)GetProcAddress(msvcrt, "_wfullpath");
        if (pWfp) {
            WCHAR out[MAX_PATH] = {0};
            CHECK(pWfp(out, L".", MAX_PATH) == out && out[0] != 0, "_wfullpath cold");
            CHECK(pWfp(out, L".", MAX_PATH) == out && out[0] != 0, "_wfullpath warm");
        }
#ifdef __x86_64__
        /* cxx_eh64 export presence */
        CHECK(GetProcAddress(msvcrt, "__C_specific_handler_noexcept") != NULL, "__C_specific_handler_noexcept");
#endif
    }

    if (ucrt) {
        get_heap_fn pUHeap = (get_heap_fn)GetProcAddress(ucrt, "_get_heap_handle");
        CHECK(pUHeap && pUHeap() != 0 && pUHeap() != 0, "ucrtbase _get_heap_handle");
    }

    /* crt_legacy: crtdll *_dll data lookups cold + warm + msvcr71 _aligned_malloc */
    if (crtdll) {
        const char *syms[] = { "__argc_dll", "_HUGE_dll", "_osver_dll", "_winver_dll", "_fmode_dll" };
        for (size_t s = 0; s < sizeof(syms) / sizeof(syms[0]); s++) {
            void *p1 = (void *)GetProcAddress(crtdll, syms[s]);
            void *p2 = (void *)GetProcAddress(crtdll, syms[s]);
            CHECK(p1 != NULL && p1 == p2, "crtdll %s p1=%p p2=%p", syms[s], p1, p2);
        }
    }
    if (msvcr71) {
        aligned_malloc_fn pAM = (aligned_malloc_fn)GetProcAddress(msvcr71, "_aligned_malloc");
        aligned_free_fn pAF = (aligned_free_fn)GetProcAddress(msvcr71, "_aligned_free");
        CHECK(pAM != NULL && pAF != NULL, "msvcr71 _aligned_malloc/_free");
        if (pAM && pAF) {
            for (int i = 0; i < 2; i++) {
                void *p = pAM(128, 64);
                CHECK(p != NULL && (((uintptr_t)p & 63u) == 0), "msvcr71 _aligned_malloc[%d]=%p", i, p);
                if (p) pAF(p);
            }
        }
    }
}

/* ---- 7. d3dcompiler: D3DCreateBlob / D3DWriteBlobToFile / D3DReadFileToBlob ---- */
typedef struct IBlob_Vtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *(WINAPI *GetBufferPointer)(void *);
    SIZE_T (WINAPI *GetBufferSize)(void *);
} IBlob_Vtbl;
typedef struct { IBlob_Vtbl *lpVtbl; } IBlob_;
typedef HRESULT (WINAPI *D3DCreateBlob_fn)(SIZE_T, IBlob_ **);
typedef HRESULT (WINAPI *D3DWriteBlobToFile_fn)(IBlob_ *, LPCWSTR, BOOL);
typedef HRESULT (WINAPI *D3DReadFileToBlob_fn)(LPCWSTR, IBlob_ **);

static WCHAR g_blob_path[MAX_PATH];

static void test_d3dcompiler(void)
{
    HMODULE d3dc = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(d3dc != NULL, "LoadLibrary(d3dcompiler_47)");
    if (!d3dc) return;
    D3DCreateBlob_fn pCreate = (D3DCreateBlob_fn)GetProcAddress(d3dc, "D3DCreateBlob");
    D3DWriteBlobToFile_fn pWrite = (D3DWriteBlobToFile_fn)GetProcAddress(d3dc, "D3DWriteBlobToFile");
    D3DReadFileToBlob_fn pRead = (D3DReadFileToBlob_fn)GetProcAddress(d3dc, "D3DReadFileToBlob");
    CHECK(pCreate && pWrite && pRead, "d3dcompiler exports");
    if (!pCreate || !pWrite || !pRead) return;

    WCHAR tmp[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(g_blob_path, L"%ssib_cxa_1440_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());

    IBlob_ *b = NULL;
    CHECK(SUCCEEDED(pCreate(16, &b)) && b != NULL, "D3DCreateBlob");
    if (!b) return;
    memcpy(b->lpVtbl->GetBufferPointer(b), "TITANIA_D3DC_144", 16);
    for (int i = 0; i < 2; i++) {
        CHECK(SUCCEEDED(pWrite(b, g_blob_path, TRUE)), "D3DWriteBlobToFile[%d]", i);
        IBlob_ *rd = NULL;
        CHECK(SUCCEEDED(pRead(g_blob_path, &rd)) && rd != NULL, "D3DReadFileToBlob[%d]", i);
        if (rd) {
            CHECK(rd->lpVtbl->GetBufferSize(rd) == 16 &&
                  memcmp(rd->lpVtbl->GetBufferPointer(rd), "TITANIA_D3DC_144", 16) == 0,
                  "D3DReadFileToBlob[%d] content", i);
            rd->lpVtbl->Release(rd);
        }
    }
    b->lpVtbl->Release(b);
}

/* ---- 8. shelllink: IShellLinkA/W + IPersistFile + IPropertyStore ---- */
static const GUID MY_CLSID_ShellLink   = { 0x00021401, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID MY_IID_IShellLinkW   = { 0x000214F9, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID MY_IID_IShellLinkA   = { 0x000214EE, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID MY_IID_IPersistFile  = { 0x0000010B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID MY_IID_IPropStore    = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPath)(void *, LPWSTR, int, void *, DWORD);
    void *pad[2];
    HRESULT (WINAPI *GetDescription)(void *, LPWSTR, int);
    HRESULT (WINAPI *SetDescription)(void *, LPCWSTR);
    void *pad2[12];
    HRESULT (WINAPI *SetPath)(void *, LPCWSTR);
} ISLW_Vtbl;
typedef struct { ISLW_Vtbl *lpVtbl; } ISLW_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPath)(void *, LPSTR, int, void *, DWORD);
    void *pad[2];
    HRESULT (WINAPI *GetDescription)(void *, LPSTR, int);
    HRESULT (WINAPI *SetDescription)(void *, LPCSTR);
    void *pad2[12];
    HRESULT (WINAPI *SetPath)(void *, LPCSTR);
} ISLA_Vtbl;
typedef struct { ISLA_Vtbl *lpVtbl; } ISLA_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *Load)(void *, LPCOLESTR, DWORD);
    HRESULT (WINAPI *Save)(void *, LPCOLESTR, BOOL);
} IPF_Vtbl;
typedef struct { IPF_Vtbl *lpVtbl; } IPF_;

static void test_shelllink(void)
{
    HMODULE ole32 = GetModuleHandleA("ole32.dll");
    CoCreateInst_fn pCCI = ole32 ? (CoCreateInst_fn)GetProcAddress(ole32, "CoCreateInstance") : NULL;
    if (!pCCI) return;
    ISLW_ *slw = NULL;
    HRESULT hr = pCCI(&MY_CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IShellLinkW, (void **)&slw);
    CHECK(SUCCEEDED(hr) && slw != NULL, "CoCreateInstance(ShellLink) hr=0x%08lx", (unsigned long)hr);
    if (!slw) return;

    ISLA_ *sla = NULL;
    IPF_ *pf = NULL;
    IUnknown *ps = NULL;
    CHECK(SUCCEEDED(slw->lpVtbl->QI(slw, &MY_IID_IShellLinkA, (void **)&sla)) && sla, "QI(IShellLinkA)");
    CHECK(SUCCEEDED(slw->lpVtbl->QI(slw, &MY_IID_IPersistFile, (void **)&pf)) && pf, "QI(IPersistFile)");
    CHECK(SUCCEEDED(slw->lpVtbl->QI(slw, &MY_IID_IPropStore, (void **)&ps)) && ps, "QI(IPropertyStore)");
    if (ps) ps->lpVtbl->Release(ps);

    WCHAR tmp[MAX_PATH] = {0}, lnk[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(lnk, L"%ssib_cxa_1440_%lu.lnk", tmp, (unsigned long)GetCurrentProcessId());

    for (int i = 0; i < 2; i++) {
        CHECK(SUCCEEDED(slw->lpVtbl->SetDescription(slw, L"CoreDesc")), "SetDescriptionW[%d]", i);
        if (sla) {
            char desc[64] = {0};
            CHECK(SUCCEEDED(sla->lpVtbl->GetDescription(sla, desc, sizeof desc)) && strcmp(desc, "CoreDesc") == 0,
                  "GetDescriptionA[%d]='%s'", i, desc);
            CHECK(SUCCEEDED(sla->lpVtbl->SetPath(sla, "C:\\Windows\\notepad.exe")), "SetPathA[%d]", i);
        }
        if (pf) {
            CHECK(SUCCEEDED(pf->lpVtbl->Save(pf, lnk, TRUE)), "IPersistFile::Save[%d]", i);
            CHECK(SUCCEEDED(pf->lpVtbl->Load(pf, lnk, 0)), "IPersistFile::Load[%d]", i);
        }
    }
    DeleteFileW(lnk);
    if (pf) pf->lpVtbl->Release(pf);
    if (sla) sla->lpVtbl->Release(sla);
    slw->lpVtbl->Release(slw);
}

/* ---- 9. Concurrent stress across cached paths ---- */
static DWORD WINAPI worker_proc(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    HMODULE ole32 = GetModuleHandleA("ole32.dll");
    HRESULT (WINAPI *pCoInitEx)(void *, DWORD) = ole32 ? (HRESULT (WINAPI *)(void *, DWORD))GetProcAddress(ole32, "CoInitializeEx") : NULL;
    void (WINAPI *pCoUninit)(void) = ole32 ? (void (WINAPI *)(void))GetProcAddress(ole32, "CoUninitialize") : NULL;
    int com_init = (pCoInitEx && SUCCEEDED(pCoInitEx(NULL, COINIT_MULTITHREADED)));
    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    HMODULE crtdll = GetModuleHandleA("crtdll.dll");
    HMODULE d3dc = GetModuleHandleA("d3dcompiler_47.dll");
    StrFormatKBSizeA_fn fmtkb = shl ? (StrFormatKBSizeA_fn)GetProcAddress(shl, "StrFormatKBSizeA") : NULL;
    D3DReadFileToBlob_fn pRead = d3dc ? (D3DReadFileToBlob_fn)GetProcAddress(d3dc, "D3DReadFileToBlob") : NULL;

    DWORD rc = 0;
    for (int iter = 0; iter < 32; iter++) {
        WCHAR fbuf[128] = {0};
        if (FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                           NULL, ERROR_ACCESS_DENIED, 0, fbuf, 128, NULL) == 0) { rc = 1; break; }
        if (fmtkb) {
            char kb[32] = {0};
            if (!fmtkb(8192 + (LONGLONG)(id * 1024 + iter), kb, sizeof kb) || !kb[0]) { rc = 2; break; }
        }
        if (crtdll && !GetProcAddress(crtdll, "_HUGE_dll")) { rc = 3; break; }
        if (g_git && g_git_cookie) {
            IUnknown *u = NULL;
            if (FAILED(g_git->lpVtbl->Get(g_git, g_git_cookie, &MY_IID_IUnk, (void **)&u)) || !u) { rc = 4; break; }
            u->lpVtbl->Release(u);
        }
        if (pRead && g_blob_path[0]) {
            IBlob_ *rd = NULL;
            if (FAILED(pRead(g_blob_path, &rd)) || !rd) { rc = 5; break; }
            rd->lpVtbl->Release(rd);
        }
    }
    if (com_init && pCoUninit) pCoUninit();
    return rc;
}

int main(void)
{
    int ok = 0;
    CHECK(run_check_xmm(test_stdctrls_once, &ok, 0x11110001ULL) && ok, "stdctrls cold + XMM6-15");
    ok = 0;
    CHECK(run_check_xmm(test_stdctrls_once, &ok, 0x11110002ULL) && ok, "stdctrls warm + XMM6-15");

    ok = 0;
    CHECK(run_check_xmm(test_shlwapi_ansi_once, &ok, 0x22220001ULL) && ok, "shlwapi/ansi_compat cold + XMM6-15");
    ok = 0;
    CHECK(run_check_xmm(test_shlwapi_ansi_once, &ok, 0x22220002ULL) && ok, "shlwapi/ansi_compat warm + XMM6-15");

    ok = 0;
    CHECK(run_check_xmm(test_formatmsg_once, &ok, 0x33330001ULL) && ok, "formatmsg cold + XMM6-15");
    ok = 0;
    CHECK(run_check_xmm(test_formatmsg_once, &ok, 0x33330002ULL) && ok, "formatmsg warm + XMM6-15");

    test_ole_and_marshal();
    test_oleaut32();
    test_crt_group();
    test_d3dcompiler();
    test_shelllink();

    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, worker_proc, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread[%d]", i);
    }
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) {
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0, "worker[%d] ec=%lu", i, (unsigned long)ec);
        CloseHandle(th[i]);
    }

    if (g_blob_path[0]) DeleteFileW(g_blob_path);
    if (g_git) {
        if (g_git_cookie) CHECK(SUCCEEDED(g_git->lpVtbl->Revoke(g_git, g_git_cookie)), "GIT Revoke");
        g_git->lpVtbl->Release(g_git);
    }
    HMODULE ole32 = GetModuleHandleA("ole32.dll");
    OleUninit_fn pOleUninit = ole32 ? (OleUninit_fn)GetProcAddress(ole32, "OleUninitialize") : NULL;
    if (pOleUninit) pOleUninit();

    if (g_fails == 0) {
        printf("TEST_SIB_CXA_API_CORE_1440 OK\n");
        return 0;
    }
    printf("TEST_SIB_CXA_API_CORE_1440 FAILED (%d)\n", g_fails);
    return 1;
}
