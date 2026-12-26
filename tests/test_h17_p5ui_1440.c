/*
 * Hunt-17 P5 UI / Controls / WebServices / Cabinet / COM-Sat / SxS Regression Test:
 *   - H17H-3  (src/comdlg.cpp): FileDialogImpl::{SetDefaultFolder,SetFolder,SetFilter} SelfPin + SEH unwind
 *   - H17H-4  (src/p3_com_sat.cpp): RoMetaDataDispenserImpl::SetOption SelfPin across tt_VariantCopy
 *   - H17H-6  (src/webservices_channel.cpp): WsCreate{Channel,ChannelForListener,Listener} & WsAsyncExecute
 *             post-AppCall raw writes, customInstance/handle leak rollback, and guest-staged pointers
 *   - H17H-7  (src/cabinet.cpp): Create{Compressor,Decompressor} post-AppCall raw *out_handle + leak rollback
 *   - H17H-11 (src/combobox.cpp, src/controls.cpp, src/winspool_ext.cpp): BeginPaint/GetDC UnwindUndo
 *             across WM_CTLCOLOR* / WM_DRAWITEM + lmon_read_port off-lock tt_poke(*read_out = 0)
 *   - H17H-13 (src/p2_inst_ext.cpp): SxsNameImpl::IsEqual guest-heap scratch, small stack frame & SelfPin
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

#define H17_TEST_EXC 0xE0001701u

static jmp_buf g_exc_jb;
static volatile int g_exc_armed = 0;
static volatile DWORD g_exc_code = 0;

static LONG CALLBACK h17_veh(EXCEPTION_POINTERS *ep)
{
    if (g_exc_armed) {
        g_exc_armed = 0;
        g_exc_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_exc_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_EXC(stmt) ({ \
    int _caught = 0; \
    g_exc_code = 0; \
    if (setjmp(g_exc_jb) == 0) { \
        g_exc_armed = 1; \
        stmt; \
        g_exc_armed = 0; \
    } else { \
        _caught = 1; \
    } \
    _caught; \
})

static int is_guest_rw(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    if (!p) return 0;
    if (VirtualQuery(p, &mbi, sizeof(mbi)) == 0) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    DWORD prot = mbi.Protect & 0xFFu;
    return prot == PAGE_READWRITE || prot == PAGE_EXECUTE_READWRITE || prot == PAGE_WRITECOPY;
}

/* =========================================================================
 * H17H-3: src/comdlg.cpp FileDialogImpl::{SetDefaultFolder,SetFolder,SetFilter}
 * ========================================================================= */
static const GUID kCLSID_FileOpenDialog =
    { 0xdc1c5a9c, 0xe88a, 0x4dde, { 0xa5, 0xa1, 0x60, 0xf8, 0x2a, 0x20, 0xae, 0xf7 } };
static const GUID kCLSID_FileSaveDialog =
    { 0xc0b4e2f3, 0xba21, 0x4773, { 0x8d, 0xba, 0x33, 0x5e, 0xc9, 0x46, 0xeb, 0x8b } };
static const GUID kIID_IFileDialog =
    { 0x42f85136, 0xdb7e, 0x439c, { 0x85, 0xf1, 0xe4, 0x07, 0x5d, 0x13, 0x5f, 0xc8 } };
static const GUID kIID_IFileSaveDialog =
    { 0x84bccd23, 0x5fde, 0x4cdb, { 0xae, 0xa4, 0xaf, 0x64, 0xb8, 0x3d, 0x78, 0xab } };
static const GUID kIID_IShellItemFilter =
    { 0x2659b475, 0xeeb8, 0x48b7, { 0x8f, 0x07, 0xb3, 0x78, 0x81, 0x0f, 0x48, 0xcf } };

typedef struct IFileDialogVtbl_h17 {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Show)(void *, HWND);
    HRESULT (WINAPI *SetFileTypes)(void *, UINT, const void *);
    HRESULT (WINAPI *SetFileTypeIndex)(void *, UINT);
    HRESULT (WINAPI *GetFileTypeIndex)(void *, UINT *);
    HRESULT (WINAPI *Advise)(void *, void *, DWORD *);
    HRESULT (WINAPI *Unadvise)(void *, DWORD);
    HRESULT (WINAPI *SetOptions)(void *, DWORD);
    HRESULT (WINAPI *GetOptions)(void *, DWORD *);
    HRESULT (WINAPI *SetDefaultFolder)(void *, void *);
    HRESULT (WINAPI *SetFolder)(void *, void *);
    HRESULT (WINAPI *GetFolder)(void *, void **);
    HRESULT (WINAPI *GetCurrentSelection)(void *, void **);
    HRESULT (WINAPI *SetFileName)(void *, LPCWSTR);
    HRESULT (WINAPI *GetFileName)(void *, LPWSTR *);
    HRESULT (WINAPI *SetTitle)(void *, LPCWSTR);
    HRESULT (WINAPI *SetOkButtonLabel)(void *, LPCWSTR);
    HRESULT (WINAPI *SetFileNameLabel)(void *, LPCWSTR);
    HRESULT (WINAPI *GetResult)(void *, void **);
    HRESULT (WINAPI *AddPlace)(void *, void *, int);
    HRESULT (WINAPI *SetDefaultExtension)(void *, LPCWSTR);
    HRESULT (WINAPI *Close)(void *, HRESULT);
    HRESULT (WINAPI *SetClientGuid)(void *, REFGUID);
    HRESULT (WINAPI *ClearClientData)(void *);
    HRESULT (WINAPI *SetFilter)(void *, void *);
    HRESULT (WINAPI *SetSaveAsItem)(void *, void *);
} IFileDialogVtbl_h17;

typedef struct IFileDialog_h17 {
    const IFileDialogVtbl_h17 *lpVtbl;
} IFileDialog_h17;

typedef struct FakeShellItemVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *BindToHandler)(void *, void *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetParent)(void *, void **);
    HRESULT (WINAPI *GetDisplayName)(void *, DWORD, LPWSTR *);
    HRESULT (WINAPI *GetAttributes)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *Compare)(void *, void *, DWORD, int *);
} FakeShellItemVtbl;

typedef struct FakeShellItem {
    const FakeShellItemVtbl *lpVtbl;
    IFileDialog_h17 *target_dlg;
    LONG rem_after_release;
    int called;
    int raise_exc;
    int out_ptr_guest_rw;
    const WCHAR *ret_path;
} FakeShellItem;

static HRESULT WINAPI fsi_qi(void *self, REFIID iid, void **out) { (void)self; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fsi_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI fsi_release(void *self) { (void)self; return 1; }
static HRESULT WINAPI fsi_bind(void *self, void *a, REFGUID b, REFIID c, void **d) { (void)self;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI fsi_parent(void *self, void **out) { (void)self;(void)out; return E_NOTIMPL; }
static HRESULT WINAPI fsi_get_name(void *self, DWORD sigdn, LPWSTR *ppsz)
{
    FakeShellItem *s = (FakeShellItem *)self;
    (void)sigdn;
    s->called++;
    s->out_ptr_guest_rw = is_guest_rw(ppsz);
    if (s->target_dlg) {
        IFileDialog_h17 *d = s->target_dlg;
        s->target_dlg = NULL;
        s->rem_after_release = (LONG)d->lpVtbl->Release(d);
    }
    if (s->raise_exc) RaiseException(H17_TEST_EXC, 0, 0, NULL);
    const WCHAR *src = s->ret_path ? s->ret_path : L"C:\\testdir";
    SIZE_T n = (SIZE_T)(lstrlenW(src) + 1);
    LPWSTR w = (LPWSTR)CoTaskMemAlloc(n * sizeof(WCHAR));
    if (w) memcpy(w, src, n * sizeof(WCHAR));
    *ppsz = w;
    return w ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI fsi_attrs(void *self, DWORD a, DWORD *b) { (void)self;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI fsi_cmp(void *self, void *a, DWORD b, int *c) { (void)self;(void)a;(void)b;(void)c; return E_NOTIMPL; }

static const FakeShellItemVtbl g_fsi_vtbl = {
    fsi_qi, fsi_addref, fsi_release, fsi_bind, fsi_parent, fsi_get_name, fsi_attrs, fsi_cmp
};

typedef struct FakeFilterVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *IncludeItem)(void *, void *);
    HRESULT (WINAPI *GetEnumFlagsForItem)(void *, void *, DWORD *);
} FakeFilterVtbl;

typedef struct FakeFilter {
    const FakeFilterVtbl *lpVtbl;
    LONG refs;
    IFileDialog_h17 *target_dlg;
    LONG rem_after_release;
    int qi_calls;
    int release_calls;
    int raise_exc;
    int out_ptr_guest_rw;
} FakeFilter;

static ULONG WINAPI ff_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeFilter *)self)->refs); }
static ULONG WINAPI ff_release(void *self)
{
    FakeFilter *f = (FakeFilter *)self;
    f->release_calls++;
    return (ULONG)InterlockedDecrement(&f->refs);
}
static HRESULT WINAPI ff_qi(void *self, REFIID iid, void **out)
{
    FakeFilter *f = (FakeFilter *)self;
    f->qi_calls++;
    f->out_ptr_guest_rw = is_guest_rw(out);
    if (f->target_dlg) {
        IFileDialog_h17 *d = f->target_dlg;
        f->target_dlg = NULL;
        f->rem_after_release = (LONG)d->lpVtbl->Release(d);
    }
    if (f->raise_exc) RaiseException(H17_TEST_EXC, 0, 0, NULL);
    if (IsEqualGUID(iid, &kIID_IShellItemFilter)) {
        ff_addref(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI ff_inc(void *self, void *a) { (void)self;(void)a; return S_OK; }
static HRESULT WINAPI ff_flags(void *self, void *a, DWORD *b) { (void)self;(void)a;(void)b; return S_OK; }

static const FakeFilterVtbl g_ff_vtbl = { ff_qi, ff_addref, ff_release, ff_inc, ff_flags };

static void test_h17h3_comdlg(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    /* 3a: SetDefaultFolder self-release UAF */
    IFileDialog_h17 *dlg = NULL;
    hr = CoCreateInstance(&kCLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileDialog, (void **)&dlg);
    CHECK(hr == S_OK && dlg != NULL, "CoCreateInstance FileOpenDialog (3a) hr=0x%08lx", (unsigned long)hr);
    if (dlg) {
        FakeShellItem si = { &g_fsi_vtbl, dlg, -1, 0, 0, 0 };
        hr = dlg->lpVtbl->SetDefaultFolder(dlg, &si);
        CHECK(hr == S_OK, "SetDefaultFolder hr=0x%08lx", (unsigned long)hr);
        CHECK(si.called == 1, "SetDefaultFolder GetDisplayName called=%d", si.called);
        CHECK(si.rem_after_release >= 1, "H17H-3a SetDefaultFolder SelfPin: Release() returned %ld (expected >=1)", (long)si.rem_after_release);
        CHECK(si.out_ptr_guest_rw, "H17H-3a item_path out ptr guest-addressable");
    }

    /* 3b: SetFolder self-release UAF */
    dlg = NULL;
    hr = CoCreateInstance(&kCLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileDialog, (void **)&dlg);
    CHECK(hr == S_OK && dlg != NULL, "CoCreateInstance FileOpenDialog (3b) hr=0x%08lx", (unsigned long)hr);
    if (dlg) {
        FakeShellItem si = { &g_fsi_vtbl, dlg, -1, 0, 0, 0 };
        hr = dlg->lpVtbl->SetFolder(dlg, &si);
        CHECK(hr == S_OK, "SetFolder hr=0x%08lx", (unsigned long)hr);
        CHECK(si.called == 1, "SetFolder GetDisplayName called=%d", si.called);
        CHECK(si.rem_after_release >= 1, "H17H-3b SetFolder SelfPin: Release() returned %ld (expected >=1)", (long)si.rem_after_release);
    }

    /* 3c: SetFilter self-release UAF */
    dlg = NULL;
    hr = CoCreateInstance(&kCLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileDialog, (void **)&dlg);
    CHECK(hr == S_OK && dlg != NULL, "CoCreateInstance FileOpenDialog (3c) hr=0x%08lx", (unsigned long)hr);
    if (dlg) {
        FakeFilter ff = { &g_ff_vtbl, 1, dlg, -1, 0, 0, 0, 0 };
        hr = dlg->lpVtbl->SetFilter(dlg, &ff);
        CHECK(hr == S_OK, "SetFilter hr=0x%08lx", (unsigned long)hr);
        CHECK(ff.qi_calls == 1, "SetFilter QI called=%d", ff.qi_calls);
        CHECK(ff.rem_after_release >= 1, "H17H-3c SetFilter SelfPin: Release() returned %ld (expected >=1)", (long)ff.rem_after_release);
        CHECK(ff.out_ptr_guest_rw, "H17H-3c SetFilter QI out ptr guest-addressable");
        /* dlg was destroyed when SetFilter released its SelfPin, which also released ff */
        CHECK(ff.refs == 1 && ff.release_calls == 1, "H17H-3c SetFilter destroyed dlg released filter (refs=%ld rel=%d)", (long)ff.refs, ff.release_calls);
    }

    /* 3d: SEH unwind during SetDefaultFolder / SetFilter must not leak SelfPin */
    dlg = NULL;
    hr = CoCreateInstance(&kCLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileDialog, (void **)&dlg);
    if (dlg) {
        FakeShellItem si = { &g_fsi_vtbl, NULL, -1, 0, 1, 0 };
        int caught = CATCH_EXC(dlg->lpVtbl->SetDefaultFolder(dlg, &si));
        CHECK(caught && g_exc_code == H17_TEST_EXC, "H17H-3d SetDefaultFolder SEH caught=%d code=0x%08lx", caught, (unsigned long)g_exc_code);
        FakeFilter ff = { &g_ff_vtbl, 1, NULL, -1, 0, 0, 1, 0 };
        caught = CATCH_EXC(dlg->lpVtbl->SetFilter(dlg, &ff));
        CHECK(caught && g_exc_code == H17_TEST_EXC, "H17H-3d SetFilter SEH caught=%d code=0x%08lx", caught, (unsigned long)g_exc_code);
        ULONG final_ref = dlg->lpVtbl->Release(dlg);
        CHECK(final_ref == 0, "H17H-3d no SelfPin leak after SEH unwind (final_ref=%lu)", (unsigned long)final_ref);
    }

    /* 3e: SaveDialog::SetSaveAsItem self-release UAF + SEH unwind (rev-h17-p5-ui R1) */
    WCHAR tmp_dir[MAX_PATH] = { 0 }, tmp_file[MAX_PATH] = { 0 };
    DWORD td_len = GetTempPathW(MAX_PATH, tmp_dir);
    UINT tf_ok = td_len > 0 ? GetTempFileNameW(tmp_dir, L"h17", 0, tmp_file) : 0;
    CHECK(tf_ok != 0, "GetTempFileNameW for SetSaveAsItem");
    if (tf_ok) {
        IFileDialog_h17 *sdlg = NULL;
        hr = CoCreateInstance(&kCLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileSaveDialog, (void **)&sdlg);
        CHECK(hr == S_OK && sdlg != NULL, "CoCreateInstance FileSaveDialog (3e) hr=0x%08lx", (unsigned long)hr);
        if (sdlg) {
            FakeShellItem si = { &g_fsi_vtbl, sdlg, -1, 0, 0, 0, tmp_file };
            hr = sdlg->lpVtbl->SetSaveAsItem(sdlg, &si);
            CHECK(hr == S_OK, "H17H-3e SetSaveAsItem hr=0x%08lx", (unsigned long)hr);
            CHECK(si.called == 1, "H17H-3e SetSaveAsItem GetDisplayName called=%d", si.called);
            CHECK(si.rem_after_release >= 1, "H17H-3e SetSaveAsItem SelfPin: Release() returned %ld (expected >=1)", (long)si.rem_after_release);
        }
        sdlg = NULL;
        hr = CoCreateInstance(&kCLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileSaveDialog, (void **)&sdlg);
        if (sdlg) {
            FakeShellItem si = { &g_fsi_vtbl, NULL, -1, 0, 1, 0, tmp_file };
            int caught = CATCH_EXC(sdlg->lpVtbl->SetSaveAsItem(sdlg, &si));
            CHECK(caught && g_exc_code == H17_TEST_EXC, "H17H-3e SetSaveAsItem SEH caught=%d code=0x%08lx", caught, (unsigned long)g_exc_code);
            ULONG rem = sdlg->lpVtbl->Release(sdlg);
            CHECK(rem == 0, "H17H-3e SetSaveAsItem no SelfPin leak on SEH unwind (rem=%lu)", (unsigned long)rem);
        }
        DeleteFileW(tmp_file);
    }
}

/* =========================================================================
 * H17H-4: src/p3_com_sat.cpp RoMetaDataDispenserImpl::SetOption SelfPin
 * ========================================================================= */
static const GUID kCLSID_CorMetaDataDispenser =
    { 0xE5CB7A31, 0x7512, 0x11D2, { 0x89, 0xCE, 0x00, 0x80, 0xC7, 0x92, 0xE5, 0xD8 } };
static const GUID kIID_IMetaDataDispenserEx =
    { 0x31BCFCE2, 0xDAFB, 0x11D2, { 0x9F, 0x81, 0x00, 0xC0, 0x4F, 0x79, 0xA0, 0xA3 } };
static const GUID kOptGuid =
    { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };

typedef struct IMetaDataDispenserExVtbl_h17 {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *DefineScope)(void *, REFGUID, DWORD, REFIID, IUnknown **);
    HRESULT (WINAPI *OpenScope)(void *, LPCWSTR, DWORD, REFIID, IUnknown **);
    HRESULT (WINAPI *OpenScopeOnMemory)(void *, const void *, ULONG, DWORD, REFIID, IUnknown **);
    HRESULT (WINAPI *SetOption)(void *, REFGUID, const VARIANT *);
    HRESULT (WINAPI *GetOption)(void *, REFGUID, VARIANT *);
} IMetaDataDispenserExVtbl_h17;

typedef struct IMetaDataDispenserEx_h17 {
    const IMetaDataDispenserExVtbl_h17 *lpVtbl;
} IMetaDataDispenserEx_h17;

typedef struct FakeOptUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    IMetaDataDispenserEx_h17 *target_disp;
    LONG rem_after_release;
    int addref_calls;
    int release_calls;
    int raise_on_addref;
} FakeOptUnk;

static HRESULT WINAPI fo_qi(IUnknown *self, REFIID iid, void **out) { (void)self;(void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fo_addref(IUnknown *self)
{
    FakeOptUnk *u = (FakeOptUnk *)self;
    u->addref_calls++;
    if (u->target_disp) {
        IMetaDataDispenserEx_h17 *d = u->target_disp;
        u->target_disp = NULL;
        u->rem_after_release = (LONG)d->lpVtbl->Release(d);
    }
    if (u->raise_on_addref) RaiseException(H17_TEST_EXC, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI fo_release(IUnknown *self)
{
    FakeOptUnk *u = (FakeOptUnk *)self;
    u->release_calls++;
    return (ULONG)InterlockedDecrement(&u->refs);
}
static const IUnknownVtbl g_fo_vtbl = { fo_qi, fo_addref, fo_release };

static void test_h17h4_rometadata(void)
{
    HMODULE hm = LoadLibraryA("rometadata.dll");
    CHECK(hm != NULL, "LoadLibrary(rometadata.dll) err=%lu", (unsigned long)GetLastError());
    if (!hm) return;
    typedef HRESULT (WINAPI *pfn_mdd)(const GUID *, const GUID *, void **);
    pfn_mdd MetaDataGetDispenser_ = (pfn_mdd)GetProcAddress(hm, "MetaDataGetDispenser");
    CHECK(MetaDataGetDispenser_ != NULL, "GetProcAddress(MetaDataGetDispenser)");
    if (!MetaDataGetDispenser_) return;

    IMetaDataDispenserEx_h17 *disp = NULL;
    HRESULT hr = MetaDataGetDispenser_(&kCLSID_CorMetaDataDispenser, &kIID_IMetaDataDispenserEx, (void **)&disp);
    CHECK(hr == S_OK && disp != NULL, "MetaDataGetDispenser hr=0x%08lx", (unsigned long)hr);
    if (disp) {
        FakeOptUnk u = { &g_fo_vtbl, 1, disp, -1, 0, 0, 0 };
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_UNKNOWN;
        v.punkVal = (IUnknown *)&u;
        hr = disp->lpVtbl->SetOption(disp, &kOptGuid, &v);
        CHECK(hr == S_OK, "SetOption hr=0x%08lx", (unsigned long)hr);
        CHECK(u.addref_calls == 1, "SetOption VariantCopy called AddRef=%d", u.addref_calls);
        CHECK(u.rem_after_release >= 1, "H17H-4 SetOption SelfPin: Release() returned %ld (expected >=1)", (long)u.rem_after_release);
        /* SelfPin release destroys disp, which clears options and releases u */
        CHECK(u.refs == 1 && u.release_calls == 1, "H17H-4 destroyed disp released opt variant (refs=%ld rel=%d)", (long)u.refs, u.release_calls);
    }

    /* SEH unwind inside VariantCopy AddRef must not leak SelfPin or RoOptSlot */
    disp = NULL;
    hr = MetaDataGetDispenser_(&kCLSID_CorMetaDataDispenser, &kIID_IMetaDataDispenserEx, (void **)&disp);
    if (disp) {
        FakeOptUnk u = { &g_fo_vtbl, 1, NULL, -1, 0, 0, 1 };
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_UNKNOWN;
        v.punkVal = (IUnknown *)&u;
        int caught = CATCH_EXC(disp->lpVtbl->SetOption(disp, &kOptGuid, &v));
        CHECK(caught && g_exc_code == H17_TEST_EXC, "H17H-4 SEH caught=%d code=0x%08lx", caught, (unsigned long)g_exc_code);
        ULONG rem = disp->lpVtbl->Release(disp);
        CHECK(rem == 0, "H17H-4 no SelfPin leak on SEH unwind (rem=%lu)", (unsigned long)rem);
    }
}

/* =========================================================================
 * H17H-6: src/webservices_channel.cpp custom create + WsAsyncExecute
 * ========================================================================= */
typedef struct WS_CHANNEL_PROPERTY_h17 { ULONG id; void *value; ULONG valueSize; } WS_CHANNEL_PROPERTY_h17;
typedef struct WS_LISTENER_PROPERTY_h17 { ULONG id; void *value; ULONG valueSize; } WS_LISTENER_PROPERTY_h17;
typedef struct WS_ASYNC_STATE_h17 { void *internal0, *internal1, *internal2, *internal3, *internal4; } WS_ASYNC_STATE_h17;
typedef struct WS_ASYNC_OPERATION_h17 WS_ASYNC_OPERATION_h17;
typedef HRESULT (WINAPI *WS_ASYNC_FUNCTION_h17)(HRESULT, ULONG, void *, WS_ASYNC_OPERATION_h17 *, const void *, void *);
struct WS_ASYNC_OPERATION_h17 { WS_ASYNC_FUNCTION_h17 function; };

typedef struct WS_CUSTOM_CHANNEL_CALLBACKS_h17 {
    HRESULT (WINAPI *createChannelCallback)(ULONG, const void *, ULONG, void **, void *);
    void    (WINAPI *freeChannelCallback)(void *);
    void *pad[12];
} WS_CUSTOM_CHANNEL_CALLBACKS_h17;

typedef struct WS_CUSTOM_LISTENER_CALLBACKS_h17 {
    HRESULT (WINAPI *createListenerCallback)(ULONG, const void *, ULONG, void **, void *);
    void    (WINAPI *freeListenerCallback)(void *);
    void *pad[6];
    HRESULT (WINAPI *createChannelForListenerCallback)(void *, const void *, ULONG, void **, void *);
    void *acceptChannelCallback;
} WS_CUSTOM_LISTENER_CALLBACKS_h17;

static void *g_ws_ro_page = NULL;
static int g_ws_ch_inst_guest_rw = 0;
static int g_ws_ch_freed = 0;
static void *g_ws_ch_freed_val = NULL;
static int g_ws_li_inst_guest_rw = 0;
static int g_ws_li_freed = 0;
static void *g_ws_li_freed_val = NULL;
static int g_ws_cfl_inst_guest_rw = 0;
static int g_ws_cfl_freed = 0;
static void *g_ws_cfl_freed_val = NULL;
static int g_ws_async_next_guest_rw = 0;
static int g_ws_async_step2_called = 0;

static HRESULT WINAPI ws_create_ch_cb(ULONG type, const void *params, ULONG sz, void **inst, void *err)
{
    (void)type;(void)params;(void)sz;(void)err;
    g_ws_ch_inst_guest_rw = is_guest_rw(inst);
    *inst = (void *)(uintptr_t)0x1234u;
    DWORD old = 0;
    VirtualProtect(g_ws_ro_page, 4096, PAGE_READONLY, &old);
    return S_OK;
}
static void WINAPI ws_free_ch_cb(void *inst) { g_ws_ch_freed++; g_ws_ch_freed_val = inst; }

static HRESULT WINAPI ws_create_li_cb(ULONG type, const void *params, ULONG sz, void **inst, void *err)
{
    (void)type;(void)params;(void)sz;(void)err;
    g_ws_li_inst_guest_rw = is_guest_rw(inst);
    *inst = (void *)(uintptr_t)0x2345u;
    if (g_ws_ro_page) {
        DWORD old = 0;
        VirtualProtect(g_ws_ro_page, 4096, PAGE_READONLY, &old);
    }
    return S_OK;
}
static void WINAPI ws_free_li_cb(void *inst) { g_ws_li_freed++; g_ws_li_freed_val = inst; }

static HRESULT WINAPI ws_create_cfl_cb(void *li_inst, const void *params, ULONG sz, void **inst, void *err)
{
    (void)li_inst;(void)params;(void)sz;(void)err;
    g_ws_cfl_inst_guest_rw = is_guest_rw(inst);
    *inst = (void *)(uintptr_t)0x3456u;
    DWORD old = 0;
    VirtualProtect(g_ws_ro_page, 4096, PAGE_READONLY, &old);
    return S_OK;
}
static void WINAPI ws_free_cfl_cb(void *inst) { g_ws_cfl_freed++; g_ws_cfl_freed_val = inst; }

static HRESULT WINAPI ws_async_step2(HRESULT hr, ULONG model, void *state, WS_ASYNC_OPERATION_h17 *next, const void *ctx, void *err)
{
    (void)hr;(void)model;(void)state;(void)next;(void)ctx;(void)err;
    g_ws_async_step2_called++;
    return S_OK;
}
static HRESULT WINAPI ws_async_step1(HRESULT hr, ULONG model, void *state, WS_ASYNC_OPERATION_h17 *next, const void *ctx, void *err)
{
    (void)hr;(void)model;(void)ctx;(void)err;
    g_ws_async_next_guest_rw = is_guest_rw(next);
    DWORD old = 0;
    VirtualProtect(state, 4096, PAGE_READONLY, &old);
    next->function = ws_async_step2;
    return S_OK;
}

static void test_h17h6_webservices(void)
{
    HMODULE hm = LoadLibraryA("webservices.dll");
    CHECK(hm != NULL, "LoadLibrary(webservices.dll) err=%lu", (unsigned long)GetLastError());
    if (!hm) return;

    typedef HRESULT (WINAPI *pfn_cc)(ULONG, ULONG, const WS_CHANNEL_PROPERTY_h17 *, ULONG, const void *, void **, void *);
    typedef HRESULT (WINAPI *pfn_cl)(ULONG, ULONG, const WS_LISTENER_PROPERTY_h17 *, ULONG, const void *, void **, void *);
    typedef HRESULT (WINAPI *pfn_cfl)(void *, const WS_CHANNEL_PROPERTY_h17 *, ULONG, void **, void *);
    typedef void    (WINAPI *pfn_fl)(void *);
    typedef HRESULT (WINAPI *pfn_ae)(WS_ASYNC_STATE_h17 *, WS_ASYNC_FUNCTION_h17, ULONG, void *, const void *, void *);

    pfn_cc  WsCreateChannel_            = (pfn_cc)GetProcAddress(hm, "WsCreateChannel");
    pfn_cl  WsCreateListener_           = (pfn_cl)GetProcAddress(hm, "WsCreateListener");
    pfn_cfl WsCreateChannelForListener_ = (pfn_cfl)GetProcAddress(hm, "WsCreateChannelForListener");
    pfn_fl  WsFreeListener_             = (pfn_fl)GetProcAddress(hm, "WsFreeListener");
    pfn_ae  WsAsyncExecute_             = (pfn_ae)GetProcAddress(hm, "WsAsyncExecute");
    CHECK(WsCreateChannel_ && WsCreateListener_ && WsCreateChannelForListener_ && WsFreeListener_ && WsAsyncExecute_,
          "webservices.dll exports present");
    if (!WsCreateChannel_ || !WsCreateListener_ || !WsCreateChannelForListener_ || !WsFreeListener_ || !WsAsyncExecute_) return;

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc ws page");
    if (!page) return;
    DWORD old = 0;

    /* 6a: WsCreateChannel post-AppCall unwritable *channel + rollback + guest-staged inst */
    g_ws_ro_page = page;
    WS_CUSTOM_CHANNEL_CALLBACKS_h17 cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.createChannelCallback = ws_create_ch_cb;
    cbs.freeChannelCallback = ws_free_ch_cb;
    WS_CHANNEL_PROPERTY_h17 cprop = { 24 /* WS_CHANNEL_PROPERTY_CUSTOM_CHANNEL_CALLBACKS */, &cbs, sizeof(cbs) };
    HRESULT hr = S_OK;
    int caught = CATCH_EXC(hr = WsCreateChannel_(1 /* REQUEST */, 3 /* CUSTOM */, &cprop, 1, NULL, (void **)page, NULL));
    CHECK(!caught, "H17H-6a WsCreateChannel must not fault (caught=%d code=0x%08lx)", caught, (unsigned long)g_exc_code);
    CHECK(FAILED(hr), "H17H-6a WsCreateChannel failed hr=0x%08lx", (unsigned long)hr);
    CHECK(g_ws_ch_inst_guest_rw, "H17H-6a createChannelCallback &customInstance is guest-addressable");
    CHECK(g_ws_ch_freed == 1 && g_ws_ch_freed_val == (void *)(uintptr_t)0x1234u,
          "H17H-6a WsCreateChannel rollback called freeChannelCallback (cnt=%d val=%p)", g_ws_ch_freed, g_ws_ch_freed_val);

    /* 6b: WsCreateListener post-AppCall unwritable *listener + rollback + guest-staged inst */
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    g_ws_ro_page = page;
    WS_CUSTOM_LISTENER_CALLBACKS_h17 lcbs;
    memset(&lcbs, 0, sizeof(lcbs));
    lcbs.createListenerCallback = ws_create_li_cb;
    lcbs.freeListenerCallback = ws_free_li_cb;
    lcbs.createChannelForListenerCallback = ws_create_cfl_cb;
    WS_LISTENER_PROPERTY_h17 lprop = { 13 /* WS_LISTENER_PROPERTY_CUSTOM_LISTENER_CALLBACKS */, &lcbs, sizeof(lcbs) };
    hr = S_OK;
    caught = CATCH_EXC(hr = WsCreateListener_(2 /* REPLY */, 3 /* CUSTOM */, &lprop, 1, NULL, (void **)page, NULL));
    CHECK(!caught, "H17H-6b WsCreateListener must not fault (caught=%d code=0x%08lx)", caught, (unsigned long)g_exc_code);
    CHECK(FAILED(hr), "H17H-6b WsCreateListener failed hr=0x%08lx", (unsigned long)hr);
    CHECK(g_ws_li_inst_guest_rw, "H17H-6b createListenerCallback &customInstance is guest-addressable");
    CHECK(g_ws_li_freed == 1 && g_ws_li_freed_val == (void *)(uintptr_t)0x2345u,
          "H17H-6b WsCreateListener rollback called freeListenerCallback (cnt=%d val=%p)", g_ws_li_freed, g_ws_li_freed_val);

    /* 6c: WsCreateChannelForListener post-AppCall unwritable *channel + rollback + guest-staged inst */
    void *listener = NULL;
    g_ws_ro_page = NULL;
    hr = WsCreateListener_(2 /* REPLY */, 3 /* CUSTOM */, &lprop, 1, NULL, &listener, NULL);
    CHECK(hr == S_OK && listener != NULL, "WsCreateListener valid for 6c hr=0x%08lx", (unsigned long)hr);
    if (listener) {
        VirtualProtect(page, 4096, PAGE_READWRITE, &old);
        g_ws_ro_page = page;
        WS_CUSTOM_CHANNEL_CALLBACKS_h17 cfl_cbs;
        memset(&cfl_cbs, 0, sizeof(cfl_cbs));
        cfl_cbs.freeChannelCallback = ws_free_cfl_cb;
        WS_CHANNEL_PROPERTY_h17 cfl_prop = { 24, &cfl_cbs, sizeof(cfl_cbs) };
        hr = S_OK;
        caught = CATCH_EXC(hr = WsCreateChannelForListener_(listener, &cfl_prop, 1, (void **)page, NULL));
        CHECK(!caught, "H17H-6c WsCreateChannelForListener must not fault (caught=%d code=0x%08lx)", caught, (unsigned long)g_exc_code);
        CHECK(FAILED(hr), "H17H-6c WsCreateChannelForListener failed hr=0x%08lx", (unsigned long)hr);
        CHECK(g_ws_cfl_inst_guest_rw, "H17H-6c createChannelForListenerCallback &customInstance is guest-addressable");
        CHECK(g_ws_cfl_freed == 1 && g_ws_cfl_freed_val == (void *)(uintptr_t)0x3456u,
              "H17H-6c WsCreateChannelForListener rollback called freeChannelCallback (cnt=%d val=%p)", g_ws_cfl_freed, g_ws_cfl_freed_val);
        WsFreeListener_(listener);
    }

    /* 6d: WsAsyncExecute post-AppCall unwritable asyncState + guest-staged &next */
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    memset(page, 0, sizeof(WS_ASYNC_STATE_h17));
    hr = S_OK;
    caught = CATCH_EXC(hr = WsAsyncExecute_((WS_ASYNC_STATE_h17 *)page, ws_async_step1, 0, page, NULL, NULL));
    CHECK(!caught, "H17H-6d WsAsyncExecute must not fault on iter 2 (caught=%d code=0x%08lx)", caught, (unsigned long)g_exc_code);
    CHECK(FAILED(hr), "H17H-6d WsAsyncExecute failed hr=0x%08lx", (unsigned long)hr);
    CHECK(g_ws_async_next_guest_rw, "H17H-6d WsAsyncExecute &next is guest-addressable");
    CHECK(g_ws_async_step2_called == 0, "H17H-6d step2 not invoked after asyncState became RO (%d)", g_ws_async_step2_called);

    VirtualFree(page, 0, MEM_RELEASE);
}

/* =========================================================================
 * H17H-7: src/cabinet.cpp create_comp_obj post-AppCall raw *out_handle + leak
 * ========================================================================= */
typedef struct COMP_ROUTINES_h17 {
    void *(__cdecl *Allocate)(void *ctx, SIZE_T sz);
    void  (__cdecl *Free)(void *ctx, void *mem);
    void  *UserContext;
} COMP_ROUTINES_h17;

static void *g_comp_ro_page = NULL;
static int g_comp_allocs = 0;
static int g_comp_frees = 0;

static void *__cdecl comp_alloc_cb(void *ctx, SIZE_T sz)
{
    (void)ctx;
    g_comp_allocs++;
    void *m = HeapAlloc(GetProcessHeap(), 0, sz);
    if (g_comp_ro_page) {
        DWORD old = 0;
        VirtualProtect(g_comp_ro_page, 4096, PAGE_READONLY, &old);
    }
    return m;
}
static void __cdecl comp_free_cb(void *ctx, void *mem)
{
    (void)ctx;
    g_comp_frees++;
    HeapFree(GetProcessHeap(), 0, mem);
}

static void test_h17h7_cabinet(void)
{
    HMODULE hm = LoadLibraryA("cabinet.dll");
    CHECK(hm != NULL, "LoadLibrary(cabinet.dll) err=%lu", (unsigned long)GetLastError());
    if (!hm) return;
    typedef BOOL (WINAPI *pfn_cc)(DWORD, COMP_ROUTINES_h17 *, void **);
    pfn_cc CreateCompressor_   = (pfn_cc)GetProcAddress(hm, "CreateCompressor");
    pfn_cc CreateDecompressor_ = (pfn_cc)GetProcAddress(hm, "CreateDecompressor");
    CHECK(CreateCompressor_ && CreateDecompressor_, "cabinet.dll Create{Compressor,Decompressor}");
    if (!CreateCompressor_ || !CreateDecompressor_) return;

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc cab page");
    if (!page) return;
    DWORD old = 0;
    COMP_ROUTINES_h17 rt = { comp_alloc_cb, comp_free_cb, NULL };

    /* 7a: CreateCompressor */
    g_comp_ro_page = page;
    g_comp_allocs = g_comp_frees = 0;
    BOOL ok = TRUE;
    int caught = CATCH_EXC(ok = CreateCompressor_(2 /* MSZIP */, &rt, (void **)page));
    DWORD err = GetLastError();
    CHECK(!caught, "H17H-7a CreateCompressor must not fault (caught=%d code=0x%08lx)", caught, (unsigned long)g_exc_code);
    CHECK(!ok && err == ERROR_NOACCESS, "H17H-7a CreateCompressor ok=%d err=%lu (expected 0/998)", ok, (unsigned long)err);
    CHECK(g_comp_allocs == 1 && g_comp_frees == 1, "H17H-7a CreateCompressor rollback freed scratch (alloc=%d free=%d)", g_comp_allocs, g_comp_frees);

    /* 7b: CreateDecompressor */
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    g_comp_ro_page = page;
    g_comp_allocs = g_comp_frees = 0;
    ok = TRUE;
    caught = CATCH_EXC(ok = CreateDecompressor_(2 /* MSZIP */, &rt, (void **)page));
    err = GetLastError();
    CHECK(!caught, "H17H-7b CreateDecompressor must not fault (caught=%d code=0x%08lx)", caught, (unsigned long)g_exc_code);
    CHECK(!ok && err == ERROR_NOACCESS, "H17H-7b CreateDecompressor ok=%d err=%lu (expected 0/998)", ok, (unsigned long)err);
    CHECK(g_comp_allocs == 1 && g_comp_frees == 1, "H17H-7b CreateDecompressor rollback freed scratch (alloc=%d free=%d)", g_comp_allocs, g_comp_frees);

    VirtualFree(page, 0, MEM_RELEASE);
}

/* =========================================================================
 * H17H-11: combobox/controls BeginPaint/GetDC UnwindUndo + lmon_read_port
 * ========================================================================= */
static volatile int g_ui_throw_msg = 0;
static HDC g_ui_saved_dc = NULL;

static LRESULT CALLBACK h17_ui_parent_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (g_ui_throw_msg && msg == (UINT)g_ui_throw_msg) {
        g_ui_throw_msg = 0;
        if (msg == WM_DRAWITEM) {
            DRAWITEMSTRUCT *di = (DRAWITEMSTRUCT *)lp;
            g_ui_saved_dc = di ? di->hDC : NULL;
        } else {
            g_ui_saved_dc = (HDC)wp;
        }
        RaiseException(H17_TEST_EXC, 0, 0, NULL);
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

typedef struct lmon_vtbl_h17 {
    void *pfnEnumPorts;
    BOOL (WINAPI *pfnOpenPort)(LPWSTR, HANDLE *);
    void *pfnOpenPortEx;
    void *pfnStartDocPort;
    void *pfnWritePort;
    BOOL (WINAPI *pfnReadPort)(HANDLE, BYTE *, DWORD, DWORD *);
    void *pfnEndDocPort;
    BOOL (WINAPI *pfnClosePort)(HANDLE);
} lmon_vtbl_h17;

typedef struct lmon_ex_h17 {
    DWORD dwMonitorSize;
    lmon_vtbl_h17 Monitor;
} lmon_ex_h17;

typedef struct lmon_race_ctx {
    void *page;
    volatile LONG stop;
} lmon_race_ctx;

static DWORD WINAPI lmon_flip_thread(void *arg)
{
    lmon_race_ctx *c = (lmon_race_ctx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_READONLY, &old);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    }
    return 0;
}

static void test_h17h11_ui_and_lmon(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = h17_ui_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H17UiParentClass";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"H17UiParentClass", L"P", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  10, 10, 300, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "CreateWindowExW parent");
    if (parent) {
        ShowWindow(parent, SW_SHOW);

        /* 11a: COMBOBOX paint (BeginPaint) + paint_field_now (GetDC) */
        HWND combo = CreateWindowExW(0, L"COMBOBOX", L"",
                                     WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS,
                                     5, 5, 120, 80, parent, (HMENU)(UINT_PTR)101, wc.hInstance, NULL);
        CHECK(combo != NULL, "CreateWindowExW COMBOBOX");
        if (combo) {
            SendMessageW(combo, CB_ADDSTRING, 0, (LPARAM)L"Item0");
            SendMessageW(combo, CB_SETCURSEL, 0, 0);

            /* COMBOBOX WM_PAINT (BeginPaint) unwind in WM_CTLCOLORLISTBOX */
            InvalidateRect(combo, NULL, TRUE);
            g_ui_saved_dc = NULL;
            g_ui_throw_msg = WM_CTLCOLORLISTBOX;
            int caught = CATCH_EXC(SendMessageW(combo, WM_PAINT, 0, 0));
            CHECK(caught && g_exc_code == H17_TEST_EXC && g_ui_saved_dc != NULL,
                  "H17H-11a combo WM_PAINT unwind caught=%d dc=%p", caught, (void *)g_ui_saved_dc);
            CHECK(WindowFromDC(g_ui_saved_dc) == NULL,
                  "H17H-11a combo BeginPaint DC released on SEH unwind (WindowFromDC=%p)", (void *)WindowFromDC(g_ui_saved_dc));

            /* COMBOBOX paint_field_now (GetDC via CB_SETCURSEL) unwind in WM_DRAWITEM */
            g_ui_saved_dc = NULL;
            g_ui_throw_msg = WM_DRAWITEM;
            caught = CATCH_EXC(SendMessageW(combo, CB_SETCURSEL, 0, 0));
            CHECK(caught && g_exc_code == H17_TEST_EXC && g_ui_saved_dc != NULL,
                  "H17H-11b combo paint_field_now unwind caught=%d dc=%p", caught, (void *)g_ui_saved_dc);
            CHECK(WindowFromDC(g_ui_saved_dc) == NULL,
                  "H17H-11b combo GetDC released on SEH unwind (WindowFromDC=%p)", (void *)WindowFromDC(g_ui_saved_dc));

            DestroyWindow(combo);
        }

        /* 11c: LISTBOX paint (BeginPaint), set_cur (GetDC), draw_focus_item (GetDC) */
        HWND lb = CreateWindowExW(0, L"LISTBOX", L"",
                                  WS_CHILD | WS_VISIBLE | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS,
                                  5, 90, 120, 80, parent, (HMENU)(UINT_PTR)102, wc.hInstance, NULL);
        CHECK(lb != NULL, "CreateWindowExW LISTBOX");
        if (lb) {
            SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"A");
            SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"B");

            /* LISTBOX WM_PAINT (BeginPaint) unwind in WM_CTLCOLORLISTBOX (ValidateRect clears initial creation erase flag so WM_CTLCOLORLISTBOX fires inside controls.cpp::paint after BeginPaint returns) */
            ValidateRect(lb, NULL);
            InvalidateRect(lb, NULL, FALSE);
            g_ui_saved_dc = NULL;
            g_ui_throw_msg = WM_CTLCOLORLISTBOX;
            int caught = CATCH_EXC(SendMessageW(lb, WM_PAINT, 0, 0));
            CHECK(caught && g_exc_code == H17_TEST_EXC && g_ui_saved_dc != NULL,
                  "H17H-11c listbox WM_PAINT unwind caught=%d dc=%p", caught, (void *)g_ui_saved_dc);
            CHECK(WindowFromDC(g_ui_saved_dc) == NULL,
                  "H17H-11c listbox BeginPaint DC released on SEH unwind (WindowFromDC=%p)", (void *)WindowFromDC(g_ui_saved_dc));

            /* LISTBOX set_cur (GetDC via LB_SETCURSEL) unwind in WM_DRAWITEM */
            g_ui_saved_dc = NULL;
            g_ui_throw_msg = WM_DRAWITEM;
            caught = CATCH_EXC(SendMessageW(lb, LB_SETCURSEL, 1, 0));
            CHECK(caught && g_exc_code == H17_TEST_EXC && g_ui_saved_dc != NULL,
                  "H17H-11d listbox set_cur unwind caught=%d dc=%p", caught, (void *)g_ui_saved_dc);
            CHECK(WindowFromDC(g_ui_saved_dc) == NULL,
                  "H17H-11d listbox set_cur GetDC released on SEH unwind (WindowFromDC=%p)", (void *)WindowFromDC(g_ui_saved_dc));

            /* LISTBOX draw_focus_item (GetDC via WM_SETFOCUS) unwind in WM_DRAWITEM */
            g_ui_saved_dc = NULL;
            g_ui_throw_msg = WM_DRAWITEM;
            caught = CATCH_EXC(SendMessageW(lb, WM_SETFOCUS, 0, 0));
            CHECK(caught && g_exc_code == H17_TEST_EXC && g_ui_saved_dc != NULL,
                  "H17H-11e listbox draw_focus_item unwind caught=%d dc=%p", caught, (void *)g_ui_saved_dc);
            CHECK(WindowFromDC(g_ui_saved_dc) == NULL,
                  "H17H-11e listbox draw_focus_item GetDC released on SEH unwind (WindowFromDC=%p)", (void *)WindowFromDC(g_ui_saved_dc));

            DestroyWindow(lb);
        }
        DestroyWindow(parent);
    }

    /* 11f: winspool_ext lmon_read_port off-lock tt_poke(*read_out = 0) */
    HMODULE hspl = LoadLibraryA("localspl.dll");
    CHECK(hspl != NULL, "LoadLibrary(localspl.dll) err=%lu", (unsigned long)GetLastError());
    if (hspl) {
        typedef lmon_ex_h17 *(WINAPI *pfn_ipm)(LPWSTR);
        pfn_ipm ipm = (pfn_ipm)GetProcAddress(hspl, "InitializePrintMonitor");
        lmon_ex_h17 *mon = ipm ? ipm(NULL) : NULL;
        CHECK(mon && mon->Monitor.pfnOpenPort && mon->Monitor.pfnReadPort && mon->Monitor.pfnClosePort,
              "InitializePrintMonitor vtable");
        if (mon && mon->Monitor.pfnOpenPort && mon->Monitor.pfnReadPort && mon->Monitor.pfnClosePort) {
            HANDLE hp = NULL;
            BOOL ok = mon->Monitor.pfnOpenPort(L"NUL:", &hp);
            CHECK(ok && hp != NULL, "lmon_open_port(NUL:) ok=%d hp=%p", ok, hp);
            if (ok && hp) {
                BYTE buf[16];
                DWORD got = 0xDEADBEEFu;
                ok = mon->Monitor.pfnReadPort(hp, buf, sizeof(buf), &got);
                CHECK(ok && got == 0, "lmon_read_port happy path ok=%d got=%lu", ok, (unsigned long)got);

                void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (page) {
                    lmon_race_ctx rctx = { page, 0 };
                    HANDLE th = CreateThread(NULL, 0, lmon_flip_thread, &rctx, 0, NULL);
                    int ok_cnt = 0, fail_cnt = 0;
                    for (int i = 0; i < 4000; i++) {
                        if (mon->Monitor.pfnReadPort(hp, buf, 4, (DWORD *)page)) ok_cnt++;
                        else fail_cnt++;
                    }
                    InterlockedExchange(&rctx.stop, 1);
                    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
                    CHECK(ok_cnt + fail_cnt == 4000, "H17H-11f lmon_read_port race survived (%d ok, %d fail)", ok_cnt, fail_cnt);
                    VirtualFree(page, 0, MEM_RELEASE);
                }
                mon->Monitor.pfnClosePort(hp);
            }
        }
    }
}

/* =========================================================================
 * H17H-13: src/p2_inst_ext.cpp SxsNameImpl::IsEqual stack frame & guest heap
 * ========================================================================= */
typedef struct IAssemblyNameVtbl_h17 {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetProperty)(void *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *GetProperty)(void *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Finalize)(void *);
    HRESULT (WINAPI *GetDisplayName)(void *, LPWSTR, DWORD *, DWORD);
    HRESULT (WINAPI *Reserved)(void *, REFIID, void *, void *, LPCWSTR, LONGLONG, void *, DWORD, void **);
    HRESULT (WINAPI *GetName)(void *, DWORD *, LPWSTR);
    HRESULT (WINAPI *GetVersion)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *IsEqual)(void *, void *, DWORD);
    HRESULT (WINAPI *Clone)(void *, void **);
} IAssemblyNameVtbl_h17;

typedef struct IAssemblyName_h17 {
    const IAssemblyNameVtbl_h17 *lpVtbl;
} IAssemblyName_h17;

typedef struct FakeAsmName {
    const IAssemblyNameVtbl_h17 *lpVtbl;
    uintptr_t caller_sp;
    uintptr_t cb_sp;
    int buf_guest_rw;
    int len_guest_rw;
    int buf_off_stack;
    int len_off_stack;
    IAssemblyName_h17 *target_an;
    LONG rem_after_release;
    int raise_exc;
} FakeAsmName;

static HRESULT WINAPI fan_qi(void *s, REFIID r, void **o) { (void)s;(void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fan_ar(void *s) { (void)s; return 2; }
static ULONG WINAPI fan_rl(void *s) { (void)s; return 1; }
static HRESULT WINAPI fan_sp(void *s, DWORD a, const void *b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI fan_gp(void *s, DWORD a, void *b, DWORD *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI fan_fin(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI fan_gdn(void *self, LPWSTR buf, DWORD *pcc, DWORD flags)
{
    FakeAsmName *f = (FakeAsmName *)self;
    volatile int local_marker = 0;
    uintptr_t sp = (uintptr_t)&local_marker;
    (void)flags;
    f->cb_sp = sp;
    f->buf_guest_rw = is_guest_rw(buf);
    f->len_guest_rw = is_guest_rw(pcc);
    /* Verify buf and pcc are NOT on the current stack frame (off-stack guest heap) */
    uintptr_t db = (uintptr_t)buf > sp ? (uintptr_t)buf - sp : sp - (uintptr_t)buf;
    uintptr_t dc = (uintptr_t)pcc > sp ? (uintptr_t)pcc - sp : sp - (uintptr_t)pcc;
    f->buf_off_stack = (db > 65536u);
    f->len_off_stack = (dc > 65536u);
    if (f->target_an) {
        IAssemblyName_h17 *a = f->target_an;
        f->target_an = NULL;
        f->rem_after_release = (LONG)a->lpVtbl->Release(a);
    }
    if (f->raise_exc) RaiseException(H17_TEST_EXC, 0, 0, NULL);
    static const WCHAR kMatch[] = L"TestAsm,version=\"1.0.0.0\"";
    DWORD need = (DWORD)(sizeof(kMatch) / sizeof(WCHAR));
    if (!buf || !pcc || *pcc < need) { if (pcc) *pcc = need; return (HRESULT)0x8007007Au; }
    memcpy(buf, kMatch, need * sizeof(WCHAR));
    *pcc = need;
    return S_OK;
}
static HRESULT WINAPI fan_res(void *s, REFIID a, void *b, void *c, LPCWSTR d, LONGLONG e, void *f, DWORD g, void **h)
{ (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; return E_NOTIMPL; }
static HRESULT WINAPI fan_gn(void *s, DWORD *a, LPWSTR b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI fan_gv(void *s, DWORD *a, DWORD *b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI fan_eq(void *s, void *a, DWORD b) { (void)s;(void)a;(void)b; return S_FALSE; }
static HRESULT WINAPI fan_cl(void *s, void **a) { (void)s;(void)a; return E_NOTIMPL; }

static const IAssemblyNameVtbl_h17 g_fan_vtbl = {
    fan_qi, fan_ar, fan_rl, fan_sp, fan_gp, fan_fin, fan_gdn, fan_res, fan_gn, fan_gv, fan_eq, fan_cl
};

static __attribute__((noinline)) HRESULT call_sxs_isequal(IAssemblyName_h17 *an, FakeAsmName *fan)
{
    volatile int caller_marker = 0;
    fan->caller_sp = (uintptr_t)&caller_marker;
    return an->lpVtbl->IsEqual(an, fan, 0);
}

static void test_h17h13_sxs(void)
{
    HMODULE hm = LoadLibraryA("sxs.dll");
    CHECK(hm != NULL, "LoadLibrary(sxs.dll) err=%lu", (unsigned long)GetLastError());
    if (!hm) return;
    typedef HRESULT (WINAPI *pfn_cano)(IAssemblyName_h17 **, LPCWSTR, DWORD, void *);
    pfn_cano CreateAssemblyNameObject_ = (pfn_cano)GetProcAddress(hm, "CreateAssemblyNameObject");
    CHECK(CreateAssemblyNameObject_ != NULL, "GetProcAddress(CreateAssemblyNameObject)");
    if (!CreateAssemblyNameObject_) return;

    IAssemblyName_h17 *an = NULL;
    HRESULT hr = CreateAssemblyNameObject_(&an, L"TestAsm,version=\"1.0.0.0\"", 1 /* CANOF_PARSE_DISPLAY_NAME */, NULL);
    CHECK(hr == S_OK && an != NULL, "CreateAssemblyNameObject hr=0x%08lx", (unsigned long)hr);
    if (an) {
        FakeAsmName fan;
        memset(&fan, 0, sizeof(fan));
        fan.lpVtbl = &g_fan_vtbl;
        fan.target_an = an;
        fan.rem_after_release = -1;
        hr = call_sxs_isequal(an, &fan);
        CHECK(hr == S_OK, "H17H-13 IsEqual match hr=0x%08lx", (unsigned long)hr);
        CHECK(fan.buf_guest_rw && fan.len_guest_rw, "H17H-13 b2/c2 guest-addressable (%d/%d)", fan.buf_guest_rw, fan.len_guest_rw);
        CHECK(fan.buf_off_stack && fan.len_off_stack, "H17H-13 b2/c2 heap-staged off stack (%d/%d)", fan.buf_off_stack, fan.len_off_stack);
        uintptr_t sp_delta = fan.caller_sp > fan.cb_sp ? fan.caller_sp - fan.cb_sp : 0;
        CHECK(sp_delta > 0 && sp_delta < 2048u, "H17H-13 IsEqual stack delta=%lu (<2048 expected)", (unsigned long)sp_delta);
        CHECK(fan.rem_after_release >= 1, "H17H-13 IsEqual SelfPin: Release() returned %ld (expected >=1)", (long)fan.rem_after_release);
    }

    /* SEH unwind inside other->GetDisplayName must not leak SelfPin or heap scratch */
    an = NULL;
    hr = CreateAssemblyNameObject_(&an, L"TestAsm,version=\"1.0.0.0\"", 1, NULL);
    if (an) {
        FakeAsmName fan;
        memset(&fan, 0, sizeof(fan));
        fan.lpVtbl = &g_fan_vtbl;
        fan.raise_exc = 1;
        int caught = CATCH_EXC(call_sxs_isequal(an, &fan));
        CHECK(caught && g_exc_code == H17_TEST_EXC, "H17H-13 SEH caught=%d code=0x%08lx", caught, (unsigned long)g_exc_code);
        ULONG rem = an->lpVtbl->Release(an);
        CHECK(rem == 0, "H17H-13 no SelfPin leak on SEH unwind (rem=%lu)", (unsigned long)rem);
    }
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, h17_veh);
    test_h17h3_comdlg();
    test_h17h4_rometadata();
    test_h17h6_webservices();
    test_h17h7_cabinet();
    test_h17h11_ui_and_lmon();
    test_h17h13_sxs();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails == 0) {
        printf("TEST_H17_P5UI_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H17_P5UI_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
    return 1;
}
