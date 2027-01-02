/*
 * Focused dual-arch regression test for Bug Hunt 87 P3 perf4 (H87-PRF-06 Wave 4):
 * Exercises SysvScoped{,Rd,Wr}Lock & preserved 0-spill ScopedLock paths across all 18 TUs:
 *   1. dshow_classes.cpp (CLSID_AMTimeline GetGroupCount/SetDefaultTransition/SetDefaultEffect,
 *      CLSID_FilterMapper2 EnumMatchingFilters + IEnumMoniker Skip/Reset)
 *   2. shlwapi_ext.cpp (StopWatchMode/Flush/StopWatchA/W, MLIsMLHInstance, SHCreateStreamOnFileEx Write/Seek/Stat/Read/Clone)
 *   3. shlwapi.cpp (CreateStreamOnHGlobal, GetHGlobalFromStream, QI/Write/Seek/Read/Stat/SetSize, SHCreateMemStream)
 *   4. loader.cpp (LoadLibraryW, GetModuleHandleExW FROM_ADDRESS, GetProcAddress, FreeLibrary)
 *   5. file_reparse.cpp (temp dir FSCTL_SET/GET/DELETE_REPARSE_POINT mount point)
 *   6. eat_grouped_sat.cpp (sfc_os BeginFileMapEnumeration / GetNextFileMapContent / CloseFileMapEnumeration)
 *   7. d3dcompiler_link.cpp (d3dcompiler_47 D3DCreateFunctionLinkingGraph SetInputSignature/SetOutputSignature/GetLastError + D3DCreateLinker)
 *   8. security_access.cpp (OpenProcessToken, GetTokenInformation, CreateRestrictedToken, DuplicateTokenEx)
 *   9. propsheet.cpp (comctl32 CreatePropertySheetPageW / DestroyPropertySheetPage)
 *  10. p2_web_script_classes.cpp (CLSID_FileSystemObject / CLSID_VBScript IDispatch)
 *  11. oleclip.cpp (OleInitialize, OleSetClipboard/OleGetClipboard/OleIsCurrentClipboard/OleFlushClipboard)
 *  12. oleaut32.cpp (CreateErrorInfo/IErrorInfo Set/GetGUID/Source/Description/HelpFile/HelpContext,
 *      SafeArrayCreateVector/AddRef/ReleaseData/ReleaseDescriptor, SysAddRefString/SysFreeString/SysReleaseString)
 *  13. mshtml_script.cpp (CLSID_HTMLDocument IPersistStreamInit::InitNew)
 *  14. mmio.cpp (winmm mmioOpenW/Write/Seek/Read/Close/mmioRenameW)
 *  15. media_mv2_dlls.cpp (gamemode Register/UnregisterGamingFullScreenExperienceChangeNotification,
 *      mdmregistration SetManagedExternally, drvstore DriverStoreOpenW/DriverStoreClose)
 *  16. kernelbase_nls_ext.cpp (kernelbase GetDynamicTimeZoneInformation, _OpenMuiStringCache, GetTimeZoneInformationForYear)
 *  17. frame_trace.cpp (worker thread exit + VEH-caught RaiseException)
 *  18. dxcore.cpp (dxcore DXCoreCreateAdapterFactory CreateAdapterList GetAdapterCount/GetAdapter/Sort/GetAdapterByLuid/QueryState/SetState)
 * Plus multi-threaded contention + x64 XMM6-15 preservation checks across every section.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <prsht.h>
#include <mmsystem.h>
#include <winioctl.h>
#include <initguid.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
static __attribute__((noinline)) void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    xmm128_t saved[10];
    load_xmm_canary(saved);
    fn();
    CHECK(check_and_restore_xmm(saved), "XMM6-15 clobbered in %s", tag);
}
#else
static void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    (void)tag;
    fn();
}
#endif

/* 1. dshow_classes.cpp */
DEFINE_GUID(CLSID_AMTimeline_t, 0x78530b75, 0x61f9, 0x11d2, 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02);
DEFINE_GUID(IID_IAMTimeline_t,  0x78530b74, 0x61f9, 0x11d2, 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02);
DEFINE_GUID(CLSID_FilterMapper2_t, 0xcda42200, 0xbd88, 0x11d0, 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(IID_IFilterMapper2_t,  0xb79bb0b0, 0x33c1, 0x11d1, 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75);

typedef struct IAMTimeline_t IAMTimeline_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAMTimeline_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAMTimeline_t *);
    ULONG   (WINAPI *Release)(IAMTimeline_t *);
    HRESULT (WINAPI *CreateEmptyNode)(IAMTimeline_t *, IUnknown **, int);
    HRESULT (WINAPI *AddGroup)(IAMTimeline_t *, IUnknown *);
    HRESULT (WINAPI *RemGroupFromList)(IAMTimeline_t *, IUnknown *);
    HRESULT (WINAPI *GetGroup)(IAMTimeline_t *, IUnknown **, LONG);
    HRESULT (WINAPI *GetGroupCount)(IAMTimeline_t *, LONG *);
    HRESULT (WINAPI *ClearAllGroups)(IAMTimeline_t *);
    HRESULT (WINAPI *GetInsertMode)(IAMTimeline_t *, LONG *);
    HRESULT (WINAPI *SetInsertMode)(IAMTimeline_t *, LONG);
    HRESULT (WINAPI *EnableTransitions)(IAMTimeline_t *, BOOL);
    HRESULT (WINAPI *TransitionsEnabled)(IAMTimeline_t *, BOOL *);
    HRESULT (WINAPI *EnableEffects)(IAMTimeline_t *, BOOL);
    HRESULT (WINAPI *EffectsEnabled)(IAMTimeline_t *, BOOL *);
    HRESULT (WINAPI *SetInterestRange)(IAMTimeline_t *, LONGLONG, LONGLONG);
    HRESULT (WINAPI *GetDuration)(IAMTimeline_t *, LONGLONG *);
    HRESULT (WINAPI *GetDuration2)(IAMTimeline_t *, double *);
    HRESULT (WINAPI *SetDefaultFPS)(IAMTimeline_t *, double);
    HRESULT (WINAPI *GetDefaultFPS)(IAMTimeline_t *, double *);
    HRESULT (WINAPI *IsDirty)(IAMTimeline_t *, BOOL *);
    HRESULT (WINAPI *GetDirtyRange)(IAMTimeline_t *, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *GetCountOfType)(IAMTimeline_t *, LONG, LONG *, LONG *, int);
    HRESULT (WINAPI *ValidateSourceNames)(IAMTimeline_t *, LONG, IUnknown *, LONG_PTR);
    HRESULT (WINAPI *SetDefaultTransition)(IAMTimeline_t *, GUID *);
    HRESULT (WINAPI *GetDefaultTransition)(IAMTimeline_t *, GUID *);
    HRESULT (WINAPI *SetDefaultEffect)(IAMTimeline_t *, GUID *);
    HRESULT (WINAPI *GetDefaultEffect)(IAMTimeline_t *, GUID *);
} IAMTimeline_vt;
struct IAMTimeline_t { const IAMTimeline_vt *lpVtbl; };

typedef struct IFilterMapper2_t IFilterMapper2_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IFilterMapper2_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFilterMapper2_t *);
    ULONG   (WINAPI *Release)(IFilterMapper2_t *);
    HRESULT (WINAPI *CreateCategory)(IFilterMapper2_t *, REFCLSID, DWORD, LPCWSTR);
    HRESULT (WINAPI *UnregisterFilter)(IFilterMapper2_t *, const CLSID *, LPCOLESTR, REFCLSID);
    HRESULT (WINAPI *RegisterFilter)(IFilterMapper2_t *, REFCLSID, LPCWSTR, IMoniker **, const CLSID *, LPCOLESTR, const void *);
    HRESULT (WINAPI *EnumMatchingFilters)(IFilterMapper2_t *, IEnumMoniker **, DWORD, BOOL, DWORD, BOOL, DWORD, const GUID *, const void *, const CLSID *, BOOL, BOOL, DWORD, const GUID *, const void *, const CLSID *);
} IFilterMapper2_vt;
struct IFilterMapper2_t { const IFilterMapper2_vt *lpVtbl; };

static void test_dshow_classes(void)
{
    IAMTimeline_t *tl = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AMTimeline_t, NULL, CLSCTX_INPROC_SERVER, &IID_IAMTimeline_t, (void **)&tl);
    CHECK(SUCCEEDED(hr) && tl != NULL, "CLSID_AMTimeline hr=0x%lx", (unsigned long)hr);
    if (tl) {
        LONG cnt = -1;
        CHECK(SUCCEEDED(tl->lpVtbl->GetGroupCount(tl, &cnt)) && cnt == 0, "AMTimeline GetGroupCount=%ld", (long)cnt);
        GUID g = CLSID_AMTimeline_t;
        GUID g2 = {0};
        CHECK(SUCCEEDED(tl->lpVtbl->SetDefaultTransition(tl, &g)), "SetDefaultTransition");
        CHECK(SUCCEEDED(tl->lpVtbl->GetDefaultTransition(tl, &g2)) && IsEqualGUID(&g, &g2), "GetDefaultTransition");
        CHECK(SUCCEEDED(tl->lpVtbl->SetDefaultEffect(tl, &g)), "SetDefaultEffect");
        CHECK(SUCCEEDED(tl->lpVtbl->GetDefaultEffect(tl, &g2)) && IsEqualGUID(&g, &g2), "GetDefaultEffect");
        IUnknown *grp = NULL;
        CHECK(SUCCEEDED(tl->lpVtbl->CreateEmptyNode(tl, &grp, 4 /* TIMELINE_MAJOR_TYPE_GROUP */)) && grp, "CreateEmptyNode");
        if (grp) {
            CHECK(SUCCEEDED(tl->lpVtbl->AddGroup(tl, grp)), "AddGroup");
            CHECK(SUCCEEDED(tl->lpVtbl->GetGroupCount(tl, &cnt)) && cnt == 1, "GetGroupCount==1");
            CHECK(SUCCEEDED(tl->lpVtbl->RemGroupFromList(tl, grp)), "RemGroupFromList");
            IUnknown_Release(grp);
        }
        tl->lpVtbl->Release(tl);
    }

    IFilterMapper2_t *fm = NULL;
    hr = CoCreateInstance(&CLSID_FilterMapper2_t, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterMapper2_t, (void **)&fm);
    CHECK(SUCCEEDED(hr) && fm != NULL, "CLSID_FilterMapper2 hr=0x%lx", (unsigned long)hr);
    if (fm) {
        IEnumMoniker *em = NULL;
        hr = fm->lpVtbl->EnumMatchingFilters(fm, &em, 0, FALSE, 0, FALSE, 0, NULL, NULL, NULL, FALSE, FALSE, 0, NULL, NULL, NULL);
        CHECK(SUCCEEDED(hr) && em != NULL, "EnumMatchingFilters hr=0x%lx", (unsigned long)hr);
        if (em) {
            CHECK(SUCCEEDED(IEnumMoniker_Reset(em)), "DeviceEnumMoniker Reset");
            (void)IEnumMoniker_Skip(em, 1);
            CHECK(SUCCEEDED(IEnumMoniker_Reset(em)), "DeviceEnumMoniker Reset 2");
            IEnumMoniker_Release(em);
        }
        fm->lpVtbl->Release(fm);
    }
}

/* 2 & 3. shlwapi_ext.cpp & shlwapi.cpp */
typedef DWORD (WINAPI *pfn_StopWatchMode)(void);
typedef DWORD (WINAPI *pfn_StopWatchFlush)(void);
typedef DWORD (WINAPI *pfn_StopWatchA)(DWORD, LPCSTR, DWORD, DWORD, DWORD);
typedef DWORD (WINAPI *pfn_StopWatchW)(DWORD, LPCWSTR, DWORD, DWORD, DWORD);
typedef BOOL  (WINAPI *pfn_MLIsMLHInstance)(HMODULE);

typedef HRESULT (WINAPI *pfn_SHCreateStreamWrapper)(BYTE *, DWORD, DWORD, IStream **);

static void test_shlwapi_both(void)
{
    HMODULE sh = LoadLibraryW(L"shlwapi.dll");
    CHECK(sh != NULL, "LoadLibraryW(shlwapi)");
    if (sh) {
        pfn_StopWatchMode pMode = (pfn_StopWatchMode)(void *)GetProcAddress(sh, "StopWatchMode");
        pfn_StopWatchFlush pFlush = (pfn_StopWatchFlush)(void *)GetProcAddress(sh, "StopWatchFlush");
        pfn_StopWatchA pSwA = (pfn_StopWatchA)(void *)GetProcAddress(sh, "StopWatchA");
        pfn_StopWatchW pSwW = (pfn_StopWatchW)(void *)GetProcAddress(sh, "StopWatchW");
        pfn_MLIsMLHInstance pMl = (pfn_MLIsMLHInstance)(void *)GetProcAddress(sh, "MLIsMLHInstance");
        pfn_SHCreateStreamWrapper pWrap = (pfn_SHCreateStreamWrapper)(void *)GetProcAddress(sh, "SHCreateStreamWrapper");
        if (pMode) (void)pMode();
        if (pSwA) CHECK(pSwA(1, "perf4", 0, 0, 0) == 0, "StopWatchA");
        if (pSwW) CHECK(pSwW(2, L"perf4w", 0, 0, 0) == 0, "StopWatchW");
        if (pFlush) CHECK(pFlush() == 0, "StopWatchFlush");
        if (pMl) CHECK(pMl(GetModuleHandleW(NULL)) == FALSE, "MLIsMLHInstance");
        if (pWrap) {
            IStream *fs = NULL;
            HRESULT hr = pWrap(NULL, 0, 0, &fs);
            CHECK(SUCCEEDED(hr) && fs != NULL, "SHCreateStreamWrapper hr=0x%lx", (unsigned long)hr);
            if (fs) {
                const char msg[] = "H87-PRF-06-SHLWAPI";
                ULONG wr = 0, rd = 0;
                ULARGE_INTEGER np = {{0, 0}};
                LARGE_INTEGER z = {{0, 0}};
                STATSTG st;
                memset(&st, 0, sizeof(st));
                CHECK(SUCCEEDED(IStream_Write(fs, msg, sizeof(msg), &wr)) && wr == sizeof(msg), "WrapperStream Write");
                CHECK(SUCCEEDED(IStream_Seek(fs, z, STREAM_SEEK_SET, &np)) && np.QuadPart == 0, "WrapperStream Seek");
                CHECK(SUCCEEDED(IStream_Stat(fs, &st, STATFLAG_NONAME)) && st.cbSize.QuadPart == sizeof(msg), "WrapperStream Stat");
                char buf[64] = {0};
                CHECK(SUCCEEDED(IStream_Read(fs, buf, sizeof(msg), &rd)) && rd == sizeof(msg) && memcmp(buf, msg, sizeof(msg)) == 0, "WrapperStream Read");
                IStream *cl = NULL;
                CHECK(SUCCEEDED(IStream_Clone(fs, &cl)) && cl != NULL, "WrapperStream Clone");
                if (cl) IStream_Release(cl);
                IStream_Release(fs);
            }
        }
        FreeLibrary(sh);
    }

    /* shlwapi.cpp: CreateStreamOnHGlobal / GetHGlobalFromStream / SHCreateMemStream */
    IStream *hs = NULL;
    CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &hs)) && hs != NULL, "CreateStreamOnHGlobal");
    if (hs) {
        void *qi_p = NULL;
        CHECK(SUCCEEDED(IStream_QueryInterface(hs, &IID_IStream, &qi_p)) && qi_p == hs, "Stream::QI");
        if (qi_p) IStream_Release((IStream *)qi_p);
        CHECK(IStream_QueryInterface(hs, &IID_IStream, NULL) == E_INVALIDARG, "Stream::QI NULL");
        const char data[] = "HGLOBAL-STREAM-DATA";
        ULONG wr = 0, rd = 0;
        ULARGE_INTEGER np = {{0, 0}};
        LARGE_INTEGER z = {{0, 0}};
        CHECK(SUCCEEDED(IStream_Write(hs, data, sizeof(data), &wr)) && wr == sizeof(data), "HGlobal Write");
        CHECK(SUCCEEDED(IStream_Seek(hs, z, STREAM_SEEK_SET, &np)) && np.QuadPart == 0, "HGlobal Seek");
        char rbuf[64] = {0};
        CHECK(SUCCEEDED(IStream_Read(hs, rbuf, sizeof(data), &rd)) && rd == sizeof(data) && memcmp(rbuf, data, sizeof(data)) == 0, "HGlobal Read");
        STATSTG st;
        memset(&st, 0, sizeof(st));
        CHECK(SUCCEEDED(IStream_Stat(hs, &st, STATFLAG_NONAME)) && st.cbSize.QuadPart == sizeof(data), "HGlobal Stat");
        HGLOBAL hg = NULL;
        CHECK(SUCCEEDED(GetHGlobalFromStream(hs, &hg)) && hg != NULL, "GetHGlobalFromStream");
        IStream_Release(hs);
    }

    const BYTE init_b[8] = {1,2,3,4,5,6,7,8};
    IStream *ms = SHCreateMemStream(init_b, sizeof(init_b));
    CHECK(ms != NULL, "SHCreateMemStream");
    if (ms) {
        BYTE out_b[8] = {0};
        ULONG rd = 0;
        CHECK(SUCCEEDED(IStream_Read(ms, out_b, 8, &rd)) && rd == 8 && memcmp(out_b, init_b, 8) == 0, "MemStream Read");
        IStream_Release(ms);
    }
}

/* 4. loader.cpp */
static void test_loader(void)
{
    HMODULE k32 = LoadLibraryW(L"kernel32.dll");
    CHECK(k32 != NULL, "LoadLibraryW(kernel32)");
    if (k32) {
        FARPROC p = GetProcAddress(k32, "GetTickCount");
        CHECK(p != NULL, "GetProcAddress(GetTickCount)");
        HMODULE by_addr = NULL;
        CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                 (LPCWSTR)(void *)p, &by_addr) && by_addr == k32, "GetModuleHandleExW FROM_ADDRESS");
        FreeLibrary(k32);
    }
}

/* 5. file_reparse.cpp */
#ifndef IO_REPARSE_TAG_MOUNT_POINT
#define IO_REPARSE_TAG_MOUNT_POINT 0xA0000003u
#endif
typedef struct {
    DWORD ReparseTag;
    WORD  ReparseDataLength;
    WORD  Reserved;
    WORD  SubstituteNameOffset;
    WORD  SubstituteNameLength;
    WORD  PrintNameOffset;
    WORD  PrintNameLength;
    WCHAR PathBuffer[1];
} REPARSE_MP_BUF;

static void test_file_reparse(void)
{
    WCHAR tmpdir[MAX_PATH], target[MAX_PATH], linkdir[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0, "GetTempPathW reparse");
    DWORD pid = GetCurrentProcessId();
    _snwprintf(target, MAX_PATH, L"%sp4_rp_tgt_%lu", tmpdir, (unsigned long)pid);
    _snwprintf(linkdir, MAX_PATH, L"%sp4_rp_lnk_%lu", tmpdir, (unsigned long)pid);
    CreateDirectoryW(target, NULL);
    CreateDirectoryW(linkdir, NULL);

    HANDLE h = CreateFileW(linkdir, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW linkdir");
    if (h != INVALID_HANDLE_VALUE) {
        WCHAR sub[MAX_PATH + 8];
        _snwprintf(sub, MAX_PATH + 8, L"\\??\\%s", target);
        size_t sub_bytes = wcslen(sub) * sizeof(WCHAR);
        size_t prt_bytes = wcslen(target) * sizeof(WCHAR);
        BYTE raw[2048];
        memset(raw, 0, sizeof(raw));
        REPARSE_MP_BUF *rb = (REPARSE_MP_BUF *)raw;
        rb->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
        rb->SubstituteNameOffset = 0;
        rb->SubstituteNameLength = (WORD)sub_bytes;
        rb->PrintNameOffset = (WORD)(sub_bytes + sizeof(WCHAR));
        rb->PrintNameLength = (WORD)prt_bytes;
        rb->ReparseDataLength = (WORD)(8 + sub_bytes + sizeof(WCHAR) + prt_bytes + sizeof(WCHAR));
        memcpy((BYTE *)rb->PathBuffer, sub, sub_bytes);
        memcpy((BYTE *)rb->PathBuffer + rb->PrintNameOffset, target, prt_bytes);
        DWORD ret = 0;
        BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, rb, 8 + rb->ReparseDataLength, NULL, 0, &ret, NULL);
        CHECK(ok, "FSCTL_SET_REPARSE_POINT");
        if (ok) {
            BYTE outb[2048];
            DWORD got = 0;
            CHECK(DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, outb, sizeof(outb), &got, NULL) && got >= 8, "FSCTL_GET_REPARSE_POINT");
            REPARSE_GUID_DATA_BUFFER del;
            memset(&del, 0, sizeof(del));
            del.ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
            CHECK(DeviceIoControl(h, FSCTL_DELETE_REPARSE_POINT, &del, 8, NULL, 0, &got, NULL), "FSCTL_DELETE_REPARSE_POINT");
        }
        CloseHandle(h);
    }
    RemoveDirectoryW(linkdir);
    RemoveDirectoryW(target);
}

/* 6. eat_grouped_sat.cpp */
typedef BOOL (WINAPI *pfn_BeginFileMapEnum)(DWORD, const BYTE *, DWORD, HANDLE *);
typedef BOOL (WINAPI *pfn_GetNextFileMapContent)(HANDLE, DWORD, WCHAR *, DWORD *);
typedef BOOL (WINAPI *pfn_CloseFileMapEnum)(HANDLE);

static void test_eat_grouped_sat(void)
{
    HMODULE m = LoadLibraryW(L"sfc_os.dll");
    CHECK(m != NULL, "LoadLibraryW(sfc_os)");
    if (m) {
        pfn_BeginFileMapEnum pBeg = (pfn_BeginFileMapEnum)(void *)GetProcAddress(m, "BeginFileMapEnumeration");
        pfn_GetNextFileMapContent pNext = (pfn_GetNextFileMapContent)(void *)GetProcAddress(m, "GetNextFileMapContent");
        pfn_CloseFileMapEnum pCls = (pfn_CloseFileMapEnum)(void *)GetProcAddress(m, "CloseFileMapEnumeration");
        CHECK(pBeg && pNext && pCls, "sfc_os file map exports");
        if (pBeg && pNext && pCls) {
            HANDLE eh = NULL;
            CHECK(pBeg(0, NULL, 0, &eh) && eh != NULL, "BeginFileMapEnumeration");
            if (eh) {
                DWORD sz = 123;
                WCHAR buf[16];
                CHECK(!pNext(eh, 0, buf, &sz) && sz == 0, "GetNextFileMapContent");
                CHECK(pCls(eh), "CloseFileMapEnumeration");
            }
        }
        FreeLibrary(m);
    }
}

/* 7. d3dcompiler_link.cpp */
typedef struct D3D11_PARAM_DESC_t {
    LPCSTR Name;
    LPCSTR SemanticName;
    UINT   Type;
    UINT   Class;
    UINT   Rows;
    UINT   Columns;
    UINT   InterpolationMode;
    UINT   Flags;
    UINT   FirstInRegister;
    UINT   FirstInComponent;
    UINT   FirstOutRegister;
    UINT   FirstOutComponent;
} D3D11_PARAM_DESC_t;

typedef struct IFlg_t IFlg_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IFlg_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFlg_t *);
    ULONG   (WINAPI *Release)(IFlg_t *);
    HRESULT (WINAPI *CreateModuleInstance)(IFlg_t *, IUnknown **, IUnknown **);
    HRESULT (WINAPI *SetInputSignature)(IFlg_t *, const D3D11_PARAM_DESC_t *, UINT, IUnknown **);
    HRESULT (WINAPI *SetOutputSignature)(IFlg_t *, const D3D11_PARAM_DESC_t *, UINT, IUnknown **);
    HRESULT (WINAPI *CallFunction)(IFlg_t *, LPCSTR, IUnknown *, LPCSTR, IUnknown **);
    HRESULT (WINAPI *PassValue)(IFlg_t *, IUnknown *, INT, IUnknown *, INT);
    HRESULT (WINAPI *PassValueWithSwizzle)(IFlg_t *, IUnknown *, INT, LPCSTR, IUnknown *, INT, LPCSTR);
    HRESULT (WINAPI *GetLastError)(IFlg_t *, IUnknown **);
    HRESULT (WINAPI *GenerateHlsl)(IFlg_t *, UINT, IUnknown **);
} IFlg_vt;
struct IFlg_t { const IFlg_vt *lpVtbl; };

typedef HRESULT (WINAPI *pfn_D3DCreateFLG)(UINT, IFlg_t **);
typedef HRESULT (WINAPI *pfn_D3DCreateLinker)(IUnknown **);

static void test_d3dcompiler_link(void)
{
    HMODULE m = LoadLibraryW(L"d3dcompiler_47.dll");
    CHECK(m != NULL, "LoadLibraryW(d3dcompiler_47)");
    if (m) {
        pfn_D3DCreateFLG pFlg = (pfn_D3DCreateFLG)(void *)GetProcAddress(m, "D3DCreateFunctionLinkingGraph");
        pfn_D3DCreateLinker pLnk = (pfn_D3DCreateLinker)(void *)GetProcAddress(m, "D3DCreateLinker");
        CHECK(pFlg && pLnk, "d3dcompiler_47 link exports");
        if (pFlg) {
            IFlg_t *flg = NULL;
            CHECK(SUCCEEDED(pFlg(0, &flg)) && flg != NULL, "D3DCreateFunctionLinkingGraph");
            if (flg) {
                D3D11_PARAM_DESC_t pin = { "v", "POSITION", 3 /* float */, 1 /* vector */, 1, 4, 0, 1 /* IN */, 0xffffffffu, 0xffffffffu, 0xffffffffu, 0xffffffffu };
                D3D11_PARAM_DESC_t pout = { "o", "SV_POSITION", 3, 1, 1, 4, 0, 2 /* OUT */, 0xffffffffu, 0xffffffffu, 0xffffffffu, 0xffffffffu };
                IUnknown *ni = NULL, *no = NULL, *hlsl = NULL, *err = NULL;
                CHECK(SUCCEEDED(flg->lpVtbl->SetInputSignature(flg, &pin, 1, &ni)) && ni != NULL, "FLG SetInputSignature");
                CHECK(SUCCEEDED(flg->lpVtbl->SetOutputSignature(flg, &pout, 1, &no)) && no != NULL, "FLG SetOutputSignature");
                if (ni && no) {
                    CHECK(SUCCEEDED(flg->lpVtbl->PassValue(flg, ni, 0, no, 0)), "FLG PassValue");
                    CHECK(SUCCEEDED(flg->lpVtbl->GenerateHlsl(flg, 0, &hlsl)) && hlsl != NULL, "FLG GenerateHlsl");
                    if (hlsl) IUnknown_Release(hlsl);
                }
                (void)flg->lpVtbl->GetLastError(flg, &err);
                if (err) IUnknown_Release(err);
                if (ni) IUnknown_Release(ni);
                if (no) IUnknown_Release(no);
                flg->lpVtbl->Release(flg);
            }
        }
        if (pLnk) {
            IUnknown *lnk = NULL;
            CHECK(SUCCEEDED(pLnk(&lnk)) && lnk != NULL, "D3DCreateLinker");
            if (lnk) IUnknown_Release(lnk);
        }
        FreeLibrary(m);
    }
}

/* 8. security_access.cpp */
static void test_security_access(void)
{
    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &tok) && tok != NULL, "OpenProcessToken");
    if (tok) {
        BYTE buf[512];
        DWORD need = 0;
        CHECK(GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &need) && need > 0, "GetTokenInformation(TokenUser)");
        CHECK(GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof(buf), &need) && need > 0, "GetTokenInformation(TokenIntegrityLevel)");
        HANDLE dup = NULL;
        CHECK(DuplicateTokenEx(tok, TOKEN_QUERY, NULL, SecurityIdentification, TokenImpersonation, &dup) && dup != NULL, "DuplicateTokenEx");
        if (dup) CloseHandle(dup);
        HANDLE rtok = NULL;
        CHECK(CreateRestrictedToken(tok, 0, 0, NULL, 0, NULL, 0, NULL, &rtok) && rtok != NULL, "CreateRestrictedToken");
        if (rtok) CloseHandle(rtok);
        CloseHandle(tok);
    }
}

/* 9. propsheet.cpp */
static INT_PTR CALLBACK dummy_page_dlg(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)h; (void)m; (void)w; (void)l;
    return FALSE;
}
typedef HPROPSHEETPAGE (WINAPI *pfn_CreatePSP)(LPCPROPSHEETPAGEW);
typedef BOOL (WINAPI *pfn_DestroyPSP)(HPROPSHEETPAGE);

static void test_propsheet(void)
{
    HMODULE cc = LoadLibraryW(L"comctl32.dll");
    CHECK(cc != NULL, "LoadLibraryW(comctl32)");
    if (cc) {
        pfn_CreatePSP pCreate = (pfn_CreatePSP)(void *)GetProcAddress(cc, "CreatePropertySheetPageW");
        pfn_DestroyPSP pDestroy = (pfn_DestroyPSP)(void *)GetProcAddress(cc, "DestroyPropertySheetPage");
        CHECK(pCreate && pDestroy, "comctl32 propsheet exports");
        if (pCreate && pDestroy) {
            static const WORD empty_dlg[16] = { 0 };
            PROPSHEETPAGEW psp;
            memset(&psp, 0, sizeof(psp));
            psp.dwSize = sizeof(psp);
            psp.dwFlags = PSP_DLGINDIRECT | PSP_USETITLE;
            psp.pResource = (LPCDLGTEMPLATEW)empty_dlg;
            psp.pszTitle = L"Perf4Page";
            psp.pfnDlgProc = dummy_page_dlg;
            HPROPSHEETPAGE hp = pCreate(&psp);
            CHECK(hp != NULL, "CreatePropertySheetPageW");
            if (hp) CHECK(pDestroy(hp), "DestroyPropertySheetPage");
        }
        FreeLibrary(cc);
    }
}

/* 10. p2_web_script_classes.cpp */
DEFINE_GUID(CLSID_FileSystemObject_t, 0x0d43fe01, 0xf093, 0x11cf, 0x89, 0x40, 0x00, 0xa0, 0xc9, 0x05, 0x42, 0x28);
DEFINE_GUID(CLSID_VBScript_t, 0xb54f3741, 0x5b07, 0x11cf, 0xa4, 0xb0, 0x00, 0xaa, 0x00, 0x4a, 0x55, 0xe8);

static void test_p2_web_script(void)
{
    IDispatch *fso = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileSystemObject_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&fso);
    CHECK(SUCCEEDED(hr) && fso != NULL, "CLSID_FileSystemObject hr=0x%lx", (unsigned long)hr);
    if (fso) {
        LPOLESTR nm = (LPOLESTR)L"FolderExists";
        DISPID id = DISPID_UNKNOWN;
        static const GUID guid_null = {0};
        CHECK(SUCCEEDED(IDispatch_GetIDsOfNames(fso, &guid_null, &nm, 1, LOCALE_USER_DEFAULT, &id)), "FSO GetIDsOfNames");
        IDispatch_Release(fso);
    }
    IUnknown *vbs = NULL;
    hr = CoCreateInstance(&CLSID_VBScript_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&vbs);
    CHECK(SUCCEEDED(hr) && vbs != NULL, "CLSID_VBScript hr=0x%lx", (unsigned long)hr);
    if (vbs) IUnknown_Release(vbs);
}

/* 11. oleclip.cpp */
static void test_oleclip(void)
{
    CHECK(SUCCEEDED(OleSetClipboard(NULL)), "OleSetClipboard(NULL)");
    CHECK(OleIsCurrentClipboard(NULL) == S_FALSE, "OleIsCurrentClipboard(NULL)");
    IDataObject *obj = NULL;
    HRESULT hr = OleGetClipboard(&obj);
    CHECK(SUCCEEDED(hr) && obj != NULL, "OleGetClipboard hr=0x%lx", (unsigned long)hr);
    if (obj) IDataObject_Release(obj);
    CHECK(SUCCEEDED(OleFlushClipboard()), "OleFlushClipboard");
}

/* 12. oleaut32.cpp */
typedef HRESULT (WINAPI *pfn_SysAddRefString)(BSTR);
typedef void    (WINAPI *pfn_SysReleaseString)(BSTR);
typedef HRESULT (WINAPI *pfn_SafeArrayAddRef)(SAFEARRAY *, PVOID *);
typedef void    (WINAPI *pfn_SafeArrayReleaseData)(PVOID);
typedef void    (WINAPI *pfn_SafeArrayReleaseDescriptor)(SAFEARRAY *);

static void test_oleaut32(void)
{
    ICreateErrorInfo *cei = NULL;
    CHECK(SUCCEEDED(CreateErrorInfo(&cei)) && cei != NULL, "CreateErrorInfo");
    if (cei) {
        GUID g = CLSID_AMTimeline_t, gout = {0};
        CHECK(SUCCEEDED(ICreateErrorInfo_SetGUID(cei, &g)), "CEI SetGUID");
        CHECK(SUCCEEDED(ICreateErrorInfo_SetSource(cei, (LPOLESTR)L"Perf4Src")), "CEI SetSource");
        CHECK(SUCCEEDED(ICreateErrorInfo_SetDescription(cei, (LPOLESTR)L"Perf4Desc")), "CEI SetDescription");
        CHECK(SUCCEEDED(ICreateErrorInfo_SetHelpFile(cei, (LPOLESTR)L"Perf4.hlp")), "CEI SetHelpFile");
        CHECK(SUCCEEDED(ICreateErrorInfo_SetHelpContext(cei, 42)), "CEI SetHelpContext");

        IErrorInfo *ei = NULL;
        CHECK(SUCCEEDED(ICreateErrorInfo_QueryInterface(cei, &IID_IErrorInfo, (void **)&ei)) && ei != NULL, "CEI QI IErrorInfo");
        if (ei) {
            BSTR s = NULL, d = NULL, h = NULL;
            DWORD hc = 0;
            CHECK(SUCCEEDED(IErrorInfo_GetGUID(ei, &gout)) && IsEqualGUID(&g, &gout), "EI GetGUID");
            CHECK(SUCCEEDED(IErrorInfo_GetSource(ei, &s)) && s && wcscmp(s, L"Perf4Src") == 0, "EI GetSource");
            CHECK(SUCCEEDED(IErrorInfo_GetDescription(ei, &d)) && d && wcscmp(d, L"Perf4Desc") == 0, "EI GetDescription");
            CHECK(SUCCEEDED(IErrorInfo_GetHelpFile(ei, &h)) && h && wcscmp(h, L"Perf4.hlp") == 0, "EI GetHelpFile");
            CHECK(SUCCEEDED(IErrorInfo_GetHelpContext(ei, &hc)) && hc == 42, "EI GetHelpContext");
            SysFreeString(s);
            SysFreeString(d);
            SysFreeString(h);
            IErrorInfo_Release(ei);
        }
        ICreateErrorInfo_Release(cei);
    }

    HMODULE oa = LoadLibraryW(L"oleaut32.dll");
    CHECK(oa != NULL, "LoadLibraryW(oleaut32)");
    if (oa) {
        pfn_SysAddRefString pAdd = (pfn_SysAddRefString)(void *)GetProcAddress(oa, "SysAddRefString");
        pfn_SysReleaseString pRel = (pfn_SysReleaseString)(void *)GetProcAddress(oa, "SysReleaseString");
        if (pAdd && pRel) {
            BSTR b = SysAllocString(L"pinned_perf4");
            CHECK(b != NULL, "SysAllocString");
            if (b) {
                CHECK(SUCCEEDED(pAdd(b)), "SysAddRefString");
                SysFreeString(b); /* deferred via bstr_defer_free_ms */
                pRel(b);
            }
        }
        pfn_SafeArrayAddRef pSaAdd = (pfn_SafeArrayAddRef)(void *)GetProcAddress(oa, "SafeArrayAddRef");
        pfn_SafeArrayReleaseData pSaRelD = (pfn_SafeArrayReleaseData)(void *)GetProcAddress(oa, "SafeArrayReleaseData");
        pfn_SafeArrayReleaseDescriptor pSaRelDesc = (pfn_SafeArrayReleaseDescriptor)(void *)GetProcAddress(oa, "SafeArrayReleaseDescriptor");
        SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 4);
        CHECK(sa != NULL, "SafeArrayCreateVector");
        if (sa) {
            if (pSaAdd && pSaRelD && pSaRelDesc) {
                PVOID pinned = NULL;
                CHECK(SUCCEEDED(pSaAdd(sa, &pinned)) && pinned != NULL, "SafeArrayAddRef");
                SafeArrayDestroy(sa);
                pSaRelD(pinned);
                pSaRelDesc(sa);
            } else {
                SafeArrayDestroy(sa);
            }
        }
        FreeLibrary(oa);
    }
}

/* 13. mshtml_script.cpp */
DEFINE_GUID(CLSID_HTMLDocument_t, 0x25336920, 0x03f9, 0x11cf, 0x8f, 0xd0, 0x00, 0xaa, 0x00, 0x68, 0x6f, 0x13);
DEFINE_GUID(IID_IPersistStreamInit_t, 0x7fd52380, 0x4e07, 0x101b, 0xae, 0x2d, 0x08, 0x00, 0x2b, 0x2e, 0xc7, 0x13);

typedef struct IPersistStreamInit_t IPersistStreamInit_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPersistStreamInit_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPersistStreamInit_t *);
    ULONG   (WINAPI *Release)(IPersistStreamInit_t *);
    HRESULT (WINAPI *GetClassID)(IPersistStreamInit_t *, CLSID *);
    HRESULT (WINAPI *IsDirty)(IPersistStreamInit_t *);
    HRESULT (WINAPI *Load)(IPersistStreamInit_t *, IStream *);
    HRESULT (WINAPI *Save)(IPersistStreamInit_t *, IStream *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(IPersistStreamInit_t *, ULARGE_INTEGER *);
    HRESULT (WINAPI *InitNew)(IPersistStreamInit_t *);
} IPersistStreamInit_vt;
struct IPersistStreamInit_t { const IPersistStreamInit_vt *lpVtbl; };

static void test_mshtml_script(void)
{
    IPersistStreamInit_t *psi = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument_t, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStreamInit_t, (void **)&psi);
    CHECK(SUCCEEDED(hr) && psi != NULL, "CLSID_HTMLDocument hr=0x%lx", (unsigned long)hr);
    if (psi) {
        CHECK(SUCCEEDED(psi->lpVtbl->InitNew(psi)), "HTMLDocument InitNew");
        psi->lpVtbl->Release(psi);
    }
}

/* 14. mmio.cpp */
static void test_mmio(void)
{
    MMIOINFO mi;
    memset(&mi, 0, sizeof(mi));
    mi.fccIOProc = FOURCC_MEM;
    mi.cchBuffer = 256;
    HMMIO hm = mmioOpenW(NULL, &mi, MMIO_READWRITE | MMIO_CREATE);
    CHECK(hm != NULL, "mmioOpenW MEM");
    if (hm) {
        const char s[] = "MMIO-PERF4-DATA";
        CHECK(mmioWrite(hm, s, sizeof(s)) == (LONG)sizeof(s), "mmioWrite");
        CHECK(mmioSeek(hm, 0, SEEK_SET) == 0, "mmioSeek");
        char rb[32] = {0};
        CHECK(mmioRead(hm, rb, sizeof(s)) == (LONG)sizeof(s) && memcmp(rb, s, sizeof(s)) == 0, "mmioRead");
        CHECK(mmioClose(hm, 0) == 0, "mmioClose MEM");
    }

    WCHAR tmpdir[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"p4m", 0, f1);
    _snwprintf(f2, MAX_PATH, L"%s.ren", f1);
    HMMIO hf = mmioOpenW(f1, NULL, MMIO_READWRITE | MMIO_CREATE);
    CHECK(hf != NULL, "mmioOpenW file");
    if (hf) {
        CHECK(mmioWrite(hf, "ABCD", 4) == 4, "mmioWrite file");
        CHECK(mmioClose(hf, 0) == 0, "mmioClose file");
        CHECK(mmioRenameW(f1, f2, NULL, 0) == MMSYSERR_NOERROR, "mmioRenameW");
        DeleteFileW(f2);
    } else {
        DeleteFileW(f1);
    }
}

/* 15. media_mv2_dlls.cpp */
static void CALLBACK dummy_gm_cb(void *ctx) { (void)ctx; }
typedef HRESULT (WINAPI *pfn_RegGM)(void *, void *, void **);
typedef HRESULT (WINAPI *pfn_UnregGM)(void *);
typedef HRESULT (WINAPI *pfn_SetMdm)(BOOL);
typedef HANDLE  (WINAPI *pfn_DsOpenW)(LPCWSTR, LPCWSTR, DWORD, void *);
typedef BOOL    (WINAPI *pfn_DsClose)(HANDLE);

static void test_media_mv2_dlls(void)
{
    HMODULE gm = LoadLibraryW(L"gamemode.dll");
    CHECK(gm != NULL, "LoadLibraryW(gamemode)");
    if (gm) {
        pfn_RegGM pReg = (pfn_RegGM)(void *)GetProcAddress(gm, "RegisterGamingFullScreenExperienceChangeNotification");
        pfn_UnregGM pUnreg = (pfn_UnregGM)(void *)GetProcAddress(gm, "UnregisterGamingFullScreenExperienceChangeNotification");
        CHECK(pReg && pUnreg, "gamemode exports");
        if (pReg && pUnreg) {
            void *tok = NULL;
            CHECK(SUCCEEDED(pReg((void *)dummy_gm_cb, NULL, &tok)) && tok != NULL, "RegisterGamingFullScreen...");
            if (tok) CHECK(SUCCEEDED(pUnreg(tok)), "UnregisterGamingFullScreen...");
        }
        FreeLibrary(gm);
    }

    HMODULE mdm = LoadLibraryW(L"mdmregistration.dll");
    CHECK(mdm != NULL, "LoadLibraryW(mdmregistration)");
    if (mdm) {
        pfn_SetMdm pSet = (pfn_SetMdm)(void *)GetProcAddress(mdm, "SetManagedExternally");
        CHECK(pSet != NULL, "SetManagedExternally export");
        if (pSet) {
            CHECK(SUCCEEDED(pSet(TRUE)), "SetManagedExternally(TRUE)");
            CHECK(SUCCEEDED(pSet(FALSE)), "SetManagedExternally(FALSE)");
        }
        FreeLibrary(mdm);
    }

    HMODULE ds = LoadLibraryW(L"drvstore.dll");
    CHECK(ds != NULL, "LoadLibraryW(drvstore)");
    if (ds) {
        pfn_DsOpenW pOpen = (pfn_DsOpenW)(void *)GetProcAddress(ds, "DriverStoreOpenW");
        pfn_DsClose pClose = (pfn_DsClose)(void *)GetProcAddress(ds, "DriverStoreClose");
        CHECK(pOpen && pClose, "drvstore exports");
        if (pOpen && pClose) {
            HANDLE h = pOpen(NULL, NULL, 0, NULL);
            CHECK(h != NULL, "DriverStoreOpenW");
            if (h) CHECK(pClose(h), "DriverStoreClose");
        }
        FreeLibrary(ds);
    }
}

/* 16. kernelbase_nls_ext.cpp */
typedef HANDLE (WINAPI *pfn_OpenMuiStringCache)(DWORD, void *, void *, void *, void *, void *);

static void test_kernelbase_nls_ext(void)
{
    DYNAMIC_TIME_ZONE_INFORMATION dtzi;
    memset(&dtzi, 0, sizeof(dtzi));
    DWORD r = GetDynamicTimeZoneInformation(&dtzi);
    CHECK(r != TIME_ZONE_ID_INVALID, "GetDynamicTimeZoneInformation r=%lu", (unsigned long)r);

    TIME_ZONE_INFORMATION tzi;
    memset(&tzi, 0, sizeof(tzi));
    CHECK(GetTimeZoneInformationForYear(2026, &dtzi, &tzi), "GetTimeZoneInformationForYear");

    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    if (!kb) kb = LoadLibraryW(L"kernelbase.dll");
    CHECK(kb != NULL, "kernelbase module");
    if (kb) {
        pfn_OpenMuiStringCache pMui = (pfn_OpenMuiStringCache)(void *)GetProcAddress(kb, "_OpenMuiStringCache");
        if (pMui) {
            HANDLE hm = pMui(0, NULL, NULL, NULL, NULL, NULL);
            CHECK(hm != NULL, "_OpenMuiStringCache");
        }
    }
}

/* 17. frame_trace.cpp (thread exit + exception path) */
static volatile LONG g_veh_hit = 0;
static LONG CALLBACK perf4_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        InterlockedIncrement(&g_veh_hit);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI frame_worker(void *arg)
{
    (void)arg;
    Sleep(1);
    return 0;
}
static void test_frame_trace(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, perf4_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");
    if (vh) {
        RaiseException(0xE0001440u, 0, 0, NULL);
        CHECK(g_veh_hit == 1, "VEH caught custom exception");
        RemoveVectoredExceptionHandler(vh);
    }
    HANDLE th = CreateThread(NULL, 0, frame_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread frame_worker");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "join frame_worker");
        CloseHandle(th);
    }
}

/* 18. dxcore.cpp */
DEFINE_GUID(IID_IDXCoreAdapterFactory_t, 0x78ee5945, 0xc36e, 0x4b13, 0xa6, 0x69, 0x00, 0x5d, 0xd1, 0x1c, 0x0f, 0x06);
DEFINE_GUID(IID_IDXCoreAdapterList_t,    0x526c7776, 0x40e9, 0x459b, 0xb7, 0x11, 0xf3, 0x2a, 0xd7, 0x6d, 0xfc, 0x28);
DEFINE_GUID(IID_IDXCoreAdapter_t,        0xf0db4c7f, 0xfe5a, 0x42a2, 0xbd, 0x62, 0xf2, 0xa6, 0xcf, 0x6f, 0xc8, 0x3e);
DEFINE_GUID(DXCORE_ADAPTER_ATTR_D3D12_GFX_t, 0x0c9ece4d, 0x2f6e, 0x4f01, 0x8c, 0x96, 0xe8, 0x9e, 0x33, 0x1b, 0x47, 0xb1);

typedef struct IDXCoreAdapter_t IDXCoreAdapter_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDXCoreAdapter_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDXCoreAdapter_t *);
    ULONG   (WINAPI *Release)(IDXCoreAdapter_t *);
    BOOL    (WINAPI *IsValid)(IDXCoreAdapter_t *);
    BOOL    (WINAPI *IsAttributeSupported)(IDXCoreAdapter_t *, REFGUID);
    BOOL    (WINAPI *IsPropertySupported)(IDXCoreAdapter_t *, uint32_t);
    HRESULT (WINAPI *GetProperty)(IDXCoreAdapter_t *, uint32_t, size_t, void *);
    HRESULT (WINAPI *GetPropertySize)(IDXCoreAdapter_t *, uint32_t, size_t *);
    BOOL    (WINAPI *IsQueryStateSupported)(IDXCoreAdapter_t *, uint32_t);
    HRESULT (WINAPI *QueryState)(IDXCoreAdapter_t *, uint32_t, size_t, const void *, size_t, void *);
    BOOL    (WINAPI *IsSetStateSupported)(IDXCoreAdapter_t *, uint32_t);
    HRESULT (WINAPI *SetState)(IDXCoreAdapter_t *, uint32_t, size_t, const void *, size_t, const void *);
    HRESULT (WINAPI *GetFactory)(IDXCoreAdapter_t *, REFIID, void **);
} IDXCoreAdapter_vt;
struct IDXCoreAdapter_t { const IDXCoreAdapter_vt *lpVtbl; };

typedef struct IDXCoreAdapterList_t IDXCoreAdapterList_t;
typedef struct {
    HRESULT  (WINAPI *QueryInterface)(IDXCoreAdapterList_t *, REFIID, void **);
    ULONG    (WINAPI *AddRef)(IDXCoreAdapterList_t *);
    ULONG    (WINAPI *Release)(IDXCoreAdapterList_t *);
    HRESULT  (WINAPI *GetAdapter)(IDXCoreAdapterList_t *, uint32_t, REFIID, void **);
    uint32_t (WINAPI *GetAdapterCount)(IDXCoreAdapterList_t *);
    BOOL     (WINAPI *IsStale)(IDXCoreAdapterList_t *);
    HRESULT  (WINAPI *GetFactory)(IDXCoreAdapterList_t *, REFIID, void **);
    HRESULT  (WINAPI *Sort)(IDXCoreAdapterList_t *, uint32_t, const uint32_t *);
    BOOL     (WINAPI *IsAdapterPreferenceSupported)(IDXCoreAdapterList_t *, uint32_t);
} IDXCoreAdapterList_vt;
struct IDXCoreAdapterList_t { const IDXCoreAdapterList_vt *lpVtbl; };

typedef struct IDXCoreAdapterFactory_t IDXCoreAdapterFactory_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDXCoreAdapterFactory_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDXCoreAdapterFactory_t *);
    ULONG   (WINAPI *Release)(IDXCoreAdapterFactory_t *);
    HRESULT (WINAPI *CreateAdapterList)(IDXCoreAdapterFactory_t *, uint32_t, const GUID *, REFIID, void **);
    HRESULT (WINAPI *GetAdapterByLuid)(IDXCoreAdapterFactory_t *, const LUID *, REFIID, void **);
    BOOL    (WINAPI *IsNotificationTypeSupported)(IDXCoreAdapterFactory_t *, uint32_t);
    HRESULT (WINAPI *RegisterEventNotification)(IDXCoreAdapterFactory_t *, IUnknown *, uint32_t, void *, void *, uint32_t *);
    HRESULT (WINAPI *UnregisterEventNotification)(IDXCoreAdapterFactory_t *, uint32_t);
} IDXCoreAdapterFactory_vt;
struct IDXCoreAdapterFactory_t { const IDXCoreAdapterFactory_vt *lpVtbl; };

typedef HRESULT (WINAPI *pfn_DXCoreCreateAdapterFactory)(REFIID, void **);

static void test_dxcore(void)
{
    HMODULE m = LoadLibraryW(L"dxcore.dll");
    CHECK(m != NULL, "LoadLibraryW(dxcore)");
    if (m) {
        pfn_DXCoreCreateAdapterFactory pCreate = (pfn_DXCoreCreateAdapterFactory)(void *)GetProcAddress(m, "DXCoreCreateAdapterFactory");
        CHECK(pCreate != NULL, "DXCoreCreateAdapterFactory export");
        if (pCreate) {
            IDXCoreAdapterFactory_t *fac = NULL;
            CHECK(SUCCEEDED(pCreate(&IID_IDXCoreAdapterFactory_t, (void **)&fac)) && fac != NULL, "DXCoreCreateAdapterFactory");
            if (fac) {
                IDXCoreAdapterList_t *list = NULL;
                GUID attr = DXCORE_ADAPTER_ATTR_D3D12_GFX_t;
                CHECK(SUCCEEDED(fac->lpVtbl->CreateAdapterList(fac, 1, &attr, &IID_IDXCoreAdapterList_t, (void **)&list)) && list != NULL, "CreateAdapterList");
                if (list) {
                    uint32_t cnt = list->lpVtbl->GetAdapterCount(list);
                    uint32_t prefs[2] = { 0, 2 };
                    CHECK(SUCCEEDED(list->lpVtbl->Sort(list, 2, prefs)), "AdapterList Sort");
                    if (cnt > 0) {
                        IDXCoreAdapter_t *ad = NULL;
                        CHECK(SUCCEEDED(list->lpVtbl->GetAdapter(list, 0, &IID_IDXCoreAdapter_t, (void **)&ad)) && ad != NULL, "GetAdapter(0)");
                        if (ad) {
                            LUID luid = {0, 0};
                            if (SUCCEEDED(ad->lpVtbl->GetProperty(ad, 0 /* InstanceLuid */, sizeof(luid), &luid))) {
                                IDXCoreAdapter_t *ad2 = NULL;
                                CHECK(SUCCEEDED(fac->lpVtbl->GetAdapterByLuid(fac, &luid, &IID_IDXCoreAdapter_t, (void **)&ad2)) && ad2 != NULL, "GetAdapterByLuid");
                                if (ad2) ad2->lpVtbl->Release(ad2);
                            }
                            struct { uint32_t node; uint32_t seg; } req = { 0, 0 };
                            struct { uint64_t budget, usage, avail, res; } bud = {0, 0, 0, 0};
                            CHECK(SUCCEEDED(ad->lpVtbl->QueryState(ad, 1 /* AdapterMemoryBudget */, sizeof(req), &req, sizeof(bud), &bud)), "QueryState");
                            uint64_t res = 0;
                            CHECK(SUCCEEDED(ad->lpVtbl->SetState(ad, 1 /* AdapterMemoryBudget */, sizeof(req), &req, sizeof(res), &res)), "SetState");
                            ad->lpVtbl->Release(ad);
                        }
                    }
                    list->lpVtbl->Release(list);
                }
                fac->lpVtbl->Release(fac);
            }
        }
        FreeLibrary(m);
    }
}

/* Multi-threaded lock contention across loader, shlwapi, mmio, oleaut32, drvstore, security */
static DWORD WINAPI mt_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (int i = 0; i < 16; i++) {
        IStream *s = NULL;
        if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &s)) && s) {
            ULONG wr = 0;
            IStream_Write(s, &id, sizeof(id), &wr);
            HGLOBAL hg = NULL;
            (void)GetHGlobalFromStream(s, &hg);
            IStream_Release(s);
        }
        MMIOINFO mi;
        memset(&mi, 0, sizeof(mi));
        mi.fccIOProc = FOURCC_MEM;
        mi.cchBuffer = 64;
        HMMIO hm = mmioOpenW(NULL, &mi, MMIO_READWRITE | MMIO_CREATE);
        if (hm) {
            mmioWrite(hm, "MT", 2);
            mmioClose(hm, 0);
        }
        HMODULE k32 = LoadLibraryW(L"kernel32.dll");
        if (k32) FreeLibrary(k32);
        HANDLE tok = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok) {
            BYTE buf[128];
            DWORD need = 0;
            (void)GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof(buf), &need);
            CloseHandle(tok);
        }
    }
    CoUninitialize();
    return 0;
}

static void test_mt_contention(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, mt_worker, (void *)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread mt_worker %d", i);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0, "join mt_worker %d", i);
            CloseHandle(th[i]);
        }
    }
}

int main(void)
{
    CHECK(SUCCEEDED(OleInitialize(NULL)), "OleInitialize");

    run_xmm_guarded(test_dshow_classes,     "dshow_classes");
    run_xmm_guarded(test_shlwapi_both,      "shlwapi_ext+shlwapi");
    run_xmm_guarded(test_loader,            "loader");
    run_xmm_guarded(test_file_reparse,      "file_reparse");
    run_xmm_guarded(test_eat_grouped_sat,   "eat_grouped_sat");
    run_xmm_guarded(test_d3dcompiler_link,  "d3dcompiler_link");
    run_xmm_guarded(test_security_access,   "security_access");
    run_xmm_guarded(test_propsheet,         "propsheet");
    run_xmm_guarded(test_p2_web_script,     "p2_web_script_classes");
    run_xmm_guarded(test_oleclip,           "oleclip");
    run_xmm_guarded(test_oleaut32,          "oleaut32");
    run_xmm_guarded(test_mshtml_script,     "mshtml_script");
    run_xmm_guarded(test_mmio,              "mmio");
    run_xmm_guarded(test_media_mv2_dlls,    "media_mv2_dlls");
    run_xmm_guarded(test_kernelbase_nls_ext,"kernelbase_nls_ext");
    run_xmm_guarded(test_frame_trace,       "frame_trace");
    run_xmm_guarded(test_dxcore,            "dxcore");
    run_xmm_guarded(test_mt_contention,     "mt_contention");

    OleUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H87_P3_PERF4_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H87_P3_PERF4_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
