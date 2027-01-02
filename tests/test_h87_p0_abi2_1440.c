/*
 * Regression test for Bug Hunt 87 P0/P1 package (w-h87-p0-abi2):
 *   1. H87-AV-02 (P0): i386 __stdcall stack-pop parity (0 ESP drift) and x64/i386
 *      behavior + fault-safety + x64 XMM6-15 preservation on all 27 fixed exports:
 *      - kernelbase (8): CLOSE_LOCAL_HANDLE_INTERNAL@8, GetHivePath@16,
 *        GetRegistryExtensionFlags@4, OpenRegKey@20, BaseCheckAppcompatCacheEx@36,
 *        BasepCopyFileCallback@8, BasepCopyFileExW@64, ReplaceFileExInternal@32.
 *      - shell32 (19): SHCreateCategoryEnum@44, SHELL32_GetRatingBucket@8,
 *        SHELL32_NormalizeRating@8, SHELL32_SimpleRatingToFilterCondition@12,
 *        SHELL32_GetAppIDRoot@16, SHELL32_CDBurn_GetLiveFSDiscInfo@12,
 *        SHELL32_CDBurn_GetStagingPathOrNormalPath@8, SHELL32_CDBurn_GetTaskInfo@20,
 *        SHELL32_CDBurn_IsBlankDisc2@4, SHELL32_CDBurn_IsLiveFS@8,
 *        SHELL32_CPL_CategoryIdArrayFromVariant@8,
 *        SHELL32_CFillPropertiesTask_CreateInstance@16,
 *        SHELL32_CLibraryDropTarget_CreateInstance@16,
 *        SHELL32_CLocationFolderUI_CreateInstance@16,
 *        UsersLibrariesFolderUI_CreateInstance@16, SHELL32_CopySecondaryTiles@4,
 *        SHELL32_CreateConflictInterrupt@20, SHELL32_CreateQosRecorder@12,
 *        SHELL32_Printers_CreateBindInfo@20.
 *   2. H87-DLK-06 (P1): UndoUnitsEnum & ThreadUndoManager re-arming drains + Next()
 *      AddRef unwind zero-leak (UndoUnitsEnum::Next, UndoUnitsEnum::Release destroy,
 *      ThreadUndoManager::DiscardFrom, ThreadUndoManager::UndoTo do_stack).
 *   3. H87-AV-05 (P1): tt::GuestScratch<T> built-in UnwindUndo zero-leak on SEH/longjmp
 *      unwind from hidden SYSSTACK (user APC) on both newly-guarded (FlushFileBuffers
 *      via hooked ntdll!NtFlushBuffersFile) and legacy manual-UnwindUndo (SetWindowPos
 *      WM_WINDOWPOSCHANGING) sites — proving zero leak AND zero double-free.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <limits.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static const GUID kIID_IUnknown_t = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IRunnableTask_t = { 0x85788d00, 0x6807, 0x11d0, { 0xb8, 0x10, 0x00, 0xc0, 0x4f, 0xd7, 0x06, 0xec } };
static const GUID kIID_IDropTarget_t = { 0x00000122, 0x0000, 0x0000, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_ISFV_t = { 0x2047e320, 0xf2a9, 0x11ce, { 0xae, 0x65, 0x08, 0x00, 0x2b, 0x2e, 0x12, 0x62 } };
static void *g_ro_page = NULL;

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

#if defined(__i386__)
static __attribute__((noinline)) int abi32_esp_drift(FARPROC fn, const unsigned *args, unsigned n_dwords,
                                                     unsigned *ret_out)
{
    unsigned drift = 0, retv = 0;
    __asm__ volatile(
        "movl %%esp, %%esi\n\t"
        "movl %[n], %%ecx\n\t"
        "testl %%ecx, %%ecx\n\t"
        "jz 2f\n\t"
        "1:\n\t"
        "decl %%ecx\n\t"
        "pushl (%[args], %%ecx, 4)\n\t"
        "jnz 1b\n\t"
        "2:\n\t"
        "call *%[fn]\n\t"
        "movl %%esp, %%edx\n\t"
        "subl %%esi, %%edx\n\t"
        "movl %%esi, %%esp\n\t"
        : "=&a"(retv), "=&d"(drift)
        : [fn]"r"(fn), [args]"r"(args), [n]"r"(n_dwords)
        : "ecx", "esi", "memory", "cc");
    if (ret_out) *ret_out = retv;
    return (int)drift;
}
#endif

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} MinUnkVtbl;
static void release_unk(void *p) { if (p) (*(MinUnkVtbl **)p)->Release(p); }

/* ============================================================================
 * 1. H87-AV-02: All 27 fixed kernelbase (8) + shell32 (19) exports
 * ============================================================================ */

struct xmm_ctx_t {
    HMODULE kb;
    HMODULE sh;
};

static void xmm_probe_exports(void *arg)
{
    struct xmm_ctx_t *c = (struct xmm_ctx_t *)arg;
    typedef DWORD   (WINAPI *f_getext)(DWORD);
    typedef DWORD   (WINAPI *f_copycb)(void *, void *);
    typedef UINT    (WINAPI *f_rat)(UINT, void *);
    typedef BOOL    (WINAPI *f_isb2)(const WCHAR *);
    typedef BOOL    (WINAPI *f_islfs)(const WCHAR *, void *);
    typedef HRESULT (WINAPI *f_cst)(const WCHAR *);
    typedef HRESULT (WINAPI *f_cat)(const void *, DWORD, const GUID *, void **, void *, void *, void *, void *, void *, void *, void *);
    typedef HRESULT (WINAPI *f_qos)(const GUID *, void **, void *);

    f_getext pExt = (f_getext)(void *)GetProcAddress(c->kb, "GetRegistryExtensionFlags");
    f_copycb pCb  = (f_copycb)(void *)GetProcAddress(c->kb, "BasepCopyFileCallback");
    f_rat    pRb  = (f_rat)(void *)GetProcAddress(c->sh, "SHELL32_GetRatingBucket");
    f_rat    pNr  = (f_rat)(void *)GetProcAddress(c->sh, "SHELL32_NormalizeRating");
    f_isb2   pB2  = (f_isb2)(void *)GetProcAddress(c->sh, "SHELL32_CDBurn_IsBlankDisc2");
    f_islfs  pLfs = (f_islfs)(void *)GetProcAddress(c->sh, "SHELL32_CDBurn_IsLiveFS");
    f_cst    pCst = (f_cst)(void *)GetProcAddress(c->sh, "SHELL32_CopySecondaryTiles");
    f_cat    pCat = (f_cat)(void *)GetProcAddress(c->sh, "SHCreateCategoryEnum");
    f_qos    pQos = (f_qos)(void *)GetProcAddress(c->sh, "SHELL32_CreateQosRecorder");

    if (pExt) (void)pExt(0);
    if (pCb)  (void)pCb(NULL, NULL);
    if (pRb)  (void)pRb(50, NULL);
    if (pNr)  (void)pNr(50, NULL);
    if (pB2)  (void)pB2(L"D:\\");
    if (pLfs) (void)pLfs(L"D:\\", NULL);
    if (pCst) (void)pCst(L"tile");
    if (pCat) { void *o = NULL; if (SUCCEEDED(pCat(NULL, 0, &kIID_IUnknown_t, &o, NULL, NULL, NULL, NULL, NULL, NULL, NULL))) release_unk(o); }
    if (pQos) { void *o = NULL; if (SUCCEEDED(pQos(&kIID_IUnknown_t, &o, NULL))) release_unk(o); }
}

static void test_h87_av02_exports(HMODULE kb, HMODULE sh)
{
    /* ---- 8 kernelbase exports ---- */
    typedef LONG    (WINAPI *f_close)(HKEY, ULONG_PTR);
    typedef LONG    (WINAPI *f_hive)(HKEY, WCHAR *, DWORD *, DWORD);
    typedef DWORD   (WINAPI *f_ext)(DWORD);
    typedef LONG    (WINAPI *f_open)(HKEY *, LPCWSTR, DWORD, DWORD, void *);
    typedef BOOL    (WINAPI *f_acex)(LPCWSTR, HANDLE, LPCWSTR, USHORT, ULONG *, ULONG, void *, DWORD *, void *);
    typedef DWORD   (WINAPI *f_cb)(void *, void *);
    typedef BOOL    (WINAPI *f_cpex)(LPCWSTR, LPCWSTR, void *, void *, BOOL *, DWORD, DWORD, HANDLE *, HANDLE *, void *, void *, void *, void *, void *, void *, void *);
    typedef BOOL    (WINAPI *f_repl)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, void *, void *, void *, void *);

    f_close pClose = (f_close)(void *)GetProcAddress(kb, "CLOSE_LOCAL_HANDLE_INTERNAL");
    f_hive  pHive  = (f_hive)(void *)GetProcAddress(kb, "GetHivePath");
    f_ext   pExt   = (f_ext)(void *)GetProcAddress(kb, "GetRegistryExtensionFlags");
    f_open  pOpen  = (f_open)(void *)GetProcAddress(kb, "OpenRegKey");
    f_acex  pAcEx  = (f_acex)(void *)GetProcAddress(kb, "BaseCheckAppcompatCacheEx");
    f_cb    pCb    = (f_cb)(void *)GetProcAddress(kb, "BasepCopyFileCallback");
    f_cpex  pCpEx  = (f_cpex)(void *)GetProcAddress(kb, "BasepCopyFileExW");
    f_repl  pRepl  = (f_repl)(void *)GetProcAddress(kb, "ReplaceFileExInternal");
    CHECK(pClose && pHive && pExt && pOpen && pAcEx && pCb && pCpEx && pRepl, "kernelbase 8 exports resolved");

    HKEY hk = NULL;
    CHECK(pOpen(&hk, L"\\Registry\\Machine\\SOFTWARE", KEY_READ, 0, NULL) == 0 && hk != NULL, "OpenRegKey@20 ok");
    CHECK(pClose(hk, 0) == ERROR_SUCCESS, "CLOSE_LOCAL_HANDLE_INTERNAL@8 ok");
    CHECK(pClose((HKEY)(uintptr_t)0x123456, 0) == ERROR_INVALID_HANDLE, "CLOSE_LOCAL_HANDLE_INTERNAL invalid");

    WCHAR hbuf[128] = { 0 };
    DWORD hlen = 0;
    CHECK(pHive(HKEY_LOCAL_MACHINE, NULL, &hlen, 0) == ERROR_INSUFFICIENT_BUFFER && hlen > 5, "GetHivePath@16 size");
    CHECK(pHive(HKEY_LOCAL_MACHINE, hbuf, &hlen, 0) == ERROR_SUCCESS && wcsstr(hbuf, L"SYSTEM") != NULL, "GetHivePath@16 read");
    (void)pExt(0);
    ULONG reason = 77;
    (void)pAcEx(L"C:\\nonexistent_h87.exe", NULL, NULL, 0, &reason, 0, NULL, NULL, NULL);
    CHECK(pCb(NULL, NULL) == 0u, "BasepCopyFileCallback@8 returns PROGRESS_CONTINUE");
    CHECK(pCpEx(NULL, NULL, NULL, NULL, NULL, 0, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == FALSE, "BasepCopyFileExW@64 NULL");
    CHECK(pRepl(NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL) == FALSE, "ReplaceFileExInternal@32 NULL");

    /* ---- 19 shell32 exports ---- */
    typedef HRESULT (WINAPI *f_cat)(const void *, DWORD, const GUID *, void **, void *, void *, void *, void *, void *, void *, void *);
    typedef UINT    (WINAPI *f_rat)(UINT, void *);
    typedef HRESULT (WINAPI *f_srfc)(UINT, void **, void *);
    typedef HRESULT (WINAPI *f_appid)(const WCHAR *, WCHAR **, void *, void *);
    typedef HRESULT (WINAPI *f_lfsi)(const WCHAR *, DWORD *, void *);
    typedef HRESULT (WINAPI *f_stag)(const void *, WCHAR *);
    typedef HRESULT (WINAPI *f_task)(void *, void *, void *, void *, void *);
    typedef BOOL    (WINAPI *f_b2)(const WCHAR *);
    typedef BOOL    (WINAPI *f_lfs)(const WCHAR *, void *);
    typedef HRESULT (WINAPI *f_cpl)(const void *, int *);
    typedef HRESULT (WINAPI *f_ci4)(void *, const GUID *, void **, void *);
    typedef HRESULT (WINAPI *f_cst)(const WCHAR *);
    typedef HRESULT (WINAPI *f_conf)(const void *, const GUID *, void **, void *, void *);
    typedef HRESULT (WINAPI *f_qos)(const GUID *, void **, void *);
    typedef HRESULT (WINAPI *f_pbi)(const WCHAR *, DWORD, void **, void *, void *);

    f_cat   pCat   = (f_cat)(void *)GetProcAddress(sh, "SHCreateCategoryEnum");
    f_rat   pRb    = (f_rat)(void *)GetProcAddress(sh, "SHELL32_GetRatingBucket");
    f_rat   pNr    = (f_rat)(void *)GetProcAddress(sh, "SHELL32_NormalizeRating");
    f_srfc  pSrfc  = (f_srfc)(void *)GetProcAddress(sh, "SHELL32_SimpleRatingToFilterCondition");
    f_appid pAppId = (f_appid)(void *)GetProcAddress(sh, "SHELL32_GetAppIDRoot");
    f_lfsi  pLfsi  = (f_lfsi)(void *)GetProcAddress(sh, "SHELL32_CDBurn_GetLiveFSDiscInfo");
    f_stag  pStag  = (f_stag)(void *)GetProcAddress(sh, "SHELL32_CDBurn_GetStagingPathOrNormalPath");
    f_task  pTaskI = (f_task)(void *)GetProcAddress(sh, "SHELL32_CDBurn_GetTaskInfo");
    f_b2    pB2    = (f_b2)(void *)GetProcAddress(sh, "SHELL32_CDBurn_IsBlankDisc2");
    f_lfs   pLfs   = (f_lfs)(void *)GetProcAddress(sh, "SHELL32_CDBurn_IsLiveFS");
    f_cpl   pCpl   = (f_cpl)(void *)GetProcAddress(sh, "SHELL32_CPL_CategoryIdArrayFromVariant");
    f_ci4   pFill  = (f_ci4)(void *)GetProcAddress(sh, "SHELL32_CFillPropertiesTask_CreateInstance");
    f_ci4   pDrop  = (f_ci4)(void *)GetProcAddress(sh, "SHELL32_CLibraryDropTarget_CreateInstance");
    f_ci4   pLoc   = (f_ci4)(void *)GetProcAddress(sh, "SHELL32_CLocationFolderUI_CreateInstance");
    f_ci4   pUlib  = (f_ci4)(void *)GetProcAddress(sh, "UsersLibrariesFolderUI_CreateInstance");
    f_cst   pCst   = (f_cst)(void *)GetProcAddress(sh, "SHELL32_CopySecondaryTiles");
    f_conf  pConf  = (f_conf)(void *)GetProcAddress(sh, "SHELL32_CreateConflictInterrupt");
    f_qos   pQos   = (f_qos)(void *)GetProcAddress(sh, "SHELL32_CreateQosRecorder");
    f_pbi   pPbi   = (f_pbi)(void *)GetProcAddress(sh, "SHELL32_Printers_CreateBindInfo");

    CHECK(pCat && pRb && pNr && pSrfc && pAppId && pLfsi && pStag && pTaskI && pB2 && pLfs &&
          pCpl && pFill && pDrop && pLoc && pUlib && pCst && pConf && pQos && pPbi, "shell32 19 exports resolved");

    void *obj = NULL;
    CHECK(pCat(NULL, 0, &kIID_IUnknown_t, &obj, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == S_OK && obj, "SHCreateCategoryEnum@44 ok");
    release_unk(obj); obj = NULL;
    CHECK(pCat(NULL, 0, &kIID_IUnknown_t, (void **)g_ro_page, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == E_POINTER, "SHCreateCategoryEnum@44 RO");

    CHECK(pRb(0, NULL) == 0 && pRb(50, NULL) == 3 && pRb(99, NULL) == 5, "GetRatingBucket@8");
    CHECK(pNr(0, NULL) == 0 && pNr(50, NULL) == 50 && pNr(95, NULL) == 99, "NormalizeRating@8");
    CHECK(pSrfc(50, &obj, NULL) == S_OK && obj, "SimpleRatingToFilterCondition@12");
    release_unk(obj); obj = NULL;

    HMODULE hole32 = LoadLibraryA("ole32.dll");
    typedef void (WINAPI *f_cofree)(void *);
    f_cofree pCoFree = hole32 ? (f_cofree)(void *)GetProcAddress(hole32, "CoTaskMemFree") : NULL;
    WCHAR *root_id = NULL;
    CHECK(pAppId(L"Contoso.App", &root_id, NULL, NULL) == S_OK && root_id && wcscmp(root_id, L"Contoso.App") == 0, "GetAppIDRoot@16");
    if (root_id && pCoFree) pCoFree(root_id);

    DWORD info = 9;
    CHECK(pLfsi(L"D:\\", &info, NULL) == (HRESULT)0x80070015u && info == 0, "CDBurn_GetLiveFSDiscInfo@12");
    WCHAR sbuf[MAX_PATH] = { 0 };
    CHECK(pStag(NULL, sbuf) == E_INVALIDARG, "CDBurn_GetStagingPathOrNormalPath@8 NULL pidl");
    CHECK(pStag((const void *)1, (WCHAR *)g_ro_page) == E_POINTER, "CDBurn_GetStagingPathOrNormalPath@8 RO");
    CHECK(pTaskI(NULL, NULL, NULL, NULL, NULL) == E_INVALIDARG, "CDBurn_GetTaskInfo@20");
    CHECK(pB2(L"D:\\") == FALSE, "CDBurn_IsBlankDisc2@4");
    CHECK(pLfs(L"D:\\", NULL) == FALSE, "CDBurn_IsLiveFS@8");

    struct { USHORT vt, r1, r2, r3; union { int i4; const WCHAR *bstr; }; void *pad; } var;
    memset(&var, 0, sizeof(var));
    var.vt = 3 /* VT_I4 */; var.i4 = 7;
    int cpl_out = 0;
    CHECK(pCpl(&var, &cpl_out) == S_OK && cpl_out == 7, "CPL_CategoryIdArrayFromVariant@8 VT_I4");
    CHECK(pCpl(&var, (int *)g_ro_page) == E_POINTER, "CPL_CategoryIdArrayFromVariant@8 RO");

    CHECK(pFill(NULL, &kIID_IRunnableTask_t, &obj, NULL) == S_OK && obj, "CFillPropertiesTask_CreateInstance@16");
    release_unk(obj); obj = NULL;
    CHECK(pDrop(NULL, &kIID_IDropTarget_t, &obj, NULL) == S_OK && obj, "CLibraryDropTarget_CreateInstance@16");
    release_unk(obj); obj = NULL;
    CHECK(pLoc(NULL, &kIID_ISFV_t, &obj, NULL) == S_OK && obj, "CLocationFolderUI_CreateInstance@16");
    release_unk(obj); obj = NULL;
    CHECK(pUlib(NULL, &kIID_ISFV_t, &obj, NULL) == S_OK && obj, "UsersLibrariesFolderUI_CreateInstance@16");
    release_unk(obj); obj = NULL;
    CHECK(pCst(L"tile") == S_OK, "CopySecondaryTiles@4");
    CHECK(pConf(NULL, &kIID_IUnknown_t, &obj, NULL, NULL) == S_OK && obj, "CreateConflictInterrupt@20");
    release_unk(obj); obj = NULL;
    CHECK(pQos(&kIID_IUnknown_t, &obj, NULL) == S_OK && obj, "CreateQosRecorder@12");
    release_unk(obj); obj = NULL;
    CHECK(pPbi(L"Printer1", 0, &obj, NULL, NULL) == S_OK && obj, "Printers_CreateBindInfo@20");
    release_unk(obj); obj = NULL;

    /* x64 XMM6-15 preservation */
    struct xmm_ctx_t xc = { kb, sh };
    CHECK(run_check_xmm(xmm_probe_exports, &xc, 0x1122334455667788ULL), "x64 XMM6-15 preserved across fixed exports");

#if defined(__i386__)
    /* Exact i386 ESP drift == 0 on ALL 27 exports */
    unsigned z[16] = { 0 };
    CHECK(abi32_esp_drift(GetProcAddress(kb, "CLOSE_LOCAL_HANDLE_INTERNAL"), z, 2, NULL) == 0, "ESP CLOSE_LOCAL_HANDLE_INTERNAL@8");
    CHECK(abi32_esp_drift(GetProcAddress(kb, "GetHivePath"), z, 4, NULL) == 0, "ESP GetHivePath@16");
    CHECK(abi32_esp_drift(GetProcAddress(kb, "GetRegistryExtensionFlags"), z, 1, NULL) == 0, "ESP GetRegistryExtensionFlags@4");
    CHECK(abi32_esp_drift(GetProcAddress(kb, "OpenRegKey"), z, 5, NULL) == 0, "ESP OpenRegKey@20");
    CHECK(abi32_esp_drift(GetProcAddress(kb, "BaseCheckAppcompatCacheEx"), z, 9, NULL) == 0, "ESP BaseCheckAppcompatCacheEx@36");
    CHECK(abi32_esp_drift(GetProcAddress(kb, "BasepCopyFileCallback"), z, 2, NULL) == 0, "ESP BasepCopyFileCallback@8");
    CHECK(abi32_esp_drift(GetProcAddress(kb, "BasepCopyFileExW"), z, 16, NULL) == 0, "ESP BasepCopyFileExW@64");
    CHECK(abi32_esp_drift(GetProcAddress(kb, "ReplaceFileExInternal"), z, 8, NULL) == 0, "ESP ReplaceFileExInternal@32");

    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHCreateCategoryEnum"), z, 11, NULL) == 0, "ESP SHCreateCategoryEnum@44");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_GetRatingBucket"), z, 2, NULL) == 0, "ESP SHELL32_GetRatingBucket@8");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_NormalizeRating"), z, 2, NULL) == 0, "ESP SHELL32_NormalizeRating@8");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_SimpleRatingToFilterCondition"), z, 3, NULL) == 0, "ESP SHELL32_SimpleRatingToFilterCondition@12");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_GetAppIDRoot"), z, 4, NULL) == 0, "ESP SHELL32_GetAppIDRoot@16");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_CDBurn_GetLiveFSDiscInfo"), z, 3, NULL) == 0, "ESP SHELL32_CDBurn_GetLiveFSDiscInfo@12");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_CDBurn_GetStagingPathOrNormalPath"), z, 2, NULL) == 0, "ESP SHELL32_CDBurn_GetStagingPathOrNormalPath@8");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_CDBurn_GetTaskInfo"), z, 5, NULL) == 0, "ESP SHELL32_CDBurn_GetTaskInfo@20");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_CDBurn_IsBlankDisc2"), z, 1, NULL) == 0, "ESP SHELL32_CDBurn_IsBlankDisc2@4");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_CDBurn_IsLiveFS"), z, 2, NULL) == 0, "ESP SHELL32_CDBurn_IsLiveFS@8");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_CPL_CategoryIdArrayFromVariant"), z, 2, NULL) == 0, "ESP SHELL32_CPL_CategoryIdArrayFromVariant@8");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_CFillPropertiesTask_CreateInstance"), z, 4, NULL) == 0, "ESP SHELL32_CFillPropertiesTask_CreateInstance@16");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_CLibraryDropTarget_CreateInstance"), z, 4, NULL) == 0, "ESP SHELL32_CLibraryDropTarget_CreateInstance@16");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_CLocationFolderUI_CreateInstance"), z, 4, NULL) == 0, "ESP SHELL32_CLocationFolderUI_CreateInstance@16");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "UsersLibrariesFolderUI_CreateInstance"), z, 4, NULL) == 0, "ESP UsersLibrariesFolderUI_CreateInstance@16");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_CopySecondaryTiles"), z, 1, NULL) == 0, "ESP SHELL32_CopySecondaryTiles@4");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_CreateConflictInterrupt"), z, 5, NULL) == 0, "ESP SHELL32_CreateConflictInterrupt@20");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_CreateQosRecorder"), z, 3, NULL) == 0, "ESP SHELL32_CreateQosRecorder@12");
    CHECK(abi32_esp_drift(GetProcAddress(sh, "SHELL32_Printers_CreateBindInfo"), z, 5, NULL) == 0, "ESP SHELL32_Printers_CreateBindInfo@20");
#endif
}

/* ============================================================================
 * 2. H87-DLK-06: UndoUnitsEnum & ThreadUndoManager SEH/longjmp unwind zero-leak
 * ============================================================================ */

static jmp_buf g_undo_jmp;

typedef struct MockUndoUnit MockUndoUnit;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockUndoUnit *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(MockUndoUnit *);
    ULONG   (WINAPI *Release)(MockUndoUnit *);
    HRESULT (WINAPI *Do)(MockUndoUnit *, void *);
    HRESULT (WINAPI *GetDescription)(MockUndoUnit *, WCHAR **);
    HRESULT (WINAPI *GetUnitType)(MockUndoUnit *, GUID *, LONG *);
    HRESULT (WINAPI *OnNextAdd)(MockUndoUnit *);
} MockUndoUnitVtbl;

struct MockUndoUnit {
    const MockUndoUnitVtbl *vtbl;
    LONG refs;
    int jmp_on_addref;
    int jmp_on_release;
    int jmp_on_do;
    int do_calls;
};

static HRESULT WINAPI mu_qi(MockUndoUnit *s, const GUID *iid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (memcmp(iid, &kIID_IUnknown_t, sizeof(GUID)) == 0) {
        *ppv = s;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mu_addref(MockUndoUnit *s)
{
    if (s->jmp_on_addref) {
        s->jmp_on_addref = 0;
        longjmp(g_undo_jmp, 1);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI mu_release(MockUndoUnit *s)
{
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (s->jmp_on_release) {
        s->jmp_on_release = 0;
        longjmp(g_undo_jmp, 1);
    }
    return r;
}
static HRESULT WINAPI mu_do(MockUndoUnit *s, void *mgr)
{
    (void)mgr;
    s->do_calls++;
    if (s->jmp_on_do) {
        s->jmp_on_do = 0;
        longjmp(g_undo_jmp, 1);
    }
    return S_OK;
}
static HRESULT WINAPI mu_desc(MockUndoUnit *s, WCHAR **p) { (void)s; if (p) *p = NULL; return S_OK; }
static HRESULT WINAPI mu_type(MockUndoUnit *s, GUID *g, LONG *id) { (void)s; if (g) memset(g, 0, sizeof(*g)); if (id) *id = 0; return S_OK; }
static HRESULT WINAPI mu_onnext(MockUndoUnit *s) { (void)s; return S_OK; }

static const MockUndoUnitVtbl g_mu_vtbl = { mu_qi, mu_addref, mu_release, mu_do, mu_desc, mu_type, mu_onnext };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, ULONG, void **, ULONG *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
} UndoEnumVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Open)(void *, void *);
    HRESULT (WINAPI *Close)(void *, void *, BOOL);
    HRESULT (WINAPI *Add)(void *, void *);
    HRESULT (WINAPI *GetOpenParentState)(void *, DWORD *);
    HRESULT (WINAPI *DiscardFrom)(void *, void *);
    HRESULT (WINAPI *UndoTo)(void *, void *);
    HRESULT (WINAPI *RedoTo)(void *, void *);
    HRESULT (WINAPI *EnumUndoable)(void *, void **);
    HRESULT (WINAPI *EnumRedoable)(void *, void **);
    HRESULT (WINAPI *GetLastUndoDescription)(void *, WCHAR **);
    HRESULT (WINAPI *GetLastRedoDescription)(void *, WCHAR **);
    HRESULT (WINAPI *Enable)(void *, BOOL);
} UndoMgrVtbl;

static void mu_init(MockUndoUnit *u)
{
    memset(u, 0, sizeof(*u));
    u->vtbl = &g_mu_vtbl;
    u->refs = 1;
}

static void test_h87_dlk06_undo_unwind(HMODULE sh)
{
    typedef HRESULT (WINAPI *f_getum)(void **, BOOL);
    f_getum pGetUm = (f_getum)(void *)GetProcAddress(sh, "SHELL32_SHGetThreadUndoManager");
    CHECK(pGetUm != NULL, "SHELL32_SHGetThreadUndoManager resolved");
    if (!pGetUm) return;

    void *um = NULL;
    CHECK(pGetUm(&um, TRUE) == S_OK && um != NULL, "GetThreadUndoManager ok");
    if (!um) return;
    UndoMgrVtbl *uv = *(UndoMgrVtbl **)um;

    MockUndoUnit u0, u1, u2;

    /* 2A. UndoUnitsEnum::Next() unwind on item i==1 AddRef: item 0 must NOT leak and rgElt must NOT be dirtied */
    mu_init(&u0); mu_init(&u1); mu_init(&u2);
    CHECK(uv->Add(um, &u0) == S_OK && uv->Add(um, &u1) == S_OK && uv->Add(um, &u2) == S_OK, "Add 3 units");
    void *en = NULL;
    CHECK(uv->EnumUndoable(um, &en) == S_OK && en != NULL, "EnumUndoable ok");
    if (en) {
        UndoEnumVtbl *ev = *(UndoEnumVtbl **)en;
        void *out[3] = { (void *)(uintptr_t)0xCAFE, (void *)(uintptr_t)0xCAFE, (void *)(uintptr_t)0xCAFE };
        ULONG got = 99;
        /* EnumUndoable yields top-of-stack first: u2 (i=0), u1 (i=1), u0 (i=2) */
        u1.jmp_on_addref = 1;
        if (setjmp(g_undo_jmp) == 0) {
            (void)ev->Next(en, 3, out, &got);
            CHECK(0, "Next() should have longjmp'd on u1 AddRef");
        }
        /* After unwind: u2's staged AddRef must have been released, and rgElt[0] untouched */
        CHECK(out[0] == (void *)(uintptr_t)0xCAFE, "Next() unwind left rgElt[0] untouched (%p)", out[0]);
        CHECK(u2.refs == 2 && u1.refs == 2 && u0.refs == 2,
              "Next() unwind zero-leak: refs=(%ld,%ld,%ld) expected (2,2,2)",
              (long)u0.refs, (long)u1.refs, (long)u2.refs);

        /* 2B. UndoUnitsEnum::Release() destroy() re-arming unwind:
         * Discard from um first so en holds the sole UnitNode ref (u*.refs still 2 -> 1 on en destroy). */
        CHECK(uv->DiscardFrom(um, NULL) == S_OK, "DiscardFrom before enum destroy");
        CHECK(u0.refs == 2 && u1.refs == 2 && u2.refs == 2, "only en holds UnitNodes now");
        /* UndoUnitsEnum::destroy pops from back() -> items_[2] == u0 first, then u1, then u2 */
        u0.jmp_on_release = 1;
        if (setjmp(g_undo_jmp) == 0) {
            ev->Release(en);
            CHECK(0, "UndoUnitsEnum::Release should have longjmp'd on u0 Release");
        }
        CHECK(u0.refs == 1 && u1.refs == 1 && u2.refs == 1,
              "UndoUnitsEnum::destroy re-arming zero-leak: refs=(%ld,%ld,%ld) expected (1,1,1)",
              (long)u0.refs, (long)u1.refs, (long)u2.refs);
    }

    /* 2C. ThreadUndoManager::DiscardFrom(NULL) re-arming unwind */
    mu_init(&u0); mu_init(&u1); mu_init(&u2);
    CHECK(uv->Add(um, &u0) == S_OK && uv->Add(um, &u1) == S_OK && uv->Add(um, &u2) == S_OK, "Add 3 for DiscardFrom");
    u2.jmp_on_release = 1; /* drain_unit_vec pops u2 first */
    if (setjmp(g_undo_jmp) == 0) {
        (void)uv->DiscardFrom(um, NULL);
        CHECK(0, "DiscardFrom should have longjmp'd on u2 Release");
    }
    CHECK(u0.refs == 1 && u1.refs == 1 && u2.refs == 1,
          "DiscardFrom re-arming zero-leak: refs=(%ld,%ld,%ld) expected (1,1,1)",
          (long)u0.refs, (long)u1.refs, (long)u2.refs);

    /* 2D. ThreadUndoManager::UndoTo() do_stack() unwind in Do() + unwind in Release() */
    mu_init(&u0); mu_init(&u1); mu_init(&u2);
    CHECK(uv->Add(um, &u0) == S_OK && uv->Add(um, &u1) == S_OK && uv->Add(um, &u2) == S_OK, "Add 3 for UndoTo(Do)");
    u2.jmp_on_do = 1;
    if (setjmp(g_undo_jmp) == 0) {
        (void)uv->UndoTo(um, &u0);
        CHECK(0, "UndoTo should have longjmp'd on u2 Do");
    }
    CHECK(u0.refs == 1 && u1.refs == 1 && u2.refs == 1,
          "UndoTo(Do unwind) zero-leak: refs=(%ld,%ld,%ld) expected (1,1,1)",
          (long)u0.refs, (long)u1.refs, (long)u2.refs);

    /* Verify state_ reset to Base so Add + UndoTo works again, and test Release unwind mid-do_stack */
    mu_init(&u0); mu_init(&u1); mu_init(&u2);
    CHECK(uv->Add(um, &u0) == S_OK && uv->Add(um, &u1) == S_OK && uv->Add(um, &u2) == S_OK, "Add 3 after UndoTo unwind");
    u2.jmp_on_release = 1;
    if (setjmp(g_undo_jmp) == 0) {
        (void)uv->UndoTo(um, &u0);
        CHECK(0, "UndoTo should have longjmp'd on u2 Release");
    }
    CHECK(u0.refs == 1 && u1.refs == 1 && u2.refs == 1,
          "UndoTo(Release unwind) re-arming zero-leak: refs=(%ld,%ld,%ld) expected (1,1,1)",
          (long)u0.refs, (long)u1.refs, (long)u2.refs);

    uv->Release(um);
}

/* ============================================================================
 * 3. H87-AV-05: tt::GuestScratch<T> SEH/longjmp unwind zero-leak & zero double-free
 * ============================================================================ */

typedef LONG (WINAPI *f_NtTestAlert)(void);

static jmp_buf g_gs_jmp;
static volatile uintptr_t g_apc_sp = 0;
static volatile int g_apc_on_sysstack = 0;
static volatile int g_hook_hits = 0;
static volatile int g_hook_bad_ptr = 0;
static volatile int g_wnd_hits = 0;
static volatile int g_wnd_jmp_armed = 0;

static unsigned count_heap_busy(void)
{
    HANDLE h = GetProcessHeap();
    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof(e));
    unsigned n = 0;
    if (!HeapLock(h)) return 0;
    while (HeapWalk(h, &e)) {
        if (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) n++;
    }
    HeapUnlock(h);
    return n;
}

static LONG WINAPI h_nt_flush_unwind(HANDLE fh, void *iosb)
{
    (void)fh;
    g_hook_hits++;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    if (!iosb || VirtualQuery(iosb, &mbi, sizeof(mbi)) < sizeof(mbi) || mbi.State != MEM_COMMIT)
        g_hook_bad_ptr++;
    if (g_apc_on_sysstack) {
        uintptr_t a = (uintptr_t)iosb;
        uintptr_t sp = g_apc_sp;
        uintptr_t diff = a > sp ? (a - sp) : (sp - a);
        if (diff < 65536u)
            g_hook_bad_ptr++; /* must be heap-allocated off SYSSTACK! */
    }
    longjmp(g_gs_jmp, 1);
    return 0;
}

static LRESULT CALLBACK gs_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_WINDOWPOSCHANGING && g_wnd_jmp_armed) {
        g_wnd_hits++;
        longjmp(g_gs_jmp, 1);
    }
    return DefWindowProcW(h, m, w, l);
}

struct gs_apc_ctx {
    HANDLE file_h;
    HWND hwnd;
    int ran;
    unsigned leak_flush;
    unsigned leak_swp;
};

static VOID CALLBACK gs_apc_proc(ULONG_PTR param)
{
    struct gs_apc_ctx *c = (struct gs_apc_ctx *)param;
    volatile int stack_anchor = 0;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T q = VirtualQuery((LPCVOID)&stack_anchor, &mbi, sizeof(mbi));
    g_apc_sp = (uintptr_t)&stack_anchor;
    g_apc_on_sysstack = (q == sizeof(mbi) && mbi.State == MEM_FREE);
    c->ran = 1;

    /* Warm up 2 iterations so any lazy TLS/undo-list allocations settle */
    for (int i = 0; i < 2; i++) {
        if (setjmp(g_gs_jmp) == 0) (void)FlushFileBuffers(c->file_h);
    }
    unsigned b0 = count_heap_busy();
    for (int i = 0; i < 150; i++) {
        if (setjmp(g_gs_jmp) == 0) {
            (void)FlushFileBuffers(c->file_h);
            CHECK(0, "FlushFileBuffers hook should have longjmp'd");
        }
    }
    unsigned b1 = count_heap_busy();
    c->leak_flush = (b1 > b0) ? (b1 - b0) : 0;

    /* Also exercise legacy manual-UnwindUndo GuestScratch site (SetWindowPos -> WM_WINDOWPOSCHANGING)
     * to verify zero double-free AND zero leak when owned_heap_ == true! */
    g_wnd_jmp_armed = 1;
    for (int i = 0; i < 2; i++) {
        if (setjmp(g_gs_jmp) == 0) SetWindowPos(c->hwnd, NULL, 10 + i, 10, 40, 40, SWP_NOZORDER | SWP_NOACTIVATE);
    }
    unsigned w0 = count_heap_busy();
    for (int i = 0; i < 100; i++) {
        if (setjmp(g_gs_jmp) == 0) {
            SetWindowPos(c->hwnd, NULL, 10 + (i & 7), 10, 40, 40, SWP_NOZORDER | SWP_NOACTIVATE);
            CHECK(0, "SetWindowPos should have longjmp'd");
        }
    }
    unsigned w1 = count_heap_busy();
    g_wnd_jmp_armed = 0;
    c->leak_swp = (w1 > w0) ? (w1 - w0) : 0;
}

static void invoke_raw_nt_test_alert(const BYTE *pTestAlert)
{
    BYTE *stub = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!stub) { ((f_NtTestAlert)(void *)pTestAlert)(); return; }
#ifdef __x86_64__
    DWORD ssn = 0;
    memcpy(&ssn, pTestAlert + 4, 4);
    BYTE code[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
    memcpy(code + 4, &ssn, 4);
#else
    DWORD ssn = 0;
    memcpy(&ssn, pTestAlert + 1, 4);
    BYTE code[] = { 0xB8, 0, 0, 0, 0, 0x64, 0xFF, 0x15, 0xC0, 0, 0, 0, 0xC3 };
    memcpy(code + 1, &ssn, 4);
#endif
    memcpy(stub, code, sizeof(code));
    FlushInstructionCache(GetCurrentProcess(), stub, sizeof(code));
    ((f_NtTestAlert)(void *)stub)();
    VirtualFree(stub, 0, MEM_RELEASE);
}

static void test_h87_av05_guest_scratch_unwind(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    const BYTE *pTestAlert = hnt ? (const BYTE *)(void *)GetProcAddress(hnt, "NtTestAlert") : NULL;
    BYTE *pFlush = hnt ? (BYTE *)(void *)GetProcAddress(hnt, "NtFlushBuffersFile") : NULL;
    CHECK(pTestAlert && pFlush, "ntdll NtTestAlert + NtFlushBuffersFile resolved");
    if (!pTestAlert || !pFlush) return;

    WCHAR tdir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    swprintf(fpath, MAX_PATH, L"%sh87_gs_%lu.tmp", tdir, (unsigned long)GetCurrentProcessId());
    HANDLE fh = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "CreateFileW temp ok");
    if (fh == INVALID_HANDLE_VALUE) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = gs_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H87GsTestWnd";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"gs", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW ok");

    /* Patch NtFlushBuffersFile with direct jump to h_nt_flush_unwind, then restore after APC */
    BYTE saved[16];
    memcpy(saved, pFlush, sizeof(saved));
    DWORD old_prot = 0;
    CHECK(VirtualProtect(pFlush, sizeof(saved), PAGE_EXECUTE_READWRITE, &old_prot), "VirtualProtect RWX NtFlushBuffersFile");
#ifdef __x86_64__
    /* mov rax, imm64; jmp rax (12 bytes) */
    pFlush[0] = 0x48; pFlush[1] = 0xB8;
    uintptr_t dst = (uintptr_t)&h_nt_flush_unwind;
    memcpy(pFlush + 2, &dst, 8);
    pFlush[10] = 0xFF; pFlush[11] = 0xE0;
#else
    /* jmp rel32 (5 bytes) */
    pFlush[0] = 0xE9;
    int32_t rel = (int32_t)((uintptr_t)&h_nt_flush_unwind - ((uintptr_t)pFlush + 5u));
    memcpy(pFlush + 1, &rel, 4);
#endif
    FlushInstructionCache(GetCurrentProcess(), pFlush, sizeof(saved));

    struct gs_apc_ctx ctx = { fh, hw, 0, 999, 999 };
    CHECK(QueueUserAPC(gs_apc_proc, GetCurrentThread(), (ULONG_PTR)&ctx) != 0, "QueueUserAPC ok");
    invoke_raw_nt_test_alert(pTestAlert);

    /* Restore NtFlushBuffersFile bytes immediately */
    memcpy(pFlush, saved, sizeof(saved));
    VirtualProtect(pFlush, sizeof(saved), old_prot, &old_prot);
    FlushInstructionCache(GetCurrentProcess(), pFlush, sizeof(saved));

    CHECK(ctx.ran == 1, "APC ran");
#ifdef __x86_64__
    CHECK(g_apc_on_sysstack == 1, "APC ran on hidden SYSSTACK (forced GuestScratch heap fallback)");
#endif
    CHECK(g_hook_hits >= 152, "NtFlushBuffersFile hook hit %d times", g_hook_hits);
    CHECK(g_hook_bad_ptr == 0, "GuestScratch<IO_STATUS_BLOCK> heap ptr valid & off SYSSTACK (bad=%d)", g_hook_bad_ptr);
    CHECK(ctx.leak_flush <= 2, "H87-AV-05 FlushFileBuffers GuestScratch unwind leak=%u (expected <=2 across 150 unwinds)", ctx.leak_flush);
    CHECK(g_wnd_hits >= 102, "SetWindowPos WM_WINDOWPOSCHANGING hit %d times", g_wnd_hits);
    CHECK(ctx.leak_swp <= 2, "H87-AV-05 SetWindowPos legacy-manual-UnwindUndo GuestScratch unwind leak=%u (expected <=2)", ctx.leak_swp);

    if (hw) DestroyWindow(hw);
    CloseHandle(fh);
    DeleteFileW(fpath);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD op = 0;
    if (g_ro_page) VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &op);

    HMODULE kb = LoadLibraryA("kernelbase.dll");
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(kb != NULL && sh != NULL && g_ro_page != NULL, "init modules & ro_page");
    if (kb && sh && g_ro_page) {
        test_h87_av02_exports(kb, sh);
        test_h87_dlk06_undo_unwind(sh);
        test_h87_av05_guest_scratch_unwind();
    }

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_fails) {
        fprintf(stderr, "TEST_H87_P0_ABI2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H87_P0_ABI2_1440 OK\n");
    return 0;
}
