/*
 * test_h11_w1j_ncrypt_adv_1440.c — Regression test for Hunt-11 Wave 1J:
 *   - H11S-4:  NCrypt DPAPI-NG pfnAlloc writable probe + AppCall/UnwindUndo; EFS Raw AppCall/UnwindUndo (no FD leak on SEH unwind)
 *   - H11S-6:  TreeResetNamedSecurityInfoA / TreeSetNamedSecurityInfoA ANSI FN_PROGRESS thunk
 *   - H11S-7:  AppCall on 5 advapi32/kernelbase callbacks + OpenThreadWaitChainSession/GetThreadWaitChain scb probe
 *   - H11S-9:  Off-lock guest writes in BCryptRegisterConfigChangeNotify, NCryptUnprotectSecret, WmiGetTraceHeader, WmiGetNextEvent
 *   - H11S-10: BCryptRegisterConfigChangeNotify handle-slot ABA & off-lock signaling
 *   - H11S-13: EINTR-resilient open/fsync in NCrypt persisted keys, EFS Raw, EncryptionDisable
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <aclapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define TEST_EXC_DNG 0xE0001440u
#define TEST_EXC_EFS 0xE0001441u

static jmp_buf g_jmp;
static volatile LONG g_jmp_armed;
static volatile DWORD g_jmp_code;
static volatile LONG g_av_caught;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (InterlockedCompareExchange(&g_jmp_armed, 0, 1) == 1) {
        if (code == g_jmp_code || (g_jmp_code == STATUS_ACCESS_VIOLATION && code == STATUS_ACCESS_VIOLATION)) {
            if (code == STATUS_ACCESS_VIOLATION) InterlockedIncrement(&g_av_caught);
            longjmp(g_jmp, 1);
        }
        InterlockedExchange(&g_jmp_armed, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- H11S-4: NCrypt DPAPI-NG ---- */

typedef struct {
    DWORD cbSize;
    void *(WINAPI *pfnAlloc)(SIZE_T cbSize);
    void  (WINAPI *pfnFree)(void *pv);
} MY_NCRYPT_ALLOC_PARA;

typedef LONG (WINAPI *PFN_MY_STREAM_OUT)(void *ctx, const BYTE *data, SIZE_T cb, BOOL is_final);
typedef struct {
    PFN_MY_STREAM_OUT pfnStreamOutput;
    void *pvCallbackCtxt;
} MY_NCRYPT_STREAM_INFO;

static void *g_ro_page;
static int g_alloc_mode; /* 0=malloc, 1=RO page, 2=unmapped, 3=throw */

static void *WINAPI custom_dng_alloc(SIZE_T cb)
{
    if (g_alloc_mode == 1) return g_ro_page;
    if (g_alloc_mode == 2) return (void *)(uintptr_t)0x10000;
    if (g_alloc_mode == 3) {
        RaiseException(TEST_EXC_DNG, 0, 0, NULL);
        return NULL;
    }
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb ? cb : 1);
}

static void WINAPI custom_dng_free(void *pv)
{
    if (pv && pv != g_ro_page) HeapFree(GetProcessHeap(), 0, pv);
}

typedef struct {
    BYTE buf[512];
    SIZE_T len;
    int calls;
    int do_throw;
} StreamCap;

static LONG WINAPI stream_out_cb(void *ctx, const BYTE *data, SIZE_T cb, BOOL is_final)
{
    StreamCap *cap = (StreamCap *)ctx;
    (void)is_final;
    cap->calls++;
    /* Exercise nested syscall inside callback */
    (void)GetCurrentThreadId();
    if (cap->do_throw) {
        RaiseException(TEST_EXC_DNG, 0, 0, NULL);
    }
    if (data && cb && cb <= sizeof(cap->buf)) {
        memcpy(cap->buf, data, cb);
        cap->len = cb;
    }
    return 0;
}

static void test_h11s4_dpapi_ng(HMODULE nc)
{
    LONG (WINAPI *pCreateDesc)(const WCHAR *, DWORD, void **) =
        (void *)GetProcAddress(nc, "NCryptCreateProtectionDescriptor");
    LONG (WINAPI *pCloseDesc)(void *) =
        (void *)GetProcAddress(nc, "NCryptCloseProtectionDescriptor");
    LONG (WINAPI *pGetDescInfo)(void *, const MY_NCRYPT_ALLOC_PARA *, DWORD, void **) =
        (void *)GetProcAddress(nc, "NCryptGetProtectionDescriptorInfo");
    LONG (WINAPI *pProtect)(void *, DWORD, const BYTE *, ULONG, const MY_NCRYPT_ALLOC_PARA *, void *, BYTE **, ULONG *) =
        (void *)GetProcAddress(nc, "NCryptProtectSecret");
    LONG (WINAPI *pUnprotect)(void **, DWORD, const BYTE *, ULONG, const MY_NCRYPT_ALLOC_PARA *, void *, BYTE **, ULONG *) =
        (void *)GetProcAddress(nc, "NCryptUnprotectSecret");
    LONG (WINAPI *pStreamOpenProt)(void *, DWORD, void *, MY_NCRYPT_STREAM_INFO *, void **) =
        (void *)GetProcAddress(nc, "NCryptStreamOpenToProtect");
    LONG (WINAPI *pStreamOpenUnprot)(MY_NCRYPT_STREAM_INFO *, DWORD, void *, void **) =
        (void *)GetProcAddress(nc, "NCryptStreamOpenToUnprotect");
    LONG (WINAPI *pStreamUpdate)(void *, const BYTE *, SIZE_T, BOOL) =
        (void *)GetProcAddress(nc, "NCryptStreamUpdate");
    LONG (WINAPI *pStreamClose)(void *) =
        (void *)GetProcAddress(nc, "NCryptStreamClose");

    CHECK(pCreateDesc && pCloseDesc && pGetDescInfo && pProtect && pUnprotect &&
          pStreamOpenProt && pStreamOpenUnprot && pStreamUpdate && pStreamClose,
          "ncrypt DPAPI-NG exports resolved");
    if (!pCreateDesc || !pProtect || !pUnprotect || !pStreamOpenProt) return;

    void *desc = NULL;
    CHECK(pCreateDesc(L"LOCAL=user", 0, &desc) == 0 && desc != NULL, "NCryptCreateProtectionDescriptor");

    /* Normal round-trip with custom pfnAlloc */
    MY_NCRYPT_ALLOC_PARA mp = { sizeof(mp), custom_dng_alloc, custom_dng_free };
    const BYTE secret[] = "H11S-4-DPAPI-NG-SECRET-PAYLOAD";
    BYTE *blob = NULL;
    ULONG blob_len = 0;
    g_alloc_mode = 0;
    CHECK(pProtect(desc, 0, secret, (ULONG)sizeof(secret), &mp, NULL, &blob, &blob_len) == 0 && blob && blob_len > 0,
          "NCryptProtectSecret custom alloc");

    BYTE *plain = NULL;
    ULONG plain_len = 0;
    void *desc2 = NULL;
    CHECK(pUnprotect(&desc2, 0, blob, blob_len, &mp, NULL, &plain, &plain_len) == 0 &&
          plain && plain_len == sizeof(secret) && memcmp(plain, secret, sizeof(secret)) == 0 && desc2,
          "NCryptUnprotectSecret custom alloc");
    if (plain) custom_dng_free(plain);
    if (desc2) pCloseDesc(desc2);

    /* Unwritable pfnAlloc return (PAGE_READONLY and unmapped) must NOT crash */
    for (int mode = 1; mode <= 2; mode++) {
        g_alloc_mode = mode;
        void *info_ptr = (void *)0x1;
        LONG st1 = pGetDescInfo(desc, &mp, 1, &info_ptr);
        CHECK(st1 != 0 && info_ptr == NULL, "NCryptGetProtectionDescriptorInfo unwritable mode=%d st=0x%lx", mode, (unsigned long)st1);

        BYTE *b2 = (BYTE *)0x1;
        ULONG b2_len = 99;
        LONG st2 = pProtect(desc, 0, secret, (ULONG)sizeof(secret), &mp, NULL, &b2, &b2_len);
        CHECK(st2 != 0 && b2 == NULL && b2_len == 0, "NCryptProtectSecret unwritable mode=%d st=0x%lx", mode, (unsigned long)st2);

        BYTE *p2 = (BYTE *)0x1;
        ULONG p2_len = 99;
        LONG st3 = pUnprotect(NULL, 0, blob, blob_len, &mp, NULL, &p2, &p2_len);
        CHECK(st3 != 0 && p2 == NULL && p2_len == 0, "NCryptUnprotectSecret unwritable mode=%d st=0x%lx", mode, (unsigned long)st3);
    }

    /* SEH unwind out of pfnAlloc in GetDescInfo / Protect / Unprotect */
    g_alloc_mode = 3;
    int caught = 0;
    for (int i = 0; i < 8; i++) {
        void *info_ptr = NULL;
        g_jmp_code = TEST_EXC_DNG;
        if (setjmp(g_jmp) == 0) {
            InterlockedExchange(&g_jmp_armed, 1);
            (void)pGetDescInfo(desc, &mp, 1, &info_ptr);
            InterlockedExchange(&g_jmp_armed, 0);
        } else {
            caught++;
        }

        BYTE *b2 = NULL; ULONG b2_len = 0;
        if (setjmp(g_jmp) == 0) {
            InterlockedExchange(&g_jmp_armed, 1);
            (void)pProtect(desc, 0, secret, (ULONG)sizeof(secret), &mp, NULL, &b2, &b2_len);
            InterlockedExchange(&g_jmp_armed, 0);
        } else {
            caught++;
        }

        BYTE *p2 = NULL; ULONG p2_len = 0;
        if (setjmp(g_jmp) == 0) {
            InterlockedExchange(&g_jmp_armed, 1);
            (void)pUnprotect(NULL, 0, blob, blob_len, &mp, NULL, &p2, &p2_len);
            InterlockedExchange(&g_jmp_armed, 0);
        } else {
            caught++;
        }
    }
    CHECK(caught == 24, "DPAPI-NG pfnAlloc unwind caught=%d (expected 24)", caught);

    /* Normal stream protect + unprotect */
    StreamCap cap_enc = { {0}, 0, 0, 0 };
    MY_NCRYPT_STREAM_INFO si = { stream_out_cb, &cap_enc };
    void *sh = NULL;
    CHECK(pStreamOpenProt(desc, 0, NULL, &si, &sh) == 0 && sh, "NCryptStreamOpenToProtect");
    CHECK(pStreamUpdate(sh, secret, sizeof(secret), TRUE) == 0 && cap_enc.calls == 1 && cap_enc.len > 0,
          "NCryptStreamUpdate protect");
    CHECK(pStreamClose(sh) == 0, "NCryptStreamClose protect");

    StreamCap cap_dec = { {0}, 0, 0, 0 };
    MY_NCRYPT_STREAM_INFO si2 = { stream_out_cb, &cap_dec };
    void *sh2 = NULL;
    CHECK(pStreamOpenUnprot(&si2, 0, NULL, &sh2) == 0 && sh2, "NCryptStreamOpenToUnprotect");
    CHECK(pStreamUpdate(sh2, cap_enc.buf, cap_enc.len, TRUE) == 0 && cap_dec.calls == 1 &&
          cap_dec.len == sizeof(secret) && memcmp(cap_dec.buf, secret, sizeof(secret)) == 0,
          "NCryptStreamUpdate unprotect");
    CHECK(pStreamClose(sh2) == 0, "NCryptStreamClose unprotect");

    /* SEH unwind out of NCryptStreamUpdate callback */
    int scaught = 0;
    for (int i = 0; i < 12; i++) {
        StreamCap cap_t = { {0}, 0, 0, 1 };
        MY_NCRYPT_STREAM_INFO sit = { stream_out_cb, &cap_t };
        void *sht = NULL;
        CHECK(pStreamOpenProt(desc, 0, NULL, &sit, &sht) == 0 && sht, "NCryptStreamOpenToProtect throw %d", i);
        g_jmp_code = TEST_EXC_DNG;
        if (setjmp(g_jmp) == 0) {
            InterlockedExchange(&g_jmp_armed, 1);
            (void)pStreamUpdate(sht, secret, sizeof(secret), TRUE);
            InterlockedExchange(&g_jmp_armed, 0);
        } else {
            scaught++;
        }
        CHECK(pStreamClose(sht) == 0, "NCryptStreamClose after unwind %d", i);
    }
    CHECK(scaught == 12, "NCryptStreamUpdate unwind caught=%d (expected 12)", scaught);

    if (blob) custom_dng_free(blob);
    pCloseDesc(desc);
}

/* ---- H11S-4: EFS Raw AppCall + UnwindUndo FD leak ---- */

static int count_open_fds(void)
{
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\fd\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int n = 0;
    do {
        if (fd.cFileName[0] >= '0' && fd.cFileName[0] <= '9') n++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}

typedef struct {
    BYTE data[128];
    ULONG len;
    int sent;
    int do_throw;
} EfsCtx;

static DWORD WINAPI efs_import_cb(PBYTE pbData, PVOID pvCtx, PULONG pulLen)
{
    EfsCtx *c = (EfsCtx *)pvCtx;
    (void)GetCurrentThreadId();
    if (c->do_throw) RaiseException(TEST_EXC_EFS, 0, 0, NULL);
    if (c->sent) { *pulLen = 0; return ERROR_SUCCESS; }
    ULONG n = c->len;
    if (n > *pulLen) n = *pulLen;
    memcpy(pbData, c->data, n);
    *pulLen = n;
    c->sent = 1;
    return ERROR_SUCCESS;
}

static DWORD WINAPI efs_export_cb(PBYTE pbData, PVOID pvCtx, ULONG ulLen)
{
    EfsCtx *c = (EfsCtx *)pvCtx;
    (void)GetCurrentThreadId();
    if (c->do_throw) RaiseException(TEST_EXC_EFS, 0, 0, NULL);
    if (ulLen > 0 && c->len + ulLen <= sizeof(c->data)) {
        memcpy(c->data + c->len, pbData, ulLen);
        c->len += ulLen;
    }
    return ERROR_SUCCESS;
}

static void test_h11s4_efs_raw(HMODULE adv, const WCHAR *tmp_dir)
{
    DWORD (WINAPI *pOpen)(LPCWSTR, ULONG, PVOID *) = (void *)GetProcAddress(adv, "OpenEncryptedFileRawW");
    DWORD (WINAPI *pRead)(PFE_EXPORT_FUNC, PVOID, PVOID) = (void *)GetProcAddress(adv, "ReadEncryptedFileRaw");
    DWORD (WINAPI *pWrite)(PFE_IMPORT_FUNC, PVOID, PVOID) = (void *)GetProcAddress(adv, "WriteEncryptedFileRaw");
    void  (WINAPI *pClose)(PVOID) = (void *)GetProcAddress(adv, "CloseEncryptedFileRaw");
    CHECK(pOpen && pRead && pWrite && pClose, "EFS raw exports");
    if (!pOpen || !pRead || !pWrite || !pClose) return;

    WCHAR fpath[MAX_PATH];
    swprintf(fpath, MAX_PATH, L"%ls\\h11s4_efs.dat", tmp_dir);

    /* Normal write + read round-trip */
    void *ctx = NULL;
    CHECK(pOpen(fpath, CREATE_FOR_IMPORT, &ctx) == ERROR_SUCCESS && ctx, "OpenEncryptedFileRawW import");
    EfsCtx wc = { "EFS-RAW-PAYLOAD-1440", 20, 0, 0 };
    CHECK(pWrite(efs_import_cb, &wc, ctx) == ERROR_SUCCESS, "WriteEncryptedFileRaw");
    pClose(ctx);

    ctx = NULL;
    CHECK(pOpen(fpath, 0, &ctx) == ERROR_SUCCESS && ctx, "OpenEncryptedFileRawW export");
    EfsCtx rc = { {0}, 0, 0, 0 };
    CHECK(pRead(efs_export_cb, &rc, ctx) == ERROR_SUCCESS && rc.len == 20 &&
          memcmp(rc.data, "EFS-RAW-PAYLOAD-1440", 20) == 0, "ReadEncryptedFileRaw roundtrip");
    pClose(ctx);

    /* Unwind FD leak test: 20 Read + 20 Write throwing SEH */
    int fd_before = count_open_fds();
    CHECK(fd_before > 0, "count_open_fds before=%d", fd_before);
    int caught = 0;

    ctx = NULL;
    CHECK(pOpen(fpath, 0, &ctx) == ERROR_SUCCESS && ctx, "OpenEncryptedFileRawW export unwind");
    for (int i = 0; i < 20; i++) {
        EfsCtx ec = { {0}, 0, 0, 1 };
        g_jmp_code = TEST_EXC_EFS;
        if (setjmp(g_jmp) == 0) {
            InterlockedExchange(&g_jmp_armed, 1);
            (void)pRead(efs_export_cb, &ec, ctx);
            InterlockedExchange(&g_jmp_armed, 0);
        } else {
            caught++;
        }
    }
    pClose(ctx);

    ctx = NULL;
    CHECK(pOpen(fpath, CREATE_FOR_IMPORT, &ctx) == ERROR_SUCCESS && ctx, "OpenEncryptedFileRawW import unwind");
    for (int i = 0; i < 20; i++) {
        EfsCtx ec = { {0}, 0, 0, 1 };
        g_jmp_code = TEST_EXC_EFS;
        if (setjmp(g_jmp) == 0) {
            InterlockedExchange(&g_jmp_armed, 1);
            (void)pWrite(efs_import_cb, &ec, ctx);
            InterlockedExchange(&g_jmp_armed, 0);
        } else {
            caught++;
        }
    }
    pClose(ctx);

    int fd_after = count_open_fds();
    CHECK(caught == 40, "EFS Raw unwind caught=%d (expected 40)", caught);
    CHECK(fd_after - fd_before <= 2, "EFS Raw FD leak: before=%d after=%d delta=%d",
          fd_before, fd_after, fd_after - fd_before);

    DeleteFileW(fpath);
}

/* ---- H11S-6: TreeResetNamedSecurityInfoA / TreeSetNamedSecurityInfoA ANSI progress ---- */

typedef struct {
    int calls;
    int saw_dir;
    int saw_child;
    int bad_len;
    int cancel_first;
    const char *dir_needle;
    const char *child_needle;
} AnsiTreeCap;

static int stristr_check(const char *hay, const char *needle)
{
    if (!hay || !needle) return 0;
    size_t nlen = strlen(needle);
    size_t hlen = strlen(hay);
    if (nlen == 0 || hlen < nlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (_strnicmp(hay + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

static VOID WINAPI ansi_tree_progress(LPSTR pObjectName, DWORD Status,
                                      PPROG_INVOKE_SETTING pInvokeSetting, PVOID Args, BOOL SecuritySet)
{
    AnsiTreeCap *cap = (AnsiTreeCap *)Args;
    (void)Status; (void)SecuritySet;
    cap->calls++;
    (void)GetCurrentThreadId();
    if (!pObjectName || strlen(pObjectName) <= 3) {
        cap->bad_len++;
    } else {
        if (cap->dir_needle && stristr_check(pObjectName, cap->dir_needle)) cap->saw_dir++;
        if (cap->child_needle && stristr_check(pObjectName, cap->child_needle)) cap->saw_child++;
    }
    if (cap->cancel_first && pInvokeSetting) *pInvokeSetting = ProgressCancelOperation;
}

static void test_h11s6_tree_ansi(HMODULE adv, const char *tmp_dir_a)
{
    typedef DWORD (WINAPI *pfn_TreeSetA)(LPSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID, PSID, PACL, PACL, DWORD, void *, PROG_INVOKE_SETTING, PVOID);
    typedef DWORD (WINAPI *pfn_TreeResetA)(LPSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID, PSID, PACL, PACL, BOOL, void *, PROG_INVOKE_SETTING, PVOID);
    pfn_TreeSetA pSetA = (void *)GetProcAddress(adv, "TreeSetNamedSecurityInfoA");
    pfn_TreeResetA pResetA = (void *)GetProcAddress(adv, "TreeResetNamedSecurityInfoA");
    CHECK(pSetA && pResetA, "Tree*NamedSecurityInfoA exports");
    if (!pSetA || !pResetA) return;

    char dir[MAX_PATH], child[MAX_PATH];
    snprintf(dir, sizeof(dir), "%s\\h11s6_tree_dir", tmp_dir_a);
    snprintf(child, sizeof(child), "%s\\h11s6_child.txt", dir);
    CreateDirectoryA(dir, NULL);
    HANDLE hf = CreateFileA(child, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    BYTE acl_buf[64];
    ACL *acl = (ACL *)acl_buf;
    InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION);

    AnsiTreeCap cap1 = { 0, 0, 0, 0, 0, "h11s6_tree_dir", "h11s6_child.txt" };
    DWORD e1 = pSetA(dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL,
                     TREE_SEC_INFO_SET, (void *)ansi_tree_progress, ProgressInvokeEveryObject, &cap1);
    CHECK(e1 == ERROR_SUCCESS && cap1.calls >= 2 && cap1.bad_len == 0 && cap1.saw_dir >= 2 && cap1.saw_child >= 1,
          "TreeSetNamedSecurityInfoA ANSI progress e=%lu calls=%d bad_len=%d dir=%d child=%d",
          (unsigned long)e1, cap1.calls, cap1.bad_len, cap1.saw_dir, cap1.saw_child);

    AnsiTreeCap cap2 = { 0, 0, 0, 0, 0, "h11s6_tree_dir", "h11s6_child.txt" };
    DWORD e2 = pResetA(dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL,
                       FALSE, (void *)ansi_tree_progress, ProgressInvokeEveryObject, &cap2);
    CHECK(e2 == ERROR_SUCCESS && cap2.calls >= 2 && cap2.bad_len == 0 && cap2.saw_dir >= 2 && cap2.saw_child >= 1,
          "TreeResetNamedSecurityInfoA ANSI progress e=%lu calls=%d bad_len=%d dir=%d child=%d",
          (unsigned long)e2, cap2.calls, cap2.bad_len, cap2.saw_dir, cap2.saw_child);

    AnsiTreeCap cap3 = { 0, 0, 0, 0, 1, "h11s6_tree_dir", "h11s6_child.txt" };
    (void)pSetA(dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL,
                TREE_SEC_INFO_SET, (void *)ansi_tree_progress, ProgressInvokeEveryObject, &cap3);
    CHECK(cap3.calls == 1 && cap3.bad_len == 0, "TreeSetNamedSecurityInfoA cancel calls=%d bad=%d",
          cap3.calls, cap3.bad_len);

    /* Registry long path (>512 chars) exercising heap-allocated thunk buffer */
    char reg_path[640];
    snprintf(reg_path, sizeof(reg_path), "CURRENT_USER\\Software\\TitaniaH11S6");
    HKEY hroot = NULL;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaH11S6", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hroot, NULL) == ERROR_SUCCESS) {
        char sub[560];
        memset(sub, 'A', 200); sub[200] = '\\';
        memset(sub + 201, 'B', 200); sub[401] = '\\';
        memset(sub + 402, 'C', 140); sub[542] = '\0';
        HKEY hleaf = NULL;
        if (RegCreateKeyExA(hroot, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hleaf, NULL) == ERROR_SUCCESS) {
            RegCloseKey(hleaf);
            AnsiTreeCap capL = { 0, 0, 0, 0, 0, "TitaniaH11S6", "CCCCCCCC" };
            DWORD eL = pSetA(reg_path, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL,
                             TREE_SEC_INFO_SET, (void *)ansi_tree_progress, ProgressInvokeEveryObject, &capL);
            CHECK(eL == ERROR_SUCCESS && capL.bad_len == 0 && capL.saw_child >= 1,
                  "TreeSetNamedSecurityInfoA long path (>512) e=%lu bad=%d child=%d",
                  (unsigned long)eL, capL.bad_len, capL.saw_child);
        }
        RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaH11S6");
        RegCloseKey(hroot);
    }

    DeleteFileA(child);
    RemoveDirectoryA(dir);
}

/* ---- H11S-7: AppCall on 5 callbacks + WCT scb probe ---- */

typedef struct {
    HANDLE target_thread;
    HANDLE ev_in_cb;
    HANDLE ev_done;
    int suspend_ok;
} SuspHelper;

static DWORD WINAPI suspend_helper_proc(void *p)
{
    SuspHelper *sh = (SuspHelper *)p;
    if (WaitForSingleObject(sh->ev_in_cb, 3000) == WAIT_OBJECT_0) {
        DWORD sc = SuspendThread(sh->target_thread);
        if (sc != (DWORD)-1) {
            ResumeThread(sh->target_thread);
            sh->suspend_ok = 1;
        }
    }
    SetEvent(sh->ev_done);
    return 0;
}

static SuspHelper *g_susp_active;
static void exercise_cb_suspend(void)
{
    MEMORY_BASIC_INFORMATION mbi;
    (void)VirtualQuery(&g_susp_active, &mbi, sizeof(mbi));
    if (g_susp_active) {
        SetEvent(g_susp_active->ev_in_cb);
        WaitForSingleObject(g_susp_active->ev_done, 3000);
    }
}

static volatile int g_wct_hits;
static void WINAPI wct_async_cb(void *session, ULONG_PTR ctx, DWORD status,
                                DWORD *node_count, void *nodes, BOOL *is_cycle)
{
    (void)session; (void)nodes;
    if (ctx == 0x1440u && status == ERROR_SUCCESS && node_count && *node_count >= 1 && is_cycle && !*is_cycle)
        g_wct_hits++;
    exercise_cb_suspend();
}

static volatile int g_treew_hits;
static VOID WINAPI treew_cb(LPWSTR name, DWORD status, PPROG_INVOKE_SETTING pis, PVOID args, BOOL set)
{
    (void)name; (void)status; (void)pis; (void)args; (void)set;
    if (g_treew_hits == 0) exercise_cb_suspend();
    g_treew_hits++;
}

static volatile int g_state_hits;
static void WINAPI state_cb(void *ctx)
{
    if (ctx == (void *)(uintptr_t)0x57A7Eu) g_state_hits++;
    exercise_cb_suspend();
}

static volatile int g_bem_hits;
static void WINAPI bem_free_cb(void *iface)
{
    if (iface == (void *)(uintptr_t)0xBEEFu) g_bem_hits++;
    exercise_cb_suspend();
}

static volatile int g_geo_hits;
static volatile int g_geo_saw_us;
static BOOL WINAPI geo_enum_cb(WCHAR *name, LPARAM data)
{
    if (data == (LPARAM)0x6E0u) {
        if (g_geo_hits == 0) exercise_cb_suspend();
        g_geo_hits++;
        if (name && name[0] == L'U' && name[1] == L'S' && name[2] == 0) {
            g_geo_saw_us = 1;
            return FALSE;
        }
    }
    return TRUE;
}

static int run_with_suspend(void (*fn)(void *), void *arg)
{
    SuspHelper sh = { 0 };
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                    &sh.target_thread, THREAD_SUSPEND_RESUME, FALSE, 0);
    sh.ev_in_cb = CreateEventW(NULL, TRUE, FALSE, NULL);
    sh.ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ht = CreateThread(NULL, 0, suspend_helper_proc, &sh, 0, NULL);
    g_susp_active = &sh;
    fn(arg);
    g_susp_active = NULL;
    SetEvent(sh.ev_in_cb);
    WaitForSingleObject(ht, 3000);
    CloseHandle(ht);
    CloseHandle(sh.ev_in_cb);
    CloseHandle(sh.ev_done);
    CloseHandle(sh.target_thread);
    return sh.suspend_ok;
}

typedef struct {
    HMODULE adv;
    HMODULE kb;
    const WCHAR *tmp_dir;
} CbTestArgs;

static void run_wct_cb(void *p)
{
    CbTestArgs *a = (CbTestArgs *)p;
    void *(WINAPI *pOpen)(DWORD, void *) = (void *)GetProcAddress(a->adv, "OpenThreadWaitChainSession");
    void  (WINAPI *pClose)(void *) = (void *)GetProcAddress(a->adv, "CloseThreadWaitChainSession");
    BOOL  (WINAPI *pGet)(void *, ULONG_PTR, DWORD, DWORD, DWORD *, void *, BOOL *) =
        (void *)GetProcAddress(a->adv, "GetThreadWaitChain");
    void *s = pOpen(1 /* WCT_ASYNC_OPEN_FLAG */, (void *)wct_async_cb);
    CHECK(s != NULL, "OpenThreadWaitChainSession valid async");
    if (!s) return;
    BYTE nodes[512];
    DWORD cnt = 1;
    BOOL cyc = TRUE;
    SetLastError(0);
    BOOL ok = pGet(s, 0x1440u, 0, GetCurrentThreadId(), &cnt, nodes, &cyc);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "GetThreadWaitChain async ok=%d le=%lu", ok, (unsigned long)GetLastError());
    pClose(s);
}

static void run_treew_cb(void *p)
{
    CbTestArgs *a = (CbTestArgs *)p;
    typedef DWORD (WINAPI *pfn_TreeSetW)(LPWSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID, PSID, PACL, PACL, DWORD, void *, PROG_INVOKE_SETTING, PVOID);
    pfn_TreeSetW pSetW = (void *)GetProcAddress(a->adv, "TreeSetNamedSecurityInfoW");
    WCHAR path[MAX_PATH];
    swprintf(path, MAX_PATH, L"%ls\\h11s7_treew", a->tmp_dir);
    CreateDirectoryW(path, NULL);
    BYTE acl_buf[64];
    ACL *acl = (ACL *)acl_buf;
    InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION);
    DWORD e = pSetW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL,
                    TREE_SEC_INFO_SET, (void *)treew_cb, ProgressInvokeEveryObject, NULL);
    CHECK(e == ERROR_SUCCESS, "TreeSetNamedSecurityInfoW e=%lu", (unsigned long)e);
    RemoveDirectoryW(path);
}

static void run_state_cb(void *p)
{
    CbTestArgs *a = (CbTestArgs *)p;
    HANDLE (WINAPI *pOpenSt)(DWORD, LPCWSTR) = (void *)GetProcAddress(a->kb, "OpenStateExplicit");
    BOOL   (WINAPI *pCloseSt)(HANDLE) = (void *)GetProcAddress(a->kb, "CloseState");
    HANDLE (WINAPI *pCreateNotif)(HANDLE, LPCWSTR) = (void *)GetProcAddress(a->kb, "CreateStateChangeNotification");
    BOOL   (WINAPI *pCloseNotif)(HANDLE) = (void *)GetProcAddress(a->kb, "CloseStateChangeNotification");
    BOOL   (WINAPI *pSub)(HANDLE, void *, void *, HANDLE *) = (void *)GetProcAddress(a->kb, "SubscribeStateChangeNotification");
    BOOL   (WINAPI *pUnsub)(HANDLE) = (void *)GetProcAddress(a->kb, "UnsubscribeStateChangeNotification");
    BOOL   (WINAPI *pPub)(HANDLE) = (void *)GetProcAddress(a->kb, "PublishStateChangeNotification");
    if (!pOpenSt || !pCreateNotif || !pSub || !pPub) { CHECK(0, "state exports missing"); return; }
    HANDLE st = pOpenSt(0, L"TitaniaH11S7Pkg");
    HANDLE nh = st ? pCreateNotif(st, L"h11s7_ev") : NULL;
    HANDLE sh = NULL;
    CHECK(st && nh && pSub(nh, (void *)state_cb, (void *)(uintptr_t)0x57A7Eu, &sh) && sh, "SubscribeStateChangeNotification");
    if (nh && sh) {
        CHECK(pPub(nh), "PublishStateChangeNotification");
        pUnsub(sh);
    }
    if (nh) pCloseNotif(nh);
    if (st) pCloseSt(st);
}

static void run_bem_cb(void *p)
{
    CbTestArgs *a = (CbTestArgs *)p;
    HRESULT (WINAPI *pCreateRef)(const GUID *, void *, void *, void **) = (void *)GetProcAddress(a->kb, "BemCreateReference");
    void    (WINAPI *pFreeRef)(void *) = (void *)GetProcAddress(a->kb, "BemFreeReference");
    if (!pCreateRef || !pFreeRef) { CHECK(0, "Bem exports missing"); return; }
    GUID gid = { 0x11112222, 0x3333, 0x4444, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    void *ref = NULL;
    CHECK(pCreateRef(&gid, (void *)(uintptr_t)0xBEEFu, (void *)bem_free_cb, &ref) == S_OK && ref, "BemCreateReference");
    if (ref) pFreeRef(ref);
}

static void run_geo_cb(void *p)
{
    CbTestArgs *a = (CbTestArgs *)p;
    BOOL (WINAPI *pEnum)(DWORD, BOOL (WINAPI *)(WCHAR *, LPARAM), LPARAM) =
        (void *)GetProcAddress(a->kb, "EnumSystemGeoNames");
    CHECK(pEnum && pEnum(16 /* GEOCLASS_NATION */, geo_enum_cb, (LPARAM)0x6E0u), "EnumSystemGeoNames");
}

static void test_h11s7_callbacks(HMODULE adv, HMODULE kb, const WCHAR *tmp_dir)
{
    void *(WINAPI *pOpen)(DWORD, void *) = (void *)GetProcAddress(adv, "OpenThreadWaitChainSession");
    void  (WINAPI *pClose)(void *) = (void *)GetProcAddress(adv, "CloseThreadWaitChainSession");
    BOOL  (WINAPI *pGet)(void *, ULONG_PTR, DWORD, DWORD, DWORD *, void *, BOOL *) =
        (void *)GetProcAddress(adv, "GetThreadWaitChain");
    CHECK(pOpen && pClose && pGet, "WCT exports");
    if (pOpen && pClose && pGet) {
        /* Unreadable async callback rejected up front */
        SetLastError(0);
        void *bad = pOpen(1 /* WCT_ASYNC_OPEN_FLAG */, (void *)(uintptr_t)0xdead0000u);
        CHECK(bad == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "OpenThreadWaitChainSession bad scb -> NULL+INVALID_PARAMETER (got %p le=%lu)",
              bad, (unsigned long)GetLastError());
        if (bad) pClose(bad);

        /* Callback unmapped after OpenThreadWaitChainSession rejected by GetThreadWaitChain */
        BYTE *code_pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(code_pg != NULL, "alloc stub page");
        if (code_pg) {
#ifdef _WIN64
            code_pg[0] = 0xC3; /* ret */
#else
            code_pg[0] = 0xC2; code_pg[1] = 0x18; code_pg[2] = 0x00; /* ret 24 */
#endif
            void *s = pOpen(1, code_pg);
            CHECK(s != NULL, "OpenThreadWaitChainSession stub");
            if (s) {
                DWORD oldp = 0;
                VirtualProtect(code_pg, 4096, PAGE_NOACCESS, &oldp);
                BYTE nodes[512];
                DWORD cnt = 1;
                BOOL cyc = FALSE;
                SetLastError(0);
                BOOL ok = pGet(s, 0, 0, GetCurrentThreadId(), &cnt, nodes, &cyc);
                CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
                      "GetThreadWaitChain unmapped scb ok=%d le=%lu", ok, (unsigned long)GetLastError());
                pClose(s);
            }
            VirtualFree(code_pg, 0, MEM_RELEASE);
        }
    }

    CbTestArgs args = { adv, kb, tmp_dir };
    CHECK(run_with_suspend(run_wct_cb, &args) && g_wct_hits == 1, "WCT async cb AppCall+suspend hits=%d", g_wct_hits);
    CHECK(run_with_suspend(run_treew_cb, &args) && g_treew_hits >= 1, "TreeSetW cb AppCall+suspend hits=%d", g_treew_hits);
    CHECK(run_with_suspend(run_state_cb, &args) && g_state_hits == 1, "PublishStateChangeNotification AppCall+suspend hits=%d", g_state_hits);
    CHECK(run_with_suspend(run_bem_cb, &args) && g_bem_hits == 1, "BemFreeReference AppCall+suspend hits=%d", g_bem_hits);
    CHECK(run_with_suspend(run_geo_cb, &args) && g_geo_hits >= 1 && g_geo_saw_us == 1, "EnumSystemGeoNames AppCall+suspend hits=%d us=%d", g_geo_hits, g_geo_saw_us);
}

/* ---- H11S-9: Off-lock guest writes (ETW cursor + NCrypt/BCrypt) ---- */

typedef struct {
    USHORT Size;
    USHORT FieldTypeFlags;
    ULONG Version;
    ULONG ThreadId;
    ULONG ProcessId;
    LONGLONG TimeStamp;
    GUID Guid;
    ULONG64 ProcessorTime;
} MY_EVENT_TRACE_HEADER;

typedef struct {
    MY_EVENT_TRACE_HEADER Header;
    ULONG InstanceId;
    ULONG ParentInstanceId;
    GUID ParentGuid;
    void *MofData;
    ULONG MofLength;
    ULONG ClientContext;
} MY_EVENT_TRACE;

typedef struct {
    void *LogFileName;
    void *LoggerName;
    LONGLONG CurrentTime;
    ULONG BuffersRead;
    ULONG ProcessTraceMode;
    MY_EVENT_TRACE CurrentEvent;
    BYTE LogfileHeader[288]; /* >= sizeof(ETW_TRACE_LOGFILE_HEADER_) on both arches */
    BYTE Tail[128];
} MY_TRACE_LOGFILE_BUF;

typedef struct {
    void *page;
    volatile LONG stop;
} ProtToggle;

static DWORD WINAPI prot_toggle_proc(void *p)
{
    ProtToggle *pt = (ProtToggle *)p;
    DWORD oldp = 0;
    while (!pt->stop) {
        VirtualProtect(pt->page, 4096, PAGE_NOACCESS, &oldp);
        SwitchToThread();
        VirtualProtect(pt->page, 4096, PAGE_READWRITE, &oldp);
        SwitchToThread();
    }
    VirtualProtect(pt->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_h11s9_off_lock(HMODULE adv, HMODULE nc, HMODULE bc, const WCHAR *tmp_dir)
{
    ULONGLONG (WINAPI *pOpenCur)(void *) = (void *)GetProcAddress(adv, "WmiOpenTraceWithCursor");
    ULONG (WINAPI *pCloseCur)(ULONGLONG) = (void *)GetProcAddress(adv, "WmiCloseTraceWithCursor");
    ULONG (WINAPI *pFirstOff)(ULONGLONG) = (void *)GetProcAddress(adv, "WmiGetFirstTraceOffset");
    ULONG (WINAPI *pGetHdr)(ULONGLONG, ULONG, void *) = (void *)GetProcAddress(adv, "WmiGetTraceHeader");
    ULONG (WINAPI *pGetNext)(ULONGLONG, void *) = (void *)GetProcAddress(adv, "WmiGetNextEvent");
    LONG  (WINAPI *pRegNotif)(HANDLE *) = (void *)GetProcAddress(bc, "BCryptRegisterConfigChangeNotify");
    LONG  (WINAPI *pUnregNotif)(HANDLE) = (void *)GetProcAddress(bc, "BCryptUnregisterConfigChangeNotify");
    LONG  (WINAPI *pCreateDesc)(const WCHAR *, DWORD, void **) = (void *)GetProcAddress(nc, "NCryptCreateProtectionDescriptor");
    LONG  (WINAPI *pCloseDesc)(void *) = (void *)GetProcAddress(nc, "NCryptCloseProtectionDescriptor");
    LONG  (WINAPI *pProtect)(void *, DWORD, const BYTE *, ULONG, const void *, void *, BYTE **, ULONG *) =
        (void *)GetProcAddress(nc, "NCryptProtectSecret");
    LONG  (WINAPI *pUnprotect)(void **, DWORD, const BYTE *, ULONG, const void *, void *, BYTE **, ULONG *) =
        (void *)GetProcAddress(nc, "NCryptUnprotectSecret");

    CHECK(pOpenCur && pCloseCur && pFirstOff && pGetHdr && pGetNext, "Wmi cursor exports");
    if (!pOpenCur || !pCloseCur || !pFirstOff || !pGetHdr || !pGetNext) return;

    /* Create a tiny valid synthetic ETL buffer (72-byte buffer header + 2 events) */
    WCHAR etl_path[MAX_PATH];
    swprintf(etl_path, MAX_PATH, L"%ls\\h11s9_test.etl", tmp_dir);
    BYTE etl[72 + 64 + 64];
    memset(etl, 0, sizeof(etl));
    MY_EVENT_TRACE_HEADER eh;
    memset(&eh, 0, sizeof(eh));
    eh.Size = 64;
    eh.ThreadId = 0x1234;
    eh.ProcessId = 0x5678;
    eh.TimeStamp = 0x1122334455667788LL;
    memcpy(etl + 72, &eh, sizeof(eh));
    memcpy(etl + 72 + 48, "MOF1PAYLOAD12345", 16);
    eh.ThreadId = 0x4321;
    memcpy(etl + 72 + 64, &eh, sizeof(eh));
    memcpy(etl + 72 + 64 + 48, "MOF2PAYLOAD67890", 16);

    HANDLE hf = CreateFileW(etl_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create etl");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, etl, sizeof(etl), &wr, NULL);
        CloseHandle(hf);
    }

    MY_TRACE_LOGFILE_BUF lf;
    memset(&lf, 0, sizeof(lf));
    lf.LogFileName = etl_path;
    ULONGLONG hcur = pOpenCur(&lf);
    CHECK(hcur != (ULONGLONG)-1 && hcur != 0, "WmiOpenTraceWithCursor");
    if (hcur && hcur != (ULONGLONG)-1) {
        ULONG off = pFirstOff(hcur);
        CHECK(off == 72, "WmiGetFirstTraceOffset=%lu", (unsigned long)off);
        MY_EVENT_TRACE_HEADER out_hdr;
        memset(&out_hdr, 0, sizeof(out_hdr));
        CHECK(pGetHdr(hcur, off, &out_hdr) == ERROR_SUCCESS && out_hdr.Size == 64 && out_hdr.ThreadId == 0x1234,
              "WmiGetTraceHeader");
        MY_EVENT_TRACE ev1, ev2;
        memset(&ev1, 0, sizeof(ev1));
        memset(&ev2, 0, sizeof(ev2));
        CHECK(pGetNext(hcur, &ev1) == ERROR_SUCCESS && ev1.Header.ThreadId == 0x1234 && ev1.MofLength == 16,
              "WmiGetNextEvent 1");
        CHECK(pGetNext(hcur, &ev2) == ERROR_SUCCESS && ev2.Header.ThreadId == 0x4321 && ev2.MofLength == 16,
              "WmiGetNextEvent 2");
        CHECK(pGetNext(hcur, &ev2) == ERROR_NO_MORE_ITEMS, "WmiGetNextEvent EOF");

        /* Concurrent VirtualProtect race: any AV on guest out-buffer must NOT crash host */
        BYTE *race_pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (race_pg) {
            ProtToggle pt = { race_pg, 0 };
            HANDLE ht = CreateThread(NULL, 0, prot_toggle_proc, &pt, 0, NULL);

            void *desc = NULL;
            BYTE *blob = NULL; ULONG blob_len = 0;
            const BYTE sec[] = "H11S9";
            if (pCreateDesc && pProtect && pCreateDesc(L"LOCAL=user", 0, &desc) == 0) {
                pProtect(desc, 0, sec, sizeof(sec), NULL, NULL, &blob, &blob_len);
                pCloseDesc(desc);
            }

            for (int i = 0; i < 60; i++) {
                g_jmp_code = STATUS_ACCESS_VIOLATION;
                if (setjmp(g_jmp) == 0) {
                    InterlockedExchange(&g_jmp_armed, 1);
                    (void)pGetHdr(hcur, off, race_pg);
                    InterlockedExchange(&g_jmp_armed, 0);
                }
                if (pRegNotif && pUnregNotif) {
                    HANDLE *ph = (HANDLE *)race_pg;
                    if (setjmp(g_jmp) == 0) {
                        InterlockedExchange(&g_jmp_armed, 1);
                        LONG st = pRegNotif(ph);
                        InterlockedExchange(&g_jmp_armed, 0);
                        if (st == 0) {
                            HANDLE h = NULL;
                            if (setjmp(g_jmp) == 0) {
                                InterlockedExchange(&g_jmp_armed, 1);
                                h = *ph;
                                InterlockedExchange(&g_jmp_armed, 0);
                            }
                            if (h) pUnregNotif(h);
                        }
                    }
                }
                if (blob && pUnprotect && pCloseDesc) {
                    void **pd = (void **)race_pg;
                    if (setjmp(g_jmp) == 0) {
                        InterlockedExchange(&g_jmp_armed, 1);
                        LONG st = pUnprotect(pd, 1 /* NO_DECRYPT */, blob, blob_len, NULL, NULL, NULL, NULL);
                        InterlockedExchange(&g_jmp_armed, 0);
                        if (st == 0) {
                            void *d = NULL;
                            if (setjmp(g_jmp) == 0) {
                                InterlockedExchange(&g_jmp_armed, 1);
                                d = *pd;
                                InterlockedExchange(&g_jmp_armed, 0);
                            }
                            if (d) pCloseDesc(d);
                        }
                    }
                }
            }
            InterlockedExchange(&pt.stop, 1);
            WaitForSingleObject(ht, 3000);
            CloseHandle(ht);
            if (blob) LocalFree(blob);
            VirtualFree(race_pg, 0, MEM_RELEASE);
        }
        CHECK(pCloseCur(hcur) == ERROR_SUCCESS, "WmiCloseTraceWithCursor");
    }
    DeleteFileW(etl_path);
}

/* ---- H11S-10: BCryptRegisterConfigChangeNotify handle-slot ABA ---- */

static DWORD WINAPI h11s10_aba_thread(void *p)
{
    HMODULE bc = (HMODULE)p;
    LONG (WINAPI *pReg)(HANDLE *) = (void *)GetProcAddress(bc, "BCryptRegisterConfigChangeNotify");
    LONG (WINAPI *pUnreg)(HANDLE) = (void *)GetProcAddress(bc, "BCryptUnregisterConfigChangeNotify");
    LONG (WINAPI *pCreateCtx)(ULONG, LPCWSTR, void *) = (void *)GetProcAddress(bc, "BCryptCreateContext");
    LONG (WINAPI *pDeleteCtx)(ULONG, LPCWSTR) = (void *)GetProcAddress(bc, "BCryptDeleteContext");

    /* ABA: CloseHandle(h1) without unregistering, recycle handle slot as unrelated event h2 */
    HANDLE h1 = NULL;
    CHECK(pReg(&h1) == 0 && h1 != NULL, "BCryptRegisterConfigChangeNotify ABA");
    CHECK(CloseHandle(h1), "CloseHandle(h1)");

    HANDLE extras[1024];
    int nextras = 0;
    HANDLE h2 = NULL;
    for (int i = 0; i < 1024; i++) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ev == h1) { h2 = ev; break; }
        extras[nextras++] = ev;
    }
    for (int i = 0; i < nextras; i++) CloseHandle(extras[i]);
    CHECK(h2 == h1, "recycled handle slot h2==h1 (%p vs %p)", h2, h1);
    if (!h2) {
        pUnreg(h1);
        return 0;
    }

    CHECK(pCreateCtx(1, L"TitaniaH11S10CtxABA", NULL) == 0, "BCryptCreateContext ABA");
    CHECK(pDeleteCtx(1, L"TitaniaH11S10CtxABA") == 0, "BCryptDeleteContext ABA");
    /* Unrelated h2 MUST NOT be spuriously signaled! */
    DWORD w = WaitForSingleObject(h2, 0);
    CHECK(w == WAIT_TIMEOUT, "H11S-10 ABA: unrelated recycled event h2 was signaled (w=%lu)", (unsigned long)w);

    /* Unregistering stale h1 MUST NOT close unrelated h2! */
    CHECK(pUnreg(h1) == 0, "BCryptUnregisterConfigChangeNotify stale h1");
    CHECK(SetEvent(h2) && WaitForSingleObject(h2, 0) == WAIT_OBJECT_0,
          "H11S-10 ABA: unrelated h2 still valid after unregister(h1)");
    CHECK(CloseHandle(h2), "CloseHandle(h2)");
    return 0;
}

static void test_h11s10_bcrypt_notify_aba(HMODULE bc)
{
    LONG (WINAPI *pReg)(HANDLE *) = (void *)GetProcAddress(bc, "BCryptRegisterConfigChangeNotify");
    LONG (WINAPI *pUnreg)(HANDLE) = (void *)GetProcAddress(bc, "BCryptUnregisterConfigChangeNotify");
    LONG (WINAPI *pCreateCtx)(ULONG, LPCWSTR, void *) = (void *)GetProcAddress(bc, "BCryptCreateContext");
    LONG (WINAPI *pDeleteCtx)(ULONG, LPCWSTR) = (void *)GetProcAddress(bc, "BCryptDeleteContext");
    CHECK(pReg && pUnreg && pCreateCtx && pDeleteCtx, "BCrypt config notify exports");
    if (!pReg || !pUnreg || !pCreateCtx || !pDeleteCtx) return;

    /* Normal register -> mutate -> signaled -> unregister */
    HANDLE h0 = NULL;
    CHECK(pReg(&h0) == 0 && h0 != NULL, "BCryptRegisterConfigChangeNotify normal");
    CHECK(WaitForSingleObject(h0, 0) == WAIT_TIMEOUT, "h0 initially unsignaled");
    CHECK(pCreateCtx(1 /* CRYPT_LOCAL */, L"TitaniaH11S10Ctx1", NULL) == 0, "BCryptCreateContext 1");
    CHECK(WaitForSingleObject(h0, 0) == WAIT_OBJECT_0, "h0 signaled on CreateContext");
    ResetEvent(h0);
    CHECK(pDeleteCtx(1, L"TitaniaH11S10Ctx1") == 0, "BCryptDeleteContext 1");
    CHECK(WaitForSingleObject(h0, 0) == WAIT_OBJECT_0, "h0 signaled on DeleteContext");
    CHECK(pUnreg(h0) == 0, "BCryptUnregisterConfigChangeNotify h0");
    CHECK(pUnreg(h0) != 0, "BCryptUnregisterConfigChangeNotify double unregister fails");

    HANDLE ht = CreateThread(NULL, 0, h11s10_aba_thread, bc, 0, NULL);
    CHECK(ht != NULL, "create ABA thread");
    if (ht) {
        WaitForSingleObject(ht, 5000);
        CloseHandle(ht);
    }
}

/* ---- H11S-13: EINTR resilience under rapid SuspendThread/ResumeThread ---- */

typedef struct {
    HANDLE target;
    volatile LONG stop;
} SignalStorm;

static DWORD WINAPI signal_storm_proc(void *p)
{
    SignalStorm *ss = (SignalStorm *)p;
    while (!ss->stop) {
        if (SuspendThread(ss->target) != (DWORD)-1) ResumeThread(ss->target);
        Sleep(1);
    }
    return 0;
}

static void test_h11s13_eintr_ops(HMODULE adv, HMODULE nc, const WCHAR *tmp_dir)
{
    BOOL  (WINAPI *pEncDisable)(LPCWSTR, BOOL) = (void *)GetProcAddress(adv, "EncryptionDisable");
    DWORD (WINAPI *pOpenRaw)(LPCWSTR, ULONG, PVOID *) = (void *)GetProcAddress(adv, "OpenEncryptedFileRawW");
    void  (WINAPI *pCloseRaw)(PVOID) = (void *)GetProcAddress(adv, "CloseEncryptedFileRaw");
    LONG  (WINAPI *pOpenProv)(ULONG_PTR *, LPCWSTR, DWORD) = (void *)GetProcAddress(nc, "NCryptOpenStorageProvider");
    LONG  (WINAPI *pCreateKey)(ULONG_PTR, ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD) = (void *)GetProcAddress(nc, "NCryptCreatePersistedKey");
    LONG  (WINAPI *pFinalizeKey)(ULONG_PTR, DWORD) = (void *)GetProcAddress(nc, "NCryptFinalizeKey");
    LONG  (WINAPI *pOpenKey)(ULONG_PTR, ULONG_PTR *, LPCWSTR, DWORD, DWORD) = (void *)GetProcAddress(nc, "NCryptOpenKey");
    LONG  (WINAPI *pDeleteKey)(ULONG_PTR, DWORD) = (void *)GetProcAddress(nc, "NCryptDeleteKey");
    LONG  (WINAPI *pFreeObj)(ULONG_PTR) = (void *)GetProcAddress(nc, "NCryptFreeObject");

    WCHAR ed_dir[MAX_PATH], raw_path[MAX_PATH];
    swprintf(ed_dir, MAX_PATH, L"%ls\\h11s13_dir", tmp_dir);
    swprintf(raw_path, MAX_PATH, L"%ls\\h11s13_raw.dat", tmp_dir);
    CreateDirectoryW(ed_dir, NULL);

    SignalStorm ss = { 0 };
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                    &ss.target, THREAD_SUSPEND_RESUME, FALSE, 0);
    HANDLE ht = CreateThread(NULL, 0, signal_storm_proc, &ss, 0, NULL);

    for (int i = 0; i < 4; i++) {
        if (pEncDisable) {
            CHECK(pEncDisable(ed_dir, (i & 1) ? TRUE : FALSE), "EncryptionDisable iter %d le=%lu", i, (unsigned long)GetLastError());
        }
        if (pOpenRaw && pCloseRaw) {
            void *c = NULL;
            CHECK(pOpenRaw(raw_path, CREATE_FOR_IMPORT, &c) == ERROR_SUCCESS && c, "OpenEncryptedFileRawW import %d", i);
            if (c) pCloseRaw(c);
            c = NULL;
            CHECK(pOpenRaw(raw_path, 0, &c) == ERROR_SUCCESS && c, "OpenEncryptedFileRawW export %d", i);
            if (c) pCloseRaw(c);
        }
    }

    if (pOpenProv && pCreateKey && pFinalizeKey && pOpenKey && pDeleteKey && pFreeObj) {
        ULONG_PTR prov = 0;
        CHECK(pOpenProv(&prov, L"Microsoft Software Key Storage Provider", 0) == 0 && prov, "NCryptOpenStorageProvider");
        if (prov) {
            for (int i = 0; i < 2; i++) {
                WCHAR kname[64];
                swprintf(kname, 64, L"TitaniaH11S13Key_%lu_%d", (unsigned long)GetCurrentProcessId(), i);
                ULONG_PTR k = 0;
                CHECK(pCreateKey(prov, &k, L"ECDSA_P256", kname, 0, 0x80 /* NCRYPT_OVERWRITE_KEY_FLAG */) == 0 && k, "NCryptCreatePersistedKey %d", i);
                if (k) {
                    CHECK(pFinalizeKey(k, 0) == 0, "NCryptFinalizeKey %d", i);
                    pFreeObj(k);
                    ULONG_PTR k2 = 0;
                    CHECK(pOpenKey(prov, &k2, kname, 0, 0) == 0 && k2, "NCryptOpenKey %d", i);
                    if (k2) pDeleteKey(k2, 0);
                }
            }
            pFreeObj(prov);
        }
    }

    InterlockedExchange(&ss.stop, 1);
    WaitForSingleObject(ht, 3000);
    CloseHandle(ht);
    CloseHandle(ss.target);

    WCHAR ini_path[MAX_PATH];
    swprintf(ini_path, MAX_PATH, L"%ls\\desktop.ini", ed_dir);
    DeleteFileW(ini_path);
    RemoveDirectoryW(ed_dir);
    DeleteFileW(raw_path);
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, test_veh);
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_ro_page != NULL, "alloc RO page");
    if (g_ro_page) {
        DWORD oldp = 0;
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    }

    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE kb  = GetModuleHandleA("kernelbase.dll");
    HMODULE nc  = LoadLibraryA("ncrypt.dll");
    HMODULE bc  = LoadLibraryA("bcrypt.dll");
    CHECK(adv && kb && nc && bc, "load DLLs");
    if (!adv || !kb || !nc || !bc) return 1;

    WCHAR tmp_base_w[MAX_PATH], tmp_dir_w[MAX_PATH];
    char  tmp_base_a[MAX_PATH], tmp_dir_a[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_base_w);
    GetTempPathA(MAX_PATH, tmp_base_a);
    DWORD pid = GetCurrentProcessId();
    swprintf(tmp_dir_w, MAX_PATH, L"%ls\\titania_h11_w1j_%lu", tmp_base_w, (unsigned long)pid);
    snprintf(tmp_dir_a, MAX_PATH, "%s\\titania_h11_w1j_%lu", tmp_base_a, (unsigned long)pid);
    CreateDirectoryW(tmp_dir_w, NULL);

    test_h11s4_dpapi_ng(nc);
    test_h11s4_efs_raw(adv, tmp_dir_w);
    test_h11s6_tree_ansi(adv, tmp_dir_a);
    test_h11s7_callbacks(adv, kb, tmp_dir_w);
    test_h11s9_off_lock(adv, nc, bc, tmp_dir_w);
    test_h11s10_bcrypt_notify_aba(bc);
    test_h11s13_eintr_ops(adv, nc, tmp_dir_w);

    RemoveDirectoryW(tmp_dir_w);
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H11_W1J_NCRYPT_ADV_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H11_W1J_NCRYPT_ADV_1440 OK\n");
    return 0;
}
