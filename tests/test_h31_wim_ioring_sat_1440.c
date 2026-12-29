/*
 * test_h31_wim_ioring_sat_1440.c — Bug Hunt 30-31 P1/P2/P3 Tail regression test:
 *  1. H31-MIS-07 [P1] (src/p2_inst_ext.cpp): WIMSplitFile atomic unique temp file + tt_fd_sync +
 *     rename + cleanup on error (preserves pre-existing .swm files on mid-stream failure,
 *     refuses directory target, probes part_size, leaves zero .tt-tmp.* files).
 *  2. H31-NFP-04 [P2] (src/kernelbase_nls_ext.cpp): CreateIoRing post-commit tt_poke_copy +
 *     g_ioring_map rollback under concurrent VirtualProtect(PAGE_READONLY) race (zero leaked
 *     handle IDs verified via CloseIoRing == E_HANDLE), plus SubmitIoRing & GetFileInformationByName
 *     tt_poke_copy / handle-close-before-writeback checks.
 *  3. H31-MIS-12 #3 [P3] (src/p2_launcher_ui_classes.cpp): RH-2 long-path (>= 260 WCHARs) PIDL
 *     handling in ShellItem::GetDisplayName, NewMenu (IShellExtInit::Initialize + QueryContextMenu),
 *     and KnownFolderManager::FindFolderFromIDList (via SHGetPathFromIDListEx dynamic growth).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static int write_all_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = (len == 0) ? TRUE : WriteFile(h, data, len, &w, NULL);
    CloseHandle(h);
    return ok && w == len;
}

static int read_all_w(const WCHAR *path, void *buf, DWORD cap, DWORD *got_out)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, cap, &got, NULL);
    CloseHandle(h);
    if (got_out) *got_out = got;
    return ok ? 1 : 0;
}

static int count_tt_tmp_files(const WCHAR *dir)
{
    WCHAR pat[1024];
    _snwprintf(pat, 1024, L"%ls\\*.tt-tmp.*", dir);
    pat[1023] = 0;
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do {
        if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) n++;
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
    return n;
}

/* ================================================================== 1. H31-MIS-07: WIMSplitFile */

static void test_wim_split_atomic(void)
{
    HMODULE hw = LoadLibraryA("wimgapi.dll");
    CHECK(hw != NULL, "LoadLibrary(wimgapi.dll)");
    if (!hw) return;

    typedef HANDLE (WINAPI *p_cf_t)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *);
    typedef BOOL   (WINAPI *p_ch_t)(HANDLE);
    typedef BOOL   (WINAPI *p_stp_t)(HANDLE, const WCHAR *);
    typedef HANDLE (WINAPI *p_cap_t)(HANDLE, const WCHAR *, DWORD);
    typedef HANDLE (WINAPI *p_load_t)(HANDLE, DWORD);
    typedef BOOL   (WINAPI *p_split_t)(HANDLE, const WCHAR *, int64_t *, DWORD);

    p_cf_t    pCreate = (p_cf_t)(void *)GetProcAddress(hw, "WIMCreateFile");
    p_ch_t    pClose  = (p_ch_t)(void *)GetProcAddress(hw, "WIMCloseHandle");
    p_stp_t   pTmp    = (p_stp_t)(void *)GetProcAddress(hw, "WIMSetTemporaryPath");
    p_cap_t   pCap    = (p_cap_t)(void *)GetProcAddress(hw, "WIMCaptureImage");
    p_load_t  pLoad   = (p_load_t)(void *)GetProcAddress(hw, "WIMLoadImage");
    p_split_t pSplit  = (p_split_t)(void *)GetProcAddress(hw, "WIMSplitFile");
    CHECK(pCreate && pClose && pTmp && pCap && pLoad && pSplit, "wimgapi exports present");
    if (!pCreate || !pClose || !pTmp || !pCap || !pLoad || !pSplit) return;

    WCHAR tbase[MAX_PATH], root[MAX_PATH], capdir[MAX_PATH], tmpdir[MAX_PATH], outdir[MAX_PATH];
    WCHAR fa[MAX_PATH], fb[MAX_PATH], wimf[MAX_PATH], swm1[MAX_PATH], swm2[MAX_PATH];
    WCHAR fail1[MAX_PATH], fail2[MAX_PATH], dir_swm[MAX_PATH];

    DWORD tn = GetTempPathW(MAX_PATH, tbase);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW");
    _snwprintf(root, MAX_PATH, L"%ls\\h31wim_%lu_%lu", tbase, (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    _snwprintf(capdir, MAX_PATH, L"%ls\\cap", root);
    _snwprintf(tmpdir, MAX_PATH, L"%ls\\tmp", root);
    _snwprintf(outdir, MAX_PATH, L"%ls\\out", root);
    _snwprintf(fa, MAX_PATH, L"%ls\\a.bin", capdir);
    _snwprintf(fb, MAX_PATH, L"%ls\\b.bin", capdir);
    _snwprintf(wimf, MAX_PATH, L"%ls\\src.wim", root);
    _snwprintf(swm1, MAX_PATH, L"%ls\\part.swm", outdir);
    _snwprintf(swm2, MAX_PATH, L"%ls\\part2.swm", outdir);
    _snwprintf(fail1, MAX_PATH, L"%ls\\keep.swm", outdir);
    _snwprintf(fail2, MAX_PATH, L"%ls\\keep2.swm", outdir);
    _snwprintf(dir_swm, MAX_PATH, L"%ls\\dir.swm", outdir);

    CreateDirectoryW(root, NULL);
    CreateDirectoryW(capdir, NULL);
    CreateDirectoryW(tmpdir, NULL);
    CreateDirectoryW(outdir, NULL);
    CreateDirectoryW(dir_swm, NULL);

    BYTE payA[8192], payB[8192];
    for (int i = 0; i < 8192; i++) {
        payA[i] = (BYTE)((i * 37 + 11) & 0xFF);
        payB[i] = (BYTE)((i * 73 + 59) & 0xFF);
    }
    CHECK(write_all_w(fa, payA, sizeof(payA)), "write a.bin");
    CHECK(write_all_w(fb, payB, sizeof(payB)), "write b.bin");

    DWORD cr = 0;
    HANDLE hwim = pCreate(wimf, GENERIC_READ | GENERIC_WRITE, 2 /* WIM_CREATE_ALWAYS */, 0, 0, &cr);
    CHECK(hwim != NULL, "WIMCreateFile create");
    if (hwim) {
        CHECK(pTmp(hwim, tmpdir), "WIMSetTemporaryPath");
        HANDLE himg = pCap(hwim, capdir, 0);
        CHECK(himg != NULL, "WIMCaptureImage");
        if (himg) pClose(himg);
        pClose(hwim);
    }

    hwim = pCreate(wimf, GENERIC_READ, 3 /* WIM_OPEN_EXISTING */, 0, 0, &cr);
    CHECK(hwim != NULL, "WIMCreateFile open");
    if (hwim) {
        /* Load image 1 so arch->lookup is loaded & cached in memory */
        HANDLE himg = pLoad(hwim, 1);
        CHECK(himg != NULL, "WIMLoadImage(1)");
        if (himg) pClose(himg);

        /* 1a: Size query (part_size <= 0) */
        int64_t qsz = 0;
        CHECK(pSplit(hwim, swm1, &qsz, 0) && qsz > 16384, "WIMSplitFile size query qsz=%lld", (long long)qsz);

        /* 1b: RO part_size pointer fails cleanly */
        int64_t *ro_sz = (int64_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro_sz != NULL, "VirtualAlloc ro_sz");
        if (ro_sz) {
            *ro_sz = 0;
            DWORD oldp = 0;
            VirtualProtect(ro_sz, 4096, PAGE_READONLY, &oldp);
            SetLastError(0);
            BOOL ok = pSplit(hwim, swm1, ro_sz, 0);
            DWORD le = GetLastError();
            CHECK(!ok && le == ERROR_INVALID_PARAMETER, "WIMSplitFile RO part_size ok=%d le=%lu", ok, (unsigned long)le);
            VirtualFree(ro_sz, 0, MEM_RELEASE);
        }

        /* 1c: Happy multi-part split atomically replacing pre-existing files */
        CHECK(write_all_w(swm1, "OLD_PART1_SENTINEL", 18), "seed part.swm");
        CHECK(write_all_w(swm2, "OLD_PART2_SENTINEL", 18), "seed part2.swm");
        int64_t lim = 12000;
        CHECK(pSplit(hwim, swm1, &lim, 0), "WIMSplitFile happy multi-part le=%lu", (unsigned long)GetLastError());

        BYTE hdr1[208], hdr2[208];
        DWORD g1 = 0, g2 = 0;
        CHECK(read_all_w(swm1, hdr1, sizeof(hdr1), &g1) && g1 == sizeof(hdr1) && memcmp(hdr1, "MSWIM\0\0\0", 8) == 0,
              "part.swm valid MSWIM header g1=%lu", (unsigned long)g1);
        CHECK(read_all_w(swm2, hdr2, sizeof(hdr2), &g2) && g2 == sizeof(hdr2) && memcmp(hdr2, "MSWIM\0\0\0", 8) == 0,
              "part2.swm valid MSWIM header g2=%lu", (unsigned long)g2);
        USHORT pnum1 = 0, ptot1 = 0, pnum2 = 0, ptot2 = 0;
        memcpy(&pnum1, hdr1 + 40, 2); memcpy(&ptot1, hdr1 + 42, 2);
        memcpy(&pnum2, hdr2 + 40, 2); memcpy(&ptot2, hdr2 + 42, 2);
        CHECK(pnum1 == 1 && ptot1 >= 2 && pnum2 == 2 && ptot2 == ptot1,
              "split part numbers p1=%u/%u p2=%u/%u", pnum1, ptot1, pnum2, ptot2);
        CHECK(count_tt_tmp_files(outdir) == 0, "no leftover .tt-tmp.* after happy split");

        /* 1d: Directory target refused, zero temp leftovers */
        SetLastError(0);
        BOOL dok = pSplit(hwim, dir_swm, &lim, 0);
        CHECK(!dok && GetLastError() == ERROR_ACCESS_DENIED, "WIMSplitFile directory target refused le=%lu", (unsigned long)GetLastError());
        CHECK(count_tt_tmp_files(outdir) == 0, "no leftover .tt-tmp.* after dir target refusal");

        /* 1e: CRS-1 mid-stream read failure must NOT truncate pre-existing .swm files */
        const char sent1[] = "EXISTING_SWM_SENTINEL_1440";
        const char sent2[] = "EXISTING_SWM2_SENTINEL_1440";
        CHECK(write_all_w(fail1, sent1, (DWORD)strlen(sent1)), "seed keep.swm");
        CHECK(write_all_w(fail2, sent2, (DWORD)strlen(sent2)), "seed keep2.swm");

        /* Truncate src.wim on disk behind open hwim (lookup already cached) so tt_pread_all fails mid-copy */
        HANDLE ht = CreateFileW(wimf, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(ht != INVALID_HANDLE_VALUE, "open src.wim for truncate");
        if (ht != INVALID_HANDLE_VALUE) {
            SetFilePointer(ht, 208, NULL, FILE_BEGIN);
            CHECK(SetEndOfFile(ht), "truncate src.wim");
            CloseHandle(ht);
        }

        SetLastError(0);
        BOOL fok = pSplit(hwim, fail1, &lim, 0);
        DWORD fle = GetLastError();
        CHECK(!fok && fle == ERROR_WRITE_FAULT, "WIMSplitFile truncated src fails with WRITE_FAULT fok=%d le=%lu", fok, (unsigned long)fle);

        char got1[64] = {0}, got2[64] = {0};
        DWORD r1 = 0, r2 = 0;
        CHECK(read_all_w(fail1, got1, sizeof(got1) - 1, &r1) && r1 == (DWORD)strlen(sent1) && strcmp(got1, sent1) == 0,
              "keep.swm preserved intact: r1=%lu '%s'", (unsigned long)r1, got1);
        CHECK(read_all_w(fail2, got2, sizeof(got2) - 1, &r2) && r2 == (DWORD)strlen(sent2) && strcmp(got2, sent2) == 0,
              "keep2.swm preserved intact: r2=%lu '%s'", (unsigned long)r2, got2);
        CHECK(count_tt_tmp_files(outdir) == 0, "no leftover .tt-tmp.* after failed split");

        pClose(hwim);
    }

    DeleteFileW(fa); DeleteFileW(fb); DeleteFileW(wimf);
    DeleteFileW(swm1); DeleteFileW(swm2); DeleteFileW(fail1); DeleteFileW(fail2);
    RemoveDirectoryW(dir_swm); RemoveDirectoryW(capdir); RemoveDirectoryW(tmpdir);
    RemoveDirectoryW(outdir); RemoveDirectoryW(root);
}

/* ================================================================== 2. H31-NFP-04: IoRing + GetFileInformationByName */

typedef struct {
    DWORD Required;
    DWORD Advisory;
} TEST_IORING_FLAGS;

typedef struct {
    void *page;
    volatile LONG stop;
} FlipCtx;

static DWORD WINAPI page_flipper(void *arg)
{
    FlipCtx *c = (FlipCtx *)arg;
    DWORD oldp = 0;
    int ro = 1;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, ro ? PAGE_READONLY : PAGE_READWRITE, &oldp);
        ro = !ro;
        SwitchToThread();
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_ioring_and_fileinfo(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "kernelbase loaded");
    if (!kb) return;

    typedef HRESULT (WINAPI *pCr_t)(DWORD, TEST_IORING_FLAGS, UINT32, UINT32, HANDLE *);
    typedef HRESULT (WINAPI *pCl_t)(HANDLE);
    typedef HRESULT (WINAPI *pSub_t)(HANDLE, UINT32, UINT32, UINT32 *);
    typedef BOOL    (WINAPI *pGfibn_t)(const WCHAR *, int, void *, DWORD);

    pCr_t    pCr    = (pCr_t)(void *)GetProcAddress(kb, "CreateIoRing");
    pCl_t    pCl    = (pCl_t)(void *)GetProcAddress(kb, "CloseIoRing");
    pSub_t   pSub   = (pSub_t)(void *)GetProcAddress(kb, "SubmitIoRing");
    pGfibn_t pGfibn = (pGfibn_t)(void *)GetProcAddress(kb, "GetFileInformationByName");
    CHECK(pCr && pCl && pSub && pGfibn, "kernelbase exports present");
    if (!pCr || !pCl || !pSub || !pGfibn) return;

    TEST_IORING_FLAGS fl = { 0, 0 };

    /* 2a: NULL and static PAGE_READONLY out pointer */
    CHECK(pCr(300u, fl, 8, 16, NULL) == E_INVALIDARG, "CreateIoRing NULL out -> E_INVALIDARG");

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    if (ro_page) {
        HRESULT hr = pCr(300u, fl, 8, 16, (HANDLE *)ro_page);
        CHECK(hr == E_INVALIDARG || hr == E_POINTER, "CreateIoRing RO out hr=0x%08lX", (unsigned long)hr);
    }

    /* 2b: Concurrent VirtualProtect race on out -> post-commit tt_poke_copy rollback leaves zero leaked IDs */
    HANDLE *slot = (HANDLE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(slot != NULL, "VirtualAlloc race slot");
    if (slot) {
        HANDLE h_base = NULL;
        CHECK(pCr(300u, fl, 8, 16, &h_base) == S_OK && h_base != NULL, "CreateIoRing baseline");
        if (h_base) CHECK(pCl(h_base) == S_OK, "CloseIoRing baseline");

        enum { N_ITERS = 600 };
        uintptr_t ok_ids[N_ITERS];
        int n_ok = 0, n_fail = 0, n_ep = 0;

        FlipCtx fc = { slot, 0 };
        HANDLE th = CreateThread(NULL, 0, page_flipper, &fc, 0, NULL);
        CHECK(th != NULL, "CreateThread page_flipper");
        if (th) {
            for (int i = 0; i < N_ITERS; i++) {
                HRESULT hr = pCr(300u, fl, 8, 16, slot);
                if (hr == S_OK) {
                    HANDLE h = *slot; /* reading PAGE_READONLY or PAGE_READWRITE never faults */
                    CHECK(h != NULL, "CreateIoRing S_OK produced non-NULL handle");
                    if (h) {
                        ok_ids[n_ok++] = (uintptr_t)h;
                        CHECK(pCl(h) == S_OK, "CloseIoRing succeeded handle");
                    }
                } else {
                    CHECK(hr == E_INVALIDARG || hr == E_POINTER, "CreateIoRing race unexpected hr=0x%08lX", (unsigned long)hr);
                    n_fail++;
                    if (hr == E_POINTER) n_ep++;
                }
            }
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }

        HANDLE h_end = NULL;
        CHECK(pCr(300u, fl, 8, 16, &h_end) == S_OK && h_end != NULL, "CreateIoRing end sentinel");
        if (h_end) CHECK(pCl(h_end) == S_OK, "CloseIoRing end sentinel");

        /* Every monotonic ID between h_base and h_end (step 4) must either have succeeded and been
         * closed, OR have been rolled back on tt_poke_copy failure — so NONE may still be open! */
        int leaked = 0;
        if (h_base && h_end && (uintptr_t)h_end > (uintptr_t)h_base) {
            for (uintptr_t id = (uintptr_t)h_base + 4u; id < (uintptr_t)h_end; id += 4u) {
                HRESULT chr = pCl((HANDLE)id);
                if (chr != (HRESULT)0x80070006L /* E_HANDLE */) {
                    leaked++;
                }
            }
        }
        CHECK(leaked == 0, "CreateIoRing race leaked %d handles (ok=%d fail=%d e_pointer=%d)",
              leaked, n_ok, n_fail, n_ep);
        VirtualFree(slot, 0, MEM_RELEASE);
    }

    /* 2c: SubmitIoRing RO submitted pointer + happy path */
    HANDLE ring = NULL;
    CHECK(pCr(300u, fl, 8, 16, &ring) == S_OK && ring != NULL, "CreateIoRing for SubmitIoRing");
    if (ring) {
        if (ro_page) {
            CHECK(pSub(ring, 0, 0, (UINT32 *)ro_page) == E_INVALIDARG, "SubmitIoRing RO submitted -> E_INVALIDARG");
        }
        UINT32 sub = 77;
        CHECK(pSub(ring, 0, 0, &sub) == S_OK && sub == 0, "SubmitIoRing happy empty sub=%u", sub);
        CHECK(pCl(ring) == S_OK, "CloseIoRing submit test");
    }

    /* 2d: GetFileInformationByName all 4 info classes + RO buffer + race on infoClass=2 */
    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"h31", 0, tfile);
    CHECK(write_all_w(tfile, "HELLO_GFIBN", 11), "write gfibn temp file");
    BYTE info_buf[256];
    for (int cls = 0; cls <= 3; cls++) {
        memset(info_buf, 0, sizeof(info_buf));
        CHECK(pGfibn(tfile, cls, info_buf, sizeof(info_buf)), "GetFileInformationByName cls=%d happy le=%lu", cls, (unsigned long)GetLastError());
        if (ro_page) {
            SetLastError(0);
            BOOL ok = pGfibn(tfile, cls, ro_page, 256);
            CHECK(!ok, "GetFileInformationByName cls=%d RO buf fails", cls);
        }
    }
    void *rpage = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (rpage) {
        FlipCtx fc2 = { rpage, 0 };
        HANDLE th2 = CreateThread(NULL, 0, page_flipper, &fc2, 0, NULL);
        if (th2) {
            for (int i = 0; i < 200; i++) {
                BOOL ok = pGfibn(tfile, 2, rpage, sizeof(DWORD));
                if (!ok) {
                    DWORD le = GetLastError();
                    CHECK(le == ERROR_INVALID_PARAMETER || le == ERROR_NOACCESS,
                          "GetFileInformationByName cls=2 race unexpected le=%lu", (unsigned long)le);
                }
            }
            InterlockedExchange(&fc2.stop, 1);
            WaitForSingleObject(th2, 5000);
            CloseHandle(th2);
        }
        VirtualFree(rpage, 0, MEM_RELEASE);
    }
    CHECK(DeleteFileW(tfile), "DeleteFileW after GetFileInformationByName race (no leaked open handle)");
    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
}

/* ================================================================== 3. H31-MIS-12 #3: Long-path PIDLs */

static const GUID kCLSID_ShellItem         = { 0x9ac9fbe1, 0xe0a2, 0x4ad6, { 0xb4, 0xee, 0xe2, 0x12, 0x01, 0x3e, 0xa9, 0x17 } };
static const GUID kCLSID_NewMenu           = { 0xd969a300, 0xe7ff, 0x11d0, { 0xa9, 0x3b, 0x00, 0xa0, 0xc9, 0x0f, 0x27, 0x19 } };
static const GUID kCLSID_KnownFolderMgr    = { 0x4df0c730, 0xdf9d, 0x4ae3, { 0x91, 0x53, 0xaa, 0x6b, 0x82, 0xe9, 0x79, 0x5a } };
static const GUID kFOLDERID_Profile        = { 0x5E6C858F, 0x0E22, 0x4760, { 0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73 } };
static const GUID kIID_IShellItem          = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe } };
static const GUID kIID_IPersistIDList      = { 0x1079acfc, 0x29bd, 0x11d3, { 0x8e, 0x0d, 0x00, 0xc0, 0x4f, 0x68, 0x37, 0xd5 } };
static const GUID kIID_IShellExtInit       = { 0x000214e8, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IContextMenu        = { 0x000214e4, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IKnownFolderManager = { 0x8be2d872, 0x86aa, 0x4d47, { 0xb7, 0x76, 0x32, 0xcc, 0xa4, 0x0c, 0x70, 0x18 } };
static const GUID kCustomKF_LongPath       = { 0x14403112, 0x7777, 0x4abc, { 0x81, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *BindToHandler)(void *, void *, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *GetParent)(void *, void **);
    HRESULT (WINAPI *GetDisplayName)(void *, DWORD, WCHAR **);
    HRESULT (WINAPI *GetAttributes)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *Compare)(void *, void *, DWORD, int *);
} MyIShellItemVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, GUID *);
    HRESULT (WINAPI *SetIDList)(void *, const void *);
    HRESULT (WINAPI *GetIDList)(void *, void **);
} MyIPersistIDListVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, const void *, void *, HANDLE);
} MyIShellExtInitVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *QueryContextMenu)(void *, HMENU, UINT, UINT, UINT, UINT);
} MyIContextMenuVtbl;

typedef struct {
    int32_t category;
    WCHAR *pszName;
    WCHAR *pszDescription;
    GUID fidParent;
    WCHAR *pszRelativePath;
    WCHAR *pszParsingName;
    WCHAR *pszTooltip;
    WCHAR *pszLocalizedName;
    WCHAR *pszIcon;
    WCHAR *pszSecurity;
    DWORD dwAttributes;
    DWORD kfdFlags;
    GUID ftidType;
} MyKFD;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetId)(void *, GUID *);
} MyIKnownFolderVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *FolderIdFromCsidl)(void *, int, GUID *);
    HRESULT (WINAPI *FolderIdToCsidl)(void *, const GUID *, int *);
    HRESULT (WINAPI *GetFolderIds)(void *, GUID **, UINT *);
    HRESULT (WINAPI *GetFolder)(void *, const GUID *, void **);
    HRESULT (WINAPI *GetFolderByName)(void *, const WCHAR *, void **);
    HRESULT (WINAPI *RegisterFolder)(void *, const GUID *, const MyKFD *);
    HRESULT (WINAPI *UnregisterFolder)(void *, const GUID *);
    HRESULT (WINAPI *FindFolderFromPath)(void *, const WCHAR *, int, void **);
    HRESULT (WINAPI *FindFolderFromIDList)(void *, const void *, void **);
} MyIKFMVtbl;

static void test_long_path_pidl_satellites(void)
{
    HRESULT hr_co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr_co) || hr_co == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%08lX", (unsigned long)hr_co);

    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "LoadLibrary(shell32.dll)");
    if (!sh32) return;

    typedef HRESULT (WINAPI *pSHGKFP_t)(const GUID *, DWORD, HANDLE, WCHAR **);
    typedef void *  (WINAPI *pILCreate_t)(const WCHAR *);
    typedef void    (WINAPI *pILFree_t)(void *);

    pSHGKFP_t   pSHGKFP   = (pSHGKFP_t)(void *)GetProcAddress(sh32, "SHGetKnownFolderPath");
    pILCreate_t pILCreate = (pILCreate_t)(void *)GetProcAddress(sh32, "ILCreateFromPathW");
    pILFree_t   pILFree   = (pILFree_t)(void *)GetProcAddress(sh32, "ILFree");
    CHECK(pSHGKFP && pILCreate && pILFree, "shell32 exports present");
    if (!pSHGKFP || !pILCreate || !pILFree) return;

    WCHAR *prof = NULL;
    HRESULT hr = pSHGKFP(&kFOLDERID_Profile, 0x8000u /* KF_FLAG_CREATE */, NULL, &prof);
    CHECK(hr == S_OK && prof != NULL && prof[0] != 0, "SHGetKnownFolderPath(Profile) hr=0x%08lX", (unsigned long)hr);
    if (hr != S_OK || !prof) return;

    /* Build a nested >520-WCHAR directory under FOLDERID_Profile (exercises 512 -> 1024 growth) */
    WCHAR seg[64];
    _snwprintf(seg, 64, L"h31_long_%lu_%lu_aaaaaaaaaaaaaaaaaaaa",
               (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    seg[63] = 0;

    WCHAR rel[1024] = {0};
    WCHAR full[1024] = {0};
    WCHAR ext[1040] = {0};
    WCHAR created[16][1040];
    int n_created = 0;

    wcscpy(full, prof);
    size_t flen = wcslen(full);
    if (flen > 0 && full[flen - 1] == L'\\') full[flen - 1] = 0;

    for (int d = 0; d < 16 && wcslen(full) < 560; d++) {
        WCHAR part[80];
        _snwprintf(part, 80, L"%ls_%d", seg, d);
        if (rel[0]) wcscat(rel, L"\\");
        wcscat(rel, part);
        wcscat(full, L"\\");
        wcscat(full, part);
        _snwprintf(ext, 1040, L"\\\\?\\%ls", full);
        if (CreateDirectoryW(ext, NULL) || GetLastError() == ERROR_ALREADY_EXISTS) {
            wcscpy(created[n_created++], ext);
        }
    }
    CHECK(wcslen(full) > 520, "built long directory path len=%zu", wcslen(full));

    void *pidl = pILCreate(full);
    CHECK(pidl != NULL, "ILCreateFromPathW on >520-char path");
    if (pidl) {
        /* 3a: ShellItem::GetDisplayName */
        void *si = NULL;
        hr = CoCreateInstance(&kCLSID_ShellItem, NULL, CLSCTX_INPROC_SERVER, &kIID_IShellItem, &si);
        CHECK(hr == S_OK && si != NULL, "CoCreateInstance(CLSID_ShellItem) hr=0x%08lX", (unsigned long)hr);
        if (si) {
            MyIShellItemVtbl *siv = *(MyIShellItemVtbl **)si;
            void *pil = NULL;
            hr = siv->QI(si, &kIID_IPersistIDList, &pil);
            CHECK(hr == S_OK && pil != NULL, "QI IPersistIDList");
            if (pil) {
                MyIPersistIDListVtbl *pilv = *(MyIPersistIDListVtbl **)pil;
                CHECK(pilv->SetIDList(pil, pidl) == S_OK, "IPersistIDList::SetIDList(long_pidl)");
                pilv->Release(pil);
            }
            WCHAR *disp = NULL;
            hr = siv->GetDisplayName(si, 0x80058000u /* SIGDN_FILESYSPATH */, &disp);
            CHECK(hr == S_OK && disp != NULL && wcslen(disp) > 520 && _wcsicmp(disp, full) == 0,
                  "ShellItem::GetDisplayName long path hr=0x%08lX len=%zu",
                  (unsigned long)hr, disp ? wcslen(disp) : 0);
            if (disp) CoTaskMemFree(disp);

            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            if (ro) {
                CHECK(siv->GetDisplayName(si, 0x80058000u, (WCHAR **)ro) == E_POINTER,
                      "ShellItem::GetDisplayName RO out -> E_POINTER");
                VirtualFree(ro, 0, MEM_RELEASE);
            }
            siv->Release(si);
        }

        /* 3b: NewMenu (IShellExtInit::Initialize + IContextMenu::QueryContextMenu) */
        void *sei = NULL;
        hr = CoCreateInstance(&kCLSID_NewMenu, NULL, CLSCTX_INPROC_SERVER, &kIID_IShellExtInit, &sei);
        CHECK(hr == S_OK && sei != NULL, "CoCreateInstance(CLSID_NewMenu) hr=0x%08lX", (unsigned long)hr);
        if (sei) {
            MyIShellExtInitVtbl *seiv = *(MyIShellExtInitVtbl **)sei;
            CHECK(seiv->Initialize(sei, pidl, NULL, NULL) == S_OK, "NewMenu::Initialize(long_pidl)");
            void *cm = NULL;
            hr = seiv->QI(sei, &kIID_IContextMenu, &cm);
            CHECK(hr == S_OK && cm != NULL, "NewMenu QI IContextMenu");
            if (cm) {
                MyIContextMenuVtbl *cmv = *(MyIContextMenuVtbl **)cm;
                HMENU hm = CreatePopupMenu();
                CHECK(hm != NULL, "CreatePopupMenu");
                if (hm) {
                    HRESULT qhr = cmv->QueryContextMenu(cm, hm, 0, 1, 100, 0);
                    CHECK(SUCCEEDED(qhr) && (qhr & 0xFFFF) > 0 && GetMenuItemCount(hm) > 0,
                          "NewMenu::QueryContextMenu after long-path Initialize qhr=0x%08lX items=%d",
                          (unsigned long)qhr, GetMenuItemCount(hm));
                    DestroyMenu(hm);
                }
                cmv->Release(cm);
            }
            seiv->Release(sei);
        }

        /* 3c: KnownFolderManager::FindFolderFromIDList */
        void *kfm = NULL;
        hr = CoCreateInstance(&kCLSID_KnownFolderMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_IKnownFolderManager, &kfm);
        CHECK(hr == S_OK && kfm != NULL, "CoCreateInstance(CLSID_KnownFolderManager) hr=0x%08lX", (unsigned long)hr);
        if (kfm) {
            MyIKFMVtbl *kfmv = *(MyIKFMVtbl **)kfm;
            MyKFD kfd;
            memset(&kfd, 0, sizeof(kfd));
            kfd.category = 4; /* KF_CATEGORY_PERUSER */
            kfd.pszName = (WCHAR *)L"H31LongPathKF";
            kfd.pszDescription = (WCHAR *)L"H31 long path test";
            kfd.fidParent = kFOLDERID_Profile;
            kfd.pszRelativePath = rel;
            hr = kfmv->RegisterFolder(kfm, &kCustomKF_LongPath, &kfd);
            CHECK(hr == S_OK, "KnownFolderManager::RegisterFolder hr=0x%08lX", (unsigned long)hr);
            if (hr == S_OK) {
                void *kf = NULL;
                hr = kfmv->FindFolderFromIDList(kfm, pidl, &kf);
                CHECK(hr == S_OK && kf != NULL, "KnownFolderManager::FindFolderFromIDList(long_pidl) hr=0x%08lX", (unsigned long)hr);
                if (kf) {
                    MyIKnownFolderVtbl *kfv = *(MyIKnownFolderVtbl **)kf;
                    GUID got_id;
                    memset(&got_id, 0, sizeof(got_id));
                    CHECK(kfv->GetId(kf, &got_id) == S_OK && memcmp(&got_id, &kCustomKF_LongPath, sizeof(GUID)) == 0,
                          "IKnownFolder::GetId matches registered long-path folder");
                    kfv->Release(kf);
                }
                kfmv->UnregisterFolder(kfm, &kCustomKF_LongPath);
            }
            kfmv->Release(kfm);
        }

        pILFree(pidl);
    }

    for (int i = n_created - 1; i >= 0; i--) RemoveDirectoryW(created[i]);
    CoTaskMemFree(prof);
    if (SUCCEEDED(hr_co)) CoUninitialize();
}

int main(void)
{
    test_wim_split_atomic();
    test_ioring_and_fileinfo();
    test_long_path_pidl_satellites();

    if (g_fail) {
        fprintf(stderr, "TEST_H31_WIM_IORING_SAT_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H31_WIM_IORING_SAT_1440 OK\n");
    return 0;
}
