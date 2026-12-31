/*
 * Regression test for Hunt 68 P2 guards/MIDI + Hunt 67 file.cpp 0-spill fast paths:
 *   1. H68-PRF-08 comctl32: atomic-cached builtins & lock-free iml_live_set (ImageList_*,
 *      IImageList AddRef/Release, SetWindowSubclass/RemoveWindowSubclass, SendNotify/SendNotifyEx,
 *      SetPathWordBreakProc, SmoothScrollWindow, MirrorIcon).
 *   2. H68-PRF-08 shreg: atomic-cached advapi32 builtins (SHReg*US*, SHRegGet/SetPath*,
 *      SHRegGetIntW, SHRegDuplicateHKey, SHRegGetCLSIDKeyW).
 *   3. H68-PRF-07 MIDI: 0-spill midiOutShortMsg (running status, bursts, idle wake via cached
 *      SetEvent, invalid handle, virtual loopback if available).
 *   4. H67-PRF-03 file.cpp: 0-spill SetFilePointer(Ex) & GetFileSize(Ex) via SYS_lseek/SYS_fstat
 *      (FILE_BEGIN/CURRENT/END, limit32 vs 64-bit hi, negative seek, invalid method, PAGE_NOACCESS
 *      unwritable out-ptrs leaving file offset untouched, pipe current-pos=0 & invalid seek,
 *      0xFFFFFFFF valid offset clearing LastError, invalid handle).
 *   All hot paths also assert x86_64 callee-saved XMM6-15 register preservation.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <mmsystem.h>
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

/* ---------------- 1. H68-PRF-08: comctl32 ---------------- */

static volatile int g_notify_hits;
static volatile UINT g_notify_code;
static volatile int g_sub_hits;

static LRESULT CALLBACK sub_proc(HWND hw, UINT msg, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    if (msg == WM_APP + 7) {
        g_sub_hits++;
        return (LRESULT)(id + ref);
    }
    return DefSubclassProc(hw, msg, w, l);
}

static LRESULT CALLBACK host_wndproc(HWND hw, UINT msg, WPARAM w, LPARAM l)
{
    if (msg == WM_NOTIFY && l) {
        const NMHDR *nm = (const NMHDR *)l;
        g_notify_hits++;
        g_notify_code = nm->code;
        return 77;
    }
    return DefWindowProcW(hw, msg, w, l);
}

typedef LRESULT (WINAPI *pfn_SendNotify)(HWND, HWND, UINT, NMHDR *);
typedef LRESULT (WINAPI *pfn_SendNotifyEx)(HWND, HWND, UINT, NMHDR *, BOOL);
typedef LRESULT (WINAPI *pfn_SetPathWordBreakProc)(HWND, BOOL);
typedef BOOL (WINAPI *pfn_MirrorIcon)(HICON *, HICON *);
typedef struct {
    DWORD cbSize, fMask;
    HWND hwnd;
    int dx, dy;
    const RECT *lprcScroll, *lprcClip;
    HRGN hrgnUpdate;
    RECT *lprcUpdate;
    UINT fuScroll, uMaxScrollTime;
    int cxMinScroll, cyMinScroll;
    int (WINAPI *pfnScrollProc)(HWND, int, int, const RECT *, const RECT *, HRGN, RECT *, UINT);
} SMOOTHSCROLL_TEST;
typedef BOOL (WINAPI *pfn_SmoothScrollWindow)(const SMOOTHSCROLL_TEST *);

typedef struct {
    pfn_SendNotify sn;
    pfn_SendNotifyEx sne;
    pfn_SetPathWordBreakProc spw;
    HWND hw;
    NMHDR nm;
    LRESULT r1, r2, r3;
} ComctlCtx;

static void call_comctl_hot(void *p)
{
    ComctlCtx *c = (ComctlCtx *)p;
    c->r1 = c->sn(c->hw, c->hw, 0x1234, &c->nm);
    c->r2 = c->sne(c->hw, c->hw, 0x1235, &c->nm, TRUE);
    c->r3 = c->spw(c->hw, FALSE);
}

static void test_comctl32(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary(comctl32) failed");
    if (!cc) return;

    /* Bogus HIMAGELIST before any ImageList_Create (tests g_iml_live == nullptr fast path) */
    CHECK(ImageList_GetImageCount((HIMAGELIST)(ULONG_PTR)0x1234) == 0, "bogus himl count != 0");
    CHECK(!ImageList_Destroy((HIMAGELIST)(ULONG_PTR)0x1234), "bogus himl destroy succeeded");

    HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 2, 2);
    CHECK(il != NULL, "ImageList_Create failed");
    if (il) {
        HDC sdc = CreateCompatibleDC(NULL);
        HBITMAP bmp = CreateBitmap(16, 16, 1, 32, NULL);
        HBITMAP msk = CreateBitmap(16, 16, 1, 1, NULL);
        int idx = ImageList_Add(il, bmp, msk);
        CHECK(idx == 0, "ImageList_Add idx=%d", idx);
        CHECK(ImageList_GetImageCount(il) == 1, "count after Add != 1");

        /* Add/Replace/Copy/Duplicate/SetImageCount/BeginDrag/Draw/Remove */
        HICON ic = LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
        if (ic) {
            int i2 = ImageList_AddIcon(il, ic);
            CHECK(i2 == 1, "ImageList_AddIcon i2=%d", i2);
            CHECK(ImageList_ReplaceIcon(il, 1, ic) == 1, "ImageList_ReplaceIcon failed");
            /* MirrorIcon (#414) */
            pfn_MirrorIcon pMirror = (pfn_MirrorIcon)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)414);
            if (pMirror) {
                HICON icCopy = CopyIcon(ic);
                CHECK(pMirror(&icCopy, NULL) == TRUE, "MirrorIcon failed");
                if (icCopy) DestroyIcon(icCopy);
            }
        }
        CHECK(ImageList_Replace(il, 0, bmp, msk), "ImageList_Replace failed");
        if (ImageList_GetImageCount(il) >= 2)
            CHECK(ImageList_Copy(il, 1, il, 0, ILCF_MOVE), "ImageList_Copy failed");

        if (sdc) {
            HBITMAP dst = CreateBitmap(32, 32, 1, 32, NULL);
            HGDIOBJ old = SelectObject(sdc, dst);
            CHECK(ImageList_Draw(il, 0, sdc, 0, 0, ILD_NORMAL), "ImageList_Draw failed");
            CHECK(ImageList_DrawEx(il, 0, sdc, 0, 0, 16, 16, CLR_NONE, CLR_DEFAULT, ILD_TRANSPARENT), "ImageList_DrawEx failed");
            SelectObject(sdc, old);
            DeleteObject(dst);
            DeleteDC(sdc);
        }

        CHECK(ImageList_BeginDrag(il, 0, 0, 0), "ImageList_BeginDrag failed");
        ImageList_EndDrag();

        HIMAGELIST dup = ImageList_Duplicate(il);
        CHECK(dup != NULL, "ImageList_Duplicate failed");
        if (dup) {
            /* Test IImageList COM AddRef / Release (non-final fast path + final destroy) */
            ULONG (WINAPI *pAddRef)(void *) = (*(ULONG (WINAPI ***)(void *))dup)[1];
            ULONG (WINAPI *pRelease)(void *) = (*(ULONG (WINAPI ***)(void *))dup)[2];
            CHECK(pAddRef(dup) == 2, "iml AddRef != 2");
            CHECK(pRelease(dup) == 1, "iml non-final Release != 1");
            CHECK(ImageList_SetImageCount(dup, 3), "SetImageCount failed");
            CHECK(ImageList_GetImageCount(dup) == 3, "count after SetImageCount != 3");
            CHECK(ImageList_Remove(dup, 0), "ImageList_Remove failed");
            CHECK(ImageList_SetIconSize(dup, 24, 24), "ImageList_SetIconSize failed");
            CHECK(pRelease(dup) == 0, "iml final Release != 0");
        }
        DeleteObject(bmp);
        DeleteObject(msk);
        CHECK(ImageList_Destroy(il), "ImageList_Destroy failed");
    }

    /* Window subclass + SendNotify(#341)/SendNotifyEx(#342)/SetPathWordBreakProc(#384)/SmoothScrollWindow(#382) */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = host_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TT_H68_P2_CC_CLS";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"t", WS_OVERLAPPED, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW failed");
    if (hw) {
        CHECK(SetWindowSubclass(hw, sub_proc, 10, 32), "SetWindowSubclass failed");
        DWORD_PTR ref = 0;
        CHECK(GetWindowSubclass(hw, sub_proc, 10, &ref) && ref == 32, "GetWindowSubclass failed");
        LRESULT sr = SendMessageW(hw, WM_APP + 7, 0, 0);
        CHECK(sr == 42 && g_sub_hits == 1, "subclass dispatch sr=%ld hits=%d", (long)sr, g_sub_hits);
        CHECK(RemoveWindowSubclass(hw, sub_proc, 10), "RemoveWindowSubclass failed");

        pfn_SendNotify pSN = (pfn_SendNotify)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)341);
        pfn_SendNotifyEx pSNE = (pfn_SendNotifyEx)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)342);
        pfn_SetPathWordBreakProc pSPW = (pfn_SetPathWordBreakProc)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)384);
        pfn_SmoothScrollWindow pSSW = (pfn_SmoothScrollWindow)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)382);
        CHECK(pSN && pSNE && pSPW && pSSW, "comctl32 ordinal exports missing");
        if (pSN && pSNE && pSPW) {
            ComctlCtx c;
            memset(&c, 0, sizeof c);
            c.sn = pSN; c.sne = pSNE; c.spw = pSPW; c.hw = hw;
            CHECK(run_check_xmm(call_comctl_hot, &c, 0x1111222233334444ULL), "comctl32 clobbered XMM6-15");
            CHECK(c.r1 == 77 && c.r2 == 77 && g_notify_hits == 2 && g_notify_code == 0x1235,
                  "SendNotify/Ex r1=%ld r2=%ld hits=%d code=%x", (long)c.r1, (long)c.r2, g_notify_hits, g_notify_code);
            /* Bad pointer must not fault */
            CHECK(pSN(hw, (HWND)(LONG_PTR)-1, 1, (NMHDR *)(ULONG_PTR)0x10) == 0, "SendNotify bad ptr != 0");
        }
        if (pSSW) {
            RECT upd = { 1, 2, 3, 4 };
            SMOOTHSCROLL_TEST ss;
            memset(&ss, 0, sizeof ss);
            ss.cbSize = 4; /* wrong size: zeros upd and returns FALSE */
            ss.hwnd = hw;
            ss.lprcUpdate = &upd;
            CHECK(!pSSW(&ss), "SmoothScrollWindow bad cbSize succeeded");
            CHECK(upd.left == 0 && upd.top == 0 && upd.right == 0 && upd.bottom == 0, "SmoothScrollWindow did not zero upd");
        }
        DestroyWindow(hw);
    }
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* ---------------- 2. H68-PRF-08: shreg ---------------- */

typedef LONG (WINAPI *pfn_SHRegCreateUSKeyW)(LPCWSTR, REGSAM, HANDLE, HANDLE *, DWORD);
typedef LONG (WINAPI *pfn_SHRegOpenUSKeyW)(LPCWSTR, REGSAM, HANDLE, HANDLE *, BOOL);
typedef LONG (WINAPI *pfn_SHRegCloseUSKey)(HANDLE);
typedef LONG (WINAPI *pfn_SHRegWriteUSValueW)(HANDLE, LPCWSTR, DWORD, const void *, DWORD, DWORD);
typedef LONG (WINAPI *pfn_SHRegQueryUSValueW)(HANDLE, LPCWSTR, DWORD *, void *, DWORD *, BOOL, void *, DWORD);
typedef LONG (WINAPI *pfn_SHRegEnumUSValueW)(HANDLE, DWORD, LPWSTR, DWORD *, DWORD *, void *, DWORD *, int);
typedef LONG (WINAPI *pfn_SHRegEnumUSKeyW)(HANDLE, DWORD, LPWSTR, DWORD *, int);
typedef LONG (WINAPI *pfn_SHRegQueryInfoUSKeyW)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *, int);
typedef LONG (WINAPI *pfn_SHRegDeleteUSValueW)(HANDLE, LPCWSTR, int);
typedef LONG (WINAPI *pfn_SHRegDeleteEmptyUSKeyW)(HANDLE, LPCWSTR, int);
typedef DWORD (WINAPI *pfn_SHRegSetPathW)(HKEY, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
typedef DWORD (WINAPI *pfn_SHRegGetPathW)(HKEY, LPCWSTR, LPCWSTR, LPWSTR, DWORD);
typedef int (WINAPI *pfn_SHRegGetIntW)(HKEY, LPCWSTR, int);
typedef HKEY (WINAPI *pfn_SHRegDuplicateHKey)(HKEY);

typedef struct {
    pfn_SHRegGetPathW gp;
    pfn_SHRegGetIntW gi;
    pfn_SHRegDuplicateHKey dup;
    HKEY hk;
    WCHAR out[MAX_PATH];
    DWORD r_gp;
    int r_gi;
    HKEY r_dup;
} ShregCtx;

static void call_shreg_hot(void *p)
{
    ShregCtx *c = (ShregCtx *)p;
    c->r_gp = c->gp(c->hk, NULL, L"PathVal", c->out, 0);
    c->r_gi = c->gi(c->hk, L"IntVal", -1);
    c->r_dup = c->dup(c->hk);
}

static void test_shreg(void)
{
    HMODULE sh = LoadLibraryA("shlwapi.dll");
    CHECK(sh != NULL, "LoadLibrary(shlwapi) failed");
    if (!sh) return;

    pfn_SHRegCreateUSKeyW pCreate = (pfn_SHRegCreateUSKeyW)GetProcAddress(sh, "SHRegCreateUSKeyW");
    pfn_SHRegOpenUSKeyW pOpen = (pfn_SHRegOpenUSKeyW)GetProcAddress(sh, "SHRegOpenUSKeyW");
    pfn_SHRegCloseUSKey pClose = (pfn_SHRegCloseUSKey)GetProcAddress(sh, "SHRegCloseUSKey");
    pfn_SHRegWriteUSValueW pWrite = (pfn_SHRegWriteUSValueW)GetProcAddress(sh, "SHRegWriteUSValueW");
    pfn_SHRegQueryUSValueW pQuery = (pfn_SHRegQueryUSValueW)GetProcAddress(sh, "SHRegQueryUSValueW");
    pfn_SHRegEnumUSValueW pEnumV = (pfn_SHRegEnumUSValueW)GetProcAddress(sh, "SHRegEnumUSValueW");
    pfn_SHRegEnumUSKeyW pEnumK = (pfn_SHRegEnumUSKeyW)GetProcAddress(sh, "SHRegEnumUSKeyW");
    pfn_SHRegQueryInfoUSKeyW pInfo = (pfn_SHRegQueryInfoUSKeyW)GetProcAddress(sh, "SHRegQueryInfoUSKeyW");
    pfn_SHRegDeleteUSValueW pDelV = (pfn_SHRegDeleteUSValueW)GetProcAddress(sh, "SHRegDeleteUSValueW");
    pfn_SHRegDeleteEmptyUSKeyW pDelK = (pfn_SHRegDeleteEmptyUSKeyW)GetProcAddress(sh, "SHRegDeleteEmptyUSKeyW");
    pfn_SHRegSetPathW pSetP = (pfn_SHRegSetPathW)GetProcAddress(sh, "SHRegSetPathW");
    pfn_SHRegGetPathW pGetP = (pfn_SHRegGetPathW)GetProcAddress(sh, "SHRegGetPathW");
    pfn_SHRegGetIntW pGetI = (pfn_SHRegGetIntW)GetProcAddress(sh, "SHRegGetIntW");
    pfn_SHRegDuplicateHKey pDup = (pfn_SHRegDuplicateHKey)GetProcAddress(sh, "SHRegDuplicateHKey");
    CHECK(pCreate && pOpen && pClose && pWrite && pQuery && pEnumV && pEnumK && pInfo &&
          pDelV && pDelK && pSetP && pGetP && pGetI && pDup, "shreg exports missing");
    if (!pCreate || !pOpen || !pClose || !pWrite || !pQuery || !pEnumV || !pEnumK ||
        !pInfo || !pDelV || !pDelK || !pSetP || !pGetP || !pGetI || !pDup) return;

    const WCHAR *kpath = L"Software\\TitaniaTest_H68_P2_Guards";
    HANDLE usk = NULL;
    LONG r = pCreate(kpath, KEY_ALL_ACCESS, NULL, &usk, 2 /* SHREGSET_FORCE_HKCU */);
    CHECK(r == ERROR_SUCCESS && usk != NULL, "SHRegCreateUSKeyW r=%ld", (long)r);
    if (usk) {
        DWORD v = 0x12345678;
        CHECK(pWrite(usk, L"DwordVal", REG_DWORD, &v, sizeof v, 2) == ERROR_SUCCESS, "SHRegWriteUSValueW failed");
        HANDLE sub = NULL;
        CHECK(pCreate(L"SubA", KEY_ALL_ACCESS, usk, &sub, 2) == ERROR_SUCCESS && sub != NULL, "sub create failed");
        if (sub) pClose(sub);

        DWORD type = 0, got = 0, sz = sizeof got;
        CHECK(pQuery(usk, L"DwordVal", &type, &got, &sz, FALSE, NULL, 0) == ERROR_SUCCESS &&
              type == REG_DWORD && got == 0x12345678, "SHRegQueryUSValueW failed");

        DWORD subs = 0, vals = 0;
        CHECK(pInfo(usk, &subs, NULL, &vals, NULL, 1 /* SHREGENUM_HKCU */) == ERROR_SUCCESS &&
              subs == 1 && vals == 1, "SHRegQueryInfoUSKeyW subs=%lu vals=%lu", (unsigned long)subs, (unsigned long)vals);

        WCHAR name[64]; DWORD nlen = 64;
        CHECK(pEnumK(usk, 0, name, &nlen, 1) == ERROR_SUCCESS && wcscmp(name, L"SubA") == 0, "SHRegEnumUSKeyW failed");
        nlen = 64;
        CHECK(pEnumV(usk, 0, name, &nlen, &type, NULL, NULL, 1) == ERROR_SUCCESS && wcscmp(name, L"DwordVal") == 0, "SHRegEnumUSValueW failed");

        CHECK(pDelV(usk, L"DwordVal", 1) == ERROR_SUCCESS, "SHRegDeleteUSValueW failed");
        CHECK(pDelK(usk, L"SubA", 1) == ERROR_SUCCESS, "SHRegDeleteEmptyUSKeyW failed");
        CHECK(pClose(usk) == ERROR_SUCCESS, "SHRegCloseUSKey failed");
    }

    /* SHRegSetPathW / SHRegGetPathW / SHRegGetIntW / SHRegDuplicateHKey + XMM6-15 check */
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kpath, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
        CHECK(pSetP(hk, NULL, L"PathVal", L"C:\\Temp\\H68", 0) == ERROR_SUCCESS, "SHRegSetPathW failed");
        const WCHAR *num = L"4291";
        RegSetValueExW(hk, L"IntVal", 0, REG_SZ, (const BYTE *)num, (DWORD)((wcslen(num) + 1) * sizeof(WCHAR)));

        ShregCtx c;
        memset(&c, 0, sizeof c);
        c.gp = pGetP; c.gi = pGetI; c.dup = pDup; c.hk = hk;
        CHECK(run_check_xmm(call_shreg_hot, &c, 0x2222333344445555ULL), "shreg clobbered XMM6-15");
        CHECK(c.r_gp == ERROR_SUCCESS && wcscmp(c.out, L"C:\\Temp\\H68") == 0, "SHRegGetPathW failed r=%lu", (unsigned long)c.r_gp);
        CHECK(c.r_gi == 4291, "SHRegGetIntW got %d", c.r_gi);
        CHECK(c.r_dup != NULL, "SHRegDuplicateHKey failed");
        if (c.r_dup) RegCloseKey(c.r_dup);
        RegCloseKey(hk);
    }
    RegDeleteKeyW(HKEY_CURRENT_USER, kpath);
}

/* ---------------- 3. H68-PRF-07: MIDI ---------------- */

typedef struct {
    HMIDIOUT hmo;
    MMRESULT r_noteon, r_run, r_noteoff, r_bad;
} MidiCtx;

static void call_midi_hot(void *p)
{
    MidiCtx *c = (MidiCtx *)p;
    c->r_noteon  = midiOutShortMsg(c->hmo, 0x00403C90); /* Note On ch0 C4 vel 64 */
    c->r_run     = midiOutShortMsg(c->hmo, 0x0000403C); /* running status */
    c->r_noteoff = midiOutShortMsg(c->hmo, 0x00003C80); /* Note Off ch0 C4 */
    c->r_bad     = midiOutShortMsg((HMIDIOUT)(ULONG_PTR)0xDEAD, 0x00403C90);
}

static void test_midi(void)
{
    HMIDIOUT hmo = NULL;
    MMRESULT r = midiOutOpen(&hmo, MIDI_MAPPER, 0, 0, CALLBACK_NULL);
    CHECK(r == MMSYSERR_NOERROR && hmo != NULL, "midiOutOpen(MIDI_MAPPER) failed r=%u", (unsigned)r);
    if (r != MMSYSERR_NOERROR || !hmo) return;

    MidiCtx c;
    memset(&c, 0, sizeof c);
    c.hmo = hmo;
    /* Burst of short messages + XMM6-15 verification */
    for (int i = 0; i < 64; i++) {
        CHECK(run_check_xmm(call_midi_hot, &c, 0x3333444455556666ULL + (uint64_t)i), "midiOutShortMsg clobbered XMM6-15");
        CHECK(c.r_noteon == MMSYSERR_NOERROR && c.r_run == MMSYSERR_NOERROR && c.r_noteoff == MMSYSERR_NOERROR,
              "midiOutShortMsg failed: %u/%u/%u", (unsigned)c.r_noteon, (unsigned)c.r_run, (unsigned)c.r_noteoff);
        CHECK(c.r_bad == MMSYSERR_INVALHANDLE, "midiOutShortMsg bad handle=%u", (unsigned)c.r_bad);
    }
    CHECK(midiOutShortMsg(NULL, 0x00403C90) == MMSYSERR_INVALHANDLE, "midiOutShortMsg(NULL) != INVALHANDLE");
    CHECK(midiOutClose(hmo) == MMSYSERR_NOERROR, "midiOutClose failed");
}

/* ---------------- 4. H67-PRF-03: file.cpp SetFilePointer(Ex) & GetFileSize(Ex) ---------------- */

typedef struct {
    HANDLE hf;
    LARGE_INTEGER sz;
    LARGE_INTEGER pos;
    DWORD sz32, sz_hi;
    DWORD p32;
    LONG p_hi;
    BOOL ok_sz, ok_sp;
} FileCtx;

static void call_file_hot(void *p)
{
    FileCtx *c = (FileCtx *)p;
    LARGE_INTEGER d;
    c->ok_sz = GetFileSizeEx(c->hf, &c->sz);
    c->sz32 = GetFileSize(c->hf, &c->sz_hi);
    d.QuadPart = 17;
    c->ok_sp = SetFilePointerEx(c->hf, d, &c->pos, FILE_BEGIN);
    c->p_hi = 0;
    c->p32 = SetFilePointer(c->hf, 5, &c->p_hi, FILE_CURRENT);
}

static void test_file_fastpaths(void)
{
    char dir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathA(MAX_PATH, dir) > 0, "GetTempPathA failed");
    CHECK(GetTempFileNameA(dir, "h68", 0, path) != 0, "GetTempFileNameA failed");

    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA failed err=%lu", (unsigned long)GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;

    BYTE data[100];
    memset(data, 0xAB, sizeof data);
    DWORD wr = 0;
    CHECK(WriteFile(hf, data, sizeof data, &wr, NULL) && wr == sizeof data, "WriteFile failed");

    /* Hot path + XMM6-15 check */
    FileCtx fc;
    memset(&fc, 0, sizeof fc);
    fc.hf = hf;
    CHECK(run_check_xmm(call_file_hot, &fc, 0x4444555566667777ULL), "SetFilePointer/GetFileSize clobbered XMM6-15");
    CHECK(fc.ok_sz && fc.sz.QuadPart == 100, "GetFileSizeEx=%d sz=%lld", fc.ok_sz, (long long)fc.sz.QuadPart);
    CHECK(fc.sz32 == 100 && fc.sz_hi == 0, "GetFileSize=%lu hi=%lu", (unsigned long)fc.sz32, (unsigned long)fc.sz_hi);
    CHECK(fc.ok_sp && fc.pos.QuadPart == 17, "SetFilePointerEx=%d pos=%lld", fc.ok_sp, (long long)fc.pos.QuadPart);
    CHECK(fc.p32 == 22 && fc.p_hi == 0, "SetFilePointer=%lu hi=%ld", (unsigned long)fc.p32, (long)fc.p_hi);

    /* SetFilePointer limit32 paths (hi == NULL): FILE_CURRENT dist=0, dist!=0, FILE_END, FILE_BEGIN */
    CHECK(SetFilePointer(hf, 0, NULL, FILE_CURRENT) == 22, "SFP CUR 0 != 22");
    CHECK(SetFilePointer(hf, 10, NULL, FILE_CURRENT) == 32, "SFP CUR +10 != 32");
    CHECK(SetFilePointer(hf, -10, NULL, FILE_END) == 90, "SFP END -10 != 90");
    CHECK(SetFilePointer(hf, 0, NULL, FILE_BEGIN) == 0, "SFP BEGIN 0 != 0");

    /* Negative seek -> ERROR_NEGATIVE_SEEK (131) and position unchanged */
    SetLastError(0);
    LARGE_INTEGER neg = { .QuadPart = -5 }, outp = { .QuadPart = -1 };
    CHECK(!SetFilePointerEx(hf, neg, &outp, FILE_BEGIN) && GetLastError() == ERROR_NEGATIVE_SEEK,
          "negative seek err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(SetFilePointer(hf, -5, NULL, FILE_CURRENT) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_NEGATIVE_SEEK,
          "limit32 negative seek err=%lu", (unsigned long)GetLastError());
    CHECK(SetFilePointer(hf, -200, NULL, FILE_END) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_NEGATIVE_SEEK,
          "limit32 END negative seek err=%lu", (unsigned long)GetLastError());

    /* Invalid method -> ERROR_INVALID_PARAMETER (87) */
    SetLastError(0);
    LARGE_INTEGER zero = { .QuadPart = 0 };
    CHECK(!SetFilePointerEx(hf, zero, &outp, 3) && GetLastError() == ERROR_INVALID_PARAMETER,
          "bad method err=%lu", (unsigned long)GetLastError());

    /* Unwritable output pointer -> ERROR_NOACCESS (998) and file offset NOT moved! */
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(na != NULL, "VirtualAlloc PAGE_NOACCESS failed");
    if (na) {
        LARGE_INTEGER adv = { .QuadPart = 50 };
        SetLastError(0);
        CHECK(!SetFilePointerEx(hf, adv, (LARGE_INTEGER *)na, FILE_BEGIN) && GetLastError() == ERROR_NOACCESS,
              "SetFilePointerEx NOACCESS err=%lu", (unsigned long)GetLastError());
        CHECK(SetFilePointer(hf, 0, NULL, FILE_CURRENT) == 0, "SetFilePointerEx moved pos on NOACCESS!");

        SetLastError(0);
        CHECK(!GetFileSizeEx(hf, (LARGE_INTEGER *)na) && GetLastError() == ERROR_NOACCESS,
              "GetFileSizeEx NOACCESS err=%lu", (unsigned long)GetLastError());

        SetLastError(0);
        CHECK(GetFileSize(hf, (DWORD *)na) == INVALID_FILE_SIZE && GetLastError() == ERROR_NOACCESS,
              "GetFileSize NOACCESS err=%lu", (unsigned long)GetLastError());

        SetLastError(0);
        CHECK(SetFilePointer(hf, 0, (LONG *)na, FILE_BEGIN) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_NOACCESS,
              "SetFilePointer hi NOACCESS err=%lu", (unsigned long)GetLastError());
        VirtualFree(na, 0, MEM_RELEASE);
    }

    /* GetFileSizeEx(hf, NULL) -> ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(!GetFileSizeEx(hf, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetFileSizeEx(NULL) err=%lu", (unsigned long)GetLastError());

    /* 64-bit seek >= 4GB with hi != NULL vs limit32 rejection when hi == NULL */
    LARGE_INTEGER big = { .QuadPart = 0x100000010LL };
    CHECK(SetFilePointerEx(hf, big, &outp, FILE_BEGIN) && outp.QuadPart == 0x100000010LL,
          "64-bit SetFilePointerEx failed pos=%lld", (long long)outp.QuadPart);
    SetLastError(0);
    CHECK(SetFilePointer(hf, 0, NULL, FILE_CURRENT) == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_INVALID_PARAMETER,
          "limit32 >=4GB cur err=%lu", (unsigned long)GetLastError());
    LONG hi = 0;
    SetLastError(99);
    DWORD lo = SetFilePointer(hf, (LONG)0xFFFFFFFFu, &hi, FILE_BEGIN);
    CHECK(lo == 0xFFFFFFFFu && hi == 0 && GetLastError() == 0,
          "SetFilePointer 0xFFFFFFFF lo=%lx hi=%ld err=%lu", (unsigned long)lo, (long)hi, (unsigned long)GetLastError());

    /* Invalid handle -> ERROR_INVALID_HANDLE */
    SetLastError(0);
    CHECK(!GetFileSizeEx((HANDLE)(ULONG_PTR)0x7777, &outp) && GetLastError() == ERROR_INVALID_HANDLE,
          "GetFileSizeEx invalid handle err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!SetFilePointerEx((HANDLE)(ULONG_PTR)0x7777, zero, &outp, FILE_BEGIN) && GetLastError() == ERROR_INVALID_HANDLE,
          "SetFilePointerEx invalid handle err=%lu", (unsigned long)GetLastError());

    /* Anonymous pipe handle: FILE_CURRENT dist=0 succeeds with 0 (S_ISFIFO), non-zero fails with ERROR_GEN_FAILURE (ESPIPE) */
    HANDLE pr = NULL, pw = NULL;
    if (CreatePipe(&pr, &pw, NULL, 0)) {
        outp.QuadPart = 999;
        CHECK(SetFilePointerEx(pr, zero, &outp, FILE_CURRENT) && outp.QuadPart == 0, "pipe CUR 0 failed");
        LARGE_INTEGER one = { .QuadPart = 1 };
        SetLastError(0);
        CHECK(!SetFilePointerEx(pr, one, &outp, FILE_CURRENT) && GetLastError() == ERROR_GEN_FAILURE,
              "pipe CUR 1 err=%lu", (unsigned long)GetLastError());
        CloseHandle(pr);
        CloseHandle(pw);
    }

    /* Named pipe handle: FILE_CURRENT dist=0 succeeds with 0, non-zero fails with ERROR_INVALID_HANDLE */
    WCHAR npname[96];
    swprintf(npname, 96, L"\\\\.\\pipe\\tt_h68_p2_guards_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE np = CreateNamedPipeW(npname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_NOWAIT, 1, 256, 256, 0, NULL);
    if (np != INVALID_HANDLE_VALUE) {
        outp.QuadPart = 999;
        CHECK(SetFilePointerEx(np, zero, &outp, FILE_CURRENT) && outp.QuadPart == 0, "named pipe CUR 0 failed");
        LARGE_INTEGER one = { .QuadPart = 1 };
        SetLastError(0);
        CHECK(!SetFilePointerEx(np, one, &outp, FILE_CURRENT) && GetLastError() == ERROR_INVALID_HANDLE,
              "named pipe CUR 1 err=%lu", (unsigned long)GetLastError());
        CloseHandle(np);
    }

    CloseHandle(hf);
    DeleteFileA(path);
}

int main(void)
{
    test_comctl32();
    test_shreg();
    test_midi();
    test_file_fastpaths();
    if (g_fails) {
        printf("TEST_H68_P2_GUARDS_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H68_P2_GUARDS_1440 OK\n");
    return 0;
}
