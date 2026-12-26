/*
 * Wave 896 regression tests:
 *  1. PEB->KernelCallbackTable populated on user32.dll load (>= 0x400 readable bytes,
 *     entries point inside user32.dll, KiUserCallbackDispatcher out-of-range id safe).
 *  2. x64 PEB->TlsExpansionBitmap at +0x238 (+0x150 x86), SparePointers[0] (+0x320 x64) NULL,
 *     allocating > 64 TLS slots does NOT corrupt ActiveCodePage/OemCodePage/TppWorkerpList/CsrServerReadOnlySharedMemoryBase.
 *  3. Win11 10.0.26100 PEB parity: FastPebLock (real RTL_CRITICAL_SECTION synced with RtlAcquirePebLock),
 *     AnsiCodePageData/OemCodePageData/UnicodeCaseTableData (parseable by RtlInitNlsTables/RtlInitCodePageTable),
 *     ActiveCodePage/OemCodePage, CriticalSectionTimeout, HeapSegmentReserve/Commit/Thresholds,
 *     ActiveProcessAffinityMask, Mutant == -1, GdiDCAttributeList, TppWorkerpList self-linked,
 *     ReadOnlySharedMemoryBase/ReadOnlyStaticServerData/CsrServerReadOnlySharedMemoryBase,
 *     SystemDefaultActivationContextData ('Actx').
 *  4. Cross-process HWND parity across menu, controls, scrollbar, imm32, dwmapi, uxtheme
 *     (no ERROR_INVALID_WINDOW_HANDLE 1400 on valid foreign HWND, still 1400 on bogus HWND).
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s (gle=%lu) ", __LINE__, #c, (unsigned long)GetLastError()); \
        printf("" __VA_ARGS__); \
        printf("\n"); \
        fails++; \
    } \
} while (0)

#ifdef _WIN64
#define OFF_MUTANT         0x008
#define OFF_FASTPEBLOCK    0x038
#define OFF_KCB            0x058
#define OFF_RO_SHM         0x088
#define OFF_RO_STATIC      0x098
#define OFF_ANSI_CP        0x0A0
#define OFF_OEM_CP         0x0A8
#define OFF_CASE_TBL       0x0B0
#define OFF_NCPUS          0x0B8
#define OFF_CS_TIMEOUT     0x0C0
#define OFF_HEAP_RES       0x0C8
#define OFF_HEAP_COM       0x0D0
#define OFF_HEAP_DTOT      0x0D8
#define OFF_HEAP_DFREE     0x0E0
#define OFF_GDI_DCATTR     0x108
#define OFF_AFFINITY       0x138
#define OFF_TLS_EXP_BM     0x238
#define OFF_TLS_EXP_BITS   0x240
#define OFF_SYS_ACTX       0x308
#define OFF_SPARE0         0x320
#define OFF_ACTIVE_CP      0x34C
#define OFF_OEM_CP_ID      0x34E
#define OFF_CSR_RO_SHM     0x380
#define OFF_TPP_LIST       0x390
#else
#define OFF_MUTANT         0x004
#define OFF_FASTPEBLOCK    0x01C
#define OFF_KCB            0x02C
#define OFF_RO_SHM         0x04C
#define OFF_RO_STATIC      0x054
#define OFF_ANSI_CP        0x058
#define OFF_OEM_CP         0x05C
#define OFF_CASE_TBL       0x060
#define OFF_NCPUS          0x064
#define OFF_CS_TIMEOUT     0x070
#define OFF_HEAP_RES       0x078
#define OFF_HEAP_COM       0x07C
#define OFF_HEAP_DTOT      0x080
#define OFF_HEAP_DFREE     0x084
#define OFF_GDI_DCATTR     0x09C
#define OFF_AFFINITY       0x0C0
#define OFF_TLS_EXP_BM     0x150
#define OFF_TLS_EXP_BITS   0x154
#define OFF_SYS_ACTX       0x200
#define OFF_ACTIVE_CP      0x228
#define OFF_OEM_CP_ID      0x22A
#define OFF_CSR_RO_SHM     0x248
#define OFF_TPP_LIST       0x254
#endif

static BYTE *get_peb(void)
{
#ifdef _WIN64
    return *(BYTE **)((BYTE *)NtCurrentTeb() + 0x60);
#else
    return *(BYTE **)((BYTE *)NtCurrentTeb() + 0x30);
#endif
}

typedef struct {
    ULONG SizeOfBitMap;
    ULONG *Buffer;
} RTL_BITMAP_;

typedef struct {
    USHORT  CodePage;
    USHORT  MaximumCharacterSize;
    USHORT  DefaultChar;
    USHORT  UniDefaultChar;
    USHORT  TransDefaultChar;
    USHORT  TransUniDefaultChar;
    USHORT  DBCSCodePage;
    UCHAR   LeadByte[12];
#ifdef _WIN64
    ULONG   pad;
#endif
    USHORT *MultiByteTable;
    void   *WideCharTable;
    USHORT *DBCSRanges;
    USHORT *DBCSOffsets;
} CPTABLEINFO_;

typedef struct {
    CPTABLEINFO_ OemTableInfo;
    CPTABLEINFO_ AnsiTableInfo;
    USHORT      *UpperCaseTable;
    USHORT      *LowerCaseTable;
} NLSTABLEINFO_;

static int run_xproc_child(HWND top, HWND ctrl)
{
    HMODULE imm = LoadLibraryA("imm32.dll");
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    HMODULE uxt = LoadLibraryA("uxtheme.dll");
    CHECK(imm && dwm && uxt, "load imm32/dwmapi/uxtheme");

    typedef HANDLE (WINAPI *ImmGetContext_fn)(HWND);
    typedef HWND   (WINAPI *ImmGetDefaultIMEWnd_fn)(HWND);
    typedef UINT   (WINAPI *ImmGetVirtualKey_fn)(HWND);
    typedef UINT   (WINAPI *ImmWINNLSGetIMEHotkey_fn)(HWND);
    typedef HRESULT (WINAPI *DwmRegisterThumbnail_fn)(HWND, HWND, HANDLE *);
    typedef HRESULT (WINAPI *DwmQueryThumbnailSourceSize_fn)(HANDLE, SIZE *);
    typedef HRESULT (WINAPI *DwmUnregisterThumbnail_fn)(HANDLE);
    typedef BOOL   (WINAPI *IsThemeDialogTextureEnabled_fn)(HWND);

    ImmGetContext_fn pImmGetContext = (ImmGetContext_fn)GetProcAddress(imm, "ImmGetContext");
    ImmGetDefaultIMEWnd_fn pImmGetDefaultIMEWnd = (ImmGetDefaultIMEWnd_fn)GetProcAddress(imm, "ImmGetDefaultIMEWnd");
    ImmGetVirtualKey_fn pImmGetVirtualKey = (ImmGetVirtualKey_fn)GetProcAddress(imm, "ImmGetVirtualKey");
    ImmWINNLSGetIMEHotkey_fn pImmWINNLS = (ImmWINNLSGetIMEHotkey_fn)GetProcAddress(imm, "ImmWINNLSGetIMEHotkey");
    DwmRegisterThumbnail_fn pDwmReg = (DwmRegisterThumbnail_fn)GetProcAddress(dwm, "DwmRegisterThumbnail");
    DwmQueryThumbnailSourceSize_fn pDwmQry = (DwmQueryThumbnailSourceSize_fn)GetProcAddress(dwm, "DwmQueryThumbnailSourceSize");
    DwmUnregisterThumbnail_fn pDwmUnreg = (DwmUnregisterThumbnail_fn)GetProcAddress(dwm, "DwmUnregisterThumbnail");
    IsThemeDialogTextureEnabled_fn pIsThemeDlg = (IsThemeDialogTextureEnabled_fn)GetProcAddress(uxt, "IsThemeDialogTextureEnabled");

    CHECK(IsWindow(top) && IsWindow(ctrl), "foreign windows visible");

    /* 1. menu.cpp */
    SetLastError(0);
    HMENU hm = GetMenu(top);
    CHECK(hm == NULL && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetMenu(foreign)");

    SetLastError(0);
    HMENU hsm = GetSystemMenu(top, FALSE);
    CHECK(hsm == NULL && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetSystemMenu(foreign)");

    MENUBARINFO mbi;
    memset(&mbi, 0, sizeof mbi);
    mbi.cbSize = sizeof mbi;
    SetLastError(0);
    BOOL ok_mbi = GetMenuBarInfo(top, OBJID_MENU, 0, &mbi);
    CHECK(!ok_mbi && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetMenuBarInfo(foreign)");

    HMENU lmenu = CreatePopupMenu();
    AppendMenuA(lmenu, MF_STRING, 1, "Item");
    RECT mrc = { 0 };
    SetLastError(0);
    BOOL ok_mir = GetMenuItemRect(top, lmenu, 0, &mrc);
    CHECK(ok_mir && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetMenuItemRect(foreign)");
    DestroyMenu(lmenu);

    /* 2. controls.cpp */
    SetLastError(0);
    int cid = GetDlgCtrlID(ctrl);
    CHECK(cid == 4242 && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetDlgCtrlID(foreign)=%d", cid);

    RECT ur = { 1, 2, 3, 4 };
    SetLastError(0);
    BOOL has_upd = GetUpdateRect(top, &ur, FALSE);
    CHECK(!has_upd && GetLastError() != ERROR_INVALID_WINDOW_HANDLE && ur.left == 0 && ur.right == 0, "GetUpdateRect(foreign)");

    HRGN rgn = CreateRectRgn(0, 0, 10, 10);
    SetLastError(0);
    int rtype = GetUpdateRgn(top, rgn, FALSE);
    CHECK(rtype == NULLREGION && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetUpdateRgn(foreign)=%d", rtype);
    DeleteObject(rgn);

    /* 3. scrollbar.cpp */
    SCROLLINFO si;
    memset(&si, 0, sizeof si);
    si.cbSize = sizeof si;
    si.fMask = SIF_ALL;
    SetLastError(0);
    GetScrollInfo(top, SB_VERT, &si);
    CHECK(GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetScrollInfo(foreign)");

    SetLastError(0);
    int spos = GetScrollPos(top, SB_VERT);
    CHECK(spos == 0 && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetScrollPos(foreign)=%d", spos);

    int slo = -1, shi = -1;
    SetLastError(0);
    BOOL ok_sr = GetScrollRange(top, SB_VERT, &slo, &shi);
    /* top has WS_VSCROLL: Win11 26100 default range is 0..100 (user32:scroll; xproc IPC added in 68d798cd4) */
    CHECK(ok_sr && slo == 0 && shi == 100 && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetScrollRange(foreign)");

    SCROLLBARINFO sbi;
    memset(&sbi, 0, sizeof sbi);
    sbi.cbSize = sizeof sbi;
    SetLastError(0);
    BOOL ok_sbi = GetScrollBarInfo(top, OBJID_VSCROLL, &sbi);
    CHECK(ok_sbi && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetScrollBarInfo(foreign)");

    /* 4. imm.cpp */
    if (pImmGetContext) {
        SetLastError(0);
        HANDLE hc = pImmGetContext(top);
        CHECK(hc == NULL && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "ImmGetContext(foreign)");
    }
    if (pImmGetDefaultIMEWnd) {
        SetLastError(0);
        HWND hw = pImmGetDefaultIMEWnd(top);
        CHECK(hw == NULL && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "ImmGetDefaultIMEWnd(foreign)");
    }
    if (pImmGetVirtualKey) {
        SetLastError(0);
        UINT vk = pImmGetVirtualKey(top);
        CHECK(vk == 0xE5 && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "ImmGetVirtualKey(foreign)=%u", vk);
    }
    if (pImmWINNLS) {
        SetLastError(0);
        UINT hk = pImmWINNLS(top);
        CHECK(hk == 0 && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "ImmWINNLSGetIMEHotkey(foreign)=%u", hk);
    }

    /* 5. dwmapi_ext.cpp */
    HWND local = CreateWindowExA(0, "STATIC", "dest", WS_OVERLAPPEDWINDOW, 0, 0, 120, 120, NULL, NULL, NULL, NULL);
    CHECK(local != NULL, "create local dest");
    if (local && pDwmReg && pDwmQry && pDwmUnreg) {
        HANDLE thumb = NULL;
        HRESULT hr = pDwmReg(local, top, &thumb);
        CHECK(hr == S_OK && thumb != NULL, "DwmRegisterThumbnail(local, foreign) hr=0x%lx", (unsigned long)hr);
        if (thumb) {
            SIZE sz = { 0, 0 };
            HRESULT hr2 = pDwmQry(thumb, &sz);
            CHECK(hr2 == S_OK && sz.cx > 0 && sz.cy > 0, "DwmQueryThumbnailSourceSize hr=0x%lx %ldx%ld", (unsigned long)hr2, sz.cx, sz.cy);
            pDwmUnreg(thumb);
        }
    }
    if (local) DestroyWindow(local);

    /* 6. uxtheme_ext.cpp */
    if (pIsThemeDlg) {
        SetLastError(0);
        BOOL dt = pIsThemeDlg(top);
        CHECK(!dt && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "IsThemeDialogTextureEnabled(foreign)");
    }

    /* Negative check: bogus HWND MUST still fail with ERROR_INVALID_WINDOW_HANDLE (1400) */
    HWND bogus = (HWND)(ULONG_PTR)0x12345678u;
    SetLastError(0);
    CHECK(GetMenu(bogus) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetMenu(bogus)");
    SetLastError(0);
    CHECK(GetDlgCtrlID(bogus) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetDlgCtrlID(bogus)");
    SetLastError(0);
    CHECK(GetScrollPos(bogus, SB_VERT) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetScrollPos(bogus)");
    if (pImmGetContext) {
        SetLastError(0);
        CHECK(pImmGetContext(bogus) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "ImmGetContext(bogus)");
    }
    if (pIsThemeDlg) {
        SetLastError(0);
        CHECK(!pIsThemeDlg(bogus) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "IsThemeDialogTextureEnabled(bogus)");
    }

    return fails ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "xproc")) {
        HWND top  = (HWND)(ULONG_PTR)strtoull(argv[2], NULL, 16);
        HWND ctrl = (HWND)(ULONG_PTR)strtoull(argv[3], NULL, 16);
        return run_xproc_child(top, ctrl);
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(nt && u32, "ntdll/user32 loaded");

    BYTE *peb = get_peb();
    CHECK(peb != NULL, "PEB non-NULL");

    /* ---- Part A1: PEB->KernelCallbackTable ---- */
    void **kcb = *(void ***)(peb + OFF_KCB);
    CHECK(kcb != NULL, "PEB->KernelCallbackTable non-NULL");
    if (kcb) {
        /* Read >= 0x400 bytes (THE FINALS SHA-1s 0x400 bytes from PEB->KernelCallbackTable) */
        const BYTE *kb = (const BYTE *)kcb;
        uint64_t acc = 0;
        for (size_t i = 0; i < 0x400; i++) acc = acc * 131 + kb[i];
        CHECK(acc != 0, "KernelCallbackTable 0x400-byte hash non-zero");

        /* Entries point inside user32.dll image */
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)u32;
        const IMAGE_NT_HEADERS *nth = (const IMAGE_NT_HEADERS *)((const BYTE *)u32 + dos->e_lfanew);
        uintptr_t u32_lo = (uintptr_t)u32;
        uintptr_t u32_hi = u32_lo + nth->OptionalHeader.SizeOfImage;
        CHECK((uintptr_t)kcb >= u32_lo && (uintptr_t)kcb + 0x400 <= u32_hi, "KernelCallbackTable inside user32");
        CHECK((uintptr_t)kcb[0] >= u32_lo && (uintptr_t)kcb[0] < u32_hi, "kcb[0] inside user32");

        /* KiUserCallbackDispatcher in-range & out-of-range id do NOT crash */
        typedef NTSTATUS (WINAPI *KiUcb_fn)(ULONG, void *, ULONG);
        KiUcb_fn pKiUcb = (KiUcb_fn)GetProcAddress(nt, "KiUserCallbackDispatcher");
        CHECK(pKiUcb != NULL, "KiUserCallbackDispatcher exported");
        if (pKiUcb) {
            NTSTATUS s0 = pKiUcb(0, NULL, 0);
            NTSTATUS s_oor = pKiUcb(10000, NULL, 0);
            CHECK(s0 == (NTSTATUS)0xC0000002, "KiUserCallbackDispatcher(0)=0x%08lx", (unsigned long)s0);
            CHECK(s_oor == (NTSTATUS)0xC000000D, "KiUserCallbackDispatcher(10000)=0x%08lx", (unsigned long)s_oor);
        }
    }

    /* ---- Part A2: Win11 10.0.26100 PEB fields ---- */
    CHECK(*(HANDLE *)(peb + OFF_MUTANT) == (HANDLE)(LONG_PTR)-1, "PEB->Mutant == -1");
    CHECK(*(LONGLONG *)(peb + OFF_CS_TIMEOUT) == -25920000000000LL, "PEB->CriticalSectionTimeout");
    CHECK(*(SIZE_T *)(peb + OFF_HEAP_RES) == 0x00100000, "PEB->HeapSegmentReserve");
    CHECK(*(SIZE_T *)(peb + OFF_HEAP_COM) == 0x00002000, "PEB->HeapSegmentCommit");
    CHECK(*(SIZE_T *)(peb + OFF_HEAP_DTOT) == 0x00010000, "PEB->HeapDeCommitTotalFreeThreshold");
    CHECK(*(SIZE_T *)(peb + OFF_HEAP_DFREE) == 0x00001000, "PEB->HeapDeCommitFreeBlockThreshold");
    CHECK(*(ULONG *)(peb + OFF_GDI_DCATTR) == 0x14u, "PEB->GdiDCAttributeList");
    CHECK(*(ULONG_PTR *)(peb + OFF_AFFINITY) != 0, "PEB->ActiveProcessAffinityMask non-zero");

    void **tpp = (void **)(peb + OFF_TPP_LIST);
    CHECK(tpp[0] == (void *)tpp && tpp[1] == (void *)tpp, "PEB->TppWorkerpList self-linked");

    void *ro_shm = *(void **)(peb + OFF_RO_SHM);
    void *ro_static = *(void **)(peb + OFF_RO_STATIC);
    ULONGLONG csr_ro = *(ULONGLONG *)(peb + OFF_CSR_RO_SHM);
    ULONG *sys_actx = *(ULONG **)(peb + OFF_SYS_ACTX);
    CHECK(ro_shm != NULL && ro_static != NULL && csr_ro == (ULONGLONG)(uintptr_t)ro_shm, "RO shared memory");
    CHECK(sys_actx != NULL && sys_actx[0] == 0x78746341u && sys_actx[3] == 0x44u &&
          sys_actx[12] == 0x14u && sys_actx[14] == 0 && sys_actx[15] == 0x44u,
          "SystemDefaultActivationContextData header & roster");

    /* FastPebLock: real RTL_CRITICAL_SECTION synced with RtlAcquirePebLock/RtlReleasePebLock */
    RTL_CRITICAL_SECTION *fpl = *(RTL_CRITICAL_SECTION **)(peb + OFF_FASTPEBLOCK);
    CHECK(fpl != NULL, "PEB->FastPebLock non-NULL");
    if (fpl) {
        typedef void (WINAPI *RtlVoid_fn)(void);
        typedef NTSTATUS (WINAPI *RtlCs_fn)(RTL_CRITICAL_SECTION *);
        RtlVoid_fn pAcq = (RtlVoid_fn)GetProcAddress(nt, "RtlAcquirePebLock");
        RtlVoid_fn pRel = (RtlVoid_fn)GetProcAddress(nt, "RtlReleasePebLock");
        RtlCs_fn pEnt = (RtlCs_fn)GetProcAddress(nt, "RtlEnterCriticalSection");
        RtlCs_fn pLev = (RtlCs_fn)GetProcAddress(nt, "RtlLeaveCriticalSection");
        CHECK(pAcq && pRel && pEnt && pLev, "PEB lock APIs");
        if (pAcq && pRel && pEnt && pLev) {
            pEnt(fpl);
            CHECK(fpl->RecursionCount == 1 && (DWORD)(uintptr_t)fpl->OwningThread == GetCurrentThreadId(), "FastPebLock enter");
            pAcq();
            CHECK(fpl->RecursionCount == 2, "RtlAcquirePebLock shares FastPebLock");
            pRel();
            CHECK(fpl->RecursionCount == 1, "RtlReleasePebLock decrements FastPebLock");
            pLev(fpl);
            CHECK(fpl->RecursionCount == 0 && fpl->OwningThread == NULL, "FastPebLock leave");
        }
    }

    /* NLS tables: AnsiCodePageData, OemCodePageData, UnicodeCaseTableData, ActiveCodePage, OemCodePage */
    USHORT *ansi_data = *(USHORT **)(peb + OFF_ANSI_CP);
    USHORT *oem_data  = *(USHORT **)(peb + OFF_OEM_CP);
    USHORT *case_data = *(USHORT **)(peb + OFF_CASE_TBL);
    USHORT acp_id = *(USHORT *)(peb + OFF_ACTIVE_CP);
    USHORT ocp_id = *(USHORT *)(peb + OFF_OEM_CP_ID);
    CHECK(ansi_data && oem_data && case_data, "PEB NLS pointers non-NULL");
    CHECK(acp_id == (USHORT)GetACP() && ocp_id == (USHORT)GetOEMCP(), "PEB Active/OemCodePage (%u/%u vs %u/%u)", acp_id, ocp_id, GetACP(), GetOEMCP());
    typedef void (WINAPI *RtlInitNlsTables_fn)(USHORT *, USHORT *, USHORT *, NLSTABLEINFO_ *);
    RtlInitNlsTables_fn pInitNls = (RtlInitNlsTables_fn)GetProcAddress(nt, "RtlInitNlsTables");
    if (pInitNls && ansi_data && oem_data && case_data) {
        NLSTABLEINFO_ nls;
        memset(&nls, 0, sizeof nls);
        pInitNls(ansi_data, oem_data, case_data, &nls);
        CHECK(nls.AnsiTableInfo.CodePage == acp_id, "RtlInitNlsTables Ansi CP=%u", nls.AnsiTableInfo.CodePage);
        CHECK(nls.OemTableInfo.CodePage == ocp_id, "RtlInitNlsTables Oem CP=%u", nls.OemTableInfo.CodePage);
        CHECK(nls.UpperCaseTable != NULL && nls.LowerCaseTable != NULL, "RtlInitNlsTables case tables");
        if (nls.UpperCaseTable && nls.LowerCaseTable) {
            USHORT *u = nls.UpperCaseTable;
            USHORT *l = nls.LowerCaseTable;
            WCHAR up_a = (WCHAR)('a' + (SHORT)u[u[u['a' >> 8] + (('a' >> 4) & 0xF)] + ('a' & 0xF)]);
            WCHAR lo_Z = (WCHAR)('Z' + (SHORT)l[l[l['Z' >> 8] + (('Z' >> 4) & 0xF)] + ('Z' & 0xF)]);
            CHECK(up_a == 'A' && lo_Z == 'z', "CaseTable lookup up('a')=%u lo('Z')=%u", up_a, lo_Z);
        }
    }

    /* ---- Part A3: PEB->TlsExpansionBitmap at real offset (+0x238 x64 / +0x150 x86) ---- */
    RTL_BITMAP_ *exp_bm = *(RTL_BITMAP_ **)(peb + OFF_TLS_EXP_BM);
    CHECK(exp_bm != NULL && exp_bm->SizeOfBitMap == 1024 && exp_bm->Buffer == (ULONG *)(peb + OFF_TLS_EXP_BITS),
          "PEB->TlsExpansionBitmap valid at real offset");
#ifdef _WIN64
    CHECK(*(void **)(peb + OFF_SPARE0) == NULL, "PEB->SparePointers[0] (+0x320) is NULL");
#endif
    /* Allocate > 64 TLS slots to force expansion bitmap writes and verify zero corruption */
    DWORD slots[80];
    int nslots = 0;
    for (int i = 0; i < 80; i++) {
        DWORD idx = TlsAlloc();
        if (idx == TLS_OUT_OF_INDEXES) break;
        slots[nslots++] = idx;
    }
    CHECK(nslots == 80 && slots[79] >= 64, "allocated expansion TLS slots (last=%lu)", nslots ? (unsigned long)slots[nslots - 1] : 0UL);
    /* Verify expansion bit is set at real offset and neighboring Win11 PEB fields are untouched */
    if (nslots == 80) {
        DWORD exp_idx = slots[79] - 64;
        ULONG word = ((ULONG *)(peb + OFF_TLS_EXP_BITS))[exp_idx / 32];
        CHECK((word & (1u << (exp_idx % 32))) != 0, "TlsExpansionBitmapBits reflects slot %lu", (unsigned long)slots[79]);
    }
#ifdef _WIN64
    CHECK(*(void **)(peb + OFF_SPARE0) == NULL, "SparePointers[0] untouched after >64 TlsAlloc");
#endif
    CHECK(*(USHORT *)(peb + OFF_ACTIVE_CP) == acp_id, "ActiveCodePage untouched after >64 TlsAlloc");
    CHECK(*(USHORT *)(peb + OFF_OEM_CP_ID) == ocp_id, "OemCodePage untouched after >64 TlsAlloc");
    CHECK(*(ULONGLONG *)(peb + OFF_CSR_RO_SHM) == csr_ro, "CsrServerReadOnlySharedMemoryBase untouched");
    CHECK(tpp[0] == (void *)tpp && tpp[1] == (void *)tpp, "TppWorkerpList untouched after >64 TlsAlloc");
    for (int i = 0; i < nslots; i++) TlsFree(slots[i]);

    /* ---- Part B: Cross-process HWND siblings ---- */
    HWND top = CreateWindowExA(0, "STATIC", "w896_top", WS_OVERLAPPEDWINDOW | WS_VSCROLL | WS_VISIBLE,
                               40, 40, 240, 180, NULL, NULL, NULL, NULL);
    HWND ctrl = CreateWindowExA(0, "STATIC", "w896_ctrl", WS_CHILD | WS_VISIBLE,
                                10, 10, 80, 24, top, (HMENU)(ULONG_PTR)4242, NULL, NULL);
    CHECK(top != NULL && ctrl != NULL, "create parent top & child ctrl");
    if (top && ctrl) {
        char exe[MAX_PATH], cmd[512];
        GetModuleFileNameA(NULL, exe, MAX_PATH);
        snprintf(cmd, sizeof cmd, "\"%s\" xproc %llx %llx", exe,
                 (unsigned long long)(ULONG_PTR)top, (unsigned long long)(ULONG_PTR)ctrl);
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof pi);
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessA xproc child");
        if (ok) {
            WaitForSingleObject(pi.hProcess, 30000);
            DWORD code = 99;
            GetExitCodeProcess(pi.hProcess, &code);
            CHECK(code == 0, "xproc child exit code=%lu", (unsigned long)code);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        DestroyWindow(ctrl);
        DestroyWindow(top);
    }

    if (fails) { printf("WAVE_896 FAIL (%d)\n", fails); return 1; }
    printf("WAVE_896 OK\n");
    return 0;
}
