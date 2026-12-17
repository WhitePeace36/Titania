/* Wave 1113: Live Win11 26100 sweep90 oracle adaptation across k32_fiber_tls, nt_job_io, and gdi_font_rgn.
 * Verifies:
 *   1. FlsSetValue/FlsGetValue accept unallocated in-range indices (1..0xFEF) while FlsFree rejects them,
 *      and out-of-range indices (0, 0xFF0, 0x7FFF, FLS_OUT_OF_INDEXES) fail with ERROR_INVALID_PARAMETER.
 *   2. CreateWaitableTimerExW/A(CREATE_WAITABLE_TIMER_HIGH_RESOLUTION) creates an IRTimer: SetWaitableTimer
 *      and CancelWaitableTimer succeed, while NtQueryTimer returns STATUS_OBJECT_TYPE_MISMATCH (0xC0000024).
 *   3. GetQueuedCompletionStatus zeroes *lpOverlapped (and Ex zeroes *lpNumEntriesRemoved) on invalid handle.
 *   4. CreateFileW("NUL", ..., FILE_FLAG_OVERLAPPED) binds to an IOCP once (re-bind fails ERROR_INVALID_PARAMETER),
 *      while synchronous NUL still fails with ERROR_INVALID_PARAMETER.
 *   5. JobObject BasicLimit/ExtendedLimit round-trip PerProcessUserTimeLimit/PerJobUserTimeLimit (and
 *      PRESERVE_JOB_TIME preserves PerJobUserTimeLimit), and BasicUIRestrictions accepts Win11 26100 0x3FF
 *      while rejecting 0x400.
 *   6. GDI OffsetRgn 28-bit signed bounds [-2^27, 2^27-1], CreatePolygonRgn ERROR_INVALID_PARAMETER on n < 2,
 *      GetRegionData short-buffer LastError (x64 ERROR_INVALID_PARAMETER, WoW64 unchanged), lazy MoveToEx in
 *      paths (failed PolyBezierTo leaves 0 points), PathToRegion & sheared ExtCreateRegion integer scanline
 *      bounds, DPI-based SetMapMode (MM_LOMETRIC/HIENGLISH/TWIPS/ISOTROPIC) + DPtoLP/LPtoDP, and
 *      GetGlyphOutlineW rejecting unknown uFormat bits (0x63 / 7 / 0x200). */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c, fmt, ...) do { if (!(c)) { printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); fails++; } } while (0)

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *pNtQueryTimer_t)(HANDLE, int, void *, ULONG, ULONG *);

static void test_fls_unallocated(void)
{
    SetLastError(0xdeadbeef);
    BOOL ok = FlsSetValue(0x7FF, (void *)(ULONG_PTR)0x3070);
    CHECK(ok, "FlsSetValue(0x7FF) failed err=%lu", GetLastError());
    SetLastError(0xdeadbeef);
    void *v = FlsGetValue(0x7FF);
    CHECK(v == (void *)(ULONG_PTR)0x3070 && GetLastError() == 0,
          "FlsGetValue(0x7FF) got=%p err=%lu", v, GetLastError());

    /* Unallocated index still cannot be freed */
    SetLastError(0xdeadbeef);
    CHECK(!FlsFree(0x7FF) && GetLastError() == ERROR_INVALID_PARAMETER,
          "FlsFree(0x7FF) err=%lu", GetLastError());

    /* Boundary & out-of-range indices */
    static const DWORD bad_idx[] = { 0, 0xFF0, 0x7FFF, FLS_OUT_OF_INDEXES };
    for (int i = 0; i < 4; i++) {
        SetLastError(0xdeadbeef);
        CHECK(!FlsSetValue(bad_idx[i], (void *)(ULONG_PTR)0x1234) && GetLastError() == ERROR_INVALID_PARAMETER,
              "FlsSetValue(0x%lX) err=%lu", (unsigned long)bad_idx[i], GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(FlsGetValue(bad_idx[i]) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "FlsGetValue(0x%lX) err=%lu", (unsigned long)bad_idx[i], GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!FlsFree(bad_idx[i]) && GetLastError() == ERROR_INVALID_PARAMETER,
              "FlsFree(0x%lX) err=%lu", (unsigned long)bad_idx[i], GetLastError());
    }
}

static void test_highres_timer_irtimer(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtQueryTimer_t pNtQueryTimer = (pNtQueryTimer_t)(void *)GetProcAddress(nt, "NtQueryTimer");
    CHECK(pNtQueryTimer != NULL, "NtQueryTimer export");
    if (!pNtQueryTimer) return;

    HANDLE hr = CreateWaitableTimerExW(NULL, NULL, 2 /* CREATE_WAITABLE_TIMER_HIGH_RESOLUTION */,
                                       TIMER_ALL_ACCESS);
    CHECK(hr != NULL, "CreateWaitableTimerExW high-res err=%lu", GetLastError());
    if (hr) {
        LARGE_INTEGER due;
        due.QuadPart = -36000000000LL; /* 1 hour */
        SetLastError(0xdeadbeef);
        CHECK(SetWaitableTimer(hr, &due, 0, NULL, NULL, FALSE) && GetLastError() == 0,
              "SetWaitableTimer(high-res) err=%lu", GetLastError());
        CHECK(CancelWaitableTimer(hr), "CancelWaitableTimer(high-res) err=%lu", GetLastError());

        /* Arm due immediately and verify it fires */
        due.QuadPart = -1;
        CHECK(SetWaitableTimer(hr, &due, 0, NULL, NULL, FALSE), "SetWaitableTimer(high-res now)");
        CHECK(WaitForSingleObject(hr, 2000) == WAIT_OBJECT_0, "WaitForSingleObject(high-res)");

        BYTE ti[16];
        ULONG ret = 0xCDCD;
        memset(ti, 0, sizeof ti);
        /* Class and length checks still precede handle object-type check */
        CHECK(pNtQueryTimer(hr, 1, ti, sizeof ti, &ret) == (NTSTATUS_)0xC0000003, "NtQueryTimer(hr, cls=1)");
        CHECK(pNtQueryTimer(hr, 0, ti, 4, &ret) == (NTSTATUS_)0xC0000004, "NtQueryTimer(hr, len=4)");
        /* Valid class & length -> STATUS_OBJECT_TYPE_MISMATCH on IRTimer */
        CHECK(pNtQueryTimer(hr, 0, ti, sizeof ti, &ret) == (NTSTATUS_)0xC0000024,
              "NtQueryTimer(hr) expected C0000024");
        CloseHandle(hr);
    }

    /* ANSI variant too */
    HANDLE hra = CreateWaitableTimerExA(NULL, NULL, 2 | 1 /* HIGH_RES | MANUAL_RESET */,
                                        SYNCHRONIZE | TIMER_QUERY_STATE);
    CHECK(hra != NULL, "CreateWaitableTimerExA high-res err=%lu", GetLastError());
    if (hra) {
        BYTE ti[16];
        CHECK(pNtQueryTimer(hra, 0, ti, sizeof ti, NULL) == (NTSTATUS_)0xC0000024,
              "NtQueryTimer(hra) expected C0000024");
        CloseHandle(hra);
    }

    /* Regular timer still succeeds in NtQueryTimer */
    HANDLE leg = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_MANUAL_RESET,
                                        SYNCHRONIZE | TIMER_QUERY_STATE);
    CHECK(leg != NULL, "CreateWaitableTimerExW legacy");
    if (leg) {
        BYTE ti[16];
        ULONG ret = 0;
        CHECK(pNtQueryTimer(leg, 0, ti, sizeof ti, &ret) == 0 && ret == 16,
              "NtQueryTimer(legacy) ret=%lu", (unsigned long)ret);
        CloseHandle(leg);
    }
}

static void test_iocp_and_nul(void)
{
    /* GetQueuedCompletionStatus zeroes *lpOverlapped even on invalid handle */
    DWORD bytes = 0xCDCDu;
    ULONG_PTR key = 0xCDCDu;
    OVERLAPPED *ov = (OVERLAPPED *)(ULONG_PTR)0x77;
    SetLastError(0);
    BOOL r = GetQueuedCompletionStatus(NULL, &bytes, &key, &ov, 0);
    CHECK(!r && GetLastError() == ERROR_INVALID_HANDLE && ov == NULL,
          "GQCS(NULL): r=%d err=%lu ov=%p", r, GetLastError(), (void *)ov);

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ov = (OVERLAPPED *)(ULONG_PTR)0x77;
    SetLastError(0);
    r = GetQueuedCompletionStatus(ev, &bytes, &key, &ov, 0);
    CHECK(!r && GetLastError() == ERROR_INVALID_HANDLE && ov == NULL,
          "GQCS(ev): r=%d err=%lu ov=%p", r, GetLastError(), (void *)ov);

    OVERLAPPED_ENTRY ent[2];
    ULONG got = 0xCDCDu;
    SetLastError(0);
    r = GetQueuedCompletionStatusEx(NULL, ent, 1, &got, 0, FALSE);
    CHECK(!r && GetLastError() == ERROR_INVALID_HANDLE && got == 0,
          "GQCSEx(NULL): r=%d err=%lu got=%lu", r, GetLastError(), (unsigned long)got);
    CloseHandle(ev);

    /* NUL opened with FILE_FLAG_OVERLAPPED binds to an IOCP once */
    HANDLE nul_ov = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(nul_ov != INVALID_HANDLE_VALUE, "CreateFileW(NUL, OVERLAPPED) err=%lu", GetLastError());
    if (nul_ov != INVALID_HANDLE_VALUE) {
        HANDLE p1 = CreateIoCompletionPort(nul_ov, NULL, 7, 0);
        CHECK(p1 != NULL, "CreateIoCompletionPort(NUL, NULL) err=%lu", GetLastError());
        HANDLE p2 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        SetLastError(0);
        HANDLE r2 = CreateIoCompletionPort(nul_ov, p2, 8, 0);
        CHECK(r2 == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "second bind NUL: r2=%p err=%lu", r2, GetLastError());
        if (p1) CloseHandle(p1);
        if (p2) CloseHandle(p2);
        CloseHandle(nul_ov);
    }

    /* NUL opened with FILE_FLAG_OVERLAPPED binds to an existing IOCP */
    HANDLE p_ex = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    HANDLE nul_ov2 = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (p_ex && nul_ov2 != INVALID_HANDLE_VALUE) {
        HANDLE res = CreateIoCompletionPort(nul_ov2, p_ex, 7, 0);
        CHECK(res == p_ex, "CreateIoCompletionPort(NUL, existing) res=%p err=%lu", res, GetLastError());
        SetLastError(0);
        CHECK(CreateIoCompletionPort(nul_ov2, p_ex, 8, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "re-bind NUL to existing err=%lu", GetLastError());
    }
    if (nul_ov2 != INVALID_HANDLE_VALUE) CloseHandle(nul_ov2);
    if (p_ex) CloseHandle(p_ex);

    /* Synchronous NUL still cannot bind */
    HANDLE nul_sync = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                  NULL, OPEN_EXISTING, 0, NULL);
    CHECK(nul_sync != INVALID_HANDLE_VALUE, "CreateFileW(NUL, sync)");
    if (nul_sync != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        CHECK(CreateIoCompletionPort(nul_sync, NULL, 7, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "sync NUL bind err=%lu", GetLastError());
        CloseHandle(nul_sync);
    }
}

static void test_job_limits_and_ui(void)
{
    HANDLE j = CreateJobObjectW(NULL, NULL);
    CHECK(j != NULL, "CreateJobObjectW");
    if (!j) return;

    JOBOBJECT_BASIC_LIMIT_INFORMATION bl;
    memset(&bl, 0, sizeof bl);
    bl.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_TIME | JOB_OBJECT_LIMIT_JOB_TIME;
    bl.PerProcessUserTimeLimit.QuadPart = 10000000LL;
    bl.PerJobUserTimeLimit.QuadPart = 20000000LL;
    CHECK(SetInformationJobObject(j, JobObjectBasicLimitInformation, &bl, sizeof bl),
          "SetInfo BasicLimit err=%lu", GetLastError());

    JOBOBJECT_BASIC_LIMIT_INFORMATION qbl;
    DWORD rl = 0;
    memset(&qbl, 0, sizeof qbl);
    CHECK(QueryInformationJobObject(j, JobObjectBasicLimitInformation, &qbl, sizeof qbl, &rl) &&
          rl == sizeof qbl &&
          qbl.LimitFlags == (JOB_OBJECT_LIMIT_PROCESS_TIME | JOB_OBJECT_LIMIT_JOB_TIME) &&
          qbl.PerProcessUserTimeLimit.QuadPart == 10000000LL &&
          qbl.PerJobUserTimeLimit.QuadPart == 20000000LL,
          "Query BasicLimit fl=0x%lX pt=%lld jt=%lld",
          (unsigned long)qbl.LimitFlags,
          (long long)qbl.PerProcessUserTimeLimit.QuadPart,
          (long long)qbl.PerJobUserTimeLimit.QuadPart);

    /* ExtendedLimit also reads back the time limits */
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION qel;
    memset(&qel, 0, sizeof qel);
    CHECK(QueryInformationJobObject(j, JobObjectExtendedLimitInformation, &qel, sizeof qel, &rl) &&
          qel.BasicLimitInformation.PerProcessUserTimeLimit.QuadPart == 10000000LL &&
          qel.BasicLimitInformation.PerJobUserTimeLimit.QuadPart == 20000000LL,
          "Query ExtendedLimit pt=%lld jt=%lld",
          (long long)qel.BasicLimitInformation.PerProcessUserTimeLimit.QuadPart,
          (long long)qel.BasicLimitInformation.PerJobUserTimeLimit.QuadPart);

    /* PRESERVE_JOB_TIME keeps JOB_TIME flag and PerJobUserTimeLimit while clearing PROCESS_TIME */
    memset(&bl, 0, sizeof bl);
    bl.LimitFlags = JOB_OBJECT_LIMIT_PRESERVE_JOB_TIME;
    CHECK(SetInformationJobObject(j, JobObjectBasicLimitInformation, &bl, sizeof bl),
          "SetInfo PRESERVE_JOB_TIME err=%lu", GetLastError());
    memset(&qbl, 0, sizeof qbl);
    CHECK(QueryInformationJobObject(j, JobObjectBasicLimitInformation, &qbl, sizeof qbl, &rl) &&
          qbl.LimitFlags == JOB_OBJECT_LIMIT_JOB_TIME &&
          qbl.PerProcessUserTimeLimit.QuadPart == 0 &&
          qbl.PerJobUserTimeLimit.QuadPart == 20000000LL,
          "PRESERVE_JOB_TIME fl=0x%lX pt=%lld jt=%lld",
          (unsigned long)qbl.LimitFlags,
          (long long)qbl.PerProcessUserTimeLimit.QuadPart,
          (long long)qbl.PerJobUserTimeLimit.QuadPart);

    /* Win11 26100 JOB_OBJECT_UILIMIT_ALL = 0x3FF */
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui = { 0x3FFu };
    CHECK(SetInformationJobObject(j, JobObjectBasicUIRestrictions, &ui, sizeof ui),
          "SetInfo UI 0x3FF err=%lu", GetLastError());
    ui.UIRestrictionsClass = 0;
    CHECK(QueryInformationJobObject(j, JobObjectBasicUIRestrictions, &ui, sizeof ui, &rl) &&
          rl == sizeof ui && ui.UIRestrictionsClass == 0x3FFu,
          "Query UI got=0x%lX", (unsigned long)ui.UIRestrictionsClass);
    ui.UIRestrictionsClass = 0x400u;
    SetLastError(0);
    CHECK(!SetInformationJobObject(j, JobObjectBasicUIRestrictions, &ui, sizeof ui) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "SetInfo UI 0x400 err=%lu", GetLastError());

    CloseHandle(j);
}

static void test_gdi_regions_paths_map_glyph(void)
{
    /* 1. OffsetRgn 28-bit signed coordinate space [-2^27, 2^27-1] */
    HRGN rg = CreateRectRgn(34, -1, 102, 19);
    RECT bx;
    CHECK(OffsetRgn(rg, 0x7FFFFFF, -0x8000000) == ERROR, "OffsetRgn overflow both");
    CHECK(GetRgnBox(rg, &bx) == SIMPLEREGION && bx.left == 34 && bx.top == -1 && bx.right == 102 && bx.bottom == 19,
          "OffsetRgn unchanged after overflow: %ld,%ld,%ld,%ld", bx.left, bx.top, bx.right, bx.bottom);
    CHECK(OffsetRgn(rg, 0, -0x8000000) == ERROR, "OffsetRgn overflow y");
    CHECK(GetRgnBox(rg, &bx) == SIMPLEREGION && bx.top == -1, "OffsetRgn y unchanged");
    /* Empty region shifted by large offset succeeds as NULLREGION */
    HRGN emp = CreateRectRgn(0, 0, 0, 0);
    CHECK(OffsetRgn(emp, 100, 0x7FFFFFF) == NULLREGION, "OffsetRgn empty");
    DeleteObject(emp);

    /* 2. GetRegionData short-buffer LastError (x64 ERROR_INVALID_PARAMETER, WoW64 unchanged) */
    DWORD need = GetRegionData(rg, 0, NULL);
    BYTE rbuf[64];
    CHECK(need == sizeof(RGNDATAHEADER) + sizeof(RECT), "GetRegionData need=%lu", (unsigned long)need);
    SetLastError(0);
    DWORD got = GetRegionData(rg, need - 8, (RGNDATA *)rbuf);
    DWORD err = GetLastError();
#ifdef _WIN64
    CHECK(got == 0 && err == ERROR_INVALID_PARAMETER, "GetRegionData short x64 got=%lu err=%lu", (unsigned long)got, (unsigned long)err);
#else
    CHECK(got == 0 && err == 0, "GetRegionData short x86 got=%lu err=%lu", (unsigned long)got, (unsigned long)err);
#endif
    DeleteObject(rg);

    /* 3. CreatePolygonRgn invalid count/mode sets ERROR_INVALID_PARAMETER */
    POINT poly[3] = { { 0, 0 }, { 10, 0 }, { 5, 10 } };
    SetLastError(0);
    CHECK(CreatePolygonRgn(poly, 1, ALTERNATE) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreatePolygonRgn(n=1) err=%lu", GetLastError());
    SetLastError(0);
    CHECK(CreatePolygonRgn(poly, 0, ALTERNATE) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreatePolygonRgn(n=0) err=%lu", GetLastError());
    SetLastError(0);
    CHECK(CreatePolygonRgn(poly, 3, 99) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreatePolygonRgn(mode=99) err=%lu", GetLastError());

    /* 4. ExtCreateRegion sheared bounds match integer scanline lattice */
    {
        union { RGNDATA rd; BYTE b[256]; } u;
        RECT rcs[3] = { { 0, 0, 10, 10 }, { 20, 0, 30, 5 }, { 0, 20, 5, 25 } };
        memset(&u, 0, sizeof u);
        u.rd.rdh.dwSize = sizeof(RGNDATAHEADER);
        u.rd.rdh.iType = RDH_RECTANGLES;
        u.rd.rdh.nCount = 3;
        u.rd.rdh.nRgnSize = sizeof rcs;
        memcpy(u.rd.Buffer, rcs, sizeof rcs);
        XFORM xf = { 1.0f, 0.5f, 0.25f, 1.0f, 3.5f, 2.25f };
        HRGN sr = ExtCreateRegion(&xf, sizeof(RGNDATAHEADER) + sizeof rcs, &u.rd);
        CHECK(sr != NULL && GetRgnBox(sr, &bx) == COMPLEXREGION &&
              bx.left == 5 && bx.top == 3 && bx.right == 35 && bx.bottom == 30,
              "ExtCreateRegion shear box=%ld,%ld,%ld,%ld", bx.left, bx.top, bx.right, bx.bottom);
        if (sr) DeleteObject(sr);
    }

    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    /* 5. Lazy MoveToEx in path + failed PolyBezierTo(2) -> 0 points */
    POINT bz2[2] = { { 10, 10 }, { 20, 20 } };
    CHECK(BeginPath(dc) && MoveToEx(dc, 5, 6, NULL), "BeginPath+MoveToEx");
    SetLastError(0);
    CHECK(!PolyBezierTo(dc, bz2, 2) && GetLastError() == ERROR_INVALID_PARAMETER, "PolyBezierTo(2)");
    CHECK(CloseFigure(dc) && EndPath(dc), "CloseFigure+EndPath");
    CHECK(GetPath(dc, NULL, NULL, 0) == 0, "GetPath empty after MoveToEx only: got %d", GetPath(dc, NULL, NULL, 0));

    /* Trailing MoveToEx adds no point and CloseFigure after it does not close the prior figure */
    CHECK(BeginPath(dc) && MoveToEx(dc, 0, 0, NULL) && LineTo(dc, 10, 0) && MoveToEx(dc, 50, 50, NULL) && CloseFigure(dc) && EndPath(dc),
          "trailing MoveToEx path");
    POINT pts[4];
    BYTE tys[4];
    int pn = GetPath(dc, pts, tys, 4);
    CHECK(pn == 2 && tys[0] == PT_MOVETO && tys[1] == PT_LINETO,
          "trailing MoveToEx GetPath n=%d ty=%u,%u", pn, pn > 0 ? tys[0] : 0, pn > 1 ? tys[1] : 0);

    /* 6. PathToRegion integer scanline lattice (y=8..48, not 7..47) */
    POINT bz3[3] = { { 12, 23 }, { 2, 3 }, { 30, 8 } };
    CHECK(BeginPath(dc) && MoveToEx(dc, 12, 8, NULL) && LineTo(dc, 42, 48) && LineTo(dc, 46, 24) &&
          PolyBezierTo(dc, bz3, 3) && CloseFigure(dc) && EndPath(dc), "pathbuild for PathToRegion");
    HRGN pr = PathToRegion(dc);
    CHECK(pr != NULL && GetRgnBox(pr, &bx) == COMPLEXREGION &&
          bx.left == 12 && bx.top == 8 && bx.right == 46 && bx.bottom == 48,
          "PathToRegion box=%ld,%ld,%ld,%ld", bx.left, bx.top, bx.right, bx.bottom);
    if (pr) DeleteObject(pr);

    /* 7. Fixed and isotropic map modes (Win11 96 DPI exact ratios & DPtoLP) */
    {
        POINT p[3] = { { 668, 508 }, { -256, 7 }, { 0, 0 } };
        SetMapMode(dc, MM_TWIPS);
        SetViewportOrgEx(dc, 1, 3, NULL);
        CHECK(DPtoLP(dc, p, 3) &&
              p[0].x == 10005 && p[0].y == -7575 && p[1].x == -3855 && p[1].y == -60 && p[2].x == -15 && p[2].y == 45,
              "MM_TWIPS DPtoLP: %ld,%ld %ld,%ld %ld,%ld", p[0].x, p[0].y, p[1].x, p[1].y, p[2].x, p[2].y);

        POINT p2[3] = { { 10, 755 }, { -424, 7 }, { 0, 0 } };
        SetMapMode(dc, MM_LOMETRIC);
        SetViewportOrgEx(dc, 5, 0, NULL);
        CHECK(DPtoLP(dc, p2, 3) &&
              p2[0].x == 13 && p2[0].y == -1998 && p2[1].x == -1135 && p2[1].y == -19 && p2[2].x == -13 && p2[2].y == 0,
              "MM_LOMETRIC DPtoLP: %ld,%ld %ld,%ld %ld,%ld", p2[0].x, p2[0].y, p2[1].x, p2[1].y, p2[2].x, p2[2].y);

        POINT p3[3] = { { 670, 853 }, { -385, 7 }, { 0, 0 } };
        SetMapMode(dc, MM_HIENGLISH);
        SetViewportOrgEx(dc, 6, 3, NULL);
        CHECK(LPtoDP(dc, p3, 3) &&
              p3[0].x == 70 && p3[0].y == -79 && p3[1].x == -31 && p3[1].y == 2 && p3[2].x == 6 && p3[2].y == 3,
              "MM_HIENGLISH LPtoDP: %ld,%ld %ld,%ld %ld,%ld", p3[0].x, p3[0].y, p3[1].x, p3[1].y, p3[2].x, p3[2].y);

        POINT p4[3] = { { 375, 387 }, { -243, 7 }, { 0, 0 } };
        SetMapMode(dc, MM_ISOTROPIC);
        SetWindowExtEx(dc, 44, 16, NULL);
        SetViewportExtEx(dc, -100, 22, NULL);
        SetViewportOrgEx(dc, 2, 2, NULL);
        CHECK(DPtoLP(dc, p4, 3) &&
              p4[0].x == -269 && p4[0].y == 280 && p4[1].x == 176 && p4[1].y == 4 && p4[2].x == 1 && p4[2].y == -1,
              "MM_ISOTROPIC 172 DPtoLP: %ld,%ld %ld,%ld %ld,%ld", p4[0].x, p4[0].y, p4[1].x, p4[1].y, p4[2].x, p4[2].y);

        POINT p5[3] = { { 119, 996 }, { -191, 7 }, { 0, 0 } };
        SetMapMode(dc, MM_ISOTROPIC);
        SetWindowExtEx(dc, 92, 94, NULL);
        SetViewportExtEx(dc, -100, 29, NULL);
        SetViewportOrgEx(dc, 2, 1, NULL);
        CHECK(DPtoLP(dc, p5, 3) &&
              p5[0].x == -384 && p5[0].y == 3225 && p5[1].x == 635 && p5[1].y == 20 && p5[2].x == 7 && p5[2].y == -3,
              "MM_ISOTROPIC 180 DPtoLP: %ld,%ld %ld,%ld %ld,%ld", p5[0].x, p5[0].y, p5[1].x, p5[1].y, p5[2].x, p5[2].y);

        SetMapMode(dc, MM_TEXT);
        SetViewportOrgEx(dc, 0, 0, NULL);
    }

    /* 8. GetGlyphOutlineW rejects unknown uFormat bits */
    {
        LOGFONTW lf;
        memset(&lf, 0, sizeof lf);
        lf.lfHeight = -16;
        wcscpy(lf.lfFaceName, L"Arial");
        HFONT hf = CreateFontIndirectW(&lf);
        HGDIOBJ of = hf ? SelectObject(dc, hf) : NULL;
        MAT2 m = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } };
        GLYPHMETRICS gm;
        static const UINT bad_fmt[] = { 7, 99, 0x200, 0x10 | GGO_BITMAP };
        for (int i = 0; i < 4; i++) {
            memset(&gm, 0, sizeof gm);
            SetLastError(0);
            DWORD r = GetGlyphOutlineW(dc, 'A', bad_fmt[i], &gm, 0, NULL, &m);
            CHECK(r == GDI_ERROR && GetLastError() == 0 && gm.gmBlackBoxX == 0 && gm.gmCellIncX == 0,
                  "GetGlyphOutlineW(fmt=0x%X) r=0x%lX err=%lu", bad_fmt[i], (unsigned long)r, GetLastError());
        }
        memset(&gm, 0, sizeof gm);
        CHECK(GetGlyphOutlineW(dc, 'A', GGO_METRICS | GGO_UNHINTED, &gm, 0, NULL, &m) != GDI_ERROR,
              "GetGlyphOutlineW valid GGO_METRICS|GGO_UNHINTED");
        if (of) SelectObject(dc, of);
        if (hf) DeleteObject(hf);
    }

    DeleteDC(dc);
}

int main(void)
{
    test_fls_unallocated();
    test_highres_timer_irtimer();
    test_iocp_and_nul();
    test_job_limits_and_ui();
    test_gdi_regions_paths_map_glyph();
    if (!fails) printf("WAVE_1113 OK\n");
    return fails ? 1 : 0;
}
