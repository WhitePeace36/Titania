/*
 * Wave 1168: P3 stub burn-down & missing real Win11 26100 exports across
 * atl.dll, vdmdbg.dll, legacy CRT (msvcirt.dll, msvcrt40.dll, msvcrt20.dll),
 * and msls31.dll (Microsoft Line Services 3.10 — all 79 exports).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static HMODULE load_dll(const WCHAR *name)
{
    HMODULE h = LoadLibraryW(name);
    CHECK(h != NULL, "LoadLibraryW(%ls) failed (err=%lu)", name, GetLastError());
    return h;
}

static void *get_sym(HMODULE h, const char *dll, const char *sym)
{
    void *p = h ? (void *)(uintptr_t)GetProcAddress(h, sym) : NULL;
    CHECK(p != NULL, "GetProcAddress(%s, %s) failed", dll, sym);
    return p;
}

/* ================================================================ 1. atl.dll */

typedef struct {
    UINT cbSize;
    HINSTANCE m_hInst;
    HINSTANCE m_hInstResource;
    HINSTANCE m_hInstTypeLib;
    void *m_pObjMap;
    LONG m_nLockCnt;
    HANDLE m_hHeap;
} TEST_ATL_MODULEW;

static void test_atl(void)
{
    HMODULE h = load_dll(L"atl.dll");
    if (!h) return;

    typedef LPDEVMODEA (WINAPI *pDevModeW2A)(LPDEVMODEA, const DEVMODEW *);
    typedef HRESULT (WINAPI *pSetErrInfo)(const CLSID *, LPCOLESTR, DWORD, LPCOLESTR, const IID *, HRESULT, HINSTANCE);
    typedef HRESULT (WINAPI *pUnregTL)(void *, LPCOLESTR);

    pDevModeW2A fW2A = (pDevModeW2A)get_sym(h, "atl", "AtlDevModeW2A");
    pSetErrInfo fErr = (pSetErrInfo)get_sym(h, "atl", "AtlSetErrorInfo");
    pUnregTL    fUTL = (pUnregTL)get_sym(h, "atl", "AtlModuleUnRegisterTypeLib");
    CHECK((void *)(uintptr_t)GetProcAddress(h, MAKEINTRESOURCEA(25)) == (void *)(uintptr_t)fErr, "atl ordinal #25 == AtlSetErrorInfo");
    CHECK((void *)(uintptr_t)GetProcAddress(h, MAKEINTRESOURCEA(29)) == (void *)(uintptr_t)fW2A, "atl ordinal #29 == AtlDevModeW2A");
    CHECK((void *)(uintptr_t)GetProcAddress(h, MAKEINTRESOURCEA(55)) == (void *)(uintptr_t)fUTL, "atl ordinal #55 == AtlModuleUnRegisterTypeLib");

    if (fW2A) {
        BYTE wbuf[sizeof(DEVMODEW) + 16];
        BYTE abuf[sizeof(DEVMODEA) + 16];
        memset(wbuf, 0, sizeof(wbuf));
        memset(abuf, 0xCC, sizeof(abuf));

        CHECK(fW2A(NULL, (const DEVMODEW *)wbuf) == NULL, "AtlDevModeW2A NULL dst");
        CHECK(fW2A((LPDEVMODEA)abuf, NULL) == NULL, "AtlDevModeW2A NULL src");

        DEVMODEW *dmw = (DEVMODEW *)wbuf;
        dmw->dmSize = 16; /* too small */
        CHECK(fW2A((LPDEVMODEA)abuf, dmw) == NULL, "AtlDevModeW2A tiny dmSize rejected");

        memset(wbuf, 0, sizeof(wbuf));
        wcscpy(dmw->dmDeviceName, L"TitaniaPrinter");
        dmw->dmSpecVersion = DM_SPECVERSION;
        dmw->dmDriverVersion = 0x0401;
        dmw->dmSize = sizeof(DEVMODEW);
        dmw->dmDriverExtra = 16;
        dmw->dmFields = DM_ORIENTATION | DM_PAPERSIZE | DM_FORMNAME | DM_BITSPERPEL;
        dmw->dmOrientation = DMORIENT_LANDSCAPE;
        dmw->dmPaperSize = DMPAPER_A4;
        wcscpy(dmw->dmFormName, L"A4Form");
        dmw->dmLogPixels = 96;
        dmw->dmBitsPerPel = 32;
        dmw->dmPelsWidth = 1920;
        dmw->dmPelsHeight = 1080;
        for (int i = 0; i < 16; i++) wbuf[sizeof(DEVMODEW) + i] = (BYTE)(0xA0 + i);

        LPDEVMODEA dma = fW2A((LPDEVMODEA)abuf, dmw);
        CHECK(dma == (LPDEVMODEA)abuf, "AtlDevModeW2A returned dst");
        CHECK(dma->dmSize == sizeof(DEVMODEA), "AtlDevModeW2A dmSize=%u", dma->dmSize);
        CHECK(dma->dmDriverExtra == 16, "AtlDevModeW2A dmDriverExtra=%u", dma->dmDriverExtra);
        CHECK(strcmp((const char *)dma->dmDeviceName, "TitaniaPrinter") == 0, "AtlDevModeW2A device name");
        CHECK(strcmp((const char *)dma->dmFormName, "A4Form") == 0, "AtlDevModeW2A form name");
        CHECK(dma->dmOrientation == DMORIENT_LANDSCAPE && dma->dmPaperSize == DMPAPER_A4, "AtlDevModeW2A orientation/paper");
        CHECK(dma->dmLogPixels == 96 && dma->dmBitsPerPel == 32 && dma->dmPelsWidth == 1920, "AtlDevModeW2A tail fields");
        CHECK(memcmp(abuf + sizeof(DEVMODEA), wbuf + sizeof(DEVMODEW), 16) == 0, "AtlDevModeW2A driver extra bytes");
    }

    if (fErr) {
        CoInitialize(NULL);
        static const GUID clsid = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
        static const GUID iid   = { 0x22334455, 0x6677, 0x8899, { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02 } };

        HRESULT hr = fErr(&clsid, L"ATL wave 1168 error", 42, L"help1168.chm", &iid, E_FAIL, NULL);
        CHECK(hr == E_FAIL, "AtlSetErrorInfo returned E_FAIL (got 0x%lx)", (unsigned long)hr);

        IErrorInfo *pei = NULL;
        CHECK(GetErrorInfo(0, &pei) == S_OK && pei != NULL, "GetErrorInfo after AtlSetErrorInfo");
        if (pei) {
            BSTR desc = NULL, help = NULL;
            DWORD ctx = 0;
            GUID got_iid;
            memset(&got_iid, 0, sizeof(got_iid));
            CHECK(pei->lpVtbl->GetDescription(pei, &desc) == S_OK && desc && wcscmp(desc, L"ATL wave 1168 error") == 0,
                  "IErrorInfo::GetDescription");
            CHECK(pei->lpVtbl->GetHelpFile(pei, &help) == S_OK && help && wcscmp(help, L"help1168.chm") == 0,
                  "IErrorInfo::GetHelpFile");
            CHECK(pei->lpVtbl->GetHelpContext(pei, &ctx) == S_OK && ctx == 42, "IErrorInfo::GetHelpContext=%lu", (unsigned long)ctx);
            CHECK(pei->lpVtbl->GetGUID(pei, &got_iid) == S_OK && memcmp(&got_iid, &iid, sizeof(GUID)) == 0, "IErrorInfo::GetGUID");
            if (desc) SysFreeString(desc);
            if (help) SysFreeString(help);
            pei->lpVtbl->Release(pei);
        }

        /* hRes == 0 defaults to DISP_E_EXCEPTION */
        CHECK(fErr(&clsid, L"zero hr", 0, NULL, &iid, 0, NULL) == DISP_E_EXCEPTION, "AtlSetErrorInfo(hRes=0) -> DISP_E_EXCEPTION");
        /* NULL desc falls back to FormatMessageW cleanly */
        CHECK(fErr(&clsid, NULL, 0, NULL, &iid, E_INVALIDARG, NULL) == E_INVALIDARG, "AtlSetErrorInfo(NULL desc) -> E_INVALIDARG");
        CoUninitialize();
    }

    if (fUTL) {
        CHECK(fUTL(NULL, NULL) == E_INVALIDARG, "AtlModuleUnRegisterTypeLib(NULL) -> E_INVALIDARG");
        TEST_ATL_MODULEW mod;
        memset(&mod, 0, sizeof(mod));
        mod.cbSize = sizeof(mod);
        mod.m_hInst = GetModuleHandleW(NULL);
        mod.m_hInstTypeLib = GetModuleHandleW(NULL);
        HRESULT hr = fUTL(&mod, NULL);
        CHECK(hr == TYPE_E_CANTLOADLIBRARY, "AtlModuleUnRegisterTypeLib(no tlb) -> TYPE_E_CANTLOADLIBRARY (0x%lx)", (unsigned long)hr);
    }
}

/* ================================================================ 2. vdmdbg.dll */

#pragma pack(push, 4)
typedef struct {
    DWORD  dwSize;
    char   szModule[10];
    HANDLE hModule;
    WORD   wcUsage;
    char   szExePath[256];
    WORD   wNext;
} TEST_VDM_MODULEENTRY;

typedef struct {
    DWORD  dwSize;
    DWORD  dwAddress;
    DWORD  dwBlockSize;
    HANDLE hBlock;
    WORD   wcLock;
    WORD   wcPageLock;
    WORD   wFlags;
    BOOL   wHeapPresent;
    HANDLE hOwner;
    WORD   wType;
    WORD   wData;
    DWORD  dwNext;
    DWORD  dwNextAlt;
} TEST_VDM_GLOBALENTRY;
#pragma pack(pop)

static BOOL WINAPI dummy_task_enum_ex(DWORD tid, WORD hmod, WORD htask, LPSTR mod, LPSTR file, LPARAM lp)
{
    (void)tid; (void)hmod; (void)htask; (void)mod; (void)file; (void)lp;
    return FALSE;
}

static void test_vdmdbg(void)
{
    HMODULE h = load_dll(L"vdmdbg.dll");
    if (!h) return;

    typedef INT   (WINAPI *pEnumTaskEx)(DWORD, void *, LPARAM);
    typedef BOOL  (WINAPI *pBreakThread)(HANDLE, HANDLE);
    typedef ULONG (WINAPI *pGetPtr)(HANDLE, HANDLE, WORD, DWORD, BOOL);
    typedef BOOL  (WINAPI *pGetCtx)(HANDLE, void *);
    typedef BOOL  (WINAPI *pSetCtx)(HANDLE, const void *);
    typedef BOOL  (WINAPI *pGetSel)(HANDLE, HANDLE, WORD, void *);
    typedef BOOL  (WINAPI *pGlob)(HANDLE, HANDLE, void *, WORD, void *, void *);
    typedef BOOL  (WINAPI *pMod)(HANDLE, HANDLE, void *, void *, void *);
    typedef BOOL  (WINAPI *pProcExc)(void *);
    typedef BOOL  (WINAPI *pStart)(DWORD, char *, WORD);
    typedef BOOL  (WINAPI *pTerm)(DWORD, WORD);

    pEnumTaskEx  fEnumEx   = (pEnumTaskEx)get_sym(h, "vdmdbg", "VDMEnumTaskWOWEx");
    pBreakThread fBreak    = (pBreakThread)get_sym(h, "vdmdbg", "VDMBreakThread");
    pGetPtr      fGetPtr   = (pGetPtr)get_sym(h, "vdmdbg", "VDMGetPointer");
    pGetCtx      fGetCtx   = (pGetCtx)get_sym(h, "vdmdbg", "VDMGetThreadContext");
    pSetCtx      fSetCtx   = (pSetCtx)get_sym(h, "vdmdbg", "VDMSetThreadContext");
    pGetSel      fGetSel   = (pGetSel)get_sym(h, "vdmdbg", "VDMGetThreadSelectorEntry");
    pGlob        fGFirst   = (pGlob)get_sym(h, "vdmdbg", "VDMGlobalFirst");
    pGlob        fGNext    = (pGlob)get_sym(h, "vdmdbg", "VDMGlobalNext");
    pMod         fMFirst   = (pMod)get_sym(h, "vdmdbg", "VDMModuleFirst");
    pMod         fMNext    = (pMod)get_sym(h, "vdmdbg", "VDMModuleNext");
    pProcExc     fProcExc  = (pProcExc)get_sym(h, "vdmdbg", "VDMProcessException");
    pStart       fStart    = (pStart)get_sym(h, "vdmdbg", "VDMStartTaskInWOW");
    pTerm        fTerm     = (pTerm)get_sym(h, "vdmdbg", "VDMTerminateTaskWOW");

    HANDLE hp = GetCurrentProcess();
    HANDLE ht = GetCurrentThread();
    DWORD pid = GetCurrentProcessId();

    SetLastError(0);
    CHECK(fEnumEx(0, (void *)dummy_task_enum_ex, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "VDMEnumTaskWOWEx pid=0");
    SetLastError(0);
    CHECK(fEnumEx(pid, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "VDMEnumTaskWOWEx NULL fp");
    CHECK(fEnumEx(pid, (void *)dummy_task_enum_ex, 0) == 0, "VDMEnumTaskWOWEx valid pid");

    SetLastError(0);
    CHECK(!fBreak(NULL, ht) && GetLastError() == ERROR_INVALID_HANDLE, "VDMBreakThread NULL hProc");
    SetLastError(0);
    CHECK(!fBreak(hp, ht) && GetLastError() == ERROR_NOT_SUPPORTED, "VDMBreakThread valid handles");

    SetLastError(0);
    CHECK(fGetPtr(NULL, ht, 0, 0, TRUE) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "VDMGetPointer NULL hProc");
    SetLastError(0);
    CHECK(fGetPtr(hp, ht, 0x10, 0, TRUE) == 0 && GetLastError() == ERROR_NOT_SUPPORTED, "VDMGetPointer valid handles");

    BYTE ctxbuf[256];
    memset(ctxbuf, 0, sizeof(ctxbuf));
    SetLastError(0);
    CHECK(!fGetCtx(NULL, ctxbuf) && GetLastError() == ERROR_INVALID_HANDLE, "VDMGetThreadContext NULL hThread");
    SetLastError(0);
    CHECK(!fGetCtx(ht, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "VDMGetThreadContext NULL ctx");
    SetLastError(0);
    CHECK(!fGetCtx(ht, ctxbuf) && GetLastError() == ERROR_NOT_SUPPORTED, "VDMGetThreadContext valid");

    SetLastError(0);
    CHECK(!fSetCtx(NULL, ctxbuf) && GetLastError() == ERROR_INVALID_HANDLE, "VDMSetThreadContext NULL hThread");
    SetLastError(0);
    CHECK(!fSetCtx(ht, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "VDMSetThreadContext NULL ctx");
    SetLastError(0);
    CHECK(!fSetCtx(ht, ctxbuf) && GetLastError() == ERROR_NOT_SUPPORTED, "VDMSetThreadContext valid");

    BYTE sel[8];
    memset(sel, 0xFF, sizeof(sel));
    SetLastError(0);
    CHECK(!fGetSel(NULL, ht, 0, sel) && GetLastError() == ERROR_INVALID_HANDLE, "VDMGetThreadSelectorEntry NULL hProc");
    SetLastError(0);
    CHECK(!fGetSel(hp, ht, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "VDMGetThreadSelectorEntry NULL out");
    SetLastError(0);
    CHECK(!fGetSel(hp, ht, 0x1F, sel) && GetLastError() == ERROR_NOT_SUPPORTED && sel[0] == 0 && sel[7] == 0,
          "VDMGetThreadSelectorEntry valid zeroes out");

    TEST_VDM_GLOBALENTRY ge;
    memset(&ge, 0, sizeof(ge));
    SetLastError(0);
    CHECK(!fGFirst(NULL, ht, &ge, 0, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "VDMGlobalFirst NULL hProc");
    SetLastError(0);
    CHECK(!fGFirst(hp, ht, &ge, 0, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "VDMGlobalFirst bad dwSize");
    ge.dwSize = sizeof(ge);
    SetLastError(0);
    CHECK(!fGFirst(hp, ht, &ge, 99, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "VDMGlobalFirst bad wFlags");
    SetLastError(0);
    CHECK(!fGFirst(hp, ht, &ge, 0, NULL, NULL) && GetLastError() == ERROR_NO_MORE_FILES, "VDMGlobalFirst valid");
    SetLastError(0);
    CHECK(!fGNext(hp, ht, &ge, 0, NULL, NULL) && GetLastError() == ERROR_NO_MORE_FILES, "VDMGlobalNext valid");

    TEST_VDM_MODULEENTRY me;
    memset(&me, 0, sizeof(me));
    SetLastError(0);
    CHECK(!fMFirst(NULL, ht, &me, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "VDMModuleFirst NULL hProc");
    SetLastError(0);
    CHECK(!fMFirst(hp, ht, &me, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "VDMModuleFirst bad dwSize");
    me.dwSize = sizeof(me);
    SetLastError(0);
    CHECK(!fMFirst(hp, ht, &me, NULL, NULL) && GetLastError() == ERROR_NO_MORE_FILES, "VDMModuleFirst valid");
    SetLastError(0);
    CHECK(!fMNext(hp, ht, &me, NULL, NULL) && GetLastError() == ERROR_NO_MORE_FILES, "VDMModuleNext valid");

    DEBUG_EVENT dbg_ev;
    memset(&dbg_ev, 0, sizeof(dbg_ev));
    SetLastError(0);
    CHECK(!fProcExc(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "VDMProcessException NULL");
    dbg_ev.dwDebugEventCode = EXCEPTION_DEBUG_EVENT;
    dbg_ev.u.Exception.ExceptionRecord.ExceptionCode = 0x40000005u; /* STATUS_VDM_EVENT */
    SetLastError(0);
    CHECK(!fProcExc(&dbg_ev) && GetLastError() == ERROR_NOT_SUPPORTED, "VDMProcessException STATUS_VDM_EVENT");

    char cmd[] = "notepad.exe";
    SetLastError(0);
    CHECK(!fStart(0, cmd, SW_SHOW) && GetLastError() == ERROR_INVALID_PARAMETER, "VDMStartTaskInWOW pid=0");
    SetLastError(0);
    CHECK(!fStart(pid, NULL, SW_SHOW) && GetLastError() == ERROR_INVALID_PARAMETER, "VDMStartTaskInWOW NULL cmd");
    SetLastError(0);
    CHECK(!fStart(pid, cmd, SW_SHOW) && GetLastError() == ERROR_NOT_SUPPORTED, "VDMStartTaskInWOW valid");

    SetLastError(0);
    CHECK(!fTerm(0, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "VDMTerminateTaskWOW pid=0");
    SetLastError(0);
    CHECK(!fTerm(pid, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "VDMTerminateTaskWOW htask=0");
    SetLastError(0);
    CHECK(!fTerm(pid, 1) && GetLastError() == ERROR_NOT_SUPPORTED, "VDMTerminateTaskWOW valid");
}

/* ================================================================ 3. Legacy CRT */

static void test_legacy_crt(void)
{
    HMODULE hirt = load_dll(L"msvcirt.dll");
    if (hirt) {
        typedef void (__cdecl *pDummy)(void);
        pDummy fDummy = (pDummy)get_sym(hirt, "msvcirt", "__dummy_export");
        if (fDummy) fDummy();
    }

#ifndef _WIN64
    const WCHAR *dlls[2] = { L"msvcrt40.dll", L"msvcrt20.dll" };
    const char *names[2] = { "msvcrt40", "msvcrt20" };
    for (int i = 0; i < 2; i++) {
        HMODULE h = load_dll(dlls[i]);
        if (!h) continue;
        typedef void *(__attribute__((thiscall)) *pDelDtor)(void *, unsigned);
        pDelDtor fVec = (pDelDtor)get_sym(h, names[i], "??_EIostream_init@@QAEPAXI@Z");
        pDelDtor fSca = (pDelDtor)get_sym(h, names[i], "??_GIostream_init@@QAEPAXI@Z");
        if (fSca) {
            char obj = 0;
            CHECK(fSca(NULL, 0) == NULL, "%s scalar dtor NULL", names[i]);
            CHECK(fSca(&obj, 0) == &obj, "%s scalar dtor stack", names[i]);
        }
        if (fVec) {
            struct { INT_PTR count; char elems[4]; } arr;
            arr.count = 3;
            memset(arr.elems, 0, sizeof(arr.elems));
            CHECK(fVec(NULL, 0) == NULL, "%s vector dtor NULL", names[i]);
            CHECK(fVec(&arr.elems[0], 0) == &arr.elems[0], "%s vector dtor scalar mode", names[i]);
            CHECK(fVec(&arr.elems[0], 2) == &arr.count, "%s vector dtor array mode", names[i]);
        }
    }
#endif
}

/* ================================================================ 4. msls31.dll */

typedef LONG LSERR;
typedef LONG LSCP;
typedef DWORD LSTFLOW;

typedef struct { LONG u, v; } LSPOINTUV;
typedef struct { DWORD dxpInch, dypInch, dxrInch, dyrInch; } LSDEVRES;
typedef struct { LONG dvAscent, dvDescent, dvMultiLineHeight; } LSHEIGHTS;
typedef struct { LSHEIGHTS heightsRef, heightsPres; LONG dur; } OBJDIM;
typedef struct {
    DWORD cb;
    LSCP  cpLim;
    DWORD dcpDepend;
    LSCP  cpLimToContinue;
    LONG  dvpAscent, dvpDescent, dvpMultiLineHeight;
    LONG  dvrAscent, dvrDescent, dvrMultiLineHeight;
    LONG  vaAdvance, dur, dup;
    DWORD endr;
    BOOL  fAdvanced, fForcedBreak, fTabInMarginExLine;
} LSLINFO;
typedef struct {
    void     *plssubl;
    LSCP      cpFirstSubline;
    DWORD     dcpSubline;
    LSTFLOW   lstflowSubline;
    LSPOINTUV pointUvStartSubline;
    LSPOINTUV pointUvStartObj;
    void     *pdobj;
    LSCP      cpFirstObj;
    DWORD     dcpObj;
    void     *plsrun;
    LONG      dupObj, dupRun;
    LSHEIGHTS heightsPresObj, heightsPresRun;
} LSQOUT;
typedef struct {
    LSCP      cpStartCell, cpEndCell;
    LSPOINTUV pointUvStartCell;
    LONG      dupCell;
    DWORD     cCharsInCell, cGlyphsInCell;
    void     *pdobj;
    BOOL      fGrouped;
} LSTEXTCELL;
typedef struct { DWORD dcp; LONG urTab; DWORD ktab; WCHAR wchCharTab; } LSTABINFO;

static void test_msls31(void)
{
    HMODULE h = load_dll(L"msls31.dll");
    if (!h) return;

    static const char *const all_79[] = {
        "LsAppendRunToCurrentSubline", "LsCompressSubline", "LsCreateContext", "LsCreateLine",
        "LsCreateSubline", "LsDestroyContext", "LsDestroyLine", "LsDestroySubline",
        "LsDisplayLine", "LsDisplaySubline", "LsEnumLine", "LsEnumSubline",
        "LsExpandSubline", "LsFetchAppendToCurrentSubline", "LsFetchAppendToCurrentSublineResume",
        "LsFindNextBreakSubline", "LsFindPrevBreakSubline", "LsFinishCurrentSubline",
        "LsForceBreakSubline", "LsGetHihLsimethods", "LsGetLineDur", "LsGetMinDurBreaks",
        "LsGetReverseLsimethods", "LsGetRubyLsimethods", "LsGetSpecialEffectsSubline",
        "LsGetTatenakayokoLsimethods", "LsGetWarichuLsimethods", "LsLwMultDivR",
        "LsMatchPresSubline", "LsModifyLineHeight", "LsPointUV2FromPointUV1", "LsPointXYFromPointUV",
        "LsQueryCpPpointSubline", "LsQueryFLineEmpty", "LsQueryLineCpPpoint", "LsQueryLineDup",
        "LsQueryLinePointPcp", "LsQueryPointPcpSubline", "LsQueryTextCellDetails",
        "LsResetRMInCurrentSubline", "LsSetBreakSubline", "LsSetBreaking", "LsSetCompression",
        "LsSetDoc", "LsSetExpansion", "LsSetModWidthPairs", "LsSqueezeSubline", "LsTruncateSubline",
        "LsdnDistribute", "LsdnFinishByOneChar", "LsdnFinishByPen", "LsdnFinishBySubline",
        "LsdnFinishDelete", "LsdnFinishDeleteAll", "LsdnFinishRegular", "LsdnFinishRegularAddAdvancePen",
        "LsdnGetCurTabInfo", "LsdnGetDup", "LsdnGetFormatDepth", "LsdnModifyParaEnding",
        "LsdnQueryObjDimRange", "LsdnQueryPenNode", "LsdnResetObjDim", "LsdnResetPenNode",
        "LsdnResolvePrevTab", "LsdnSetAbsBaseLine", "LsdnSetRigidDup", "LsdnSkipCurTab",
        "LsdnSubmitSublines", "LssbFDoneDisplay", "LssbFDonePresSubline", "LssbFIsSublineEmpty",
        "LssbGetDupSubline", "LssbGetDurTrailInSubline", "LssbGetDurTrailWithPensInSubline",
        "LssbGetNumberDnodesInSubline", "LssbGetObjDimSubline", "LssbGetPlsrunsFromSubline",
        "LssbGetVisibleDcpInSubline"
    };
    CHECK(sizeof(all_79) / sizeof(all_79[0]) == 79, "msls31 list has 79 exports");
    for (size_t i = 0; i < sizeof(all_79) / sizeof(all_79[0]); i++)
        get_sym(h, "msls31", all_79[i]);

    /* 1. Math & geometry */
    typedef LONG  (WINAPI *pMultDiv)(LONG, LONG, LONG);
    typedef LSERR (WINAPI *pXYFromUV)(const POINT *, LSTFLOW, const LSPOINTUV *, POINT *);
    typedef LSERR (WINAPI *pUV2FromUV1)(LSTFLOW, const LSPOINTUV *, const LSPOINTUV *, LSTFLOW, LSPOINTUV *);

    pMultDiv   fMultDiv = (pMultDiv)get_sym(h, "msls31", "LsLwMultDivR");
    pXYFromUV  fXY      = (pXYFromUV)get_sym(h, "msls31", "LsPointXYFromPointUV");
    pUV2FromUV1 fUV2    = (pUV2FromUV1)get_sym(h, "msls31", "LsPointUV2FromPointUV1");

    CHECK(fMultDiv(10, 3, 2) == 15, "LsLwMultDivR(10,3,2)=%ld", (long)fMultDiv(10, 3, 2));
    CHECK(fMultDiv(-10, 3, 2) == -15, "LsLwMultDivR(-10,3,2)");
    CHECK(fMultDiv(1, 1, 2) == 1, "LsLwMultDivR(1,1,2) rounds half away");
    CHECK(fMultDiv(5, 5, 0) == 0, "LsLwMultDivR div by 0 safe");

    POINT org = { 100, 200 }, out_xy = { 0, 0 };
    LSPOINTUV uv = { 30, 10 }, uv0 = { 0, 0 }, uv_out = { 0, 0 };
    CHECK(fXY(&org, 0, &uv, NULL) == -3, "LsPointXYFromPointUV NULL out -> -3");
    CHECK(fXY(&org, 9, &uv, &out_xy) == -1, "LsPointXYFromPointUV bad lstflow -> -1");
    /* Win11 26100 LSTFLOW: 0=ES, 1=EN, 2=SE, 3=SW, 4=WS, 5=WN, 6=NE, 7=NW (+v = ascent = -y for ES/WS) (#7003) */
    CHECK(fXY(&org, 0 /* ES */, &uv, &out_xy) == 0 && out_xy.x == 130 && out_xy.y == 190, "LsPointXYFromPointUV ES");
    CHECK(fXY(&org, 4 /* WS */, &uv, &out_xy) == 0 && out_xy.x == 70 && out_xy.y == 190, "LsPointXYFromPointUV WS");
    CHECK(fXY(&org, 3 /* SW */, &uv, &out_xy) == 0 && out_xy.x == 110 && out_xy.y == 230, "LsPointXYFromPointUV SW");
    CHECK(fUV2(0 /* ES */, &uv0, &uv, 2 /* SE */, &uv_out) == 0 && uv_out.u == -10 && uv_out.v == -30, "LsPointUV2FromPointUV1 ES->SE");
    CHECK(fUV2(0 /* ES */, &uv0, &uv, 4 /* WS */, &uv_out) == 0 && uv_out.u == -30 && uv_out.v == 10, "LsPointUV2FromPointUV1 ES->WS");
    CHECK(fUV2(0, &uv0, &uv, 0, NULL) == -3, "LsPointUV2FromPointUV1 NULL out -> -3");

    /* 2. Built-in installed object method getters */
    typedef LSERR (WINAPI *pGetMethods)(void *);
    const char *method_getters[5] = {
        "LsGetHihLsimethods", "LsGetReverseLsimethods", "LsGetRubyLsimethods",
        "LsGetTatenakayokoLsimethods", "LsGetWarichuLsimethods"
    };
    for (int i = 0; i < 5; i++) {
        pGetMethods fn = (pGetMethods)get_sym(h, "msls31", method_getters[i]);
        void *tbl[23];
        memset(tbl, 0, sizeof(tbl));
        CHECK(fn(NULL) == -3, "%s(NULL) -> -3", method_getters[i]);
        CHECK(fn(tbl) == 0, "%s(tbl) -> 0", method_getters[i]);
        for (int j = 0; j < 23; j++) CHECK(tbl[j] != NULL, "%s slot %d non-NULL", method_getters[i], j);
        if (i == 0) {
            typedef LSERR (WINAPI *pCreateIls)(void *, void *, const void *, DWORD, void **);
            typedef LSERR (WINAPI *pDestroyIls)(void *);
            typedef LSERR (WINAPI *pSetDocIls)(void *, const void *);
            typedef LSERR (WINAPI *pCreateLn)(void *, void **);
            typedef LSERR (WINAPI *pDestroyLn)(void *);
            void *ils = NULL, *ln = NULL;
            struct { uint32_t magic; DWORD id; } fake_ils = { 0x494C534Fu, 1 };
            struct { uint32_t magic; void *ils; } fake_ln = { 0x4C4E4F42u, NULL };
            CHECK(((pDestroyIls)tbl[1])(&fake_ils) == -1 && fake_ils.magic == 0x494C534Fu, "Hih DestroyILSObj rejects forged guest ptr");
            CHECK(((pSetDocIls)tbl[2])(&fake_ils, NULL) == -1, "Hih SetDoc rejects forged guest ptr");
            CHECK(((pCreateLn)tbl[3])(&fake_ils, &ln) == -1 && ln == NULL, "Hih CreateLNObj rejects forged guest ptr");
            CHECK(((pDestroyLn)tbl[4])(&fake_ln) == -1 && fake_ln.magic == 0x4C4E4F42u, "Hih DestroyLNObj rejects forged guest ptr");
            CHECK(((pCreateIls)tbl[0])(NULL, NULL, NULL, 1, &ils) == 0 && ils != NULL, "Hih CreateILSObj");
            CHECK(((pSetDocIls)tbl[2])(ils, NULL) == 0, "Hih SetDoc valid");
            CHECK(((pCreateLn)tbl[3])(ils, &ln) == 0 && ln != NULL, "Hih CreateLNObj");
            CHECK(((pDestroyLn)tbl[4])(ln) == 0, "Hih DestroyLNObj");
            CHECK(((pDestroyLn)tbl[4])(ln) == -1, "Hih DestroyLNObj double-free rejected");
            CHECK(((pDestroyIls)tbl[1])(ils) == 0, "Hih DestroyILSObj");
            CHECK(((pDestroyIls)tbl[1])(ils) == -1, "Hih DestroyILSObj double-free rejected");
        }
    }

    /* 3. Context, Doc, Subline, Dnode & Line full lifecycle */
    typedef LSERR (WINAPI *pCreateCtx)(const void *, void **);
    typedef LSERR (WINAPI *pDestroyCtx)(void *);
    typedef LSERR (WINAPI *pSetDoc)(void *, BOOL, BOOL, const LSDEVRES *);
    typedef LSERR (WINAPI *pCreateSub)(void *, LSCP, LONG, LSTFLOW, BOOL);
    typedef LSERR (WINAPI *pFinishSub)(void *, void **);
    typedef LSERR (WINAPI *pDestroySub)(void *);
    typedef LSERR (WINAPI *pGetDepth)(void *, DWORD *);
    typedef LSERR (WINAPI *pFinishReg)(void *, DWORD, void *, void *, const OBJDIM *);
    typedef LSERR (WINAPI *pFinishPen)(void *, DWORD, void *, void *, LONG, LONG, LONG);
    typedef LSERR (WINAPI *pFetchApp)(void *, DWORD, const void *, DWORD, BOOL *, DWORD *, void **, void **, OBJDIM *);
    typedef LSERR (WINAPI *pSetRigid)(void *, void *, LONG);
    typedef LSERR (WINAPI *pGetDupDn)(void *, void *, LONG *);
    typedef LSERR (WINAPI *pGetTab)(void *, LSTABINFO *);
    typedef LSERR (WINAPI *pSubBool)(void *, BOOL *);
    typedef LSERR (WINAPI *pSubDword)(void *, DWORD *);
    typedef LSERR (WINAPI *pSubLong)(void *, LONG *);
    typedef LSERR (WINAPI *pMatchPres)(void *);
    typedef LSERR (WINAPI *pDispSub)(void *, const POINT *, UINT, const RECT *);
    typedef LSERR (WINAPI *pCreateLine)(void *, LSCP, LONG, const void *, DWORD, DWORD, void *, DWORD *, LSLINFO *, void **);
    typedef LSERR (WINAPI *pDestroyLine)(void *, void *);
    typedef LSERR (WINAPI *pQueryLineDup)(void *, LONG *, LONG *, LONG *, LONG *, LONG *);
    typedef LSERR (WINAPI *pQueryLineCp)(void *, LSCP, DWORD, LSQOUT *, DWORD *, LSTEXTCELL *);

    pCreateCtx    fCreateCtx  = (pCreateCtx)get_sym(h, "msls31", "LsCreateContext");
    pDestroyCtx   fDestroyCtx = (pDestroyCtx)get_sym(h, "msls31", "LsDestroyContext");
    pSetDoc       fSetDoc     = (pSetDoc)get_sym(h, "msls31", "LsSetDoc");
    pCreateSub    fCreateSub  = (pCreateSub)get_sym(h, "msls31", "LsCreateSubline");
    pFinishSub    fFinishSub  = (pFinishSub)get_sym(h, "msls31", "LsFinishCurrentSubline");
    pDestroySub   fDestroySub = (pDestroySub)get_sym(h, "msls31", "LsDestroySubline");
    pGetDepth     fGetDepth   = (pGetDepth)get_sym(h, "msls31", "LsdnGetFormatDepth");
    pFinishReg    fFinishReg  = (pFinishReg)get_sym(h, "msls31", "LsdnFinishRegular");
    pFinishPen    fFinishPen  = (pFinishPen)get_sym(h, "msls31", "LsdnFinishByPen");
    pFetchApp     fFetchApp   = (pFetchApp)get_sym(h, "msls31", "LsFetchAppendToCurrentSubline");
    pSetRigid     fSetRigid   = (pSetRigid)get_sym(h, "msls31", "LsdnSetRigidDup");
    pGetDupDn     fGetDupDn   = (pGetDupDn)get_sym(h, "msls31", "LsdnGetDup");
    pGetTab       fGetTab     = (pGetTab)get_sym(h, "msls31", "LsdnGetCurTabInfo");
    pSubBool      fSubEmpty   = (pSubBool)get_sym(h, "msls31", "LssbFIsSublineEmpty");
    pSubBool      fSubPres    = (pSubBool)get_sym(h, "msls31", "LssbFDonePresSubline");
    pSubBool      fSubDisp    = (pSubBool)get_sym(h, "msls31", "LssbFDoneDisplay");
    pSubDword     fSubCnt     = (pSubDword)get_sym(h, "msls31", "LssbGetNumberDnodesInSubline");
    pSubDword     fSubDcp     = (pSubDword)get_sym(h, "msls31", "LssbGetVisibleDcpInSubline");
    pSubLong      fSubDup     = (pSubLong)get_sym(h, "msls31", "LssbGetDupSubline");
    pMatchPres    fMatchPres  = (pMatchPres)get_sym(h, "msls31", "LsMatchPresSubline");
    pDispSub      fDispSub    = (pDispSub)get_sym(h, "msls31", "LsDisplaySubline");
    pCreateLine   fCreateLine = (pCreateLine)get_sym(h, "msls31", "LsCreateLine");
    pDestroyLine  fDestroyLine= (pDestroyLine)get_sym(h, "msls31", "LsDestroyLine");
    pQueryLineDup fQueryDup   = (pQueryLineDup)get_sym(h, "msls31", "LsQueryLineDup");
    pQueryLineCp  fQueryCp    = (pQueryLineCp)get_sym(h, "msls31", "LsQueryLineCpPpoint");

    DWORD dummy_ci = 1;
    void *ctx = NULL;
    CHECK(fCreateCtx(NULL, &ctx) == -1, "LsCreateContext(NULL, &ctx) -> -1");
    CHECK(fCreateCtx(&dummy_ci, NULL) == -3, "LsCreateContext(ci, NULL) -> -3");
    CHECK(fCreateCtx(&dummy_ci, &ctx) == 0 && ctx != NULL, "LsCreateContext valid");

    LSDEVRES zero_res = { 0, 0, 0, 0 }, good_res = { 96, 96, 96, 96 };
    CHECK(fSetDoc(ctx, TRUE, TRUE, &zero_res) == -7, "LsSetDoc zero devres -> -7");
    CHECK(fSetDoc(ctx, TRUE, TRUE, &good_res) == 0, "LsSetDoc valid 96dpi");

    DWORD depth = 99;
    CHECK(fGetDepth(ctx, &depth) == 0 && depth == 0, "LsdnGetFormatDepth initial == 0");
    CHECK(fCreateSub(ctx, 10, 500, 0, TRUE) == 0, "LsCreateSubline");
    CHECK(fGetDepth(ctx, &depth) == 0 && depth == 1, "LsdnGetFormatDepth == 1");

    OBJDIM dim;
    memset(&dim, 0, sizeof(dim));
    dim.dur = 120;
    dim.heightsRef.dvAscent = 14;
    dim.heightsPres.dvAscent = 14;
    CHECK(fFinishReg(ctx, 5, (void *)(uintptr_t)0x1234, (void *)(uintptr_t)0x5678, &dim) == 0, "LsdnFinishRegular");
    CHECK(fFinishPen(ctx, 1, NULL, NULL, 20, 0, 0) == 0, "LsdnFinishByPen");

    BOOL fetch_ok = FALSE;
    DWORD fmtr = 99;
    void *dn1 = NULL, *dn2 = NULL;
    OBJDIM fdim;
    memset(&fdim, 0, sizeof(fdim));
    CHECK(fFetchApp(ctx, 4, NULL, 0, &fetch_ok, &fmtr, &dn1, &dn2, &fdim) == 0 && fetch_ok && dn1 != NULL,
          "LsFetchAppendToCurrentSubline");
    CHECK(fSetRigid(ctx, dn1, 77) == 0, "LsdnSetRigidDup");
    LONG got_dup = 0;
    CHECK(fGetDupDn(ctx, dn1, &got_dup) == 0 && got_dup == 77, "LsdnGetDup == 77 (got %ld)", (long)got_dup);

    LSTABINFO ti;
    CHECK(fGetTab(ctx, &ti) == -25, "LsdnGetCurTabInfo when no tab -> -25");

    void *sub = NULL;
    CHECK(fFinishSub(ctx, &sub) == 0 && sub != NULL, "LsFinishCurrentSubline");
    CHECK(fGetDepth(ctx, &depth) == 0 && depth == 0, "LsdnGetFormatDepth back to 0");

    BOOL b = TRUE;
    DWORD cnt = 0, dcp = 0;
    LONG sdup = 0;
    CHECK(fSubEmpty(sub, &b) == 0 && !b, "LssbFIsSublineEmpty == FALSE");
    CHECK(fSubCnt(sub, &cnt) == 0 && cnt == 3, "LssbGetNumberDnodesInSubline == 3 (got %lu)", (unsigned long)cnt);
    CHECK(fSubDcp(sub, &dcp) == 0 && dcp == 10, "LssbGetVisibleDcpInSubline == 10 (got %lu)", (unsigned long)dcp);
    CHECK(fSubDup(sub, &sdup) == 0 && sdup == 217, "LssbGetDupSubline == 217 (got %ld)", (long)sdup);

    CHECK(fSubPres(sub, &b) == 0 && !b, "LssbFDonePresSubline before MatchPres");
    CHECK(fMatchPres(sub) == 0, "LsMatchPresSubline");
    CHECK(fSubPres(sub, &b) == 0 && b, "LssbFDonePresSubline after MatchPres");

    CHECK(fSubDisp(sub, &b) == 0 && !b, "LssbFDoneDisplay before DisplaySubline");
    CHECK(fDispSub(sub, &org, 0, NULL) == 0, "LsDisplaySubline");
    CHECK(fSubDisp(sub, &b) == 0 && b, "LssbFDoneDisplay after DisplaySubline");
    /* Context cannot be destroyed while finished subline is still alive */
    CHECK(fDestroyCtx(ctx) == -10, "LsDestroyContext while finished subline active -> -10");
    CHECK(fDestroySub(sub) == 0, "LsDestroySubline");
    CHECK(fDestroySub(sub) == -41, "LsDestroySubline double-free -> -41");

    LSLINFO linfo;
    memset(&linfo, 0, sizeof(linfo));
    void *line = NULL;
    DWORD n_actual = 99;
    CHECK(fCreateLine(ctx, 0, 800, NULL, 0, 0, NULL, &n_actual, &linfo, &line) == 0 && line != NULL && n_actual == 0,
          "LsCreateLine valid");
    CHECK(fDestroyCtx(ctx) == -10, "LsDestroyContext while line active -> -10");

    LONG ds = -1, dl = -1, dt = -1, dmin = -1, dmax = -1;
    CHECK(fQueryDup(line, &ds, &dl, &dt, &dmin, &dmax) == 0 && ds == 0 && dl == 0, "LsQueryLineDup");
    LSQOUT qout[2];
    LSTEXTCELL tcell;
    DWORD qdepth = 0;
    CHECK(fQueryCp(line, 0, 2, qout, &qdepth, &tcell) == 0 && qdepth == 1, "LsQueryLineCpPpoint");

    CHECK(fDestroyLine(ctx, line) == 0, "LsDestroyLine");
    CHECK(fDestroyLine(ctx, line) == -5, "LsDestroyLine double-free -> -5");
    CHECK(fDestroyCtx(ctx) == 0, "LsDestroyContext");
    CHECK(fDestroyCtx(ctx) == -4, "LsDestroyContext double-free -> -4");
}

int main(void)
{
    test_atl();
    test_vdmdbg();
    test_legacy_crt();
    test_msls31();
    if (g_fails) {
        fprintf(stderr, "WAVE_1168 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1168 OK\n");
    return 0;
}
