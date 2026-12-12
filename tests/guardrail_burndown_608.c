/* Regression tests for Topic 608 guardrail burndown:
 *  1. GlobalLock undersized-handle bounds checks (GDI BS_DIBPATTERN, ole32 HGlobalLockBytes).
 *  2. Exported WINAPI functions accepting const GUID * with NULL checks (refguid-null-ub).
 *  3. Live file symlink read-only target preservation (rev-601 L2-R: SHFileOperation, scrrun FSO,
 *     cmd del/rd, advpack DelNode).
 *  4. Smoke checks for committed/reserved CreateFileMapping (tt_fd_fill) and locale-independent INI hex parse.
 *  5. tt_fd_fill leaves a page that is backed already alone (the lock hint page's mtime).
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <shellapi.h>
#include <shlwapi.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#ifndef SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
#define SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE 0x2
#endif

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

/* ---- 1. GlobalLock undersized-handle bounds checks ---- */
static void test_globallock_bounds(void)
{
    /* 1a. GDI CreateBrushIndirect(BS_DIBPATTERN) with undersized HGLOBALs */
    {
        HGLOBAL h4 = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 4);
        CHECK(h4 != NULL, "GlobalAlloc(4) failed");
        if (h4) {
            LOGBRUSH lb = { BS_DIBPATTERN, DIB_RGB_COLORS, (ULONG_PTR)h4 };
            SetLastError(0);
            HBRUSH br = CreateBrushIndirect(&lb);
            CHECK(br == NULL, "CreateBrushIndirect(4-byte DIB) unexpectedly succeeded");
            if (br) DeleteObject(br);
            br = CreateDIBPatternBrush(h4, DIB_RGB_COLORS);
            CHECK(br == NULL, "CreateDIBPatternBrush(4-byte DIB) unexpectedly succeeded");
            if (br) DeleteObject(br);
            GlobalFree(h4);
        }

        /* 40-byte header claiming 100x100x32bpp (needs 40040 bytes) */
        HGLOBAL h40 = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(BITMAPINFOHEADER));
        CHECK(h40 != NULL, "GlobalAlloc(40) failed");
        if (h40) {
            BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)GlobalLock(h40);
            bih->biSize = sizeof(BITMAPINFOHEADER);
            bih->biWidth = 100;
            bih->biHeight = 100;
            bih->biPlanes = 1;
            bih->biBitCount = 32;
            bih->biCompression = BI_RGB;
            GlobalUnlock(h40);

            LOGBRUSH lb = { BS_DIBPATTERN, DIB_RGB_COLORS, (ULONG_PTR)h40 };
            SetLastError(0);
            HBRUSH br = CreateBrushIndirect(&lb);
            CHECK(br == NULL, "CreateBrushIndirect(truncated 100x100 DIB) unexpectedly succeeded");
            if (br) DeleteObject(br);
            br = CreateDIBPatternBrush(h40, DIB_RGB_COLORS);
            CHECK(br == NULL, "CreateDIBPatternBrush(truncated 100x100 DIB) unexpectedly succeeded");
            if (br) DeleteObject(br);
            GlobalFree(h40);
        }

        /* 12-byte BITMAPCOREHEADER claiming 16x16x24bpp with no pixel data */
        HGLOBAL h12 = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(BITMAPCOREHEADER));
        CHECK(h12 != NULL, "GlobalAlloc(12) failed");
        if (h12) {
            BITMAPCOREHEADER *bch = (BITMAPCOREHEADER *)GlobalLock(h12);
            bch->bcSize = sizeof(BITMAPCOREHEADER);
            bch->bcWidth = 16;
            bch->bcHeight = 16;
            bch->bcPlanes = 1;
            bch->bcBitCount = 24;
            GlobalUnlock(h12);

            LOGBRUSH lb = { BS_DIBPATTERN, DIB_RGB_COLORS, (ULONG_PTR)h12 };
            HBRUSH br = CreateBrushIndirect(&lb);
            CHECK(br == NULL, "CreateBrushIndirect(truncated COREHEADER DIB) unexpectedly succeeded");
            if (br) DeleteObject(br);
            br = CreateDIBPatternBrush(h12, DIB_RGB_COLORS);
            CHECK(br == NULL, "CreateDIBPatternBrush(truncated COREHEADER DIB) unexpectedly succeeded");
            if (br) DeleteObject(br);
            GlobalFree(h12);
        }

        /* Valid 2x2x32bpp packed DIB (40 + 16 = 56 bytes) must still succeed */
        HGLOBAL hok = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(BITMAPINFOHEADER) + 16);
        CHECK(hok != NULL, "GlobalAlloc(56) failed");
        if (hok) {
            BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)GlobalLock(hok);
            bih->biSize = sizeof(BITMAPINFOHEADER);
            bih->biWidth = 2;
            bih->biHeight = 2;
            bih->biPlanes = 1;
            bih->biBitCount = 32;
            bih->biCompression = BI_RGB;
            GlobalUnlock(hok);

            LOGBRUSH lb = { BS_DIBPATTERN, DIB_RGB_COLORS, (ULONG_PTR)hok };
            HBRUSH br = CreateBrushIndirect(&lb);
            CHECK(br != NULL, "CreateBrushIndirect(valid 2x2x32 DIB) failed err=%lu", (unsigned long)GetLastError());
            if (br) DeleteObject(br);
            br = CreateDIBPatternBrush(hok, DIB_RGB_COLORS);
            CHECK(br != NULL, "CreateDIBPatternBrush(valid 2x2x32 DIB) failed err=%lu", (unsigned long)GetLastError());
            if (br) DeleteObject(br);
            GlobalFree(hok);
        }
    }

    /* 1b. ole32 HGlobalLockBytes::ReadAt / WriteAt after external GlobalReAlloc shrink */
    {
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 64);
        CHECK(hg != NULL, "GlobalAlloc(64) failed");
        ILockBytes *lb = NULL;
        HRESULT hr = CreateILockBytesOnHGlobal(hg, FALSE, &lb);
        CHECK(hr == S_OK && lb != NULL, "CreateILockBytesOnHGlobal failed hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && lb) {
            BYTE src[64];
            for (int i = 0; i < 64; i++) src[i] = (BYTE)(0xA0 + (i & 0x3F));
            ULARGE_INTEGER off;
            ULONG put = 0, got = 0;
            off.QuadPart = 0;
            CHECK(ILockBytes_WriteAt(lb, off, src, 64, &put) == S_OK && put == 64, "WriteAt(64) failed");

            /* Externally shrink HGLOBAL behind HGlobalLockBytes's cached size */
            HGLOBAL hg2 = GlobalReAlloc(hg, 8, GMEM_MOVEABLE);
            CHECK(hg2 != NULL, "GlobalReAlloc(8) failed");
            if (hg2) hg = hg2;

            BYTE dst[64];
            memset(dst, 0xCC, sizeof(dst));
            off.QuadPart = 0;
            hr = ILockBytes_ReadAt(lb, off, dst, 64, &got);
            CHECK(hr == S_OK && got <= 8, "ReadAt after shrink hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            CHECK(got > 0 && memcmp(dst, src, got) == 0, "ReadAt prefix mismatch after shrink");

            off.QuadPart = 16;
            got = 99;
            hr = ILockBytes_ReadAt(lb, off, dst, 16, &got);
            CHECK(hr == S_OK && got == 0, "ReadAt past shrunk end hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

            /* WriteAt past shrunk HGLOBAL must grow backing block safely without OOB and sync Stat().cbSize */
            const BYTE tail[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            off.QuadPart = 16;
            put = 0;
            hr = ILockBytes_WriteAt(lb, off, tail, 8, &put);
            CHECK(hr == S_OK && put == 8, "WriteAt after shrink hr=0x%08lx put=%lu", (unsigned long)hr, (unsigned long)put);
            STATSTG st;
            memset(&st, 0, sizeof(st));
            hr = ILockBytes_Stat(lb, &st, STATFLAG_NONAME);
            CHECK(hr == S_OK && st.cbSize.QuadPart == 24, "Stat after shrink+WriteAt hr=0x%08lx cbSize=%llu",
                  (unsigned long)hr, (unsigned long long)st.cbSize.QuadPart);

            memset(dst, 0x55, sizeof(dst));
            off.QuadPart = 0;
            got = 0;
            hr = ILockBytes_ReadAt(lb, off, dst, 24, &got);
            CHECK(hr == S_OK && got == 24, "ReadAt after regrow hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            CHECK(memcmp(dst + 16, tail, 8) == 0, "ReadAt tail mismatch after regrow");
            for (int i = 8; i < 16; i++) {
                CHECK(dst[i] == 0, "gap byte %d not zero (got 0x%02x)", i, dst[i]);
            }

            ILockBytes_Release(lb);
        }
        if (hg) GlobalFree(hg);
    }
}

/* ---- 2. NULL-GUID WINAPI export calls (refguid-null-ub) ---- */
static void test_null_guid_exports(void)
{
    void *sentinel = (void *)(uintptr_t)0x12345678u;
    void *out = sentinel;
    int dummy[16] = { 0 };
    static const GUID clsid_qa = { 0xA07034FD, 0x6CAA, 0x4954, { 0xAC, 0x3F, 0x97, 0xA2, 0x72, 0x16, 0xF9, 0x8A } };

    /* ole32.dll */
    HMODULE h_ole32 = LoadLibraryA("ole32.dll");
    CHECK(h_ole32 != NULL, "LoadLibrary(ole32) failed");
    if (h_ole32) {
        HRESULT (WINAPI *pCoGetObjectContext)(const GUID *, void **) =
            (void *)GetProcAddress(h_ole32, "CoGetObjectContext");
        HRESULT (WINAPI *pCoGetCallContext)(const GUID *, void **) =
            (void *)GetProcAddress(h_ole32, "CoGetCallContext");
        HRESULT (WINAPI *pCoGetObject)(LPCWSTR, void *, const GUID *, void **) =
            (void *)GetProcAddress(h_ole32, "CoGetObject");
        HRESULT (WINAPI *pRoGetAgileReference)(int, const GUID *, IUnknown *, void **) =
            (void *)GetProcAddress(h_ole32, "RoGetAgileReference");

        if (pCoGetObjectContext) {
            out = sentinel;
            CHECK(pCoGetObjectContext(NULL, &out) == E_INVALIDARG && out == NULL,
                  "CoGetObjectContext(NULL) failed");
        }
        if (pCoGetCallContext) {
            out = sentinel;
            CHECK(pCoGetCallContext(NULL, &out) == E_INVALIDARG && out == NULL,
                  "CoGetCallContext(NULL) failed");
        }
        if (pCoGetObject) {
            out = sentinel;
            CHECK(pCoGetObject(L"new:{00000000-0000-0000-0000-000000000000}", NULL, NULL, &out) == E_INVALIDARG && out == NULL,
                  "CoGetObject(NULL iid) failed");
        }
        if (pRoGetAgileReference) {
            out = sentinel;
            CHECK(pRoGetAgileReference(0, NULL, (IUnknown *)dummy, &out) == E_INVALIDARG && out == NULL,
                  "RoGetAgileReference(NULL iid) failed");
        }
    }

    /* shlwapi.dll */
    HMODULE h_shlwapi = LoadLibraryA("shlwapi.dll");
    CHECK(h_shlwapi != NULL, "LoadLibrary(shlwapi) failed");
    if (h_shlwapi) {
        HRESULT (WINAPI *pQISearch)(void *, const QITAB *, const GUID *, void **) =
            (void *)GetProcAddress(h_shlwapi, "QISearch");
        HRESULT (WINAPI *pAssocCreate)(GUID, const GUID *, void **) =
            (void *)GetProcAddress(h_shlwapi, "AssocCreate");
        static const QITAB empty_tab[1] = { { NULL, 0 } };
        if (pQISearch) {
            out = sentinel;
            CHECK(pQISearch(dummy, empty_tab, NULL, &out) == E_INVALIDARG && out == NULL,
                  "QISearch(NULL iid) failed");
            out = sentinel;
            CHECK(pQISearch(NULL, empty_tab, &IID_IUnknown, &out) == E_INVALIDARG && out == NULL,
                  "QISearch(NULL self) failed");
        }
        if (pAssocCreate) {
            out = sentinel;
            CHECK(pAssocCreate(clsid_qa, NULL, &out) == E_INVALIDARG && out == NULL,
                  "AssocCreate(NULL iid) failed");
        }
    }

    /* oleaut32.dll */
    HMODULE h_oleaut = LoadLibraryA("oleaut32.dll");
    CHECK(h_oleaut != NULL, "LoadLibrary(oleaut32) failed");
    if (h_oleaut) {
        HRESULT (WINAPI *pGetRecordInfoFromGuids)(const GUID *, ULONG, ULONG, LCID, const GUID *, void **) =
            (void *)GetProcAddress(h_oleaut, "GetRecordInfoFromGuids");
        if (pGetRecordInfoFromGuids) {
            out = sentinel;
            CHECK(pGetRecordInfoFromGuids(NULL, 1, 0, 0, &IID_IUnknown, &out) == E_INVALIDARG && out == NULL,
                  "GetRecordInfoFromGuids(NULL lib) failed");
            out = sentinel;
            CHECK(pGetRecordInfoFromGuids(&IID_IUnknown, 1, 0, 0, NULL, &out) == E_INVALIDARG && out == NULL,
                  "GetRecordInfoFromGuids(NULL type) failed");
        }
    }

    /* rpcrt4.dll */
    HMODULE h_rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(h_rpc != NULL, "LoadLibrary(rpcrt4) failed");
    if (h_rpc) {
        HRESULT (WINAPI *pStubQI)(void *, const GUID *, void **) =
            (void *)GetProcAddress(h_rpc, "CStdStubBuffer_QueryInterface");
        void *(WINAPI *pStubSupp)(void *, const GUID *) =
            (void *)GetProcAddress(h_rpc, "CStdStubBuffer_IsIIDSupported");
        HRESULT (WINAPI *pProxyQI)(void *, const GUID *, void **) =
            (void *)GetProcAddress(h_rpc, "IUnknown_QueryInterface_Proxy");
        HRESULT (WINAPI *pNdrGco)(const GUID *, const GUID *, void **, const void *, const GUID *, void *) =
            (void *)GetProcAddress(h_rpc, "NdrDllGetClassObject");

        if (pStubQI) {
            out = sentinel;
            CHECK(pStubQI(dummy, NULL, &out) == E_INVALIDARG && out == NULL,
                  "CStdStubBuffer_QueryInterface(NULL iid) failed");
        }
        if (pStubSupp) {
            CHECK(pStubSupp(dummy, NULL) == NULL,
                  "CStdStubBuffer_IsIIDSupported(NULL iid) failed");
        }
        if (pProxyQI) {
            out = sentinel;
            CHECK(pProxyQI(NULL, NULL, &out) == E_INVALIDARG && out == NULL,
                  "IUnknown_QueryInterface_Proxy(NULL, NULL) failed");
            out = sentinel;
            CHECK(pProxyQI(dummy, NULL, &out) == E_INVALIDARG && out == NULL,
                  "IUnknown_QueryInterface_Proxy(dummy, NULL) failed");
        }
        if (pNdrGco) {
            out = sentinel;
            CHECK(pNdrGco(NULL, &IID_IUnknown, &out, dummy, NULL, dummy) == E_INVALIDARG && out == NULL,
                  "NdrDllGetClassObject(NULL clsid) failed");
            out = sentinel;
            CHECK(pNdrGco(&IID_IUnknown, NULL, &out, dummy, NULL, dummy) == E_INVALIDARG && out == NULL,
                  "NdrDllGetClassObject(NULL iid) failed");
        }
    }

    /* netprofm.dll & taskschd.dll */
    static const char *const gco_dlls[2] = { "netprofm.dll", "taskschd.dll" };
    for (int i = 0; i < 2; i++) {
        HMODULE hm = LoadLibraryA(gco_dlls[i]);
        CHECK(hm != NULL, "LoadLibrary(%s) failed", gco_dlls[i]);
        if (hm) {
            HRESULT (WINAPI *pGco)(const GUID *, const GUID *, void **) =
                (void *)GetProcAddress(hm, "DllGetClassObject");
            CHECK(pGco != NULL, "%s!DllGetClassObject missing", gco_dlls[i]);
            if (pGco) {
                out = sentinel;
                CHECK(pGco(NULL, &IID_IUnknown, &out) == E_INVALIDARG && out == NULL,
                      "%s!DllGetClassObject(NULL clsid) failed", gco_dlls[i]);
                out = sentinel;
                CHECK(pGco(&IID_IUnknown, NULL, &out) == E_INVALIDARG && out == NULL,
                      "%s!DllGetClassObject(NULL iid) failed", gco_dlls[i]);
            }
        }
    }

    /* mfplat.dll, evr.dll, mf.dll */
    HMODULE h_mfplat = LoadLibraryA("mfplat.dll");
    CHECK(h_mfplat != NULL, "LoadLibrary(mfplat) failed");
    if (h_mfplat) {
        HRESULT (WINAPI *pAllocEx)(const GUID *, void **) =
            (void *)GetProcAddress(h_mfplat, "MFCreateVideoSampleAllocatorEx");
        HRESULT (WINAPI *pDxgiBuf)(const GUID *, IUnknown *, UINT, BOOL, void **) =
            (void *)GetProcAddress(h_mfplat, "MFCreateDXGISurfaceBuffer");
        HRESULT (WINAPI *pRegLocal)(IUnknown *, const GUID *, LPCWSTR, UINT32, UINT32, const void *, UINT32, const void *) =
            (void *)GetProcAddress(h_mfplat, "MFTRegisterLocal");
        HRESULT (WINAPI *pRegClsid)(const GUID *, const GUID *, LPCWSTR, UINT32, UINT32, const void *, UINT32, const void *) =
            (void *)GetProcAddress(h_mfplat, "MFTRegisterLocalByCLSID");

        if (pAllocEx) {
            out = sentinel;
            CHECK(pAllocEx(NULL, &out) == E_INVALIDARG && out == NULL, "MFCreateVideoSampleAllocatorEx(NULL) failed");
        }
        if (pDxgiBuf) {
            out = sentinel;
            CHECK(pDxgiBuf(NULL, (IUnknown *)dummy, 0, FALSE, &out) == E_INVALIDARG && out == NULL,
                  "MFCreateDXGISurfaceBuffer(NULL) failed");
        }
        if (pRegLocal) {
            CHECK(pRegLocal((IUnknown *)dummy, NULL, L"t", 0, 0, NULL, 0, NULL) == E_INVALIDARG,
                  "MFTRegisterLocal(NULL category) failed");
        }
        if (pRegClsid) {
            CHECK(pRegClsid(NULL, &IID_IUnknown, L"t", 0, 0, NULL, 0, NULL) == E_INVALIDARG,
                  "MFTRegisterLocalByCLSID(NULL clsid) failed");
            CHECK(pRegClsid(&IID_IUnknown, NULL, L"t", 0, 0, NULL, 0, NULL) == E_INVALIDARG,
                  "MFTRegisterLocalByCLSID(NULL category) failed");
        }
    }

    HMODULE h_evr = LoadLibraryA("evr.dll");
    CHECK(h_evr != NULL, "LoadLibrary(evr) failed");
    if (h_evr) {
        HRESULT (WINAPI *pAlloc)(const GUID *, void **) =
            (void *)GetProcAddress(h_evr, "MFCreateVideoSampleAllocator");
        if (pAlloc) {
            out = sentinel;
            CHECK(pAlloc(NULL, &out) == E_INVALIDARG && out == NULL, "MFCreateVideoSampleAllocator(NULL) failed");
        }
    }

    HMODULE h_mf = LoadLibraryA("mf.dll");
    CHECK(h_mf != NULL, "LoadLibrary(mf) failed");
    if (h_mf) {
        HRESULT (WINAPI *pGetSvc)(IUnknown *, const GUID *, const GUID *, void **) =
            (void *)GetProcAddress(h_mf, "MFGetService");
        HRESULT (WINAPI *pCreateVR)(const GUID *, void **) =
            (void *)GetProcAddress(h_mf, "MFCreateVideoRenderer");
        if (pGetSvc) {
            out = sentinel;
            CHECK(pGetSvc((IUnknown *)dummy, NULL, &IID_IUnknown, &out) == E_INVALIDARG && out == NULL,
                  "MFGetService(NULL service) failed");
            out = sentinel;
            CHECK(pGetSvc((IUnknown *)dummy, &IID_IUnknown, NULL, &out) == E_INVALIDARG && out == NULL,
                  "MFGetService(NULL iid) failed");
        }
        if (pCreateVR) {
            out = sentinel;
            CHECK(pCreateVR(NULL, &out) == E_INVALIDARG && out == NULL, "MFCreateVideoRenderer(NULL) failed");
        }
    }

    /* d3dcompiler_47.dll */
    HMODULE h_d3dc = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(h_d3dc != NULL, "LoadLibrary(d3dcompiler_47) failed");
    if (h_d3dc) {
        HRESULT (WINAPI *pReflLib)(const void *, SIZE_T, const GUID *, void **) =
            (void *)GetProcAddress(h_d3dc, "D3DReflectLibrary");
        if (pReflLib) {
            BYTE buf64[64] = { 0 };
            out = sentinel;
            CHECK(pReflLib(buf64, sizeof(buf64), NULL, &out) == E_INVALIDARG && out == NULL,
                  "D3DReflectLibrary(NULL iid) failed");
        }
    }
}

/* ---- 3. L2-R live file symlink RO-clear fallback ---- */
DEFINE_GUID(CLSID_Fso608, 0x0D43FE01, 0xF093, 0x11CF, 0x89, 0x40, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28);
DEFINE_GUID(IID_Fso3_608, 0x2A0B9D10, 0x4B87, 0x11D3, 0xA9, 0x7A, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F);

static void write_small(const char *path, const char *data)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(h, data, (DWORD)strlen(data), &w, NULL);
        CloseHandle(h);
    }
}

static void run_cmd_line(const char *cmdline)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    char buf[1024];
    snprintf(buf, sizeof(buf), "C:\\windows\\system32\\cmd.exe /c %s", cmdline);
    if (CreateProcessA(NULL, buf, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 15000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
}

static void test_live_symlink_ro_fallback(void)
{
    char tmp[MAX_PATH], root[MAX_PATH * 2], target[MAX_PATH * 3], sub[MAX_PATH * 3], lnk[MAX_PATH * 3];
    DWORD n = GetTempPathA(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathA failed");
    if (!n) return;

    snprintf(root, sizeof(root), "%stt_guard608_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(root, NULL);
    snprintf(target, sizeof(target), "%s\\target.txt", root);
    snprintf(sub, sizeof(sub), "%s\\sub", root);
    snprintf(lnk, sizeof(lnk), "%s\\sub\\lnk.txt", root);

    write_small(target, "keep-me-ro");
    CHECK(SetFileAttributesA(target, FILE_ATTRIBUTE_READONLY), "SetFileAttributes(RO) on target failed");
    CreateDirectoryA(sub, NULL);

    /* Create live file symlink sub\lnk.txt -> ..\target.txt and make sub read-only so unlink fails
     * (exercises the failed-DeleteFileW fallback path in L2-R without touching target's RO bit). */
    CHECK(CreateSymbolicLinkA(lnk, "..\\target.txt", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE),
          "CreateSymbolicLinkA failed err=%lu", (unsigned long)GetLastError());

    /* Verify target keeps FILE_ATTRIBUTE_READONLY even when DeleteFile fails on live file symlink
     * across SHFileOperation, scrrun FSO, cmd del/rd, and advpack DelNode. */
    SetFileAttributesA(sub, FILE_ATTRIBUTE_READONLY);

    /* 3a. SHFileOperation FO_DELETE on symlink inside read-only dir */
    {
        char from[MAX_PATH * 4];
        memset(from, 0, sizeof(from));
        strcpy(from, lnk);
        SHFILEOPSTRUCTA op;
        memset(&op, 0, sizeof(op));
        op.wFunc = FO_DELETE;
        op.pFrom = from;
        op.fFlags = FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
        SHFileOperationA(&op);
        CHECK((GetFileAttributesA(target) & FILE_ATTRIBUTE_READONLY) != 0,
              "SHFileOperation cleared target RO bit through live file symlink");
    }

    /* 3b. scrrun FileSystemObject::DeleteFile(lnk, VARIANT_TRUE) */
    if (GetFileAttributesA(lnk) == INVALID_FILE_ATTRIBUTES) {
        SetFileAttributesA(sub, FILE_ATTRIBUTE_NORMAL);
        CreateSymbolicLinkA(lnk, "..\\target.txt", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE);
        SetFileAttributesA(sub, FILE_ATTRIBUTE_READONLY);
    }
    {
        IUnknown *fso = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_Fso608, NULL, CLSCTX_INPROC_SERVER, &IID_Fso3_608, (void **)&fso);
        CHECK(hr == S_OK && fso != NULL, "CoCreateInstance(FSO) failed hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && fso) {
            WCHAR wlnk[MAX_PATH];
            MultiByteToWideChar(CP_ACP, 0, lnk, -1, wlnk, MAX_PATH);
            BSTR b = SysAllocString(wlnk);
            ((HRESULT (WINAPI *)(void *, BSTR, VARIANT_BOOL))(*(void ***)fso)[23])(fso, b, VARIANT_TRUE);
            SysFreeString(b);
            IUnknown_Release(fso);
            CHECK((GetFileAttributesA(target) & FILE_ATTRIBUTE_READONLY) != 0,
                  "FSO::DeleteFile cleared target RO bit through live file symlink");
        }
    }

    /* 3c. advpack DelNodeA on symlink */
    if (GetFileAttributesA(lnk) == INVALID_FILE_ATTRIBUTES) {
        SetFileAttributesA(sub, FILE_ATTRIBUTE_NORMAL);
        CreateSymbolicLinkA(lnk, "..\\target.txt", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE);
        SetFileAttributesA(sub, FILE_ATTRIBUTE_READONLY);
    }
    {
        HMODULE h_adv = LoadLibraryA("advpack.dll");
        HRESULT (WINAPI *pDelNode)(LPCSTR, DWORD) = h_adv ? (void *)GetProcAddress(h_adv, "DelNodeA") : NULL;
        CHECK(pDelNode != NULL, "advpack!DelNodeA missing");
        if (pDelNode) {
            pDelNode(lnk, 0);
            CHECK((GetFileAttributesA(target) & FILE_ATTRIBUTE_READONLY) != 0,
                  "DelNodeA cleared target RO bit through live file symlink");
        }
    }

    /* 3d. cmd del /f /q and rd /s /q on live file symlink */
    if (GetFileAttributesA(lnk) == INVALID_FILE_ATTRIBUTES) {
        SetFileAttributesA(sub, FILE_ATTRIBUTE_NORMAL);
        CreateSymbolicLinkA(lnk, "..\\target.txt", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE);
        SetFileAttributesA(sub, FILE_ATTRIBUTE_READONLY);
    }
    {
        char cmd[MAX_PATH * 4];
        snprintf(cmd, sizeof(cmd), "del /f /q \"%s\"", lnk);
        run_cmd_line(cmd);
        CHECK((GetFileAttributesA(target) & FILE_ATTRIBUTE_READONLY) != 0,
              "cmd del /f cleared target RO bit through live file symlink");

        if (GetFileAttributesA(lnk) == INVALID_FILE_ATTRIBUTES) {
            SetFileAttributesA(sub, FILE_ATTRIBUTE_NORMAL);
            CreateSymbolicLinkA(lnk, "..\\target.txt", SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE);
            SetFileAttributesA(sub, FILE_ATTRIBUTE_READONLY);
        }
        snprintf(cmd, sizeof(cmd), "rd /s /q \"%s\"", sub);
        run_cmd_line(cmd);
        CHECK((GetFileAttributesA(target) & FILE_ATTRIBUTE_READONLY) != 0,
              "cmd rd /s cleared target RO bit through live file symlink");
    }

    /* Restore directory write bit, clean up symlink, sub, target, root */
    SetFileAttributesA(sub, FILE_ATTRIBUTE_NORMAL);
    DeleteFileA(lnk);
    RemoveDirectoryA(sub);
    CHECK((GetFileAttributesA(target) & FILE_ATTRIBUTE_READONLY) != 0,
          "target RO bit lost before cleanup");
    SetFileAttributesA(target, FILE_ATTRIBUTE_NORMAL);
    DeleteFileA(target);
    RemoveDirectoryA(root);
}

/* ---- 4. Smoke checks: CreateFileMapping (tt_fd_fill) & INI hex parse (host-ctype-locale) ---- */
static void test_filemap_and_profile_smoke(void)
{
    HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    CHECK(hm != NULL, "CreateFileMapping(committed) failed err=%lu", (unsigned long)GetLastError());
    if (hm) {
        BYTE *p = (BYTE *)MapViewOfFile(hm, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        CHECK(p != NULL, "MapViewOfFile failed");
        if (p) {
            p[0] = 0x42;
            p[4095] = 0x99;
            CHECK(p[0] == 0x42 && p[4095] == 0x99, "mapped view R/W mismatch");
            UnmapViewOfFile(p);
        }
        CloseHandle(hm);
    }

    HANDLE hr = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 65536, NULL);
    CHECK(hr != NULL, "CreateFileMapping(SEC_RESERVE) failed err=%lu", (unsigned long)GetLastError());
    if (hr) CloseHandle(hr);

    /* Large (>= 4 GiB) committed section must demand-zero via sparse ftruncate on both x64 and i386 */
    HANDLE h4g = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 1, 0, NULL);
    CHECK(h4g != NULL, "CreateFileMapping(4GiB committed) failed err=%lu", (unsigned long)GetLastError());
    if (h4g) {
        BYTE *p = (BYTE *)MapViewOfFile(h4g, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        CHECK(p != NULL, "MapViewOfFile(4GiB) failed");
        if (p) {
            CHECK(p[0] == 0 && p[4095] == 0, "4GiB view not zero-initialized");
            p[0] = 0x5A;
            CHECK(p[0] == 0x5A, "4GiB view write mismatch");
            UnmapViewOfFile(p);
        }
        CloseHandle(h4g);
    }

    WCHAR tmp[MAX_PATH], ini[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmp)) {
        swprintf(ini, MAX_PATH, L"%stt_guard608_%lu.ini", tmp, (unsigned long)GetCurrentProcessId());
        CHECK(WritePrivateProfileStringW(L"sec", L"hex", L"0x1aF", ini), "WritePrivateProfileStringW failed");
        UINT v = GetPrivateProfileIntW(L"sec", L"hex", 0, ini);
        CHECK(v == 0x1AFu, "GetPrivateProfileIntW hex got 0x%x (want 0x1af)", v);
        CHECK(WritePrivateProfileStringW(L"sec", L"bighex", L"0x123456789ABCDEF01234", ini), "WritePrivateProfileStringW bighex failed");
        v = GetPrivateProfileIntW(L"sec", L"bighex", 0, ini);
        CHECK(v == 0xDEF01234u, "GetPrivateProfileIntW bighex got 0x%x (want 0xdef01234)", v);
        DeleteFileW(ini);
    }
}

/* ---- 5. tt_fd_fill of a page that is backed already: no fallocate, which touched the mtime at every process start
 * (rev-823: it went by st_blocks, which also counts pages past the size). The per-user lock hint page, filled by this
 * process's first lock and again by a child's, keeps its mtime. ---- */
static int take_lock(void)
{
    char tmp[MAX_PATH], f[MAX_PATH + 64];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(f, sizeof f, "%stt_guard608_lock_%lu", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE h = CreateFileA(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    OVERLAPPED o = { 0 };
    BOOL ok = h != INVALID_HANDLE_VALUE && LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &o);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return ok ? 0 : 1;
}
static void test_fd_fill_mtime(void)
{
    CHECK(take_lock() == 0, "LockFileEx failed err=%lu", (unsigned long)GetLastError());
    WIN32_FIND_DATAA fd;
    HANDLE f = FindFirstFileA("Z:\\dev\\shm\\titania-*-flocks", &fd);
    if (f == INVALID_HANDLE_VALUE) { printf("note: no lock hint page in Z:\\dev\\shm, its mtime is not checked\n"); return; }
    FindClose(f);
    char page[MAX_PATH + 32], self[MAX_PATH], cmd[MAX_PATH + 16];
    snprintf(page, sizeof page, "Z:\\dev\\shm\\%s", fd.cFileName);
    WIN32_FILE_ATTRIBUTE_DATA a, b;
    CHECK(GetFileAttributesExA(page, GetFileExInfoStandard, &a), "GetFileAttributesEx(%s) err=%lu", page, (unsigned long)GetLastError());
    Sleep(20);
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" lock", self);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 99;
    if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 20000); GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    CHECK(code == 0, "the child's lock: exit %lu", (unsigned long)code);
    CHECK(GetFileAttributesExA(page, GetFileExInfoStandard, &b) && !memcmp(&a.ftLastWriteTime, &b.ftLastWriteTime, sizeof a.ftLastWriteTime),
          "the lock hint page's mtime changed: %08lx%08lx -> %08lx%08lx", a.ftLastWriteTime.dwHighDateTime, a.ftLastWriteTime.dwLowDateTime,
          b.ftLastWriteTime.dwHighDateTime, b.ftLastWriteTime.dwLowDateTime);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "lock")) return take_lock();
    CoInitialize(NULL);
    test_globallock_bounds();
    test_null_guid_exports();
    test_live_symlink_ro_fallback();
    test_filemap_and_profile_smoke();
    test_fd_fill_mtime();
    CoUninitialize();

    if (failures) {
        printf("GUARDRAIL_BURNDOWN_608 FAIL (%d)\n", failures);
        return 1;
    }
    printf("GUARDRAIL_BURNDOWN_608 OK\n");
    return 0;
}
