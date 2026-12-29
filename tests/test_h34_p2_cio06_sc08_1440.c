/*
 * Bug Hunt 34 P2 regression test (H34-CIO-06, H34-SC-08):
 *   1. src/msi_product.cpp (H34-SC-08):
 *      - MsiGetShortcutTargetW/A on a >4 MiB .lnk with DarwinDataBlock (no 4 MiB cap)
 *      - MsiEnumPatchesExW on a >16 MiB Patches REG_MULTI_SZ value (no 16 MiB cap)
 *      - MsiAdvertiseScriptW on a >4 MiB advertise script file (no 4 MiB cap)
 *   2. src/winspool.cpp (H34-CIO-06):
 *      - Microsoft Print to PDF durable create + atomic overwrite rename + parent-dir sync
 *   3. src/wmvcore.cpp (H34-CIO-06):
 *      - IWMMetadataEditor::Flush atomic ASF rewrite with checked tt_fd_sync + parent-dir sync
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <winspool.h>
#include <wmsdk.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [h34_p2_cio06_sc08:%d]: " fmt " (gle=%lu)\n", \
                __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

static void wr16_le(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32_le(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24);
}
static void wr64_le(BYTE *p, uint64_t v)
{
    wr32_le(p, (uint32_t)v);
    wr32_le(p + 4, (uint32_t)(v >> 32));
}

static BOOL write_all(HANDLE f, const void *buf, DWORD n)
{
    const BYTE *p = (const BYTE *)buf;
    DWORD done = 0;
    while (done < n) {
        DWORD w = 0;
        if (!WriteFile(f, p + done, n - done, &w, NULL) || w == 0) return FALSE;
        done += w;
    }
    return TRUE;
}

static BOOL dir_has_pattern(const WCHAR *dir, const WCHAR *pat)
{
    WCHAR q[MAX_PATH];
    WIN32_FIND_DATAW fd;
    swprintf(q, MAX_PATH, L"%ls\\%ls", dir, pat);
    HANDLE h = FindFirstFileW(q, &fd);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    FindClose(h);
    return TRUE;
}

/* ================================================================== 1. msi_product.cpp */

static void test_msi_uncapped_lnk(HMODULE hMsi, const WCHAR *dir)
{
    typedef UINT (WINAPI *GetShortcutW_t)(LPCWSTR, LPWSTR, LPWSTR, LPWSTR);
    typedef UINT (WINAPI *GetShortcutA_t)(LPCSTR, LPSTR, LPSTR, LPSTR);
    GetShortcutW_t pGetW = (GetShortcutW_t)GetProcAddress(hMsi, "MsiGetShortcutTargetW");
    GetShortcutA_t pGetA = (GetShortcutA_t)GetProcAddress(hMsi, "MsiGetShortcutTargetA");
    CHECK(pGetW && pGetA, "msi shortcut exports");
    if (!pGetW || !pGetA) return;

    /* Valid .lnk header (0x4C) + DarwinDataBlock (788 bytes) + terminator (4 bytes) + >4 MiB tail */
    static const BYTE clsid[16] = {
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
    };
    BYTE hdr[0x4C];
    memset(hdr, 0, sizeof hdr);
    wr32_le(hdr, 0x4C);
    memcpy(hdr + 4, clsid, 16);
    wr32_le(hdr + 20, 0x1000u /* LNK_HAS_DARWIN */);

    /* 20x '!' -> {00000000-0000-0000-0000-000000000000}; "$!!!!!!!!!!!!!!!!!!!" -> {00000001-0000-0000-0000-000000000000} */
    const char *desc_a = "!!!!!!!!!!!!!!!!!!!!MainFeat>$!!!!!!!!!!!!!!!!!!!";
    BYTE blk[788];
    memset(blk, 0, sizeof blk);
    wr32_le(blk, sizeof blk);
    wr32_le(blk + 4, 0xA0000006u /* SIG_DARWIN */);
    memcpy(blk + 8, desc_a, strlen(desc_a));
    for (size_t i = 0; desc_a[i]; i++)
        wr16_le(blk + 8 + 260 + i * 2, (uint16_t)(unsigned char)desc_a[i]);

    WCHAR lnkW[MAX_PATH];
    swprintf(lnkW, MAX_PATH, L"%ls\\big_shortcut.lnk", dir);
    HANDLE f = CreateFileW(lnkW, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create >4MiB .lnk");
    if (f == INVALID_HANDLE_VALUE) return;

    BYTE term[4] = { 0, 0, 0, 0 };
    BOOL ok = write_all(f, hdr, sizeof hdr) && write_all(f, blk, sizeof blk) && write_all(f, term, sizeof term);
    BYTE pad[65536];
    memset(pad, 0x5A, sizeof pad);
    /* 65 * 64 KiB = 4 MiB + 64 KiB */
    for (int i = 0; ok && i < 65; i++) ok = write_all(f, pad, sizeof pad);
    CloseHandle(f);
    CHECK(ok, "write >4MiB .lnk");

    WCHAR prod[39] = { 0 }, feat[39] = { 0 }, comp[39] = { 0 };
    UINT r = pGetW(lnkW, prod, feat, comp);
    CHECK(r == ERROR_SUCCESS, "MsiGetShortcutTargetW >4MiB r=%u", r);
    CHECK(wcscmp(prod, L"{00000000-0000-0000-0000-000000000000}") == 0, "prod=%ls", prod);
    CHECK(wcscmp(feat, L"MainFeat") == 0, "feat=%ls", feat);
    CHECK(wcscmp(comp, L"{00000001-0000-0000-0000-000000000000}") == 0, "comp=%ls", comp);

    char lnkA[MAX_PATH], prodA[39] = { 0 }, featA[39] = { 0 }, compA[39] = { 0 };
    WideCharToMultiByte(CP_ACP, 0, lnkW, -1, lnkA, MAX_PATH, NULL, NULL);
    r = pGetA(lnkA, prodA, featA, compA);
    CHECK(r == ERROR_SUCCESS && strcmp(featA, "MainFeat") == 0, "MsiGetShortcutTargetA >4MiB r=%u feat=%s", r, featA);

    DeleteFileW(lnkW);
    CHECK(pGetW(lnkW, prod, feat, comp) == ERROR_FUNCTION_FAILED, "missing .lnk fails with ERROR_FUNCTION_FAILED");
}

static void test_msi_uncapped_patches_reg(HMODULE hMsi)
{
    typedef UINT (WINAPI *EnumPatchesExW_t)(LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, LPWSTR, LPWSTR, DWORD *, LPWSTR, DWORD *);
    EnumPatchesExW_t pEnum = (EnumPatchesExW_t)GetProcAddress(hMsi, "MsiEnumPatchesExW");
    CHECK(pEnum != NULL, "MsiEnumPatchesExW export");
    if (!pEnum) return;

    /* Unique product & patch GUIDs */
    const WCHAR *prodGuid = L"{A1B2C3D4-E5F6-4708-890A-BCDEF0123456}";
    const WCHAR *prodSq   = L"4D3C2B1A6F5E807498A0CBED0F214365";
    const WCHAR *patchSq  = L"11111111222233334444555566667777";
    const WCHAR *patchGuid = L"{11111111-2222-3333-4444-555566667777}";

    WCHAR prodKey[256], patchesKey[256];
    swprintf(prodKey, 256, L"Software\\Classes\\Installer\\Products\\%ls", prodSq);
    swprintf(patchesKey, 256, L"Software\\Classes\\Installer\\Products\\%ls\\Patches", prodSq);

    HKEY hProd = NULL, hPatches = NULL;
    LONG lr = RegCreateKeyExW(HKEY_LOCAL_MACHINE, prodKey, 0, NULL, 0, KEY_WRITE | KEY_WOW64_64KEY, NULL, &hProd, NULL);
    CHECK(lr == ERROR_SUCCESS, "create prod key lr=%ld", lr);
    lr = RegCreateKeyExW(HKEY_LOCAL_MACHINE, patchesKey, 0, NULL, 0, KEY_WRITE | KEY_WOW64_64KEY, NULL, &hPatches, NULL);
    CHECK(lr == ERROR_SUCCESS, "create patches key lr=%ld", lr);

    if (hPatches) {
        /* Register the single real patch value under Patches\ */
        const WCHAR *emptyStr = L"";
        RegSetValueExW(hPatches, patchSq, 0, REG_SZ, (const BYTE *)emptyStr, sizeof(WCHAR));

        /* Build a >16 MiB REG_MULTI_SZ: valid 32-char patchSq + NUL + 16 MiB+4 KiB filler entry + double NUL */
        const size_t padChars = (8u << 20) + 4096u; /* > 16 MiB in UTF-16LE bytes */
        const size_t totalChars = 32 + 1 + padChars + 2;
        WCHAR *msz = (WCHAR *)VirtualAlloc(NULL, totalChars * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(msz != NULL, "alloc >16MiB REG_MULTI_SZ");
        if (msz) {
            memcpy(msz, patchSq, 32 * sizeof(WCHAR));
            msz[32] = 0;
            for (size_t i = 0; i < padChars; i++) msz[33 + i] = L'Z';
            msz[33 + padChars] = 0;
            msz[33 + padChars + 1] = 0;
            DWORD cb = (DWORD)(totalChars * sizeof(WCHAR));
            lr = RegSetValueExW(hPatches, L"Patches", 0, REG_MULTI_SZ, (const BYTE *)msz, cb);
            VirtualFree(msz, 0, MEM_RELEASE);
            CHECK(lr == ERROR_SUCCESS, "RegSetValueExW >16MiB Patches lr=%ld", lr);

            WCHAR outPatch[64] = { 0 }, outProd[64] = { 0 };
            DWORD outCtx = 0;
            UINT r = pEnum(prodGuid, NULL, 4 /* MSIINSTALLCONTEXT_MACHINE */,
                           15 /* MSIPATCHSTATE_ALL */, 0, outPatch, outProd, &outCtx, NULL, NULL);
            CHECK(r == ERROR_SUCCESS, "MsiEnumPatchesExW >16MiB Patches r=%u", r);
            CHECK(_wcsicmp(outPatch, patchGuid) == 0, "enum patch=%ls want=%ls", outPatch, patchGuid);
        }
        RegCloseKey(hPatches);
    }
    if (hProd) RegCloseKey(hProd);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, patchesKey, KEY_WOW64_64KEY, 0);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, prodKey, KEY_WOW64_64KEY, 0);
}

static void test_msi_uncapped_advertise_script(HMODULE hMsi, const WCHAR *dir)
{
    typedef UINT (WINAPI *AdvScriptW_t)(LPCWSTR, DWORD, HKEY *, BOOL);
    AdvScriptW_t pAdv = (AdvScriptW_t)GetProcAddress(hMsi, "MsiAdvertiseScriptW");
    CHECK(pAdv != NULL, "MsiAdvertiseScriptW export");
    if (!pAdv) return;

    const WCHAR *prodGuid = L"{B2C3D4E5-F6A7-4819-90AB-CDEF01234567}";
    const WCHAR *prodSq   = L"5E4D3C2B7A6F918409BADCFE10325476";

    WCHAR scriptW[MAX_PATH];
    swprintf(scriptW, MAX_PATH, L"%ls\\big_adv.aas", dir);
    HANDLE f = CreateFileW(scriptW, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create >4MiB adv script");
    if (f == INVALID_HANDLE_VALUE) return;

    const char *hdr = "TADV0001\nProductCode={B2C3D4E5-F6A7-4819-90AB-CDEF01234567}\nProductName=BigAdv\n";
    BOOL ok = write_all(f, hdr, (DWORD)strlen(hdr));
    char pad[65536];
    memset(pad, 'P', sizeof pad);
    pad[0] = 'X'; pad[1] = '='; pad[sizeof pad - 1] = '\n';
    for (int i = 0; ok && i < 65; i++) ok = write_all(f, pad, sizeof pad);
    CloseHandle(f);
    CHECK(ok, "write >4MiB adv script");

    UINT r = pAdv(scriptW, 0, NULL, FALSE);
    CHECK(r == ERROR_SUCCESS, "MsiAdvertiseScriptW >4MiB r=%u", r);
    /* Remove the advertised product entry via remove_items=TRUE */
    UINT rr = pAdv(scriptW, 0, NULL, TRUE);
    CHECK(rr == ERROR_SUCCESS, "MsiAdvertiseScriptW remove >4MiB r=%u", rr);
    (void)prodGuid;
    (void)prodSq;
    DeleteFileW(scriptW);
    CHECK(pAdv(scriptW, 0, NULL, FALSE) == ERROR_FILE_NOT_FOUND, "missing adv script -> ERROR_FILE_NOT_FOUND");
}

/* ================================================================== 2. winspool.cpp */

static void test_winspool_durable_pdf(const WCHAR *dir)
{
    typedef BOOL (WINAPI *OpenPrinterW_t)(LPWSTR, LPHANDLE, LPPRINTER_DEFAULTSW);
    typedef BOOL (WINAPI *ClosePrinter_t)(HANDLE);
    typedef DWORD (WINAPI *StartDocPrinterW_t)(HANDLE, DWORD, LPBYTE);
    typedef BOOL (WINAPI *EndDocPrinter_t)(HANDLE);
    typedef BOOL (WINAPI *StartPagePrinter_t)(HANDLE);
    typedef BOOL (WINAPI *EndPagePrinter_t)(HANDLE);
    typedef BOOL (WINAPI *WritePrinter_t)(HANDLE, LPVOID, DWORD, LPDWORD);

    HMODULE hSpool = LoadLibraryA("winspool.drv");
    CHECK(hSpool != NULL, "load winspool.drv");
    if (!hSpool) return;
    OpenPrinterW_t pOpen = (OpenPrinterW_t)GetProcAddress(hSpool, "OpenPrinterW");
    ClosePrinter_t pClose = (ClosePrinter_t)GetProcAddress(hSpool, "ClosePrinter");
    StartDocPrinterW_t pStartDoc = (StartDocPrinterW_t)GetProcAddress(hSpool, "StartDocPrinterW");
    EndDocPrinter_t pEndDoc = (EndDocPrinter_t)GetProcAddress(hSpool, "EndDocPrinter");
    StartPagePrinter_t pStartPage = (StartPagePrinter_t)GetProcAddress(hSpool, "StartPagePrinter");
    EndPagePrinter_t pEndPage = (EndPagePrinter_t)GetProcAddress(hSpool, "EndPagePrinter");
    WritePrinter_t pWrite = (WritePrinter_t)GetProcAddress(hSpool, "WritePrinter");
    CHECK(pOpen && pClose && pStartDoc && pEndDoc && pStartPage && pEndPage && pWrite, "winspool exports");
    if (!pOpen || !pClose || !pStartDoc || !pEndDoc || !pStartPage || !pEndPage || !pWrite) { FreeLibrary(hSpool); return; }

    WCHAR outPath[MAX_PATH];
    swprintf(outPath, MAX_PATH, L"%ls\\durable_out.pdf", dir);
    DeleteFileW(outPath);

    HANDLE hp = NULL;
    WCHAR prnName[] = L"Microsoft Print to PDF";
    CHECK(pOpen(prnName, &hp, NULL) && hp != NULL, "OpenPrinterW PDF");
    if (hp) {
        const char *payloads[2] = { "%PDF-1.4\n%first-create\n%%EOF\n", "%PDF-1.4\n%second-atomic-overwrite\n%%EOF\n" };
        for (int pass = 0; pass < 2; pass++) {
            DOC_INFO_1W di;
            di.pDocName = (LPWSTR)L"H34 Durable Doc";
            di.pOutputFile = outPath;
            di.pDatatype = (LPWSTR)L"RAW";
            DWORD jid = pStartDoc(hp, 1, (LPBYTE)&di);
            CHECK(jid != 0, "StartDocPrinterW pass=%d", pass);
            if (jid) {
                DWORD written = 0;
                CHECK(pStartPage(hp), "StartPagePrinter pass=%d", pass);
                CHECK(pWrite(hp, (LPVOID)payloads[pass], (DWORD)strlen(payloads[pass]), &written) &&
                      written == (DWORD)strlen(payloads[pass]), "WritePrinter pass=%d", pass);
                CHECK(pEndPage(hp), "EndPagePrinter pass=%d", pass);
                CHECK(pEndDoc(hp), "EndDocPrinter pass=%d", pass);
            }
            /* Read back and verify contents + no leftover .tt-print-* temp files */
            HANDLE rf = CreateFileW(outPath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(rf != INVALID_HANDLE_VALUE, "open pdf pass=%d", pass);
            if (rf != INVALID_HANDLE_VALUE) {
                char buf[128] = { 0 };
                DWORD rd = 0;
                CHECK(ReadFile(rf, buf, sizeof buf - 1, &rd, NULL), "read pdf pass=%d", pass);
                CloseHandle(rf);
                CHECK(rd == (DWORD)strlen(payloads[pass]) && memcmp(buf, payloads[pass], rd) == 0,
                      "pdf content mismatch pass=%d got='%s'", pass, buf);
            }
            CHECK(!dir_has_pattern(dir, L".tt-print-*"), "no stale .tt-print-* pass=%d", pass);
        }
        pClose(hp);
    }
    DeleteFileW(outPath);
    FreeLibrary(hSpool);
}

/* ================================================================== 3. wmvcore.cpp */

static void test_wmvcore_durable_editor_flush(const WCHAR *dir)
{
    typedef HRESULT (WINAPI *WMCreateEditor_t)(IWMMetadataEditor **);
    HMODULE hWmv = LoadLibraryA("wmvcore.dll");
    CHECK(hWmv != NULL, "load wmvcore.dll");
    if (!hWmv) return;
    WMCreateEditor_t pCreateEditor = (WMCreateEditor_t)GetProcAddress(hWmv, "WMCreateEditor");
    CHECK(pCreateEditor != NULL, "WMCreateEditor export");
    if (!pCreateEditor) { FreeLibrary(hWmv); return; }

    /* Minimal valid ASF: 30-byte ASF Header Object (0 sub-objects) + 50-byte ASF Data Object */
    static const BYTE kAsfHdrGuid[16]  = { 0x30,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C };
    static const BYTE kAsfDataGuid[16] = { 0x36,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C };
    BYTE asf[80];
    memset(asf, 0, sizeof asf);
    memcpy(asf, kAsfHdrGuid, 16);
    wr64_le(asf + 16, 30);
    wr32_le(asf + 24, 0);
    asf[28] = 1; asf[29] = 2;
    memcpy(asf + 30, kAsfDataGuid, 16);
    wr64_le(asf + 46, 50);

    WCHAR asfW[MAX_PATH];
    swprintf(asfW, MAX_PATH, L"%ls\\durable_meta.asf", dir);
    HANDLE f = CreateFileW(asfW, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create minimal asf");
    if (f == INVALID_HANDLE_VALUE) { FreeLibrary(hWmv); return; }
    CHECK(write_all(f, asf, sizeof asf), "write minimal asf");
    CloseHandle(f);

    IWMMetadataEditor *ed = NULL;
    HRESULT hr = pCreateEditor(&ed);
    CHECK(hr == S_OK && ed != NULL, "WMCreateEditor hr=%#lx", (unsigned long)hr);
    if (ed) {
        CHECK(IWMMetadataEditor_Open(ed, asfW) == S_OK, "Editor::Open");
        IWMHeaderInfo *hi = NULL;
        CHECK(IWMMetadataEditor_QueryInterface(ed, &IID_IWMHeaderInfo, (void **)&hi) == S_OK && hi, "QI IWMHeaderInfo");
        if (hi) {
            const WCHAR title[] = L"H34 Durable Title";
            hr = IWMHeaderInfo_SetAttribute(hi, 0, L"Title", WMT_TYPE_STRING,
                                            (const BYTE *)title, (WORD)sizeof title);
            CHECK(hr == S_OK, "SetAttribute Title hr=%#lx", (unsigned long)hr);
            IWMHeaderInfo_Release(hi);
        }
        hr = IWMMetadataEditor_Flush(ed);
        CHECK(hr == S_OK, "Editor::Flush hr=%#lx", (unsigned long)hr);
        CHECK(IWMMetadataEditor_Close(ed) == S_OK, "Editor::Close");
        IWMMetadataEditor_Release(ed);
    }
    CHECK(!dir_has_pattern(dir, L"*.ttasf.*"), "no stale .ttasf.* temp file");

    /* Re-open fresh editor and verify persisted Title */
    ed = NULL;
    hr = pCreateEditor(&ed);
    CHECK(hr == S_OK && ed != NULL, "WMCreateEditor reopen hr=%#lx", (unsigned long)hr);
    if (ed) {
        CHECK(IWMMetadataEditor_Open(ed, asfW) == S_OK, "Editor::Open reopen");
        IWMHeaderInfo *hi = NULL;
        CHECK(IWMMetadataEditor_QueryInterface(ed, &IID_IWMHeaderInfo, (void **)&hi) == S_OK && hi, "QI reopen");
        if (hi) {
            WORD stream = 0, cb = 128;
            WMT_ATTR_DATATYPE dt = 0;
            WCHAR got[64] = { 0 };
            hr = IWMHeaderInfo_GetAttributeByName(hi, &stream, L"Title", &dt, (BYTE *)got, &cb);
            CHECK(hr == S_OK && dt == WMT_TYPE_STRING && wcscmp(got, L"H34 Durable Title") == 0,
                  "reopened Title hr=%#lx dt=%u got='%ls'", (unsigned long)hr, (unsigned)dt, got);
            IWMHeaderInfo_Release(hi);
        }
        IWMMetadataEditor_Close(ed);
        IWMMetadataEditor_Release(ed);
    }

    DeleteFileW(asfW);
    FreeLibrary(hWmv);
}

int main(void)
{
    WCHAR tmpRoot[MAX_PATH], dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpRoot);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    swprintf(dir, MAX_PATH, L"%lsh34_p2_%lu", tmpRoot, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "CreateDirectoryW");

    HMODULE hMsi = LoadLibraryA("msi.dll");
    CHECK(hMsi != NULL, "load msi.dll");
    if (hMsi) {
        test_msi_uncapped_lnk(hMsi, dir);
        test_msi_uncapped_patches_reg(hMsi);
        test_msi_uncapped_advertise_script(hMsi, dir);
        FreeLibrary(hMsi);
    }
    test_winspool_durable_pdf(dir);
    test_wmvcore_durable_editor_flush(dir);

    RemoveDirectoryW(dir);
    if (g_fails) {
        fprintf(stderr, "TEST_H34_P2_CIO06_SC08_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H34_P2_CIO06_SC08_1440 OK\n");
    return 0;
}
