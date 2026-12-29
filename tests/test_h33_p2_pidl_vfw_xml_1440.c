/*
 * Bug Hunt 33 P2/P3 Wave 12 regression test:
 *   1. shell32_pidl (H33-SC-06 + H32-UNIFY-13 #3): temp_props_by_path leak reclamation on
 *      read-only GetPropertyStore & VT_EMPTY clears (without artificial eviction caps),
 *      plus tt::try_vec_grow paths (StdEnumFormatEtc, CIDLDataObject, ShellItemArray).
 *   2. msvfw32 (SPC-6 + SPC-22): MCIWndCreate / MCIWNDM_OPEN / MCIWNDM_SENDSTRING / MCI_PLAY
 *      real mciSendCommandW integration, missing-file error codes, length/device-id/seek/mode,
 *      device close on DestroyWindow, and safe direct CreateWindowEx("MCIWndClass").
 *   3. cryptxml + src/util/xml_esc.h (H33-UNIFY-11): entity-complete (&, <, >, ", ')
 *      OOM-safe XML attribute/KeyName escaping and decode round-trip.
 */
#define COBJMACROS
#include <windows.h>
#include <shlobj.h>
#include <propsys.h>
#include <mmsystem.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [h33_p2_pidl_vfw_xml:%d]: " fmt " (gle=%lu)\n", \
               __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

/* ================================================================== 1. shell32_pidl */

static void test_shell32_pidl(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    CHECK(sh32 != NULL && ole32 != NULL, "load shell32/ole32");
    if (!sh32 || !ole32) return;

    typedef HRESULT (WINAPI *fn_SetTemp)(IShellItem *, const PROPERTYKEY *, const PROPVARIANT *);
    typedef HRESULT (WINAPI *fn_GetTemp)(IShellItem *, const PROPERTYKEY *, PROPVARIANT *);
    typedef HRESULT (WINAPI *fn_GetPS)(LPCWSTR, void *, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *fn_CreateItem)(LPCWSTR, void *, REFIID, void **);
    typedef HRESULT (WINAPI *fn_CreateFmtEtc)(DWORD, const FORMATETC *, IEnumFORMATETC **);
    typedef HRESULT (WINAPI *fn_CIDL)(LPCITEMIDLIST, UINT, LPCITEMIDLIST *, IDataObject **);
    typedef HRESULT (WINAPI *fn_PVClr)(PROPVARIANT *);

    fn_SetTemp pSetTemp = (fn_SetTemp)GetProcAddress(sh32, "SHSetTemporaryPropertyForItem");
    fn_GetTemp pGetTemp = (fn_GetTemp)GetProcAddress(sh32, "SHGetTemporaryPropertyForItem");
    fn_GetPS pGetPS = (fn_GetPS)GetProcAddress(sh32, "SHGetPropertyStoreFromParsingName");
    fn_CreateItem pCreateItem = (fn_CreateItem)GetProcAddress(sh32, "SHCreateItemFromParsingName");
    fn_CreateFmtEtc pCreateFmt = (fn_CreateFmtEtc)GetProcAddress(sh32, "SHCreateStdEnumFmtEtc");
    fn_CIDL pCIDL = (fn_CIDL)GetProcAddress(sh32, "CIDLData_CreateFromIDArray");
    fn_PVClr pPVClr = (fn_PVClr)GetProcAddress(ole32, "PropVariantClear");
    CHECK(pSetTemp && pGetTemp && pGetPS && pCreateItem && pCreateFmt && pCIDL && pPVClr,
          "resolve shell32/ole32 exports");
    if (!pSetTemp || !pGetTemp || !pGetPS || !pCreateItem || !pCreateFmt || !pCIDL || !pPVClr) return;

    /* 1a. Read-only GetPropertyStore churn must not insert into temp_props_by_path or fail */
    WCHAR tmp_dir[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_dir);
    WCHAR probe_path[MAX_PATH];
    swprintf(probe_path, MAX_PATH, L"%sh33_pidl_probe.txt", tmp_dir);
    HANDLE hf = CreateFileW(probe_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "hello", 5, &wr, NULL);
        CloseHandle(hf);
    }

    int ro_ok = 0;
    for (int i = 0; i < 64; i++) {
        WCHAR p[MAX_PATH];
        swprintf(p, MAX_PATH, L"%sh33_ro_only_%d.txt", tmp_dir, i);
        HANDLE f = CreateFileW(p, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        IPropertyStore *ps = NULL;
        if (SUCCEEDED(pGetPS(p, NULL, 0, &IID_IPropertyStore, (void **)&ps)) && ps) {
            DWORD cnt = 0;
            if (SUCCEEDED(IPropertyStore_GetCount(ps, &cnt)) && cnt > 0) ro_ok++;
            IPropertyStore_Release(ps);
        }
        DeleteFileW(p);
    }
    CHECK(ro_ok == 64, "read-only SHGetPropertyStoreFromParsingName churn ro_ok=%d", ro_ok);

    /* 1b. Set -> verify overlay -> clear (VT_EMPTY) -> verify GetCount drops back to baseline */
    IShellItem *item = NULL;
    HRESULT hr = pCreateItem(probe_path, NULL, &IID_IShellItem, (void **)&item);
    CHECK(SUCCEEDED(hr) && item != NULL, "SHCreateItemFromParsingName hr=%#lx", (unsigned long)hr);
    if (item) {
        IPropertyStore *ps = NULL;
        hr = pGetPS(probe_path, NULL, 0, &IID_IPropertyStore, (void **)&ps);
        CHECK(SUCCEEDED(hr) && ps != NULL, "SHGetPropertyStoreFromParsingName(probe) hr=%#lx", (unsigned long)hr);
        if (ps) {
            DWORD base_cnt = 0;
            CHECK(SUCCEEDED(IPropertyStore_GetCount(ps, &base_cnt)) && base_cnt > 0,
                  "baseline GetCount=%lu", (unsigned long)base_cnt);

            PROPERTYKEY pk = { { 0x33331440u, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } }, 42 };
            PROPVARIANT pv_in;
            memset(&pv_in, 0, sizeof(pv_in));
            pv_in.vt = VT_UI4;
            pv_in.ulVal = 0xCAFEBABEu;
            CHECK(SUCCEEDED(pSetTemp(item, &pk, &pv_in)), "SHSetTemporaryPropertyForItem set");

            DWORD after_set_cnt = 0;
            CHECK(SUCCEEDED(IPropertyStore_GetCount(ps, &after_set_cnt)) && after_set_cnt == base_cnt + 1,
                  "GetCount after set=%lu expected=%lu", (unsigned long)after_set_cnt, (unsigned long)(base_cnt + 1));

            PROPVARIANT pv_out;
            memset(&pv_out, 0, sizeof(pv_out));
            CHECK(SUCCEEDED(pGetTemp(item, &pk, &pv_out)) && pv_out.vt == VT_UI4 && pv_out.ulVal == 0xCAFEBABEu,
                  "SHGetTemporaryPropertyForItem roundtrip vt=%u val=%#lx", pv_out.vt, (unsigned long)pv_out.ulVal);
            pPVClr(&pv_out);

            /* Clear via VT_EMPTY: must prune TempPropBox so GetCount returns to baseline! */
            PROPVARIANT pv_empty;
            memset(&pv_empty, 0, sizeof(pv_empty));
            pv_empty.vt = VT_EMPTY;
            CHECK(SUCCEEDED(pSetTemp(item, &pk, &pv_empty)), "SHSetTemporaryPropertyForItem clear VT_EMPTY");

            DWORD after_clr_cnt = 0;
            CHECK(SUCCEEDED(IPropertyStore_GetCount(ps, &after_clr_cnt)) && after_clr_cnt == base_cnt,
                  "GetCount after VT_EMPTY clear=%lu expected baseline=%lu (pruned)",
                  (unsigned long)after_clr_cnt, (unsigned long)base_cnt);

            memset(&pv_out, 0, sizeof(pv_out));
            CHECK(SUCCEEDED(pGetTemp(item, &pk, &pv_out)) && pv_out.vt == VT_EMPTY,
                  "SHGetTemporaryPropertyForItem after clear vt=%u", pv_out.vt);

            /* Same via IPropertyStore::SetValue -> clear VT_EMPTY */
            CHECK(SUCCEEDED(IPropertyStore_SetValue(ps, &pk, &pv_in)), "IPropertyStore::SetValue");
            memset(&pv_out, 0, sizeof(pv_out));
            CHECK(SUCCEEDED(pGetTemp(item, &pk, &pv_out)) && pv_out.vt == VT_UI4 && pv_out.ulVal == 0xCAFEBABEu,
                  "SHGetTemp sees IPropertyStore::SetValue");
            pPVClr(&pv_out);
            CHECK(SUCCEEDED(IPropertyStore_SetValue(ps, &pk, &pv_empty)), "IPropertyStore::SetValue VT_EMPTY");
            DWORD after_ps_clr = 0;
            CHECK(SUCCEEDED(IPropertyStore_GetCount(ps, &after_ps_clr)) && after_ps_clr == base_cnt,
                  "GetCount after IPropertyStore clear=%lu expected=%lu",
                  (unsigned long)after_ps_clr, (unsigned long)base_cnt);

            IPropertyStore_Release(ps);
        }
        IShellItem_Release(item);
    }

    /* 1c. Keep a live temp prop across 300 set+clear cycles on other paths (no cap drop) */
    IShellItem *keep_it = NULL;
    if (SUCCEEDED(pCreateItem(probe_path, NULL, &IID_IShellItem, (void **)&keep_it)) && keep_it) {
        PROPERTYKEY pk_keep = { { 0x33331441u, 0xAAAA, 0xBBBB, { 9,8,7,6,5,4,3,2 } }, 77 };
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_UI4;
        pv.ulVal = 999u;
        CHECK(SUCCEEDED(pSetTemp(keep_it, &pk_keep, &pv)), "set anchor temp prop");

        PROPVARIANT pv_e;
        memset(&pv_e, 0, sizeof(pv_e));
        for (int i = 0; i < 300; i++) {
            WCHAR p[MAX_PATH];
            swprintf(p, MAX_PATH, L"%sh33_churn_%d.txt", tmp_dir, i);
            IShellItem *ci = NULL;
            if (SUCCEEDED(pCreateItem(p, NULL, &IID_IShellItem, (void **)&ci)) && ci) {
                pSetTemp(ci, &pk_keep, &pv);
                pSetTemp(ci, &pk_keep, &pv_e);
                IShellItem_Release(ci);
            }
        }
        PROPVARIANT out;
        memset(&out, 0, sizeof(out));
        CHECK(SUCCEEDED(pGetTemp(keep_it, &pk_keep, &out)) && out.vt == VT_UI4 && out.ulVal == 999u,
              "anchor temp prop intact after churn vt=%u val=%lu", out.vt, (unsigned long)out.ulVal);
        pSetTemp(keep_it, &pk_keep, &pv_e);
        IShellItem_Release(keep_it);
    }

    /* 1d. Exercise tt::try_vec_grow paths: SHCreateStdEnumFmtEtc + Clone + CIDLDataObject */
    FORMATETC fmts[2];
    memset(fmts, 0, sizeof(fmts));
    fmts[0].cfFormat = CF_TEXT;  fmts[0].dwAspect = DVASPECT_CONTENT; fmts[0].lindex = -1; fmts[0].tymed = TYMED_HGLOBAL;
    fmts[1].cfFormat = CF_HDROP; fmts[1].dwAspect = DVASPECT_CONTENT; fmts[1].lindex = -1; fmts[1].tymed = TYMED_HGLOBAL;
    IEnumFORMATETC *ef = NULL;
    hr = pCreateFmt(2, fmts, &ef);
    CHECK(SUCCEEDED(hr) && ef != NULL, "SHCreateStdEnumFmtEtc hr=%#lx", (unsigned long)hr);
    if (ef) {
        IEnumFORMATETC *ef2 = NULL;
        CHECK(SUCCEEDED(IEnumFORMATETC_Clone(ef, &ef2)) && ef2 != NULL, "IEnumFORMATETC::Clone");
        if (ef2) {
            FORMATETC got[2];
            ULONG fetched = 0;
            CHECK(IEnumFORMATETC_Next(ef2, 2, got, &fetched) == S_OK && fetched == 2 &&
                  got[0].cfFormat == CF_TEXT && got[1].cfFormat == CF_HDROP,
                  "IEnumFORMATETC::Next fetched=%lu", (unsigned long)fetched);
            IEnumFORMATETC_Release(ef2);
        }
        IEnumFORMATETC_Release(ef);
    }

    LPITEMIDLIST pidl = ILCreateFromPathW(probe_path);
    if (pidl) {
        LPCITEMIDLIST arr[1] = { pidl };
        IDataObject *dob = NULL;
        hr = pCIDL(NULL, 1, arr, &dob);
        CHECK(SUCCEEDED(hr) && dob != NULL, "CIDLData_CreateFromIDArray hr=%#lx", (unsigned long)hr);
        if (dob) {
            FORMATETC fh = { CF_HDROP, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            STGMEDIUM med;
            memset(&med, 0, sizeof(med));
            CHECK(SUCCEEDED(IDataObject_GetData(dob, &fh, &med)) && med.tymed == TYMED_HGLOBAL && med.hGlobal != NULL,
                  "CIDLDataObject GetData(CF_HDROP)");
            if (med.hGlobal) GlobalFree(med.hGlobal);
            IDataObject_Release(dob);
        }
        ILFree(pidl);
    }

    DeleteFileW(probe_path);
}

/* ================================================================== 2. msvfw32 MCIWnd */

static BOOL write_test_wav(const WCHAR *path, DWORD ms)
{
    const DWORD rate = 8000;
    const DWORD data_bytes = (rate * ms) / 1000;
    const DWORD riff_size = 36 + data_bytes;
    BYTE hdr[44];
    memcpy(hdr + 0,  "RIFF", 4);
    memcpy(hdr + 4,  &riff_size, 4);
    memcpy(hdr + 8,  "WAVE", 4);
    memcpy(hdr + 12, "fmt ", 4);
    DWORD fmt_sz = 16;   memcpy(hdr + 16, &fmt_sz, 4);
    WORD  tag = 1;       memcpy(hdr + 20, &tag, 2);
    WORD  ch = 1;        memcpy(hdr + 22, &ch, 2);
    memcpy(hdr + 24, &rate, 4);
    memcpy(hdr + 28, &rate, 4); /* byte rate (8-bit mono) */
    WORD  align = 1;     memcpy(hdr + 32, &align, 2);
    WORD  bits = 8;      memcpy(hdr + 34, &bits, 2);
    memcpy(hdr + 36, "data", 4);
    memcpy(hdr + 40, &data_bytes, 4);

    HANDLE f = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(f, hdr, sizeof(hdr), &wr, NULL) && wr == sizeof(hdr);
    BYTE *pcm = (BYTE *)malloc(data_bytes);
    if (ok && pcm) {
        memset(pcm, 0x80, data_bytes); /* 8-bit unsigned PCM silence */
        ok = WriteFile(f, pcm, data_bytes, &wr, NULL) && wr == data_bytes;
    } else {
        ok = FALSE;
    }
    free(pcm);
    CloseHandle(f);
    return ok;
}

static void test_msvfw32_mciwnd(void)
{
    HMODULE hm = LoadLibraryA("msvfw32.dll");
    HMODULE wm = LoadLibraryA("winmm.dll");
    CHECK(hm != NULL && wm != NULL, "load msvfw32/winmm");
    if (!hm || !wm) return;

    typedef HWND (WINAPIV *fn_MCIWndCreateW)(HWND, HINSTANCE, DWORD, LPCWSTR);
    typedef DWORD (WINAPI *fn_mciSendCommandW)(UINT, UINT, DWORD_PTR, DWORD_PTR);
    fn_MCIWndCreateW pCreateW = (fn_MCIWndCreateW)GetProcAddress(hm, "MCIWndCreateW");
    fn_mciSendCommandW pMciCmdW = (fn_mciSendCommandW)GetProcAddress(wm, "mciSendCommandW");
    CHECK(pCreateW != NULL && pMciCmdW != NULL, "resolve MCIWndCreateW/mciSendCommandW");
    if (!pCreateW || !pMciCmdW) return;

    const UINT M_GETDEVICEID   = WM_USER + 100;
    const UINT M_SENDSTRINGA   = WM_USER + 101;
    const UINT M_GETLENGTH     = WM_USER + 104;
    const UINT M_GETEND        = WM_USER + 105;
    const UINT M_CAN_PLAY      = WM_USER + 144;
    const UINT M_OPENA         = WM_USER + 153;
    const UINT M_SENDSTRINGW   = WM_USER + 201;
    const UINT M_GETPOSITIONW  = WM_USER + 202;
    const UINT M_GETMODEW      = WM_USER + 206;
    const UINT M_GETERRORW     = WM_USER + 228;
    const UINT M_RETURNSTRINGW = WM_USER + 238;
    const UINT M_OPENW         = WM_USER + 252;

    WCHAR tmp_dir[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_dir);
    WCHAR wav_path[MAX_PATH];
    swprintf(wav_path, MAX_PATH, L"%sh33_mciwnd_1440.wav", tmp_dir);
    CHECK(write_test_wav(wav_path, 250), "write 250ms test WAV");

    /* 2a. MCIWndCreateW with nonexistent file: window created, device_id=0, last_error!=0 */
    HWND hw = pCreateW(NULL, NULL, WS_OVERLAPPEDWINDOW, L"C:\\no_such_h33_vfw_1440.wav");
    CHECK(hw != NULL, "MCIWndCreateW missing file returns valid HWND");
    if (hw) {
        CHECK(SendMessageW(hw, M_GETDEVICEID, 0, 0) == 0, "missing file device_id == 0");
        CHECK(SendMessageW(hw, M_GETLENGTH, 0, 0) == 0, "missing file length == 0");
        WCHAR errbuf[128] = { 0 };
        LRESULT err = SendMessageW(hw, M_GETERRORW, 128, (LPARAM)errbuf);
        CHECK(err == MCIERR_FILE_NOT_FOUND && errbuf[0] != 0,
              "MCIWndCreateW missing file recorded error=%ld (expected %u)", (long)err, (unsigned)MCIERR_FILE_NOT_FOUND);

        WCHAR modebuf[64] = { 0 };
        LRESULT mode = SendMessageW(hw, M_GETMODEW, 64, (LPARAM)modebuf);
        CHECK(mode == MCI_MODE_NOT_READY && wcscmp(modebuf, L"not ready") == 0,
              "no-device mode=%ld", (long)mode);

        /* MCIWNDM_OPENW/A & SENDSTRINGW/A MUST return non-zero error for missing file / no device */
        LRESULT r_openw = SendMessageW(hw, M_OPENW, 0, (LPARAM)L"C:\\still_missing_h33.wav");
        CHECK(r_openw == MCIERR_FILE_NOT_FOUND, "MCIWNDM_OPENW missing -> %ld (expected %u)",
              (long)r_openw, (unsigned)MCIERR_FILE_NOT_FOUND);
        LRESULT r_opena = SendMessageA(hw, M_OPENA, 0, (LPARAM)"C:\\still_missing_h33.wav");
        CHECK(r_opena == MCIERR_FILE_NOT_FOUND, "MCIWNDM_OPENA missing -> %ld", (long)r_opena);
        LRESULT r_opennull = SendMessageW(hw, M_OPENW, 0, 0);
        CHECK(r_opennull != 0, "MCIWNDM_OPENW NULL -> non-zero (%ld)", (long)r_opennull);
        LRESULT r_sopen = SendMessageW(hw, M_SENDSTRINGW, 0, (LPARAM)L"open C:\\still_missing_h33.wav");
        CHECK(r_sopen == MCIERR_FILE_NOT_FOUND, "MCIWNDM_SENDSTRINGW open missing -> %ld", (long)r_sopen);
        LRESULT r_splay = SendMessageA(hw, M_SENDSTRINGA, 0, (LPARAM)"play");
        CHECK(r_splay == MCIERR_INVALID_DEVICE_ID, "MCIWNDM_SENDSTRINGA play with no device -> %ld", (long)r_splay);
        LRESULT r_mplay = SendMessageW(hw, MCI_PLAY, 0, 0);
        CHECK(r_mplay == MCIERR_INVALID_DEVICE_ID, "MCI_PLAY with no device -> %ld", (long)r_mplay);

        /* Open real WAV via MCIWNDM_OPENW -> real device_id, length, mode, seek, sendstring, play/stop */
        LRESULT r_ok = SendMessageW(hw, M_OPENW, 0, (LPARAM)wav_path);
        CHECK(r_ok == 0, "MCIWNDM_OPENW real WAV -> %ld", (long)r_ok);
        UINT dev_id = (UINT)SendMessageW(hw, M_GETDEVICEID, 0, 0);
        CHECK(dev_id != 0, "real WAV device_id=%u", dev_id);
        LRESULT len = SendMessageW(hw, M_GETLENGTH, 0, 0);
        CHECK(len >= 200 && len <= 300, "real WAV length=%ld ms (expected ~250)", (long)len);
        LRESULT end = SendMessageW(hw, M_GETEND, 0, 0);
        CHECK(end == len, "real WAV end=%ld == len=%ld", (long)end, (long)len);
        CHECK(SendMessageW(hw, M_CAN_PLAY, 0, 0) == TRUE, "MCIWNDM_CAN_PLAY == TRUE");

        modebuf[0] = 0;
        mode = SendMessageW(hw, M_GETMODEW, 64, (LPARAM)modebuf);
        CHECK(mode == MCI_MODE_STOP && wcscmp(modebuf, L"stopped") == 0,
              "opened WAV mode=%ld (%ls)", (long)mode, modebuf);

        CHECK(SendMessageW(hw, M_SENDSTRINGW, 0, (LPARAM)L"status length") == 0,
              "MCIWNDM_SENDSTRINGW status length");
        WCHAR retbuf[64] = { 0 };
        SendMessageW(hw, M_RETURNSTRINGW, 64, (LPARAM)retbuf);
        CHECK(wcstol(retbuf, NULL, 10) >= 200, "MCIWNDM_RETURNSTRINGW='%ls'", retbuf);

        CHECK(SendMessageW(hw, MCI_SEEK, 0, 100) == 0, "MCI_SEEK to 100ms");
        WCHAR posbuf[32] = { 0 };
        LRESULT pos = SendMessageW(hw, M_GETPOSITIONW, 32, (LPARAM)posbuf);
        CHECK(pos >= 90 && pos <= 110 && wcstol(posbuf, NULL, 10) == pos,
              "MCIWNDM_GETPOSITIONW=%ld ('%ls')", (long)pos, posbuf);

        CHECK(SendMessageW(hw, MCI_PLAY, 0, 0) == 0, "MCI_PLAY real WAV");
        CHECK(SendMessageW(hw, MCI_STOP, 0, 0) == 0, "MCI_STOP real WAV");
        CHECK(SendMessageW(hw, MCI_CLOSE, 0, 0) == 0, "MCI_CLOSE real WAV");
        CHECK(SendMessageW(hw, M_GETDEVICEID, 0, 0) == 0, "device_id == 0 after MCI_CLOSE");
        DestroyWindow(hw);
    }

    /* 2b. MCIWndCreateW with real WAV opens directly and closes MCI device on DestroyWindow */
    HWND hw2 = pCreateW(NULL, NULL, WS_OVERLAPPEDWINDOW, wav_path);
    CHECK(hw2 != NULL, "MCIWndCreateW(real WAV) returns HWND");
    if (hw2) {
        UINT id2 = (UINT)SendMessageW(hw2, M_GETDEVICEID, 0, 0);
        LRESULT len2 = SendMessageW(hw2, M_GETLENGTH, 0, 0);
        CHECK(id2 != 0 && len2 >= 200 && len2 <= 300,
              "MCIWndCreateW(real WAV) auto-opened id=%u len=%ld", id2, (long)len2);
        DestroyWindow(hw2);
        if (id2) {
            MCI_STATUS_PARMS sp;
            memset(&sp, 0, sizeof(sp));
            sp.dwItem = MCI_STATUS_LENGTH;
            DWORD st = pMciCmdW(id2, MCI_STATUS, MCI_STATUS_ITEM | MCI_WAIT, (DWORD_PTR)&sp);
            CHECK(st == MCIERR_INVALID_DEVICE_ID,
                  "DestroyWindow closed MCI device id=%u (post-destroy status=%lu)", id2, (unsigned long)st);
        }
    }

    /* 2c. SPC-22 & review edge cases:
     *   - direct CreateWindowExW("MCIWndClass") with crafted lpParam (including old magic + garbage ptrs) must not crash
     *   - WM_CREATE with unmapped lp must return -1 safely without crashing
     *   - duplicate WM_CREATE on existing MCIWnd must return -1 safely
     *   - MCIWNDM_GETERRORW with overflow-sized wp (high bit set) + unmapped lp must not crash */
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "alloc PAGE_NOACCESS guard page");

    struct { uint64_t magic; DWORD styles; uintptr_t bogus_ptr[4]; } forged;
    forged.magic = 0x54544D4349574E44ULL;
    forged.styles = 0x1234;
    forged.bogus_ptr[0] = (uintptr_t)noaccess;
    forged.bogus_ptr[1] = 100;
    forged.bogus_ptr[2] = 200;
    forged.bogus_ptr[3] = 0;

    HWND hw3 = CreateWindowExW(0, L"MCIWndClass", L"", WS_OVERLAPPEDWINDOW,
                               0, 0, 120, 40, NULL, NULL, NULL, &forged);
    CHECK(hw3 != NULL, "direct CreateWindowExW(MCIWndClass) with forged lpParam succeeds safely");
    if (hw3) {
        CHECK(SendMessageW(hw3, M_GETDEVICEID, 0, 0) == 0, "direct MCIWndClass device_id == 0");
        if (noaccess) {
            CHECK(SendMessageW(hw3, WM_CREATE, 0, (LPARAM)noaccess) == -1,
                  "WM_CREATE with unmapped lp returns -1 safely");
            CREATESTRUCTW dup_cs;
            memset(&dup_cs, 0, sizeof(dup_cs));
            CHECK(SendMessageW(hw3, WM_CREATE, 0, (LPARAM)&dup_cs) == -1,
                  "duplicate WM_CREATE returns -1 safely");
            /* Trigger an error, then query MCIWNDM_GETERRORW with huge wp that wraps wp*2 to 0 */
            SendMessageW(hw3, M_OPENW, 0, (LPARAM)L"C:\\missing_err_probe_1440.wav");
            WPARAM huge_wp = ((WPARAM)1) << (sizeof(WPARAM) * 8 - 1);
            LRESULT er = SendMessageW(hw3, M_GETERRORW, huge_wp, (LPARAM)noaccess);
            CHECK(er == MCIERR_FILE_NOT_FOUND,
                  "MCIWNDM_GETERRORW huge wp + noaccess lp returns %ld safely", (long)er);
        }
        DestroyWindow(hw3);
    }
    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);

    DeleteFileW(wav_path);
}

/* ================================================================== 3. cryptxml XML escaping */

typedef void *HCRYPTXML_T;
typedef struct {
    ULONG dwCharset;
    ULONG cbData;
    const BYTE *pbData;
} CXML_BLOB;
typedef struct {
    ULONG cbData;
    BYTE *pbData;
} CXML_DATA_BLOB;
typedef struct {
    ULONG cbSize;
    LPCWSTR wszAlgorithm;
    CXML_BLOB Encoded;
} CXML_ALG;
typedef struct {
    ULONG cbSize;
    HCRYPTXML_T hReference;
    LPCWSTR wszId;
    LPCWSTR wszURI;
    LPCWSTR wszType;
    CXML_ALG DigestMethod;
    CXML_DATA_BLOB DigestValue;
    ULONG cTransform;
    CXML_ALG *rgTransform;
} CXML_REF;
typedef struct {
    ULONG cbSize;
    LPCWSTR wszId;
    CXML_ALG Canonicalization;
    CXML_ALG SignatureMethod;
    ULONG cReference;
    CXML_REF **rgpReference;
    CXML_BLOB Encoded;
} CXML_SIGNEDINFO;
typedef struct {
    ULONG cbSize;
    HCRYPTXML_T hSignature;
    LPCWSTR wszId;
    CXML_SIGNEDINFO SignedInfo;
    CXML_DATA_BLOB SignatureValue;
    void *pKeyInfo;
    ULONG cObject;
    void **rgpObject;
} CXML_SIG;
typedef struct {
    ULONG cbSize;
    HCRYPTXML_T hDocCtxt;
    void *pTransformsConfig;
    ULONG cSignature;
    CXML_SIG **rgpSignature;
} CXML_DOC;
typedef struct {
    LPCWSTR wszId;
    LPCWSTR wszKeyName;
    CXML_DATA_BLOB SKI;
    LPCWSTR wszSubjectName;
    ULONG cCertificate;
    CXML_DATA_BLOB *rgCertificate;
    ULONG cCRL;
    CXML_DATA_BLOB *rgCRL;
} CXML_KEYINFO_PARAM;
typedef HRESULT (CALLBACK *fn_CXML_Read)(void *, BYTE *, ULONG, ULONG *);
typedef HRESULT (CALLBACK *fn_CXML_Close)(void *);
typedef struct {
    void *pvCallbackState;
    ULONG cbBufferSize;
    fn_CXML_Read pfnRead;
    fn_CXML_Close pfnClose;
} CXML_DATA_PROVIDER;
typedef HRESULT (CALLBACK *fn_CXML_Write)(void *, const BYTE *, ULONG);

typedef struct {
    const BYTE *data;
    ULONG len;
    ULONG pos;
} MemRead;

static HRESULT CALLBACK mem_read_cb(void *state, BYTE *buf, ULONG cb, ULONG *pcbRead)
{
    MemRead *m = (MemRead *)state;
    ULONG rem = m->len - m->pos;
    ULONG take = rem < cb ? rem : cb;
    if (take) memcpy(buf, m->data + m->pos, take);
    m->pos += take;
    *pcbRead = take;
    return S_OK;
}

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} XmlCap;

static HRESULT CALLBACK xml_cap_write(void *state, const BYTE *data, ULONG cb)
{
    XmlCap *c = (XmlCap *)state;
    if (c->len + cb + 1 > c->cap) {
        size_t ncap = (c->cap ? c->cap * 2 : 1024);
        while (ncap < c->len + cb + 1) ncap *= 2;
        char *nb = (char *)realloc(c->buf, ncap);
        if (!nb) return E_OUTOFMEMORY;
        c->buf = nb;
        c->cap = ncap;
    }
    memcpy(c->buf + c->len, data, cb);
    c->len += cb;
    c->buf[c->len] = '\0';
    return S_OK;
}

static void test_cryptxml_escape(void)
{
    HMODULE hm = LoadLibraryA("cryptxml.dll");
    CHECK(hm != NULL, "load cryptxml.dll");
    if (!hm) return;

    typedef HRESULT (WINAPI *fn_OpenEnc)(const void *, DWORD, LPCWSTR, const void *, ULONG, void *, HCRYPTXML_T *);
    typedef HRESULT (WINAPI *fn_CreateRef)(HCRYPTXML_T, DWORD, LPCWSTR, LPCWSTR, LPCWSTR, const CXML_ALG *, ULONG, const CXML_ALG *, HCRYPTXML_T *);
    typedef HRESULT (WINAPI *fn_DigestRef)(HCRYPTXML_T, DWORD, CXML_DATA_PROVIDER *);
    typedef HRESULT (WINAPI *fn_SetHmac)(HCRYPTXML_T, const BYTE *, ULONG);
    typedef HRESULT (WINAPI *fn_Sign)(HCRYPTXML_T, ULONG_PTR, DWORD, DWORD, DWORD, const void *, const CXML_ALG *, const CXML_ALG *);
    typedef HRESULT (WINAPI *fn_Encode)(HCRYPTXML_T, DWORD, const void *, ULONG, void *, fn_CXML_Write);
    typedef HRESULT (WINAPI *fn_OpenDec)(const void *, DWORD, const void *, ULONG, const CXML_BLOB *, HCRYPTXML_T *);
    typedef HRESULT (WINAPI *fn_GetDoc)(HCRYPTXML_T, const CXML_DOC **);
    typedef HRESULT (WINAPI *fn_Close)(HCRYPTXML_T);

    fn_OpenEnc pOpenEnc = (fn_OpenEnc)GetProcAddress(hm, "CryptXmlOpenToEncode");
    fn_CreateRef pCreateRef = (fn_CreateRef)GetProcAddress(hm, "CryptXmlCreateReference");
    fn_DigestRef pDigestRef = (fn_DigestRef)GetProcAddress(hm, "CryptXmlDigestReference");
    fn_SetHmac pSetHmac = (fn_SetHmac)GetProcAddress(hm, "CryptXmlSetHMACSecret");
    fn_Sign pSign = (fn_Sign)GetProcAddress(hm, "CryptXmlSign");
    fn_Encode pEncode = (fn_Encode)GetProcAddress(hm, "CryptXmlEncode");
    fn_OpenDec pOpenDec = (fn_OpenDec)GetProcAddress(hm, "CryptXmlOpenToDecode");
    fn_GetDoc pGetDoc = (fn_GetDoc)GetProcAddress(hm, "CryptXmlGetDocContext");
    fn_Close pClose = (fn_Close)GetProcAddress(hm, "CryptXmlClose");
    CHECK(pOpenEnc && pCreateRef && pDigestRef && pSetHmac && pSign && pEncode && pOpenDec && pGetDoc && pClose,
          "resolve cryptxml exports");
    if (!pOpenEnc || !pCreateRef || !pDigestRef || !pSetHmac || !pSign || !pEncode || !pOpenDec || !pGetDoc || !pClose) return;

    const WCHAR *sig_id = L"sig&1<2>\"3'4";
    const WCHAR *ref_id = L"ref&a<b>\"c'd";
    const WCHAR *ref_uri = L"#obj&1'2";
    const WCHAR *ref_type = L"http://example.org/t?a=1&b='2'";
    const WCHAR *key_name = L"key&1<2>\"3'4";

    HCRYPTXML_T hSig = NULL;
    HRESULT hr = pOpenEnc(NULL, 0, sig_id, NULL, 0, NULL, &hSig);
    CHECK(SUCCEEDED(hr) && hSig != NULL, "CryptXmlOpenToEncode hr=%#lx", (unsigned long)hr);
    if (!hSig) return;

    CXML_ALG dig = { sizeof(CXML_ALG), L"http://www.w3.org/2001/04/xmlenc#sha256", { 0, 0, NULL } };
    HCRYPTXML_T hRef = NULL;
    hr = pCreateRef(hSig, 0, ref_id, ref_uri, ref_type, &dig, 0, NULL, &hRef);
    CHECK(SUCCEEDED(hr) && hRef != NULL, "CryptXmlCreateReference hr=%#lx", (unsigned long)hr);

    /* 3a. Unsigned CryptXmlEncode path */
    XmlCap cap_u = { NULL, 0, 0 };
    hr = pEncode(hSig, 1 /* UTF-8 */, NULL, 0, &cap_u, xml_cap_write);
    CHECK(SUCCEEDED(hr) && cap_u.buf != NULL && cap_u.len > 0, "unsigned CryptXmlEncode hr=%#lx", (unsigned long)hr);
    if (cap_u.buf) {
        CHECK(strstr(cap_u.buf, "Id=\"sig&amp;1&lt;2&gt;&quot;3&apos;4\"") != NULL,
              "unsigned escaped Signature Id");
        CHECK(strstr(cap_u.buf, "Id=\"ref&amp;a&lt;b&gt;&quot;c&apos;d\"") != NULL,
              "unsigned escaped Reference Id");
        CHECK(strstr(cap_u.buf, "URI=\"#obj&amp;1&apos;2\"") != NULL,
              "unsigned escaped Reference URI");
        CHECK(strstr(cap_u.buf, "Type=\"http://example.org/t?a=1&amp;b=&apos;2&apos;\"") != NULL,
              "unsigned escaped Reference Type");
        free(cap_u.buf);
    }

    /* 3b. Signed CryptXmlSign (HMAC-SHA256 + KeyName) + CryptXmlEncode + CryptXmlOpenToDecode round-trip */
    if (hRef) {
        const BYTE payload[] = "payload-bytes";
        MemRead mr = { payload, (ULONG)(sizeof(payload) - 1), 0 };
        CXML_DATA_PROVIDER dp = { &mr, 64, mem_read_cb, NULL };
        CHECK(SUCCEEDED(pDigestRef(hRef, 1 /* CRYPT_XML_DIGEST_REFERENCE_DATA_TRANSFORMED */, &dp)), "CryptXmlDigestReference");

        const BYTE secret[32] = "0123456789abcdef0123456789abcde";
        CHECK(SUCCEEDED(pSetHmac(hSig, secret, sizeof(secret))), "CryptXmlSetHMACSecret");

        CXML_KEYINFO_PARAM kip;
        memset(&kip, 0, sizeof(kip));
        kip.wszKeyName = key_name;
        CXML_ALG sig_alg = { sizeof(CXML_ALG), L"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256", { 0, 0, NULL } };
        CXML_ALG c14n_alg = { sizeof(CXML_ALG), L"http://www.w3.org/TR/2001/REC-xml-c14n-20010315", { 0, 0, NULL } };
        hr = pSign(hSig, 0, 0, 0, 2 /* CRYPT_XML_KEYINFO_SPEC_PARAM */, &kip, &sig_alg, &c14n_alg);
        CHECK(SUCCEEDED(hr), "CryptXmlSign hr=%#lx", (unsigned long)hr);

        XmlCap cap = { NULL, 0, 0 };
        hr = pEncode(hSig, 1 /* UTF-8 */, NULL, 0, &cap, xml_cap_write);
        CHECK(SUCCEEDED(hr) && cap.buf != NULL && cap.len > 0, "signed CryptXmlEncode hr=%#lx", (unsigned long)hr);
        if (cap.buf) {
            CHECK(strstr(cap.buf, "<KeyName>key&amp;1&lt;2&gt;&quot;3&apos;4</KeyName>") != NULL,
                  "escaped KeyName not found in signed XML");
            CHECK(strstr(cap.buf, "Id=\"sig&amp;1&lt;2&gt;&quot;3&apos;4\"") != NULL,
                  "escaped signed Signature Id");
            CHECK(strstr(cap.buf, "Id=\"ref&amp;a&lt;b&gt;&quot;c&apos;d\"") != NULL,
                  "escaped signed Reference Id");

            CXML_BLOB blob = { 1 /* UTF-8 */, (ULONG)cap.len, (const BYTE *)cap.buf };
            HCRYPTXML_T hDoc = NULL;
            hr = pOpenDec(NULL, 0, NULL, 0, &blob, &hDoc);
            CHECK(SUCCEEDED(hr) && hDoc != NULL, "CryptXmlOpenToDecode signed XML hr=%#lx", (unsigned long)hr);
            if (hDoc) {
                const CXML_DOC *doc = NULL;
                hr = pGetDoc(hDoc, &doc);
                CHECK(SUCCEEDED(hr) && doc && doc->cSignature == 1 && doc->rgpSignature[0],
                      "CryptXmlGetDocContext hr=%#lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && doc && doc->cSignature == 1 && doc->rgpSignature[0]) {
                    const CXML_SIG *s = doc->rgpSignature[0];
                    CHECK(s->wszId && wcscmp(s->wszId, sig_id) == 0, "decoded Signature Id roundtrip");
                    CHECK(s->SignedInfo.cReference == 1 && s->SignedInfo.rgpReference[0], "decoded Reference");
                    if (s->SignedInfo.cReference == 1 && s->SignedInfo.rgpReference[0]) {
                        const CXML_REF *r = s->SignedInfo.rgpReference[0];
                        CHECK(r->wszId && wcscmp(r->wszId, ref_id) == 0, "decoded Ref Id roundtrip");
                        CHECK(r->wszURI && wcscmp(r->wszURI, ref_uri) == 0, "decoded Ref URI roundtrip");
                        CHECK(r->wszType && wcscmp(r->wszType, ref_type) == 0, "decoded Ref Type roundtrip");
                    }
                }
                pClose(hDoc);
            }
            free(cap.buf);
        }
        pClose(hRef);
    }
    /* 3c. Verify leading-zero numeric CharRef (&#x00000000041; -> 'A') and illegal XML 1.0 charref (&#xFFFF;) */
    {
        const char *valid_numref_xml =
            "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"&#x00000000041;Z\">"
            "<SignedInfo>"
            "<CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>"
            "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>"
            "<Reference URI=\"#x\"><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>"
            "<DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</DigestValue></Reference>"
            "</SignedInfo>"
            "<SignatureValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</SignatureValue>"
            "</Signature>";
        CXML_BLOB b1 = { 1, (ULONG)strlen(valid_numref_xml), (const BYTE *)valid_numref_xml };
        HCRYPTXML_T hd1 = NULL;
        hr = pOpenDec(NULL, 0, NULL, 0, &b1, &hd1);
        CHECK(SUCCEEDED(hr) && hd1 != NULL, "CryptXmlOpenToDecode leading-zero CharRef hr=%#lx", (unsigned long)hr);
        if (hd1) {
            const CXML_DOC *d1 = NULL;
            if (SUCCEEDED(pGetDoc(hd1, &d1)) && d1 && d1->cSignature == 1 && d1->rgpSignature[0]) {
                CHECK(d1->rgpSignature[0]->wszId && wcscmp(d1->rgpSignature[0]->wszId, L"AZ") == 0,
                      "leading-zero &#x00000000041; decoded to 'AZ'");
            }
            pClose(hd1);
        }

        const char *illegal_numref_xml =
            "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"bad&#xFFFF;\">"
            "<SignedInfo>"
            "<CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>"
            "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>"
            "<Reference URI=\"#x\"><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>"
            "<DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</DigestValue></Reference>"
            "</SignedInfo>"
            "<SignatureValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</SignatureValue>"
            "</Signature>";
        CXML_BLOB b2 = { 1, (ULONG)strlen(illegal_numref_xml), (const BYTE *)illegal_numref_xml };
        HCRYPTXML_T hd2 = NULL;
        hr = pOpenDec(NULL, 0, NULL, 0, &b2, &hd2);
        CHECK(FAILED(hr) && hd2 == NULL, "CryptXmlOpenToDecode illegal &#xFFFF; rejected hr=%#lx", (unsigned long)hr);
        if (hd2) pClose(hd2);
    }

    pClose(hSig);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_shell32_pidl();
    test_msvfw32_mciwnd();
    test_cryptxml_escape();
    CoUninitialize();
    if (g_fails) {
        printf("TEST_H33_P2_PIDL_VFW_XML_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H33_P2_PIDL_VFW_XML_1440 OK\n");
    return 0;
}
