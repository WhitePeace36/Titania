/*
 * sweep47_oracle.c - Sweep Pack 47: Multi-Step Core Library Fuzzer #13
 *
 * Covers 5 rich document, database, media-graph & web-service Windows libraries (200 x 5 = 1,000 steps):
 *   1. fuzz.richedit (200 steps): msftedit.dll (RICHEDIT50W window: EM_REPLACESEL,
 *                                 EM_EXSETSEL/EM_EXGETSEL, EM_GETTEXTLENGTHEX, EM_GETTEXTEX,
 *                                 EM_GETTEXTRANGE, EM_GETLINECOUNT, EM_LINEINDEX, EM_LINELENGTH,
 *                                 EM_FINDTEXTEXW, EM_SETCHARFORMAT/EM_GETCHARFORMAT,
 *                                 EM_SETPARAFORMAT/EM_GETPARAFORMAT, EM_CANUNDO/EM_UNDO/EM_REDO,
 *                                 EM_STREAMIN/EM_STREAMOUT SF_TEXT & SF_RTF)
 *   2. fuzz.msi      (200 steps): msi.dll (Windows Installer DB: MsiOpenDatabaseW CREATE/TRANSACT,
 *                                 CREATE TABLE, MsiDatabaseOpenViewW + Execute + Fetch + Modify
 *                                 INSERT/UPDATE/DELETE/ASSIGN, MsiCreateRecord + Set/Get String/Int/
 *                                 DataSize/IsNull/FieldCount/ClearData, MsiDatabaseGetPrimaryKeysW,
 *                                 MsiDatabaseIsTablePersistentW, MsiDatabaseCommit)
 *   3. fuzz.sqlite   (200 steps): winsqlite3.dll (SQLite3 :memory: DB: sqlite3_open_v2, sqlite3_exec,
 *                                 sqlite3_prepare_v2, bind_int/int64/double/text/blob/null,
 *                                 sqlite3_step, column_count/type/int/int64/text/bytes, reset,
 *                                 clear_bindings, finalize, SAVEPOINT/ROLLBACK TO/RELEASE,
 *                                 sqlite3_changes, sqlite3_last_insert_rowid, sqlite3_errcode)
 *   4. fuzz.dshow    (200 steps): quartz.dll (CLSID_FilterGraph IGraphBuilder/IFilterGraph/
 *                                 IMediaControl/IMediaSeeking, CLSID_MemoryAllocator IMemAllocator +
 *                                 IMediaSample SetProperties/Commit/GetBuffer/Time/ActualDataLength/
 *                                 SyncPoint/Discontinuity/Preroll/Decommit) + msdmo.dll
 *                                 (MoInitMediaType/MoCopyMediaType/MoFreeMediaType/MoCreateMediaType/
 *                                 MoDuplicateMediaType/MoDeleteMediaType)
 *   5. fuzz.web      (200 steps): webservices.dll (WsCreate/Reset/FreeError, WsCreate/Alloc/Reset/
 *                                 FreeHeap, WsCreateXmlBuffer + Writer/Reader roundtrip,
 *                                 WsDateTimeToFileTime/WsFileTimeToDateTime) + httpapi.dll
 *                                 (HttpInitialize/CreateServerSession/CreateUrlGroup/QueryUrlGroup/
 *                                 CreateRequestQueue/Shutdown/Close/Terminate) + websocket.dll
 *                                 (WebSocketCreateClientHandle/ServerHandle/BeginClientHandshake/
 *                                 BeginServerHandshake/EndHandshake/Abort/Delete)
 *
 * Static imports: ONLY kernel32.dll + CRT. All rng_u32() calls explicitly sequenced.
 * Each domain seeds g_rng independently so domains are 100% isolated.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <richedit.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494147ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }

/* =========================================================================
 * DOMAIN 1: RichEdit (msftedit.dll RICHEDIT50W) (200 steps)
 * ========================================================================= */
typedef struct {
    const BYTE *src;
    LONG len;
    LONG pos;
} SW_STREAM_IN;

typedef struct {
    BYTE buf[4096];
    LONG len;
} SW_STREAM_OUT;

static DWORD CALLBACK sw_stream_in_cb(DWORD_PTR cookie, LPBYTE pbBuff, LONG cb, LONG *pcb)
{
    SW_STREAM_IN *st = (SW_STREAM_IN *)cookie;
    LONG rem = st->len - st->pos;
    if (rem <= 0) { *pcb = 0; return 0; }
    LONG take = cb < rem ? cb : rem;
    memcpy(pbBuff, st->src + st->pos, (size_t)take);
    st->pos += take;
    *pcb = take;
    return 0;
}

static DWORD CALLBACK sw_stream_out_cb(DWORD_PTR cookie, LPBYTE pbBuff, LONG cb, LONG *pcb)
{
    SW_STREAM_OUT *st = (SW_STREAM_OUT *)cookie;
    LONG avail = (LONG)sizeof(st->buf) - st->len;
    LONG take = cb < avail ? cb : avail;
    if (take > 0) {
        memcpy(st->buf + st->len, pbBuff, (size_t)take);
        st->len += take;
    }
    *pcb = cb;
    return 0;
}

static void fuzz_richedit(void)
{
    g_rng = 0x5249434845443437ULL;
    HMODULE hU32 = LoadLibraryA("user32.dll");
    HMODULE hRE  = LoadLibraryA("msftedit.dll");
    if (!hU32 || !hRE) return;

    typedef HWND    (WINAPI *PFN_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    typedef BOOL    (WINAPI *PFN_DestroyWindow)(HWND);
    typedef LRESULT (WINAPI *PFN_SendMessageW)(HWND, UINT, WPARAM, LPARAM);

    PFN_CreateWindowExW pCreate = (PFN_CreateWindowExW)GetProcAddress(hU32, "CreateWindowExW");
    PFN_DestroyWindow   pDest   = (PFN_DestroyWindow)GetProcAddress(hU32, "DestroyWindow");
    PFN_SendMessageW    pSend   = (PFN_SendMessageW)GetProcAddress(hU32, "SendMessageW");
    if (!pCreate || !pDest || !pSend) return;

    HWND hw = pCreate(0, L"RICHEDIT50W", L"",
                      WS_POPUP | ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_WANTRETURN,
                      0, 0, 320, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (!hw) return;

    static const WCHAR *kSnips[8] = {
        L"Hello", L" World\r\n", L"Alpha Beta", L"12345",
        L"LineA\r\nLineB", L"foo_bar", L"", L"Gamma!"
    };
    static const char *kRtf[2] = {
        "{\\rtf1\\ansi{\\b BoldText} plain}",
        "{\\rtf1\\ansi First\\par Second}"
    };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.richedit.%03d", step);
        uint32_t op = rng_u32(12);

        if (op == 0) {
            /* Set selection & replace text */
            GETTEXTLENGTHEX gtl = { GTL_DEFAULT, 1200 };
            LONG tlen = (LONG)pSend(hw, EM_GETTEXTLENGTHEX, (WPARAM)&gtl, 0);
            uint32_t r1 = rng_u32((uint32_t)(tlen + 3));
            uint32_t r2 = rng_u32((uint32_t)(tlen + 3));
            uint32_t si = rng_u32(8);
            CHARRANGE cr;
            cr.cpMin = (LONG)(r1 <= r2 ? r1 : r2);
            cr.cpMax = (LONG)(r1 <= r2 ? r2 : r1);
            if (tlen > 200) { cr.cpMin = 0; cr.cpMax = tlen / 2; }
            pSend(hw, EM_EXSETSEL, 0, (LPARAM)&cr);
            pSend(hw, EM_REPLACESEL, TRUE, (LPARAM)kSnips[si]);
            CHARRANGE out = { -9, -9 };
            pSend(hw, EM_EXGETSEL, 0, (LPARAM)&out);
            LONG nlen = (LONG)pSend(hw, EM_GETTEXTLENGTHEX, (WPARAM)&gtl, 0);
            snprintf(val, sizeof(val), "rep:%ld:%ld", (long)out.cpMin, (long)out.cpMax);
            snprintf(ex, sizeof(ex), "len=%ld", (long)nlen);
            emit(k, val, "0", ex);
        } else if (op == 1) {
            /* EM_GETTEXTEX + CRC32 */
            WCHAR buf[512];
            memset(buf, 0, sizeof(buf));
            GETTEXTEX gt;
            memset(&gt, 0, sizeof(gt));
            gt.cb = sizeof(buf);
            gt.flags = GT_DEFAULT;
            gt.codepage = 1200;
            LRESULT n = pSend(hw, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)buf);
            uint32_t c = (n > 0) ? crc32_buf(buf, (size_t)n * sizeof(WCHAR)) : 0;
            snprintf(val, sizeof(val), "get:%ld", (long)n);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 2) {
            /* EM_GETTEXTRANGE */
            GETTEXTLENGTHEX gtl = { GTL_DEFAULT, 1200 };
            LONG tlen = (LONG)pSend(hw, EM_GETTEXTLENGTHEX, (WPARAM)&gtl, 0);
            uint32_t a = rng_u32((uint32_t)(tlen + 2));
            uint32_t b = rng_u32((uint32_t)(tlen + 2));
            WCHAR buf[512];
            memset(buf, 0, sizeof(buf));
            TEXTRANGEW tr;
            tr.chrg.cpMin = (LONG)(a <= b ? a : b);
            tr.chrg.cpMax = (LONG)(a <= b ? b : a);
            if (tr.chrg.cpMax - tr.chrg.cpMin > 500) tr.chrg.cpMax = tr.chrg.cpMin + 500;
            tr.lpstrText = buf;
            LRESULT n = pSend(hw, EM_GETTEXTRANGE, 0, (LPARAM)&tr);
            uint32_t c = (n > 0) ? crc32_buf(buf, (size_t)n * sizeof(WCHAR)) : 0;
            snprintf(val, sizeof(val), "rng:%ld", (long)n);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 3) {
            /* Line count / index / length */
            LRESULT lc = pSend(hw, EM_GETLINECOUNT, 0, 0);
            uint32_t li_idx = rng_u32((uint32_t)(lc > 0 ? lc + 2 : 3));
            LRESULT idx = pSend(hw, EM_LINEINDEX, (WPARAM)li_idx, 0);
            LRESULT llen = (idx >= 0) ? pSend(hw, EM_LINELENGTH, (WPARAM)idx, 0) : -99;
            snprintf(val, sizeof(val), "line:%ld:%ld", (long)lc, (long)idx);
            snprintf(ex, sizeof(ex), "llen=%ld", (long)llen);
            emit(k, val, "0", ex);
        } else if (op == 4) {
            /* EM_FINDTEXTEXW */
            static const WCHAR *kNeedles[4] = { L"Hello", L"Line", L"Alpha", L"ZZZ" };
            uint32_t ni = rng_u32(4);
            uint32_t flags = (rng_u32(2) ? 0x00000004u /* FR_MATCHCASE */ : 0u) | 0x00000001u /* FR_DOWN */;
            FINDTEXTEXW ft;
            memset(&ft, 0, sizeof(ft));
            ft.chrg.cpMin = 0;
            ft.chrg.cpMax = -1;
            ft.lpstrText = kNeedles[ni];
            LRESULT pos = pSend(hw, EM_FINDTEXTEXW, (WPARAM)flags, (LPARAM)&ft);
            snprintf(val, sizeof(val), "find:%ld", (long)pos);
            snprintf(ex, sizeof(ex), "r=%ld..%ld", (long)ft.chrgText.cpMin, (long)ft.chrgText.cpMax);
            emit(k, val, "0", ex);
        } else if (op == 5) {
            /* Set & get CHARFORMAT2W */
            uint32_t bold = rng_u32(2);
            uint32_t ital = rng_u32(2);
            uint32_t ht   = 160 + rng_u32(5) * 40;
            CHARFORMAT2W cf;
            memset(&cf, 0, sizeof(cf));
            cf.cbSize = sizeof(cf);
            cf.dwMask = CFM_BOLD | CFM_ITALIC | CFM_SIZE | CFM_COLOR;
            cf.dwEffects = (bold ? CFE_BOLD : 0) | (ital ? CFE_ITALIC : 0);
            cf.yHeight = (LONG)ht;
            cf.crTextColor = RGB(bold ? 200 : 10, ital ? 100 : 20, 30);
            LRESULT sr = pSend(hw, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
            CHARFORMAT2W out;
            memset(&out, 0, sizeof(out));
            out.cbSize = sizeof(out);
            LRESULT gm = pSend(hw, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&out);
            snprintf(val, sizeof(val), "cf:%ld:%u", (long)sr, (unsigned)((out.dwEffects & (CFE_BOLD | CFE_ITALIC))));
            snprintf(ex, sizeof(ex), "ht=%ld:m=%u", (long)out.yHeight, (unsigned)(gm & (CFM_BOLD | CFM_ITALIC | CFM_SIZE)));
            emit(k, val, "0", ex);
        } else if (op == 6) {
            /* Set & get PARAFORMAT2 */
            uint32_t align = 1 + rng_u32(3); /* PFA_LEFT/RIGHT/CENTER */
            PARAFORMAT2 pf;
            memset(&pf, 0, sizeof(pf));
            pf.cbSize = sizeof(pf);
            pf.dwMask = PFM_ALIGNMENT | PFM_STARTINDENT;
            pf.wAlignment = (WORD)align;
            pf.dxStartIndent = (LONG)(rng_u32(4) * 180);
            LRESULT sr = pSend(hw, EM_SETPARAFORMAT, 0, (LPARAM)&pf);
            PARAFORMAT2 out;
            memset(&out, 0, sizeof(out));
            out.cbSize = sizeof(out);
            pSend(hw, EM_GETPARAFORMAT, 0, (LPARAM)&out);
            snprintf(val, sizeof(val), "pf:%ld:%u", (long)sr, (unsigned)out.wAlignment);
            snprintf(ex, sizeof(ex), "ind=%ld", (long)out.dxStartIndent);
            emit(k, val, "0", ex);
        } else if (op == 7) {
            /* Undo / Redo */
            uint32_t do_redo = rng_u32(2);
            LRESULT can = pSend(hw, do_redo ? EM_CANREDO : EM_CANUNDO, 0, 0);
            LRESULT act = pSend(hw, do_redo ? EM_REDO : EM_UNDO, 0, 0);
            GETTEXTLENGTHEX gtl = { GTL_DEFAULT, 1200 };
            LONG tlen = (LONG)pSend(hw, EM_GETTEXTLENGTHEX, (WPARAM)&gtl, 0);
            snprintf(val, sizeof(val), "ur:%u:%ld:%ld", do_redo, (long)can, (long)act);
            snprintf(ex, sizeof(ex), "len=%ld", (long)tlen);
            emit(k, val, "0", ex);
        } else if (op == 8) {
            /* StreamIn SF_TEXT (Unicode) */
            uint32_t si = rng_u32(8);
            const WCHAR *s = kSnips[si];
            SW_STREAM_IN st = { (const BYTE *)s, (LONG)(wcslen(s) * sizeof(WCHAR)), 0 };
            EDITSTREAM es = { (DWORD_PTR)&st, 0, sw_stream_in_cb };
            LRESULT n = pSend(hw, EM_STREAMIN, SF_TEXT | SF_UNICODE, (LPARAM)&es);
            GETTEXTLENGTHEX gtl = { GTL_DEFAULT, 1200 };
            LONG tlen = (LONG)pSend(hw, EM_GETTEXTLENGTHEX, (WPARAM)&gtl, 0);
            snprintf(val, sizeof(val), "sin_txt:%ld:%lu", (long)n, (unsigned long)es.dwError);
            snprintf(ex, sizeof(ex), "len=%ld", (long)tlen);
            emit(k, val, "0", ex);
        } else if (op == 9) {
            /* StreamIn SF_RTF */
            uint32_t ri = rng_u32(2);
            SW_STREAM_IN st = { (const BYTE *)kRtf[ri], (LONG)strlen(kRtf[ri]), 0 };
            EDITSTREAM es = { (DWORD_PTR)&st, 0, sw_stream_in_cb };
            LRESULT n = pSend(hw, EM_STREAMIN, SF_RTF, (LPARAM)&es);
            WCHAR buf[128];
            memset(buf, 0, sizeof(buf));
            GETTEXTEX gt;
            memset(&gt, 0, sizeof(gt));
            gt.cb = sizeof(buf);
            gt.flags = GT_DEFAULT;
            gt.codepage = 1200;
            LRESULT gl = pSend(hw, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)buf);
            uint32_t c = (gl > 0) ? crc32_buf(buf, (size_t)gl * sizeof(WCHAR)) : 0;
            snprintf(val, sizeof(val), "sin_rtf:%ld:%lu", (long)(n > 0), (unsigned long)es.dwError);
            snprintf(ex, sizeof(ex), "gl=%ld:crc=%08X", (long)gl, c);
            emit(k, val, "0", ex);
        } else if (op == 10) {
            /* StreamOut SF_TEXT | SF_UNICODE */
            SW_STREAM_OUT st;
            st.len = 0;
            EDITSTREAM es = { (DWORD_PTR)&st, 0, sw_stream_out_cb };
            LRESULT n = pSend(hw, EM_STREAMOUT, SF_TEXT | SF_UNICODE, (LPARAM)&es);
            uint32_t c = (st.len > 0) ? crc32_buf(st.buf, (size_t)st.len) : 0;
            snprintf(val, sizeof(val), "sout_txt:%ld:%ld", (long)n, (long)st.len);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else {
            /* Select all + EM_GETTEXTLENGTHEX GTL_NUMCHARS vs GTL_NUMBYTES */
            CHARRANGE all = { 0, -1 };
            pSend(hw, EM_EXSETSEL, 0, (LPARAM)&all);
            CHARRANGE got = { -1, -1 };
            pSend(hw, EM_EXGETSEL, 0, (LPARAM)&got);
            GETTEXTLENGTHEX g1 = { GTL_NUMCHARS, 1200 };
            GETTEXTLENGTHEX g2 = { GTL_NUMBYTES, 1200 };
            LRESULT nc = pSend(hw, EM_GETTEXTLENGTHEX, (WPARAM)&g1, 0);
            LRESULT nb = pSend(hw, EM_GETTEXTLENGTHEX, (WPARAM)&g2, 0);
            snprintf(val, sizeof(val), "selall:%ld:%ld", (long)got.cpMin, (long)got.cpMax);
            snprintf(ex, sizeof(ex), "nc=%ld:nb=%ld", (long)nc, (long)nb);
            emit(k, val, "0", ex);
        }
    }

    pDest(hw);
}

/* =========================================================================
 * DOMAIN 2: Windows Installer DB (msi.dll) (200 steps)
 * ========================================================================= */
typedef DWORD MSIHANDLE;
#define SW_MSIDBOPEN_CREATEDIRECT ((LPCWSTR)(ULONG_PTR)4)
#define SW_MSIMODIFY_INSERT       1
#define SW_MSIMODIFY_UPDATE       2
#define SW_MSIMODIFY_ASSIGN       3
#define SW_MSIMODIFY_DELETE       6

static void fuzz_msi(void)
{
    g_rng = 0x4D534944423437ULL;
    HMODULE hMsi = LoadLibraryA("msi.dll");
    if (!hMsi) return;

    typedef UINT      (WINAPI *PFN_MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, MSIHANDLE *);
    typedef UINT      (WINAPI *PFN_MsiDatabaseOpenViewW)(MSIHANDLE, LPCWSTR, MSIHANDLE *);
    typedef UINT      (WINAPI *PFN_MsiViewExecute)(MSIHANDLE, MSIHANDLE);
    typedef UINT      (WINAPI *PFN_MsiViewFetch)(MSIHANDLE, MSIHANDLE *);
    typedef UINT      (WINAPI *PFN_MsiViewModify)(MSIHANDLE, int, MSIHANDLE);
    typedef UINT      (WINAPI *PFN_MsiViewClose)(MSIHANDLE);
    typedef UINT      (WINAPI *PFN_MsiCloseHandle)(MSIHANDLE);
    typedef MSIHANDLE (WINAPI *PFN_MsiCreateRecord)(UINT);
    typedef UINT      (WINAPI *PFN_MsiRecordSetStringW)(MSIHANDLE, UINT, LPCWSTR);
    typedef UINT      (WINAPI *PFN_MsiRecordSetInteger)(MSIHANDLE, UINT, int);
    typedef UINT      (WINAPI *PFN_MsiRecordGetStringW)(MSIHANDLE, UINT, LPWSTR, DWORD *);
    typedef int       (WINAPI *PFN_MsiRecordGetInteger)(MSIHANDLE, UINT);
    typedef UINT      (WINAPI *PFN_MsiRecordDataSize)(MSIHANDLE, UINT);
    typedef BOOL      (WINAPI *PFN_MsiRecordIsNull)(MSIHANDLE, UINT);
    typedef UINT      (WINAPI *PFN_MsiRecordGetFieldCount)(MSIHANDLE);
    typedef UINT      (WINAPI *PFN_MsiRecordClearData)(MSIHANDLE);
    typedef UINT      (WINAPI *PFN_MsiDatabaseCommit)(MSIHANDLE);
    typedef UINT      (WINAPI *PFN_MsiDatabaseGetPrimaryKeysW)(MSIHANDLE, LPCWSTR, MSIHANDLE *);
    typedef int       (WINAPI *PFN_MsiDatabaseIsTablePersistentW)(MSIHANDLE, LPCWSTR);

    PFN_MsiOpenDatabaseW            pOpenDb   = (PFN_MsiOpenDatabaseW)GetProcAddress(hMsi, "MsiOpenDatabaseW");
    PFN_MsiDatabaseOpenViewW        pOpenView = (PFN_MsiDatabaseOpenViewW)GetProcAddress(hMsi, "MsiDatabaseOpenViewW");
    PFN_MsiViewExecute              pExec     = (PFN_MsiViewExecute)GetProcAddress(hMsi, "MsiViewExecute");
    PFN_MsiViewFetch                pFetch    = (PFN_MsiViewFetch)GetProcAddress(hMsi, "MsiViewFetch");
    PFN_MsiViewModify               pMod      = (PFN_MsiViewModify)GetProcAddress(hMsi, "MsiViewModify");
    PFN_MsiViewClose                pVClose   = (PFN_MsiViewClose)GetProcAddress(hMsi, "MsiViewClose");
    PFN_MsiCloseHandle              pClose    = (PFN_MsiCloseHandle)GetProcAddress(hMsi, "MsiCloseHandle");
    PFN_MsiCreateRecord             pCrRec    = (PFN_MsiCreateRecord)GetProcAddress(hMsi, "MsiCreateRecord");
    PFN_MsiRecordSetStringW         pSetStr   = (PFN_MsiRecordSetStringW)GetProcAddress(hMsi, "MsiRecordSetStringW");
    PFN_MsiRecordSetInteger         pSetInt   = (PFN_MsiRecordSetInteger)GetProcAddress(hMsi, "MsiRecordSetInteger");
    PFN_MsiRecordGetStringW         pGetStr   = (PFN_MsiRecordGetStringW)GetProcAddress(hMsi, "MsiRecordGetStringW");
    PFN_MsiRecordGetInteger         pGetInt   = (PFN_MsiRecordGetInteger)GetProcAddress(hMsi, "MsiRecordGetInteger");
    PFN_MsiRecordDataSize           pDataSz   = (PFN_MsiRecordDataSize)GetProcAddress(hMsi, "MsiRecordDataSize");
    PFN_MsiRecordIsNull             pIsNull   = (PFN_MsiRecordIsNull)GetProcAddress(hMsi, "MsiRecordIsNull");
    PFN_MsiRecordGetFieldCount      pFldCnt   = (PFN_MsiRecordGetFieldCount)GetProcAddress(hMsi, "MsiRecordGetFieldCount");
    PFN_MsiRecordClearData          pClrRec   = (PFN_MsiRecordClearData)GetProcAddress(hMsi, "MsiRecordClearData");
    PFN_MsiDatabaseCommit           pCommit   = (PFN_MsiDatabaseCommit)GetProcAddress(hMsi, "MsiDatabaseCommit");
    PFN_MsiDatabaseGetPrimaryKeysW  pPKeys    = (PFN_MsiDatabaseGetPrimaryKeysW)GetProcAddress(hMsi, "MsiDatabaseGetPrimaryKeysW");
    PFN_MsiDatabaseIsTablePersistentW pIsPers = (PFN_MsiDatabaseIsTablePersistentW)GetProcAddress(hMsi, "MsiDatabaseIsTablePersistentW");

    if (!pOpenDb || !pOpenView || !pExec || !pFetch || !pMod || !pVClose || !pClose || !pCrRec) return;

    WCHAR tdir[MAX_PATH], dbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    swprintf(dbpath, MAX_PATH, L"%ssw47_msi_%lu.msi", tdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(dbpath);

    MSIHANDLE hDb = 0;
    if (pOpenDb(dbpath, SW_MSIDBOPEN_CREATEDIRECT, &hDb) != 0 || !hDb) return;

    MSIHANDLE hV = 0;
    if (pOpenView(hDb, L"CREATE TABLE `Items` (`Id` CHAR(32) NOT NULL, `Val` LONG, `Tag` CHAR(64) PRIMARY KEY `Id`)", &hV) == 0) {
        pExec(hV, 0);
        pVClose(hV);
        pClose(hV);
    }

    static const WCHAR *kKeys[8] = { L"k0", L"k1", L"k2", L"k3", L"k4", L"k5", L"k6", L"k7" };
    static const WCHAR *kTags[5] = { L"alpha", L"beta", L"gamma", L"", L"delta_9" };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.msi.%03d", step);
        uint32_t op = rng_u32(8);

        if (op == 0) {
            /* INSERT via parameterized view */
            uint32_t ki = rng_u32(8);
            int32_t iv = (int32_t)(rng_u32(200)) - 50;
            uint32_t ti = rng_u32(5);
            MSIHANDLE v = 0, r = pCrRec(3);
            pSetStr(r, 1, kKeys[ki]);
            pSetInt(r, 2, iv);
            pSetStr(r, 3, kTags[ti]);
            UINT r1 = pOpenView(hDb, L"INSERT INTO `Items` (`Id`, `Val`, `Tag`) VALUES (?, ?, ?)", &v);
            UINT r2 = (r1 == 0) ? pExec(v, r) : 9999;
            if (v) { pVClose(v); pClose(v); }
            pClose(r);
            snprintf(val, sizeof(val), "ins:%u:%u", r1, r2);
            emit(k, val, "0", "-");
        } else if (op == 1) {
            /* SELECT ORDER BY Id and CRC32 all rows */
            MSIHANDLE v = 0;
            UINT r1 = pOpenView(hDb, L"SELECT `Id`, `Val`, `Tag` FROM `Items` ORDER BY `Id`", &v);
            UINT r2 = (r1 == 0) ? pExec(v, 0) : 9999;
            uint32_t c = 0x12345678u;
            int cnt = 0;
            if (r2 == 0) {
                MSIHANDLE row = 0;
                while (pFetch(v, &row) == 0 && row) {
                    WCHAR s1[64], s3[128];
                    DWORD l1 = 64, l3 = 128;
                    pGetStr(row, 1, s1, &l1);
                    int iv = pGetInt(row, 2);
                    pGetStr(row, 3, s3, &l3);
                    c ^= crc32_buf(s1, l1 * sizeof(WCHAR)) + (uint32_t)iv * 2654435761u + crc32_buf(s3, l3 * sizeof(WCHAR));
                    pClose(row);
                    row = 0;
                    cnt++;
                }
            }
            if (v) { pVClose(v); pClose(v); }
            snprintf(val, sizeof(val), "sel:%u:%u:%d", r1, r2, cnt);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 2) {
            /* SELECT WHERE Id = ? then MsiViewModify UPDATE or DELETE */
            uint32_t ki = rng_u32(8);
            uint32_t do_del = rng_u32(2);
            int32_t nv = (int32_t)rng_u32(500);
            uint32_t ti = rng_u32(5);
            MSIHANDLE v = 0, pr = pCrRec(1), row = 0;
            pSetStr(pr, 1, kKeys[ki]);
            UINT r1 = pOpenView(hDb, L"SELECT `Id`, `Val`, `Tag` FROM `Items` WHERE `Id` = ?", &v);
            UINT r2 = (r1 == 0) ? pExec(v, pr) : 9999;
            UINT r3 = (r2 == 0) ? pFetch(v, &row) : 9999;
            UINT r4 = 9999;
            if (r3 == 0 && row) {
                if (do_del) {
                    r4 = pMod(v, SW_MSIMODIFY_DELETE, row);
                } else {
                    pSetInt(row, 2, nv);
                    pSetStr(row, 3, kTags[ti]);
                    r4 = pMod(v, SW_MSIMODIFY_UPDATE, row);
                }
                pClose(row);
            }
            if (v) { pVClose(v); pClose(v); }
            pClose(pr);
            snprintf(val, sizeof(val), "mod:%u:%u:%u", do_del, r3, r4);
            emit(k, val, "0", "-");
        } else if (op == 3) {
            /* MsiViewModify INSERT or ASSIGN */
            uint32_t ki = rng_u32(8);
            uint32_t use_assign = rng_u32(2);
            int32_t nv = (int32_t)rng_u32(300);
            MSIHANDLE v = 0, r = pCrRec(3);
            pSetStr(r, 1, kKeys[ki]);
            pSetInt(r, 2, nv);
            pSetStr(r, 3, L"modtag");
            UINT r1 = pOpenView(hDb, L"SELECT `Id`, `Val`, `Tag` FROM `Items`", &v);
            UINT r2 = (r1 == 0) ? pExec(v, 0) : 9999;
            UINT r3 = (r2 == 0) ? pMod(v, use_assign ? SW_MSIMODIFY_ASSIGN : SW_MSIMODIFY_INSERT, r) : 9999;
            if (v) { pVClose(v); pClose(v); }
            pClose(r);
            snprintf(val, sizeof(val), "vmod:%u:%u", use_assign, r3);
            emit(k, val, "0", "-");
        } else if (op == 4) {
            /* Standalone MsiCreateRecord field ops */
            uint32_t fc = 1 + rng_u32(4);
            int32_t iv = (int32_t)rng_u32(1000) - 500;
            uint32_t ti = rng_u32(5);
            MSIHANDLE r = pCrRec(fc);
            UINT cnt = pFldCnt(r);
            BOOL n0 = pIsNull(r, 1);
            pSetInt(r, 1, iv);
            int got_i = pGetInt(r, 1);
            UINT dsz = 0;
            if (fc >= 2) {
                pSetStr(r, 2, kTags[ti]);
                dsz = pDataSz(r, 2);
            }
            UINT cl = pClrRec(r);
            BOOL n1 = pIsNull(r, 1);
            pClose(r);
            snprintf(val, sizeof(val), "rec:%u:%d:%d:%u", cnt, (int)n0, got_i, dsz);
            snprintf(ex, sizeof(ex), "cl=%u:n1=%d", cl, (int)n1);
            emit(k, val, "0", ex);
        } else if (op == 5) {
            /* Record GetString buffer-too-small + exact */
            uint32_t ti = rng_u32(5);
            MSIHANDLE r = pCrRec(2);
            pSetStr(r, 1, kTags[ti]);
            WCHAR small_b[2] = { 0, 0 };
            DWORD l_sm = 2;
            UINT r_sm = pGetStr(r, 1, small_b, &l_sm);
            WCHAR full_b[32];
            DWORD l_fl = 32;
            UINT r_fl = pGetStr(r, 1, full_b, &l_fl);
            pClose(r);
            snprintf(val, sizeof(val), "gstr:%u:%lu:%u:%lu", r_sm, (unsigned long)l_sm, r_fl, (unsigned long)l_fl);
            emit(k, val, "0", "-");
        } else if (op == 6) {
            /* PrimaryKeys + IsTablePersistent + Commit */
            MSIHANDLE pk = 0;
            UINT rp = pPKeys(hDb, L"Items", &pk);
            UINT pkc = pk ? pFldCnt(pk) : 0;
            if (pk) pClose(pk);
            int pers1 = pIsPers(hDb, L"Items");
            int pers2 = pIsPers(hDb, L"NoSuchTable");
            UINT rc = pCommit(hDb);
            snprintf(val, sizeof(val), "meta:%u:%u:%d:%d", rp, pkc, pers1, pers2);
            snprintf(ex, sizeof(ex), "cm=%u", rc);
            emit(k, val, "0", ex);
        } else {
            /* Invalid SQL / invalid handle negative probes */
            uint32_t neg = rng_u32(3);
            if (neg == 0) {
                MSIHANDLE v = 0;
                UINT r = pOpenView(hDb, L"SELECT `Id` FROM `MissingTbl`", &v);
                if (v) pClose(v);
                snprintf(val, sizeof(val), "neg_tbl:%u", r);
            } else if (neg == 1) {
                MSIHANDLE v = 0;
                UINT r = pOpenView(hDb, L"SELECT ??? BAD SQL", &v);
                if (v) pClose(v);
                snprintf(val, sizeof(val), "neg_sql:%u", r);
            } else {
                UINT r = pCommit(0xDEADu);
                snprintf(val, sizeof(val), "neg_h:%u", r);
            }
            emit(k, val, "0", "-");
        }
    }

    pClose(hDb);
    DeleteFileW(dbpath);
}

/* =========================================================================
 * DOMAIN 3: WinSQLite3 (winsqlite3.dll) (200 steps)
 * ========================================================================= */
static void fuzz_sqlite(void)
{
    g_rng = 0x53514C4954453437ULL;
    HMODULE hSq = LoadLibraryA("winsqlite3.dll");
    if (!hSq) return;

    typedef int     (WINAPI *PFN_sq_open_v2)(const char *, void **, int, const char *);
    typedef int     (WINAPI *PFN_sq_close)(void *);
    typedef int     (WINAPI *PFN_sq_exec)(void *, const char *, void *, void *, char **);
    typedef int     (WINAPI *PFN_sq_prepare_v2)(void *, const char *, int, void **, const char **);
    typedef int     (WINAPI *PFN_sq_bind_int)(void *, int, int);
    typedef int     (WINAPI *PFN_sq_bind_int64)(void *, int, int64_t);
    typedef int     (WINAPI *PFN_sq_bind_double)(void *, int, double);
    typedef int     (WINAPI *PFN_sq_bind_text)(void *, int, const char *, int, void *);
    typedef int     (WINAPI *PFN_sq_bind_blob)(void *, int, const void *, int, void *);
    typedef int     (WINAPI *PFN_sq_bind_null)(void *, int);
    typedef int     (WINAPI *PFN_sq_step)(void *);
    typedef int     (WINAPI *PFN_sq_reset)(void *);
    typedef int     (WINAPI *PFN_sq_clear_bindings)(void *);
    typedef int     (WINAPI *PFN_sq_finalize)(void *);
    typedef int     (WINAPI *PFN_sq_column_count)(void *);
    typedef int     (WINAPI *PFN_sq_column_type)(void *, int);
    typedef int     (WINAPI *PFN_sq_column_int)(void *, int);
    typedef int64_t (WINAPI *PFN_sq_column_int64)(void *, int);
    typedef const unsigned char *(WINAPI *PFN_sq_column_text)(void *, int);
    typedef int     (WINAPI *PFN_sq_column_bytes)(void *, int);
    typedef int     (WINAPI *PFN_sq_changes)(void *);
    typedef int64_t (WINAPI *PFN_sq_last_rowid)(void *);
    typedef int     (WINAPI *PFN_sq_errcode)(void *);
    typedef void    (WINAPI *PFN_sq_free)(void *);

    PFN_sq_open_v2        pOpen   = (PFN_sq_open_v2)GetProcAddress(hSq, "sqlite3_open_v2");
    PFN_sq_close          pClose  = (PFN_sq_close)GetProcAddress(hSq, "sqlite3_close");
    PFN_sq_exec           pExec   = (PFN_sq_exec)GetProcAddress(hSq, "sqlite3_exec");
    PFN_sq_prepare_v2     pPrep   = (PFN_sq_prepare_v2)GetProcAddress(hSq, "sqlite3_prepare_v2");
    PFN_sq_bind_int       pBInt   = (PFN_sq_bind_int)GetProcAddress(hSq, "sqlite3_bind_int");
    PFN_sq_bind_int64     pBI64   = (PFN_sq_bind_int64)GetProcAddress(hSq, "sqlite3_bind_int64");
    PFN_sq_bind_double    pBDbl   = (PFN_sq_bind_double)GetProcAddress(hSq, "sqlite3_bind_double");
    PFN_sq_bind_text      pBTxt   = (PFN_sq_bind_text)GetProcAddress(hSq, "sqlite3_bind_text");
    PFN_sq_bind_blob      pBBlb   = (PFN_sq_bind_blob)GetProcAddress(hSq, "sqlite3_bind_blob");
    PFN_sq_bind_null      pBNul   = (PFN_sq_bind_null)GetProcAddress(hSq, "sqlite3_bind_null");
    PFN_sq_step           pStep   = (PFN_sq_step)GetProcAddress(hSq, "sqlite3_step");
    PFN_sq_reset          pReset  = (PFN_sq_reset)GetProcAddress(hSq, "sqlite3_reset");
    PFN_sq_clear_bindings pClrB   = (PFN_sq_clear_bindings)GetProcAddress(hSq, "sqlite3_clear_bindings");
    PFN_sq_finalize       pFin    = (PFN_sq_finalize)GetProcAddress(hSq, "sqlite3_finalize");
    PFN_sq_column_count   pCCnt   = (PFN_sq_column_count)GetProcAddress(hSq, "sqlite3_column_count");
    PFN_sq_column_type    pCTyp   = (PFN_sq_column_type)GetProcAddress(hSq, "sqlite3_column_type");
    PFN_sq_column_int     pCInt   = (PFN_sq_column_int)GetProcAddress(hSq, "sqlite3_column_int");
    PFN_sq_column_int64   pCI64   = (PFN_sq_column_int64)GetProcAddress(hSq, "sqlite3_column_int64");
    PFN_sq_column_text    pCTxt   = (PFN_sq_column_text)GetProcAddress(hSq, "sqlite3_column_text");
    PFN_sq_column_bytes   pCByt   = (PFN_sq_column_bytes)GetProcAddress(hSq, "sqlite3_column_bytes");
    PFN_sq_changes        pChg    = (PFN_sq_changes)GetProcAddress(hSq, "sqlite3_changes");
    PFN_sq_last_rowid     pRowId  = (PFN_sq_last_rowid)GetProcAddress(hSq, "sqlite3_last_insert_rowid");
    PFN_sq_errcode        pErr    = (PFN_sq_errcode)GetProcAddress(hSq, "sqlite3_errcode");
    PFN_sq_free           pFree   = (PFN_sq_free)GetProcAddress(hSq, "sqlite3_free");

    if (!pOpen || !pClose || !pExec || !pPrep || !pStep || !pFin) return;

    void *db = NULL;
    if (pOpen(":memory:", &db, 6 /* READWRITE|CREATE */, NULL) != 0 || !db) return;

    pExec(db, "CREATE TABLE kv (k INTEGER PRIMARY KEY, v INT, d REAL, s TEXT, b BLOB);", NULL, NULL, NULL);

    void *st_ins = NULL, *st_sel = NULL, *st_del = NULL;
    pPrep(db, "INSERT OR REPLACE INTO kv(k,v,d,s,b) VALUES(?,?,?,?,?);", -1, &st_ins, NULL);
    pPrep(db, "SELECT k,v,d,s,b FROM kv WHERE k >= ? ORDER BY k;", -1, &st_sel, NULL);
    pPrep(db, "DELETE FROM kv WHERE k = ?;", -1, &st_del, NULL);

    int sp_depth = 0;
    static const char *kStrs[5] = { "one", "two", "three", "", "hello_sqlite" };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.sqlite.%03d", step);
        uint32_t op = rng_u32(8);

        if (op == 0 || op == 1) {
            /* Bind + INSERT OR REPLACE */
            int key = (int)rng_u32(16);
            int64_t iv = (int64_t)(rng_u32(1000)) - 250;
            uint32_t si = rng_u32(5);
            uint32_t is_null = rng_u32(4) == 0;
            BYTE blob[4] = { (BYTE)key, (BYTE)(step & 0xFF), 0xA5, 0x5A };
            pReset(st_ins);
            pClrB(st_ins);
            pBInt(st_ins, 1, key);
            if (is_null) pBNul(st_ins, 2); else pBI64(st_ins, 2, iv);
            pBDbl(st_ins, 3, (double)key * 0.5);
            pBTxt(st_ins, 4, kStrs[si], -1, (void *)(intptr_t)-1 /* SQLITE_TRANSIENT */);
            pBBlb(st_ins, 5, blob, 4, (void *)(intptr_t)-1);
            int rc = pStep(st_ins);
            int ch = pChg(db);
            int64_t rid = pRowId(db);
            snprintf(val, sizeof(val), "ins:%d:%d", rc, ch);
            snprintf(ex, sizeof(ex), "rid=%lld", (long long)rid);
            emit(k, val, "0", ex);
        } else if (op == 2 || op == 3) {
            /* Query & aggregate CRC */
            int min_k = (int)rng_u32(8);
            pReset(st_sel);
            pBInt(st_sel, 1, min_k);
            int rows = 0, cc = pCCnt(st_sel);
            uint32_t c = 0x9E3779B9u;
            int rc;
            while ((rc = pStep(st_sel)) == 100 /* SQLITE_ROW */) {
                int kk = pCInt(st_sel, 0);
                int t1 = pCTyp(st_sel, 1);
                int64_t v1 = pCI64(st_sel, 1);
                const unsigned char *s = pCTxt(st_sel, 3);
                int sl = pCByt(st_sel, 3);
                int bl = pCByt(st_sel, 4);
                c ^= (uint32_t)kk * 31u + (uint32_t)t1 * 17u + (uint32_t)v1 + (uint32_t)bl * 7u;
                if (s && sl > 0) c ^= crc32_buf(s, (size_t)sl);
                rows++;
            }
            snprintf(val, sizeof(val), "sel:%d:%d:%d", rc, cc, rows);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 4) {
            /* Delete row */
            int key = (int)rng_u32(16);
            pReset(st_del);
            pBInt(st_del, 1, key);
            int rc = pStep(st_del);
            int ch = pChg(db);
            snprintf(val, sizeof(val), "del:%d:%d", rc, ch);
            emit(k, val, "0", "-");
        } else if (op == 5) {
            /* Savepoint push / release / rollback */
            uint32_t sub = rng_u32(3);
            int rc = 0;
            if (sub == 0 && sp_depth < 2) {
                char sql[32];
                snprintf(sql, sizeof(sql), "SAVEPOINT sp%d;", sp_depth);
                rc = pExec(db, sql, NULL, NULL, NULL);
                if (rc == 0) sp_depth++;
            } else if (sub == 1 && sp_depth > 0) {
                char sql[40];
                snprintf(sql, sizeof(sql), "ROLLBACK TO sp%d;", sp_depth - 1);
                rc = pExec(db, sql, NULL, NULL, NULL);
            } else if (sp_depth > 0) {
                char sql[32];
                snprintf(sql, sizeof(sql), "RELEASE sp%d;", sp_depth - 1);
                rc = pExec(db, sql, NULL, NULL, NULL);
                if (rc == 0) sp_depth--;
            }
            snprintf(val, sizeof(val), "sp:%u:%d:%d", sub, sp_depth, rc);
            emit(k, val, "0", "-");
        } else if (op == 6) {
            /* Aggregate SQL via prepare_v2 */
            void *st = NULL;
            int r1 = pPrep(db, "SELECT COUNT(*), COALESCE(SUM(v), 0) FROM kv;", -1, &st, NULL);
            int r2 = (r1 == 0 && st) ? pStep(st) : -1;
            int64_t cnt = (r2 == 100) ? pCI64(st, 0) : -1;
            int64_t sum = (r2 == 100) ? pCI64(st, 1) : -1;
            if (st) pFin(st);
            snprintf(val, sizeof(val), "agg:%d:%lld", r2, (long long)cnt);
            snprintf(ex, sizeof(ex), "sum=%lld", (long long)sum);
            emit(k, val, "0", ex);
        } else {
            /* Constraint / syntax error codes */
            uint32_t neg = rng_u32(2);
            char *em = NULL;
            int rc = pExec(db, neg ? "INSERT INTO kv(k,v) VALUES(1,1),(1,2);" : "SELECT * FROM no_such_tbl;",
                           NULL, NULL, &em);
            int ec = pErr(db);
            if (em && pFree) pFree(em);
            snprintf(val, sizeof(val), "err:%u:%d:%d", neg, rc, ec);
            emit(k, val, "0", "-");
        }
    }

    while (sp_depth > 0) {
        char sql[32];
        snprintf(sql, sizeof(sql), "RELEASE sp%d;", --sp_depth);
        pExec(db, sql, NULL, NULL, NULL);
    }
    if (st_ins) pFin(st_ins);
    if (st_sel) pFin(st_sel);
    if (st_del) pFin(st_del);
    pClose(db);
}

/* =========================================================================
 * DOMAIN 4: DirectShow (quartz.dll) + DMO (msdmo.dll) (200 steps)
 * ========================================================================= */
typedef struct {
    LONG cBuffers;
    LONG cbBuffer;
    LONG cbAlign;
    LONG cbPrefix;
} SW_ALLOC_PROPS;

typedef struct {
    GUID   majortype;
    GUID   subtype;
    BOOL   bFixedSizeSamples;
    BOOL   bTemporalCompression;
    ULONG  lSampleSize;
    GUID   formattype;
    void  *pUnk;
    ULONG  cbFormat;
    BYTE  *pbFormat;
} SW_DMO_MT;

static const GUID SW_CLSID_FilterGraph =
    { 0xE436EBB3u, 0x524Fu, 0x11CEu, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID SW_CLSID_MemoryAllocator =
    { 0x1E651CC0u, 0xB199u, 0x11D0u, { 0x82, 0x12, 0x00, 0xC0, 0x4F, 0xC3, 0x2C, 0x45 } };
static const GUID SW_IID_IGraphBuilder =
    { 0x56A868A9u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID SW_IID_IMediaControl =
    { 0x56A868B1u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID SW_IID_IMediaSeeking =
    { 0x36B73880u, 0xC2C8u, 0x11CFu, { 0x8B, 0x46, 0x00, 0x80, 0x5F, 0x6C, 0xEF, 0x60 } };
static const GUID SW_IID_IMemAllocator =
    { 0x56A8689Cu, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID SW_TIME_FORMAT_MEDIA_TIME =
    { 0x7B785574u, 0x8C82u, 0x11CFu, { 0xBC, 0x0C, 0x00, 0xAA, 0x00, 0xAC, 0x74, 0xF6 } };

static void fuzz_dshow(void)
{
    g_rng = 0x4453484F573437ULL;
    HMODULE hOle = LoadLibraryA("ole32.dll");
    HMODULE hDmo = LoadLibraryA("msdmo.dll");
    if (!hOle) return;

    typedef HRESULT (WINAPI *PFN_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
    PFN_CoCreateInstance pCCI = (PFN_CoCreateInstance)GetProcAddress(hOle, "CoCreateInstance");
    if (!pCCI) return;

    typedef HRESULT (WINAPI *PFN_MoInitMT)(SW_DMO_MT *, DWORD);
    typedef HRESULT (WINAPI *PFN_MoFreeMT)(SW_DMO_MT *);
    typedef HRESULT (WINAPI *PFN_MoCopyMT)(SW_DMO_MT *, const SW_DMO_MT *);
    typedef HRESULT (WINAPI *PFN_MoCreateMT)(SW_DMO_MT **, DWORD);
    typedef HRESULT (WINAPI *PFN_MoDeleteMT)(SW_DMO_MT *);
    typedef HRESULT (WINAPI *PFN_MoDupMT)(SW_DMO_MT **, const SW_DMO_MT *);

    PFN_MoInitMT   pMoInit = hDmo ? (PFN_MoInitMT)GetProcAddress(hDmo, "MoInitMediaType") : NULL;
    PFN_MoFreeMT   pMoFree = hDmo ? (PFN_MoFreeMT)GetProcAddress(hDmo, "MoFreeMediaType") : NULL;
    PFN_MoCopyMT   pMoCopy = hDmo ? (PFN_MoCopyMT)GetProcAddress(hDmo, "MoCopyMediaType") : NULL;
    PFN_MoCreateMT pMoCr   = hDmo ? (PFN_MoCreateMT)GetProcAddress(hDmo, "MoCreateMediaType") : NULL;
    PFN_MoDeleteMT pMoDel  = hDmo ? (PFN_MoDeleteMT)GetProcAddress(hDmo, "MoDeleteMediaType") : NULL;
    PFN_MoDupMT    pMoDup  = hDmo ? (PFN_MoDupMT)GetProcAddress(hDmo, "MoDuplicateMediaType") : NULL;

    typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetProps)(void *, SW_ALLOC_PROPS *, SW_ALLOC_PROPS *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetProps)(void *, SW_ALLOC_PROPS *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_NoArg)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetBuf)(void *, void **, LONGLONG *, LONGLONG *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SGetPtr)(void *, BYTE **);
    typedef LONG    (STDMETHODCALLTYPE *PFN_SGetLong)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SSetLong)(void *, LONG);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SGetTime)(void *, LONGLONG *, LONGLONG *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SSetTime)(void *, LONGLONG *, LONGLONG *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SSetBool)(void *, BOOL);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_MCState)(void *, LONG, LONG *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_MSGetCaps)(void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_MSIsFmt)(void *, const GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_MSGetFmt)(void *, GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_MSGetRate)(void *, double *);

    void *pGB = NULL, *pMC = NULL, *pMS = NULL, *pAlloc = NULL;
    pCCI(&SW_CLSID_FilterGraph, NULL, 1u, &SW_IID_IGraphBuilder, &pGB);
    if (pGB) {
        VCALL(pGB, 0, PFN_QI)(pGB, &SW_IID_IMediaControl, &pMC);
        VCALL(pGB, 0, PFN_QI)(pGB, &SW_IID_IMediaSeeking, &pMS);
    }
    pCCI(&SW_CLSID_MemoryAllocator, NULL, 1u, &SW_IID_IMemAllocator, &pAlloc);
    int committed = 0;

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.dshow.%03d", step);
        uint32_t op = rng_u32(7);

        if (op == 0 && pAlloc) {
            /* SetProperties + GetProperties */
            SW_ALLOC_PROPS req, act, got;
            req.cBuffers = 1 + (LONG)rng_u32(4);
            req.cbBuffer = 256 + (LONG)(rng_u32(4) * 256);
            req.cbAlign  = 1 << rng_u32(4);
            req.cbPrefix = 0;
            memset(&act, 0, sizeof(act));
            memset(&got, 0, sizeof(got));
            HRESULT h1 = VCALL(pAlloc, 3, PFN_SetProps)(pAlloc, &req, &act);
            HRESULT h2 = VCALL(pAlloc, 4, PFN_GetProps)(pAlloc, &got);
            snprintf(val, sizeof(val), "props:%08X:%08X", (unsigned)h1, (unsigned)h2);
            snprintf(ex, sizeof(ex), "c=%ld:b=%ld:a=%ld", (long)got.cBuffers, (long)got.cbBuffer, (long)got.cbAlign);
            emit(k, val, "0", ex);
        } else if (op == 1 && pAlloc) {
            /* Commit or Decommit */
            uint32_t do_c = rng_u32(2);
            HRESULT hr = VCALL(pAlloc, do_c ? 5 : 6, PFN_NoArg)(pAlloc);
            if (SUCCEEDED(hr)) committed = (int)do_c;
            snprintf(val, sizeof(val), "cd:%u:%08X", do_c, (unsigned)hr);
            emit(k, val, "0", "-");
        } else if (op == 2 && pAlloc) {
            /* GetBuffer + IMediaSample property roundtrip */
            void *pSamp = NULL;
            HRESULT hr = VCALL(pAlloc, 7, PFN_GetBuf)(pAlloc, &pSamp, NULL, NULL, 0);
            if (SUCCEEDED(hr) && pSamp) {
                BYTE *ptr = NULL;
                VCALL(pSamp, 3, PFN_SGetPtr)(pSamp, &ptr);
                LONG sz = VCALL(pSamp, 4, PFN_SGetLong)(pSamp);
                LONG setl = (LONG)(rng_u32((uint32_t)(sz > 0 ? sz : 1)) + 1);
                HRESULT hl = VCALL(pSamp, 12, PFN_SSetLong)(pSamp, setl);
                LONG gotl = VCALL(pSamp, 11, PFN_SGetLong)(pSamp);
                LONGLONG t1 = (LONGLONG)step * 100000LL, t2 = t1 + 50000LL, gt1 = -1, gt2 = -1;
                HRESULT ht1 = VCALL(pSamp, 6, PFN_SSetTime)(pSamp, &t1, &t2);
                HRESULT ht2 = VCALL(pSamp, 5, PFN_SGetTime)(pSamp, &gt1, &gt2);
                BOOL sp = rng_u32(2) != 0;
                VCALL(pSamp, 8, PFN_SSetBool)(pSamp, sp);
                HRESULT hsp = VCALL(pSamp, 7, PFN_NoArg)(pSamp);
                if (ptr && gotl > 0 && gotl <= sz) memset(ptr, (int)(step & 0x7F), (size_t)gotl);
                com_rel(pSamp);
                snprintf(val, sizeof(val), "samp:%08X:%ld:%08X", (unsigned)hl, (long)gotl, (unsigned)hsp);
                snprintf(ex, sizeof(ex), "t=%08X:%08X:%d", (unsigned)ht1, (unsigned)ht2, (gt1 == t1 && gt2 == t2));
                emit(k, val, "0", ex);
            } else {
                snprintf(val, sizeof(val), "samp_err:%08X:%d", (unsigned)hr, committed);
                emit(k, val, "0", "-");
            }
        } else if (op == 3 && pMC) {
            /* IMediaControl Run/Pause/Stop + GetState (vtable: 7=Run, 8=Pause, 9=Stop, 10=GetState) */
            uint32_t act = rng_u32(3);
            HRESULT hr = VCALL(pMC, 7 + act, PFN_NoArg)(pMC);
            LONG st = -1;
            HRESULT hs = VCALL(pMC, 10, PFN_MCState)(pMC, 0, &st);
            snprintf(val, sizeof(val), "mc:%u:%08X:%08X", act, (unsigned)hr, (unsigned)hs);
            snprintf(ex, sizeof(ex), "st=%ld", (long)st);
            emit(k, val, "0", ex);
        } else if (op == 4 && pMS) {
            /* IMediaSeeking Caps / TimeFormat / Rate (vtable: 3=GetCapabilities, 5=IsFormatSupported, 8=GetTimeFormat, 17=SetRate, 18=GetRate) */
            DWORD caps = 0;
            HRESULT h1 = VCALL(pMS, 3, PFN_MSGetCaps)(pMS, &caps);
            HRESULT h2 = VCALL(pMS, 5, PFN_MSIsFmt)(pMS, &SW_TIME_FORMAT_MEDIA_TIME);
            GUID fmt;
            memset(&fmt, 0, sizeof(fmt));
            HRESULT h3 = VCALL(pMS, 8, PFN_MSGetFmt)(pMS, &fmt);
            double rate = 0.0;
            HRESULT h4 = VCALL(pMS, 18, PFN_MSGetRate)(pMS, &rate);
            int fmt_eq = (memcmp(&fmt, &SW_TIME_FORMAT_MEDIA_TIME, sizeof(GUID)) == 0);
            snprintf(val, sizeof(val), "ms:%08X:%08X:%08X", (unsigned)h1, (unsigned)h2, (unsigned)h3);
            snprintf(ex, sizeof(ex), "feq=%d:r=%08X:%d", fmt_eq, (unsigned)h4, (int)(rate * 100.0));
            emit(k, val, "0", ex);
        } else if (op == 5 && pMoInit && pMoCopy && pMoFree) {
            /* MoInitMediaType / MoCopyMediaType / MoFreeMediaType */
            DWORD cbf = rng_u32(4) * 16u;
            SW_DMO_MT a, b;
            memset(&a, 0, sizeof(a));
            memset(&b, 0, sizeof(b));
            HRESULT h1 = pMoInit(&a, cbf);
            if (SUCCEEDED(h1) && a.pbFormat && cbf > 0) {
                for (DWORD i = 0; i < cbf; i++) a.pbFormat[i] = (BYTE)((step + i) & 0xFF);
            }
            a.lSampleSize = 1024 + cbf;
            HRESULT h2 = pMoCopy(&b, &a);
            uint32_t c = (SUCCEEDED(h2) && b.pbFormat && b.cbFormat) ? crc32_buf(b.pbFormat, b.cbFormat) : 0;
            HRESULT h3 = pMoFree(&a);
            HRESULT h4 = pMoFree(&b);
            snprintf(val, sizeof(val), "dmo:%08X:%08X:%08X:%08X", (unsigned)h1, (unsigned)h2, (unsigned)h3, (unsigned)h4);
            snprintf(ex, sizeof(ex), "cb=%lu:crc=%08X", (unsigned long)b.cbFormat, c);
            emit(k, val, "0", ex);
        } else if (pMoCr && pMoDup && pMoDel) {
            /* MoCreateMediaType / MoDuplicateMediaType / MoDeleteMediaType */
            DWORD cbf = 8u + rng_u32(4) * 8u;
            SW_DMO_MT *m1 = NULL, *m2 = NULL;
            HRESULT h1 = pMoCr(&m1, cbf);
            if (SUCCEEDED(h1) && m1 && m1->pbFormat) {
                for (DWORD i = 0; i < cbf; i++) m1->pbFormat[i] = (BYTE)((step * 3 + i) & 0xFF);
            }
            HRESULT h2 = (m1) ? pMoDup(&m2, m1) : E_FAIL;
            int eq = (m1 && m2 && m1->cbFormat == m2->cbFormat &&
                      memcmp(m1->pbFormat, m2->pbFormat, m1->cbFormat) == 0);
            HRESULT h3 = m1 ? pMoDel(m1) : S_OK;
            HRESULT h4 = m2 ? pMoDel(m2) : S_OK;
            snprintf(val, sizeof(val), "dmod:%08X:%08X:%d", (unsigned)h1, (unsigned)h2, eq);
            snprintf(ex, sizeof(ex), "del=%08X:%08X", (unsigned)h3, (unsigned)h4);
            emit(k, val, "0", ex);
        } else {
            emit(k, "skip", "0", "-");
        }
    }

    if (pAlloc && committed) VCALL(pAlloc, 6, PFN_NoArg)(pAlloc);
    com_rel(pAlloc);
    com_rel(pMS);
    com_rel(pMC);
    com_rel(pGB);
}

/* =========================================================================
 * DOMAIN 5: WebServices + HTTPAPI + WebSocket (200 steps)
 * ========================================================================= */
typedef struct {
    USHORT HttpApiMajorVersion;
    USHORT HttpApiMinorVersion;
} SW_HTTPAPI_VER;

typedef struct {
    ULONG  length;
    BYTE  *bytes;
    void  *dictionary;
    ULONG  id;
} SW_WS_XML_STR;

typedef struct {
    ULONGLONG ticks;
    ULONG     format;
} SW_WS_DATETIME;

typedef struct {
    char *pcName;
    ULONG ulNameLength;
    char *pcValue;
    ULONG ulValueLength;
} SW_WS_HDR;

static void fuzz_web(void)
{
    g_rng = 0x5745425356433437ULL;
    HMODULE hWs   = LoadLibraryA("webservices.dll");
    HMODULE hHttp = LoadLibraryA("httpapi.dll");
    HMODULE hSock = LoadLibraryA("websocket.dll");

    typedef HRESULT (WINAPI *PFN_WsCrErr)(const void *, ULONG, void **);
    typedef HRESULT (WINAPI *PFN_WsRstErr)(void *);
    typedef void    (WINAPI *PFN_WsFree)(void *);
    typedef HRESULT (WINAPI *PFN_WsCrHeap)(SIZE_T, SIZE_T, const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *PFN_WsAlloc)(void *, SIZE_T, void **, void *);
    typedef HRESULT (WINAPI *PFN_WsRstHeap)(void *, void *);
    typedef HRESULT (WINAPI *PFN_WsCrBuf)(void *, const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *PFN_WsCrWR)(const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *PFN_WsSetIOBuf)(void *, void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *PFN_WsWrStart)(void *, const SW_WS_XML_STR *, const SW_WS_XML_STR *, const SW_WS_XML_STR *, void *);
    typedef HRESULT (WINAPI *PFN_WsWrChars)(void *, const WCHAR *, ULONG, void *);
    typedef HRESULT (WINAPI *PFN_WsWrEnd)(void *, void *);
    typedef HRESULT (WINAPI *PFN_WsFlush)(void *, ULONG, const void *, void *);
    typedef HRESULT (WINAPI *PFN_WsRdStart)(void *, void *);
    typedef HRESULT (WINAPI *PFN_WsRdChars)(void *, WCHAR *, ULONG, ULONG *, void *);
    typedef HRESULT (WINAPI *PFN_WsRdEnd)(void *, void *);
    typedef HRESULT (WINAPI *PFN_WsDtToFt)(const SW_WS_DATETIME *, FILETIME *, void *);
    typedef HRESULT (WINAPI *PFN_WsFtToDt)(const FILETIME *, SW_WS_DATETIME *, void *);

    PFN_WsCrErr    pCrErr  = hWs ? (PFN_WsCrErr)GetProcAddress(hWs, "WsCreateError") : NULL;
    PFN_WsRstErr   pRstErr = hWs ? (PFN_WsRstErr)GetProcAddress(hWs, "WsResetError") : NULL;
    PFN_WsFree     pFrErr  = hWs ? (PFN_WsFree)GetProcAddress(hWs, "WsFreeError") : NULL;
    PFN_WsCrHeap   pCrHeap = hWs ? (PFN_WsCrHeap)GetProcAddress(hWs, "WsCreateHeap") : NULL;
    PFN_WsAlloc    pAlloc  = hWs ? (PFN_WsAlloc)GetProcAddress(hWs, "WsAlloc") : NULL;
    PFN_WsRstHeap  pRstHp  = hWs ? (PFN_WsRstHeap)GetProcAddress(hWs, "WsResetHeap") : NULL;
    PFN_WsFree     pFrHp   = hWs ? (PFN_WsFree)GetProcAddress(hWs, "WsFreeHeap") : NULL;
    PFN_WsCrBuf    pCrBuf  = hWs ? (PFN_WsCrBuf)GetProcAddress(hWs, "WsCreateXmlBuffer") : NULL;
    PFN_WsCrWR     pCrWr   = hWs ? (PFN_WsCrWR)GetProcAddress(hWs, "WsCreateWriter") : NULL;
    PFN_WsFree     pFrWr   = hWs ? (PFN_WsFree)GetProcAddress(hWs, "WsFreeWriter") : NULL;
    PFN_WsSetIOBuf pSetOut = hWs ? (PFN_WsSetIOBuf)GetProcAddress(hWs, "WsSetOutputToBuffer") : NULL;
    PFN_WsWrStart  pWrSt   = hWs ? (PFN_WsWrStart)GetProcAddress(hWs, "WsWriteStartElement") : NULL;
    PFN_WsWrChars  pWrCh   = hWs ? (PFN_WsWrChars)GetProcAddress(hWs, "WsWriteChars") : NULL;
    PFN_WsWrEnd    pWrEnd  = hWs ? (PFN_WsWrEnd)GetProcAddress(hWs, "WsWriteEndElement") : NULL;
    PFN_WsFlush    pFlush  = hWs ? (PFN_WsFlush)GetProcAddress(hWs, "WsFlushWriter") : NULL;
    PFN_WsCrWR     pCrRd   = hWs ? (PFN_WsCrWR)GetProcAddress(hWs, "WsCreateReader") : NULL;
    PFN_WsFree     pFrRd   = hWs ? (PFN_WsFree)GetProcAddress(hWs, "WsFreeReader") : NULL;
    PFN_WsSetIOBuf pSetIn  = hWs ? (PFN_WsSetIOBuf)GetProcAddress(hWs, "WsSetInputToBuffer") : NULL;
    PFN_WsRdStart  pRdSt   = hWs ? (PFN_WsRdStart)GetProcAddress(hWs, "WsReadStartElement") : NULL;
    PFN_WsRdChars  pRdCh   = hWs ? (PFN_WsRdChars)GetProcAddress(hWs, "WsReadChars") : NULL;
    PFN_WsRdEnd    pRdEnd  = hWs ? (PFN_WsRdEnd)GetProcAddress(hWs, "WsReadEndElement") : NULL;
    PFN_WsDtToFt   pDtToFt = hWs ? (PFN_WsDtToFt)GetProcAddress(hWs, "WsDateTimeToFileTime") : NULL;
    PFN_WsFtToDt   pFtToDt = hWs ? (PFN_WsFtToDt)GetProcAddress(hWs, "WsFileTimeToDateTime") : NULL;

    typedef ULONG (WINAPI *PFN_HttpInit)(SW_HTTPAPI_VER, ULONG, void *);
    typedef ULONG (WINAPI *PFN_HttpTerm)(ULONG, void *);
    typedef ULONG (WINAPI *PFN_HttpCrSess)(SW_HTTPAPI_VER, ULONGLONG *, ULONG);
    typedef ULONG (WINAPI *PFN_HttpClSess)(ULONGLONG);
    typedef ULONG (WINAPI *PFN_HttpCrGrp)(ULONGLONG, ULONGLONG *, ULONG);
    typedef ULONG (WINAPI *PFN_HttpClGrp)(ULONGLONG);
    typedef ULONG (WINAPI *PFN_HttpCrRQ)(SW_HTTPAPI_VER, LPCWSTR, void *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *PFN_HttpShutRQ)(HANDLE);
    typedef ULONG (WINAPI *PFN_HttpClRQ)(HANDLE);

    PFN_HttpInit   pHInit  = hHttp ? (PFN_HttpInit)GetProcAddress(hHttp, "HttpInitialize") : NULL;
    PFN_HttpTerm   pHTerm  = hHttp ? (PFN_HttpTerm)GetProcAddress(hHttp, "HttpTerminate") : NULL;
    PFN_HttpCrSess pHSess  = hHttp ? (PFN_HttpCrSess)GetProcAddress(hHttp, "HttpCreateServerSession") : NULL;
    PFN_HttpClSess pHClS   = hHttp ? (PFN_HttpClSess)GetProcAddress(hHttp, "HttpCloseServerSession") : NULL;
    PFN_HttpCrGrp  pHGrp   = hHttp ? (PFN_HttpCrGrp)GetProcAddress(hHttp, "HttpCreateUrlGroup") : NULL;
    PFN_HttpClGrp  pHClG   = hHttp ? (PFN_HttpClGrp)GetProcAddress(hHttp, "HttpCloseUrlGroup") : NULL;
    PFN_HttpCrRQ   pHRQ    = hHttp ? (PFN_HttpCrRQ)GetProcAddress(hHttp, "HttpCreateRequestQueue") : NULL;
    PFN_HttpShutRQ pHShRQ  = hHttp ? (PFN_HttpShutRQ)GetProcAddress(hHttp, "HttpShutdownRequestQueue") : NULL;
    PFN_HttpClRQ   pHClRQ  = hHttp ? (PFN_HttpClRQ)GetProcAddress(hHttp, "HttpCloseRequestQueue") : NULL;

    typedef HRESULT (WINAPI *PFN_WsCrCli)(const void *, ULONG, void **);
    typedef HRESULT (WINAPI *PFN_WsCrSrv)(const void *, ULONG, void **);
    typedef HRESULT (WINAPI *PFN_WsBegCli)(void *, const char **, ULONG, const char **, ULONG, const SW_WS_HDR *, ULONG, SW_WS_HDR **, ULONG *);
    typedef HRESULT (WINAPI *PFN_WsBegSrv)(void *, const char *, const char **, ULONG, const SW_WS_HDR *, ULONG, SW_WS_HDR **, ULONG *);
    typedef HRESULT (WINAPI *PFN_WsEndCli)(void *, const SW_WS_HDR *, ULONG, ULONG *, ULONG *, ULONG *);
    typedef HRESULT (WINAPI *PFN_WsEndSrv)(void *);
    typedef void    (WINAPI *PFN_WsDelH)(void *);

    PFN_WsCrCli  pWsCli  = hSock ? (PFN_WsCrCli)GetProcAddress(hSock, "WebSocketCreateClientHandle") : NULL;
    PFN_WsCrSrv  pWsSrv  = hSock ? (PFN_WsCrSrv)GetProcAddress(hSock, "WebSocketCreateServerHandle") : NULL;
    PFN_WsBegCli pWsBCli = hSock ? (PFN_WsBegCli)GetProcAddress(hSock, "WebSocketBeginClientHandshake") : NULL;
    PFN_WsBegSrv pWsBSrv = hSock ? (PFN_WsBegSrv)GetProcAddress(hSock, "WebSocketBeginServerHandshake") : NULL;
    PFN_WsEndCli pWsECli = hSock ? (PFN_WsEndCli)GetProcAddress(hSock, "WebSocketEndClientHandshake") : NULL;
    PFN_WsEndSrv pWsESrv = hSock ? (PFN_WsEndSrv)GetProcAddress(hSock, "WebSocketEndServerHandshake") : NULL;
    PFN_WsDelH   pWsDel  = hSock ? (PFN_WsDelH)GetProcAddress(hSock, "WebSocketDeleteHandle") : NULL;

    void *werr = NULL, *wheap = NULL;
    if (pCrErr) pCrErr(NULL, 0, &werr);
    if (pCrHeap) pCrHeap(65536, 4096, NULL, 0, &wheap, werr);

    SW_HTTPAPI_VER v2 = { 2, 0 };
    ULONG h_ok = (pHInit) ? pHInit(v2, 3u, NULL) : 1u;

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.web.%03d", step);
        uint32_t op = rng_u32(6);

        if (op == 0 && wheap && pAlloc && pRstHp) {
            /* WsAlloc + WsResetHeap */
            SIZE_T sz = (rng_u32(4) == 0) ? 100000u : (SIZE_T)(16 + rng_u32(512));
            void *p = NULL;
            HRESULT h1 = pAlloc(wheap, sz, &p, werr);
            HRESULT h2 = (rng_u32(3) == 0) ? pRstHp(wheap, werr) : S_OK;
            if (pRstErr && werr) pRstErr(werr);
            snprintf(val, sizeof(val), "heap:%08X:%d:%08X", (unsigned)h1, p != NULL, (unsigned)h2);
            emit(k, val, "0", "-");
        } else if (op == 1 && wheap && pCrBuf && pCrWr && pSetOut && pWrSt && pWrCh && pWrEnd && pFlush &&
                   pCrRd && pSetIn && pRdSt && pRdCh && pRdEnd) {
            /* XML Buffer Writer -> Reader roundtrip */
            static const char *kTags[4] = { "item", "node", "msg", "val" };
            static const WCHAR *kBody[4] = { L"HelloXML", L"12345", L"A&B<C>", L"Titania" };
            uint32_t ti = rng_u32(4), bi = rng_u32(4);
            void *xb = NULL, *wr = NULL, *rd = NULL;
            HRESULT h1 = pCrBuf(wheap, NULL, 0, &xb, werr);
            HRESULT h2 = pCrWr(NULL, 0, &wr, werr);
            HRESULT h3 = (SUCCEEDED(h1) && SUCCEEDED(h2)) ? pSetOut(wr, xb, NULL, 0, werr) : E_FAIL;
            SW_WS_XML_STR loc = { (ULONG)strlen(kTags[ti]), (BYTE *)kTags[ti], NULL, 0 };
            SW_WS_XML_STR ns  = { 0, (BYTE *)"", NULL, 0 };
            HRESULT h4 = SUCCEEDED(h3) ? pWrSt(wr, NULL, &loc, &ns, werr) : E_FAIL;
            HRESULT h5 = SUCCEEDED(h4) ? pWrCh(wr, kBody[bi], (ULONG)wcslen(kBody[bi]), werr) : E_FAIL;
            HRESULT h6 = SUCCEEDED(h5) ? pWrEnd(wr, werr) : E_FAIL;
            if (SUCCEEDED(h6)) pFlush(wr, 0, NULL, werr);
            WCHAR out[64];
            ULONG got = 0;
            HRESULT h7 = pCrRd(NULL, 0, &rd, werr);
            HRESULT h8 = (SUCCEEDED(h6) && SUCCEEDED(h7)) ? pSetIn(rd, xb, NULL, 0, werr) : E_FAIL;
            HRESULT h9 = SUCCEEDED(h8) ? pRdSt(rd, werr) : E_FAIL;
            HRESULT h10 = SUCCEEDED(h9) ? pRdCh(rd, out, 64, &got, werr) : E_FAIL;
            HRESULT h11 = SUCCEEDED(h10) ? pRdEnd(rd, werr) : E_FAIL;
            uint32_t c = (SUCCEEDED(h10) && got > 0) ? crc32_buf(out, got * sizeof(WCHAR)) : 0;
            if (wr && pFrWr) pFrWr(wr);
            if (rd && pFrRd) pFrRd(rd);
            pRstHp(wheap, werr);
            if (pRstErr && werr) pRstErr(werr);
            snprintf(val, sizeof(val), "xml:%08X:%08X:%lu", (unsigned)h6, (unsigned)h11, (unsigned long)got);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 2 && pDtToFt && pFtToDt) {
            /* WsFileTimeToDateTime <-> WsDateTimeToFileTime */
            uint32_t lo = rng_u32(0x7FFFFFFFu);
            uint32_t hi = 0x01D00000u + rng_u32(0x00100000u);
            FILETIME ft = { lo, hi }, ft2 = { 0, 0 };
            SW_WS_DATETIME dt;
            memset(&dt, 0, sizeof(dt));
            HRESULT h1 = pFtToDt(&ft, &dt, werr);
            HRESULT h2 = SUCCEEDED(h1) ? pDtToFt(&dt, &ft2, werr) : E_FAIL;
            int eq = (ft.dwLowDateTime == ft2.dwLowDateTime && ft.dwHighDateTime == ft2.dwHighDateTime);
            if (pRstErr && werr) pRstErr(werr);
            snprintf(val, sizeof(val), "dt:%08X:%08X:%d", (unsigned)h1, (unsigned)h2, eq);
            snprintf(ex, sizeof(ex), "fmt=%lu", (unsigned long)dt.format);
            emit(k, val, "0", ex);
        } else if (op == 3 && h_ok == 0 && pHSess && pHClS && pHGrp && pHClG) {
            /* HttpCreateServerSession -> HttpCreateUrlGroup -> Close */
            ULONGLONG sid = 0, gid = 0;
            ULONG r1 = pHSess(v2, &sid, 0);
            ULONG r2 = (r1 == 0) ? pHGrp(sid, &gid, 0) : 9999;
            ULONG r3 = (r2 == 0) ? pHClG(gid) : 9999;
            ULONG r4 = (r1 == 0) ? pHClS(sid) : 9999;
            snprintf(val, sizeof(val), "http:%lu:%lu:%lu:%lu", (unsigned long)r1, (unsigned long)r2, (unsigned long)r3, (unsigned long)r4);
            emit(k, val, "0", "-");
        } else if (op == 4 && h_ok == 0 && pHRQ && pHShRQ && pHClRQ) {
            /* Anonymous Request Queue create -> shutdown -> close */
            HANDLE hq = NULL;
            ULONG r1 = pHRQ(v2, NULL, NULL, 0, &hq);
            ULONG r2 = (r1 == 0 && hq) ? pHShRQ(hq) : 9999;
            ULONG r3 = (r1 == 0 && hq) ? pHClRQ(hq) : 9999;
            snprintf(val, sizeof(val), "hrq:%lu:%lu:%lu", (unsigned long)r1, (unsigned long)r2, (unsigned long)r3);
            emit(k, val, "0", "-");
        } else if (pWsCli && pWsSrv && pWsBCli && pWsBSrv && pWsECli && pWsESrv && pWsDel) {
            /* Full in-memory WebSocket client <-> server handshake */
            void *hc = NULL, *hs = NULL;
            HRESULT h1 = pWsCli(NULL, 0, &hc);
            HRESULT h2 = pWsSrv(NULL, 0, &hs);
            SW_WS_HDR *chdrs = NULL, *shdrs = NULL;
            ULONG ccnt = 0, scnt = 0;
            HRESULT h3 = (SUCCEEDED(h1)) ? pWsBCli(hc, NULL, 0, NULL, 0, NULL, 0, &chdrs, &ccnt) : E_FAIL;
            HRESULT h4 = (SUCCEEDED(h2) && SUCCEEDED(h3)) ? pWsBSrv(hs, NULL, NULL, 0, chdrs, ccnt, &shdrs, &scnt) : E_FAIL;
            HRESULT h5 = (SUCCEEDED(h4)) ? pWsESrv(hs) : E_FAIL;
            HRESULT h6 = (SUCCEEDED(h4)) ? pWsECli(hc, shdrs, scnt, NULL, NULL, NULL) : E_FAIL;
            if (hc) pWsDel(hc);
            if (hs) pWsDel(hs);
            snprintf(val, sizeof(val), "ws:%08X:%08X:%08X:%08X", (unsigned)h3, (unsigned)h4, (unsigned)h5, (unsigned)h6);
            snprintf(ex, sizeof(ex), "c=%lu:s=%lu", (unsigned long)ccnt, (unsigned long)scnt);
            emit(k, val, "0", ex);
        } else {
            emit(k, "skip", "0", "-");
        }
    }

    if (h_ok == 0 && pHTerm) pHTerm(3u, NULL);
    if (wheap && pFrHp) pFrHp(wheap);
    if (werr && pFrErr) pFrErr(werr);
}

int main(void)
{
    HMODULE hOle = LoadLibraryA("ole32.dll");
    if (hOle) {
        typedef HRESULT (WINAPI *PFN_CoInitEx)(void *, DWORD);
        PFN_CoInitEx pCI = (PFN_CoInitEx)GetProcAddress(hOle, "CoInitializeEx");
        if (pCI) pCI(NULL, 2 /* COINIT_APARTMENTTHREADED */);
    }

    printf("# sweep47_oracle: 5 stateful core library fuzzers x 200 steps = 1000 transitions\n");
    fuzz_richedit();
    fuzz_msi();
    fuzz_sqlite();
    fuzz_dshow();
    fuzz_web();

    if (hOle) {
        typedef void (WINAPI *PFN_CoUninit)(void);
        PFN_CoUninit pCU = (PFN_CoUninit)GetProcAddress(hOle, "CoUninitialize");
        if (pCU) pCU();
    }
    return 0;
}
