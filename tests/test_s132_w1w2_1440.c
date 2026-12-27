/* Regression test for Sweep 132 Win11 26100 Parity W1+W2 + Hunt 21 Slice 1 Sec 25 (H21-S1-31):
 *   S132-OPEN-1  (src/security.cpp):        CreateWellKnownSid(pSid=NULL, &cb>=req) writes *cb=req before FALSE/87
 *   S132-OPEN-2  (src/kernel32_p3_ext.cpp): SetMailslotInfo(hRegularFile) -> FALSE/ERROR_INVALID_PARAMETER (87)
 *   S132-OPEN-4  (src/file_path.cpp):       ReplaceFileW/A rejects unknown dwReplaceFlags with ERROR_INVALID_PARAMETER (87)
 *   S132-OPEN-5  (src/metafile.cpp):        PlayEnhMetaFile/EnumEnhMetaFile fail FALSE before callback on empty EMF
 *   H21-S1-31    (src/metafile.cpp):        CopyMetaFileW/CopyEnhMetaFileW OOM-probed single copy
 *   S132-OPEN-7  (src/cursoricon.cpp, src/user32_input.cpp):
 *                                           LoadImageW 0-byte .ico -> ERROR_FILE_INVALID (1006); bad uType keeps LastError
 *   S132-OPEN-8  (src/dialog.cpp):          MapDialogRect on raw CreateWindowExW("#32770") -> TRUE with {0,0,0,0}
 *   S132-OPEN-10 (src/shfileinfo.cpp):      SHGetFileInfoW(SHGFI_USEFILEATTRIBUTES|SHGFI_ATTRIBUTES|SHGFI_ATTR_SPECIFIED)
 *   S132-OPEN-11 (src/shlwapi_path.cpp):    PathSkipRootW/A(L"\\") -> p + 1
 *   S132-OPEN-13 (src/cabinet.cpp):         FDIIsCabinet sets erfOper=3 (FDIERROR_UNKNOWN_CABINET_VERSION) on bad MSCF header
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL [%s:%d]: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        g_fails++; \
    } \
} while (0)

#define SENT_ERR 0x13572468u

static WCHAR g_dir[MAX_PATH];

static void make_path(WCHAR *out, const WCHAR *name)
{
    _snwprintf(out, MAX_PATH, L"%ls\\%ls", g_dir, name);
}

static void write_bytes(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        if (len) WriteFile(h, data, len, &nw, NULL);
        CloseHandle(h);
    }
}

/* ---- 1. S132-OPEN-1: CreateWellKnownSid ---- */
static void test_wellknown_sid(void)
{
    BYTE buf[68];
    DWORD cb = 64;
    SetLastError(SENT_ERR);
    BOOL ok = CreateWellKnownSid(WinWorldSid, NULL, NULL, &cb);
    DWORD e = GetLastError();
    CHECK(!ok && e == ERROR_INVALID_PARAMETER && cb == 12,
          "OPEN-1 WinWorldSid NULL pSid: ok=%d err=%lu cb=%lu (want 0/87/12)", ok, (unsigned long)e, (unsigned long)cb);

    cb = 64;
    SetLastError(SENT_ERR);
    ok = CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, NULL, &cb);
    e = GetLastError();
    CHECK(!ok && e == ERROR_INVALID_PARAMETER && cb == 16,
          "OPEN-1 WinBuiltinAdministratorsSid NULL pSid: ok=%d err=%lu cb=%lu (want 0/87/16)", ok, (unsigned long)e, (unsigned long)cb);

    cb = 0;
    SetLastError(SENT_ERR);
    ok = CreateWellKnownSid(WinWorldSid, NULL, NULL, &cb);
    e = GetLastError();
    CHECK(!ok && e == ERROR_INSUFFICIENT_BUFFER && cb == 12,
          "OPEN-1 cb=0: ok=%d err=%lu cb=%lu (want 0/122/12)", ok, (unsigned long)e, (unsigned long)cb);

    cb = 64;
    SetLastError(SENT_ERR);
    ok = CreateWellKnownSid((WELL_KNOWN_SID_TYPE)999, NULL, buf, &cb);
    e = GetLastError();
    CHECK(!ok && e == ERROR_INVALID_PARAMETER && cb == 64,
          "OPEN-1 bad type: ok=%d err=%lu cb=%lu (want 0/87/64)", ok, (unsigned long)e, (unsigned long)cb);

    cb = sizeof buf;
    CHECK(CreateWellKnownSid(WinWorldSid, NULL, buf, &cb) && cb == 12 && IsWellKnownSid(buf, WinWorldSid),
          "OPEN-1 normal WinWorldSid");
}

/* ---- 2. S132-OPEN-2: SetMailslotInfo ---- */
static void test_mailslot_setinfo(void)
{
    WCHAR fp[MAX_PATH], mname[96];
    make_path(fp, L"ms_reg.txt");
    write_bytes(fp, "a", 1);

    HANDLE hf = CreateFileW(fp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "OPEN-2 open regular file");
    if (hf != INVALID_HANDLE_VALUE) {
        SetLastError(SENT_ERR);
        BOOL ok = SetMailslotInfo(hf, 10);
        DWORD e = GetLastError();
        CHECK(!ok && e == ERROR_INVALID_PARAMETER,
              "OPEN-2 SetMailslotInfo(reg file): ok=%d err=%lu (want 0/87)", ok, (unsigned long)e);
        CloseHandle(hf);
    }

    SetLastError(SENT_ERR);
    BOOL ok = SetMailslotInfo(INVALID_HANDLE_VALUE, 10);
    DWORD e = GetLastError();
    CHECK(!ok && e == ERROR_INVALID_HANDLE,
          "OPEN-2 SetMailslotInfo(INVALID_HANDLE_VALUE): ok=%d err=%lu (want 0/6)", ok, (unsigned long)e);

    _snwprintf(mname, 96, L"\\\\.\\mailslot\\s132_w1w2_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hm = CreateMailslotW(mname, 32, 0, NULL);
    CHECK(hm != INVALID_HANDLE_VALUE, "OPEN-2 CreateMailslotW");
    if (hm != INVALID_HANDLE_VALUE) {
        DWORD to = 0;
        CHECK(SetMailslotInfo(hm, 75) && GetMailslotInfo(hm, NULL, NULL, NULL, &to) && to == 75,
              "OPEN-2 SetMailslotInfo(server) to=%lu", (unsigned long)to);
        HANDLE hc = CreateFileW(mname, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hc != INVALID_HANDLE_VALUE) {
            SetLastError(SENT_ERR);
            ok = SetMailslotInfo(hc, 10);
            e = GetLastError();
            CHECK(!ok && e == ERROR_INVALID_PARAMETER,
                  "OPEN-2 SetMailslotInfo(client): ok=%d err=%lu (want 0/87)", ok, (unsigned long)e);
            CloseHandle(hc);
        }
        CloseHandle(hm);
    }
}

/* ---- 3. S132-OPEN-4: ReplaceFileW/A invalid flags ---- */
static void test_replacefile_flags(void)
{
    WCHAR f1[MAX_PATH], f2[MAX_PATH], fb[MAX_PATH];
    char a1[MAX_PATH], a2[MAX_PATH];
    make_path(f1, L"rf1.txt");
    make_path(f2, L"rf2.txt");
    make_path(fb, L"rfb.txt");
    write_bytes(f1, "OLD", 3);
    write_bytes(f2, "NEWDATA", 7);

    SetLastError(SENT_ERR);
    BOOL ok = ReplaceFileW(f1, f2, NULL, 0x8000u, NULL, NULL);
    DWORD e = GetLastError();
    CHECK(!ok && e == ERROR_INVALID_PARAMETER,
          "OPEN-4 ReplaceFileW(0x8000): ok=%d err=%lu (want 0/87)", ok, (unsigned long)e);
    CHECK(GetFileAttributesW(f1) != INVALID_FILE_ATTRIBUTES && GetFileAttributesW(f2) != INVALID_FILE_ATTRIBUTES,
          "OPEN-4 files untouched after bad flags");

    WideCharToMultiByte(CP_ACP, 0, f1, -1, a1, MAX_PATH, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, f2, -1, a2, MAX_PATH, NULL, NULL);
    SetLastError(SENT_ERR);
    ok = ReplaceFileA(a1, a2, NULL, 0x8u, NULL, NULL);
    e = GetLastError();
    CHECK(!ok && e == ERROR_INVALID_PARAMETER,
          "OPEN-4 ReplaceFileA(0x8): ok=%d err=%lu (want 0/87)", ok, (unsigned long)e);

    ok = ReplaceFileW(f1, f2, fb,
                      REPLACEFILE_WRITE_THROUGH | REPLACEFILE_IGNORE_MERGE_ERRORS | REPLACEFILE_IGNORE_ACL_ERRORS,
                      NULL, NULL);
    CHECK(ok && GetFileAttributesW(fb) != INVALID_FILE_ATTRIBUTES && GetFileAttributesW(f2) == INVALID_FILE_ATTRIBUTES,
          "OPEN-4 ReplaceFileW valid flags");
}

/* ---- 4. S132-OPEN-5 & H21-S1-31: EnhMetaFile empty play/enum & Copy*MetaFile ---- */
static int CALLBACK emf_count_cb(HDC dc, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM lp)
{
    (void)dc; (void)t; (void)r; (void)n;
    (*(int *)lp)++;
    return 1;
}

static void test_metafile_empty_and_copy(void)
{
    HDC emdc = CreateEnhMetaFileW(NULL, NULL, NULL, L"S132App\0S132Title\0");
    HENHMETAFILE hm = emdc ? CloseEnhMetaFile(emdc) : NULL;
    CHECK(hm != NULL, "OPEN-5 empty EMF created");
    if (hm) {
        ENHMETAHEADER hdr;
        memset(&hdr, 0, sizeof hdr);
        CHECK(GetEnhMetaFileHeader(hm, sizeof hdr, &hdr) >= 88 && hdr.rclFrame.right < hdr.rclFrame.left,
              "OPEN-5 empty EMF rclFrame=(%ld,%ld,%ld,%ld)",
              (long)hdr.rclFrame.left, (long)hdr.rclFrame.top, (long)hdr.rclFrame.right, (long)hdr.rclFrame.bottom);

        HDC dc = CreateCompatibleDC(NULL);
        RECT rc = { 0, 0, 10, 10 };
        CHECK(!PlayEnhMetaFile(dc, hm, &rc), "OPEN-5 PlayEnhMetaFile(empty) must return FALSE");

        int cnt = 0;
        BOOL en = EnumEnhMetaFile(dc, hm, emf_count_cb, &cnt, &rc);
        CHECK(!en && cnt == 0, "OPEN-5 EnumEnhMetaFile(dc, empty): en=%d cnt=%d (want 0/0)", en, cnt);

        /* Info-only enum (NULL hdc) still enumerates records */
        cnt = 0;
        en = EnumEnhMetaFile(NULL, hm, emf_count_cb, &cnt, NULL);
        CHECK(en && cnt >= 1, "OPEN-5 EnumEnhMetaFile(NULL, empty): en=%d cnt=%d", en, cnt);

        /* CopyEnhMetaFileW round-trip (H21-S1-31) */
        WCHAR ef[MAX_PATH];
        make_path(ef, L"copy_test.emf");
        HENHMETAFILE hc = CopyEnhMetaFileW(hm, ef);
        CHECK(hc != NULL && GetEnhMetaFileBits(hc, 0, NULL) == GetEnhMetaFileBits(hm, 0, NULL),
              "H21-S1-31 CopyEnhMetaFileW(file)");
        if (hc) DeleteEnhMetaFile(hc);
        HENHMETAFILE hcm = CopyEnhMetaFileW(hm, NULL);
        CHECK(hcm != NULL && GetEnhMetaFileBits(hcm, 0, NULL) == GetEnhMetaFileBits(hm, 0, NULL),
              "H21-S1-31 CopyEnhMetaFileW(mem)");
        if (hcm) DeleteEnhMetaFile(hcm);

        DeleteDC(dc);
        DeleteEnhMetaFile(hm);
    }

    /* Non-empty EMF still plays and enumerates normally */
    HDC em2 = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    if (em2) {
        Rectangle(em2, 0, 0, 10, 10);
        HENHMETAFILE hm2 = CloseEnhMetaFile(em2);
        HDC dc = CreateCompatibleDC(NULL);
        RECT rc = { 0, 0, 10, 10 };
        int cnt = 0;
        CHECK(hm2 && PlayEnhMetaFile(dc, hm2, &rc), "OPEN-5 non-empty PlayEnhMetaFile");
        CHECK(hm2 && EnumEnhMetaFile(dc, hm2, emf_count_cb, &cnt, &rc) && cnt >= 2,
              "OPEN-5 non-empty EnumEnhMetaFile cnt=%d", cnt);
        DeleteDC(dc);
        if (hm2) DeleteEnhMetaFile(hm2);
    }

    /* Empty EMF with explicit non-empty frame plays normally */
    RECT explicit_frame = { 0, 0, 1000, 1000 };
    HDC em3 = CreateEnhMetaFileW(NULL, NULL, &explicit_frame, NULL);
    if (em3) {
        HENHMETAFILE hm3 = CloseEnhMetaFile(em3);
        HDC dc = CreateCompatibleDC(NULL);
        RECT rc = { 0, 0, 10, 10 };
        CHECK(hm3 && PlayEnhMetaFile(dc, hm3, &rc), "OPEN-5 explicit-frame empty PlayEnhMetaFile");
        DeleteDC(dc);
        if (hm3) DeleteEnhMetaFile(hm3);
    }

    /* CopyMetaFileW round-trip (H21-S1-31) */
    HDC wdc = CreateMetaFileW(NULL);
    if (wdc) {
        Rectangle(wdc, 0, 0, 8, 8);
        HMETAFILE wm = CloseMetaFile(wdc);
        CHECK(wm != NULL, "H21-S1-31 CloseMetaFile");
        if (wm) {
            WCHAR wf[MAX_PATH];
            make_path(wf, L"copy_test.wmf");
            HMETAFILE wc = CopyMetaFileW(wm, wf);
            CHECK(wc != NULL && GetMetaFileBitsEx(wc, 0, NULL) == GetMetaFileBitsEx(wm, 0, NULL),
                  "H21-S1-31 CopyMetaFileW");
            if (wc) DeleteMetaFile(wc);
            DeleteMetaFile(wm);
        }
    }
}

/* ---- 5. S132-OPEN-7: LoadImageW/A 0-byte .ico & bad uType ---- */
static void test_loadimage_errors(void)
{
    WCHAR f0[MAX_PATH];
    make_path(f0, L"empty.ico");
    write_bytes(f0, "", 0);

    SetLastError(SENT_ERR);
    HANDLE h0 = LoadImageW(NULL, f0, IMAGE_ICON, 0, 0, LR_LOADFROMFILE);
    DWORD e0 = GetLastError();
    CHECK(h0 == NULL && e0 == ERROR_FILE_INVALID,
          "OPEN-7 0-byte .ico IMAGE_ICON: h=%p err=%lu (want NULL/1006)", h0, (unsigned long)e0);

    SetLastError(SENT_ERR);
    HANDLE hc0 = LoadImageW(NULL, f0, IMAGE_CURSOR, 0, 0, LR_LOADFROMFILE);
    DWORD ec0 = GetLastError();
    CHECK(hc0 == NULL && ec0 == ERROR_FILE_INVALID,
          "OPEN-7 0-byte .ico IMAGE_CURSOR: h=%p err=%lu (want NULL/1006)", hc0, (unsigned long)ec0);

    SetLastError(SENT_ERR);
    HANDLE hbt = LoadImageW(NULL, MAKEINTRESOURCEW(32512), 99, 0, 0, LR_SHARED);
    DWORD ebt = GetLastError();
    CHECK(hbt == NULL && ebt == SENT_ERR,
          "OPEN-7 LoadImageW uType=99: h=%p err=%#lx (want NULL/kept)", hbt, (unsigned long)ebt);

    SetLastError(SENT_ERR);
    HANDLE hbta = LoadImageA(GetModuleHandleA(NULL), MAKEINTRESOURCEA(100), 7, 0, 0, 0);
    DWORD ebta = GetLastError();
    CHECK(hbta == NULL && ebta == SENT_ERR,
          "OPEN-7 LoadImageA uType=7: h=%p err=%#lx (want NULL/kept)", hbta, (unsigned long)ebta);
}

/* ---- 6. S132-OPEN-8: MapDialogRect on raw #32770 ---- */
static INT_PTR CALLBACK dummy_dlgproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)h; (void)w; (void)l;
    return m == WM_INITDIALOG ? TRUE : FALSE;
}

static void test_mapdialogrect_raw32770(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    HWND dlg = CreateWindowExW(0, L"#32770", L"D", WS_POPUP, 0, 0, 200, 200, NULL, NULL, hi, NULL);
    CHECK(dlg != NULL, "OPEN-8 CreateWindowExW(#32770)");
    if (dlg) {
        RECT rc = { 2, 4, 10, 20 };
        BOOL ok = MapDialogRect(dlg, &rc);
        CHECK(ok && rc.left == 0 && rc.top == 0 && rc.right == 0 && rc.bottom == 0,
              "OPEN-8 MapDialogRect(raw #32770): ok=%d rc=(%ld,%ld,%ld,%ld)",
              ok, (long)rc.left, (long)rc.top, (long)rc.right, (long)rc.bottom);

        SetLastError(SENT_ERR);
        CHECK(!MapDialogRect(dlg, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "OPEN-8 MapDialogRect(raw #32770, NULL)");
        DestroyWindow(dlg);
    }

    /* Plain non-dialog window still fails with ERROR_WINDOW_NOT_DIALOG (1420) */
    HWND st = CreateWindowExW(0, L"STATIC", L"S", WS_POPUP, 0, 0, 50, 50, NULL, NULL, hi, NULL);
    if (st) {
        RECT rc = { 1, 2, 3, 4 };
        SetLastError(SENT_ERR);
        BOOL ok = MapDialogRect(st, &rc);
        CHECK(!ok && GetLastError() == ERROR_WINDOW_NOT_DIALOG && rc.left == 1 && rc.bottom == 4,
              "OPEN-8 MapDialogRect(STATIC): ok=%d err=%lu", ok, (unsigned long)GetLastError());
        DestroyWindow(st);
    }

    /* Real template dialog maps to positive pixels */
    #pragma pack(push, 2)
    struct { DLGTEMPLATE dt; WORD menu, cls, title; } tpl;
    #pragma pack(pop)
    memset(&tpl, 0, sizeof tpl);
    tpl.dt.style = WS_POPUP;
    tpl.dt.cx = 100; tpl.dt.cy = 100;
    HWND rdlg = CreateDialogIndirectParamW(hi, &tpl.dt, NULL, dummy_dlgproc, 0);
    if (rdlg) {
        RECT rc = { 0, 0, 4, 8 };
        CHECK(MapDialogRect(rdlg, &rc) && rc.right > 0 && rc.bottom > 0,
              "OPEN-8 real dialog MapDialogRect: (%ld,%ld)", (long)rc.right, (long)rc.bottom);
        DestroyWindow(rdlg);
    }
}

/* ---- 7. S132-OPEN-10: SHGetFileInfoW USEFILEATTRIBUTES | ATTRIBUTES ---- */
static void test_shgetfileinfo_attrs(void)
{
    SHFILEINFOW sfi;

    memset(&sfi, 0, sizeof sfi);
    sfi.dwAttributes = SFGAO_READONLY | SFGAO_FOLDER;
    DWORD_PTR r = SHGetFileInfoW(L"foo.txt", FILE_ATTRIBUTE_READONLY, &sfi, sizeof sfi,
                                 SHGFI_USEFILEATTRIBUTES | SHGFI_ATTRIBUTES | SHGFI_ATTR_SPECIFIED);
    CHECK(r != 0 && (sfi.dwAttributes & SFGAO_READONLY) != 0 && (sfi.dwAttributes & SFGAO_FOLDER) == 0,
          "OPEN-10 READONLY: r=%lu attr=%#lx", (unsigned long)r, (unsigned long)sfi.dwAttributes);

    memset(&sfi, 0, sizeof sfi);
    sfi.dwAttributes = SFGAO_FOLDER | SFGAO_HIDDEN | SFGAO_READONLY;
    r = SHGetFileInfoW(L"mydir", FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_HIDDEN, &sfi, sizeof sfi,
                       SHGFI_USEFILEATTRIBUTES | SHGFI_ATTRIBUTES | SHGFI_ATTR_SPECIFIED);
    CHECK(r != 0 && sfi.dwAttributes == (SFGAO_FOLDER | SFGAO_HIDDEN),
          "OPEN-10 DIR|HIDDEN: r=%lu attr=%#lx", (unsigned long)r, (unsigned long)sfi.dwAttributes);

    memset(&sfi, 0, sizeof sfi);
    sfi.dwAttributes = SFGAO_COMPRESSED | SFGAO_ENCRYPTED;
    r = SHGetFileInfoW(L"x.dat", FILE_ATTRIBUTE_COMPRESSED | FILE_ATTRIBUTE_ENCRYPTED, &sfi, sizeof sfi,
                       SHGFI_USEFILEATTRIBUTES | SHGFI_ATTRIBUTES | SHGFI_ATTR_SPECIFIED);
    CHECK(r != 0 && sfi.dwAttributes == (SFGAO_COMPRESSED | SFGAO_ENCRYPTED),
          "OPEN-10 COMP|ENC: r=%lu attr=%#lx", (unsigned long)r, (unsigned long)sfi.dwAttributes);

    /* Wave 953 Win11 parity preserved: FILE_ATTRIBUTE_NORMAL without ATTR_SPECIFIED -> dwAttributes == 0, GLE == 2 */
    memset(&sfi, 0xA5, sizeof sfi);
    SetLastError(SENT_ERR);
    r = SHGetFileInfoW(L".txt", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof sfi,
                       SHGFI_USEFILEATTRIBUTES | SHGFI_ATTRIBUTES);
    CHECK(r == 1 && sfi.dwAttributes == 0 && GetLastError() == ERROR_FILE_NOT_FOUND,
          "OPEN-10 NORMAL: r=%lu attr=%#lx err=%lu",
          (unsigned long)r, (unsigned long)sfi.dwAttributes, (unsigned long)GetLastError());
}

/* ---- 8. S132-OPEN-11: PathSkipRootW/A ---- */
static void test_path_skip_root(void)
{
    const WCHAR *w1 = L"\\";
    const WCHAR *w2 = L"\\foo\\bar";
    const char *a1 = "\\";
    const char *a2 = "\\foo";
    CHECK(PathSkipRootW(w1) == w1 + 1, "OPEN-11 PathSkipRootW(\"\\\\\")");
    CHECK(PathSkipRootW(w2) == w2 + 1, "OPEN-11 PathSkipRootW(\"\\\\foo\\\\bar\")");
    CHECK(PathSkipRootA(a1) == a1 + 1, "OPEN-11 PathSkipRootA(\"\\\\\")");
    CHECK(PathSkipRootA(a2) == a2 + 1, "OPEN-11 PathSkipRootA(\"\\\\foo\")");

    const WCHAR *w_drv = L"C:\\a";
    const WCHAR *w_unc = L"\\\\a\\b";
    const WCHAR *w_ext = L"\\\\?\\C:\\";
    CHECK(PathSkipRootW(w_drv) == w_drv + 3, "OPEN-11 C:\\a");
    CHECK(PathSkipRootW(w_unc) == w_unc + 5, "OPEN-11 \\\\a\\b");
    CHECK(PathSkipRootW(w_ext) == w_ext + 7, "OPEN-11 \\\\?\\C:\\");
    CHECK(PathSkipRootW(L"") == NULL && PathSkipRootW(L"C:") == NULL &&
          PathSkipRootW(L"\\\\") == NULL && PathSkipRootW(L"\\\\srv") == NULL,
          "OPEN-11 NULL cases");

    /* R1 review pin: PathIsSameRootW/A with single-backslash root must not false-TRUE */
    CHECK(PathIsSameRootW(L"\\a", L"\\b") && PathIsSameRootW(L"\\", L"\\") &&
          !PathIsSameRootW(L"\\a", L"C:\\b") && !PathIsSameRootW(L"\\a", L"rel") &&
          !PathIsSameRootW(L"\\", L"") && !PathIsSameRootW(L"\\a", L"\\\\s\\sh"),
          "OPEN-11 PathIsSameRootW single-backslash");
    CHECK(PathIsSameRootA("\\a", "\\b") && PathIsSameRootA("\\", "\\") &&
          !PathIsSameRootA("\\a", "C:\\b") && !PathIsSameRootA("\\a", "rel") &&
          !PathIsSameRootA("\\", "") && !PathIsSameRootA("\\a", "\\\\s\\sh"),
          "OPEN-11 PathIsSameRootA single-backslash");
}

/* ---- 9. S132-OPEN-13: FDIIsCabinet ---- */
typedef struct { int erfOper, erfType; BOOL fError; } S132_ERF;
typedef struct { LONG cbCabinet; USHORT cFolders, cFiles, setID, iCabinet; BOOL fReserve, hasprev, hasnext; } S132_FDICI;
typedef struct { const BYTE *data; LONG len; LONG pos; } S132_MEM;

static void *__cdecl fdi_alloc(ULONG cb) { return malloc(cb); }
static void  __cdecl fdi_free(void *p) { free(p); }
static INT_PTR __cdecl fdi_open(char *p, int f, int m) { (void)p; (void)f; (void)m; return -1; }
static UINT __cdecl fdi_read(INT_PTR hf, void *pv, UINT cb)
{
    S132_MEM *m = (S132_MEM *)hf;
    if (!m || m->pos < 0 || m->pos >= m->len) return 0;
    UINT avail = (UINT)(m->len - m->pos);
    if (cb > avail) cb = avail;
    memcpy(pv, m->data + m->pos, cb);
    m->pos += (LONG)cb;
    return cb;
}
static UINT __cdecl fdi_write(INT_PTR hf, void *pv, UINT cb) { (void)hf; (void)pv; (void)cb; return 0; }
static int  __cdecl fdi_close(INT_PTR hf) { (void)hf; return 0; }
static LONG __cdecl fdi_seek(INT_PTR hf, LONG dist, int whence)
{
    S132_MEM *m = (S132_MEM *)hf;
    if (!m) return -1;
    LONG np = whence == 0 ? dist : whence == 1 ? m->pos + dist : m->len + dist;
    if (np < 0) return -1;
    m->pos = np;
    return np;
}

static void test_fdi_is_cabinet(void)
{
    typedef void *(__cdecl *fn_cr)(void *, void *, void *, void *, void *, void *, void *, int, S132_ERF *);
    typedef BOOL  (__cdecl *fn_ic)(void *, INT_PTR, S132_FDICI *);
    typedef BOOL  (__cdecl *fn_ds)(void *);
    HMODULE hcab = LoadLibraryW(L"cabinet.dll");
    CHECK(hcab != NULL, "OPEN-13 LoadLibrary(cabinet.dll)");
    if (!hcab) return;
    fn_cr p_cr = (fn_cr)GetProcAddress(hcab, "FDICreate");
    fn_ic p_ic = (fn_ic)GetProcAddress(hcab, "FDIIsCabinet");
    fn_ds p_ds = (fn_ds)GetProcAddress(hcab, "FDIDestroy");
    CHECK(p_cr && p_ic && p_ds, "OPEN-13 FDI exports");
    if (p_cr && p_ic && p_ds) {
        S132_ERF erf; memset(&erf, 0, sizeof erf);
        void *hfdi = p_cr((void *)fdi_alloc, (void *)fdi_free, (void *)fdi_open,
                          (void *)fdi_read, (void *)fdi_write, (void *)fdi_close,
                          (void *)fdi_seek, 1, &erf);
        CHECK(hfdi != NULL, "OPEN-13 FDICreate");
        if (hfdi) {
            S132_FDICI ci;
            static const BYTE empty_b[1] = { 0 };
            static const BYTE bogus_b[40] = { 'M','S','C','F', 0,0,0,0, 10,0,0,0 };
            static const BYTE trunc_b[12] = { 'M','S','C','F', 0,0,0,0, 99,0,0,0 };
            static const BYTE noncab_b[40] = { 'N','O','P','E' };
            S132_MEM m;

            m.data = empty_b; m.len = 0; m.pos = 0;
            memset(&erf, 0, sizeof erf); memset(&ci, 0, sizeof ci);
            CHECK(!p_ic(hfdi, (INT_PTR)&m, &ci) && erf.erfOper == 0,
                  "OPEN-13 empty: oper=%d (want 0)", erf.erfOper);

            m.data = trunc_b; m.len = sizeof trunc_b; m.pos = 0;
            memset(&erf, 0, sizeof erf); memset(&ci, 0, sizeof ci);
            CHECK(!p_ic(hfdi, (INT_PTR)&m, &ci) && erf.erfOper == 0,
                  "OPEN-13 trunc: oper=%d (want 0)", erf.erfOper);

            m.data = noncab_b; m.len = sizeof noncab_b; m.pos = 0;
            erf.erfOper = 77; erf.fError = FALSE; memset(&ci, 0, sizeof ci);
            CHECK(!p_ic(hfdi, (INT_PTR)&m, &ci) && erf.erfOper == 77 && !erf.fError,
                  "OPEN-13 noncab preserves ERF: oper=%d", erf.erfOper);

            m.data = bogus_b; m.len = sizeof bogus_b; m.pos = 0;
            memset(&erf, 0, sizeof erf); memset(&ci, 0, sizeof ci);
            CHECK(!p_ic(hfdi, (INT_PTR)&m, &ci) && erf.erfOper == 3 && erf.fError,
                  "OPEN-13 bogus MSCF: oper=%d fError=%d (want 3/1)", erf.erfOper, erf.fError);

            CHECK(p_ds(hfdi), "OPEN-13 FDIDestroy");
        }
    }
    FreeLibrary(hcab);
}

int main(void)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(g_dir, MAX_PATH, L"%lss132_w1w2_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_dir, NULL);

    test_wellknown_sid();
    test_mailslot_setinfo();
    test_replacefile_flags();
    test_metafile_empty_and_copy();
    test_loadimage_errors();
    test_mapdialogrect_raw32770();
    test_shgetfileinfo_attrs();
    test_path_skip_root();
    test_fdi_is_cabinet();

    if (!g_fails) printf("TEST_S132_W1W2_1440 OK\n");
    return g_fails ? 1 : 0;
}
