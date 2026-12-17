/* Wave 1114: Win11 10.0.26100 parity (WINEISM Wave 2 + CPython GetFileInformationByName reparse tag):
 *  - GetFileInformationByName opens with FILE_FLAG_OPEN_REPARSE_POINT (describing symlinks/junctions
 *    including dangling ones instead of following them) and populates ReparseTag across FileStatByNameInfo,
 *    FileStatLxByNameInfo, and FileStatBasicByNameInfo.
 *  - rsaenh: CryptSetKeyParam(KP_MODE, CRYPT_MODE_OFB) fails with ERROR_INTERNAL_ERROR on Win8/10/11;
 *    MS_DEF_PROV (Base Provider) 56-bit RC2 key initializes KP_EFFECTIVE_KEYLEN to 40 (not 56) and rejects >40.
 *  - EMF metafile DC IntersectClipRect / ExcludeClipRect return COMPLEXREGION.
 *  - Status bar ANSI-superclassed window WM_GETTEXT / WM_GETTEXTLENGTH round-trip cleanly via Unicode status_proc.
 */
#include <windows.h>
#include <wincrypt.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

#define TAG_SYMLINK 0xA000000Cu
#define TAG_MOUNT   0xA0000003u
#define FSCTL_SET   0x900A4u
#define OPEN_LINK   (FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)

typedef struct {
    int64_t FileId;
    int64_t CreationTime;
    int64_t LastAccessTime;
    int64_t LastWriteTime;
    int64_t ChangeTime;
    int64_t AllocationSize;
    int64_t EndOfFile;
    DWORD FileAttributes;
    DWORD ReparseTag;
    DWORD NumberOfLinks;
    DWORD EffectiveAccess;
} FILE_STAT_INFO_T;

typedef struct {
    FILE_STAT_INFO_T Base;
    DWORD LxFlags;
    DWORD LxUid;
    DWORD LxGid;
    DWORD LxMode;
    DWORD LxDeviceIdMajor;
    DWORD LxDeviceIdMinor;
} FILE_STAT_LX_INFO_T;

typedef struct {
    int64_t FileId;
    int64_t CreationTime;
    int64_t LastAccessTime;
    int64_t LastWriteTime;
    int64_t ChangeTime;
    int64_t AllocationSize;
    int64_t EndOfFile;
    DWORD FileAttributes;
    DWORD ReparseTag;
    DWORD NumberOfLinks;
    DWORD DeviceType;
    DWORD DeviceCharacteristics;
    DWORD Reserved;
    int64_t VolumeSerialNumber;
    BYTE FileId128[16];
} FILE_STAT_BASIC_INFO_T;

typedef BOOL (WINAPI *pfn_GetFileInformationByName)(const WCHAR *, int, void *, DWORD);
typedef BOOLEAN (WINAPI *pfn_CreateSymbolicLinkW)(const WCHAR *, const WCHAR *, DWORD);

static DWORD build_junction_buf(BYTE *b, const WCHAR *full)
{
    WCHAR sub[MAX_PATH + 8];
    swprintf(sub, MAX_PATH + 8, L"\\??\\%ls", full);
    USHORT sl = (USHORT)(wcslen(sub) * 2);
    USHORT pl = (USHORT)(wcslen(full) * 2);
    USHORT len = (USHORT)(8 + sl + 2 + pl + 2);
    USHORT z = 0, po = (USHORT)(sl + 2);
    DWORD tag = TAG_MOUNT;
    memset(b, 0, 8u + len);
    memcpy(b, &tag, 4);
    memcpy(b + 4, &len, 2);
    memcpy(b + 8, &z, 2);
    memcpy(b + 10, &sl, 2);
    memcpy(b + 12, &po, 2);
    memcpy(b + 14, &pl, 2);
    memcpy(b + 16, sub, sl);
    memcpy(b + 16 + sl + 2, full, pl);
    return 8u + len;
}

static void test_gfibn_reparse(void)
{
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    if (!kb) kb = LoadLibraryW(L"kernelbase.dll");
    pfn_GetFileInformationByName pGFIBN = kb ? (pfn_GetFileInformationByName)(void *)GetProcAddress(kb, "GetFileInformationByName") : NULL;
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    pfn_CreateSymbolicLinkW pCSL = k32 ? (pfn_CreateSymbolicLinkW)(void *)GetProcAddress(k32, "CreateSymbolicLinkW") : NULL;
    CHECK(pGFIBN != NULL, "GetFileInformationByName export missing");
    CHECK(pCSL != NULL, "CreateSymbolicLinkW export missing");
    if (!pGFIBN || !pCSL) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH - 40, "GetTempPathW failed");
    swprintf(dir, MAX_PATH, L"%lswave1114_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);

    WCHAR fpath[MAX_PATH], dpath[MAX_PATH], fsym[MAX_PATH], dsym[MAX_PATH], bsym[MAX_PATH], jpath[MAX_PATH];
    swprintf(fpath, MAX_PATH, L"%ls\\target.txt", dir);
    swprintf(dpath, MAX_PATH, L"%ls\\target_dir", dir);
    swprintf(fsym, MAX_PATH, L"%ls\\file_sym", dir);
    swprintf(dsym, MAX_PATH, L"%ls\\dir_sym", dir);
    swprintf(bsym, MAX_PATH, L"%ls\\broken_sym", dir);
    swprintf(jpath, MAX_PATH, L"%ls\\junc", dir);

    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create target file err=%lu", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hf, "hello-world-1234", 16, &w, NULL);
        CloseHandle(hf);
    }
    CHECK(CreateDirectoryW(dpath, NULL), "create target_dir err=%lu", (unsigned long)GetLastError());

    /* Regular file: no reparse flag, ReparseTag == 0, EndOfFile == 16 */
    FILE_STAT_INFO_T st = {};
    FILE_STAT_LX_INFO_T lx = {};
    FILE_STAT_BASIC_INFO_T sb = {};
    CHECK(pGFIBN(fpath, 0, &st, sizeof st), "GFIBN regular file cls=0 err=%lu", (unsigned long)GetLastError());
    CHECK(!(st.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && st.ReparseTag == 0 && st.EndOfFile == 16,
          "regular file attr=%#lx tag=%#lx eof=%lld", (unsigned long)st.FileAttributes, (unsigned long)st.ReparseTag, (long long)st.EndOfFile);
    CHECK(pGFIBN(fpath, 3, &sb, sizeof sb) && sb.ReparseTag == 0 && sb.EndOfFile == 16,
          "regular file cls=3 tag=%#lx eof=%lld", (unsigned long)sb.ReparseTag, (long long)sb.EndOfFile);

    /* File symlink: describes link itself (REPARSE_POINT, !DIRECTORY, ReparseTag=SYMLINK, EndOfFile=0) */
    CHECK(pCSL(fsym, fpath, 0), "CreateSymbolicLinkW file err=%lu", (unsigned long)GetLastError());
    memset(&st, 0, sizeof st);
    memset(&lx, 0, sizeof lx);
    memset(&sb, 0, sizeof sb);
    CHECK(pGFIBN(fsym, 0, &st, sizeof st), "GFIBN file_sym cls=0 err=%lu", (unsigned long)GetLastError());
    CHECK((st.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && !(st.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
          st.ReparseTag == TAG_SYMLINK && st.EndOfFile == 0,
          "file_sym cls=0 attr=%#lx tag=%#lx eof=%lld", (unsigned long)st.FileAttributes, (unsigned long)st.ReparseTag, (long long)st.EndOfFile);
    CHECK(pGFIBN(fsym, 1, &lx, sizeof lx) && lx.Base.ReparseTag == TAG_SYMLINK && (lx.Base.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT),
          "file_sym cls=1 attr=%#lx tag=%#lx", (unsigned long)lx.Base.FileAttributes, (unsigned long)lx.Base.ReparseTag);
    CHECK(pGFIBN(fsym, 3, &sb, sizeof sb) && sb.ReparseTag == TAG_SYMLINK && (sb.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && sb.EndOfFile == 0,
          "file_sym cls=3 attr=%#lx tag=%#lx eof=%lld", (unsigned long)sb.FileAttributes, (unsigned long)sb.ReparseTag, (long long)sb.EndOfFile);

    /* Directory symlink */
    CHECK(pCSL(dsym, dpath, 1 /* SYMBOLIC_LINK_FLAG_DIRECTORY */), "CreateSymbolicLinkW dir err=%lu", (unsigned long)GetLastError());
    memset(&sb, 0, sizeof sb);
    CHECK(pGFIBN(dsym, 3, &sb, sizeof sb), "GFIBN dir_sym cls=3 err=%lu", (unsigned long)GetLastError());
    CHECK((sb.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) &&
          sb.ReparseTag == TAG_SYMLINK,
          "dir_sym cls=3 attr=%#lx tag=%#lx", (unsigned long)sb.FileAttributes, (unsigned long)sb.ReparseTag);

    /* Dangling symlink: must succeed without following target */
    WCHAR missing[MAX_PATH];
    swprintf(missing, MAX_PATH, L"%ls\\does_not_exist_target", dir);
    CHECK(pCSL(bsym, missing, 0), "CreateSymbolicLinkW dangling err=%lu", (unsigned long)GetLastError());
    memset(&st, 0, sizeof st);
    CHECK(pGFIBN(bsym, 0, &st, sizeof st), "GFIBN broken_sym err=%lu", (unsigned long)GetLastError());
    CHECK((st.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && st.ReparseTag == TAG_SYMLINK,
          "broken_sym attr=%#lx tag=%#lx", (unsigned long)st.FileAttributes, (unsigned long)st.ReparseTag);

    /* Directory junction (IO_REPARSE_TAG_MOUNT_POINT) */
    CHECK(CreateDirectoryW(jpath, NULL), "CreateDirectoryW junc err=%lu", (unsigned long)GetLastError());
    HANDLE hj = CreateFileW(jpath, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, OPEN_LINK, NULL);
    CHECK(hj != INVALID_HANDLE_VALUE, "open junc dir err=%lu", (unsigned long)GetLastError());
    if (hj != INVALID_HANDLE_VALUE) {
        BYTE rbuf[2048];
        DWORD rlen = build_junction_buf(rbuf, dpath), got = 0;
        CHECK(DeviceIoControl(hj, FSCTL_SET, rbuf, rlen, NULL, 0, &got, NULL), "FSCTL_SET_REPARSE_POINT err=%lu", (unsigned long)GetLastError());
        CloseHandle(hj);
    }
    memset(&st, 0, sizeof st);
    memset(&lx, 0, sizeof lx);
    memset(&sb, 0, sizeof sb);
    CHECK(pGFIBN(jpath, 0, &st, sizeof st), "GFIBN junc cls=0 err=%lu", (unsigned long)GetLastError());
    CHECK((st.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) &&
          st.ReparseTag == TAG_MOUNT,
          "junc cls=0 attr=%#lx tag=%#lx", (unsigned long)st.FileAttributes, (unsigned long)st.ReparseTag);
    CHECK(pGFIBN(jpath, 1, &lx, sizeof lx) && lx.Base.ReparseTag == TAG_MOUNT,
          "junc cls=1 tag=%#lx", (unsigned long)lx.Base.ReparseTag);
    CHECK(pGFIBN(jpath, 3, &sb, sizeof sb) && sb.ReparseTag == TAG_MOUNT &&
          (sb.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY),
          "junc cls=3 attr=%#lx tag=%#lx", (unsigned long)sb.FileAttributes, (unsigned long)sb.ReparseTag);

    /* Error paths */
    SetLastError(0);
    CHECK(!pGFIBN(missing, 0, &st, sizeof st) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "missing file err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGFIBN(fpath, 0, &st, sizeof st - 1) && GetLastError() == ERROR_BAD_LENGTH,
          "short buf err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGFIBN(fpath, 99, &st, sizeof st) && GetLastError() == ERROR_INVALID_PARAMETER,
          "bad class err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGFIBN(NULL, 0, &st, sizeof st) && GetLastError() == ERROR_INVALID_PARAMETER,
          "null path err=%lu", (unsigned long)GetLastError());

    DeleteFileW(fsym);
    DeleteFileW(bsym);
    RemoveDirectoryW(dsym);
    RemoveDirectoryW(jpath);
    DeleteFileW(fpath);
    RemoveDirectoryW(dpath);
    RemoveDirectoryW(dir);
}

static void test_rsaenh_win11(void)
{
    HCRYPTPROV hp = 0;
    HCRYPTHASH hh = 0;
    HCRYPTKEY hk = 0;
    const BYTE msg[] = "rsaenh-win11-test";

    /* 1. Enhanced provider: OFB rejected at CryptSetKeyParam with ERROR_INTERNAL_ERROR; 56-bit RC2 eff_bits = 56 */
    CHECK(CryptAcquireContextA(&hp, NULL, MS_ENHANCED_PROV_A, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT), "acquire enh");
    CHECK(CryptGenKey(hp, CALG_DES, 0, &hk), "gen DES");
    DWORD mode = CRYPT_MODE_OFB;
    SetLastError(0xdeadbeef);
    CHECK(!CryptSetKeyParam(hk, KP_MODE, (BYTE *)&mode, 0) && GetLastError() == ERROR_INTERNAL_ERROR,
          "DES OFB err=%lu expected %u", (unsigned long)GetLastError(), (unsigned)ERROR_INTERNAL_ERROR);
    mode = CRYPT_MODE_ECB;
    CHECK(CryptSetKeyParam(hk, KP_MODE, (BYTE *)&mode, 0), "DES ECB ok");
    mode = 99;
    SetLastError(0xdeadbeef);
    CHECK(!CryptSetKeyParam(hk, KP_MODE, (BYTE *)&mode, 0) && GetLastError() == (DWORD)NTE_BAD_DATA,
          "DES bad mode err=%#lx", (unsigned long)GetLastError());
    CryptDestroyKey(hk);

    CHECK(CryptCreateHash(hp, CALG_MD5, 0, 0, &hh), "create hash enh");
    CHECK(CryptHashData(hh, msg, sizeof msg, 0), "hash data enh");
    CHECK(CryptDeriveKey(hp, CALG_RC2, hh, 56u << 16, &hk), "derive RC2-56 enh");
    DWORD kl = 0, eff = 0, len = sizeof(DWORD);
    CHECK(CryptGetKeyParam(hk, KP_KEYLEN, (BYTE *)&kl, &len, 0) && kl == 56, "enh KP_KEYLEN=%lu", (unsigned long)kl);
    len = sizeof(DWORD);
    CHECK(CryptGetKeyParam(hk, KP_EFFECTIVE_KEYLEN, (BYTE *)&eff, &len, 0) && eff == 56, "enh KP_EFFECTIVE_KEYLEN=%lu", (unsigned long)eff);
    eff = 128;
    CHECK(CryptSetKeyParam(hk, KP_EFFECTIVE_KEYLEN, (BYTE *)&eff, 0), "enh set eff 128");
    eff = 0; len = sizeof(DWORD);
    CHECK(CryptGetKeyParam(hk, KP_EFFECTIVE_KEYLEN, (BYTE *)&eff, &len, 0) && eff == 128, "enh get eff=%lu", (unsigned long)eff);
    CryptDestroyKey(hk);
    CryptDestroyHash(hh);
    CryptReleaseContext(hp, 0);

    /* 2. Base provider (MS_DEF_PROV): 56-bit RC2 has KP_KEYLEN=56, KP_EFFECTIVE_KEYLEN=40 immediately, rejects >40 */
    CHECK(CryptAcquireContextA(&hp, NULL, MS_DEF_PROV_A, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT), "acquire base");
    CHECK(CryptCreateHash(hp, CALG_MD5, 0, 0, &hh), "create hash base");
    CHECK(CryptHashData(hh, msg, sizeof msg, 0), "hash data base");
    CHECK(CryptDeriveKey(hp, CALG_RC2, hh, 56u << 16, &hk), "derive RC2-56 base");
    kl = 0; len = sizeof(DWORD);
    CHECK(CryptGetKeyParam(hk, KP_KEYLEN, (BYTE *)&kl, &len, 0) && kl == 56, "base KP_KEYLEN=%lu", (unsigned long)kl);
    eff = 0; len = sizeof(DWORD);
    CHECK(CryptGetKeyParam(hk, KP_EFFECTIVE_KEYLEN, (BYTE *)&eff, &len, 0) && eff == 40,
          "base initial KP_EFFECTIVE_KEYLEN=%lu expected 40", (unsigned long)eff);
    eff = 56;
    SetLastError(0xdeadbeef);
    CHECK(!CryptSetKeyParam(hk, KP_EFFECTIVE_KEYLEN, (BYTE *)&eff, 0) && GetLastError() == (DWORD)NTE_BAD_DATA,
          "base set eff 56 err=%#lx", (unsigned long)GetLastError());
    eff = 128;
    SetLastError(0xdeadbeef);
    CHECK(!CryptSetKeyParam(hk, KP_EFFECTIVE_KEYLEN, (BYTE *)&eff, 0) && GetLastError() == (DWORD)NTE_BAD_DATA,
          "base set eff 128 err=%#lx", (unsigned long)GetLastError());
    eff = 0; len = sizeof(DWORD);
    CHECK(CryptGetKeyParam(hk, KP_EFFECTIVE_KEYLEN, (BYTE *)&eff, &len, 0) && eff == 40,
          "base post-fail KP_EFFECTIVE_KEYLEN=%lu", (unsigned long)eff);
    eff = 40;
    CHECK(CryptSetKeyParam(hk, KP_EFFECTIVE_KEYLEN, (BYTE *)&eff, 0), "base set eff 40");
    mode = CRYPT_MODE_OFB;
    SetLastError(0xdeadbeef);
    CHECK(!CryptSetKeyParam(hk, KP_MODE, (BYTE *)&mode, 0) && GetLastError() == ERROR_INTERNAL_ERROR,
          "base RC2 OFB err=%lu", (unsigned long)GetLastError());
    CryptDestroyKey(hk);
    CryptDestroyHash(hh);
    CryptReleaseContext(hp, 0);
}

static void test_metafile_clip(void)
{
    HDC hdc = CreateEnhMetaFileA(NULL, NULL, NULL, NULL);
    CHECK(hdc != NULL, "CreateEnhMetaFileA failed");
    if (!hdc) return;

    HRGN hrgn = CreateRectRgn(100, 100, 400, 400);
    SelectClipRgn(hdc, hrgn);
    CHECK(OffsetClipRgn(hdc, -100, -100) == SIMPLEREGION, "OffsetClipRgn expected SIMPLEREGION");
    int r1 = IntersectClipRect(hdc, 0, 0, 100, 100);
    CHECK(r1 == COMPLEXREGION, "EMF IntersectClipRect=%d expected COMPLEXREGION", r1);
    RECT box = {};
    CHECK(GetClipBox(hdc, &box) == SIMPLEREGION && box.left == 0 && box.top == 0 && box.right == 100 && box.bottom == 100,
          "EMF GetClipBox after intersect (%ld,%ld,%ld,%ld)", box.left, box.top, box.right, box.bottom);
    int r2 = ExcludeClipRect(hdc, 0, 50, 100, 100);
    CHECK(r2 == COMPLEXREGION, "EMF ExcludeClipRect=%d expected COMPLEXREGION", r2);
    CHECK(GetClipBox(hdc, &box) == SIMPLEREGION && box.left == 0 && box.top == 0 && box.right == 100 && box.bottom == 50,
          "EMF GetClipBox after exclude (%ld,%ld,%ld,%ld)", box.left, box.top, box.right, box.bottom);

    HENHMETAFILE hemf = CloseEnhMetaFile(hdc);
    CHECK(hemf != NULL, "CloseEnhMetaFile failed");
    if (hemf) DeleteEnhMetaFile(hemf);
    DeleteObject(hrgn);
}

static WNDPROC g_orig_sb_proc = NULL;
static LRESULT CALLBACK ansi_sb_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return CallWindowProcA(g_orig_sb_proc, h, m, wp, lp);
}

static void test_statusbar_gettext(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSA pwc = {};
    pwc.lpfnWndProc = DefWindowProcA;
    pwc.lpszClassName = "Wave1114Parent";
    RegisterClassA(&pwc);
    HWND parent = CreateWindowA("Wave1114Parent", "P", WS_OVERLAPPEDWINDOW, 0, 0, 320, 120, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "CreateWindowA parent");
    if (!parent) return;

    WNDCLASSEXA cls = {};
    cls.cbSize = sizeof cls;
    CHECK(GetClassInfoExA(NULL, STATUSCLASSNAMEA, &cls), "GetClassInfoExA status");
    g_orig_sb_proc = cls.lpfnWndProc;
    cls.lpfnWndProc = ansi_sb_proc;
    cls.lpszClassName = "Wave1114AnsiStatus";
    cls.hInstance = NULL;
    CHECK(RegisterClassExA(&cls) != 0, "RegisterClassExA ansi status");

    HWND sb = CreateWindowA("Wave1114AnsiStatus", NULL, WS_CHILD | WS_VISIBLE, 0, 0, 300, 20, parent, NULL, NULL, NULL);
    CHECK(sb != NULL, "CreateWindowA ansi status");
    if (sb) {
        CHECK(SendMessageA(sb, SB_SETTEXTA, 0, (LPARAM)"Text") == TRUE, "SB_SETTEXTA");
        CHECK(SendMessageA(sb, WM_GETTEXTLENGTH, 0, 0) == 4, "WM_GETTEXTLENGTH A");
        char buf[16];
        buf[0] = 0x55;
        LRESULT r = SendMessageA(sb, WM_GETTEXT, 1, (LPARAM)buf);
        CHECK(r == 0 && buf[0] == 0, "WM_GETTEXT(1) r=%ld buf0=%d", (long)r, (int)buf[0]);
        memset(buf, 0x55, sizeof buf);
        r = SendMessageA(sb, WM_GETTEXT, 2, (LPARAM)buf);
        CHECK(r == 1 && strcmp(buf, "T") == 0, "WM_GETTEXT(2) r=%ld buf=%s", (long)r, buf);
        memset(buf, 0x55, sizeof buf);
        r = SendMessageA(sb, WM_GETTEXT, 5, (LPARAM)buf);
        CHECK(r == 4 && strcmp(buf, "Text") == 0, "WM_GETTEXT(5) r=%ld buf=%s", (long)r, buf);
        WCHAR wbuf[16] = {};
        r = SendMessageW(sb, WM_GETTEXT, 5, (LPARAM)wbuf);
        CHECK(r == 4 && wcscmp(wbuf, L"Text") == 0, "WM_GETTEXT W r=%ld", (long)r);
        DestroyWindow(sb);
    }

    HWND sbw = CreateWindowExW(0, STATUSCLASSNAMEW, NULL, WS_CHILD | WS_VISIBLE, 0, 0, 300, 20, parent, NULL, NULL, NULL);
    CHECK(sbw != NULL, "CreateWindowExW status");
    if (sbw) {
        CHECK(SendMessageW(sbw, SB_SETTEXTW, 0, (LPARAM)L"Wide") == TRUE, "SB_SETTEXTW");
        char buf[16] = {};
        LRESULT r = SendMessageA(sbw, WM_GETTEXT, sizeof buf, (LPARAM)buf);
        CHECK(r == 4 && strcmp(buf, "Wide") == 0, "native status WM_GETTEXT A r=%ld buf=%s", (long)r, buf);
        DestroyWindow(sbw);
    }
    DestroyWindow(parent);
}

int main(void)
{
    test_gfibn_reparse();
    test_rsaenh_win11();
    test_metafile_clip();
    test_statusbar_gettext();
    if (g_fail) {
        fprintf(stderr, "WAVE_1114 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1114 OK\n");
    return 0;
}
