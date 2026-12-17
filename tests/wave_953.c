/* Wave 953: Win11 10.0.26100 Sweep Pack 15 Shell Parsing / OLE GUIDs & Streams / ComCtl32 ImageList+DPA+DSA parity. */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <shlwapi.h>
#include <commctrl.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL line %d: " fmt, __LINE__, ##__VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fails++; \
    } \
} while (0)

#define GLE_SENT 0x55AA1234u

static void test_cmdline(void)
{
    int argc = -1;
    LPWSTR *argv = CommandLineToArgvW(L"prog\narg1\r\narg2\rarg3", &argc);
    CHECK(argv != NULL && argc == 2, "newlines_sep argc=%d", argc);
    if (argv) {
        if (argc >= 1) CHECK(wcscmp(argv[0], L"prog") == 0, "newlines_sep a0=%ls", argv[0]);
        if (argc >= 2) CHECK(wcscmp(argv[1], L"arg1\r\narg2\rarg3") == 0, "newlines_sep a1");
        LocalFree(argv);
    }

    argc = -1;
    argv = CommandLineToArgvW(L"\"prog\"arg1 arg2", &argc);
    CHECK(argv != NULL && argc == 3 && wcscmp(argv[0], L"prog") == 0 &&
          wcscmp(argv[1], L"arg1") == 0 && wcscmp(argv[2], L"arg2") == 0,
          "quoted_nospace argc=%d", argc);
    if (argv) LocalFree(argv);

    argc = -1;
    argv = CommandLineToArgvW(L"   prog arg1", &argc);
    CHECK(argv != NULL && argc == 3 && argv[0][0] == 0 &&
          wcscmp(argv[1], L"prog") == 0 && wcscmp(argv[2], L"arg1") == 0,
          "lead_space argc=%d", argc);
    if (argv) LocalFree(argv);
}

static void test_shlwapi_shell(void)
{
    /* StrFormatByteSize64A truncation sets ERROR_INSUFFICIENT_BUFFER; cch=0 leaves GLE unchanged */
    char ab[32];
    memset(ab, 0xA5, sizeof(ab));
    SetLastError(GLE_SENT);
    CHECK(StrFormatByteSize64A(1536, ab, 0) == ab && GetLastError() == GLE_SENT && (unsigned char)ab[0] == 0xA5,
          "fmtbs64a cch0 gle=%lu", (unsigned long)GetLastError());

    SetLastError(GLE_SENT);
    CHECK(StrFormatByteSize64A(1536, ab, 1) == ab && ab[0] == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "fmtbs64a cch1 gle=%lu", (unsigned long)GetLastError());

    SetLastError(GLE_SENT);
    CHECK(StrFormatByteSize64A(1536, ab, 4) == ab && strcmp(ab, "1.5") == 0 &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "fmtbs64a cch4 val=[%s] gle=%lu", ab, (unsigned long)GetLastError());

    /* StrFormatByteSizeEx clears buf[0] on invalid flags / cch=0, safe on NULL buf */
    WCHAR wb[32];
    memset(wb, 0xA5, sizeof(wb));
    CHECK(StrFormatByteSizeEx(1536, 0, wb, 32) == E_INVALIDARG && wb[0] == 0, "fmtbsex fl_0");
    memset(wb, 0xA5, sizeof(wb));
    CHECK(StrFormatByteSizeEx(1536, 3, wb, 32) == E_INVALIDARG && wb[0] == 0, "fmtbsex fl_3");
    memset(wb, 0xA5, sizeof(wb));
    CHECK(StrFormatByteSizeEx(1536, 1, wb, 0) == E_INVALIDARG && wb[0] == 0, "fmtbsex cch0");
    CHECK(StrFormatByteSizeEx(1536, 1, NULL, 32) == E_INVALIDARG, "fmtbsex null_buf");

    /* SHGetFileInfoW bare extensions, USEFILEATTRIBUTES|ATTRIBUTES, empty path, small cb, flags=0 */
    SHFILEINFOW sfi;
    memset(&sfi, 0xA5, sizeof(sfi));
    SetLastError(GLE_SENT);
    CHECK(SHGetFileInfoW(L".txt", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi),
                         SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME) == 1 &&
          GetLastError() == 0 && wcscmp(sfi.szTypeName, L"Text Document") == 0,
          "shgfi .txt type=[%ls] gle=%lu", sfi.szTypeName, (unsigned long)GetLastError());

    memset(&sfi, 0xA5, sizeof(sfi));
    SetLastError(GLE_SENT);
    CHECK(SHGetFileInfoW(L".exe", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi),
                         SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME) == 1 &&
          GetLastError() == 0 && wcscmp(sfi.szTypeName, L"Application") == 0,
          "shgfi .exe type=[%ls]", sfi.szTypeName);

    memset(&sfi, 0xA5, sizeof(sfi));
    SetLastError(GLE_SENT);
    CHECK(SHGetFileInfoW(L".zzzzzz999", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi),
                         SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME) == 1 &&
          GetLastError() == 0 && wcscmp(sfi.szTypeName, L"ZZZZZZ999 File") == 0,
          "shgfi .zzzzzz999 type=[%ls]", sfi.szTypeName);

    memset(&sfi, 0xA5, sizeof(sfi));
    SetLastError(GLE_SENT);
    CHECK(SHGetFileInfoW(L"", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi),
                         SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME) == 1 &&
          GetLastError() == 0 && wcscmp(sfi.szTypeName, L"Local Disk") == 0,
          "shgfi empty type=[%ls]", sfi.szTypeName);

    memset(&sfi, 0xA5, sizeof(sfi));
    SetLastError(GLE_SENT);
    CHECK(SHGetFileInfoW(L".txt", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi),
                         SHGFI_USEFILEATTRIBUTES | SHGFI_ATTRIBUTES) == 1 &&
          GetLastError() == ERROR_FILE_NOT_FOUND && sfi.dwAttributes == 0,
          "shgfi .txt attr=0x%lx gle=%lu", (unsigned long)sfi.dwAttributes, (unsigned long)GetLastError());

    memset(&sfi, 0xA5, sizeof(sfi));
    SetLastError(GLE_SENT);
    CHECK(SHGetFileInfoW(L"sample.txt", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi),
                         SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME | SHGFI_DISPLAYNAME | SHGFI_ATTRIBUTES) == 1 &&
          GetLastError() == 0 && sfi.dwAttributes == 0 && wcscmp(sfi.szTypeName, L"Text Document") == 0,
          "shgfi txt_all attr=0x%lx gle=%lu", (unsigned long)sfi.dwAttributes, (unsigned long)GetLastError());

    memset(&sfi, 0xA5, sizeof(sfi));
    SetLastError(GLE_SENT);
    CHECK(SHGetFileInfoW(L".txt", FILE_ATTRIBUTE_NORMAL, &sfi, 0,
                         SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME) == 1 &&
          wcscmp(sfi.szTypeName, L"Text Document") == 0, "shgfi cb=0");

    memset(&sfi, 0xA5, sizeof(sfi));
    sfi.iIcon = 0x5555;
    SetLastError(GLE_SENT);
    CHECK(SHGetFileInfoW(L".txt", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi), 0) == 0 &&
          GetLastError() == ERROR_FILE_NOT_FOUND && sfi.hIcon == NULL &&
          sfi.szDisplayName[0] == 0 && sfi.szTypeName[0] == 0 && sfi.iIcon == 0x5555,
          "shgfi flags=0 missing");

    /* AssocQueryStringW */
    WCHAR out[260];
    DWORD cch = 0;
    memset(out, 0xA5, sizeof(out));
    SetLastError(GLE_SENT);
    CHECK(AssocQueryStringW(0, ASSOCSTR_CONTENTTYPE, L".txt", NULL, out, &cch) == E_INVALIDARG &&
          cch == 11 && out[0] == 0xA5A5 && GetLastError() == 0,
          "assoc txt cch=0 cch=%lu gle=%lu", (unsigned long)cch, (unsigned long)GetLastError());

    cch = 2;
    memset(out, 0xA5, sizeof(out));
    CHECK(AssocQueryStringW(0, ASSOCSTR_CONTENTTYPE, L".txt", NULL, out, &cch) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) &&
          cch == 11 && out[0] == L't' && out[1] == 0,
          "assoc txt cch=2 cch=%lu", (unsigned long)cch);

    cch = 260;
    memset(out, 0xA5, sizeof(out));
    CHECK(AssocQueryStringW(0, ASSOCSTR_CONTENTTYPE, L".titania_nonexistent_ext_999", NULL, out, &cch) ==
          HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION) && out[0] == 0,
          "assoc nonex content");

    cch = 260;
    SetLastError(GLE_SENT);
    CHECK(AssocQueryStringW(0, ASSOCSTR_CONTENTTYPE, L"", NULL, out, &cch) == E_INVALIDARG &&
          GetLastError() == GLE_SENT, "assoc empty_assoc");

    SetLastError(GLE_SENT);
    CHECK(AssocQueryStringW(0, ASSOCSTR_CONTENTTYPE, L".txt", NULL, out, NULL) == E_INVALIDARG &&
          GetLastError() == 0, "assoc null_pcch");

    {
        char aout[64];
        DWORD acch = sizeof(aout);
        memset(aout, 0xA5, sizeof(aout));
        CHECK(AssocQueryStringA(0, ASSOCSTR_CONTENTTYPE, "", NULL, aout, &acch) == E_INVALIDARG, "assocA empty");
        acch = sizeof(aout);
        CHECK(AssocQueryStringA(0, ASSOCSTR_CONTENTTYPE, ".titania_nonexistent_ext_999", NULL, aout, &acch) ==
              HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION) && aout[0] == 0, "assocA nonex clears out[0]");
        CHECK(AssocQueryStringByKeyW(0, ASSOCSTR_CONTENTTYPE, HKEY_CLASSES_ROOT, NULL, out, NULL) == E_INVALIDARG,
              "assocByKeyW null_pcch");
    }
}

static void test_ole_guids_mem_streams(void)
{
    GUID g, fill;
    memset(&fill, 0xA5, sizeof(fill));

    /* CLSIDFromString empty: CO_E_CLASSSTRING, untouched */
    memcpy(&g, &fill, sizeof(g));
    CHECK(CLSIDFromString(L"", &g) == CO_E_CLASSSTRING && memcmp(&g, &fill, sizeof(g)) == 0, "clsidfs empty");

    /* CLSIDFromString malformed braced: partial in-place parse, not zeroed */
    memcpy(&g, &fill, sizeof(g));
    CHECK(CLSIDFromString(L"{1234567G-1234-5678-9abc-def012345678}", &g) == CO_E_CLASSSTRING &&
          g.Data1 == 0x01234567u && g.Data2 == 0xA5A5u, "clsidfs bad_hex d1=0x%lx", (unsigned long)g.Data1);

    memcpy(&g, &fill, sizeof(g));
    CHECK(CLSIDFromString(L"{12345678-1234-5678-9abc-def012345678}x", &g) == CO_E_CLASSSTRING &&
          g.Data1 == 0x12345678u && g.Data4[7] == 0x78u, "clsidfs extra_trail");

    /* IIDFromString: wrong length -> E_INVALIDARG untouched; len==38 bad hex/dash -> CO_E_IIDSTRING partial */
    memcpy(&g, &fill, sizeof(g));
    CHECK(IIDFromString(L"{12345678-1234}", &g) == E_INVALIDARG && memcmp(&g, &fill, sizeof(g)) == 0, "iidfs short");

    memcpy(&g, &fill, sizeof(g));
    CHECK(IIDFromString(L"12345678-1234-5678-9abc-def012345678", &g) == E_INVALIDARG &&
          memcmp(&g, &fill, sizeof(g)) == 0, "iidfs no_braces");

    memcpy(&g, &fill, sizeof(g));
    CHECK(IIDFromString(L"{1234567G-1234-5678-9abc-def012345678}", &g) == CO_E_IIDSTRING &&
          g.Data1 == 0x01234567u && g.Data2 == 0xA5A5u, "iidfs bad_hex");

    memcpy(&g, &fill, sizeof(g));
    CHECK(IIDFromString(L"{1234567-81234-5678-9abc-def012345678}", &g) == CO_E_IIDSTRING &&
          g.Data1 == 0x01234567u && g.Data2 == 0xA5A5u, "iidfs bad_dash_pos");

    /* StringFromIID(NULL, &out) leaves out untouched */
    LPOLESTR s = (LPOLESTR)(uintptr_t)0xDEADBEEFu;
    CHECK(StringFromIID(NULL, &s) == E_INVALIDARG && s == (LPOLESTR)(uintptr_t)0xDEADBEEFu, "sfiid null_guid");

    /* CoTaskMemRealloc huge failure sets ERROR_NOT_ENOUGH_MEMORY and preserves original */
    BYTE *p = (BYTE *)CoTaskMemAlloc(8);
    CHECK(p != NULL, "CoTaskMemAlloc");
    if (p) {
        memcpy(p, "12345678", 8);
        SetLastError(GLE_SENT);
        void *q = CoTaskMemRealloc(p, ~(SIZE_T)0u);
        CHECK(q == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY && memcmp(p, "12345678", 8) == 0,
              "CoTaskMemRealloc huge gle=%lu", (unsigned long)GetLastError());
        CoTaskMemFree(p);
    }

    /* CreateStreamOnHGlobal / IStream parity */
    IStream *stm = NULL;
    SetLastError(GLE_SENT);
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm != NULL && GetLastError() == 0,
          "CreateStreamOnHGlobal gle=%lu", (unsigned long)GetLastError());
    if (stm) {
        CHECK(IStream_QueryInterface(stm, &IID_IStream, NULL) == E_INVALIDARG, "stm qi null_ppv");
        ULONG wr = 0;
        SetLastError(GLE_SENT);
        CHECK(IStream_Write(stm, "Hello", 5, &wr) == S_OK && wr == 5 && GetLastError() == 0,
              "stm write gle=%lu", (unsigned long)GetLastError());
        /* NULL write stays safe without growing stream */
        CHECK(IStream_Write(stm, NULL, 4, &wr) == STG_E_INVALIDPOINTER, "stm write null safe");
        STATSTG st;
        memset(&st, 0, sizeof(st));
        CHECK(IStream_Stat(stm, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == 5, "stm size intact");

        /* Read(NULL, 4, &rd) -> E_INVALIDARG leaving rd untouched */
        ULONG rd = 0xDEADBEEFu;
        CHECK(IStream_Read(stm, NULL, 4, &rd) == E_INVALIDARG && rd == 0xDEADBEEFu, "stm read null_pv_4");

        /* CopyTo(NULL, ...) at EOF -> S_OK, rd=0, wr=0 */
        ULARGE_INTEGER cb, cr, cw;
        cb.QuadPart = 4; cr.QuadPart = 99; cw.QuadPart = 99;
        CHECK(IStream_CopyTo(stm, NULL, cb, &cr, &cw) == S_OK && cr.QuadPart == 0 && cw.QuadPart == 0,
              "stm copyto null_dst at eof");
        IStream_Release(stm);
    }
}

static int CALLBACK cmp_tok(void *p1, void *p2, LPARAM lp)
{
    (void)lp;
    uintptr_t a = (uintptr_t)p1, b = (uintptr_t)p2;
    return (a < b) ? -1 : (a > b ? 1 : 0);
}

static void test_comctl32_il_dpa_dsa(void)
{
    /* ImageList_Create negative initial clamped to 0 */
    HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR32, -1, 4);
    int cx = -1, cy = -1;
    CHECK(il != NULL && ImageList_GetImageCount(il) == 0 && ImageList_GetIconSize(il, &cx, &cy) &&
          cx == 16 && cy == 16, "il create neg init");
    if (il) ImageList_Destroy(il);

    /* ImageList_SetBkColor(NULL, c) returns c */
    CHECK(ImageList_SetBkColor(NULL, 0x00112233u) == 0x00112233u, "il setbk null");

    /* DPA_Search duplicates return lowest matching index */
    HDPA d = DPA_Create(4);
    CHECK(d != NULL, "DPA_Create");
    if (d) {
        DPA_InsertPtr(d, DPA_APPEND, (void *)(uintptr_t)10);
        DPA_InsertPtr(d, DPA_APPEND, (void *)(uintptr_t)20);
        DPA_InsertPtr(d, DPA_APPEND, (void *)(uintptr_t)20);
        DPA_InsertPtr(d, DPA_APPEND, (void *)(uintptr_t)20);
        DPA_InsertPtr(d, DPA_APPEND, (void *)(uintptr_t)30);
        CHECK(DPA_Search(d, (void *)(uintptr_t)20, 0, cmp_tok, 0, DPAS_SORTED | DPAS_INSERTBEFORE) == 1,
              "dpa search dup insbefore");
        CHECK(DPA_Search(d, (void *)(uintptr_t)20, 0, cmp_tok, 0, DPAS_SORTED | DPAS_INSERTAFTER) == 1,
              "dpa search dup insafter");
        DPA_Destroy(d);
    }

    /* DSA_DeleteItem returns BOOL (TRUE on valid index including 0, FALSE on invalid) */
    HDSA s = DSA_Create(sizeof(DWORD), 4);
    CHECK(s != NULL, "DSA_Create");
    if (s) {
        DWORD v1 = 101, v2 = 102;
        DSA_InsertItem(s, DSA_APPEND, &v1);
        DSA_InsertItem(s, DSA_APPEND, &v2);
        CHECK(DSA_DeleteItem(s, 0) == TRUE && DSA_GetItemCount(s) == 1, "dsa del idx0");
        CHECK(DSA_DeleteItem(s, -1) == FALSE && DSA_GetItemCount(s) == 1, "dsa del neg1");
        CHECK(DSA_DeleteItem(s, 99) == FALSE && DSA_GetItemCount(s) == 1, "dsa del oob");
        DSA_Destroy(s);
    }
}

int main(void)
{
    test_cmdline();
    test_shlwapi_shell();
    test_ole_guids_mem_streams();
    test_comctl32_il_dpa_dsa();
    if (fails) {
        fprintf(stderr, "WAVE_953 FAILED (%d)\n", fails);
        return 1;
    }
    printf("WAVE_953 OK\n");
    return 0;
}
