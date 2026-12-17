/* Wave 1016: Win11 26100 parity for Sweep Packs 71 and 72 (tools/win_probe/sweep7{1,2}_oracle.c):
 *   HeapSetInformation's value check before the heap kind, TVE_COLLAPSE of a collapsed item, LVM_SETITEMSTATE(-1)
 *   focus/single-select refusals, CredRead flag 0x80, DPAPI (blob prefix, NULL/empty input, garbage, tamper),
 *   crypt32 ASN.1 (KEY_USAGE trailing zero bits, empty OID, tag before length, empty INTEGER), CryptStringToBinary
 *   (HEXASCII column, ANY on the W form), file monikers (common prefix, hash, compose), HGLOBAL streams (zero-length
 *   write past the end, CopyTo past the end), EMF (16-bit poly records, RESTOREDC at close, bad SetMapMode at play,
 *   PlayEnhMetaFile without a picture, PolyBezier of 0 points), registry (high-water max lengths, class of created
 *   parents, RegCopyTree of a key with a class, RegGetValue sizes), NtQuerySection of pagefile sections.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <commctrl.h>
#include <wincrypt.h>
#include <wincred.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ------------------------------------------------------------------ heap */
static void test_heap(void)
{
    HANDLE h = HeapCreate(HEAP_NO_SERIALIZE, 0, 0);
    CHECK(h != NULL, "HeapCreate");
    if (!h) return;
    ULONG v = 0;
    SetLastError(0);
    CHECK(!HeapSetInformation(h, HeapCompatibilityInformation, &v, sizeof v) && GetLastError() == ERROR_GEN_FAILURE,
          "value 0 on a HEAP_NO_SERIALIZE heap: ERROR_GEN_FAILURE");
    v = 2;
    SetLastError(0);
    CHECK(!HeapSetInformation(h, HeapCompatibilityInformation, &v, sizeof v) && GetLastError() == ERROR_INVALID_PARAMETER,
          "LFH on a HEAP_NO_SERIALIZE heap: ERROR_INVALID_PARAMETER");
    HeapDestroy(h);
}

/* ------------------------------------------------------------------ comctl32 */
static void test_listview(void)
{
    for (int single = 0; single < 2; single++) {
        HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_POPUP | LVS_REPORT | (single ? LVS_SINGLESEL : 0), 0, 0, 200, 200,
                                  NULL, NULL, NULL, NULL);
        CHECK(lv != NULL, "list view");
        if (!lv) continue;
        LVCOLUMNW col = { LVCF_WIDTH, 0, 100 };
        SendMessageW(lv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
        for (int i = 0; i < 4; i++) {
            LVITEMW it = { LVIF_TEXT };
            it.iItem = i; it.pszText = (LPWSTR)L"x";
            SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
        }
        LVITEMW st = { 0 };
        st.state = st.stateMask = LVIS_FOCUSED | LVIS_SELECTED;
        CHECK(!SendMessageW(lv, LVM_SETITEMSTATE, (WPARAM)-1, (LPARAM)&st), "focus every item: FALSE");
        CHECK(SendMessageW(lv, LVM_GETSELECTEDCOUNT, 0, 0) == 0, "nothing selected after the refused call");
        st.state = st.stateMask = LVIS_SELECTED;
        LRESULT r = SendMessageW(lv, LVM_SETITEMSTATE, (WPARAM)-1, (LPARAM)&st);
        CHECK(single ? !r : r == TRUE, "select every item (single %d): %ld", single, (long)r);
        CHECK(SendMessageW(lv, LVM_GETSELECTEDCOUNT, 0, 0) == (single ? 0 : 4), "selected count (single %d)", single);
        DestroyWindow(lv);
    }
}

static void test_treeview(void)
{
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_POPUP | TVS_HASBUTTONS, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(tv != NULL, "tree view");
    if (!tv) return;
    TVINSERTSTRUCTW ins = { 0 };
    ins.hParent = TVI_ROOT; ins.hInsertAfter = TVI_LAST;
    ins.item.mask = TVIF_TEXT; ins.item.pszText = (LPWSTR)L"root";
    HTREEITEM root = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
    ins.hParent = root; ins.item.pszText = (LPWSTR)L"child";
    SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
    CHECK(!SendMessageW(tv, TVM_EXPAND, TVE_COLLAPSE, (LPARAM)root), "collapsing a collapsed item: FALSE");
    CHECK(SendMessageW(tv, TVM_EXPAND, TVE_EXPAND, (LPARAM)root), "expand");
    CHECK(SendMessageW(tv, TVM_EXPAND, TVE_COLLAPSE, (LPARAM)root), "collapsing an expanded item: TRUE");
    CHECK(!SendMessageW(tv, TVM_EXPAND, TVE_COLLAPSE, (LPARAM)root), "again: FALSE");
    DestroyWindow(tv);
}

/* ------------------------------------------------------------------ credman / DPAPI */
static void test_cred(void)
{
    PCREDENTIALW c = NULL;
    SetLastError(0);
    CHECK(!CredReadW(L"TitaniaWave1016_none", CRED_TYPE_GENERIC, 0x80, &c) && GetLastError() == ERROR_NOT_FOUND,
          "CredRead flag 0x80 of a missing target: ERROR_NOT_FOUND");
    SetLastError(0);
    CHECK(!CredReadW(L"TitaniaWave1016_none", CRED_TYPE_GENERIC, 0xdeadbeef, &c) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CredRead flag 0xdeadbeef: ERROR_INVALID_PARAMETER");
    if (c) CredFree(c);
}

static void test_dpapi(void)
{
    static const BYTE prefix[20] = { 1, 0, 0, 0, 0xD0, 0x8C, 0x9D, 0xDF, 0x01, 0x15, 0xD1, 0x11, 0x8C, 0x7A, 0x00, 0xC0, 0x4F, 0xC2, 0x97, 0xEB };
    BYTE plain[24], junk[96];
    for (int i = 0; i < 24; i++) plain[i] = (BYTE)(i * 7 + 1);
    for (int i = 0; i < 96; i++) junk[i] = (BYTE)(i * 13 + 5);
    DATA_BLOB in = { 0, NULL }, out = { 0, NULL }, back = { 0, NULL };
    SetLastError(0);
    CHECK(!CryptProtectData(&in, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out) && GetLastError() == ERROR_INVALID_PARAMETER,
          "protect of no buffer: ERROR_INVALID_PARAMETER");
    in.cbData = sizeof plain; in.pbData = plain;
    CHECK(CryptProtectData(&in, L"w1016", NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out), "protect");
    if (out.pbData) {
        CHECK(out.cbData > 40 && !memcmp(out.pbData, prefix, sizeof prefix), "blob starts with version 1 and the DPAPI provider");
        LPWSTR desc = NULL;
        CHECK(CryptUnprotectData(&out, &desc, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &back) && back.cbData == sizeof plain &&
              !memcmp(back.pbData, plain, sizeof plain) && desc && !wcscmp(desc, L"w1016"), "round trip");
        if (back.pbData) LocalFree(back.pbData);
        if (desc) LocalFree(desc);
        back.pbData = NULL;
        out.pbData[out.cbData - 1] ^= 0x10;
        SetLastError(0);
        CHECK(!CryptUnprotectData(&out, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &back) && GetLastError() == ERROR_INVALID_DATA,
              "tampered blob: ERROR_INVALID_DATA");
        LocalFree(out.pbData);
    }
    DATA_BLOB g = { sizeof junk, junk };
    SetLastError(0);
    CHECK(!CryptUnprotectData(&g, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &back) && GetLastError() == ERROR_INVALID_DATA,
          "garbage: ERROR_INVALID_DATA");
    g.cbData = 0;
    SetLastError(0);
    CHECK(!CryptUnprotectData(&g, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &back) && GetLastError() == ERROR_INVALID_PARAMETER,
          "empty blob: ERROR_INVALID_PARAMETER");
}

/* ------------------------------------------------------------------ crypt32 ASN.1 / strings */
static void test_asn1(void)
{
    BYTE ku[2] = { 0x80, 0x00 }, der[64];
    CRYPT_BIT_BLOB bb = { 2, ku, 0 };
    DWORD n = sizeof der;
    static const BYTE want[] = { 0x03, 0x02, 0x07, 0x80 };
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_KEY_USAGE, &bb, 0, NULL, der, &n) && n == sizeof want && !memcmp(der, want, n),
          "KEY_USAGE drops trailing zero bits (n=%lu)", n);
    /* the same bits through X509_BITS keep their length */
    n = sizeof der;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BITS, &bb, 0, NULL, der, &n) && n == 5 && der[2] == 0, "X509_BITS untrimmed");

    LPSTR oids[1] = { (LPSTR)"" };
    CERT_ENHKEY_USAGE eku = { 1, oids };
    n = sizeof der;
    SetLastError(0);
    CHECK(!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, &eku, 0, NULL, der, &n) && GetLastError() == (DWORD)E_INVALIDARG,
          "empty OID: E_INVALIDARG");

    BYTE dec[64];
    static const BYTE empty_int[] = { 0x02, 0x00 };
    n = sizeof dec;
    SetLastError(0);
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_MULTI_BYTE_INTEGER, empty_int, sizeof empty_int, 0, NULL, dec, &n) &&
          GetLastError() == (DWORD)CRYPT_E_ASN1_CORRUPT, "INTEGER without content: CRYPT_E_ASN1_CORRUPT");
    static const BYTE wrong_tag_int[] = { 0x04, 0x7F, 0x00 }, wrong_tag_oct[] = { 0x02, 0x7F, 0x01 };
    n = sizeof dec;
    SetLastError(0);
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, wrong_tag_int, sizeof wrong_tag_int, 0, NULL, dec, &n) &&
          GetLastError() == (DWORD)CRYPT_E_ASN1_BADTAG, "wrong tag before a bad length (INTEGER): BADTAG");
    n = sizeof dec;
    SetLastError(0);
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, wrong_tag_oct, sizeof wrong_tag_oct, 0, NULL, dec, &n) &&
          GetLastError() == (DWORD)CRYPT_E_ASN1_BADTAG, "wrong tag before a bad length (OCTET STRING): BADTAG");
}

static void test_strings(void)
{
    BYTE out[64];
    DWORD n = sizeof out, skip = 0, fl = 0;
    SetLastError(0);
    CHECK(!CryptStringToBinaryW(L"QUJD!REVG", 0, CRYPT_STRING_ANY, out, &n, &skip, &fl) && GetLastError() == ERROR_INVALID_USER_BUFFER,
          "ANY (W) of no format: ERROR_INVALID_USER_BUFFER");
    n = sizeof out;
    CHECK(CryptStringToBinaryA("QUJD!REVG", 0, CRYPT_STRING_ANY, out, &n, &skip, &fl) && n == 9 && fl == CRYPT_STRING_BINARY,
          "ANY (A): the raw bytes");
    /* 17 bytes of hex on one line: no HEXASCII line (16 bytes, then the ASCII column after 3+ blanks) */
    n = sizeof out;
    SetLastError(0);
    CHECK(!CryptStringToBinaryW(L"000102030405060708090a0b0c0d0e0f10!1", 0, CRYPT_STRING_HEX_ANY, out, &n, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_DATA, "malformed hex: ERROR_INVALID_DATA");
    /* a HEXASCII dump still reads back */
    BYTE raw[20];
    for (int i = 0; i < 20; i++) raw[i] = (BYTE)(0x41 + i);
    WCHAR s[256];
    DWORD cch = 256;
    CHECK(CryptBinaryToStringW(raw, sizeof raw, CRYPT_STRING_HEXASCII, s, &cch), "HEXASCII dump");
    n = sizeof out;
    CHECK(CryptStringToBinaryW(s, 0, CRYPT_STRING_HEXASCII, out, &n, NULL, NULL) && n == sizeof raw && !memcmp(out, raw, n),
          "HEXASCII round trip (n=%lu)", n);
}

/* ------------------------------------------------------------------ monikers */
static void display(IMoniker *m, WCHAR *buf, size_t cap)
{
    IBindCtx *bc = NULL;
    LPOLESTR s = NULL;
    buf[0] = 0;
    if (CreateBindCtx(0, &bc) == S_OK && IMoniker_GetDisplayName(m, bc, NULL, &s) == S_OK && s) {
        wcsncpy(buf, s, cap - 1);
        buf[cap - 1] = 0;
        CoTaskMemFree(s);
    }
    if (bc) IBindCtx_Release(bc);
}

static void test_monikers(void)
{
    IMoniker *a = NULL, *b = NULL, *p = NULL, *c = NULL;
    WCHAR d[MAX_PATH];
    CHECK(CreateFileMoniker(L"C:\\dir\\a", &a) == S_OK && CreateFileMoniker(L"C:\\dir\\b\\c", &b) == S_OK, "file monikers");
    if (a && b && IMoniker_CommonPrefixWith(a, b, &p) == S_OK && p) {
        display(p, d, MAX_PATH);
        CHECK(!wcscmp(d, L"C:\\dir\\"), "common prefix keeps its backslash: '%ls'", d);
        /* C:\dir\ + a: one separator */
        IMoniker *r = NULL;
        if (CreateFileMoniker(L"a", &r) == S_OK) {
            CHECK(IMoniker_ComposeWith(p, r, FALSE, &c) == S_OK && c, "compose");
            if (c) { display(c, d, MAX_PATH); CHECK(!wcscmp(d, L"C:\\dir\\a"), "compose onto a trailing separator: '%ls'", d); IMoniker_Release(c); c = NULL; }
            IMoniker_Release(r);
        }
        if (CreateFileMoniker(L"..\\x", &r) == S_OK) {
            CHECK(IMoniker_ComposeWith(p, r, FALSE, &c) == S_OK && c, "compose ..");
            if (c) { display(c, d, MAX_PATH); CHECK(!wcscmp(d, L"C:\\x"), ".. eats dir, not the trailing separator: '%ls'", d); IMoniker_Release(c); c = NULL; }
            IMoniker_Release(r);
        }
        IMoniker_Release(p);
    } else CHECK(0, "CommonPrefixWith");
    IMoniker *up = NULL, *plain = NULL;
    DWORD h1 = 0, h2 = 0;
    if (CreateFileMoniker(L"..\\up\\file", &up) == S_OK && CreateFileMoniker(L"up\\file", &plain) == S_OK)
        CHECK(IMoniker_Hash(up, &h1) == S_OK && IMoniker_Hash(plain, &h2) == S_OK && h1 == h2 + 1, "hash: path + .. count (%lx %lx)", h1, h2);
    if (up) IMoniker_Release(up);
    if (plain) IMoniker_Release(plain);
    if (a) IMoniker_Release(a);
    if (b) IMoniker_Release(b);
}

/* ------------------------------------------------------------------ HGLOBAL streams */
static void test_hglobal_stream(void)
{
    IStream *s = NULL, *dst = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &s) == S_OK && CreateStreamOnHGlobal(NULL, TRUE, &dst) == S_OK, "streams");
    if (!s || !dst) return;
    ULONG put = 7;
    CHECK(IStream_Write(s, "abc", 3, &put) == S_OK && put == 3, "write");
    LARGE_INTEGER o; ULARGE_INTEGER n, rd, wr; STATSTG st;
    o.QuadPart = 20;
    IStream_Seek(s, o, STREAM_SEEK_SET, NULL);
    n.QuadPart = 5; rd.QuadPart = wr.QuadPart = 77;
    CHECK(IStream_CopyTo(s, dst, n, &rd, &wr) == STG_E_SEEKERROR && rd.QuadPart == 0 && wr.QuadPart == 0, "CopyTo past the end: STG_E_SEEKERROR");
    o.QuadPart = 3;
    IStream_Seek(s, o, STREAM_SEEK_SET, NULL);
    CHECK(IStream_CopyTo(s, dst, n, &rd, &wr) == S_OK && rd.QuadPart == 0, "CopyTo at the end: S_OK");
    o.QuadPart = 10;
    IStream_Seek(s, o, STREAM_SEEK_SET, NULL);
    put = 7;
    CHECK(IStream_Write(s, "", 0, &put) == S_OK && put == 0, "zero-length write");
    CHECK(IStream_Stat(s, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == 10, "it grew to the position: %lu", (unsigned long)st.cbSize.QuadPart);
    IStream_Release(dst);
    IStream_Release(s);
}

/* ------------------------------------------------------------------ EMF */
static int count_type(HENHMETAFILE emf, DWORD type, DWORD *last_before_eof, LONG *restore_rel)
{
    UINT sz = GetEnhMetaFileBits(emf, 0, NULL);
    BYTE *b = sz ? (BYTE *)malloc(sz) : NULL;
    int cnt = 0;
    if (!b || GetEnhMetaFileBits(emf, sz, b) != sz) { free(b); return -1; }
    DWORD prev = 0;
    for (UINT at = 0; at + 8 <= sz;) {
        const ENHMETARECORD *r = (const ENHMETARECORD *)(b + at);
        if (r->nSize < 8 || at + r->nSize > sz) break;
        if (r->iType == type) cnt++;
        if (r->iType == EMR_RESTOREDC && restore_rel) *restore_rel = (LONG)r->dParm[0];
        if (r->iType == EMR_EOF && last_before_eof) *last_before_eof = prev;
        prev = r->iType;
        at += r->nSize;
    }
    free(b);
    return cnt;
}

static void test_emf(void)
{
    HDC mf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(mf != NULL, "CreateEnhMetaFile");
    if (!mf) return;
    POINT pts[4] = { { 1, 2 }, { 30, 40 }, { 50, 6 }, { 7, 8 } };
    INT counts[2] = { 2, 2 };
    CHECK(Polyline(mf, pts, 3), "Polyline");
    CHECK(PolyPolygon(mf, pts, counts, 2), "PolyPolygon");
    POINT big[2] = { { 1, 2 }, { 70000, 3 } };
    CHECK(Polyline(mf, big, 2), "Polyline with a 32-bit point");
    SetLastError(0);
    CHECK(!PolyBezier(mf, pts, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "PolyBezier of no points: ERROR_INVALID_PARAMETER");
    CHECK(SaveDC(mf) && SaveDC(mf), "SaveDC");
    HENHMETAFILE emf = CloseEnhMetaFile(mf);
    CHECK(emf != NULL, "CloseEnhMetaFile");
    if (emf) {
        DWORD before = 0; LONG rel = 0;
        CHECK(count_type(emf, EMR_POLYLINE16, NULL, NULL) == 1, "one EMR_POLYLINE16");
        CHECK(count_type(emf, EMR_POLYLINE, NULL, NULL) == 1, "one EMR_POLYLINE");
        CHECK(count_type(emf, EMR_POLYPOLYGON16, NULL, NULL) == 1, "EMR_POLYPOLYGON16");
        CHECK(count_type(emf, EMR_RESTOREDC, &before, &rel) == 1 && before == EMR_RESTOREDC && rel == -2,
              "closing restores the saved levels (%lu %ld)", before, (long)rel);
        HDC dc = CreateCompatibleDC(NULL);
        RECT rc = { 0, 0, 10, 10 };
        SetLastError(0);
        CHECK(!PlayEnhMetaFile(dc, NULL, &rc) && GetLastError() == ERROR_INVALID_HANDLE, "no picture: ERROR_INVALID_HANDLE");
        SetLastError(0);
        CHECK(!PlayEnhMetaFile(dc, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "no picture before the rect");
        DeleteDC(dc);
        DeleteEnhMetaFile(emf);
    }
    /* a bad map mode is refused but recorded, and fails the playback */
    mf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    if (!mf) return;
    CHECK(SetMapMode(mf, 99) == 0, "SetMapMode(99)");
    emf = CloseEnhMetaFile(mf);
    if (emf) {
        CHECK(count_type(emf, EMR_SETMAPMODE, NULL, NULL) == 1, "the bad mode is recorded");
        HDC dc = CreateCompatibleDC(NULL);
        RECT rc = { 0, 0, 10, 10 };
        CHECK(!PlayEnhMetaFile(dc, emf, &rc), "playing a bad map mode fails");
        DeleteDC(dc);
        DeleteEnhMetaFile(emf);
    }
}

/* ------------------------------------------------------------------ registry */
static void test_registry(void)
{
    HKEY root = NULL, a = NULL, dst = NULL;
    const WCHAR *base = L"Software\\TitaniaWave1016";
    RegDeleteTreeW(HKEY_CURRENT_USER, base);
    RegDeleteKeyW(HKEY_CURRENT_USER, base);
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, base, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &root, NULL) == 0, "root");
    if (!root) return;

    /* the max lengths are high-water marks until the list empties */
    DWORD mvn = 0, mvl = 0, msub = 0, nval = 0;
    BYTE data[32] = { 0 };
    RegSetValueExW(root, L"x", 0, REG_BINARY, data, 1);
    RegSetValueExW(root, L"abcde", 0, REG_BINARY, data, 22);
    RegSetValueExW(root, L"x", 0, REG_BINARY, data, 30);
    RegSetValueExW(root, L"x", 0, REG_BINARY, data, 2);
    RegDeleteValueW(root, L"abcde");
    CHECK(RegQueryInfoKeyW(root, NULL, NULL, NULL, NULL, NULL, NULL, &nval, &mvn, &mvl, NULL, NULL) == 0 && nval == 1 && mvn == 5 && mvl == 30,
          "value high-water %lu %lu %lu", nval, mvn, mvl);
    RegDeleteValueW(root, L"x");
    CHECK(RegQueryInfoKeyW(root, NULL, NULL, NULL, NULL, NULL, NULL, &nval, &mvn, &mvl, NULL, NULL) == 0 && nval == 0 && mvn == 0 && mvl == 0,
          "an empty value list resets %lu %lu", mvn, mvl);
    HKEY t;
    RegCreateKeyExW(root, L"longname", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &t, NULL); RegCloseKey(t);
    RegCreateKeyExW(root, L"b", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &t, NULL); RegCloseKey(t);
    RegDeleteKeyW(root, L"longname");
    CHECK(RegQueryInfoKeyW(root, NULL, NULL, NULL, NULL, &msub, NULL, NULL, NULL, NULL, NULL, NULL) == 0 && msub == 8, "subkey high-water %lu", msub);
    RegDeleteKeyW(root, L"b");
    CHECK(RegQueryInfoKeyW(root, NULL, NULL, NULL, NULL, &msub, NULL, NULL, NULL, NULL, NULL, NULL) == 0 && msub == 0, "no subkeys: 0 (%lu)", msub);

    /* the parents RegCreateKeyEx makes get the class too */
    CHECK(RegCreateKeyExW(root, L"A\\C", 0, (LPWSTR)L"subcls", REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &t, NULL) == 0, "A\\C");
    RegCloseKey(t);
    WCHAR cls[16]; DWORD ccls = 16, mcls = 0;
    CHECK(RegOpenKeyExW(root, L"A", 0, KEY_ALL_ACCESS, &a) == 0, "open A");
    CHECK(RegQueryInfoKeyW(a, cls, &ccls, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == 0 && ccls == 6 && !wcscmp(cls, L"subcls"),
          "A has the class (%lu)", ccls);
    CHECK(RegQueryInfoKeyW(root, NULL, NULL, NULL, NULL, NULL, &mcls, NULL, NULL, NULL, NULL, NULL) == 0 && mcls == 6, "max class %lu", mcls);

    /* RegCopyTree of a source key with a class: ERROR_INVALID_PARAMETER, nothing copied */
    DWORD nsub = 9;
    CHECK(RegCreateKeyExW(root, L"B", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &dst, NULL) == 0, "B");
    CHECK(RegCopyTreeW(root, L"A", dst) == ERROR_INVALID_PARAMETER, "copy of a key with a class");
    CHECK(RegQueryInfoKeyW(dst, NULL, NULL, NULL, &nsub, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == 0 && nsub == 0, "nothing copied (%lu)", nsub);
    CHECK(RegCreateKeyExW(root, L"D\\E", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &t, NULL) == 0, "D\\E");
    RegCloseKey(t);
    CHECK(RegCopyTreeW(root, L"D", dst) == 0, "copy of a key without a class");
    CHECK(RegQueryInfoKeyW(dst, NULL, NULL, NULL, &nsub, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == 0 && nsub == 1, "copied (%lu)", nsub);

    /* RegGetValue: a refused REG_EXPAND_SZ reports the stored size; a REG_MULTI_SZ gets its second terminator */
    static const WCHAR ex[] = L"%TT_W1016%\\x;%NO_SUCH_VAR_1016%";
    SetEnvironmentVariableW(L"TT_W1016", L"C:\\w");
    RegSetValueExW(root, L"e", 0, REG_EXPAND_SZ, (const BYTE *)ex, sizeof ex);
    BYTE buf[600];
    DWORD ty = 0, cb = 4;
    CHECK(RegGetValueW(root, NULL, L"e", RRF_RT_REG_MULTI_SZ, &ty, buf, &cb) == ERROR_UNSUPPORTED_TYPE && ty == REG_SZ && cb == sizeof ex,
          "refused expand: stored size (%lu)", cb);
    cb = sizeof buf;
    CHECK(RegGetValueW(root, NULL, L"e", RRF_RT_REG_SZ, &ty, buf, &cb) == 0 && ty == REG_SZ && !wcscmp((WCHAR *)buf, L"C:\\w\\x;%NO_SUCH_VAR_1016%"),
          "allowed expand");
    /* regression: a refused REG_EXPAND_SZ whose expansion is longer than the stored text must not
     * write past a buffer sized for the stored text */
    static const WCHAR exl[] = L"%TT_W1016L%";
    WCHAR longv[100];
    for (int i = 0; i < 99; i++) longv[i] = L'a' + i % 26;
    longv[99] = 0;
    SetEnvironmentVariableW(L"TT_W1016L", longv);
    RegSetValueExW(root, L"el", 0, REG_EXPAND_SZ, (const BYTE *)exl, sizeof exl);
    memset(buf, 0xA5, sizeof buf);
    cb = sizeof exl;
    LONG rl = RegGetValueW(root, NULL, L"el", RRF_RT_REG_DWORD, &ty, buf, &cb);
    int guard_ok = 1;
    for (size_t i = sizeof exl; i < sizeof buf; i++) if (buf[i] != 0xA5) guard_ok = 0;
    CHECK(rl == ERROR_UNSUPPORTED_TYPE && guard_ok, "refused long expand stays in the buffer (%ld, guard %d)", rl, guard_ok);
    SetEnvironmentVariableW(L"TT_W1016L", NULL);
    static const WCHAR ms[] = L"one\0two";   /* 16 bytes: one terminator at the end */
    RegSetValueExW(root, L"m", 0, REG_MULTI_SZ, (const BYTE *)ms, sizeof ms);
    memset(buf, 0xA5, sizeof buf);
    cb = sizeof buf;
    CHECK(RegGetValueW(root, NULL, L"m", RRF_RT_REG_MULTI_SZ, &ty, buf, &cb) == 0 && ty == REG_MULTI_SZ && cb == 18 &&
          !buf[16] && !buf[17], "multi-sz gets its second terminator (%lu)", cb);
    static const WCHAR ms2[] = L"one\0two\0";   /* 18 bytes: complete */
    RegSetValueExW(root, L"m2", 0, REG_MULTI_SZ, (const BYTE *)ms2, sizeof ms2);
    cb = sizeof buf;
    CHECK(RegGetValueW(root, NULL, L"m2", RRF_RT_REG_MULTI_SZ, &ty, buf, &cb) == 0 && cb == 18, "complete multi-sz (%lu)", cb);

    if (a) RegCloseKey(a);
    if (dst) RegCloseKey(dst);
    RegCloseKey(root);
    RegDeleteTreeW(HKEY_CURRENT_USER, base);
    RegDeleteKeyW(HKEY_CURRENT_USER, base);
}

/* ------------------------------------------------------------------ sections */
typedef struct { PVOID Base; ULONG Attributes; LARGE_INTEGER Size __attribute__((aligned(8))); } SBI_1016;   /* 8-aligned on i386 too */
_Static_assert(sizeof(SBI_1016) == (sizeof(void *) == 8 ? 24 : 16), "SECTION_BASIC_INFORMATION");
typedef LONG (NTAPI *csec_t)(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef LONG (NTAPI *qsec_t)(HANDLE, int, void *, SIZE_T, SIZE_T *);

static void test_sections(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    csec_t csec = (csec_t)(void *)GetProcAddress(nt, "NtCreateSection");
    qsec_t qsec = (qsec_t)(void *)GetProcAddress(nt, "NtQuerySection");
    CHECK(csec && qsec, "section exports");
    if (!csec || !qsec) return;
    static const struct { LONGLONG size; ULONG attr; LONGLONG want; } k[] = {
        { 1, SEC_RESERVE, 4096 }, { 65537, SEC_COMMIT, 69632 }, { 65537, SEC_RESERVE, 69632 }, { 4096, SEC_COMMIT, 4096 },
    };
    for (size_t i = 0; i < sizeof k / sizeof k[0]; i++) {
        HANDLE h = NULL;
        LARGE_INTEGER sz; sz.QuadPart = k[i].size;
        LONG st = csec(&h, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, k[i].attr, NULL);
        CHECK(st == 0 && h, "NtCreateSection %d: %lx", (int)i, (unsigned long)st);
        if (!h) continue;
        SBI_1016 sb; SIZE_T rl = 0;
        memset(&sb, 0, sizeof sb);
        CHECK(qsec(h, 0, &sb, sizeof sb, &rl) == 0 && sb.Attributes == k[i].attr && sb.Size.QuadPart == k[i].want,
              "section %d: attrs %lx size %lld", (int)i, sb.Attributes, (long long)sb.Size.QuadPart);
        CloseHandle(h);
    }
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_heap();
    test_listview();
    test_treeview();
    test_cred();
    test_dpapi();
    test_asn1();
    test_strings();
    test_monikers();
    test_hglobal_stream();
    test_emf();
    test_registry();
    test_sections();
    CoUninitialize();
    if (g_fail) { printf("WAVE_1016 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1016 OK\n");
    return 0;
}
