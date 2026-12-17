/* Wave 1055, stub burn-down wave 5: the shlwapi SHPropertyBag_* typed property-bag helpers (#493-#535), which were
 * E_NOTIMPL ordinal stubs.
 *  1. Scalars: ReadLONG/ReadInt (VT_I4), ReadDWORD (VT_UI4), ReadSHORT (VT_UI2), ReadBOOL (VT_BOOL) ask the bag for
 *     their type, coerce another one (a BSTR "42"), keep the output on failure; the writers send that type.
 *  2. ReadType (VT_EMPTY on failure), ReadBOOLOld (the default when unreadable), Delete (a VT_EMPTY write).
 *  3. Strings: ReadStr truncates to cch - 1, ReadBSTR hands over the BSTR, WriteStr; GUIDs as "{...}" or a VT_UI1
 *     array; streams as VT_UNKNOWN queried for IStream.
 *  4. POINTL/POINTS/RECTL as "name.x"/"name.y" and "name.left".."name.bottom"; a failed write removes the parts
 *     already written; an over-long name fails.
 *  5. NULL / unreadable arguments: E_INVALIDARG. Round trip through SHCreatePropertyBagOnMemory.
 *  6. Ordinal-only exports (no names, except SHPropertyBag_ReadLONG); i386: each pops exactly its stdcall arguments.
 * Prints WAVE_1055 OK. */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <shlwapi.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "abi32.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static HMODULE shlwapi;
static FARPROC ord(int n) { return GetProcAddress(shlwapi, MAKEINTRESOURCEA(n)); }
static char *noaccess;

static const GUID iid_unknown = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID iid_property_bag = { 0x55272a00, 0x42cb, 0x11ce, { 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51 } };
static const GUID test_guid = { 0x12345678, 0x9abc, 0xdef0, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };

/* ------------------------------------------------------------ a recording IPropertyBag (raw vtable) */
#define MAXP 16
typedef struct { void **vtbl; LONG refs; WCHAR name[MAXP][300]; VARIANT val[MAXP]; int n;
                 VARTYPE read_vt, write_vt; WCHAR last_read[300], last_write[300]; int reads, writes, deletes;
                 const WCHAR *fail_write; VARTYPE force_vt; } bag;
static int find(bag *b, const WCHAR *name) { for (int i = 0; i < b->n; i++) if (!wcscmp(b->name[i], name)) return i; return -1; }
static HRESULT WINAPI b_qi(bag *b, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &iid_unknown) || IsEqualGUID(iid, &iid_property_bag)) { *out = b; b->refs++; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI b_addref(bag *b) { return ++b->refs; }
static ULONG WINAPI b_release(bag *b) { return --b->refs; }
static HRESULT WINAPI b_read(bag *b, const WCHAR *name, VARIANT *v, void *log)
{
    (void)log;
    b->reads++; b->read_vt = V_VT(v); wcsncpy(b->last_read, name, 299);
    if (b->force_vt) { V_VT(v) = b->force_vt; V_I4(v) = 0x55; return S_OK; }
    int i = find(b, name);
    if (i < 0) { V_VT(v) = 0x7777; return E_FAIL; }   /* garbage a careless bag leaves behind */
    VariantInit(v);
    return VariantCopy(v, &b->val[i]);                 /* in the stored type: the caller coerces */
}
static HRESULT WINAPI b_write(bag *b, const WCHAR *name, VARIANT *v)
{
    b->writes++; b->write_vt = V_VT(v); wcsncpy(b->last_write, name, 299);
    if (b->fail_write && !wcscmp(name, b->fail_write)) return E_ACCESSDENIED;
    int i = find(b, name);
    if (V_VT(v) == VT_EMPTY) {
        b->deletes++;
        if (i >= 0) { VariantClear(&b->val[i]); b->val[i] = b->val[b->n - 1]; wcscpy(b->name[i], b->name[b->n - 1]); b->n--; }
        return S_OK;
    }
    if (i < 0) { if (b->n == MAXP) return E_OUTOFMEMORY; i = b->n++; wcscpy(b->name[i], name); VariantInit(&b->val[i]); }
    else VariantClear(&b->val[i]);
    return VariantCopy(&b->val[i], v);
}
static void *b_vtbl[] = { (void *)b_qi, (void *)b_addref, (void *)b_release, (void *)b_read, (void *)b_write };
static void bag_init(bag *b) { memset(b, 0, sizeof *b); b->vtbl = b_vtbl; b->refs = 1; }
static void bag_free(bag *b) { for (int i = 0; i < b->n; i++) VariantClear(&b->val[i]); b->n = 0; }
static void put_bstr(bag *b, const WCHAR *name, const WCHAR *s)
{
    VARIANT v; V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(s);
    b_write(b, name, &v); VariantClear(&v);
}

/* ------------------------------------------------------------ the exports */
typedef IUnknown PB;
static HRESULT (WINAPI *ReadType)(PB *, LPCWSTR, VARIANT *, VARTYPE);
static HRESULT (WINAPI *ReadStr)(PB *, LPCWSTR, LPWSTR, int);
static HRESULT (WINAPI *WriteStr)(PB *, LPCWSTR, LPCWSTR);
static HRESULT (WINAPI *ReadLONG)(PB *, LPCWSTR, LONG *);
static HRESULT (WINAPI *WriteLONG)(PB *, LPCWSTR, LONG);
static BOOL (WINAPI *ReadBOOLOld)(PB *, LPCWSTR, BOOL);
static HRESULT (WINAPI *WriteBOOL)(PB *, LPCWSTR, BOOL);
static HRESULT (WINAPI *ReadGUID)(PB *, LPCWSTR, GUID *);
static HRESULT (WINAPI *WriteGUID)(PB *, LPCWSTR, const GUID *);
static HRESULT (WINAPI *ReadDWORD)(PB *, LPCWSTR, DWORD *);
static HRESULT (WINAPI *WriteDWORD)(PB *, LPCWSTR, DWORD);
static HRESULT (WINAPI *ReadBSTR)(PB *, LPCWSTR, BSTR *);
static HRESULT (WINAPI *ReadPOINTL)(PB *, LPCWSTR, POINTL *);
static HRESULT (WINAPI *WritePOINTL)(PB *, LPCWSTR, const POINTL *);
static HRESULT (WINAPI *ReadRECTL)(PB *, LPCWSTR, RECTL *);
static HRESULT (WINAPI *WriteRECTL)(PB *, LPCWSTR, const RECTL *);
static HRESULT (WINAPI *ReadPOINTS)(PB *, LPCWSTR, POINTS *);
static HRESULT (WINAPI *WritePOINTS)(PB *, LPCWSTR, const POINTS *);
static HRESULT (WINAPI *ReadSHORT)(PB *, LPCWSTR, SHORT *);
static HRESULT (WINAPI *WriteSHORT)(PB *, LPCWSTR, SHORT);
static HRESULT (WINAPI *ReadInt)(PB *, LPCWSTR, INT *);
static HRESULT (WINAPI *WriteInt)(PB *, LPCWSTR, INT);
static HRESULT (WINAPI *ReadStream)(PB *, LPCWSTR, IStream **);
static HRESULT (WINAPI *WriteStream)(PB *, LPCWSTR, IStream *);
static HRESULT (WINAPI *ReadBOOL)(PB *, LPCWSTR, BOOL *);
static HRESULT (WINAPI *Delete)(PB *, LPCWSTR);

static const struct { int ord; void **fn; int nargs; } exports[] = {
    { 493, (void **)&ReadType, 4 }, { 494, (void **)&ReadStr, 4 }, { 495, (void **)&WriteStr, 3 },
    { 496, (void **)&ReadLONG, 3 }, { 497, (void **)&WriteLONG, 3 }, { 498, (void **)&ReadBOOLOld, 3 },
    { 499, (void **)&WriteBOOL, 3 }, { 505, (void **)&ReadGUID, 3 }, { 506, (void **)&WriteGUID, 3 },
    { 507, (void **)&ReadDWORD, 3 }, { 508, (void **)&WriteDWORD, 3 }, { 520, (void **)&ReadBSTR, 3 },
    { 521, (void **)&ReadPOINTL, 3 }, { 522, (void **)&WritePOINTL, 3 }, { 523, (void **)&ReadRECTL, 3 },
    { 524, (void **)&WriteRECTL, 3 }, { 525, (void **)&ReadPOINTS, 3 }, { 526, (void **)&WritePOINTS, 3 },
    { 527, (void **)&ReadSHORT, 3 }, { 528, (void **)&WriteSHORT, 3 }, { 529, (void **)&ReadInt, 3 },
    { 530, (void **)&WriteInt, 3 }, { 531, (void **)&ReadStream, 3 }, { 532, (void **)&WriteStream, 3 },
    { 534, (void **)&ReadBOOL, 3 }, { 535, (void **)&Delete, 2 },
};

static void test_scalars(void)
{
    bag b; bag_init(&b);
    PB *pb = (PB *)&b;
    LONG l = 0; DWORD dw = 0; SHORT sh = 0; INT in = 0; BOOL bo = 7;

    CHECK(WriteLONG(pb, L"l", -5) == S_OK && b.write_vt == VT_I4 && !wcscmp(b.last_write, L"l"));
    CHECK(ReadLONG(pb, L"l", &l) == S_OK && l == -5 && b.read_vt == VT_I4);
    CHECK(WriteInt(pb, L"i", 77) == S_OK && b.write_vt == VT_I4);
    CHECK(ReadInt(pb, L"i", &in) == S_OK && in == 77 && b.read_vt == VT_I4);
    CHECK(WriteDWORD(pb, L"d", 0xfffffff0u) == S_OK && b.write_vt == VT_UI4);
    CHECK(ReadDWORD(pb, L"d", &dw) == S_OK && dw == 0xfffffff0u && b.read_vt == VT_UI4);
    CHECK(WriteSHORT(pb, L"s", 1234) == S_OK && b.write_vt == VT_UI2);
    CHECK(ReadSHORT(pb, L"s", &sh) == S_OK && sh == 1234 && b.read_vt == VT_UI2);
    CHECK(WriteBOOL(pb, L"b", 5) == S_OK && b.write_vt == VT_BOOL && V_BOOL(&b.val[find(&b, L"b")]) == VARIANT_TRUE);
    CHECK(ReadBOOL(pb, L"b", &bo) == S_OK && bo == TRUE && b.read_vt == VT_BOOL);
    CHECK(WriteBOOL(pb, L"b", FALSE) == S_OK && V_BOOL(&b.val[find(&b, L"b")]) == VARIANT_FALSE);
    CHECK(ReadBOOL(pb, L"b", &bo) == S_OK && bo == FALSE);

    /* another type is coerced to the one asked for */
    put_bstr(&b, L"str42", L"42");
    l = 0; CHECK(ReadLONG(pb, L"str42", &l) == S_OK && l == 42);
    dw = 0; CHECK(ReadDWORD(pb, L"str42", &dw) == S_OK && dw == 42);
    sh = 0; CHECK(ReadSHORT(pb, L"str42", &sh) == S_OK && sh == 42);
    in = 0; CHECK(ReadInt(pb, L"l", &in) == S_OK && in == -5);
    bo = FALSE; CHECK(ReadBOOL(pb, L"d", &bo) == S_OK && bo == TRUE);    /* a non-zero number is VARIANT_TRUE */

    /* a type VariantChangeType rejects, a value it cannot hold, a missing property: the output is kept */
    put_bstr(&b, L"word", L"not a number");
    l = 9; CHECK(ReadLONG(pb, L"word", &l) == DISP_E_TYPEMISMATCH && l == 9);
    sh = 9; CHECK(ReadSHORT(pb, L"l", &sh) == DISP_E_OVERFLOW && sh == 9);   /* -5 is no VT_UI2 */
    dw = 9; CHECK(ReadDWORD(pb, L"missing", &dw) == E_FAIL && dw == 9);
    b.force_vt = VT_BLOB | VT_BYREF;
    l = 9; CHECK(ReadLONG(pb, L"l", &l) == DISP_E_BADVARTYPE && l == 9);
    bo = 9; CHECK(ReadBOOL(pb, L"b", &bo) == DISP_E_BADVARTYPE && bo == 9);
    b.force_vt = 0;

    /* misuse */
    CHECK(ReadLONG(NULL, L"l", &l) == E_INVALIDARG && ReadLONG(pb, NULL, &l) == E_INVALIDARG && ReadLONG(pb, L"l", NULL) == E_INVALIDARG);
    CHECK(ReadDWORD(pb, L"d", (DWORD *)noaccess) == E_INVALIDARG && ReadDWORD((PB *)noaccess, L"d", &dw) == E_INVALIDARG);
    CHECK(ReadSHORT(NULL, L"s", &sh) == E_INVALIDARG && ReadInt(pb, NULL, &in) == E_INVALIDARG && ReadBOOL(pb, L"b", NULL) == E_INVALIDARG);
    b.writes = 0;
    CHECK(WriteLONG(NULL, L"l", 1) == E_INVALIDARG && WriteLONG(pb, NULL, 1) == E_INVALIDARG);
    CHECK(WriteDWORD(NULL, L"d", 1) == E_INVALIDARG && WriteSHORT(pb, NULL, 1) == E_INVALIDARG);
    CHECK(WriteInt(NULL, L"i", 1) == E_INVALIDARG && WriteBOOL(pb, NULL, 1) == E_INVALIDARG);
    CHECK(b.writes == 0);
    b.fail_write = L"l";
    CHECK(WriteLONG(pb, L"l", 1) == E_ACCESSDENIED);   /* the bag's failure comes back */
    bag_free(&b);
}

static void test_type_bool_delete(void)
{
    bag b; bag_init(&b);
    PB *pb = (PB *)&b;
    VARIANT v;
    WriteLONG(pb, L"n", 31);

    V_VT(&v) = VT_I2; CHECK(ReadType(pb, L"n", &v, VT_BSTR) == S_OK && V_VT(&v) == VT_BSTR && !wcscmp(V_BSTR(&v), L"31") && b.read_vt == VT_BSTR);
    VariantClear(&v);
    CHECK(ReadType(pb, L"n", &v, VT_EMPTY) == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == 31);   /* VT_EMPTY: as stored */
    V_VT(&v) = VT_I4; V_I4(&v) = 1;
    CHECK(ReadType(pb, L"missing", &v, VT_I4) == E_FAIL && V_VT(&v) == VT_EMPTY);             /* not the bag's garbage */
    CHECK(ReadType(NULL, L"n", &v, VT_I4) == E_INVALIDARG && ReadType(pb, NULL, &v, VT_I4) == E_INVALIDARG);
    CHECK(ReadType(pb, L"n", NULL, VT_I4) == E_INVALIDARG && ReadType(pb, L"n", (VARIANT *)noaccess, VT_I4) == E_INVALIDARG);

    WriteBOOL(pb, L"t", TRUE);
    CHECK(ReadBOOLOld(pb, L"t", FALSE) == TRUE);
    CHECK(ReadBOOLOld(pb, L"missing", 2) == 2 && ReadBOOLOld(pb, L"missing", FALSE) == FALSE);
    CHECK(ReadBOOLOld(NULL, L"t", 3) == 3 && ReadBOOLOld(pb, NULL, 4) == 4);

    CHECK(Delete(pb, L"n") == S_OK && b.write_vt == VT_EMPTY && find(&b, L"n") < 0 && b.deletes == 1);
    CHECK(Delete(NULL, L"n") == E_INVALIDARG && Delete(pb, NULL) == E_INVALIDARG && b.deletes == 1);
    bag_free(&b);
}

static void test_strings_guid_stream(void)
{
    bag b; bag_init(&b);
    PB *pb = (PB *)&b;
    WCHAR buf[16];
    BSTR bs = (BSTR)1;

    CHECK(WriteStr(pb, L"s", L"hello") == S_OK && b.write_vt == VT_BSTR && !wcscmp(V_BSTR(&b.val[find(&b, L"s")]), L"hello"));
    CHECK(WriteStr(pb, L"e", L"") == S_OK);
    wmemset(buf, L'#', 16);
    CHECK(ReadStr(pb, L"s", buf, 16) == S_OK && !wcscmp(buf, L"hello") && b.read_vt == VT_BSTR);
    wmemset(buf, L'#', 16);
    CHECK(ReadStr(pb, L"s", buf, 4) == S_OK && !wcscmp(buf, L"hel") && buf[4] == L'#');   /* cch - 1 characters */
    CHECK(ReadStr(pb, L"s", buf, 1) == S_OK && buf[0] == 0);
    CHECK(ReadStr(pb, L"e", buf, 16) == S_OK && buf[0] == 0);
    WriteLONG(pb, L"n", -12);
    CHECK(ReadStr(pb, L"n", buf, 16) == S_OK && !wcscmp(buf, L"-12"));                     /* coerced to text */
    buf[0] = L'x';
    CHECK(ReadStr(pb, L"missing", buf, 16) == E_FAIL && buf[0] == L'x');
    CHECK(ReadStr(pb, L"s", buf, 0) == E_INVALIDARG && ReadStr(pb, L"s", buf, -1) == E_INVALIDARG);
    CHECK(ReadStr(pb, L"s", NULL, 16) == E_INVALIDARG && ReadStr(pb, L"s", (WCHAR *)noaccess, 16) == E_INVALIDARG);
    CHECK(ReadStr(NULL, L"s", buf, 16) == E_INVALIDARG && ReadStr(pb, NULL, buf, 16) == E_INVALIDARG);
    CHECK(WriteStr(NULL, L"s", L"x") == E_INVALIDARG && WriteStr(pb, NULL, L"x") == E_INVALIDARG);
    CHECK(WriteStr(pb, L"s", NULL) == E_INVALIDARG && WriteStr(pb, L"s", (WCHAR *)noaccess) == E_INVALIDARG);

    CHECK(ReadBSTR(pb, L"s", &bs) == S_OK && bs && !wcscmp(bs, L"hello") && SysStringLen(bs) == 5);
    SysFreeString(bs);
    bs = (BSTR)1; CHECK(ReadBSTR(pb, L"missing", &bs) == E_FAIL && bs == NULL);
    CHECK(ReadBSTR(NULL, L"s", &bs) == E_INVALIDARG && ReadBSTR(pb, NULL, &bs) == E_INVALIDARG && ReadBSTR(pb, L"s", NULL) == E_INVALIDARG);

    /* GUIDs: written as "{...}"; read from that string or a VT_UI1 array of at least 16 bytes */
    GUID g;
    CHECK(WriteGUID(pb, L"g", &test_guid) == S_OK && b.write_vt == VT_BSTR);
    CHECK(!wcscmp(V_BSTR(&b.val[find(&b, L"g")]), L"{12345678-9ABC-DEF0-1122-334455667788}"));
    memset(&g, 0, sizeof g);
    CHECK(ReadGUID(pb, L"g", &g) == S_OK && IsEqualGUID(&g, &test_guid) && b.read_vt == VT_EMPTY);
    VARIANT arr; V_VT(&arr) = VT_ARRAY | VT_UI1; V_ARRAY(&arr) = SafeArrayCreateVector(VT_UI1, 0, 20);
    memcpy(V_ARRAY(&arr)->pvData, &test_guid, sizeof test_guid);
    b_write(&b, L"ga", &arr);
    memset(&g, 0, sizeof g);
    CHECK(ReadGUID(pb, L"ga", &g) == S_OK && IsEqualGUID(&g, &test_guid));
    VariantClear(&arr);
    V_VT(&arr) = VT_ARRAY | VT_UI1; V_ARRAY(&arr) = SafeArrayCreateVector(VT_UI1, 0, 15);
    b_write(&b, L"short", &arr);
    VariantClear(&arr);
    memset(&g, 0xab, sizeof g);
    CHECK(ReadGUID(pb, L"short", &g) == E_FAIL && g.Data1 == 0xabababab);
    CHECK(ReadGUID(pb, L"s", &g) == E_FAIL && ReadGUID(pb, L"n", &g) == E_FAIL && g.Data1 == 0xabababab);
    CHECK(ReadGUID(pb, L"missing", &g) == E_FAIL);
    CHECK(ReadGUID(NULL, L"g", &g) == E_INVALIDARG && ReadGUID(pb, NULL, &g) == E_INVALIDARG && ReadGUID(pb, L"g", NULL) == E_INVALIDARG);
    CHECK(WriteGUID(NULL, L"g", &test_guid) == E_INVALIDARG && WriteGUID(pb, NULL, &test_guid) == E_INVALIDARG);
    CHECK(WriteGUID(pb, L"g", NULL) == E_INVALIDARG && WriteGUID(pb, L"g", (GUID *)noaccess) == E_INVALIDARG);

    /* streams: VT_UNKNOWN, queried for IStream */
    IStream *(WINAPI *mem_stream)(const BYTE *, UINT) = (void *)GetProcAddress(shlwapi, "SHCreateMemStream");
    IStream *stm = mem_stream ? mem_stream((const BYTE *)"abc", 3) : NULL, *got = NULL;
    CHECK(stm != NULL);
    CHECK(WriteStream(pb, L"st", stm) == S_OK && b.write_vt == VT_UNKNOWN);
    CHECK(ReadStream(pb, L"st", &got) == S_OK && got == stm && b.read_vt == VT_UNKNOWN);
    if (got) IStream_Release(got);
    got = (IStream *)1;
    CHECK(ReadStream(pb, L"missing", &got) == E_FAIL && got == NULL);
    V_VT(&arr) = VT_UNKNOWN; V_UNKNOWN(&arr) = (IUnknown *)&b;    /* an object that is no stream */
    b_write(&b, L"notstream", &arr);
    got = (IStream *)1;
    CHECK(ReadStream(pb, L"notstream", &got) == E_NOINTERFACE && got == NULL);
    CHECK(ReadStream(NULL, L"st", &got) == E_INVALIDARG && ReadStream(pb, NULL, &got) == E_INVALIDARG && ReadStream(pb, L"st", NULL) == E_INVALIDARG);
    CHECK(WriteStream(NULL, L"st", stm) == E_INVALIDARG && WriteStream(pb, NULL, stm) == E_INVALIDARG && WriteStream(pb, L"st", NULL) == E_INVALIDARG);
    bag_free(&b);
    if (stm) CHECK(IStream_Release(stm) == 0);   /* every reference the helpers took was released */
    CHECK(b.refs == 1);
}

static void test_points_rects(void)
{
    bag b; bag_init(&b);
    PB *pb = (PB *)&b;
    POINTL pl = { -100, 200 }, pl2 = { 0, 0 };
    POINTS ps = { -3, 4 }, ps2 = { 0, 0 };
    RECTL rc = { 1, -2, 3, 4 }, rc2 = { 0, 0, 0, 0 };
    LONG l = 0;

    CHECK(WritePOINTL(pb, L"pt", &pl) == S_OK && b.n == 2);
    CHECK(ReadLONG(pb, L"pt.x", &l) == S_OK && l == -100 && ReadLONG(pb, L"pt.y", &l) == S_OK && l == 200);
    CHECK(ReadPOINTL(pb, L"pt", &pl2) == S_OK && pl2.x == -100 && pl2.y == 200 && !wcscmp(b.last_read, L"pt.y"));
    CHECK(ReadPOINTS(pb, L"pt", &ps2) == S_OK && ps2.x == -100 && ps2.y == 200);
    CHECK(WritePOINTS(pb, L"ps", &ps) == S_OK && ReadLONG(pb, L"ps.x", &l) == S_OK && l == -3);
    CHECK(ReadPOINTS(pb, L"ps", &ps2) == S_OK && ps2.x == -3 && ps2.y == 4);
    CHECK(WriteRECTL(pb, L"r", &rc) == S_OK && b.n == 8);
    CHECK(ReadLONG(pb, L"r.left", &l) == S_OK && l == 1 && ReadLONG(pb, L"r.top", &l) == S_OK && l == -2);
    CHECK(ReadLONG(pb, L"r.right", &l) == S_OK && l == 3 && ReadLONG(pb, L"r.bottom", &l) == S_OK && l == 4);
    CHECK(ReadRECTL(pb, L"r", &rc2) == S_OK && !memcmp(&rc, &rc2, sizeof rc));

    /* a part missing: the output is kept */
    VARIANT empty; VariantInit(&empty);
    b_write(&b, L"r.bottom", &empty);
    memset(&rc2, 0x11, sizeof rc2);
    CHECK(ReadRECTL(pb, L"r", &rc2) == E_FAIL && rc2.left == 0x11111111);
    pl2.x = 7; CHECK(ReadPOINTL(pb, L"nopt", &pl2) == E_FAIL && pl2.x == 7);

    /* a failed write removes what it wrote */
    int n = b.n;
    b.fail_write = L"q.bottom";
    CHECK(WriteRECTL(pb, L"q", &rc) == E_ACCESSDENIED && b.n == n && find(&b, L"q.left") < 0 && b.deletes == 4);
    b.fail_write = L"p.y";
    CHECK(WritePOINTL(pb, L"p", &pl) == E_ACCESSDENIED && b.n == n && find(&b, L"p.x") < 0);
    b.fail_write = NULL;

    /* a name that leaves no room for the suffix in MAX_PATH */
    WCHAR longname[300];
    wmemset(longname, L'a', 299); longname[299] = 0;
    b.writes = 0;
    CHECK(WritePOINTL(pb, longname, &pl) == E_FAIL && b.writes == 0);
    CHECK(ReadPOINTL(pb, longname, &pl2) == E_FAIL);
    longname[258] = 0;   /* 258 + ".x" = 260 characters: still one too many with the NUL */
    CHECK(WritePOINTL(pb, longname, &pl) == E_FAIL);
    longname[257] = 0;
    CHECK(WritePOINTL(pb, longname, &pl) == S_OK && ReadPOINTL(pb, longname, &pl2) == S_OK && pl2.y == 200);

    CHECK(ReadPOINTL(NULL, L"pt", &pl2) == E_INVALIDARG && ReadPOINTL(pb, NULL, &pl2) == E_INVALIDARG && ReadPOINTL(pb, L"pt", NULL) == E_INVALIDARG);
    CHECK(ReadPOINTS(NULL, L"pt", &ps2) == E_INVALIDARG && ReadPOINTS(pb, L"pt", (POINTS *)noaccess) == E_INVALIDARG);
    CHECK(ReadRECTL(pb, NULL, &rc2) == E_INVALIDARG && ReadRECTL(pb, L"r", NULL) == E_INVALIDARG);
    CHECK(WritePOINTL(NULL, L"pt", &pl) == E_INVALIDARG && WritePOINTL(pb, L"pt", NULL) == E_INVALIDARG);
    CHECK(WritePOINTS(pb, NULL, &ps) == E_INVALIDARG && WritePOINTS(pb, L"ps", (POINTS *)noaccess) == E_INVALIDARG);
    CHECK(WriteRECTL(NULL, L"r", &rc) == E_INVALIDARG && WriteRECTL(pb, L"r", NULL) == E_INVALIDARG);
    bag_free(&b);
}

/* the same helpers on shlwapi's own memory property bag */
static void test_memory_bag(void)
{
    HRESULT (WINAPI *create)(DWORD, REFIID, void **) = (void *)GetProcAddress(shlwapi, "SHCreatePropertyBagOnMemory");
    IPropertyBag *mem = NULL;
    CHECK(create && create(STGM_READWRITE, &iid_property_bag, (void **)&mem) == S_OK && mem);
    if (!mem) return;
    PB *pb = (PB *)mem;
    DWORD dw = 0; WCHAR buf[8]; RECTL rc = { 5, 6, 7, 8 }, rc2 = { 0 }; GUID g; BOOL bo = FALSE;
    CHECK(WriteDWORD(pb, L"Count", 3000000000u) == S_OK && ReadDWORD(pb, L"Count", &dw) == S_OK && dw == 3000000000u);
    CHECK(WriteStr(pb, L"Name", L"titan") == S_OK && ReadStr(pb, L"Name", buf, 8) == S_OK && !wcscmp(buf, L"titan"));
    CHECK(WriteRECTL(pb, L"Pos", &rc) == S_OK && ReadRECTL(pb, L"Pos", &rc2) == S_OK && !memcmp(&rc, &rc2, sizeof rc));
    CHECK(WriteGUID(pb, L"Id", &test_guid) == S_OK && ReadGUID(pb, L"Id", &g) == S_OK && IsEqualGUID(&g, &test_guid));
    CHECK(WriteBOOL(pb, L"On", TRUE) == S_OK && ReadBOOL(pb, L"On", &bo) == S_OK && bo == TRUE);
    CHECK(Delete(pb, L"Count") == S_OK);
    IPropertyBag_Release(mem);
}

static void test_exports(void)
{
    /* ordinal-only, like Windows; SHPropertyBag_ReadLONG also has its name */
    CHECK((void *)GetProcAddress(shlwapi, "SHPropertyBag_ReadLONG") == (void *)ReadLONG);
    CHECK(GetProcAddress(shlwapi, "SHPropertyBag_ReadDWORD") == NULL && GetProcAddress(shlwapi, "SHPropertyBag_WriteRECTL") == NULL);
#ifdef __i386__
    for (unsigned i = 0; i < sizeof exports / sizeof *exports; i++) {
        unsigned args[4] = { 0 }, eax = 0;   /* a NULL bag: E_INVALIDARG (ReadBOOLOld: the default, 0) at once */
        int drift = abi32_esp_drift(*exports[i].fn, args, exports[i].nargs, 0, &eax);
        if (drift) printf("#%d drift %d bytes\n", exports[i].ord, drift);
        CHECK(drift == 0);
        CHECK(eax == (exports[i].ord == 498 ? 0u : (unsigned)E_INVALIDARG));
    }
#endif
}

int main(void)
{
    shlwapi = LoadLibraryA("shlwapi.dll");
    CHECK(shlwapi != NULL);
    if (!shlwapi) return 1;
    noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noaccess != NULL);
    int missing = 0;
    for (unsigned i = 0; i < sizeof exports / sizeof *exports; i++)
        if (!(*exports[i].fn = (void *)ord(exports[i].ord))) { printf("FAIL: shlwapi #%d missing\n", exports[i].ord); missing++; }
    if (missing || !noaccess) { printf("WAVE_1055 FAILED (exports)\n"); return 1; }
    test_scalars();
    test_type_bool_delete();
    test_strings_guid_stream();
    test_points_rects();
    test_memory_bag();
    test_exports();
    if (fails) { printf("WAVE_1055 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1055 OK\n");
    return 0;
}
