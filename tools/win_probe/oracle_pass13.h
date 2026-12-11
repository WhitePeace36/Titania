/* ================================================================== Pass 13
 * PE resources / MUI / version info, OLE automation, SCM / WEVTAPI / NetApi32,
 * UCRT internals, native debugger loop.  Entry point: probe_pass13_all(). */

static void p13_skip(const char *id)
{
    printf("%s\tSKIP\t-\t-\tno export\n", id);
    fflush(stdout);
}

/* quiet != 0: the API does not use LastError, so loader/CRT noise is not recorded. */
#define P13__(fn, id, quiet, expr, post) do { \
    if (!(fn)) { p13_skip(id); } \
    else { \
        PROBE_BEGIN(id); \
        _ret = (uint32_t)(expr); \
        { DWORD p13_e = GetLastError(); post; SetLastError((quiet) ? GLE_SENTINEL : p13_e); } \
        PROBE_END(); \
    } \
} while (0)
#define P13_P(fn, id, expr)       P13__(fn, id, 0, expr, (void)0)
#define P13_Q(fn, id, expr)       P13__(fn, id, 1, expr, (void)0)
#define P13_PX(fn, id, expr, ...) P13__(fn, id, 0, expr, snprintf(_extra, sizeof(_extra), __VA_ARGS__))
#define P13_QX(fn, id, expr, ...) P13__(fn, id, 1, expr, snprintf(_extra, sizeof(_extra), __VA_ARGS__))
#define P13_N(a) (sizeof(a) / sizeof((a)[0]))

/* UTF-16 -> printable ASCII (max 59 chars, others '?'); 4 rotating buffers. */
static const char *p13_n(const WCHAR *s)
{
    static char buf[4][60];
    static int k;
    char *b = buf[k = (k + 1) & 3];
    size_t i = 0;
    if (!s) return "(null)";
    for (; s[i] && i < sizeof(buf[0]) - 1; i++) b[i] = (s[i] >= 32 && s[i] < 127) ? (char)s[i] : '?';
    b[i] = 0;
    return b;
}

/* ------------------------------------------------------------------ p13.res */
static int p13_enum_hit, p13_enum_n;
static WORD p13_enum_lang;
static BOOL CALLBACK p13_type_cb(HMODULE m, LPWSTR t, LONG_PTR p)
{
    (void)m; (void)p;
    p13_enum_n++;
    if (t == MAKEINTRESOURCEW(16)) p13_enum_hit = 1;
    return TRUE;
}
static BOOL CALLBACK p13_name_cb(HMODULE m, LPCWSTR t, LPWSTR n, LONG_PTR p)
{
    (void)m; (void)t;
    p13_enum_n++;
    if (n == MAKEINTRESOURCEW(1)) p13_enum_hit = 1;
    return p == 0;
}
static BOOL CALLBACK p13_lang_cb(HMODULE m, LPCWSTR t, LPCWSTR n, WORD l, LONG_PTR p)
{
    (void)m; (void)t; (void)n; (void)p;
    p13_enum_n++;
    p13_enum_lang = l;
    return TRUE;
}

static void p13_res_find(void)
{
    static const struct { const char *id; UINT_PTR type, name; int lang; } t[] = {
        { "version_1", 16, 1, -1 }, { "bad_name", 16, 34463, -1 }, { "bad_type", 999, 1, -1 },
        { "ex_neutral", 16, 1, 0x0000 }, { "ex_enus", 16, 1, 0x0409 }, { "ex_dede", 16, 1, 0x0407 },
        { "ex_user_default", 16, 1, 0x0400 },
        { "ex_invariant", 16, 1, 0x007F }, { "ex_en_neutral", 16, 1, 0x0009 },
    };
    HMODULE k = GetModuleHandleW(L"kernel32.dll"), df;
    HRSRC r;
    HGLOBAL g;
    const BYTE *d;
    char id[64];
    size_t i;
    for (i = 0; i < P13_N(t); i++) {
        snprintf(id, sizeof(id), "p13.res.find.%s", t[i].id);
        P13_P(1, id, (t[i].lang < 0 ? FindResourceW(k, (LPCWSTR)t[i].name, (LPCWSTR)t[i].type)
              : FindResourceExW(k, (LPCWSTR)t[i].type, (LPCWSTR)t[i].name, (WORD)t[i].lang)) != NULL);
    }
    P13_P(1, "p13.res.find.hash_strings", FindResourceW(k, L"#1", L"#16") != NULL);
    P13_P(1, "p13.res.find.bad_string_type", FindResourceW(k, L"#1", L"TITANIA_P13") != NULL);
    P13_P(1, "p13.res.find.bad_string_name", FindResourceW(k, L"TITANIA_P13", L"#16") != NULL);

    r = FindResourceW(k, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(16));
    P13_P(r, "p13.res.size_ge_92", SizeofResource(k, r) >= 92);
    P13_P(r, "p13.res.load", LoadResource(k, r) != NULL);
    g = r ? LoadResource(k, r) : NULL;
    d = g ? (const BYTE *)LockResource(g) : NULL;
    P13_PX(d, "p13.res.lock_vs_header", ((const WORD *)d)[1], "key_ok=%d type=%u",
           !memcmp(d + 6, L"VS_VERSION_INFO", 32), ((const WORD *)d)[2]);
    P13_PX(d, "p13.res.lock_ffi_signature", *(const DWORD *)(d + 40), "struc=0x%lx", (unsigned long)*(const DWORD *)(d + 44));
    P13_P(g, "p13.res.lock_equals_load", (const void *)d == (const void *)g);
    P13_P(1, "p13.res.size_null", SizeofResource(k, NULL));
    P13_P(1, "p13.res.load_null", LoadResource(k, NULL) != NULL);
    P13_P(1, "p13.res.lock_null", LockResource(NULL) != NULL);

    p13_enum_hit = 0;
    P13_PX(1, "p13.res.enum_types", EnumResourceTypesW(k, p13_type_cb, 0), "version=%d", p13_enum_hit);
    p13_enum_hit = p13_enum_n = 0;
    P13_PX(1, "p13.res.enum_names", EnumResourceNamesW(k, MAKEINTRESOURCEW(16), p13_name_cb, 0), "n=%d one=%d", p13_enum_n, p13_enum_hit);
    P13_P(1, "p13.res.enum_names_stop", EnumResourceNamesW(k, MAKEINTRESOURCEW(16), p13_name_cb, 1));
    p13_enum_n = 0;
    P13_PX(1, "p13.res.enum_langs", EnumResourceLanguagesW(k, MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), p13_lang_cb, 0),
           "n=%d lang=0x%x", p13_enum_n, p13_enum_lang);

    df = LoadLibraryExW(L"kernel32.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
    P13_P(df, "p13.res.datafile_tag_bits", (UINT_PTR)df & 3);
    P13_P(df, "p13.res.datafile_find", FindResourceW(df, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(16)) != NULL);
    P13_P(df, "p13.res.datafile_getproc", GetProcAddress(df, "Sleep") != NULL);
    if (df) FreeLibrary(df);
    df = LoadLibraryExW(L"version.dll", NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    P13_P(df, "p13.res.imageres_tag_bits", (UINT_PTR)df & 3);
    if (df) FreeLibrary(df);
    P13_P(1, "p13.res.datafile_missing", LoadLibraryExW(L"titania_no_such_p13.dll", NULL, LOAD_LIBRARY_AS_DATAFILE) != NULL);
}

static void p13_res_strings(void)
{
    typedef BOOL (WINAPI *fn_upl)(DWORD, ULONG *, WCHAR *, ULONG *);
    HMODULE u = GetModuleHandleW(L"user32.dll");
    fn_upl pUser = (fn_upl)gpa("kernel32.dll", "GetUserPreferredUILanguages");
    const WCHAR *ro = NULL;
    WCHAR b[64];
    ULONG n = 0, c = 64;
    P13_PX(1, "p13.res.loadstr.ok", LoadStringW(u, 800, b, 64), "%s", _ret ? p13_n(b) : "");
    P13_PX(1, "p13.res.loadstr.trunc", LoadStringW(u, 801, b, 3), "%s", _ret ? p13_n(b) : "");
    P13_PX(1, "p13.res.loadstr.cch1", LoadStringW(u, 801, b, 1), "nul=%d", b[0] == 0);
    P13_PX(1, "p13.res.loadstr.cch0_ptr", LoadStringW(u, 800, (LPWSTR)&ro, 0), "ptr=%d", ro != NULL);
    ro = NULL;
    P13_PX(1, "p13.res.loadstr.cch0_missing", LoadStringW(u, 65000, (LPWSTR)&ro, 0), "ptr=%d", ro != NULL);
    b[0] = L'#';
    P13_PX(1, "p13.res.loadstr.missing", LoadStringW(u, 65000, b, 64), "nul=%d", b[0] == 0);
    {
        char a[32] = "";
        P13_PX(1, "p13.res.loadstr.ansi_ok", LoadStringA(u, 800, a, 32), "%s", a);
    }
    P13_P(1, "p13.res.mui.user_default", GetUserDefaultUILanguage());
    P13_P(1, "p13.res.mui.thread", GetThreadUILanguage());
    b[0] = 0;
    P13_PX(pUser, "p13.res.mui.user_pref_name", pUser(8, &n, b, &c), "n_ge1=%d first=%s", n >= 1, p13_n(b));
    c = 64;
    P13_PX(pUser, "p13.res.mui.user_pref_id", pUser(4, &n, b, &c), "first=%s", p13_n(b));
    c = 1;
    P13_P(pUser, "p13.res.mui.user_pref_small", pUser(8, &n, b, &c));
    c = 64;
    P13_P(pUser, "p13.res.mui.user_pref_bad_flags", pUser(0xFFFFFFFF, &n, b, &c));
    {
        static const struct { const char *id; DWORD msg, lang; } t[] = {
            { "enus", 5, 0x0409 }, { "neutral", 5, 0 }, { "zulu", 5, 0x0435 }, { "bad_msg", 0x1FFFFFFF, 0 },
        };
        size_t i;
        for (i = 0; i < P13_N(t); i++) {
            char id[48];
            WCHAR w[128] = L"";
            snprintf(id, sizeof(id), "p13.res.mui.fmtmsg_%s", t[i].id);
            P13_PX(1, id, FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, t[i].msg, t[i].lang, w, 128, NULL),
                   "%s", p13_n(w));
        }
    }
}

static void p13_res_version(void)
{
    typedef DWORD (WINAPI *fn_size)(LPCWSTR, DWORD *);
    typedef BOOL (WINAPI *fn_info)(LPCWSTR, DWORD, DWORD, void *);
    typedef DWORD (WINAPI *fn_sizeex)(DWORD, LPCWSTR, DWORD *);
    typedef BOOL (WINAPI *fn_infoex)(DWORD, LPCWSTR, DWORD, DWORD, void *);
    typedef BOOL (WINAPI *fn_query)(const void *, LPCWSTR, void **, UINT *);
    typedef BOOL (WINAPI *fn_querya)(const void *, LPCSTR, void **, UINT *);
    typedef DWORD (WINAPI *fn_lang)(DWORD, LPWSTR, DWORD);
    static const struct { const char *id; const WCHAR *path; int kind; } q[] = { /* kind: 1 fixed, 2 DWORD, 3 string */
        { "root", L"\\", 1 }, { "empty", L"", 1 }, { "translation", L"\\VarFileInfo\\Translation", 2 },
        { "translation_lower", L"\\varfileinfo\\translation", 2 }, { "no_leading_slash", L"VarFileInfo\\Translation", 2 },
        { "node_only", L"\\StringFileInfo\\040904B0", 0 },
        { "original_filename", L"\\StringFileInfo\\040904B0\\OriginalFilename", 3 },
        { "company", L"\\StringFileInfo\\040904B0\\CompanyName", 3 },
        { "missing_key", L"\\StringFileInfo\\040904B0\\TitaniaP13", 0 },
        { "missing_node", L"\\TitaniaP13", 0 },
    };
    fn_size pSize = (fn_size)gpa("version.dll", "GetFileVersionInfoSizeW");
    fn_info pInfo = (fn_info)gpa("version.dll", "GetFileVersionInfoW");
    fn_sizeex pSizeEx = (fn_sizeex)gpa("version.dll", "GetFileVersionInfoSizeExW");
    fn_infoex pInfoEx = (fn_infoex)gpa("version.dll", "GetFileVersionInfoExW");
    fn_query pQuery = (fn_query)gpa("version.dll", "VerQueryValueW");
    fn_querya pQueryA = (fn_querya)gpa("version.dll", "VerQueryValueA");
    fn_lang pLang = (fn_lang)gpa("version.dll", "VerLanguageNameW");
    DWORD hnd = 0x1234, cb;
    BYTE *buf, small[64];
    char id[64];
    size_t i;
    P13_PX(pSize, "p13.res.ver.size_kernel32", pSize(L"kernel32.dll", &hnd) > 0, "handle=%lu", (unsigned long)hnd);
    P13_P(pSize, "p13.res.ver.size_missing", pSize(L"titania_no_such_p13.dll", &hnd));
    P13_P(pSize, "p13.res.ver.size_missing_dir", pSize(L"C:\\titania_no_dir_p13\\x.dll", &hnd));
    P13_P(pSize, "p13.res.ver.size_null", pSize(NULL, &hnd));
    P13_P(pSize, "p13.res.ver.size_text_file", pSize(g_tmp_file, &hnd));
    P13_P(pSize, "p13.res.ver.size_dir", pSize(g_tmp_dir, &hnd));
    P13_P(pSizeEx, "p13.res.ver.sizeex_neutral", pSizeEx(2, L"kernel32.dll", &hnd) > 0);
    P13_P(pSizeEx, "p13.res.ver.sizeex_missing", pSizeEx(2, L"titania_no_such_p13.dll", &hnd));
    P13_P(pInfo, "p13.res.ver.info_missing", pInfo(L"titania_no_such_p13.dll", 0, sizeof(small), small));
    P13_P(pInfo, "p13.res.ver.info_null_buf", pInfo(L"kernel32.dll", 0, 64, NULL));
    P13_P(pInfo, "p13.res.ver.info_len64", pInfo(L"kernel32.dll", 0, sizeof(small), small));
    cb = pSizeEx ? pSizeEx(2, L"kernel32.dll", &hnd) : 0;
    buf = cb ? (BYTE *)calloc(1, cb) : NULL;
    if (buf && pInfoEx && pInfoEx(2, L"kernel32.dll", 0, cb, buf)) {
        void *p = NULL;
        UINT len = 0;
        for (i = 0; i < P13_N(q); i++) {
            char x[72] = "";
            p = NULL; len = 0;
            if (pQuery && pQuery(buf, q[i].path, &p, &len) && p) {
                const DWORD *d = (const DWORD *)p;
                if (q[i].kind == 1) snprintf(x, sizeof(x), "len=%u sig=0x%lx ms=0x%lx build=%lu type=%lu", len,
                                             (unsigned long)d[0], (unsigned long)d[2], (unsigned long)(d[3] >> 16), (unsigned long)d[9]);
                else if (q[i].kind == 2) snprintf(x, sizeof(x), "len=%u lang=0x%08lx", len, (unsigned long)d[0]);
                else if (q[i].kind == 3) snprintf(x, sizeof(x), "len=%u %s", len, p13_n((const WCHAR *)p));
            }
            snprintf(id, sizeof(id), "p13.res.ver.query_%s", q[i].id);
            P13_PX(pQuery, id, pQuery(buf, q[i].path, &p, &len), "%s", x);
        }
        P13_PX(pQueryA, "p13.res.ver.querya_root", pQueryA(buf, "\\", &p, &len), "len=%u", len);
        P13_P(pQuery, "p13.res.ver.query_file_version_prefix",
              pQuery(buf, L"\\StringFileInfo\\040904B0\\FileVersion", &p, &len) && !wcsncmp((const WCHAR *)p, L"10.0.26100.", 11));
    }
    free(buf);
    {
        WCHAR w[64] = L"";
        P13_PX(pLang, "p13.res.ver.lang_enus", pLang(0x0409, w, 64) > 0, "%s", p13_n(w));
    }
}

static void p13_icon(const char *id, const BYTE *bits, DWORD cb, BOOL icon, DWORD ver, int cx, int cy, UINT fl)
{
    char x[80] = "";
    HICON h = NULL;
    P13_PX(1, id, (h = CreateIconFromResourceEx((PBYTE)bits, cb, icon, ver, cx, cy, fl)) != NULL, "%s", x);
    if (h) {
        ICONINFO ii;
        BITMAP bm;
        char id2[64];
        memset(&ii, 0, sizeof(ii));
        memset(&bm, 0, sizeof(bm));
        snprintf(id2, sizeof(id2), "%s.info", id);
        P13_PX(1, id2, GetIconInfo(h, &ii) && GetObjectW(ii.hbmMask, sizeof(bm), &bm), "icon=%d hot=%lu,%lu color=%d mask=%ldx%ld",
               ii.fIcon, (unsigned long)ii.xHotspot, (unsigned long)ii.yHotspot, ii.hbmColor != NULL, (long)bm.bmWidth, (long)bm.bmHeight);
        if (ii.hbmColor) DeleteObject(ii.hbmColor);
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
        snprintf(id2, sizeof(id2), "%s.destroy", id);
        P13_P(1, id2, icon ? DestroyIcon(h) : DestroyCursor(h));
    }
}

static void p13_res_icon(void)
{
    static const WORD grp[] = { 0, 1, 2, 0x1010, 0, 1, 32, 1128, 0, 1, 0x2020, 0, 1, 32, 4264, 0, 2 };
    DWORD cur[13];                       /* hotspot + DIB */
    BITMAPINFOHEADER *bi = (BITMAPINFOHEADER *)&cur[1];
    const BYTE *ico = (const BYTE *)&cur[1];
    WORD bad[P13_N(grp)];
    memset(cur, 0, sizeof(cur));
    cur[0] = MAKELONG(0, 0);
    bi->biSize = sizeof(*bi);
    bi->biWidth = 1;
    bi->biHeight = 2;
    bi->biPlanes = 1;
    bi->biBitCount = 32;
    cur[11] = 0xFFFF0000u;
    p13_icon("p13.res.icon.1x1", ico, 48, TRUE, 0x00030000, 0, 0, 0);
    p13_icon("p13.res.icon.cursor", (const BYTE *)cur, 52, FALSE, 0x00030000, 0, 0, 0);
    p13_icon("p13.res.icon.truncated", ico, 10, TRUE, 0x00030000, 0, 0, 0);
    bi->biSize = 7;
    p13_icon("p13.res.icon.bad_header", ico, 48, TRUE, 0x00030000, 0, 0, 0);
    P13_P(1, "p13.res.icon.lookup32", LookupIconIdFromDirectoryEx((PBYTE)grp, TRUE, 32, 32, 0));
    P13_P(1, "p13.res.icon.lookup16", LookupIconIdFromDirectoryEx((PBYTE)grp, TRUE, 16, 16, 0));
    memcpy(bad, grp, sizeof(grp));
    bad[1] = 5;
    P13_P(1, "p13.res.icon.lookup_bad_type", LookupIconIdFromDirectoryEx((PBYTE)bad, TRUE, 16, 16, 0));
    P13_P(1, "p13.res.icon.destroy_null", DestroyIcon(NULL));
}

/* ------------------------------------------------------------------ p13.ole */
typedef struct {
    WORD vt, r1, r2, r3;
    union {
        LONGLONG ll; LONG l; ULONG ul; short i2; BYTE b; double d; float f; WCHAR *s; void *p;
        struct { void *a, *b; } rec;
    } u;
} P13_VAR;
typedef struct { ULONG c; LONG l; } P13_BND;
typedef struct { WORD dims, feat; ULONG cb, locks; void *data; P13_BND b[1]; } P13_SA;

typedef void    (WINAPI *p13_fn_VarInit)(P13_VAR *);
typedef HRESULT (WINAPI *p13_fn_Var1)(P13_VAR *);
typedef HRESULT (WINAPI *p13_fn_Var2)(P13_VAR *, const P13_VAR *);
typedef HRESULT (WINAPI *p13_fn_Vct)(P13_VAR *, const P13_VAR *, LCID, USHORT, USHORT);
typedef WCHAR  *(WINAPI *p13_fn_SysAlloc)(const WCHAR *);
typedef void    (WINAPI *p13_fn_SysFree)(WCHAR *);
typedef UINT    (WINAPI *p13_fn_SysLen)(WCHAR *);

static p13_fn_VarInit  p13_VariantInit;
static p13_fn_Var1     p13_VariantClear;
static p13_fn_Vct      p13_VariantChangeTypeEx;
static p13_fn_SysAlloc p13_SysAllocString;
static p13_fn_SysFree  p13_SysFreeString;

static const char *p13_vs(const P13_VAR *v)
{
    static char b[100];
    switch (v->vt) {
    case 2:  snprintf(b, sizeof(b), "I2=%d", v->u.i2); break;
    case 3:  snprintf(b, sizeof(b), "I4=%ld", (long)v->u.l); break;
    case 4:  snprintf(b, sizeof(b), "R4=%.7g", (double)v->u.f); break;
    case 5:  snprintf(b, sizeof(b), "R8=%.15g", v->u.d); break;
    case 6:  snprintf(b, sizeof(b), "CY=%lld", (long long)v->u.ll); break;
    case 7:  snprintf(b, sizeof(b), "DATE=%.10g", v->u.d); break;
    case 8:  snprintf(b, sizeof(b), "BSTR=[%s]", p13_n(v->u.s)); break;
    case 10: snprintf(b, sizeof(b), "ERROR=0x%lx", (unsigned long)v->u.ul); break;
    case 11: snprintf(b, sizeof(b), "BOOL=%d", v->u.i2); break;
    case 14: snprintf(b, sizeof(b), "DEC=s%u,n%u,%lu:%llu", v->r1 & 0xFF, v->r1 >> 8,
                      (unsigned long)(v->r2 | ((DWORD)v->r3 << 16)), (unsigned long long)v->u.ll); break;
    case 16: snprintf(b, sizeof(b), "I1=%d", (signed char)v->u.b); break;
    case 17: snprintf(b, sizeof(b), "UI1=%u", v->u.b); break;
    case 18: snprintf(b, sizeof(b), "UI2=%u", (WORD)v->u.i2); break;
    case 19: snprintf(b, sizeof(b), "UI4=%lu", (unsigned long)v->u.ul); break;
    case 20: snprintf(b, sizeof(b), "I8=%lld", (long long)v->u.ll); break;
    case 21: snprintf(b, sizeof(b), "UI8=%llu", (unsigned long long)v->u.ll); break;
    default: snprintf(b, sizeof(b), "vt=%u", v->vt); break;
    }
    return b;
}

static void p13_coerce(const char *id, const P13_VAR *src, WORD to, USHORT fl)
{
    P13_VAR d;
    p13_VariantInit(&d);
    P13_QX(1, id, p13_VariantChangeTypeEx(&d, src, 0x0409, fl, to), "%s", p13_vs(&d));
    p13_VariantClear(&d);
}
static void p13_coerce_str(const char *id, const WCHAR *s, WORD to, USHORT fl)
{
    P13_VAR v;
    p13_VariantInit(&v);
    v.vt = 8;
    v.u.s = p13_SysAllocString(s);
    p13_coerce(id, &v, to, fl);
    p13_VariantClear(&v);
}
static const char *p13_vtn(WORD vt)
{
    static const char *n[] = { "EMPTY", "NULL", "I2", "I4", "R4", "R8", "CY", "DATE", "BSTR", "DISPATCH", "ERROR", "BOOL",
                               "VARIANT", "UNKNOWN", "DECIMAL", "15", "I1", "UI1", "UI2", "UI4", "I8", "UI8" };
    return n[vt];
}

static void p13_ole_coerce(void)
{
    /* mask selects targets from st[]: I2 I4 R8 CY BOOL DECIMAL UI4 I8 */
    static const struct { const char *id; const WCHAR *s; BYTE mask; } str[] = {
        { "42", L"42", 0xFF }, { "3_5", L"3.5", 0xFF }, { "2_5", L"2.5", 0x82 }, { "notanumber", L"notanumber", 0x36 },
        { "99999", L"99999", 0x03 }, { "empty", L"", 0x16 }, { "true", L"true", 0x5D }, { "minus1", L"-1", 0x62 },
    };
    static const WORD st[] = { 2, 3, 5, 6, 11, 14, 19, 20 };
    static const struct { const char *id; const WCHAR *s; WORD to; } one[] = {
        { "false", L"false", 11 }, { "True", L"True", 11 }, { "hash_true", L"#TRUE#", 11 },
        { "spaces", L" 42 ", 3 }, { "exp", L"1e3", 3 }, { "thousands", L"1,234", 3 }, { "c_hex", L"0x10", 3 },
        { "vb_hex", L"&H10", 3 }, { "vb_oct", L"&O17", 3 }, { "parens", L"(5)", 3 }, { "currency", L"$5.25", 6 },
        { "m2_5", L"-2.5", 3 }, { "huge", L"1e400", 5 }, { "iso_date", L"2024-06-15", 7 },
    };
    static const struct { const char *id; WORD vt; LONGLONG ll; double d; } num[] = {
        { "i4_0", 3, 0, 0 }, { "i4_5", 3, 5, 0 }, { "i4_300", 3, 300, 0 },
        { "r8_2_5", 5, 0, 2.5 }, { "r8_m3_5", 5, 0, -3.5 }, { "bool_true", 11, 0xFFFF, 0 },
        { "empty", 0, 0, 0 }, { "null", 1, 0, 0 }, { "error", 10, 0x80020004LL, 0 }, { "date", 7, 0, 45458.5 },
        { "disp_null", 9, 0, 0 },
    };
    static const WORD nt[] = { 17, 3, 5, 11, 8 };
    char id[80];
    size_t i, j;
    for (i = 0; i < P13_N(str); i++)
        for (j = 0; j < P13_N(st); j++) {
            if (!(str[i].mask >> j & 1)) continue;
            snprintf(id, sizeof(id), "p13.ole.vct.bstr_%s.%s", str[i].id, p13_vtn(st[j]));
            p13_coerce_str(id, str[i].s, st[j], 0);
        }
    for (i = 0; i < P13_N(one); i++) {
        snprintf(id, sizeof(id), "p13.ole.vct.str1_%s.%s", one[i].id, p13_vtn(one[i].to));
        p13_coerce_str(id, one[i].s, one[i].to, 0);
    }
    for (i = 0; i < P13_N(num); i++)
        for (j = 0; j < P13_N(nt); j++) {
            if (nt[j] == num[i].vt) continue;
            P13_VAR v;
            memset(&v, 0, sizeof(v));
            v.vt = num[i].vt;
            if (v.vt == 5 || v.vt == 7) v.u.d = num[i].d; else v.u.ll = num[i].ll;
            snprintf(id, sizeof(id), "p13.ole.vct.%s.%s", num[i].id, p13_vtn(nt[j]));
            p13_coerce(id, &v, nt[j], 0);
        }
    {
        P13_VAR v;
        memset(&v, 0, sizeof(v));
        v.vt = 11; v.u.i2 = -1;
        p13_coerce("p13.ole.vct.flag_alphabool", &v, 8, 2);
        p13_coerce("p13.ole.vct.flag_localbool", &v, 8, 16);
        v.u.i2 = 1;
        p13_coerce("p13.ole.vct.bool_1_bstr", &v, 8, 0);
        v.vt = 5; v.u.d = 0.1;
        p13_coerce("p13.ole.vct.r8_0_1_bstr", &v, 8, 0);
        v.u.d = 1e-7;
        p13_coerce("p13.ole.vct.r8_1em7_bstr", &v, 8, 0);
        p13_coerce("p13.ole.vct.bad_target", &v, 99, 0);
        v.vt = 99;
        p13_coerce("p13.ole.vct.bad_source", &v, 3, 0);
    }
}

static void p13_ole_variant(void)
{
    p13_fn_Var2 pCopy = (p13_fn_Var2)gpa("oleaut32.dll", "VariantCopy");
    p13_fn_Var2 pCopyInd = (p13_fn_Var2)gpa("oleaut32.dll", "VariantCopyInd");
    p13_fn_SysLen pLen = (p13_fn_SysLen)gpa("oleaut32.dll", "SysStringLen");
    P13_VAR a, b;
    LONG l = 77;
    memset(&a, 0xCC, sizeof(a));
    P13_QX(1, "p13.ole.var.init", (p13_VariantInit(&a), a.vt), "payload_kept=%d", a.u.b == 0xCC);
    p13_VariantInit(&b);
    a.vt = 8;
    a.u.s = p13_SysAllocString(L"hi");
    P13_QX(pCopy, "p13.ole.var.copy_bstr", pCopy(&b, &a), "%s deep=%d len=%u", p13_vs(&b), a.u.s != b.u.s, pLen ? pLen(b.u.s) : 0);
    P13_QX(1, "p13.ole.var.clear_bstr", p13_VariantClear(&b), "vt=%u", b.vt);
    P13_QX(1, "p13.ole.var.change_inplace", p13_VariantChangeTypeEx(&a, &a, 0x0409, 0, 3), "vt=%u", a.vt);
    p13_VariantClear(&a);
    a.vt = 0x4003; a.u.p = &l;           /* VT_BYREF | VT_I4 */
    P13_QX(pCopyInd, "p13.ole.var.copyind_byref", pCopyInd(&b, &a), "%s", p13_vs(&b));
    P13_QX(1, "p13.ole.var.vct_byref", p13_VariantChangeTypeEx(&b, &a, 0x0409, 0, 5), "%s", p13_vs(&b));
    P13_QX(1, "p13.ole.var.clear_byref", p13_VariantClear(&a), "l=%ld", (long)l);
    a.vt = 99;
    P13_QX(1, "p13.ole.var.clear_bad_vt", p13_VariantClear(&a), "vt=%u", a.vt);
    P13_Q(pCopy, "p13.ole.var.copy_bad_vt", pCopy(&b, &a));
    a.vt = 0x2003; a.u.p = NULL;         /* VT_ARRAY | VT_I4, no array */
    P13_Q(1, "p13.ole.var.clear_null_array", p13_VariantClear(&a));
    p13_VariantClear(&b);
}

static void p13_ole_safearray(void)
{
    typedef P13_SA *(WINAPI *fn_create)(USHORT, UINT, P13_BND *);
    typedef P13_SA *(WINAPI *fn_vector)(USHORT, LONG, ULONG);
    typedef UINT    (WINAPI *fn_uint)(P13_SA *);
    typedef HRESULT (WINAPI *fn_hr)(P13_SA *);
    typedef HRESULT (WINAPI *fn_vt)(P13_SA *, USHORT *);
    typedef HRESULT (WINAPI *fn_bound)(P13_SA *, UINT, LONG *);
    typedef HRESULT (WINAPI *fn_access)(P13_SA *, void **);
    typedef HRESULT (WINAPI *fn_elem)(P13_SA *, LONG *, void *);
    typedef HRESULT (WINAPI *fn_copy)(P13_SA *, P13_SA **);
    typedef HRESULT (WINAPI *fn_redim)(P13_SA *, P13_BND *);
    typedef HRESULT (WINAPI *fn_iid)(P13_SA *, GUID *);
#define P13_GET(t, n) t p##n = (t)gpa("oleaut32.dll", "SafeArray" #n)
    P13_GET(fn_create, Create);
    P13_GET(fn_vector, CreateVector);
    P13_GET(fn_uint, GetDim);
    P13_GET(fn_uint, GetElemsize);
    P13_GET(fn_vt, GetVartype);
    P13_GET(fn_bound, GetLBound);
    P13_GET(fn_bound, GetUBound);
    P13_GET(fn_access, AccessData);
    P13_GET(fn_hr, UnaccessData);
    P13_GET(fn_elem, PutElement);
    P13_GET(fn_elem, GetElement);
    P13_GET(fn_copy, Copy);
    P13_GET(fn_redim, Redim);
    P13_GET(fn_hr, Destroy);
    P13_GET(fn_iid, GetIID);
#undef P13_GET
    static const WORD vts[] = { 3, 8, 12, 13, 14 };
    P13_BND b1 = { 4, 10 }, b2[2] = { { 2, 0 }, { 3, 1 } };
    P13_SA *a, *c;
    void *p;
    USHORT vt;
    LONG ix, ix2[2], val, lb, ub;
    char id[64];
    size_t i;
    if (!pCreate || !pCreateVector || !pDestroy || !pPutElement || !pGetElement || !pAccessData || !pUnaccessData ||
        !pGetDim || !pGetElemsize || !pGetVartype || !pGetLBound || !pGetUBound || !pCopy || !pRedim) {
        p13_skip("p13.ole.sa");
        return;
    }
    for (i = 0; i < P13_N(vts); i++) {
        a = pCreateVector(vts[i], 0, 2);
        snprintf(id, sizeof(id), "p13.ole.sa.vector_%s", p13_vtn(vts[i]));
        P13_QX(1, id, a != NULL, "feat=0x%x cb=%u", a ? a->feat : 0, a ? pGetElemsize(a) : 0);
        if (a) pDestroy(a);
    }
    P13_Q(1, "p13.ole.sa.vector_bad_vt", pCreateVector(99, 0, 2) != NULL);
    a = pCreateVector(3, 0, 0);
    P13_QX(1, "p13.ole.sa.vector_len0", a != NULL, "ub_hr=0x%lx", (unsigned long)(a ? pGetUBound(a, 1, &ub) : 0));
    if (a) pDestroy(a);

    a = pCreate(3, 1, &b1);
    if (a) {
        vt = 0; lb = ub = 0; p = NULL; val = 42;
        P13_QX(1, "p13.ole.sa.create_i4", pGetDim(a), "feat=0x%x cb=%u", a->feat, pGetElemsize(a));
        P13_QX(1, "p13.ole.sa.vartype", pGetVartype(a, &vt), "vt=%u", vt);
        P13_QX(1, "p13.ole.sa.lbound", pGetLBound(a, 1, &lb), "%ld", (long)lb);
        P13_QX(1, "p13.ole.sa.ubound", pGetUBound(a, 1, &ub), "%ld", (long)ub);
        P13_Q(1, "p13.ole.sa.ubound_dim2", pGetUBound(a, 2, &ub));
        ix = 11;
        P13_Q(1, "p13.ole.sa.put", pPutElement(a, &ix, &val));
        val = 0;
        P13_QX(1, "p13.ole.sa.get", pGetElement(a, &ix, &val), "%ld", (long)val);
        ix = 9;
        P13_Q(1, "p13.ole.sa.get_below", pGetElement(a, &ix, &val));
        ix = 14;
        P13_Q(1, "p13.ole.sa.put_above", pPutElement(a, &ix, &val));
        P13_Q(1, "p13.ole.sa.unaccess_unlocked", pUnaccessData(a));
        P13_QX(1, "p13.ole.sa.access", pAccessData(a, &p), "locks=%lu v1=%ld", (unsigned long)a->locks, (long)((LONG *)p)[1]);
        P13_Q(1, "p13.ole.sa.destroy_locked", pDestroy(a));
        b1.c = 6;
        P13_Q(1, "p13.ole.sa.redim_locked", pRedim(a, &b1));
        P13_QX(1, "p13.ole.sa.unaccess", pUnaccessData(a), "locks=%lu", (unsigned long)a->locks);
        c = NULL;
        P13_QX(1, "p13.ole.sa.copy", pCopy(a, &c), "deep=%d v1=%ld", c && c->data != a->data, c ? (long)((LONG *)c->data)[1] : -1L);
        if (c) pDestroy(c);
        P13_QX(1, "p13.ole.sa.redim_grow", pRedim(a, &b1), "n=%lu v1=%ld v5=%ld", (unsigned long)a->b[0].c,
               (long)((LONG *)a->data)[1], (long)((LONG *)a->data)[5]);
        P13_Q(1, "p13.ole.sa.redim_null", pRedim(a, NULL));
        if (pGetIID) {
            GUID g;
            P13_Q(1, "p13.ole.sa.getiid_i4", pGetIID(a, &g));
        }
        P13_Q(1, "p13.ole.sa.destroy", pDestroy(a));
    }
    a = pCreateVector(3, 0, 2);
    if (a) {
        b1.c = 4; b1.l = 0;
        P13_QX(1, "p13.ole.sa.redim_vector", pRedim(a, &b1), "n=%lu", (unsigned long)a->b[0].c);
        pDestroy(a);
    }
    a = pCreate(3, 2, b2);
    if (a) {
        p = NULL;
        ix2[0] = 1; ix2[1] = 1; val = 7;  /* dim1 index 1 of 2, dim2 index 1 (lbound) */
        P13_Q(1, "p13.ole.sa.2d_put", pPutElement(a, ix2, &val));
        P13_QX(1, "p13.ole.sa.2d_layout", pGetDim(a), "slot1=%ld b0=%lu,%ld", (long)((LONG *)a->data)[1], (unsigned long)a->b[0].c, (long)a->b[0].l);
        ix2[1] = 0;
        P13_Q(1, "p13.ole.sa.2d_bad_index", pGetElement(a, ix2, &val));
        pDestroy(a);
    }
    a = pCreateVector(8, 0, 1);
    if (a) {
        WCHAR *s = p13_SysAllocString(L"elem"), *o = NULL;
        ix = 0;
        P13_QX(1, "p13.ole.sa.bstr_put", pPutElement(a, &ix, s), "copied=%d", *(WCHAR **)a->data != s);
        P13_QX(1, "p13.ole.sa.bstr_get", pGetElement(a, &ix, &o), "%s copied=%d", p13_n(o), *(WCHAR **)a->data != o);
        p13_SysFreeString(o);
        p13_SysFreeString(s);
        pDestroy(a);
    }
    P13_Q(1, "p13.ole.sa.null_dim", pGetDim(NULL));
    P13_Q(1, "p13.ole.sa.null_access", pAccessData(NULL, &p));
}

static void p13_ole_date(void)
{
    typedef int (WINAPI *fn_st2v)(SYSTEMTIME *, double *);
    typedef int (WINAPI *fn_v2st)(double, SYSTEMTIME *);
    typedef HRESULT (WINAPI *fn_dfs)(const WCHAR *, LCID, ULONG, double *);
    typedef HRESULT (WINAPI *fn_tlb)(const WCHAR *, int, void **);
    typedef HRESULT (WINAPI *fn_regtlb)(const GUID *, WORD, WORD, LCID, void **);
    static const struct { const char *id; WORD y, m, d, h, mi, s, ms; } st[] = {
        { "2024_06_15", 2024, 6, 15, 12, 0, 0, 0 }, { "month13", 2024, 13, 1, 0, 0, 0, 0 },
        { "feb30", 2024, 2, 30, 0, 0, 0, 0 }, { "before_epoch", 1899, 12, 29, 6, 0, 0, 0 },
        { "year29", 29, 1, 1, 0, 0, 0, 0 }, { "max", 9999, 12, 31, 23, 59, 59, 0 },
    };
    static const struct { const char *id; double d; } vt[] = {
        { "2024_06_15", 45458.5 }, { "neg_frac", -1.25 }, { "min", -657434.0 },
        { "above_max", 2958466.0 }, { "leap_1900", 60.0 },
    };
    static const struct { const char *id; const WCHAR *s; } ds[] = {
        { "iso", L"2024-06-15" }, { "dmy_swap", L"15/6/2024" },
        { "bad", L"notadate" }, { "empty", L"" }, { "time_only", L"12:30" },
        { "iso_t", L"2024-06-15T12:00:00" }, { "feb30", L"2/30/2024" },
    };
    fn_st2v pS2V = (fn_st2v)gpa("oleaut32.dll", "SystemTimeToVariantTime");
    fn_v2st pV2S = (fn_v2st)gpa("oleaut32.dll", "VariantTimeToSystemTime");
    fn_dfs pDfs = (fn_dfs)gpa("oleaut32.dll", "VarDateFromStr");
    fn_tlb pTlb = (fn_tlb)gpa("oleaut32.dll", "LoadTypeLibEx");
    fn_regtlb pRegTlb = (fn_regtlb)gpa("oleaut32.dll", "LoadRegTypeLib");
    static const GUID bogus = { 0x13131313, 0x1313, 0x1313, { 0x13, 0x13, 0x13, 0x13, 0x13, 0x13, 0x13, 0x13 } };
    char id[64];
    size_t i;
    double d;
    void *tl = NULL;
    SYSTEMTIME s;
    for (i = 0; i < P13_N(st); i++) {
        memset(&s, 0, sizeof(s));
        s.wYear = st[i].y; s.wMonth = st[i].m; s.wDay = st[i].d;
        s.wHour = st[i].h; s.wMinute = st[i].mi; s.wSecond = st[i].s; s.wMilliseconds = st[i].ms;
        d = -99;
        snprintf(id, sizeof(id), "p13.ole.date.st2v_%s", st[i].id);
        P13_QX(pS2V, id, pS2V(&s, &d), "%.10g", d);
    }
    for (i = 0; i < P13_N(vt); i++) {
        memset(&s, 0, sizeof(s));
        snprintf(id, sizeof(id), "p13.ole.date.v2st_%s", vt[i].id);
        P13_QX(pV2S, id, pV2S(vt[i].d, &s), "%u-%u-%u %u:%u:%u.%u dow=%u", s.wYear, s.wMonth, s.wDay, s.wHour, s.wMinute, s.wSecond,
               s.wMilliseconds, s.wDayOfWeek);
    }
    for (i = 0; i < P13_N(ds); i++) {
        d = -99;
        snprintf(id, sizeof(id), "p13.ole.date.str_%s", ds[i].id);
        P13_QX(pDfs, id, pDfs(ds[i].s, 0x0409, 0x80000000u, &d), "%.10g", d);
    }
    P13_Q(pTlb, "p13.ole.tlb.missing", pTlb(L"C:\\titania_no_such_p13.tlb", 2, &tl));
    P13_Q(pTlb, "p13.ole.tlb.text_file", pTlb(g_tmp_file, 2, &tl));
    P13_Q(pTlb, "p13.ole.tlb.null_path", pTlb(NULL, 2, &tl));
    P13_Q(pTlb, "p13.ole.tlb.null_out", pTlb(L"C:\\titania_no_such_p13.tlb", 2, NULL));
    P13_Q(pRegTlb, "p13.ole.tlb.reg_bogus", pRegTlb(&bogus, 1, 0, 0, &tl));
}

static void p13_ole_all(void)
{
    p13_VariantInit = (p13_fn_VarInit)gpa("oleaut32.dll", "VariantInit");
    p13_VariantClear = (p13_fn_Var1)gpa("oleaut32.dll", "VariantClear");
    p13_VariantChangeTypeEx = (p13_fn_Vct)gpa("oleaut32.dll", "VariantChangeTypeEx");
    p13_SysAllocString = (p13_fn_SysAlloc)gpa("oleaut32.dll", "SysAllocString");
    p13_SysFreeString = (p13_fn_SysFree)gpa("oleaut32.dll", "SysFreeString");
    if (!p13_VariantInit || !p13_VariantClear || !p13_VariantChangeTypeEx || !p13_SysAllocString || !p13_SysFreeString) {
        p13_skip("p13.ole");
        return;
    }
    p13_ole_coerce();
    p13_ole_variant();
    p13_ole_safearray();
    p13_ole_date();
}

/* ------------------------------------------------------------------ p13.scm */
static int p13_svc(SC_HANDLE h)         /* opened? (and close it, keeping LastError) */
{
    DWORD e = GetLastError();
    if (h) CloseServiceHandle(h);
    SetLastError(e);
    return h != NULL;
}

static void p13_scm_services(void)
{
    SC_HANDLE scm, svc = NULL, svq = NULL;
    DWORD need, cnt, resume, cb = 256 * 1024;
    union { BYTE b[8192]; LONGLONG align; } qu;
    BYTE *buf = (BYTE *)malloc(cb);
    P13_P(1, "p13.scm.open_bad_db", p13_svc(OpenSCManagerW(NULL, L"TitaniaNoDb", SC_MANAGER_CONNECT)));
    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    P13_P(1, "p13.scm.open", scm != NULL);
#define P13_ENUM(h, lvl, type, state, p, n, grp) \
    (need = cnt = resume = 0, EnumServicesStatusExW(h, (SC_ENUM_TYPE)(lvl), type, state, (LPBYTE)(p), n, &need, &cnt, &resume, grp))
    P13_PX(1, "p13.scm.enum_size0", P13_ENUM(scm, 0, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, NULL), "need=%d cnt=%lu", need > 0, (unsigned long)cnt);
    P13_P(buf, "p13.scm.enum_all", (P13_ENUM(scm, 0, SERVICE_WIN32, SERVICE_STATE_ALL, buf, cb, NULL) || GetLastError() == ERROR_MORE_DATA)
          && cnt > 0 && (SetLastError(GLE_SENTINEL), 1));
    {
        const ENUM_SERVICE_STATUS_PROCESSW *e = (const ENUM_SERVICE_STATUS_PROCESSW *)buf;
        DWORD i, n = buf ? cnt : 0, ev = 0, bad = 0;
        for (i = 0; i < n; i++) {
            if (!lstrcmpiW(e[i].lpServiceName, L"EventLog")) ev = 1;
            if (!(e[i].ServiceStatusProcess.dwServiceType & SERVICE_WIN32)) bad++;
        }
        P13_QX(1, "p13.scm.enum_contents", ev, "non_win32=%lu", (unsigned long)bad);
    }
    P13_P(buf, "p13.scm.enum_bad_level", P13_ENUM(scm, 1, SERVICE_WIN32, SERVICE_STATE_ALL, buf, cb, NULL));
    P13_P(buf, "p13.scm.enum_bad_type", P13_ENUM(scm, 0, 0, SERVICE_STATE_ALL, buf, cb, NULL));
    P13_P(buf, "p13.scm.enum_bad_state", P13_ENUM(scm, 0, SERVICE_WIN32, 0, buf, cb, NULL));
    P13_P(buf, "p13.scm.enum_bad_group", P13_ENUM(scm, 0, SERVICE_WIN32, SERVICE_STATE_ALL, buf, cb, L"TitaniaNoGroup_P13"));
    P13_P(buf, "p13.scm.enum_null_handle", P13_ENUM(NULL, 0, SERVICE_WIN32, SERVICE_STATE_ALL, buf, cb, NULL));
#undef P13_ENUM
    P13_P(1, "p13.scm.svc_missing", p13_svc(OpenServiceW(scm, L"TitaniaNoSuchSvc_P13", SERVICE_QUERY_STATUS)));
    P13_P(1, "p13.scm.svc_empty", p13_svc(OpenServiceW(scm, L"", SERVICE_QUERY_STATUS)));
    P13_P(1, "p13.scm.svc_null_name", p13_svc(OpenServiceW(scm, NULL, SERVICE_QUERY_STATUS)));
    P13_P(1, "p13.scm.svc_null_scm", p13_svc(OpenServiceW(NULL, L"EventLog", SERVICE_QUERY_STATUS)));
    P13_P(1, "p13.scm.svc_bad_access", p13_svc(OpenServiceW(scm, L"EventLog", 0x00800000)));
    {
        WCHAR w[256] = L"";
        DWORD n = 256;
        P13_PX(1, "p13.scm.display_name", GetServiceDisplayNameW(scm, L"EventLog", w, &n), "%s", p13_n(w));
        n = 256;
        P13_P(1, "p13.scm.display_name_missing", GetServiceDisplayNameW(scm, L"TitaniaNoSuchSvc_P13", w, &n));
        n = 1;
        P13_PX(1, "p13.scm.display_name_small", GetServiceDisplayNameW(scm, L"EventLog", w, &n), "need=%lu", (unsigned long)n);
    }
    need = 0;
    P13_P(1, "p13.scm.status_null", QueryServiceStatusEx(NULL, SC_STATUS_PROCESS_INFO, qu.b, sizeof(qu.b), &need));
    P13_P(1, "p13.scm.status_scm_handle", QueryServiceStatusEx(scm, SC_STATUS_PROCESS_INFO, qu.b, sizeof(qu.b), &need));
    P13_P(1, "p13.scm.config2_null", QueryServiceConfig2W(NULL, 1, qu.b, sizeof(qu.b), &need));
    if (scm) {
        svc = OpenServiceW(scm, L"EventLog", SERVICE_QUERY_STATUS);
        svq = OpenServiceW(scm, L"EventLog", SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    }
    P13_Q(1, "p13.scm.evlog_open", svq != NULL);
    {
        SERVICE_STATUS_PROCESS sp;
        SERVICE_STATUS ss;
        memset(&sp, 0, sizeof(sp));
        P13_PX(svq, "p13.scm.evlog_status", QueryServiceStatusEx(svq, SC_STATUS_PROCESS_INFO, (LPBYTE)&sp, sizeof(sp), &need),
               "state=%lu type=0x%lx pid=%d need=%lu", (unsigned long)sp.dwCurrentState, (unsigned long)sp.dwServiceType, sp.dwProcessId != 0, (unsigned long)need);
        P13_PX(svq, "p13.scm.evlog_status_size0", QueryServiceStatusEx(svq, SC_STATUS_PROCESS_INFO, NULL, 0, &need), "need=%lu", (unsigned long)need);
        P13_P(svq, "p13.scm.evlog_status_bad_level", QueryServiceStatusEx(svq, (SC_STATUS_TYPE)1, (LPBYTE)&sp, sizeof(sp), &need));
        P13_PX(svq, "p13.scm.evlog_config", QueryServiceConfigW(svq, (LPQUERY_SERVICE_CONFIGW)qu.b, sizeof(qu.b), &need), "start=%lu err=%lu",
               (unsigned long)((LPQUERY_SERVICE_CONFIGW)qu.b)->dwStartType, (unsigned long)((LPQUERY_SERVICE_CONFIGW)qu.b)->dwErrorControl);
        P13_P(svq, "p13.scm.evlog_config_size0", QueryServiceConfigW(svq, NULL, 0, &need));
        P13_P(svq, "p13.scm.evlog_desc", QueryServiceConfig2W(svq, 1, qu.b, sizeof(qu.b), &need));
        P13_PX(svq, "p13.scm.evlog_delayed", QueryServiceConfig2W(svq, 3, qu.b, sizeof(qu.b), &need), "delayed=%d", *(BOOL *)qu.b);
        P13_P(svq, "p13.scm.evlog_config2_bad_level", QueryServiceConfig2W(svq, 999, qu.b, sizeof(qu.b), &need));
        /* handle has SERVICE_QUERY_STATUS only: every other right must be refused */
        P13_P(svc, "p13.scm.denied_config", QueryServiceConfigW(svc, (LPQUERY_SERVICE_CONFIGW)qu.b, sizeof(qu.b), &need));
        P13_P(svc, "p13.scm.denied_interrogate", ControlService(svc, SERVICE_CONTROL_INTERROGATE, &ss));
    }
    if (svc) CloseServiceHandle(svc);
    if (svq) CloseServiceHandle(svq);
    P13_P(1, "p13.scm.close_null", CloseServiceHandle(NULL));
    P13_P(scm, "p13.scm.close", CloseServiceHandle(scm));
    free(buf);
}

static void p13_scm_evt(void)
{
    typedef HANDLE (WINAPI *fn_open2)(HANDLE, DWORD);
    typedef BOOL (WINAPI *fn_next)(HANDLE, DWORD, LPWSTR, DWORD *);
    typedef BOOL (WINAPI *fn_close)(HANDLE);
    typedef HANDLE (WINAPI *fn_query)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
    typedef HANDLE (WINAPI *fn_log)(HANDLE, LPCWSTR, DWORD);
    typedef HANDLE (WINAPI *fn_ctx)(DWORD, LPCWSTR *, DWORD);
    typedef BOOL (WINAPI *fn_evnext)(HANDLE, DWORD, HANDLE *, DWORD, DWORD, DWORD *);
    fn_open2 pEnum = (fn_open2)gpa("wevtapi.dll", "EvtOpenChannelEnum");
    fn_next pNext = (fn_next)gpa("wevtapi.dll", "EvtNextChannelPath");
    fn_close pClose = (fn_close)gpa("wevtapi.dll", "EvtClose");
    fn_query pQuery = (fn_query)gpa("wevtapi.dll", "EvtQuery");
    fn_log pLog = (fn_log)gpa("wevtapi.dll", "EvtOpenLog");
    fn_log pCfg = (fn_log)gpa("wevtapi.dll", "EvtOpenChannelConfig");
    fn_ctx pCtx = (fn_ctx)gpa("wevtapi.dll", "EvtCreateRenderContext");
    fn_evnext pEvNext = (fn_evnext)gpa("wevtapi.dll", "EvtNext");
    WCHAR w[512] = L"";
    DWORD used = 0;
    HANDLE h = pEnum ? pEnum(NULL, 0) : NULL, ev = NULL, r;
    P13_Q(pEnum, "p13.scm.evt.enum_open", h != NULL);
    P13_PX(h && pNext, "p13.scm.evt.next_size0", pNext(h, 0, NULL, &used), "need=%d", used > 0);
    P13_PX(h && pNext, "p13.scm.evt.next", pNext(h, 512, w, &used), "nonempty=%d", w[0] != 0);
    P13_P(h && pClose, "p13.scm.evt.close", pClose(h));
    P13_P(pClose, "p13.scm.evt.close_null", pClose(NULL));
    P13_P(pEnum, "p13.scm.evt.enum_bad_flags", pEnum(NULL, 1) != NULL);
#define P13_EVT(fn, id, call) r = NULL; P13_P(fn, id, (r = (call)) != NULL); if (r && pClose) pClose(r)
    P13_EVT(pQuery, "p13.scm.evt.query_no_channel", pQuery(NULL, L"TitaniaNoSuchChannel_P13", L"*", 1));
    P13_EVT(pQuery, "p13.scm.evt.query_bad_xpath", pQuery(NULL, L"Application", L"!!bad", 1));
    P13_EVT(pQuery, "p13.scm.evt.query_both_flags", pQuery(NULL, L"Application", L"*", 3));
    P13_EVT(pQuery, "p13.scm.evt.query_null_path", pQuery(NULL, NULL, NULL, 1));
    P13_EVT(pQuery, "p13.scm.evt.query_missing_file", pQuery(NULL, L"C:\\titania_no_such_p13.evtx", L"*", 2));
    P13_EVT(pLog, "p13.scm.evt.log_no_channel", pLog(NULL, L"TitaniaNoSuchChannel_P13", 1));
    P13_EVT(pCfg, "p13.scm.evt.cfg_no_channel", pCfg(NULL, L"TitaniaNoSuchChannel_P13", 0));
    P13_EVT(pCtx, "p13.scm.evt.ctx_system", pCtx(0, NULL, 1));
#undef P13_EVT
    P13_P(pEvNext, "p13.scm.evt.evnext_null", pEvNext(NULL, 1, &ev, 0, 0, &used));
}

static void p13_scm_netapi(void)
{
    typedef struct { DWORD platform; LPWSTR name, group; DWORD major, minor; } P13_WKSTA;
    typedef DWORD (WINAPI *fn_info)(LPWSTR, DWORD, BYTE **);
    typedef DWORD (WINAPI *fn_info3)(LPCWSTR, LPCWSTR, DWORD, BYTE **);
    typedef DWORD (WINAPI *fn_free)(void *);
    fn_info pWk = (fn_info)gpa("netapi32.dll", "NetWkstaGetInfo");
    fn_info pSrv = (fn_info)gpa("netapi32.dll", "NetServerGetInfo");
    fn_info3 pUser = (fn_info3)gpa("netapi32.dll", "NetUserGetInfo");
    fn_info3 pShare = (fn_info3)gpa("netapi32.dll", "NetShareGetInfo");
    fn_info3 pLocal = (fn_info3)gpa("netapi32.dll", "NetLocalGroupGetInfo");
    fn_free pFree = (fn_free)gpa("netapi32.dll", "NetApiBufferFree");
    BYTE *b = NULL;
#define P13_WK (b ? (const P13_WKSTA *)b : &none)
    static const P13_WKSTA none = { 0 };
    P13_QX(pWk, "p13.scm.net.wksta_100", pWk(NULL, 100, &b), "platform=%lu ver=%lu.%lu name=%d",
           (unsigned long)P13_WK->platform, (unsigned long)P13_WK->major, (unsigned long)P13_WK->minor, P13_WK->name != NULL);
#undef P13_WK
    P13_Q(b && pFree, "p13.scm.net.buffer_free", pFree(b));
    b = NULL;
    P13_Q(pWk, "p13.scm.net.wksta_bad_level", pWk(NULL, 999, &b));
    P13_Q(pSrv, "p13.scm.net.server_bad_level", pSrv(NULL, 999, &b));
    P13_Q(pUser, "p13.scm.net.user_missing", pUser(NULL, L"TitaniaNoUserP13", 0, &b));
    P13_Q(pUser, "p13.scm.net.user_bad_level", pUser(NULL, L"TitaniaNoUserP13", 999, &b));
    P13_Q(pShare, "p13.scm.net.share_missing", pShare(NULL, L"TitaniaP13$", 0, &b));
    P13_Q(pShare, "p13.scm.net.share_bad_level", pShare(NULL, L"TitaniaP13$", 999, &b));
    P13_Q(pLocal, "p13.scm.net.localgroup_missing", pLocal(NULL, L"TitaniaNoGroupP13", 0, &b));
    P13_Q(pFree, "p13.scm.net.free_null", pFree(NULL));
}

/* ------------------------------------------------------------------ p13.crt */
typedef int (__cdecl *p13_fn_vsnp)(uint64_t, char *, size_t, size_t, const char *, void *, va_list);
typedef int (__cdecl *p13_fn_vsnwp)(uint64_t, WCHAR *, size_t, size_t, const WCHAR *, void *, va_list);
typedef void (__cdecl *p13_iph)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned, uintptr_t);
typedef int (__cdecl *p13_fn_snps)(char *, size_t, size_t, const char *, ...);
static p13_fn_vsnp p13_vsnp;
static p13_fn_vsnwp p13_vsnwp;
static int *(__cdecl *p13_errno)(void);
static int p13_iph_n;
static void __cdecl p13_iph_cb(const wchar_t *a, const wchar_t *b, const wchar_t *c, unsigned d, uintptr_t e)
{
    (void)a; (void)b; (void)c; (void)d; (void)e;
    p13_iph_n++;
}
#define P13_E0 (*p13_errno() = 0, p13_iph_n = 0)
/* CRT call: records errno and how often the invalid-parameter handler fired. */
#define P13_C(fn, id, expr) P13_QX(fn, id, (P13_E0, (expr)), "errno=%d iph=%d", *p13_errno(), p13_iph_n)

/* ucrtbase exports no _snprintf_s: the SDK inlines it over __stdio_common_vsnprintf_s. */
static void p13_fmt(const char *id, unsigned opt, size_t cnt, size_t max, const char *f, ...)
{
    char b[96], full[64];
    va_list ap;
    memset(b, '#', sizeof(b));
    b[sizeof(b) - 1] = 0;
    snprintf(full, sizeof(full), "p13.crt.fmt.%s", id);
    va_start(ap, f);
    P13_QX(p13_vsnp, full, (P13_E0, p13_vsnp(opt, b, cnt, max, f, NULL, ap)), "[%s] errno=%d iph=%d", b, *p13_errno(), p13_iph_n);
    va_end(ap);
}
static void p13_wfmt(const char *id, unsigned opt, size_t cnt, size_t max, const WCHAR *f, ...)
{
    WCHAR b[48];
    char full[64];
    va_list ap;
    size_t i;
    for (i = 0; i < 47; i++) b[i] = L'#';
    b[47] = 0;
    snprintf(full, sizeof(full), "p13.crt.wfmt.%s", id);
    va_start(ap, f);
    P13_QX(p13_vsnwp, full, (P13_E0, p13_vsnwp(opt, b, cnt, max, f, NULL, ap)), "[%s] errno=%d iph=%d", p13_n(b), *p13_errno(), p13_iph_n);
    va_end(ap);
}

static void p13_crt_format(void)
{
    const size_t T = (size_t)-1; /* _TRUNCATE */
    const union { uint64_t u; double d; } inf = { 0x7FF0000000000000ULL }, nan_ = { 0x7FF8000000000000ULL },
                                          ind = { 0xFFF8000000000000ULL }, snan_ = { 0x7FF0000000000001ULL };
    p13_fn_snps pMs = (p13_fn_snps)gpa("msvcrt.dll", "_snprintf_s");
    int n = 0;
    P13_Q(1, "p13.crt.export._snprintf_s", gpa("ucrtbase.dll", "_snprintf_s") != NULL);
    P13_Q(1, "p13.crt.export._snwprintf_s", gpa("ucrtbase.dll", "_snwprintf_s") != NULL);
    p13_fmt("fits", 0, 16, T, "%s", "hello");
    p13_fmt("exact", 0, 6, T, "%s", "hello");
    p13_fmt("trunc", 0, 5, T, "%s", "hello");
    p13_fmt("trunc_1", 0, 1, T, "%s", "hello");
    p13_fmt("count_lt_len", 0, 16, 3, "%s", "hello");
    p13_fmt("overflow", 0, 3, 10, "%s", "hello");
    p13_fmt("null_fmt", 0, 16, T, NULL);
    p13_fmt("size0", 0, 0, T, "%s", "x");
    P13_C(p13_vsnp, "p13.crt.fmt.null_buf_size0", p13_vsnp(0, NULL, 0, 0, "x", NULL, NULL));
    p13_fmt("I64d", 0, 64, T, "%I64d", (long long)-9223372036854775807LL - 1);
    p13_fmt("I64x", 0, 64, T, "%#I64X", 0xDEADBEEFCAFEULL);
    p13_fmt("alt_hex", 0, 64, T, "%#x %#X %#x", 255, 255, 0);
    p13_fmt("int_flags", 0, 64, T, "%+d|% d|%05d|%-5d|%.3d|%5.0d|", 5, 5, -5, 5, 5, 0);
    p13_fmt("star_neg", 0, 64, T, "%*d|%.*f|", -6, 5, -1, 1.5);
    p13_fmt("pointer", 0, 64, T, "%p", (void *)(uintptr_t)0xABC);
    p13_fmt("inf", 0, 64, T, "%f %F %g %E", inf.d, inf.d, -inf.d, inf.d);
    p13_fmt("nan", 0, 64, T, "%f %F %g", nan_.d, nan_.d, nan_.d);
    p13_fmt("nan_ind", 0, 64, T, "%f %G", ind.d, ind.d);
    if (sizeof(void *) == 8) p13_fmt("nan_snan_x64", 0, 64, T, "%f", snan_.d); /* x87 quiets it on x86 */
    p13_fmt("inf_width", 0, 64, T, "%010f|%-8f|%.2f|", inf.d, inf.d, inf.d);
    p13_fmt("inf_legacy_msvcrt", 8, 64, T, "%f %f %.2f", inf.d, nan_.d, inf.d);
    p13_fmt("exp3", 0x10, 64, T, "%e", 12345.0);
    p13_fmt("exp2", 0, 64, T, "%e %E %.0e %#.0e", 12345.0, 1e-100, 5.0, 5.0);
    p13_fmt("hexfloat", 0, 64, T, "%a %A %.1a", 1.0, 0.1, 1.999);
    p13_fmt("round_legacy", 0, 64, T, "%.0f %.0f %.0f %.1f", 0.5, 1.5, 2.5, 0.25);
    p13_fmt("round_standard", 0x20, 64, T, "%.0f %.0f %.0f %.1f", 0.5, 1.5, 2.5, 0.25);
    p13_fmt("f17", 0, 64, T, "%.17g %.20f", 0.1, 0.1);
    p13_fmt("str_null", 0, 64, T, "%s|%.3s|%10s|%-6s|", (char *)NULL, "abcdef", "r", "l");
    p13_fmt("str_wide", 0, 64, T, "%ls|%S|%ws|%hs", L"w1", L"w2", L"w3", "n");
    p13_fmt("char_wide", 0, 64, T, "%c%lc%C", 'a', L'b', L'c');
    p13_fmt("bad_spec", 0, 64, T, "%y|%%|", 1);
    p13_fmt("pct_n", 0, 64, T, "ab%n", &n);
    p13_wfmt("trunc", 4, 5, T, L"%s", L"hello");
    p13_wfmt("overflow", 4, 3, 10, L"%s", L"hello");
    p13_wfmt("s_legacy_wide", 4, 40, T, L"%s|%S|%hs|%ls", L"wide", "narrow", "n", L"w");
    p13_wfmt("s_iso_narrow", 0, 40, T, L"%s|%S", "narrow", L"wide");
    p13_wfmt("inf_nan", 4, 40, T, L"%f %f", inf.d, nan_.d);
    if (pMs) {
        char b[64] = "#";
        P13_QX(1, "p13.crt.msvcrt.inf_nan", pMs(b, 64, T, "%f %f", inf.d, nan_.d), "[%s]", b);
        P13_QX(1, "p13.crt.msvcrt.trunc", pMs(b, 5, T, "%s", "hello"), "[%s]", b);
    }
}

static void p13_crt_strtod(void)
{
    typedef double (__cdecl *fn_strtod)(const char *, char **);
    static const struct { const char *id, *s; } t[] = {
        { "hex", "0x1.8p+1" }, { "over", "1e999" }, { "under", "1e-999" }, { "inf", "inf" },
        { "infinity", "-INFINITY" }, { "nan", "nan" }, { "nan_paren", "nan(123)x" },
        { "ws_tail", "  12abc" }, { "empty", "" }, { "hex_empty", "0x" }, { "hex_frac", "0x.8" }, { "exp_empty", "1e+" },
        { "neg_zero", "-0" }, { "comma", "1,5" },
        { "denorm_min", "4.9e-324" }, { "denorm_half", "2.4703282292062327e-324" },
    };
    fn_strtod p = (fn_strtod)gpa("ucrtbase.dll", "strtod");
    char id[64];
    size_t i;
    if (!p) { p13_skip("p13.crt.strtod"); return; }
    for (i = 0; i < P13_N(t); i++) {
        snprintf(id, sizeof(id), "p13.crt.strtod.%s", t[i].id);
        PROBE_BEGIN(id);
        union { double d; uint64_t u; } v;
        char *e = NULL;
        int en;
        P13_E0;
        v.d = p(t[i].s, &e);
        en = *p13_errno();
        _ret = v.u;
        snprintf(_extra, sizeof(_extra), "used=%d errno=%d", (int)(e - t[i].s), en);
        SetLastError(GLE_SENTINEL);
        PROBE_END();
    }
}

static void p13_crt_locale(void)
{
    typedef char *(__cdecl *fn_setlocale)(int, const char *);
    typedef int (__cdecl *fn_int)(void);
    typedef double (__cdecl *fn_strtod)(const char *, char **);
    static const struct { const char *id; int cat; const char *s; int show; } t[] = {
        { "c", 0, "C", 1 }, { "utf8", 0, ".UTF8", 0 },
        { "enus", 0, "en-US", 1 }, { "enus_utf8", 0, "en-US.utf8", 1 }, { "posix_style", 0, "en_US.UTF-8", 1 },
        { "german", 0, "German_Germany.1252", 1 }, { "dede", 0, "de-DE", 1 }, { "ctype_dede", 2, "de-DE", 1 },
        { "invalid", 0, "xx_INVALID_999", 1 }, { "bad_cp", 0, ".99999", 1 }, { "bad_category", 99, "C", 1 },
        { "composite", 0, "LC_COLLATE=C;LC_CTYPE=de-DE;LC_MONETARY=C;LC_NUMERIC=C;LC_TIME=C", 1 },
    };
    fn_setlocale p = (fn_setlocale)gpa("ucrtbase.dll", "setlocale");
    fn_int pMax = (fn_int)gpa("ucrtbase.dll", "___mb_cur_max_func");
    fn_strtod pD = (fn_strtod)gpa("ucrtbase.dll", "strtod");
    char id[64], x[100];
    size_t i;
    if (!p) { p13_skip("p13.crt.setlocale"); return; }
    for (i = 0; i < P13_N(t); i++) {
        const char *r;
        snprintf(id, sizeof(id), "p13.crt.setlocale.%s", t[i].id);
        p(0, "C");
        x[0] = 0;
        P13_QX(1, id, (p13_iph_n = 0, r = p(t[i].cat, t[i].s), snprintf(x, sizeof(x), "%s", r && t[i].show ? r : ""),
               p(0, "C"), r != NULL), "%s iph=%d", x, p13_iph_n);
    }
    P13_Q(pMax, "p13.crt.mb_cur_max.c", pMax());
    P13_Q(pMax, "p13.crt.mb_cur_max.utf8", (p(0, ".UTF8"), pMax()));
    P13_QX(pD, "p13.crt.strtod_dede", (uint32_t)(p(0, "de-DE"), 2.0 * pD("3,5", NULL)), "x2");
    p(0, "C");
}

static void p13_crt_file(void)
{
    typedef struct { DWORD dev; WORD ino, mode; short nlink, uid, gid; DWORD rdev; LONGLONG size, at, mt, ct; } P13_STAT;
    typedef int (__cdecl *fn_stat)(const WCHAR *, P13_STAT *);
    typedef int (__cdecl *fn_open)(intptr_t, int);
    typedef intptr_t (__cdecl *fn_get)(int);
    typedef int (__cdecl *fn_fd)(int);
    typedef LONGLONG (__cdecl *fn_len)(int);
    fn_stat pStat = (fn_stat)gpa("ucrtbase.dll", "_wstat64");
    fn_open pOpen = (fn_open)gpa("ucrtbase.dll", "_open_osfhandle");
    fn_get pGet = (fn_get)gpa("ucrtbase.dll", "_get_osfhandle");
    fn_fd pClose = (fn_fd)gpa("ucrtbase.dll", "_close");
    fn_fd pTty = (fn_fd)gpa("ucrtbase.dll", "_isatty");
    fn_len pLen = (fn_len)gpa("ucrtbase.dll", "_filelengthi64");
    WCHAR dir_s[MAX_PATH + 2], file_s[MAX_PATH + 2], root[8] = L"C:\\", tmp[MAX_PATH];
    P13_STAT s;
    HANDLE h, dup = NULL, ev;
    DWORD w = 0, hi = 0;
    int fd = -1;
    size_t i;
    struct { const char *id; const WCHAR *p; } t[] = {
        { "file", g_tmp_file }, { "file_slash", file_s }, { "dir", g_tmp_dir }, { "dir_slash", dir_s }, { "root", root }, { "drive_only", L"C:" },
        { "missing", L"C:\\titania_no_such_p13.txt" }, { "wildcard", L"C:\\*" },
        { "empty", L"" }, { "null", NULL }, { "nul_device", L"NUL" },
    };
    char id[64];
    swprintf(dir_s, MAX_PATH + 2, L"%ls\\", g_tmp_dir);
    swprintf(file_s, MAX_PATH + 2, L"%ls\\", g_tmp_file);
    for (i = 0; i < P13_N(t); i++) {
        memset(&s, 0, sizeof(s));
        snprintf(id, sizeof(id), "p13.crt.wstat64.%s", t[i].id);
        P13_QX(pStat, id, (P13_E0, pStat(t[i].p, &s)), "errno=%d iph=%d mode=0%o size=%lld", *p13_errno(), p13_iph_n, s.mode,
               (s.mode & 0xF000) == 0x4000 ? 0LL : (long long)s.size);
    }
    if (!pOpen || !pGet || !pClose) { p13_skip("p13.crt.osfhandle"); return; }
    swprintf(tmp, MAX_PATH, L"%ls\\tt_p13_%lu.tmp", g_tmp_dir, (unsigned long)GetCurrentProcessId());
    h = CreateFileW(tmp, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        WriteFile(h, "hello", 5, &w, NULL);
        DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
        P13_Q(dup, "p13.crt.osfhandle.open", (fd = pOpen((intptr_t)dup, 0)) >= 3);
        P13_Q(fd >= 0, "p13.crt.osfhandle.get_same", pGet(fd) == (intptr_t)dup);
        P13_Q(fd >= 0 && pLen, "p13.crt.osfhandle.length", pLen(fd));
        P13_Q(fd >= 0 && pTty, "p13.crt.osfhandle.isatty", pTty(fd));
        P13_C(fd >= 0, "p13.crt.osfhandle.close", pClose(fd));
        P13_P(fd >= 0, "p13.crt.osfhandle.handle_closed", GetHandleInformation(dup, &hi));
        P13_C(fd >= 0, "p13.crt.osfhandle.close_twice", pClose(fd));
        if (fd < 0 && dup) CloseHandle(dup);
        CloseHandle(h);
    }
    P13_C(1, "p13.crt.osfhandle.open_invalid", pOpen(-1, 0));
    P13_C(1, "p13.crt.osfhandle.get_m1", pGet(-1));
    P13_C(1, "p13.crt.osfhandle.get_9999", pGet(9999));
    P13_C(1, "p13.crt.osfhandle.close_m1", pClose(-1));
    P13_C(1, "p13.crt.osfhandle.close_9999", pClose(9999));
    ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    P13_C(ev, "p13.crt.osfhandle.open_event", pOpen((intptr_t)ev, 0));
    if (ev) CloseHandle(ev);
}

static void p13_crt_fp(void)
{
    typedef int (__cdecl *fn_cfp)(unsigned *, unsigned, unsigned);
    fn_cfp p = (fn_cfp)gpa("ucrtbase.dll", "_controlfp_s");
    unsigned old = 0, cur = 0;
    volatile double one = 1.0, three = 3.0, up, dn;
    if (!p || p(&old, 0, 0)) { p13_skip("p13.crt.controlfp"); return; }
    P13_QX(1, "p13.crt.controlfp.query", p(&cur, 0, 0), "em=0x%x rc=0x%x", cur & 0x8001F, cur & 0x300);
    P13_QX(1, "p13.crt.controlfp.rc_up", p(&cur, 0x200, 0x300), "rc=0x%x", cur & 0x300);
    up = one / three;
    P13_QX(1, "p13.crt.controlfp.rc_down", p(&cur, 0x100, 0x300), "rc=0x%x", cur & 0x300);
    dn = one / three;
    P13_QX(1, "p13.crt.controlfp.restore", p(&cur, old & 0x300, 0x300), "rc=0x%x", cur & 0x300);
    P13_Q(1, "p13.crt.controlfp.rounding_effective", up > dn);
    P13_C(1, "p13.crt.controlfp.null_cur", p(NULL, 0, 0));
    P13_C(1, "p13.crt.controlfp.bad_mask", p(&cur, 0, 0x00F00000));
    p(&cur, old, 0x300);
}

static void p13_crt_all(void)
{
    typedef p13_iph (__cdecl *fn_set)(p13_iph);
    fn_set pSet = (fn_set)gpa("ucrtbase.dll", "_set_invalid_parameter_handler");
    p13_iph old;
    p13_errno = (int *(__cdecl *)(void))gpa("ucrtbase.dll", "_errno");
    p13_vsnp = (p13_fn_vsnp)gpa("ucrtbase.dll", "__stdio_common_vsnprintf_s");
    p13_vsnwp = (p13_fn_vsnwp)gpa("ucrtbase.dll", "__stdio_common_vsnwprintf_s");
    if (!pSet || !p13_errno) { p13_skip("p13.crt"); return; }
    old = pSet(p13_iph_cb);              /* otherwise bad args fail-fast the process */
    p13_crt_format();
    p13_crt_strtod();
    p13_crt_locale();
    p13_crt_file();
    p13_crt_fp();
    pSet(old);
}

/* ------------------------------------------------------------------ p13.dbgloop */
typedef NTSTATUS (NTAPI *p13_fn_nqip)(HANDLE, ULONG, void *, ULONG, ULONG *);
enum { P13_DBG_RUN, P13_DBG_KILL, P13_DBG_DETACH };
typedef struct {
    BOOL created, remote, pids_ok, file_mz, img_mz, pe, dll_mz, dll_file, badpid, badstatus, detach, done;
    DWORD gle, first, last, mask, n, exit_ev, exit_code, machine, exc, exc_n, first_chance, peb_flag;
    DWORD badpid_gle, badstatus_gle, after_gle, waited, thread_ok, unicode;
} P13_DBG;

static BOOL p13_rpm(HANDLE p, const void *a, void *out, SIZE_T n)
{
    SIZE_T got = 0;
    return ReadProcessMemory(p, a, out, n, &got) && got == n;
}

static void p13_dbg_create(HANDLE proc, const DEBUG_EVENT *ev, P13_DBG *r)
{
    const CREATE_PROCESS_DEBUG_INFO *c = &ev->u.CreateProcessInfo;
    p13_fn_nqip q = (p13_fn_nqip)gpa("ntdll.dll", "NtQueryInformationProcess");
    void *pbi[6] = { 0 };
    WORD mz = 0;
    LONG lfa = 0;
    DWORD rd = 0, pe[2] = { 0, 0 };
    BYTE dbg = 0;
    const BYTE *b = (const BYTE *)c->lpBaseOfImage;
    if (c->hFile && ReadFile(c->hFile, &mz, 2, &rd, NULL)) r->file_mz = mz == 0x5A4D;
    mz = 0;
    r->img_mz = p13_rpm(proc, b, &mz, 2) && mz == 0x5A4D;
    if (r->img_mz && p13_rpm(proc, b + 0x3C, &lfa, 4) && p13_rpm(proc, b + lfa, pe, 8)) {
        r->pe = pe[0] == 0x4550;
        r->machine = pe[1] & 0xFFFF;
    }
    r->thread_ok = c->hThread && c->lpStartAddress;
    r->unicode = c->fUnicode;
    CheckRemoteDebuggerPresent(proc, &r->remote);
    if (q && q(proc, 0, pbi, sizeof(pbi), NULL) >= 0 && p13_rpm(proc, (const BYTE *)pbi[1] + 2, &dbg, 1)) r->peb_flag = dbg;
}

/* ev.hProcess/hThread are owned by the system and closed by ContinueDebugEvent on exit; only hFile is ours. */
static void p13_dbg_run(DWORD flags, int act, P13_DBG *r)
{
    WCHAR cmd[MAX_PATH + 32], exe[MAX_PATH];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DEBUG_EVENT ev;
    DWORD t0;
    memset(r, 0, sizeof(*r));
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    GetSystemDirectoryW(exe, MAX_PATH);
    wcscat(exe, L"\\cmd.exe");
    wcscpy(cmd, L"cmd.exe /d /c exit 7");
    SetLastError(GLE_SENTINEL);
    r->created = CreateProcessW(exe, cmd, NULL, NULL, FALSE, flags | CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    if (!r->created) r->gle = GetLastError();
    if (!r->created) return;
    r->pids_ok = TRUE;
    t0 = GetTickCount();
    while (!r->done && !r->detach && r->n < 64) {
        DWORD el = GetTickCount() - t0, st = DBG_CONTINUE;
        HANDLE hf = NULL;
        if (el >= 2000 || !WaitForDebugEvent(&ev, 2000 - el)) break;
        if (!r->n++) r->first = ev.dwDebugEventCode;
        r->last = ev.dwDebugEventCode;
        r->mask |= 1u << (ev.dwDebugEventCode & 31);
        if (ev.dwProcessId != pi.dwProcessId) r->pids_ok = FALSE;
        switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            hf = ev.u.CreateProcessInfo.hFile;
            p13_dbg_create(pi.hProcess, &ev, r);
            if (act == P13_DBG_RUN) {
                SetLastError(GLE_SENTINEL);
                r->badpid = ContinueDebugEvent(0xFFFFFFF0u, 0xFFFFFFF0u, DBG_CONTINUE);
                r->badpid_gle = GetLastError();
                SetLastError(GLE_SENTINEL);
                r->badstatus = ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, 0x12345);
                r->badstatus_gle = GetLastError();
            } else if (act == P13_DBG_KILL) {
                TerminateProcess(pi.hProcess, 42);
            } else {
                r->detach = DebugActiveProcessStop(pi.dwProcessId);
            }
            break;
        case LOAD_DLL_DEBUG_EVENT:
            hf = ev.u.LoadDll.hFile;
            if (hf) r->dll_file = TRUE;
            {
                WORD mz = 0;
                if (p13_rpm(pi.hProcess, ev.u.LoadDll.lpBaseOfDll, &mz, 2) && mz == 0x5A4D) r->dll_mz = TRUE;
            }
            break;
        case EXCEPTION_DEBUG_EVENT:
            if (!r->exc_n++) {
                r->exc = ev.u.Exception.ExceptionRecord.ExceptionCode;
                r->first_chance = ev.u.Exception.dwFirstChance;
            }
            if (r->exc_n > 2) st = (DWORD)DBG_EXCEPTION_NOT_HANDLED; /* loader breakpoints done: real faults go to the child */
            break;
        case EXIT_PROCESS_DEBUG_EVENT:
            r->exit_ev = ev.u.ExitProcess.dwExitCode;
            r->done = TRUE;
            break;
        }
        if (hf) CloseHandle(hf);
        if (!r->detach) ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, st);
    }
    if (r->done) {
        SetLastError(GLE_SENTINEL);
        if (!WaitForDebugEvent(&ev, 0)) r->after_gle = GetLastError();
    } else if (!r->detach) {
        TerminateProcess(pi.hProcess, 99);
        DebugActiveProcessStop(pi.dwProcessId);
    }
    r->waited = WaitForSingleObject(pi.hProcess, 2000);
    if (r->waited != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 99);
    GetExitCodeProcess(pi.hProcess, &r->exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* Own thread: the debug object hangs off the TEB and must not leak into later passes. */
static DWORD WINAPI p13_dbg_thread(void *arg)
{
    p13_fn_nqip q = (p13_fn_nqip)gpa("ntdll.dll", "NtQueryInformationProcess");
    const BYTE *peb = (const BYTE *)read_teb_ptr(sizeof(void *) == 8 ? 0x60 : 0x30);
    HANDLE self = GetCurrentProcess();
    DEBUG_EVENT ev;
    P13_DBG r;
    BOOL b = 2;
    (void)arg;
    P13_P(1, "p13.dbgloop.is_present", IsDebuggerPresent());
    P13_PX(1, "p13.dbgloop.remote_self", CheckRemoteDebuggerPresent(self, &b), "b=%d", b);
    P13_P(1, "p13.dbgloop.remote_bogus", CheckRemoteDebuggerPresent(g_bogus_h, &b));
    P13_P(1, "p13.dbgloop.remote_null_out", CheckRemoteDebuggerPresent(self, NULL));
    P13_P(1, "p13.dbgloop.peb_being_debugged", peb[2]);
    P13_P(1, "p13.dbgloop.peb_ntglobalflag_heap", *(const DWORD *)(peb + (sizeof(void *) == 8 ? 0xBC : 0x68)) & 0x70);
    {
        ULONG_PTR port = 1;
        ULONG fl = 0;
        HANDLE obj = NULL;
        P13_QX(q, "p13.dbgloop.nqip_debug_port", q(self, 7, &port, sizeof(port), NULL), "port=%d", port != 0);
        P13_QX(q, "p13.dbgloop.nqip_debug_object", q(self, 30, &obj, sizeof(obj), NULL), "obj=%d", obj != NULL);
        P13_QX(q, "p13.dbgloop.nqip_debug_flags", q(self, 31, &fl, sizeof(fl), NULL), "noinherit=%lu", (unsigned long)fl);
    }
    /* no debug object on this thread yet */
    P13_P(1, "p13.dbgloop.wait_no_object", WaitForDebugEvent(&ev, 0));
    P13_P(1, "p13.dbgloop.continue_no_object", ContinueDebugEvent(0xFFFFFFF0u, 0xFFFFFFF0u, DBG_CONTINUE));
    P13_P(1, "p13.dbgloop.killonexit_no_object", DebugSetProcessKillOnExit(TRUE));
    P13_P(1, "p13.dbgloop.stop_bad_pid", DebugActiveProcessStop(0xFFFFFFF0u));
    P13_P(1, "p13.dbgloop.break_bogus", DebugBreakProcess(g_bogus_h));
    P13_P(1, "p13.dbgloop.attach_bad_pid", DebugActiveProcess(0xFFFFFFF0u));
    P13_P(1, "p13.dbgloop.wait_empty_object", WaitForDebugEvent(&ev, 0));

#define P13_D(id, expr, ...) P13_QX(1, "p13.dbgloop." id, expr, __VA_ARGS__)
    p13_dbg_run(DEBUG_ONLY_THIS_PROCESS, P13_DBG_RUN, &r);
    P13_D("run.created", r.created, "gle=0x%lx", (unsigned long)r.gle);
    P13_D("run.first_event", r.first, "pids_ok=%d", r.pids_ok);
    P13_D("run.event_mask", r.mask & 0x6A, "done=%d last=%lu", r.done, (unsigned long)r.last);
    P13_D("run.image_mz", r.img_mz, "pe=%d machine=0x%lx", r.pe, (unsigned long)r.machine);
    P13_D("run.create_file", r.file_mz, "thread=%lu unicode=%lu", (unsigned long)r.thread_ok, (unsigned long)r.unicode);
    P13_D("run.child_debugged", r.remote, "peb=%lu", (unsigned long)r.peb_flag);
    P13_D("run.load_dll", r.dll_mz, "file=%d", r.dll_file);
    P13_D("run.initial_exception", r.exc, "first_chance=%lu n=%lu", (unsigned long)r.first_chance, (unsigned long)r.exc_n);
    P13_D("run.continue_bad_pid", r.badpid, "gle=0x%lx", (unsigned long)r.badpid_gle);
    P13_D("run.continue_bad_status", r.badstatus, "gle=0x%lx", (unsigned long)r.badstatus_gle);
    P13_D("run.exit_code", r.exit_code, "event=%lu wait=0x%lx", (unsigned long)r.exit_ev, (unsigned long)r.waited);
    P13_D("run.wait_after_exit", r.after_gle, "gle");
    p13_dbg_run(DEBUG_PROCESS, P13_DBG_KILL, &r);
    P13_D("kill.exit_code", r.exit_code, "event=%lu done=%d", (unsigned long)r.exit_ev, r.done);
    p13_dbg_run(DEBUG_ONLY_THIS_PROCESS, P13_DBG_DETACH, &r);
    P13_D("detach.stop", r.detach, "wait=0x%lx", (unsigned long)r.waited);
    P13_D("detach.exit_code", r.exit_code, "n=%lu", (unsigned long)r.n);
#undef P13_D
    return 0;
}

static void probe_pass13_all(void)
{
    DWORD w;
    HANDLE t = CreateFileW(g_tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (t != INVALID_HANDLE_VALUE) {     /* earlier passes may have truncated it */
        WriteFile(t, "hello", 5, &w, NULL);
        CloseHandle(t);
    }
    p13_res_find();
    p13_res_strings();
    p13_res_version();
    p13_res_icon();
    p13_ole_all();
    p13_scm_services();
    p13_scm_evt();
    p13_scm_netapi();
    p13_crt_all();
    t = CreateThread(NULL, 0, p13_dbg_thread, NULL, 0, NULL);
    if (t) {
        WaitForSingleObject(t, 15000);
        CloseHandle(t);
    }
}
