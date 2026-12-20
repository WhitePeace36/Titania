/*
 * Wave 1385: Win11 10.0.26100 Conformance Burn-Down regression tests:
 *   1. wshom.ocx (IWshCollection::Invoke, IWshShell3::Run/Exec/Popup/RegRead/RegWrite/put_CurrentDirectory,
 *                 IWshShortcut TargetPath canonicalization + Save/reload)
 *   2. itss      (CLSID_ITSProtocol IInternetProtocolInfo::CombineUrl + IInternetProtocol::Start/Read/Lock/Terminate
 *                 on a real ITSF/ITSP/PMGL CHM archive)
 *   3. ddraw     (SetCooperativeLevel WS_MAXIMIZE activation order, exclusive SC_MAXIMIZE messages,
 *                 ddraw1 DeleteAttachedSurface flip-ring & complex-chain refcounts)
 */
#define COBJMACROS
#define CONST_VTABLE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <urlmon.h>
#include <ddraw.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- wshom.ocx GUIDs & minimal C vtables ---- */
static const CLSID CLSID_WshShell_t    = { 0x72C24DD5, 0xD70A, 0x438B, { 0x8A,0x42,0x98,0x42,0x4B,0x88,0xAF,0xB8 } };
static const IID   IID_IWshShell3_t    = { 0x41904400, 0xBE18, 0x11D3, { 0xA2,0x8B,0x00,0x10,0x4B,0xD3,0x50,0x90 } };
static const IID   IID_IWshShortcut_t  = { 0xF935DC23, 0x1CF0, 0x11D0, { 0xAD,0xB9,0x00,0xC0,0x4F,0xD5,0x8A,0x0B } };
static const CLSID CLSID_ITSProtocol_t = { 0x9D148291, 0xB9C8, 0x11D0, { 0xA4,0xCC,0x00,0x00,0xF8,0x01,0x49,0xF6 } };

typedef struct IWshCollection_t IWshCollection_t;
typedef struct IWshCollectionVtbl_t {
    HRESULT (WINAPI *QueryInterface)(IWshCollection_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWshCollection_t *);
    ULONG   (WINAPI *Release)(IWshCollection_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWshCollection_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWshCollection_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IWshCollection_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWshCollection_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *Item)(IWshCollection_t *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Count)(IWshCollection_t *, LONG *);
    HRESULT (WINAPI *get_length)(IWshCollection_t *, LONG *);
    HRESULT (WINAPI *_NewEnum)(IWshCollection_t *, IUnknown **);
} IWshCollectionVtbl_t;
struct IWshCollection_t { const IWshCollectionVtbl_t *lpVtbl; };

typedef struct IWshShortcut_t IWshShortcut_t;
typedef struct IWshShortcutVtbl_t {
    HRESULT (WINAPI *QueryInterface)(IWshShortcut_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWshShortcut_t *);
    ULONG   (WINAPI *Release)(IWshShortcut_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWshShortcut_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWshShortcut_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IWshShortcut_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWshShortcut_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_FullName)(IWshShortcut_t *, BSTR *);
    HRESULT (WINAPI *get_Arguments)(IWshShortcut_t *, BSTR *);
    HRESULT (WINAPI *put_Arguments)(IWshShortcut_t *, BSTR);
    HRESULT (WINAPI *get_Description)(IWshShortcut_t *, BSTR *);
    HRESULT (WINAPI *put_Description)(IWshShortcut_t *, BSTR);
    HRESULT (WINAPI *get_Hotkey)(IWshShortcut_t *, BSTR *);
    HRESULT (WINAPI *put_Hotkey)(IWshShortcut_t *, BSTR);
    HRESULT (WINAPI *get_IconLocation)(IWshShortcut_t *, BSTR *);
    HRESULT (WINAPI *put_IconLocation)(IWshShortcut_t *, BSTR);
    HRESULT (WINAPI *put_RelativePath)(IWshShortcut_t *, BSTR);
    HRESULT (WINAPI *get_TargetPath)(IWshShortcut_t *, BSTR *);
    HRESULT (WINAPI *put_TargetPath)(IWshShortcut_t *, BSTR);
    HRESULT (WINAPI *get_WindowStyle)(IWshShortcut_t *, int *);
    HRESULT (WINAPI *put_WindowStyle)(IWshShortcut_t *, int);
    HRESULT (WINAPI *get_WorkingDirectory)(IWshShortcut_t *, BSTR *);
    HRESULT (WINAPI *put_WorkingDirectory)(IWshShortcut_t *, BSTR);
    HRESULT (WINAPI *Load)(IWshShortcut_t *, BSTR);
    HRESULT (WINAPI *Save)(IWshShortcut_t *);
} IWshShortcutVtbl_t;
struct IWshShortcut_t { const IWshShortcutVtbl_t *lpVtbl; };

typedef struct IWshShell3_t IWshShell3_t;
typedef struct IWshShell3Vtbl_t {
    HRESULT (WINAPI *QueryInterface)(IWshShell3_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWshShell3_t *);
    ULONG   (WINAPI *Release)(IWshShell3_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWshShell3_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWshShell3_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IWshShell3_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWshShell3_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_SpecialFolders)(IWshShell3_t *, IWshCollection_t **);
    HRESULT (WINAPI *get_Environment)(IWshShell3_t *, VARIANT *, IDispatch **);
    HRESULT (WINAPI *Run)(IWshShell3_t *, BSTR, VARIANT *, VARIANT *, int *);
    HRESULT (WINAPI *Popup)(IWshShell3_t *, BSTR, VARIANT *, VARIANT *, VARIANT *, int *);
    HRESULT (WINAPI *CreateShortcut)(IWshShell3_t *, BSTR, IDispatch **);
    HRESULT (WINAPI *ExpandEnvironmentStrings)(IWshShell3_t *, BSTR, BSTR *);
    HRESULT (WINAPI *RegRead)(IWshShell3_t *, BSTR, VARIANT *);
    HRESULT (WINAPI *RegWrite)(IWshShell3_t *, BSTR, VARIANT *, VARIANT *);
    HRESULT (WINAPI *RegDelete)(IWshShell3_t *, BSTR);
    HRESULT (WINAPI *LogEvent)(IWshShell3_t *, VARIANT *, BSTR, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *AppActivate)(IWshShell3_t *, VARIANT *, VARIANT *, VARIANT_BOOL *);
    HRESULT (WINAPI *SendKeys)(IWshShell3_t *, BSTR, VARIANT *);
    HRESULT (WINAPI *Exec)(IWshShell3_t *, BSTR, IDispatch **);
    HRESULT (WINAPI *get_CurrentDirectory)(IWshShell3_t *, BSTR *);
    HRESULT (WINAPI *put_CurrentDirectory)(IWshShell3_t *, BSTR);
} IWshShell3Vtbl_t;
struct IWshShell3_t { const IWshShell3Vtbl_t *lpVtbl; };

static void test_wshom(void)
{
    IWshShell3_t *sh3 = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WshShell_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWshShell3_t, (void **)&sh3);
    CHECK(hr == S_OK && sh3 != NULL, "CoCreateInstance WshShell hr=0x%08lx", (unsigned long)hr);
    if (!sh3) return;

    /* 1. IWshCollection::Invoke(DISPID_VALUE, DISPATCH_PROPERTYGET) -> DISP_E_MEMBERNOTFOUND */
    IWshCollection_t *coll = NULL;
    hr = sh3->lpVtbl->get_SpecialFolders(sh3, &coll);
    CHECK(hr == S_OK && coll != NULL, "get_SpecialFolders hr=0x%08lx", (unsigned long)hr);
    if (coll) {
        VARIANT arg, res;
        VariantInit(&arg); VariantInit(&res);
        V_VT(&arg) = VT_BSTR; V_BSTR(&arg) = SysAllocString(L"Desktop");
        DISPPARAMS dp = { &arg, NULL, 1, 0 };
        EXCEPINFO ei = { 0 };
        UINT err = 0;
        hr = coll->lpVtbl->Invoke(coll, DISPID_VALUE, &IID_NULL, 1033, DISPATCH_PROPERTYGET, &dp, &res, &ei, &err);
        CHECK(hr == DISP_E_MEMBERNOTFOUND, "WshCollection Invoke PROPERTYGET hr=0x%08lx", (unsigned long)hr);
        hr = coll->lpVtbl->Invoke(coll, DISPID_VALUE, &IID_NULL, 1033, DISPATCH_METHOD, &dp, &res, &ei, &err);
        CHECK(hr == S_OK && V_VT(&res) == VT_BSTR, "WshCollection Invoke METHOD hr=0x%08lx vt=%u", (unsigned long)hr, V_VT(&res));
        VariantClear(&res);
        VariantClear(&arg);
        coll->lpVtbl->Release(coll);
    }

    /* 2. Run() validation and exit code propagation */
    VARIANT style, opt, wait;
    VariantInit(&style); VariantInit(&opt); VariantInit(&wait);
    V_VT(&style) = VT_I2; V_I2(&style) = 0;
    V_VT(&opt) = VT_ERROR; V_ERROR(&opt) = DISP_E_PARAMNOTFOUND;
    BSTR cmd = SysAllocString(L"cmd.exe");
    int retval = 10;
    CHECK(sh3->lpVtbl->Run(sh3, cmd, &style, &opt, NULL) == E_POINTER, "Run NULL out");
    CHECK(sh3->lpVtbl->Run(sh3, cmd, NULL, &opt, &retval) == E_POINTER && retval == 10, "Run NULL style retval=%d", retval);
    CHECK(sh3->lpVtbl->Run(sh3, cmd, &style, NULL, &retval) == E_POINTER && retval == 10, "Run NULL wait retval=%d", retval);
    V_VT(&wait) = VT_ERROR; V_ERROR(&wait) = 0;
    CHECK(sh3->lpVtbl->Run(sh3, cmd, &style, &wait, &retval) == DISP_E_TYPEMISMATCH && retval == 10, "Run bad VT_ERROR retval=%d", retval);
    SysFreeString(cmd);

    V_VT(&wait) = VT_BOOL; V_BOOL(&wait) = VARIANT_TRUE;
    cmd = SysAllocString(L"cmd.exe /c rd /s /q c:\\nosuchdir_w1385");
    retval = -1;
    hr = sh3->lpVtbl->Run(sh3, cmd, &opt, &wait, &retval);
    CHECK(hr == S_OK && retval == ERROR_FILE_NOT_FOUND, "Run cmd rd hr=0x%08lx retval=%d", (unsigned long)hr, retval);
    SysFreeString(cmd);

    cmd = SysAllocString(L"\"cmd.exe \" /c rd /s /q c:\\nosuchdir_w1385");
    retval = -1;
    hr = sh3->lpVtbl->Run(sh3, cmd, &style, &wait, &retval);
    CHECK(hr == S_OK && retval == ERROR_FILE_NOT_FOUND, "Run quoted trailing-space cmd rd hr=0x%08lx retval=%d", (unsigned long)hr, retval);
    SysFreeString(cmd);

    /* 3. put_CurrentDirectory error code */
    BSTR badd = SysAllocString(L"deadparrot_w1385");
    hr = sh3->lpVtbl->put_CurrentDirectory(sh3, badd);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), "put_CurrentDirectory hr=0x%08lx", (unsigned long)hr);
    SysFreeString(badd);

    /* 4. Exec validation and execution */
    IDispatch *shexec = NULL;
    CHECK(sh3->lpVtbl->Exec(sh3, NULL, &shexec) == DISP_E_EXCEPTION, "Exec NULL cmd");
    cmd = SysAllocString(L"%deadbeaf_w1385% /c echo test");
    CHECK(sh3->lpVtbl->Exec(sh3, cmd, &shexec) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), "Exec bad cmd");
    SysFreeString(cmd);
    cmd = SysAllocString(L"%ComSpec% /c echo test");
    hr = sh3->lpVtbl->Exec(sh3, cmd, &shexec);
    CHECK(hr == S_OK && shexec != NULL, "Exec ComSpec hr=0x%08lx", (unsigned long)hr);
    if (shexec) IDispatch_Release(shexec);
    SysFreeString(cmd);

    /* 5. RegRead & RegWrite */
    VARIANT val, typ;
    VariantInit(&val); V_VT(&val) = VT_I2;
    CHECK(sh3->lpVtbl->RegRead(sh3, NULL, &val) == E_POINTER && V_VT(&val) == VT_I2, "RegRead NULL name");
    BSTR rbad = SysAllocString(L"HKEY_CURRENT_USERa");
    CHECK(sh3->lpVtbl->RegRead(sh3, rbad, &val) == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND), "RegRead bad root");
    SysFreeString(rbad);

    HKEY hkey = NULL;
    CHECK(RegCreateKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest\\Wave1385", &hkey) == 0, "RegCreateKeyA");
    if (hkey) {
        CHECK(RegSetValueExA(hkey, "embnul", 0, REG_SZ, (const BYTE *)"foobar\0f", 9) == 0, "RegSetValueExA");
        BSTR rn = SysAllocString(L"HKEY_CURRENT_USER\\Software\\TitaniaTest\\Wave1385\\embnul");
        VariantInit(&val);
        hr = sh3->lpVtbl->RegRead(sh3, rn, &val);
        CHECK(hr == S_OK && V_VT(&val) == VT_BSTR && SysStringLen(V_BSTR(&val)) == 6 && wcscmp(V_BSTR(&val), L"foobar") == 0,
              "RegRead embnul hr=0x%08lx len=%u", (unsigned long)hr, V_VT(&val) == VT_BSTR ? SysStringLen(V_BSTR(&val)) : 0u);
        VariantClear(&val);
        SysFreeString(rn);

        BSTR wn = SysAllocString(L"HKEY_CURRENT_USER\\Software\\TitaniaTest\\Wave1385\\defsz");
        VariantInit(&val); VariantInit(&typ);
        CHECK(sh3->lpVtbl->RegWrite(sh3, NULL, NULL, NULL) == E_POINTER, "RegWrite NULL all");
        CHECK(sh3->lpVtbl->RegWrite(sh3, wn, &val, NULL) == E_POINTER, "RegWrite NULL type");
        CHECK(sh3->lpVtbl->RegWrite(sh3, wn, &val, &typ) == E_INVALIDARG, "RegWrite VT_EMPTY type");
        V_VT(&val) = VT_I4; V_I4(&val) = 42;
        hr = sh3->lpVtbl->RegWrite(sh3, wn, &val, &opt);
        DWORD rtype = REG_NONE;
        CHECK(hr == S_OK && RegQueryValueExA(hkey, "defsz", NULL, &rtype, NULL, NULL) == 0 && rtype == REG_SZ,
              "RegWrite default type hr=0x%08lx rtype=%lu", (unsigned long)hr, (unsigned long)rtype);
        SysFreeString(wn);
        RegCloseKey(hkey);
        RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest\\Wave1385");
    }

    /* 6. Popup validation and timeout */
    BSTR ptxt = SysAllocString(L"Hello");
    int btn = 123;
    CHECK(sh3->lpVtbl->Popup(sh3, NULL, NULL, NULL, NULL, &btn) == E_POINTER && btn == 123, "Popup NULL all");
    CHECK(sh3->lpVtbl->Popup(sh3, ptxt, NULL, NULL, NULL, &btn) == E_POINTER && btn == 123, "Popup NULL opts");
    VARIANT tmo, mbtype;
    VariantInit(&tmo); VariantInit(&mbtype);
    V_VT(&tmo) = VT_I2; V_I2(&tmo) = 1;
    V_VT(&mbtype) = VT_I2; V_I2(&mbtype) = 1;
    hr = sh3->lpVtbl->Popup(sh3, ptxt, &tmo, &opt, &mbtype, &btn);
    CHECK(hr == S_OK && btn == -1, "Popup timeout hr=0x%08lx btn=%d", (unsigned long)hr, btn);
    SysFreeString(ptxt);

    /* 7. WshShortcut TargetPath canonicalization + Save/reload */
    WCHAR tmpdir[MAX_PATH], lnkpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(lnkpath, L"%sw1385_test.lnk", tmpdir);
    DeleteFileW(lnkpath);
    BSTR blnk = SysAllocString(lnkpath);
    IDispatch *disp = NULL;
    hr = sh3->lpVtbl->CreateShortcut(sh3, blnk, &disp);
    CHECK(hr == S_OK && disp != NULL, "CreateShortcut hr=0x%08lx", (unsigned long)hr);
    if (disp) {
        IWshShortcut_t *sc = NULL;
        hr = IDispatch_QueryInterface(disp, &IID_IWshShortcut_t, (void **)&sc);
        IDispatch_Release(disp);
        CHECK(hr == S_OK && sc != NULL, "QI IWshShortcut hr=0x%08lx", (unsigned long)hr);
        if (sc) {
            BSTR raw = SysAllocString(L"C:\\missing\\\\//q//");
            CHECK(sc->lpVtbl->put_TargetPath(sc, raw) == S_OK, "put_TargetPath");
            SysFreeString(raw);
            BSTR got = NULL;
            CHECK(sc->lpVtbl->get_TargetPath(sc, &got) == S_OK && got && wcscmp(got, L"C:\\missing\\q") == 0,
                  "get_TargetPath canonicalized");
            if (got) SysFreeString(got);
            CHECK(sc->lpVtbl->Save(sc) == S_OK, "WshShortcut Save");
            sc->lpVtbl->Release(sc);
        }
    }
    disp = NULL;
    hr = sh3->lpVtbl->CreateShortcut(sh3, blnk, &disp);
    CHECK(hr == S_OK && disp != NULL, "CreateShortcut reload hr=0x%08lx", (unsigned long)hr);
    if (disp) {
        IWshShortcut_t *sc = NULL;
        if (IDispatch_QueryInterface(disp, &IID_IWshShortcut_t, (void **)&sc) == S_OK && sc) {
            BSTR got = NULL;
            CHECK(sc->lpVtbl->get_TargetPath(sc, &got) == S_OK && got && wcscmp(got, L"C:\\missing\\q") == 0,
                  "get_TargetPath after reload");
            if (got) SysFreeString(got);
            sc->lpVtbl->Release(sc);
        }
        IDispatch_Release(disp);
    }
    DeleteFileW(lnkpath);
    SysFreeString(blnk);
    sh3->lpVtbl->Release(sh3);
}

/* ---- Minimal ITSF/ITSP/PMGL CHM builder for itss:protocol tests ---- */
static void put_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static size_t put_encint(uint8_t *p, uint64_t v)
{
    uint8_t tmp[10];
    size_t n = 0;
    tmp[n++] = (uint8_t)(v & 0x7F);
    while ((v >>= 7) != 0) tmp[n++] = (uint8_t)((v & 0x7F) | 0x80);
    for (size_t i = 0; i < n; i++) p[i] = tmp[n - 1 - i];
    return n;
}

static BOOL write_test_chm(const WCHAR *path)
{
    /* ITSF (96) + sec0 (24) + ITSP (84) + PMGL (4096) + payload "<html></html>" (13) */
    const uint64_t sec0_off = 96, sec0_len = 24;
    const uint64_t sec1_off = 120, sec1_len = 84 + 4096;
    const uint64_t content_off = sec1_off + sec1_len;
    const char payload[] = "<html></html>";
    const size_t total = (size_t)content_off + 13;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf) return FALSE;

    memcpy(buf, "ITSF", 4);
    put_u32(buf + 4, 3);
    put_u32(buf + 8, 96);
    put_u64(buf + 56, sec0_off);
    put_u64(buf + 64, sec0_len);
    put_u64(buf + 72, sec1_off);
    put_u64(buf + 80, sec1_len);
    put_u64(buf + 88, content_off);

    uint8_t *dir = buf + sec1_off;
    memcpy(dir, "ITSP", 4);
    put_u32(dir + 4, 1);
    put_u32(dir + 8, 84);
    put_u32(dir + 16, 4096);

    uint8_t *pmgl = dir + 84;
    memcpy(pmgl, "PMGL", 4);
    uint8_t *q = pmgl + 20;
    const char *ename = "/hello.html";
    size_t elen = strlen(ename);
    q += put_encint(q, elen);
    memcpy(q, ename, elen); q += elen;
    q += put_encint(q, 0);   /* section 0 (uncompressed) */
    q += put_encint(q, 0);   /* offset 0 */
    q += put_encint(q, 13);  /* size 13 */
    put_u32(pmgl + 4, (uint32_t)(4096 - (q - pmgl)));

    memcpy(buf + content_off, payload, 13);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    BOOL ok = hf != INVALID_HANDLE_VALUE && WriteFile(hf, buf, (DWORD)total, &wr, NULL) && wr == (DWORD)total;
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    free(buf);
    return ok;
}

/* Build a real 2-frame LZXC section-1 CHM (frame_len=4096, reset_interval=2 frames=8192 bytes,
 * frame 0 = 4096 'A's with E8=0 + btype=3, frame 1 = 13-byte "<html></html>" continuing LZX state
 * with no E8 bit) — or a malformed CHM (frame_len=16) when malformed != 0. */
static BOOL write_lzx_test_chm(const WCHAR *path, BOOL malformed)
{
    const uint64_t sec0_off = 96, sec0_len = 24;
    const uint64_t sec1_off = 120, sec1_len = 84 + 4096;
    const uint64_t content_off = sec1_off + sec1_len;
    const size_t ctrl_off = 0, ctrl_sz = 28;
    const size_t rt_off = 32, rt_sz = 40 + 16; /* 2 ResetTable entries */
    const size_t f0_sz = 4 + 12 + 4096;        /* 4112 bytes */
    const size_t f1_sz = 4 + 12 + 13 + 1;      /* 30 bytes (odd block_size=13 + 1 pad byte) */
    const size_t ct_off = 96, ct_sz = f0_sz + f1_sz;
    const size_t total = (size_t)content_off + ct_off + ct_sz;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf) return FALSE;

    memcpy(buf, "ITSF", 4);
    put_u32(buf + 4, 3);
    put_u32(buf + 8, 96);
    put_u64(buf + 56, sec0_off);
    put_u64(buf + 64, sec0_len);
    put_u64(buf + 72, sec1_off);
    put_u64(buf + 80, sec1_len);
    put_u64(buf + 88, content_off);

    uint8_t *dir = buf + sec1_off;
    memcpy(dir, "ITSP", 4);
    put_u32(dir + 4, 1);
    put_u32(dir + 8, 84);
    put_u32(dir + 16, 4096);

    uint8_t *pmgl = dir + 84;
    memcpy(pmgl, "PMGL", 4);
    uint8_t *q = pmgl + 20;
    struct { const char *name; uint64_t sec, off, sz; } ents[] = {
        { "/lzx.html", 1, 4096, 13 },
        { "::DataSpace/Storage/MSCompressed/Content", 0, ct_off, ct_sz },
        { "::DataSpace/Storage/MSCompressed/ControlData", 0, ctrl_off, ctrl_sz },
        { "::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable", 0, rt_off, rt_sz },
    };
    for (size_t i = 0; i < sizeof(ents) / sizeof(ents[0]); i++) {
        size_t nl = strlen(ents[i].name);
        q += put_encint(q, nl);
        memcpy(q, ents[i].name, nl); q += nl;
        q += put_encint(q, ents[i].sec);
        q += put_encint(q, ents[i].off);
        q += put_encint(q, ents[i].sz);
    }
    put_u32(pmgl + 4, (uint32_t)(4096 - (q - pmgl)));

    /* ControlData: ver=1, reset_interval=8192 bytes (2 frames of 4096), window=32768 */
    uint8_t *cd = buf + content_off + ctrl_off;
    put_u32(cd + 0, 6);
    memcpy(cd + 4, "LZXC", 4);
    put_u32(cd + 8, 1);
    put_u32(cd + 12, 8192);
    put_u32(cd + 16, 32768);
    put_u32(cd + 20, 1);

    /* ResetTable: 2 entries, uncomp_len=4109, frame_len=4096 (or 16 when malformed) */
    uint8_t *rt = buf + content_off + rt_off;
    put_u32(rt + 0, 2);
    put_u32(rt + 4, 2);
    put_u32(rt + 8, 8);
    put_u32(rt + 12, 40);
    put_u64(rt + 16, 4096 + 13);
    put_u64(rt + 24, ct_sz);
    put_u64(rt + 32, malformed ? 16 : 4096);
    put_u64(rt + 40, 0);
    put_u64(rt + 48, f0_sz);

    /* LZX Frame 0: e8=0 (1b) | btype=3 (3b) | size=4096 (24b) -> 0x3001, 0x0000; R0..R2=1; 4096 'A's */
    uint8_t *f0 = buf + content_off + ct_off;
    f0[0] = 0x01; f0[1] = 0x30; f0[2] = 0x00; f0[3] = 0x00;
    put_u32(f0 + 4, 1); put_u32(f0 + 8, 1); put_u32(f0 + 12, 1);
    memset(f0 + 16, 'A', 4096);

    /* LZX Frame 1 (no E8 bit; continues frame 0 state): btype=3 (3b) | size=13 (24b) -> 0x6000, 0x01A0; R0..R2=1; payload */
    uint8_t *f1 = f0 + f0_sz;
    f1[0] = 0x00; f1[1] = 0x60; f1[2] = 0xA0; f1[3] = 0x01;
    put_u32(f1 + 4, 1); put_u32(f1 + 8, 1); put_u32(f1 + 12, 1);
    memcpy(f1 + 16, "<html></html>", 13);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    BOOL ok = hf != INVALID_HANDLE_VALUE && WriteFile(hf, buf, (DWORD)total, &wr, NULL) && wr == (DWORD)total;
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    free(buf);
    return ok;
}

typedef struct {
    IInternetProtocolSink iface;
    IInternetProtocol *proto_for_sync_read;
    int got_sending, got_mime, got_data, got_begindl, got_result;
    HRESULT last_hr;
    WCHAR last_req[64];
    WCHAR last_mime[64];
    DWORD last_bscf;
    char sync_buf[32];
    ULONG sync_cb;
} TestSink;

static HRESULT WINAPI sink_qi(IInternetProtocolSink *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetProtocolSink)) { *o = i; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sink_addref(IInternetProtocolSink *i) { (void)i; return 2; }
static ULONG WINAPI sink_rel(IInternetProtocolSink *i) { (void)i; return 1; }
static HRESULT WINAPI sink_switch(IInternetProtocolSink *i, PROTOCOLDATA *d) { (void)i; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI sink_progress(IInternetProtocolSink *i, ULONG code, LPCWSTR text)
{
    TestSink *s = (TestSink *)i;
    if (code == BINDSTATUS_SENDINGREQUEST) { s->got_sending++; if (text) lstrcpynW(s->last_req, text, 64); }
    else if (code == BINDSTATUS_MIMETYPEAVAILABLE) { s->got_mime++; if (text) lstrcpynW(s->last_mime, text, 64); }
    else if (code == BINDSTATUS_BEGINDOWNLOADDATA) { s->got_begindl++; CHECK(text == NULL, "BEGINDOWNLOADDATA text!=NULL"); }
    return S_OK;
}
static HRESULT WINAPI sink_data(IInternetProtocolSink *i, DWORD bscf, ULONG prog, ULONG pmax)
{
    TestSink *s = (TestSink *)i;
    s->got_data++;
    s->last_bscf = bscf;
    CHECK(prog == pmax, "ReportData prog=%lu pmax=%lu", (unsigned long)prog, (unsigned long)pmax);
    if (s->proto_for_sync_read) {
        HRESULT hr = IInternetProtocol_Read(s->proto_for_sync_read, s->sync_buf, sizeof(s->sync_buf), &s->sync_cb);
        CHECK(hr == S_OK && s->sync_cb == 13 && memcmp(s->sync_buf, "<html></html>", 13) == 0,
              "sync Read hr=0x%08lx cb=%lu", (unsigned long)hr, (unsigned long)s->sync_cb);
    }
    return S_OK;
}
static HRESULT WINAPI sink_result(IInternetProtocolSink *i, HRESULT hr, DWORD err, LPCWSTR txt)
{
    TestSink *s = (TestSink *)i;
    s->got_result++;
    s->last_hr = hr;
    CHECK(err == 0 && txt == NULL, "ReportResult err=%lu txt=%p", (unsigned long)err, (const void *)txt);
    return S_OK;
}
static const IInternetProtocolSinkVtbl g_sink_vtbl = {
    sink_qi, sink_addref, sink_rel, sink_switch, sink_progress, sink_data, sink_result
};

typedef struct { IInternetBindInfo iface; int called; } TestBindInfo;
static HRESULT WINAPI bi_qi(IInternetBindInfo *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetBindInfo)) { *o = i; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bi_addref(IInternetBindInfo *i) { (void)i; return 2; }
static ULONG WINAPI bi_rel(IInternetBindInfo *i) { (void)i; return 1; }
static HRESULT WINAPI bi_get(IInternetBindInfo *i, DWORD *bf, BINDINFO *bi)
{
    TestBindInfo *b = (TestBindInfo *)i;
    b->called++;
    CHECK(bf != NULL && *bf == 0 && bi != NULL && bi->cbSize == sizeof(BINDINFO),
          "GetBindInfo cbSize=%lu expected %u", bi ? (unsigned long)bi->cbSize : 0ul, (unsigned)sizeof(BINDINFO));
    return S_OK;
}
static HRESULT WINAPI bi_str(IInternetBindInfo *i, ULONG t, LPOLESTR *s, ULONG c, ULONG *f) { (void)i;(void)t;(void)s;(void)c;(void)f; return E_NOTIMPL; }
static const IInternetBindInfoVtbl g_bi_vtbl = { bi_qi, bi_addref, bi_rel, bi_get, bi_str };

static void test_itss(void)
{
    IInternetProtocol *proto = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ITSProtocol_t, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&proto);
    CHECK(hr == S_OK && proto != NULL, "CoCreateInstance ITSProtocol hr=0x%08lx", (unsigned long)hr);
    if (!proto) return;

    IInternetProtocolInfo *info = NULL;
    hr = IInternetProtocol_QueryInterface(proto, &IID_IInternetProtocolInfo, (void **)&info);
    CHECK(hr == S_OK && info != NULL, "QI IInternetProtocolInfo hr=0x%08lx", (unsigned long)hr);
    if (info) {
        WCHAR buf[256];
        DWORD sz = 0xdeadbeef;
        memset(buf, 0xfe, sizeof(buf));
        hr = IInternetProtocolInfo_CombineUrl(info, L"its:test.chm::/blank.html", L"te:t.html", 0, buf, 256, &sz, 0);
        CHECK(hr == STG_E_INVALIDNAME && sz == 0xdeadbeef && buf[0] == 0xfefe, "CombineUrl colon rel hr=0x%08lx", (unsigned long)hr);

        hr = IInternetProtocolInfo_CombineUrl(info, L"test.html", L"test.chm::/t.html", 0, buf, 256, &sz, 0);
        CHECK(hr == (HRESULT)0x80041001 && sz == 0xdeadbeef, "CombineUrl no-schema hr=0x%08lx", (unsigned long)hr);

        hr = IInternetProtocolInfo_CombineUrl(info, L"xxx:test.chm::/a.html", L"b.html", 0, buf, 256, &sz, 0);
        CHECK(hr == INET_E_USE_DEFAULT_PROTOCOLHANDLER && sz == 0xdeadbeef, "CombineUrl unknown schema hr=0x%08lx", (unsigned long)hr);

        hr = IInternetProtocolInfo_CombineUrl(info, L"its:test.chm::/dir/blank.html", L"/test.html#f", 0, buf, 256, &sz, 0);
        CHECK(hr == S_OK && wcscmp(buf, L"its:test.chm::/test.html#f") == 0 && sz == 27, "CombineUrl /root hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)sz);

        hr = IInternetProtocolInfo_CombineUrl(info, L"its:test.chm::/blank.html#h", L"#frag", 0, buf, 256, &sz, 0);
        CHECK(hr == S_OK && wcscmp(buf, L"its:test.chm::/blank.html#h#frag") == 0, "CombineUrl #frag");

        hr = IInternetProtocolInfo_CombineUrl(info, L"its:test.chm::blank.html", L"test.html", 0, buf, 256, &sz, 0);
        CHECK(hr == S_OK && wcscmp(buf, L"its:test.chm::blank.htmltest.html") == 0, "CombineUrl no-slash");

        memset(buf, 0xfe, sizeof(buf));
        hr = IInternetProtocolInfo_CombineUrl(info, L"its:test.chm::/blank.html", L"test.html", 0, buf, 1, &sz, 0);
        CHECK(hr == E_OUTOFMEMORY && sz == 25 && buf[0] == 0xfefe, "CombineUrl E_OUTOFMEMORY hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)sz);
        IInternetProtocolInfo_Release(info);
    }

    /* Read before Start -> INET_E_DATA_NOT_AVAILABLE without modifying cb */
    BYTE rbuf[64];
    ULONG cb = 0xdeadbeef;
    hr = IInternetProtocol_Read(proto, rbuf, sizeof(rbuf), &cb);
    CHECK(hr == INET_E_DATA_NOT_AVAILABLE && cb == 0xdeadbeef, "Read before Start hr=0x%08lx cb=0x%lx", (unsigned long)hr, (unsigned long)cb);

    TestSink sink = { { &g_sink_vtbl }, NULL, 0, 0, 0, 0, 0, 0, { 0 }, { 0 }, 0, { 0 }, 0 };
    TestBindInfo bi = { { &g_bi_vtbl }, 0 };

    /* Unknown scheme -> INET_E_USE_DEFAULT_PROTOCOLHANDLER, no sink/bindinfo calls */
    hr = IInternetProtocol_Start(proto, L"file:test.chm::/hello.html", &sink.iface, &bi.iface, 0, 0);
    CHECK(hr == INET_E_USE_DEFAULT_PROTOCOLHANDLER && bi.called == 0 && sink.got_result == 0,
          "Start file: hr=0x%08lx bi=%d res=%d", (unsigned long)hr, bi.called, sink.got_result);

    /* Missing :: -> STG_E_FILENOTFOUND with GetBindInfo + ReportResult */
    hr = IInternetProtocol_Start(proto, L"its:test.chm/hello.html", &sink.iface, &bi.iface, 0, 0);
    CHECK(hr == STG_E_FILENOTFOUND && bi.called == 1 && sink.got_result == 1 && sink.last_hr == STG_E_FILENOTFOUND,
          "Start no-:: hr=0x%08lx bi=%d res=%d", (unsigned long)hr, bi.called, sink.got_result);

    /* Real CHM extraction with %XX unescape + dir/.. normalization + sync Read + Lock/Terminate/Read */
    WCHAR tmpdir[MAX_PATH], chmpath[MAX_PATH], url[MAX_PATH + 64];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(chmpath, L"%sw1385_test.chm", tmpdir);
    CHECK(write_test_chm(chmpath), "write_test_chm");
    wsprintfW(url, L"mS-iTs:%s::/dir/../%%68ello.html", chmpath);

    memset(&sink, 0, sizeof(sink)); sink.iface.lpVtbl = &g_sink_vtbl;
    bi.called = 0;
    hr = IInternetProtocol_Start(proto, url, &sink.iface, &bi.iface, 0, 0);
    CHECK(hr == S_OK && bi.called == 1 && sink.got_sending == 1 && sink.got_mime == 1 &&
          sink.got_data == 1 && sink.got_begindl == 1 && sink.got_result == 1 &&
          wcscmp(sink.last_req, L"hello.html") == 0 && wcscmp(sink.last_mime, L"text/html") == 0 &&
          sink.last_bscf == (BSCF_FIRSTDATANOTIFICATION | BSCF_DATAFULLYAVAILABLE),
          "Start valid CHM hr=0x%08lx req=%ls mime=%ls bscf=0x%lx",
          (unsigned long)hr, sink.last_req, sink.last_mime, (unsigned long)sink.last_bscf);

    CHECK(IInternetProtocol_LockRequest(proto, 0) == S_OK, "LockRequest");
    CHECK(IInternetProtocol_Terminate(proto, 0) == S_OK, "Terminate");
    CHECK(IInternetProtocol_Read(proto, rbuf, 2, &cb) == S_OK && cb == 2 && memcmp(rbuf, "<h", 2) == 0, "Read 2 bytes");
    CHECK(IInternetProtocol_UnlockRequest(proto) == S_OK, "UnlockRequest");
    CHECK(IInternetProtocol_Read(proto, rbuf, sizeof(rbuf), &cb) == S_OK && cb == 11 && memcmp(rbuf, "tml></html>", 11) == 0, "Read 11 bytes");
    CHECK(IInternetProtocol_Read(proto, rbuf, sizeof(rbuf), &cb) == S_FALSE && cb == 0, "Read EOF");

    /* Synchronous Read inside ReportData */
    memset(&sink, 0, sizeof(sink)); sink.iface.lpVtbl = &g_sink_vtbl; sink.proto_for_sync_read = proto;
    hr = IInternetProtocol_Start(proto, url, &sink.iface, &bi.iface, 0, 0);
    CHECK(hr == S_OK && sink.sync_cb == 13, "Start sync Read hr=0x%08lx sync_cb=%lu", (unsigned long)hr, (unsigned long)sink.sync_cb);

    /* Multi-frame LZX section-1 extraction (reset_interval=2 frames, entry in frame 1) + malformed CHM rejection */
    WCHAR lzxchm[MAX_PATH], badchm[MAX_PATH], lzxurl[MAX_PATH + 64], badurl[MAX_PATH + 64];
    wsprintfW(lzxchm, L"%sw1385_lzx.chm", tmpdir);
    wsprintfW(badchm, L"%sw1385_bad.chm", tmpdir);
    CHECK(write_lzx_test_chm(lzxchm, FALSE), "write_lzx_test_chm valid");
    CHECK(write_lzx_test_chm(badchm, TRUE), "write_lzx_test_chm malformed");
    wsprintfW(lzxurl, L"its:%s::/lzx.html", lzxchm);
    wsprintfW(badurl, L"its:%s::/lzx.html", badchm);

    memset(&sink, 0, sizeof(sink)); sink.iface.lpVtbl = &g_sink_vtbl;
    hr = IInternetProtocol_Start(proto, lzxurl, &sink.iface, &bi.iface, 0, 0);
    CHECK(hr == S_OK && sink.got_result == 1 && sink.last_hr == S_OK, "Start LZX multi-frame hr=0x%08lx", (unsigned long)hr);
    cb = 0;
    CHECK(IInternetProtocol_Read(proto, rbuf, sizeof(rbuf), &cb) == S_OK && cb == 13 &&
          memcmp(rbuf, "<html></html>", 13) == 0, "Read LZX multi-frame cb=%lu", (unsigned long)cb);

    memset(&sink, 0, sizeof(sink)); sink.iface.lpVtbl = &g_sink_vtbl;
    hr = IInternetProtocol_Start(proto, badurl, &sink.iface, &bi.iface, 0, 0);
    CHECK(hr == STG_E_FILENOTFOUND && sink.got_result == 1 && sink.last_hr == STG_E_FILENOTFOUND,
          "Start malformed CHM hr=0x%08lx", (unsigned long)hr);

    DeleteFileW(lzxchm);
    DeleteFileW(badchm);
    DeleteFileW(chmpath);
    IInternetProtocol_Release(proto);
}

/* ---- DirectDraw tests ---- */
static const UINT *g_exp_msgs = NULL;
static LRESULT CALLBACK dd_msg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (g_exp_msgs && *g_exp_msgs && m == *g_exp_msgs) g_exp_msgs++;
    return DefWindowProcA(h, m, wp, lp);
}

static ULONG get_ref(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static void test_ddraw(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = dd_msg_proc;
    wc.lpszClassName = "w1385_dd_cls";
    RegisterClassA(&wc);

    /* 1. WS_MAXIMIZE | WS_CAPTION hidden window SetCooperativeLevel message order */
    HWND w = CreateWindowA("w1385_dd_cls", "w1385", WS_MAXIMIZE | WS_CAPTION, 0, 0, 640, 480, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "CreateWindowA");
    IDirectDraw *dd = NULL;
    HRESULT hr = DirectDrawCreate(NULL, &dd, NULL);
    CHECK(hr == DD_OK && dd != NULL, "DirectDrawCreate hr=0x%08lx", (unsigned long)hr);
    if (dd && w) {
        static const UINT coop_seq[] = {
            WM_WINDOWPOSCHANGING, WM_MOVE, WM_SIZE, WM_WINDOWPOSCHANGING, WM_ACTIVATE, WM_SETFOCUS, 0
        };
        g_exp_msgs = coop_seq;
        hr = IDirectDraw_SetCooperativeLevel(dd, w, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
        CHECK(hr == DD_OK && *g_exp_msgs == 0, "SetCooperativeLevel WS_MAXIMIZE hr=0x%08lx missing=0x%x",
              (unsigned long)hr, g_exp_msgs ? *g_exp_msgs : 0u);
        g_exp_msgs = NULL;

        /* 2. SC_MAXIMIZE on exclusive window emits WM_SYSCOMMAND -> WM_WINDOWPOSCHANGING -> WM_WINDOWPOSCHANGED -> WM_SIZE */
        static const UINT max_seq[] = {
            WM_SYSCOMMAND, WM_WINDOWPOSCHANGING, WM_WINDOWPOSCHANGED, WM_SIZE, 0
        };
        g_exp_msgs = max_seq;
        SendMessageA(w, WM_SYSCOMMAND, SC_MAXIMIZE, 0);
        CHECK(*g_exp_msgs == 0, "SC_MAXIMIZE missing=0x%x", g_exp_msgs ? *g_exp_msgs : 0u);
        g_exp_msgs = NULL;

        /* 3. Manual 3-surface flip ring DeleteAttachedSurface refcount quirk (ddraw1) */
        DDSURFACEDESC sd = { 0 };
        sd.dwSize = sizeof(sd);
        sd.dwFlags = DDSD_CAPS;
        sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
        IDirectDrawSurface *front = NULL, *bb1 = NULL, *bb2 = NULL;
        hr = IDirectDraw_CreateSurface(dd, &sd, &front, NULL);
        CHECK(hr == DD_OK && front != NULL, "CreateSurface primary hr=0x%08lx", (unsigned long)hr);
        if (front) {
            DDSURFACEDESC pdesc = { sizeof(pdesc) };
            IDirectDrawSurface_GetSurfaceDesc(front, &pdesc);
            memset(&sd, 0, sizeof(sd));
            sd.dwSize = sizeof(sd);
            sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
            sd.dwWidth = pdesc.dwWidth; sd.dwHeight = pdesc.dwHeight;
            sd.ddsCaps.dwCaps = DDSCAPS_BACKBUFFER | DDSCAPS_3DDEVICE;
            hr = IDirectDraw_CreateSurface(dd, &sd, &bb1, NULL);
            sd.ddsCaps.dwCaps = DDSCAPS_3DDEVICE;
            HRESULT hr2 = IDirectDraw_CreateSurface(dd, &sd, &bb2, NULL);
            CHECK(hr == DD_OK && hr2 == DD_OK && bb1 && bb2, "CreateSurface manual backbuffers");
            if (bb1 && bb2) {
                CHECK(IDirectDrawSurface_AddAttachedSurface(front, bb1) == DD_OK, "Attach front->bb1");
                CHECK(IDirectDrawSurface_AddAttachedSurface(bb1, bb2) == DD_OK, "Attach bb1->bb2");
                CHECK(get_ref((IUnknown *)front) == 1, "front ref before delete");
                CHECK(IDirectDrawSurface_DeleteAttachedSurface(bb1, 0, bb2) == DD_OK, "Delete bb1->bb2");
                CHECK(get_ref((IUnknown *)front) == 2, "front ref after delete=%lu", (unsigned long)get_ref((IUnknown *)front));
                ULONG r = IDirectDrawSurface_Release(front);
                CHECK(r == 1, "front first Release=%lu", (unsigned long)r);
                if (r) CHECK(IDirectDrawSurface_Release(front) == 0, "front second Release");
                CHECK(IDirectDrawSurface_Release(bb1) == 0, "bb1 Release");
                CHECK(IDirectDrawSurface_Release(bb2) == 0, "bb2 Release");
            } else {
                if (bb1) IDirectDrawSurface_Release(bb1);
                if (bb2) IDirectDrawSurface_Release(bb2);
                IDirectDrawSurface_Release(front);
            }
        }

        /* 4. Complex flip chain DeleteAttachedSurface refcount quirk (ddraw1) */
        memset(&sd, 0, sizeof(sd));
        sd.dwSize = sizeof(sd);
        sd.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT;
        sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_FLIP | DDSCAPS_COMPLEX;
        sd.dwBackBufferCount = 2;
        IDirectDrawSurface *s1 = NULL, *cb1 = NULL, *cb2 = NULL;
        hr = IDirectDraw_CreateSurface(dd, &sd, &s1, NULL);
        CHECK(hr == DD_OK && s1 != NULL, "CreateSurface complex hr=0x%08lx", (unsigned long)hr);
        if (s1) {
            DDSCAPS caps = { DDSCAPS_BACKBUFFER };
            hr = IDirectDrawSurface_GetAttachedSurface(s1, &caps, &cb1);
            CHECK(hr == DD_OK && cb1 != NULL, "GetAttachedSurface backbuffer");
            DDSURFACEDESC pdesc = { sizeof(pdesc) };
            IDirectDrawSurface_GetSurfaceDesc(s1, &pdesc);
            memset(&sd, 0, sizeof(sd));
            sd.dwSize = sizeof(sd);
            sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
            sd.dwWidth = pdesc.dwWidth; sd.dwHeight = pdesc.dwHeight;
            sd.ddsCaps.dwCaps = DDSCAPS_3DDEVICE;
            hr = IDirectDraw_CreateSurface(dd, &sd, &cb2, NULL);
            CHECK(hr == DD_OK && cb2 != NULL, "CreateSurface extra backbuffer");
            if (cb1 && cb2) {
                CHECK(IDirectDrawSurface_AddAttachedSurface(s1, cb2) == DD_OK, "Attach s1->cb2");
                CHECK(IDirectDrawSurface_DeleteAttachedSurface(s1, 0, cb2) == DD_OK, "Delete s1->cb2");
                CHECK(get_ref((IUnknown *)cb1) == 3, "cb1 ref after Delete(s1,cb2)=%lu", (unsigned long)get_ref((IUnknown *)cb1));
                CHECK(IDirectDrawSurface_AddAttachedSurface(cb1, cb2) == DD_OK, "Attach cb1->cb2");
                CHECK(IDirectDrawSurface_DeleteAttachedSurface(cb1, 0, cb2) == DD_OK, "Delete cb1->cb2");
                ULONG r = IDirectDrawSurface_Release(cb1);
                CHECK(r == 2, "cb1 Release=%lu", (unsigned long)r);
                if (r == 2) IDirectDrawSurface_Release(cb1);
                CHECK(IDirectDrawSurface_Release(s1) == 0, "s1 Release");
                CHECK(IDirectDrawSurface_Release(cb2) == 0, "cb2 Release");
            } else {
                if (cb1) IDirectDrawSurface_Release(cb1);
                if (cb2) IDirectDrawSurface_Release(cb2);
                IDirectDrawSurface_Release(s1);
            }
        }
        IDirectDraw_Release(dd);
    }
    if (w) DestroyWindow(w);
}

int main(void)
{
    CoInitialize(NULL);
    test_wshom();
    test_itss();
    test_ddraw();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "WAVE_1385_CONF_SCRIPT_XML FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1385_CONF_SCRIPT_XML OK\n");
    return 0;
}
