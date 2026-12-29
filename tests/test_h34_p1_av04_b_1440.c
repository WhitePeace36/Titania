/*
 * Bug Hunt 34 P1 H34-AV-04 (wave b) regression test:
 *   - src/oleaut32_ext.cpp:
 *       * OlePictureImpl::load_bytes_locked: try_vec_grow(raw_data, sz) before assign (small + large BMP reload via OleLoadPictureEx & IPersistStream::Load, <4-byte fail)
 *       * VarFormat / VarFormatFromTokens: safe bounded format probe & try_vec_grow/try_str_reserve (valid, NULL, PAGE_NOACCESS bad ptr, >32768-char overlong format)
 *       * CreateTypeLib2 / CreateTypeInfo2 / ITypeInfo: AddFuncDesc, SetFuncAndParamNames, GetNames, and >140 concurrent GetTypeAttr/GetFuncDesc/GetVarDesc across GCC unordered_set prime rehash boundaries (1->13->29->59->127)
 *   - src/p123_com_classes.cpp:
 *       * MsiRecord::StringData (short, empty, >8 KiB string) + >140 concurrent MsiRecordObj across LiveComMap unordered_map prime rehash boundaries
 *       * MsiSummaryInfo::Property (>1024-WCHAR string hitting ERROR_MORE_DATA growth path + int property + Persist)
 *       * MsiSession::Property (short & >4 KiB string hitting ERROR_MORE_DATA growth path)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <olectl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef HRESULT (WINAPI *pfn_CoInitializeEx)(void *, DWORD);
typedef void    (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, void **);
typedef HRESULT (WINAPI *pfn_CLSIDFromProgID)(LPCOLESTR, LPCLSID);
typedef HRESULT (WINAPI *pfn_CreateStreamOnHGlobal)(HGLOBAL, BOOL, LPSTREAM *);
typedef HRESULT (WINAPI *pfn_GetHGlobalFromStream)(LPSTREAM, HGLOBAL *);

typedef BSTR    (WINAPI *pfn_SysAllocString)(const OLECHAR *);
typedef BSTR    (WINAPI *pfn_SysAllocStringLen)(const OLECHAR *, UINT);
typedef void    (WINAPI *pfn_SysFreeString)(BSTR);
typedef UINT    (WINAPI *pfn_SysStringLen)(BSTR);
typedef void    (WINAPI *pfn_VariantInit)(VARIANTARG *);
typedef HRESULT (WINAPI *pfn_VariantClear)(VARIANTARG *);
typedef HRESULT (WINAPI *pfn_VarFormat)(LPVARIANT, LPOLESTR, int, int, ULONG, BSTR *);
typedef HRESULT (WINAPI *pfn_VarFormatFromTokens)(LPVARIANT, LPOLESTR, LPBYTE, ULONG, BSTR *, LCID);
typedef HRESULT (WINAPI *pfn_OleLoadPictureEx)(LPSTREAM, LONG, BOOL, REFIID, DWORD, DWORD, DWORD, LPVOID *);
typedef HRESULT (WINAPI *pfn_CreateTypeLib2)(SYSKIND, LPCOLESTR, ICreateTypeLib2 **);

static pfn_CoInitializeEx        fCoInitializeEx;
static pfn_CoUninitialize        fCoUninitialize;
static pfn_CoCreateInstance      fCoCreateInstance;
static pfn_CLSIDFromProgID       fCLSIDFromProgID;
static pfn_CreateStreamOnHGlobal fCreateStreamOnHGlobal;
static pfn_GetHGlobalFromStream  fGetHGlobalFromStream;

static pfn_SysAllocString        fSysAllocString;
static pfn_SysAllocStringLen     fSysAllocStringLen;
static pfn_SysFreeString         fSysFreeString;
static pfn_SysStringLen          fSysStringLen;
static pfn_VariantInit           fVariantInit;
static pfn_VariantClear          fVariantClear;
static pfn_VarFormat             fVarFormat;
static pfn_VarFormatFromTokens   fVarFormatFromTokens;
static pfn_OleLoadPictureEx      fOleLoadPictureEx;
static pfn_CreateTypeLib2        fCreateTypeLib2;

static const GUID kIID_IPicture       = { 0x7BF80980, 0xBF32, 0x101A, { 0x8B, 0xBB, 0x00, 0xAA, 0x00, 0x30, 0x0C, 0xAB } };
static const GUID kIID_IPersistStream = { 0x00000109, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IDispatch      = { 0x00020400, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_ITypeInfo      = { 0x00020401, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kCLSID_StdPicture   = { 0x0BE35204, 0x8F91, 0x11CE, { 0x9D, 0xE3, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51 } };
static const GUID kIID_NULL           = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };

static BYTE *make_bmp_24bpp(int w, int h, size_t *out_sz)
{
    uint32_t stride = (((uint32_t)w * 24u + 31u) / 32u) * 4u;
    uint32_t img = stride * (uint32_t)h;
    uint32_t total = 14u + 40u + img;
    BYTE *b = (BYTE *)calloc(1, total);
    if (!b) return NULL;
    b[0] = 'B'; b[1] = 'M';
    memcpy(b + 2, &total, 4);
    uint32_t off = 54u;
    memcpy(b + 10, &off, 4);
    uint32_t biSize = 40u;
    memcpy(b + 14, &biSize, 4);
    int32_t bw = w, bh = h;
    memcpy(b + 18, &bw, 4);
    memcpy(b + 22, &bh, 4);
    uint16_t planes = 1, bpp = 24;
    memcpy(b + 26, &planes, 2);
    memcpy(b + 28, &bpp, 2);
    memcpy(b + 34, &img, 4);
    for (uint32_t i = 0; i < img; i++) b[54u + i] = (BYTE)(i * 37u + 11u);
    *out_sz = total;
    return b;
}

static IStream *stream_from_bytes(const void *data, size_t sz)
{
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sz ? sz : 1);
    if (!hg) return NULL;
    void *p = GlobalLock(hg);
    if (!p) { GlobalFree(hg); return NULL; }
    if (sz) memcpy(p, data, sz);
    GlobalUnlock(hg);
    IStream *stm = NULL;
    if (FAILED(fCreateStreamOnHGlobal(hg, TRUE, &stm)) || !stm) {
        GlobalFree(hg);
        return NULL;
    }
    return stm;
}

static void test_ole_picture_load_bytes(void)
{
    /* 1. Small 2x2 BMP via OleLoadPictureEx -> load_bytes_locked + SaveAsFile */
    size_t sz1 = 0;
    BYTE *bmp1 = make_bmp_24bpp(2, 2, &sz1);
    CHECK(bmp1 != NULL && sz1 > 54, "make_bmp_24bpp(2x2)");
    if (!bmp1) return;

    IStream *stm1 = stream_from_bytes(bmp1, sz1);
    CHECK(stm1 != NULL, "stream_from_bytes(2x2)");
    if (stm1) {
        IPicture *pic = NULL;
        HRESULT hr = fOleLoadPictureEx(stm1, (LONG)sz1, FALSE, &kIID_IPicture, 0, 0, 0, (void **)&pic);
        CHECK(hr == S_OK && pic != NULL, "OleLoadPictureEx(2x2) hr=0x%08lx", (unsigned long)hr);
        if (pic) {
            SHORT ptype = 0;
            OLE_XSIZE_HIMETRIC w = 0, h = 0;
            CHECK(IPicture_get_Type(pic, &ptype) == S_OK && ptype == PICTYPE_BITMAP, "pic1 type=%d", (int)ptype);
            CHECK(IPicture_get_Width(pic, &w) == S_OK && w > 0, "pic1 width=%ld", (long)w);
            CHECK(IPicture_get_Height(pic, &h) == S_OK && h > 0, "pic1 height=%ld", (long)h);

            IStream *out_stm = NULL;
            LONG cb = -1;
            CHECK(fCreateStreamOnHGlobal(NULL, TRUE, &out_stm) == S_OK && out_stm != NULL, "out_stm");
            if (out_stm) {
                CHECK(IPicture_SaveAsFile(pic, out_stm, TRUE, &cb) == S_OK && (size_t)cb == sz1,
                      "SaveAsFile(2x2) cb=%ld expected=%lu", (long)cb, (unsigned long)sz1);
                HGLOBAL hg = NULL;
                if (SUCCEEDED(fGetHGlobalFromStream(out_stm, &hg)) && hg) {
                    const BYTE *saved = (const BYTE *)GlobalLock(hg);
                    CHECK(saved && memcmp(saved, bmp1, sz1) == 0, "SaveAsFile(2x2) exact byte match");
                    if (saved) GlobalUnlock(hg);
                }
                IStream_Release(out_stm);
            }

            /* 2. Reload larger 256x256 BMP (>192 KiB) into same picture via IPersistStream::Load (grows raw_data) */
            IPersistStream *ps = NULL;
            hr = IPicture_QueryInterface(pic, &kIID_IPersistStream, (void **)&ps);
            CHECK(hr == S_OK && ps != NULL, "QI IPersistStream hr=0x%08lx", (unsigned long)hr);
            if (ps) {
                size_t sz2 = 0;
                BYTE *bmp2 = make_bmp_24bpp(256, 256, &sz2);
                CHECK(bmp2 != NULL && sz2 > 196608, "make_bmp_24bpp(256x256)");
                if (bmp2) {
                    /* IPersistStream::Load accepts optional "lt\0\0" + uint32_t length header */
                    size_t wrapped_sz = 8 + sz2;
                    BYTE *wrapped = (BYTE *)malloc(wrapped_sz);
                    CHECK(wrapped != NULL, "malloc wrapped");
                    if (wrapped) {
                        uint32_t hdr[2] = { 0x0000746Cu, (uint32_t)sz2 };
                        memcpy(wrapped, hdr, 8);
                        memcpy(wrapped + 8, bmp2, sz2);
                        IStream *stm2 = stream_from_bytes(wrapped, wrapped_sz);
                        CHECK(stm2 != NULL, "stream_from_bytes(256x256)");
                        if (stm2) {
                            hr = IPersistStream_Load(ps, stm2);
                            CHECK(hr == S_OK, "IPersistStream::Load(256x256) hr=0x%08lx", (unsigned long)hr);
                            OLE_XSIZE_HIMETRIC w2 = 0, h2 = 0;
                            CHECK(IPicture_get_Width(pic, &w2) == S_OK && w2 > w, "pic2 width grew (%ld > %ld)", (long)w2, (long)w);
                            CHECK(IPicture_get_Height(pic, &h2) == S_OK && h2 > h, "pic2 height grew (%ld > %ld)", (long)h2, (long)h);
                            IStream_Release(stm2);
                        }
                        free(wrapped);
                    }
                    free(bmp2);
                }

                /* 3. Too-short stream (<4 bytes) must return E_FAIL cleanly */
                BYTE tiny[3] = { 'B', 'M', 0 };
                IStream *stm_tiny = stream_from_bytes(tiny, sizeof(tiny));
                if (stm_tiny) {
                    hr = IPersistStream_Load(ps, stm_tiny);
                    CHECK(hr == E_FAIL, "IPersistStream::Load(3 bytes) hr=0x%08lx", (unsigned long)hr);
                    IStream_Release(stm_tiny);
                }
                IPersistStream_Release(ps);
            }
            IPicture_Release(pic);
        }
        IStream_Release(stm1);
    }
    free(bmp1);
}

static void test_varformat_bounds(void)
{
    VARIANT v;
    fVariantInit(&v);
    v.vt = VT_I4;
    v.lVal = 12345;

    BSTR out = NULL;
    HRESULT hr = fVarFormat(&v, (LPOLESTR)L"#,##0.00", 0, 0, 0, &out);
    CHECK(hr == S_OK && out != NULL && wcscmp(out, L"12,345.00") == 0, "VarFormat normal hr=0x%08lx", (unsigned long)hr);
    if (out) { fSysFreeString(out); out = NULL; }

    hr = fVarFormat(&v, NULL, 0, 0, 0, &out);
    CHECK(hr == S_OK && out != NULL && wcscmp(out, L"12345") == 0, "VarFormat(NULL fmt) hr=0x%08lx", (unsigned long)hr);
    if (out) { fSysFreeString(out); out = NULL; }

    /* Unreadable pstrFormat (PAGE_NOACCESS) must return E_INVALIDARG without crashing */
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc NOACCESS");
    if (noacc) {
        hr = fVarFormat(&v, (LPOLESTR)noacc, 0, 0, 0, &out);
        CHECK(hr == E_INVALIDARG, "VarFormat(NOACCESS fmt) hr=0x%08lx", (unsigned long)hr);
        if (out) { fSysFreeString(out); out = NULL; }

        hr = fVarFormatFromTokens(&v, (LPOLESTR)noacc, NULL, 0, &out, 0x0400);
        CHECK(hr == E_INVALIDARG, "VarFormatFromTokens(NOACCESS fmt) hr=0x%08lx", (unsigned long)hr);
        if (out) { fSysFreeString(out); out = NULL; }
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

    /* Large >32768-WCHAR format string must format cleanly without overflow, truncation, or OOM abort */
    WCHAR *huge_fmt = (WCHAR *)malloc(40002 * sizeof(WCHAR));
    CHECK(huge_fmt != NULL, "malloc huge_fmt");
    if (huge_fmt) {
        for (int i = 0; i < 40000; i++) huge_fmt[i] = L'0';
        huge_fmt[40000] = 0;
        hr = fVarFormat(&v, huge_fmt, 0, 0, 0, &out);
        CHECK(hr == S_OK && out != NULL && fSysStringLen(out) == 40000,
              "VarFormat(40000-char fmt) hr=0x%08lx len=%u", (unsigned long)hr, out ? fSysStringLen(out) : 0u);
        if (out) { fSysFreeString(out); out = NULL; }
        free(huge_fmt);
    }
}

static void test_typelib_rehash_and_vecs(void)
{
    WCHAR tmp_dir[MAX_PATH], tlb_path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    swprintf(tlb_path, MAX_PATH, L"%sh34_av04_b_%lu.tlb", tmp_dir, (unsigned long)GetCurrentProcessId());

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = fCreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlb_path, &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (!ctl) return;

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IH34Test", TKIND_INTERFACE, &cti);
    CHECK(hr == S_OK && cti != NULL, "CreateTypeInfo(INTERFACE) hr=0x%08lx", (unsigned long)hr);
    if (cti) {
        ELEMDESC params[2];
        memset(params, 0, sizeof(params));
        params[0].tdesc.vt = VT_I4;
        params[1].tdesc.vt = VT_BSTR;
        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = 1;
        fd.funckind = FUNC_PUREVIRTUAL;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.cParams = 2;
        fd.lprgelemdescParam = params;
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHECK(ICreateTypeInfo_AddFuncDesc(cti, 0, &fd) == S_OK, "AddFuncDesc");

        LPOLESTR names[3] = { (LPOLESTR)L"DoWork", (LPOLESTR)L"count", (LPOLESTR)L"label" };
        CHECK(ICreateTypeInfo_SetFuncAndParamNames(cti, 0, names, 3) == S_OK, "SetFuncAndParamNames");

        ITypeInfo *ti = NULL;
        hr = ICreateTypeInfo_QueryInterface(cti, &kIID_ITypeInfo, (void **)&ti);
        CHECK(hr == S_OK && ti != NULL, "QI ITypeInfo hr=0x%08lx", (unsigned long)hr);
        if (ti) {
            BSTR got_names[3] = { NULL, NULL, NULL };
            UINT got_n = 0;
            CHECK(ITypeInfo_GetNames(ti, 1, got_names, 3, &got_n) == S_OK && got_n == 3, "GetNames got=%u", got_n);
            if (got_n == 3) {
                CHECK(got_names[0] && wcscmp(got_names[0], L"DoWork") == 0, "GetNames[0]");
                CHECK(got_names[1] && wcscmp(got_names[1], L"count") == 0, "GetNames[1]");
                CHECK(got_names[2] && wcscmp(got_names[2], L"label") == 0, "GetNames[2]");
            }
            for (UINT i = 0; i < got_n; i++) if (got_names[i]) fSysFreeString(got_names[i]);

            /* Hold 140 concurrent TYPEATTRs and FUNCDESCs to cross GCC prime rehash boundaries (13->29->59->127) */
            enum { N_REHASH = 140 };
            TYPEATTR *tas[N_REHASH];
            FUNCDESC *fds[N_REHASH];
            memset(tas, 0, sizeof(tas));
            memset(fds, 0, sizeof(fds));
            int ta_ok = 0, fd_ok = 0;
            for (int i = 0; i < N_REHASH; i++) {
                if (ITypeInfo_GetTypeAttr(ti, &tas[i]) == S_OK && tas[i]) ta_ok++;
                if (ITypeInfo_GetFuncDesc(ti, 0, &fds[i]) == S_OK && fds[i]) fd_ok++;
            }
            CHECK(ta_ok == N_REHASH, "140 concurrent GetTypeAttr ok=%d", ta_ok);
            CHECK(fd_ok == N_REHASH, "140 concurrent GetFuncDesc ok=%d", fd_ok);
            for (int i = 0; i < N_REHASH; i++) {
                if (tas[i]) ITypeInfo_ReleaseTypeAttr(ti, tas[i]);
                if (fds[i]) ITypeInfo_ReleaseFuncDesc(ti, fds[i]);
            }
            ITypeInfo_Release(ti);
        }
        ICreateTypeInfo_Release(cti);
    }

    /* Also test GetVarDesc across 140 concurrent outstanding VARDESCs on a TKIND_ENUM */
    ICreateTypeInfo *cti_enum = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"EH34Enum", TKIND_ENUM, &cti_enum);
    CHECK(hr == S_OK && cti_enum != NULL, "CreateTypeInfo(ENUM) hr=0x%08lx", (unsigned long)hr);
    if (cti_enum) {
        VARIANT vconst;
        fVariantInit(&vconst);
        vconst.vt = VT_I4;
        vconst.lVal = 42;
        VARDESC vd;
        memset(&vd, 0, sizeof(vd));
        vd.memid = 10;
        vd.varkind = VAR_CONST;
        vd.elemdescVar.tdesc.vt = VT_I4;
        vd.lpvarValue = &vconst;
        CHECK(ICreateTypeInfo_AddVarDesc(cti_enum, 0, &vd) == S_OK, "AddVarDesc");

        ITypeInfo *ti = NULL;
        if (ICreateTypeInfo_QueryInterface(cti_enum, &kIID_ITypeInfo, (void **)&ti) == S_OK && ti) {
            enum { N_REHASH = 140 };
            VARDESC *vds[N_REHASH];
            memset(vds, 0, sizeof(vds));
            int vd_ok = 0;
            for (int i = 0; i < N_REHASH; i++) {
                if (ITypeInfo_GetVarDesc(ti, 0, &vds[i]) == S_OK && vds[i]) vd_ok++;
            }
            CHECK(vd_ok == N_REHASH, "140 concurrent GetVarDesc ok=%d", vd_ok);
            for (int i = 0; i < N_REHASH; i++) {
                if (vds[i]) ITypeInfo_ReleaseVarDesc(ti, vds[i]);
            }
            ITypeInfo_Release(ti);
        }
        ICreateTypeInfo_Release(cti_enum);
    }

    ICreateTypeLib2_Release(ctl);
    DeleteFileW(tlb_path);
}

static HRESULT disp_invoke(IDispatch *d, const WCHAR *name, WORD flags, VARIANT *args, UINT nargs, VARIANT *res)
{
    LPOLESTR nm = (LPOLESTR)name;
    DISPID id = -1;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &kIID_NULL, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPID put_id = DISPID_PROPERTYPUT;
    DISPPARAMS dp;
    dp.rgvarg = args;
    dp.cArgs = nargs;
    if (flags & DISPATCH_PROPERTYPUT) {
        dp.rgdispidNamedArgs = &put_id;
        dp.cNamedArgs = 1;
    } else {
        dp.rgdispidNamedArgs = NULL;
        dp.cNamedArgs = 0;
    }
    if (res) fVariantInit(res);
    return IDispatch_Invoke(d, id, &kIID_NULL, 0, flags, &dp, res, NULL, NULL);
}

static void test_msi_com_objects(void)
{
    CLSID clsid_msi;
    HRESULT hr = fCLSIDFromProgID(L"WindowsInstaller.Installer", &clsid_msi);
    CHECK(hr == S_OK, "CLSIDFromProgID(WindowsInstaller.Installer) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IDispatch *inst = NULL;
    hr = fCoCreateInstance(&clsid_msi, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&inst);
    CHECK(hr == S_OK && inst != NULL, "CoCreateInstance(WindowsInstaller.Installer) hr=0x%08lx", (unsigned long)hr);
    if (!inst) return;

    /* 1. MsiRecord::StringData (short, empty, and >8 KiB) + 140 concurrent MsiRecordObj for LiveComMap rehash */
    {
        VARIANT a, r;
        fVariantInit(&a);
        a.vt = VT_I4;
        a.lVal = 3;
        hr = disp_invoke(inst, L"CreateRecord", DISPATCH_METHOD, &a, 1, &r);
        CHECK(hr == S_OK && r.vt == VT_DISPATCH && r.pdispVal != NULL, "CreateRecord hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && r.vt == VT_DISPATCH && r.pdispVal) {
            IDispatch *rec = r.pdispVal;
            /* Build an 8192-char WCHAR string */
            enum { BIG_LEN = 8192 };
            WCHAR *big = (WCHAR *)malloc((BIG_LEN + 1) * sizeof(WCHAR));
            CHECK(big != NULL, "malloc big");
            if (big) {
                for (int i = 0; i < BIG_LEN; i++) big[i] = (WCHAR)(L'A' + (i % 26));
                big[BIG_LEN] = 0;

                /* StringData(1) = big (rgvarg[1]=field, rgvarg[0]=value) */
                VARIANT put_args[2];
                fVariantInit(&put_args[0]); fVariantInit(&put_args[1]);
                put_args[0].vt = VT_BSTR; put_args[0].bstrVal = fSysAllocStringLen(big, BIG_LEN);
                put_args[1].vt = VT_I4;   put_args[1].lVal = 1;
                hr = disp_invoke(rec, L"StringData", DISPATCH_PROPERTYPUT, put_args, 2, NULL);
                CHECK(hr == S_OK, "MsiRecord.StringData PUT(8192) hr=0x%08lx", (unsigned long)hr);
                fVariantClear(&put_args[0]);

                /* Read back StringData(1) */
                VARIANT get_arg, get_res;
                fVariantInit(&get_arg);
                get_arg.vt = VT_I4; get_arg.lVal = 1;
                hr = disp_invoke(rec, L"StringData", DISPATCH_PROPERTYGET, &get_arg, 1, &get_res);
                CHECK(hr == S_OK && get_res.vt == VT_BSTR && get_res.bstrVal != NULL, "MsiRecord.StringData GET(8192) hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK && get_res.vt == VT_BSTR && get_res.bstrVal) {
                    UINT glen = fSysStringLen(get_res.bstrVal);
                    CHECK(glen == BIG_LEN && wmemcmp(get_res.bstrVal, big, BIG_LEN) == 0,
                          "MsiRecord.StringData roundtrip len=%u", glen);
                }
                fVariantClear(&get_res);

                /* Read unset field 2 -> empty BSTR */
                get_arg.lVal = 2;
                hr = disp_invoke(rec, L"StringData", DISPATCH_PROPERTYGET, &get_arg, 1, &get_res);
                CHECK(hr == S_OK && get_res.vt == VT_BSTR && get_res.bstrVal != NULL && fSysStringLen(get_res.bstrVal) == 0,
                      "MsiRecord.StringData(empty) hr=0x%08lx", (unsigned long)hr);
                fVariantClear(&get_res);
                free(big);
            }
            IDispatch_Release(rec);
        }

        /* Create 140 concurrent MsiRecordObj instances to cross LiveComMap GCC prime bucket rehashes */
        enum { N_RECS = 140 };
        IDispatch *recs[N_RECS];
        memset(recs, 0, sizeof(recs));
        int ok_recs = 0;
        for (int i = 0; i < N_RECS; i++) {
            VARIANT ra, rr;
            fVariantInit(&ra); ra.vt = VT_I4; ra.lVal = 1;
            if (disp_invoke(inst, L"CreateRecord", DISPATCH_METHOD, &ra, 1, &rr) == S_OK &&
                rr.vt == VT_DISPATCH && rr.pdispVal) {
                recs[i] = rr.pdispVal;
                ok_recs++;
            }
        }
        CHECK(ok_recs == N_RECS, "140 concurrent MsiRecordObj ok=%d", ok_recs);
        for (int i = 0; i < N_RECS; i++) {
            if (recs[i]) IDispatch_Release(recs[i]);
        }
    }

    /* 2. MsiSummaryInfo::Property (>1024 WCHARs -> ERROR_MORE_DATA growth) & MsiSession::Property (>4096 WCHARs) */
    WCHAR tmp_dir[MAX_PATH], msi_path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW(msi)");
    swprintf(msi_path, MAX_PATH, L"%sh34_av04_b_%lu.msi", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(msi_path);

    {
        /* OpenDatabase(msi_path, 3 = msiOpenDatabaseModeCreateDirect) */
        VARIANT od_args[2], db_res;
        fVariantInit(&od_args[0]); fVariantInit(&od_args[1]);
        od_args[0].vt = VT_I4;   od_args[0].lVal = 3;
        od_args[1].vt = VT_BSTR; od_args[1].bstrVal = fSysAllocString(msi_path);
        hr = disp_invoke(inst, L"OpenDatabase", DISPATCH_METHOD, od_args, 2, &db_res);
        fVariantClear(&od_args[1]);
        CHECK(hr == S_OK && db_res.vt == VT_DISPATCH && db_res.pdispVal != NULL,
              "OpenDatabase(CreateDirect) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && db_res.vt == VT_DISPATCH && db_res.pdispVal) {
            IDispatch *db = db_res.pdispVal;

            /* Create Property table so MsiOpenPackageExW can open this database as a Session */
            VARIANT sql_arg, vw_res;
            fVariantInit(&sql_arg);
            sql_arg.vt = VT_BSTR;
            sql_arg.bstrVal = fSysAllocString(L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR LOCALIZABLE PRIMARY KEY `Property`)");
            hr = disp_invoke(db, L"OpenView", DISPATCH_METHOD, &sql_arg, 1, &vw_res);
            fVariantClear(&sql_arg);
            if (hr == S_OK && vw_res.vt == VT_DISPATCH && vw_res.pdispVal) {
                disp_invoke(vw_res.pdispVal, L"Execute", DISPATCH_METHOD, NULL, 0, NULL);
                disp_invoke(vw_res.pdispVal, L"Close", DISPATCH_METHOD, NULL, 0, NULL);
                IDispatch_Release(vw_res.pdispVal);
            }

            /* SummaryInformation(20) */
            VARIANT si_arg, si_res;
            fVariantInit(&si_arg);
            si_arg.vt = VT_I4; si_arg.lVal = 20;
            hr = disp_invoke(db, L"SummaryInformation", DISPATCH_PROPERTYGET, &si_arg, 1, &si_res);
            CHECK(hr == S_OK && si_res.vt == VT_DISPATCH && si_res.pdispVal != NULL,
                  "Database.SummaryInformation(20) hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && si_res.vt == VT_DISPATCH && si_res.pdispVal) {
                IDispatch *si = si_res.pdispVal;

                /* Set PID 2 (Title) to a 3072-char string (> initial 1024-WCHAR buffer -> triggers ERROR_MORE_DATA!) */
                enum { SUM_LEN = 3072 };
                WCHAR *long_title = (WCHAR *)malloc((SUM_LEN + 1) * sizeof(WCHAR));
                CHECK(long_title != NULL, "malloc long_title");
                if (long_title) {
                    for (int i = 0; i < SUM_LEN; i++) long_title[i] = (WCHAR)(L'a' + (i % 26));
                    long_title[SUM_LEN] = 0;

                    VARIANT pa[2];
                    fVariantInit(&pa[0]); fVariantInit(&pa[1]);
                    pa[0].vt = VT_BSTR; pa[0].bstrVal = fSysAllocStringLen(long_title, SUM_LEN);
                    pa[1].vt = VT_I4;   pa[1].lVal = 2; /* PID_TITLE */
                    hr = disp_invoke(si, L"Property", DISPATCH_PROPERTYPUT, pa, 2, NULL);
                    CHECK(hr == S_OK, "SummaryInfo.Property(2) PUT(3072) hr=0x%08lx", (unsigned long)hr);
                    fVariantClear(&pa[0]);

                    /* Also set PID 7 (Template = ";1033") and PID 9 (Revision = GUID) and PID 14 (PageCount = 200) for valid MSI */
                    pa[0].vt = VT_BSTR; pa[0].bstrVal = fSysAllocString(L";1033");
                    pa[1].lVal = 7;
                    disp_invoke(si, L"Property", DISPATCH_PROPERTYPUT, pa, 2, NULL);
                    fVariantClear(&pa[0]);

                    pa[0].vt = VT_BSTR; pa[0].bstrVal = fSysAllocString(L"{11111111-2222-3333-4444-555555555555}");
                    pa[1].lVal = 9;
                    disp_invoke(si, L"Property", DISPATCH_PROPERTYPUT, pa, 2, NULL);
                    fVariantClear(&pa[0]);

                    pa[0].vt = VT_I4; pa[0].lVal = 200;
                    pa[1].lVal = 14;
                    CHECK(disp_invoke(si, L"Property", DISPATCH_PROPERTYPUT, pa, 2, NULL) == S_OK, "SummaryInfo.Property(14) PUT");

                    /* Read back PID 2 (3072 chars > 1024 -> ERROR_MORE_DATA growth path) */
                    VARIANT ga, gr;
                    fVariantInit(&ga); ga.vt = VT_I4; ga.lVal = 2;
                    hr = disp_invoke(si, L"Property", DISPATCH_PROPERTYGET, &ga, 1, &gr);
                    CHECK(hr == S_OK && gr.vt == VT_BSTR && gr.bstrVal != NULL,
                          "SummaryInfo.Property(2) GET(3072) hr=0x%08lx", (unsigned long)hr);
                    if (hr == S_OK && gr.vt == VT_BSTR && gr.bstrVal) {
                        UINT slen = fSysStringLen(gr.bstrVal);
                        CHECK(slen == SUM_LEN && wmemcmp(gr.bstrVal, long_title, SUM_LEN) == 0,
                              "SummaryInfo.Property(2) roundtrip len=%u", slen);
                    }
                    fVariantClear(&gr);

                    /* Read back PID 14 (int) */
                    ga.lVal = 14;
                    hr = disp_invoke(si, L"Property", DISPATCH_PROPERTYGET, &ga, 1, &gr);
                    CHECK(hr == S_OK && gr.vt == VT_I4 && gr.lVal == 200,
                          "SummaryInfo.Property(14) GET hr=0x%08lx val=%ld", (unsigned long)hr, (long)gr.lVal);
                    fVariantClear(&gr);

                    CHECK(disp_invoke(si, L"Persist", DISPATCH_METHOD, NULL, 0, NULL) == S_OK, "SummaryInfo.Persist");
                    free(long_title);
                }
                IDispatch_Release(si);
            }

            CHECK(disp_invoke(db, L"Commit", DISPATCH_METHOD, NULL, 0, NULL) == S_OK, "Database.Commit");
            IDispatch_Release(db);
        }

        /* 3. OpenPackage(msi_path, 1 = MSIOPENPACKAGEFLAGS_IGNOREMACHINESTATE) -> MsiSession::Property */
        VARIANT op_args[2], sess_res;
        fVariantInit(&op_args[0]); fVariantInit(&op_args[1]);
        op_args[0].vt = VT_I4;   op_args[0].lVal = 1;
        op_args[1].vt = VT_BSTR; op_args[1].bstrVal = fSysAllocString(msi_path);
        hr = disp_invoke(inst, L"OpenPackage", DISPATCH_METHOD, op_args, 2, &sess_res);
        fVariantClear(&op_args[1]);
        CHECK(hr == S_OK && sess_res.vt == VT_DISPATCH && sess_res.pdispVal != NULL,
              "OpenPackage hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && sess_res.vt == VT_DISPATCH && sess_res.pdispVal) {
            IDispatch *sess = sess_res.pdispVal;
            enum { SESS_LEN = 6144 };
            WCHAR *big_prop = (WCHAR *)malloc((SESS_LEN + 1) * sizeof(WCHAR));
            CHECK(big_prop != NULL, "malloc big_prop");
            if (big_prop) {
                for (int i = 0; i < SESS_LEN; i++) big_prop[i] = (WCHAR)(L'0' + (i % 10));
                big_prop[SESS_LEN] = 0;

                VARIANT pa[2];
                fVariantInit(&pa[0]); fVariantInit(&pa[1]);
                pa[0].vt = VT_BSTR; pa[0].bstrVal = fSysAllocStringLen(big_prop, SESS_LEN);
                pa[1].vt = VT_BSTR; pa[1].bstrVal = fSysAllocString(L"H34_BIG_PROP");
                hr = disp_invoke(sess, L"Property", DISPATCH_PROPERTYPUT, pa, 2, NULL);
                CHECK(hr == S_OK, "Session.Property PUT(6144) hr=0x%08lx", (unsigned long)hr);
                fVariantClear(&pa[0]); fVariantClear(&pa[1]);

                VARIANT ga, gr;
                fVariantInit(&ga);
                ga.vt = VT_BSTR; ga.bstrVal = fSysAllocString(L"H34_BIG_PROP");
                hr = disp_invoke(sess, L"Property", DISPATCH_PROPERTYGET, &ga, 1, &gr);
                fVariantClear(&ga);
                CHECK(hr == S_OK && gr.vt == VT_BSTR && gr.bstrVal != NULL,
                      "Session.Property GET(6144) hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK && gr.vt == VT_BSTR && gr.bstrVal) {
                    UINT slen = fSysStringLen(gr.bstrVal);
                    CHECK(slen == SESS_LEN && wmemcmp(gr.bstrVal, big_prop, SESS_LEN) == 0,
                          "Session.Property roundtrip len=%u", slen);
                }
                fVariantClear(&gr);

                /* Missing property returns empty BSTR */
                fVariantInit(&ga);
                ga.vt = VT_BSTR; ga.bstrVal = fSysAllocString(L"H34_NO_SUCH_PROP");
                hr = disp_invoke(sess, L"Property", DISPATCH_PROPERTYGET, &ga, 1, &gr);
                fVariantClear(&ga);
                CHECK(hr == S_OK && gr.vt == VT_BSTR && gr.bstrVal != NULL && fSysStringLen(gr.bstrVal) == 0,
                      "Session.Property(missing) hr=0x%08lx", (unsigned long)hr);
                fVariantClear(&gr);

                free(big_prop);
            }
            IDispatch_Release(sess);
        }
    }

    DeleteFileW(msi_path);
    IDispatch_Release(inst);
}

int main(void)
{
    HMODULE hOle32 = LoadLibraryA("ole32.dll");
    HMODULE hOleAut = LoadLibraryA("oleaut32.dll");
    CHECK(hOle32 != NULL && hOleAut != NULL, "LoadLibrary ole32/oleaut32");
    if (!hOle32 || !hOleAut) return 1;

    fCoInitializeEx        = (pfn_CoInitializeEx)GetProcAddress(hOle32, "CoInitializeEx");
    fCoUninitialize        = (pfn_CoUninitialize)GetProcAddress(hOle32, "CoUninitialize");
    fCoCreateInstance      = (pfn_CoCreateInstance)GetProcAddress(hOle32, "CoCreateInstance");
    fCLSIDFromProgID       = (pfn_CLSIDFromProgID)GetProcAddress(hOle32, "CLSIDFromProgID");
    fCreateStreamOnHGlobal = (pfn_CreateStreamOnHGlobal)GetProcAddress(hOle32, "CreateStreamOnHGlobal");
    fGetHGlobalFromStream  = (pfn_GetHGlobalFromStream)GetProcAddress(hOle32, "GetHGlobalFromStream");

    fSysAllocString        = (pfn_SysAllocString)GetProcAddress(hOleAut, "SysAllocString");
    fSysAllocStringLen     = (pfn_SysAllocStringLen)GetProcAddress(hOleAut, "SysAllocStringLen");
    fSysFreeString         = (pfn_SysFreeString)GetProcAddress(hOleAut, "SysFreeString");
    fSysStringLen          = (pfn_SysStringLen)GetProcAddress(hOleAut, "SysStringLen");
    fVariantInit           = (pfn_VariantInit)GetProcAddress(hOleAut, "VariantInit");
    fVariantClear          = (pfn_VariantClear)GetProcAddress(hOleAut, "VariantClear");
    fVarFormat             = (pfn_VarFormat)GetProcAddress(hOleAut, "VarFormat");
    fVarFormatFromTokens   = (pfn_VarFormatFromTokens)GetProcAddress(hOleAut, "VarFormatFromTokens");
    fOleLoadPictureEx      = (pfn_OleLoadPictureEx)GetProcAddress(hOleAut, "OleLoadPictureEx");
    fCreateTypeLib2        = (pfn_CreateTypeLib2)GetProcAddress(hOleAut, "CreateTypeLib2");

    CHECK(fCoInitializeEx && fCoUninitialize && fCoCreateInstance && fCLSIDFromProgID &&
          fCreateStreamOnHGlobal && fGetHGlobalFromStream &&
          fSysAllocString && fSysAllocStringLen && fSysFreeString && fSysStringLen &&
          fVariantInit && fVariantClear && fVarFormat && fVarFormatFromTokens &&
          fOleLoadPictureEx && fCreateTypeLib2, "resolve ole32/oleaut32 exports");
    if (g_fails) return 1;

    HRESULT hr = fCoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_ole_picture_load_bytes();
    test_varformat_bounds();
    test_typelib_rehash_and_vecs();
    test_msi_com_objects();

    fCoUninitialize();

    if (g_fails) {
        printf("TEST_H34_P1_AV04_B_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H34_P1_AV04_B_1440 OK\n");
    return 0;
}
