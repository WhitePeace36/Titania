/* Wave 887: Combined Wine Conformance Pass for oleaut32 (Win11 10.0.26100-verified). */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <olectl.h>
#include <ocidl.h>
#include <stdio.h>
#include <string.h>
#include <math.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void test_bstr_and_safearray(void)
{
    /* SysReAllocStringLen(NULL) preserves bytes and reuses cleanly */
    BSTR b = SysAllocStringLen(L"HelloWorld", 10);
    CHECK(b != NULL && SysStringLen(b) == 10, "SysAllocStringLen failed");
    CHECK(SysReAllocStringLen(&b, NULL, 5) == TRUE, "SysReAllocStringLen shrink failed");
    CHECK(SysStringLen(b) == 5 && memcmp(b, L"Hello", 10) == 0 && b[5] == 0, "SysReAllocStringLen shrink content");
    SysFreeString(b);

    /* VarBstrCmp lcid==0 raw byte comparison & VarBstrCat byte concatenation */
    BSTR a1 = SysAllocStringByteLen("abc", 3);
    BSTR a2 = SysAllocStringByteLen("abd", 3);
    BSTR out = NULL;
    CHECK(VarBstrCmp(a1, a2, 0, 0) == VARCMP_LT, "VarBstrCmp lcid=0 LT");
    CHECK(VarBstrCmp(a1, a1, 0, 0) == VARCMP_EQ, "VarBstrCmp lcid=0 EQ");
    CHECK(VarBstrCat(a1, a2, &out) == S_OK && out != NULL, "VarBstrCat failed");
    CHECK(SysStringByteLen(out) == 6 && memcmp(out, "abcabd", 6) == 0, "VarBstrCat odd-byte concat");
    SysFreeString(a1);
    SysFreeString(a2);
    SysFreeString(out);

    /* SafeArrayAllocDescriptorEx: dims==0 -> E_INVALIDARG before out==NULL -> E_POINTER */
    CHECK(SafeArrayAllocDescriptorEx(VT_I4, 0, NULL) == E_INVALIDARG, "SafeArrayAllocDescriptorEx dims=0 NULL");
    CHECK(SafeArrayAllocDescriptorEx(VT_I4, 1, NULL) == E_POINTER, "SafeArrayAllocDescriptorEx dims=1 NULL");

    /* SafeArrayCopy with pvData == NULL succeeds and leaves copy pvData == NULL */
    SAFEARRAY *sa = NULL, *sa_copy = NULL;
    CHECK(SafeArrayAllocDescriptor(1, &sa) == S_OK && sa != NULL, "SafeArrayAllocDescriptor");
    sa->rgsabound[0].cElements = 4;
    sa->rgsabound[0].lLbound = 0;
    sa->cbElements = 4;
    CHECK(sa->pvData == NULL, "descriptor pvData NULL");
    CHECK(SafeArrayCopy(sa, &sa_copy) == S_OK && sa_copy != NULL, "SafeArrayCopy NULL pvData");
    CHECK(sa_copy->pvData == NULL && sa_copy->rgsabound[0].cElements == 4, "SafeArrayCopy NULL pvData result");
    SafeArrayDestroyDescriptor(sa_copy);
    SafeArrayDestroyDescriptor(sa);
}

static void test_variant_core_and_dates(void)
{
    /* VariantClear preserves union payload while clearing vt */
    VARIANT v;
    VariantInit(&v);
    V_VT(&v) = VT_I4;
    V_I4(&v) = 0x12345678;
    CHECK(VariantClear(&v) == S_OK && V_VT(&v) == VT_EMPTY && V_I4(&v) == 0x12345678,
          "VariantClear must preserve union payload (got vt=%u val=0x%lx)", V_VT(&v), (unsigned long)V_I4(&v));

    /* VariantCopy of VT_BSTR with NULL bstrVal produces non-NULL empty BSTR */
    VARIANT src, dst;
    VariantInit(&src);
    VariantInit(&dst);
    V_VT(&src) = VT_BSTR;
    V_BSTR(&src) = NULL;
    CHECK(VariantCopy(&dst, &src) == S_OK && V_VT(&dst) == VT_BSTR && V_BSTR(&dst) != NULL && SysStringLen(V_BSTR(&dst)) == 0,
          "VariantCopy NULL BSTR");
    VariantClear(&dst);

    /* VariantChangeTypeEx: VT_ERROR -> VT_EMPTY fails, #TRUE# exact case */
    V_VT(&src) = VT_ERROR;
    V_ERROR(&src) = DISP_E_PARAMNOTFOUND;
    CHECK(VariantChangeTypeEx(&dst, &src, 0x0409, 0, VT_EMPTY) == DISP_E_TYPEMISMATCH, "VT_ERROR -> VT_EMPTY");

    V_VT(&src) = VT_BSTR;
    V_BSTR(&src) = SysAllocString(L"#TRUE#");
    CHECK(VariantChangeTypeEx(&dst, &src, 0x0409, 0, VT_BOOL) == S_OK && V_BOOL(&dst) == VARIANT_TRUE, "#TRUE# -> VT_BOOL");
    SysFreeString(V_BSTR(&src));
    V_BSTR(&src) = SysAllocString(L"#true#");
    CHECK(VariantChangeTypeEx(&dst, &src, 0x0409, 0, VT_BOOL) == DISP_E_TYPEMISMATCH, "#true# lowercase must fail");
    SysFreeString(V_BSTR(&src));

    /* Date helpers: SystemTimeToVariantTime wDay==0 rollback, VariantTimeToSystemTime ms rounding, DosDateTime max 2099 */
    SYSTEMTIME st;
    memset(&st, 0, sizeof(st));
    st.wYear = 2000; st.wMonth = 3; st.wDay = 0; /* rolls back to 2000-02-29 */
    double dt = 0.0;
    CHECK(SystemTimeToVariantTime(&st, &dt) != 0, "SystemTimeToVariantTime wDay=0");
    memset(&st, 0, sizeof(st));
    CHECK(VariantTimeToSystemTime(dt, &st) != 0 && st.wYear == 2000 && st.wMonth == 2 && st.wDay == 29,
          "wDay=0 rollback got %04u-%02u-%02u", st.wYear, st.wMonth, st.wDay);

    memset(&st, 0, sizeof(st));
    CHECK(VariantTimeToSystemTime(2958465.999999, &st) != 0 &&
          st.wYear == 9999 && st.wMonth == 12 && st.wDay == 31 &&
          st.wHour == 23 && st.wMinute == 59 && st.wSecond == 59,
          "2958465.999999 got %04u-%02u-%02u %02u:%02u:%02u",
          st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

    USHORT dosd = 0, dost = 0;
    CHECK(VariantTimeToDosDateTime(73050.0 /* 2099-12-31 */, &dosd, &dost) != 0, "DOS max year 2099 ok");
    CHECK(VariantTimeToDosDateTime(73051.0 /* 2100-01-01 */, &dosd, &dost) == 0, "DOS year 2100 rejected");

    /* VarDateFromUdateEx: VAR_TIMEVALUEONLY wins over VAR_DATEVALUEONLY + signed rollover */
    UDATE ud;
    memset(&ud, 0, sizeof(ud));
    ud.st.wYear = 2020; ud.st.wMonth = 1; ud.st.wDay = 1; ud.st.wHour = 12;
    DATE d_out = 0;
    CHECK(VarDateFromUdateEx(&ud, 0x0409, VAR_TIMEVALUEONLY | VAR_DATEVALUEONLY, &d_out) == S_OK && fabs(d_out - 0.5) < 1e-9,
          "VAR_TIMEVALUEONLY precedence got %f", d_out);
}

static void test_num_parse_and_varops(void)
{
    /* VarParseNumFromStr: .000 preserves negative nPwr10; hex VTBIT_I1 before VTBIT_I2 */
    NUMPARSE np;
    BYTE digs[32];
    memset(&np, 0, sizeof(np));
    np.cDig = sizeof(digs);
    np.dwInFlags = NUMPRS_STD;
    CHECK(VarParseNumFromStr(L".000", 0x0409, 0, &np, digs) == S_OK, "VarParseNumFromStr(.000)");
    CHECK(np.nPwr10 == -3 && np.cDig == 1 && digs[0] == 0, ".000 nPwr10=%d cDig=%d d0=%u", np.nPwr10, np.cDig, digs[0]);

    memset(&np, 0, sizeof(np));
    np.cDig = sizeof(digs);
    np.dwInFlags = NUMPRS_HEX_OCT | NUMPRS_LEADING_WHITE | NUMPRS_TRAILING_WHITE;
    CHECK(VarParseNumFromStr(L"&H7F", 0x0409, 0, &np, digs) == S_OK, "VarParseNumFromStr(&H7F)");
    VARIANT out;
    VariantInit(&out);
    CHECK(VarNumFromParseNum(&np, digs, VTBIT_I1 | VTBIT_I2, &out) == S_OK && V_VT(&out) == VT_I1 && V_I1(&out) == 0x7F,
          "VarNumFromParseNum VTBIT_I1 before VTBIT_I2 got vt=%u", V_VT(&out));

    /* VarAbs/VarNeg/VarRound preserve VT_DATE & accept static WCHAR[] as VT_BSTR */
    VARIANT a, b, r;
    VariantInit(&a); VariantInit(&b); VariantInit(&r);
    V_VT(&a) = VT_DATE; V_DATE(&a) = -2.5;
    CHECK(VarAbs(&a, &r) == S_OK && V_VT(&r) == VT_DATE && V_DATE(&r) == 2.5, "VarAbs VT_DATE");
    CHECK(VarNeg(&a, &r) == S_OK && V_VT(&r) == VT_DATE && V_DATE(&r) == 2.5, "VarNeg VT_DATE");
    CHECK(VarRound(&a, 0, &r) == S_OK && V_VT(&r) == VT_DATE && V_DATE(&r) == -2.0, "VarRound VT_DATE");

    static WCHAR raw_num[] = L"-42.5";
    V_VT(&a) = VT_BSTR; V_BSTR(&a) = raw_num; /* intentionally NOT SysAllocString */
    CHECK(VarAbs(&a, &r) == S_OK && V_VT(&r) == VT_R8 && V_R8(&r) == 42.5, "VarAbs static WCHAR[]");

    /* VarNot returns VT_I4 for VT_I1/VT_UI2/VT_UI4/VT_UI8 */
    V_VT(&a) = VT_I1; V_I1(&a) = 5;
    CHECK(VarNot(&a, &r) == S_OK && V_VT(&r) == VT_I4 && V_I4(&r) == ~5, "VarNot VT_I1 -> VT_I4");
    V_VT(&a) = VT_UI4; V_UI4(&a) = 5;
    CHECK(VarNot(&a, &r) == S_OK && V_VT(&r) == VT_I4 && V_I4(&r) == ~5, "VarNot VT_UI4 -> VT_I4");

    /* VarMod/VarDiv/VarIdiv handle uninitialized result vt=15 and set VT_EMPTY on error */
    V_VT(&a) = VT_I4; V_I4(&a) = 10;
    V_VT(&b) = VT_I4; V_I4(&b) = 0;
    V_VT(&r) = 15;
#ifdef _WIN64
    CHECK(VarDiv(&a, &b, &r) == DISP_E_DIVBYZERO && V_VT(&r) == VT_EMPTY, "VarDiv /0 sets VT_EMPTY");
#else
    CHECK(VarDiv(&a, &b, &r) == DISP_E_OVERFLOW && V_VT(&r) == VT_EMPTY, "VarDiv /0 sets VT_EMPTY");
#endif
    V_VT(&r) = 15;
    CHECK(VarMod(&a, &b, &r) == DISP_E_DIVBYZERO && V_VT(&r) == VT_EMPTY, "VarMod /0 sets VT_EMPTY");
    V_I4(&b) = 3; V_VT(&r) = 15;
    CHECK(VarIdiv(&a, &b, &r) == S_OK && V_VT(&r) == VT_I4 && V_I4(&r) == 3, "VarIdiv uninit vt=15");

    /* VarPow (VT_I8, VT_INT) and VarImp (VT_I4, VT_NULL) */
    V_VT(&a) = VT_I8; V_I8(&a) = 2;
    V_VT(&b) = VT_INT; V_INT(&b) = 3;
    CHECK(VarPow(&a, &b, &r) == S_OK && V_VT(&r) == VT_R8 && V_R8(&r) == 8.0, "VarPow (I8, INT)");

    V_VT(&a) = VT_I4; V_I4(&a) = -1;
    V_VT(&b) = VT_NULL;
    CHECK(VarImp(&a, &b, &r) == S_OK && V_VT(&r) == VT_NULL, "VarImp (-1, NULL) -> NULL");
    V_I4(&a) = 0;
    CHECK(VarImp(&a, &b, &r) == S_OK && V_VT(&r) == VT_I4 && V_I4(&r) == -1, "VarImp (0, NULL) -> -1");
}

static void test_olefont_and_olepicture(void)
{
    /* OleFont supports IPersistPropertyBag */
    FONTDESC fd;
    memset(&fd, 0, sizeof(fd));
    fd.cbSizeofstruct = sizeof(fd);
    fd.lpstrName = L"Arial";
    fd.cySize.int64 = 100000;
    fd.sCharset = ANSI_CHARSET;
    IFont *font = NULL;
    CHECK(OleCreateFontIndirect(&fd, &IID_IFont, (void **)&font) == S_OK && font != NULL, "OleCreateFontIndirect");
    if (font) {
        IPersistPropertyBag *ppb = NULL;
        CHECK(IFont_QueryInterface(font, &IID_IPersistPropertyBag, (void **)&ppb) == S_OK && ppb != NULL,
              "OleFont QI IPersistPropertyBag");
        if (ppb) {
            CLSID clsid;
            memset(&clsid, 0, sizeof(clsid));
            CHECK(IPersistPropertyBag_GetClassID(ppb, &clsid) == S_OK && IsEqualCLSID(&clsid, &CLSID_StdFont),
                  "OleFont IPersistPropertyBag::GetClassID");
            IPersistPropertyBag_Release(ppb);
        }
        IFont_Release(font);
    }

    /* OleLoadPicture decodes a minimal 2x2 BI_RLE8 BMP */
    unsigned char bmp[14 + 40 + 8 + 10];
    memset(bmp, 0, sizeof(bmp));
    bmp[0] = 'B'; bmp[1] = 'M';
    *(DWORD *)(bmp + 2) = sizeof(bmp);
    *(DWORD *)(bmp + 10) = 14 + 40 + 8;
    *(DWORD *)(bmp + 14) = 40;
    *(LONG *)(bmp + 18) = 2;  /* width */
    *(LONG *)(bmp + 22) = 2;  /* height */
    *(WORD *)(bmp + 26) = 1;  /* planes */
    *(WORD *)(bmp + 28) = 8;  /* bpp */
    *(DWORD *)(bmp + 30) = BI_RLE8;
    *(DWORD *)(bmp + 46) = 2; /* clrUsed */
    /* Palette: 0=black, 1=red */
    bmp[54 + 4 + 2] = 0xFF;
    /* RLE8 data: row 0 = 2x idx1, EOL, row 1 = 2x idx0, EOF */
    unsigned char *rle = bmp + 14 + 40 + 8;
    rle[0] = 2; rle[1] = 1;
    rle[2] = 0; rle[3] = 0;
    rle[4] = 2; rle[5] = 0;
    rle[6] = 0; rle[7] = 1;

    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(bmp));
    void *p = GlobalLock(hg);
    memcpy(p, bmp, sizeof(bmp));
    GlobalUnlock(hg);
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK && stm != NULL, "CreateStreamOnHGlobal");
    if (stm) {
        IPicture *pic = NULL;
        CHECK(OleLoadPicture(stm, sizeof(bmp), FALSE, &IID_IPicture, (void **)&pic) == S_OK && pic != NULL,
              "OleLoadPicture BI_RLE8");
        if (pic) {
            SHORT pt = 0;
            CHECK(IPicture_get_Type(pic, &pt) == S_OK && pt == PICTYPE_BITMAP, "RLE8 PICTYPE_BITMAP");
            IPicture_Release(pic);
        }
        IStream_Release(stm);
    }
}

static void test_dispcallfunc_and_createtypelib2(void)
{
    /* DispCallFunc rejects VT_HRESULT return type */
    VARIANT res;
    VariantInit(&res);
    CHECK(DispCallFunc(NULL, 0, CC_STDCALL, VT_HRESULT, 0, NULL, NULL, &res) == E_INVALIDARG,
          "DispCallFunc VT_HRESULT -> E_INVALIDARG");

    /* CreateTypeLib2: SYS_WIN32 cross-bitness IUnknown ref, validation, lazy layout, custdata, save/reload */
    ITypeLib *stdole = NULL;
    ITypeInfo *unk = NULL;
    CHECK(LoadTypeLib(L"stdole2.tlb", &stdole) == S_OK && stdole != NULL, "LoadTypeLib(stdole2.tlb)");
    if (!stdole) return;
    CHECK(ITypeLib_GetTypeInfoOfGuid(stdole, &IID_IUnknown, &unk) == S_OK && unk != NULL, "GetTypeInfoOfGuid(IUnknown)");

    WCHAR tmp_dir[MAX_PATH], tlb_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"w88", 0, tlb_path);

    ICreateTypeLib2 *ctl = NULL;
    CHECK(CreateTypeLib2(SYS_WIN32, tlb_path, &ctl) == S_OK && ctl != NULL, "CreateTypeLib2(SYS_WIN32)");
    if (ctl && unk) {
        GUID lib_guid = { 0x88700001, 0x1111, 0x2222, { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x01 } };
        GUID itf_guid = { 0x88700002, 0x1111, 0x2222, { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x02 } };
        GUID cd_guid  = { 0x88700003, 0x1111, 0x2222, { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x03 } };

        CHECK(ICreateTypeLib2_SetName(ctl, L"Wave887Lib") == S_OK, "SetName");
        CHECK(ICreateTypeLib2_SetGuid(ctl, &lib_guid) == S_OK, "SetGuid");
        VARIANT cd;
        VariantInit(&cd);
        V_VT(&cd) = VT_I4; V_I4(&cd) = 887;
        CHECK(ICreateTypeLib2_SetCustData(ctl, &cd_guid, &cd) == S_OK, "SetCustData");

        ICreateTypeInfo *cti = NULL;
        CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, L"IWave887", TKIND_INTERFACE, &cti) == S_OK && cti != NULL, "CreateTypeInfo");
        if (cti) {
            CHECK(ICreateTypeInfo_SetGuid(cti, &itf_guid) == S_OK, "TI SetGuid");

            /* Bad module kind checks */
            TYPEDESC td_alias;
            memset(&td_alias, 0, sizeof(td_alias));
            td_alias.vt = VT_I4;
            CHECK(ICreateTypeInfo_SetTypeDescAlias(cti, &td_alias) == TYPE_E_BADMODULEKIND, "SetTypeDescAlias on INTERFACE");

            HREFTYPE href = 0;
            CHECK(ICreateTypeInfo_AddRefTypeInfo(cti, unk, &href) == S_OK, "AddRefTypeInfo(IUnknown)");
            CHECK(ICreateTypeInfo_AddImplType(cti, 1, href) == TYPE_E_ELEMENTNOTFOUND, "AddImplType idx=1 gap");
            CHECK(ICreateTypeInfo_AddImplType(cti, 0, href) == S_OK, "AddImplType idx=0");
            CHECK(ICreateTypeInfo_SetImplTypeFlags(cti, 0, IMPLTYPEFLAG_FDEFAULT) == TYPE_E_BADMODULEKIND,
                  "SetImplTypeFlags on INTERFACE");

            /* Retrieved IUnknown from SYS_WIN32 CreateTypeLib2 reports 32-bit ptr sizes */
            ITypeInfo *ti = NULL;
            CHECK(ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo, (void **)&ti) == S_OK && ti != NULL, "QI ITypeInfo");
            if (ti) {
                HREFTYPE impl_h = 0;
                ITypeInfo *ref_unk = NULL;
                CHECK(ITypeInfo_GetRefTypeOfImplType(ti, 0, &impl_h) == S_OK, "GetRefTypeOfImplType(0)");
                CHECK(ITypeInfo_GetRefTypeInfo(ti, impl_h, &ref_unk) == S_OK && ref_unk != NULL, "GetRefTypeInfo(IUnknown)");
                if (ref_unk) {
                    TYPEATTR *ta = NULL;
                    CHECK(ITypeInfo_GetTypeAttr(ref_unk, &ta) == S_OK && ta != NULL, "ref_unk GetTypeAttr");
                    if (ta) {
                        CHECK(ta->cbSizeInstance == 4 && ta->cbSizeVft == 12,
                              "SYS_WIN32 ref IUnknown expected 4/12 got %lu/%u",
                              (unsigned long)ta->cbSizeInstance, (unsigned)ta->cbSizeVft);
                        ITypeInfo_ReleaseTypeAttr(ref_unk, ta);
                    }
                    ITypeInfo_Release(ref_unk);
                }

                /* INVOKE_PROPERTYPUT with 0 params -> TYPE_E_INCONSISTENTPROPFUNCS */
                FUNCDESC fd;
                memset(&fd, 0, sizeof(fd));
                fd.memid = MEMBERID_NIL;
                fd.funckind = FUNC_PUREVIRTUAL;
                fd.invkind = INVOKE_PROPERTYPUT;
                fd.callconv = CC_STDCALL;
                fd.elemdescFunc.tdesc.vt = VT_HRESULT;
                CHECK(ICreateTypeInfo_AddFuncDesc(cti, 0, &fd) == TYPE_E_INCONSISTENTPROPFUNCS,
                      "PROPERTYPUT 0 params rejected");

                /* Valid func gets automatic memid 0x60010000 and oVft 12 (SYS_WIN32) */
                fd.invkind = INVOKE_FUNC;
                CHECK(ICreateTypeInfo_AddFuncDesc(cti, 0, &fd) == S_OK, "AddFuncDesc ok");
                FUNCDESC *got_fd = NULL;
                CHECK(ITypeInfo_GetFuncDesc(ti, 0, &got_fd) == S_OK && got_fd != NULL, "GetFuncDesc(0)");
                if (got_fd) {
                    CHECK(got_fd->memid == 0x60010000 && got_fd->oVft == 12,
                          "auto layout memid=0x%lx oVft=%d", (unsigned long)got_fd->memid, (int)got_fd->oVft);
                    ITypeInfo_ReleaseFuncDesc(ti, got_fd);
                }
                ITypeInfo_Release(ti);
            }
            /* Releasing last external ref returns 0 even while owned by CreateTypeLib2 */
            CHECK(ICreateTypeInfo_Release(cti) == 0, "CreateTypeInfo external Release returns 0");
        }

        CHECK(ICreateTypeLib2_SaveAllChanges(ctl) == S_OK, "SaveAllChanges");
        ICreateTypeLib2_Release(ctl);

        /* Reload saved MSFT typelib and verify custdata + native-scaled vft */
        ITypeLib *loaded = NULL;
        CHECK(LoadTypeLibEx(tlb_path, REGKIND_NONE, &loaded) == S_OK && loaded != NULL, "LoadTypeLibEx roundtrip");
        if (loaded) {
            ITypeLib2 *loaded2 = NULL;
            CHECK(ITypeLib_QueryInterface(loaded, &IID_ITypeLib2, (void **)&loaded2) == S_OK && loaded2 != NULL, "QI ITypeLib2");
            if (loaded2) {
                VARIANT got_cd;
                VariantInit(&got_cd);
                CHECK(ITypeLib2_GetCustData(loaded2, &cd_guid, &got_cd) == S_OK &&
                      V_VT(&got_cd) == VT_I4 && V_I4(&got_cd) == 887,
                      "roundtrip GetCustData got vt=%u val=%ld", V_VT(&got_cd), (long)V_I4(&got_cd));
                ITypeLib2_Release(loaded2);
            }
            ITypeInfo *lti = NULL;
            CHECK(ITypeLib_GetTypeInfo(loaded, 0, &lti) == S_OK && lti != NULL, "loaded GetTypeInfo(0)");
            if (lti) {
                TYPEATTR *ta = NULL;
                CHECK(ITypeInfo_GetTypeAttr(lti, &ta) == S_OK && ta != NULL, "loaded GetTypeAttr");
                if (ta) {
                    CHECK(ta->cbSizeVft == 4 * sizeof(void *),
                          "loaded SYS_WIN32 scaled cbSizeVft=%u", (unsigned)ta->cbSizeVft);
                    ITypeInfo_ReleaseTypeAttr(lti, ta);
                }
                CHECK(ITypeInfo_Release(lti) == 0, "loaded ITypeInfo Release returns 0");
            }
            ITypeLib_Release(loaded);
        }
    }
    DeleteFileW(tlb_path);
    if (unk) ITypeInfo_Release(unk);
    ITypeLib_Release(stdole);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_bstr_and_safearray();
    test_variant_core_and_dates();
    test_num_parse_and_varops();
    test_olefont_and_olepicture();
    test_dispcallfunc_and_createtypelib2();
    CoUninitialize();

    if (g_fail) {
        printf("WAVE_887 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_887 OK\n");
    return 0;
}
