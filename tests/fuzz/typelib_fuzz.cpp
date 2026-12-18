/* MSFT binary TypeLib parser (src/oleaut32_typelib.cpp): parses raw MSFT type library bytes
 * via Reader::parse(), builds TypeLibImpl/TypeInfoImpl, and walks types, funcs, vars, impls,
 * documentation, names, custom data, and FindName. */
#define FUZZ_NO_EXPORTS
#define FUZZ_NO_COM
#include "fuzz_common.h"
#include "oleaut32_typelib.cpp"
#include <stdlib.h>

static inline bool SUCCEEDED(HRESULT hr) { return hr >= 0; }
static inline bool FAILED(HRESULT hr) { return hr < 0; }

static WINAPI void *shim_CoTaskMemAlloc(SIZE_T n) { return tt_heap_alloc(n, false); }
static WINAPI void shim_CoTaskMemFree(void *p) { tt_heap_free(p); }
static WINAPI LCID shim_ConvertDefaultLocale(LCID l) { return l ? l : 0x0409; }
static WINAPI LONG shim_RegOpenKeyExW(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *) { return 2 /* ERROR_FILE_NOT_FOUND */; }

void *fuzz_lookup_hook(const char *dll, const char *name)
{
    if (!strcmp(dll, "ole32")) {
        if (!strcmp(name, "CoTaskMemAlloc")) return (void *)shim_CoTaskMemAlloc;
        if (!strcmp(name, "CoTaskMemFree")) return (void *)shim_CoTaskMemFree;
    }
    if (!strcmp(dll, "kernel32") && !strcmp(name, "ConvertDefaultLocale"))
        return (void *)shim_ConvertDefaultLocale;
    if (!strcmp(dll, "advapi32") && !strcmp(name, "RegOpenKeyExW"))
        return (void *)shim_RegOpenKeyExW;
    return nullptr;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 262144) return 0;
    TypeLibImpl *tl = new (std::nothrow) TypeLibImpl;
    if (!tl) return 0;
    tl->L.d.assign(data, data + size);

    Reader rd(tl->L);
    if (!rd.parse()) {
        tl->Release();
        return 0;
    }
    tl->finish();

    TLIBATTR *la = nullptr;
    if (SUCCEEDED(tl->GetLibAttr(&la)) && la)
        tl->ReleaseTLibAttr(la);

    BSTR lname = nullptr, ldoc = nullptr, lfile = nullptr;
    DWORD lctx = 0;
    if (SUCCEEDED(tl->GetDocumentation(-1, &lname, &ldoc, &lctx, &lfile))) {
        if (lname) tt_SysFreeString(lname);
        if (ldoc) tt_SysFreeString(ldoc);
        if (lfile) tt_SysFreeString(lfile);
    }

    CUSTDATA lcd{};
    if (SUCCEEDED(tl->GetAllCustData(&lcd)))
        tt_ClearCustData(&lcd);

    UINT ntypes = tl->GetTypeInfoCount();
    UINT lim = ntypes > 32 ? 32 : ntypes;
    for (UINT i = 0; i < lim; i++) {
        ITypeInfo *ti = nullptr;
        if (FAILED(tl->GetTypeInfo(i, &ti)) || !ti) continue;
        TYPEATTR *ta = nullptr;
        if (SUCCEEDED(ti->GetTypeAttr(&ta)) && ta) {
            UINT nf = ta->cFuncs > 32 ? 32 : ta->cFuncs;
            for (UINT f = 0; f < nf; f++) {
                FUNCDESC *fd = nullptr;
                if (SUCCEEDED(ti->GetFuncDesc(f, &fd)) && fd) {
                    BSTR names[8]{}; UINT got = 0;
                    if (SUCCEEDED(ti->GetNames(fd->memid, names, 8, &got)))
                        for (UINT k = 0; k < got; k++) if (names[k]) tt_SysFreeString(names[k]);
                    BSTR dll = nullptr, entry = nullptr; WORD ord = 0;
                    if (SUCCEEDED(ti->GetDllEntry(fd->memid, fd->invkind, &dll, &entry, &ord))) {
                        if (dll) tt_SysFreeString(dll);
                        if (entry) tt_SysFreeString(entry);
                    }
                    BSTR fnm = nullptr, fdc = nullptr, ffl = nullptr; DWORD fctx = 0;
                    if (SUCCEEDED(ti->GetDocumentation(fd->memid, &fnm, &fdc, &fctx, &ffl))) {
                        if (fnm) {
                            WCHAR *qnames[1] = { fnm }; MEMBERID mid = 0;
                            ti->GetIDsOfNames(qnames, 1, &mid);
                            tt_SysFreeString(fnm);
                        }
                        if (fdc) tt_SysFreeString(fdc);
                        if (ffl) tt_SysFreeString(ffl);
                    }
                    ti->ReleaseFuncDesc(fd);
                }
            }
            UINT nv = ta->cVars > 32 ? 32 : ta->cVars;
            for (UINT v = 0; v < nv; v++) {
                VARDESC *vd = nullptr;
                if (SUCCEEDED(ti->GetVarDesc(v, &vd)) && vd)
                    ti->ReleaseVarDesc(vd);
            }
            UINT ni = ta->cImplTypes > 16 ? 16 : ta->cImplTypes;
            for (UINT im = 0; im < ni; im++) {
                INT iflags = 0;
                ti->GetImplTypeFlags(im, &iflags);
                HREFTYPE href = 0;
                if (SUCCEEDED(ti->GetRefTypeOfImplType(im, &href))) {
                    ITypeInfo *ref = nullptr;
                    if (SUCCEEDED(ti->GetRefTypeInfo(href, &ref)) && ref)
                        ref->Release();
                }
            }
            {
                HREFTYPE dhref = 0;
                if (SUCCEEDED(ti->GetRefTypeOfImplType((UINT)-1, &dhref))) {
                    ITypeInfo *dref = nullptr;
                    if (SUCCEEDED(ti->GetRefTypeInfo(dhref, &dref)) && dref)
                        dref->Release();
                }
            }
            BSTR mops = nullptr;
            if (SUCCEEDED(ti->GetMops(MEMBERID_NIL, &mops)) && mops) tt_SysFreeString(mops);
            ITypeComp *tc = nullptr;
            if (SUCCEEDED(ti->GetTypeComp(&tc)) && tc) {
                WCHAR qn[] = { 'F', 'o', 'o', 0 };
                ITypeInfo *bti = nullptr; int bk = 0; BINDPTR bp{};
                if (SUCCEEDED(tc->Bind(qn, 0, 0, &bti, &bk, &bp)) && bti) {
                    if (bk == DESCKIND_FUNCDESC && bp.lpfuncdesc) bti->ReleaseFuncDesc(bp.lpfuncdesc);
                    else if (bk == DESCKIND_VARDESC && bp.lpvardesc) bti->ReleaseVarDesc(bp.lpvardesc);
                    else if (bk == DESCKIND_TYPECOMP && bp.lptcomp) bp.lptcomp->Release();
                    bti->Release();
                }
                tc->Release();
            }
            ti->ReleaseTypeAttr(ta);
        }
        BSTR tname = nullptr, tdoc = nullptr, tfile = nullptr;
        DWORD tctx = 0;
        if (SUCCEEDED(ti->GetDocumentation(MEMBERID_NIL, &tname, &tdoc, &tctx, &tfile))) {
            if (tname) {
                BOOL found = FALSE;
                tl->IsName(tname, 0, &found);
                ITypeInfo *ftis[4]{}; MEMBERID fids[4]{}; USHORT fn = 4;
                if (SUCCEEDED(tl->FindName(tname, 0, ftis, fids, &fn)))
                    for (USHORT k = 0; k < fn; k++) if (ftis[k]) ftis[k]->Release();
                tt_SysFreeString(tname);
            }
            if (tdoc) tt_SysFreeString(tdoc);
            if (tfile) tt_SysFreeString(tfile);
        }
        ti->Release();
    }

    tl->Release();
    return 0;
}
