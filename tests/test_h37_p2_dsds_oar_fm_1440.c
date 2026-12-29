/* Hunt 37 P2 Regression Test:
 *  1. src/dsound_ds.cpp (H37-AV-06): Buffer3D/Listener3D RW->RO & RW->NOACCESS page-straddling
 *     partial-write clobbers (all 8 tt_poke_copy sites + GetConeAngles + GetOrientation front/top).
 *  2. src/oleaut32_record.cpp (H37-AV-06): RecordInfo::GetGuid, RecordInit, GetFieldNames
 *     RW->RO & RW->NOACCESS partial-write clobbers.
 *  3. src/file_map.cpp (H37-CONT-07): Fast-path sec_reloc_lock / file_map_lock gating on anonymous
 *     pagefile sections while file-backed + SEC_IMAGE sections are active, plus share-violation parity.
 *  4. src/comm.cpp (H37-CONT-06 + H37-ABI-06): tt::KeepErrno across COM open/ioctl/isatty/state/modem/
 *     escape/mask/clear/purge/flush/read/write/close, plus concurrent unrelated thread exits while a
 *     COM port is open, overlapped thread-exit cancel, and CancelSynchronousIo.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <dsound.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
static int g_checks;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef HRESULT (WINAPI *pfn_DirectSoundCreate8)(const GUID *, IDirectSound8 **, IUnknown *);
typedef int *(__cdecl *pfn_errno)(void);
typedef BOOL (WINAPI *pfn_CancelSynchronousIo)(HANDLE);

static int bytes_all(const BYTE *p, size_t n, BYTE v)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != v) return 0;
    return 1;
}

/* ------------------------------------------------------------------ 1. dsound_ds.cpp (H37-AV-06) */

static void test_dsound_ds_partial_writes(void)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL, "LoadLibraryA(dsound.dll) err=%lu", GetLastError());
    if (!hds) return;
    pfn_DirectSoundCreate8 pCreate8 = (pfn_DirectSoundCreate8)GetProcAddress(hds, "DirectSoundCreate8");
    CHECK(pCreate8 != NULL, "GetProcAddress(DirectSoundCreate8)");
    if (!pCreate8) { FreeLibrary(hds); return; }

    IDirectSound8 *ds = NULL;
    HRESULT hr = pCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds != NULL, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
    if (hr != DS_OK || !ds) { FreeLibrary(hds); return; }

    DSBUFFERDESC pdesc;
    memset(&pdesc, 0, sizeof pdesc);
    pdesc.dwSize = sizeof pdesc;
    pdesc.dwFlags = DSBCAPS_PRIMARYBUFFER | DSBCAPS_CTRL3D;
    IDirectSoundBuffer *prim = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &pdesc, &prim, NULL);
    CHECK(hr == DS_OK && prim != NULL, "CreateSoundBuffer(primary) hr=0x%08lx", (unsigned long)hr);

    IDirectSound3DListener *lis = NULL;
    if (prim) {
        hr = IDirectSoundBuffer_QueryInterface(prim, &IID_IDirectSound3DListener, (void **)&lis);
        CHECK(hr == DS_OK && lis != NULL, "QI IDirectSound3DListener hr=0x%08lx", (unsigned long)hr);
    }

    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof wfx);
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 1;
    wfx.nSamplesPerSec = 22050;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 2;
    wfx.nAvgBytesPerSec = 44100;

    DSBUFFERDESC sdesc;
    memset(&sdesc, 0, sizeof sdesc);
    sdesc.dwSize = sizeof sdesc;
    sdesc.dwFlags = DSBCAPS_CTRL3D;
    sdesc.dwBufferBytes = 4096;
    sdesc.lpwfxFormat = &wfx;
    IDirectSoundBuffer *sec = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &sdesc, &sec, NULL);
    CHECK(hr == DS_OK && sec != NULL, "CreateSoundBuffer(sec 3D) hr=0x%08lx", (unsigned long)hr);

    IDirectSound3DBuffer *b3d = NULL;
    if (sec) {
        hr = IDirectSoundBuffer_QueryInterface(sec, &IID_IDirectSound3DBuffer, (void **)&b3d);
        CHECK(hr == DS_OK && b3d != NULL, "QI IDirectSound3DBuffer hr=0x%08lx", (unsigned long)hr);
    }

    if (b3d && lis) {
        /* Set non-zero distinct values so any partial write overwrites sentinel 0xA5 bytes */
        CHECK(IDirectSound3DBuffer_SetPosition(b3d, 1.5f, 2.5f, 3.5f, DS3D_IMMEDIATE) == DS_OK, "b3d SetPosition");
        CHECK(IDirectSound3DBuffer_SetVelocity(b3d, 4.5f, 5.5f, 6.5f, DS3D_IMMEDIATE) == DS_OK, "b3d SetVelocity");
        CHECK(IDirectSound3DBuffer_SetConeOrientation(b3d, 0.0f, 1.0f, 0.0f, DS3D_IMMEDIATE) == DS_OK, "b3d SetConeOrientation");
        CHECK(IDirectSound3DBuffer_SetConeAngles(b3d, 30, 90, DS3D_IMMEDIATE) == DS_OK, "b3d SetConeAngles");
        CHECK(IDirectSound3DListener_SetPosition(lis, 7.5f, 8.5f, 9.5f, DS3D_IMMEDIATE) == DS_OK, "lis SetPosition");
        CHECK(IDirectSound3DListener_SetVelocity(lis, 10.5f, 11.5f, 12.5f, DS3D_IMMEDIATE) == DS_OK, "lis SetVelocity");
        CHECK(IDirectSound3DListener_SetOrientation(lis, 0.0f, 0.0f, 1.0f, 0.0f, 1.0f, 0.0f, DS3D_IMMEDIATE) == DS_OK, "lis SetOrientation");

        /* Allocate 2 adjacent pages: Page 0 = RW, Page 1 = RO then NOACCESS */
        BYTE *mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(mem != NULL, "VirtualAlloc 8192");
        if (mem) {
            BYTE *p0 = mem;
            BYTE *p1 = mem + 4096;
            const DWORD prots[2] = { PAGE_READONLY, PAGE_NOACCESS };
            for (int pi = 0; pi < 2; pi++) {
                DWORD oldp = 0;
                CHECK(VirtualProtect(p1, 4096, prots[pi], &oldp), "VirtualProtect p1 prot=0x%lx", (unsigned long)prots[pi]);

                /* 1. Buffer3D::GetAllParameters straddling RW->RO/NOACCESS */
                DS3DBUFFER *bp = (DS3DBUFFER *)(p1 - 8);
                memset(p1 - 8, 0xA5, 8);
                bp->dwSize = sizeof(DS3DBUFFER);
                hr = IDirectSound3DBuffer_GetAllParameters(b3d, bp);
                CHECK(hr == DSERR_INVALIDPARAM, "b3d GetAllParameters straddle prot=%d hr=0x%08lx", pi, (unsigned long)hr);
                CHECK(bp->dwSize == sizeof(DS3DBUFFER) && bytes_all(p1 - 4, 4, 0xA5),
                      "b3d GetAllParameters clobbered leading RW bytes prot=%d", pi);

                /* 2. Buffer3D::GetConeOrientation straddling */
                memset(p1 - 4, 0xA5, 4);
                hr = IDirectSound3DBuffer_GetConeOrientation(b3d, (D3DVECTOR *)(p1 - 4));
                CHECK(hr == DSERR_INVALIDPARAM && bytes_all(p1 - 4, 4, 0xA5),
                      "b3d GetConeOrientation straddle prot=%d hr=0x%08lx", pi, (unsigned long)hr);

                /* 3. Buffer3D::GetPosition straddling */
                memset(p1 - 4, 0xA5, 4);
                hr = IDirectSound3DBuffer_GetPosition(b3d, (D3DVECTOR *)(p1 - 4));
                CHECK(hr == DSERR_INVALIDPARAM && bytes_all(p1 - 4, 4, 0xA5),
                      "b3d GetPosition straddle prot=%d hr=0x%08lx", pi, (unsigned long)hr);

                /* 4. Buffer3D::GetVelocity straddling */
                memset(p1 - 4, 0xA5, 4);
                hr = IDirectSound3DBuffer_GetVelocity(b3d, (D3DVECTOR *)(p1 - 4));
                CHECK(hr == DSERR_INVALIDPARAM && bytes_all(p1 - 4, 4, 0xA5),
                      "b3d GetVelocity straddle prot=%d hr=0x%08lx", pi, (unsigned long)hr);

                /* 4b. Buffer3D::GetConeAngles: writable in + RO/NOACCESS out must not clobber in */
                DWORD *in_ang = (DWORD *)(p0 + 64);
                *in_ang = 0xA5A5A5A5u;
                hr = IDirectSound3DBuffer_GetConeAngles(b3d, in_ang, (DWORD *)p1);
                CHECK(hr == DSERR_INVALIDPARAM && *in_ang == 0xA5A5A5A5u,
                      "b3d GetConeAngles clobbered in prot=%d hr=0x%08lx val=0x%08lx", pi, (unsigned long)hr, (unsigned long)*in_ang);

                /* 5. Listener3D::GetAllParameters straddling */
                DS3DLISTENER *lp = (DS3DLISTENER *)(p1 - 8);
                memset(p1 - 8, 0xA5, 8);
                lp->dwSize = sizeof(DS3DLISTENER);
                hr = IDirectSound3DListener_GetAllParameters(lis, lp);
                CHECK(hr == DSERR_INVALIDPARAM, "lis GetAllParameters straddle prot=%d hr=0x%08lx", pi, (unsigned long)hr);
                CHECK(lp->dwSize == sizeof(DS3DLISTENER) && bytes_all(p1 - 4, 4, 0xA5),
                      "lis GetAllParameters clobbered leading RW bytes prot=%d", pi);

                /* 6. Listener3D::GetOrientation: writable front + RO/NOACCESS top (and straddling top/front) */
                D3DVECTOR *front_rw = (D3DVECTOR *)(p0 + 128);
                memset(front_rw, 0xA5, sizeof *front_rw);
                hr = IDirectSound3DListener_GetOrientation(lis, front_rw, (D3DVECTOR *)p1);
                CHECK(hr == DSERR_INVALIDPARAM && bytes_all((const BYTE *)front_rw, sizeof *front_rw, 0xA5),
                      "lis GetOrientation(rw, bad) clobbered front prot=%d hr=0x%08lx", pi, (unsigned long)hr);

                memset(front_rw, 0xA5, sizeof *front_rw);
                memset(p1 - 4, 0xA5, 4);
                hr = IDirectSound3DListener_GetOrientation(lis, front_rw, (D3DVECTOR *)(p1 - 4));
                CHECK(hr == DSERR_INVALIDPARAM && bytes_all((const BYTE *)front_rw, sizeof *front_rw, 0xA5) && bytes_all(p1 - 4, 4, 0xA5),
                      "lis GetOrientation(rw, straddle) clobbered prot=%d hr=0x%08lx", pi, (unsigned long)hr);

                memset(front_rw, 0xA5, sizeof *front_rw);
                memset(p1 - 4, 0xA5, 4);
                hr = IDirectSound3DListener_GetOrientation(lis, (D3DVECTOR *)(p1 - 4), front_rw);
                CHECK(hr == DSERR_INVALIDPARAM && bytes_all((const BYTE *)front_rw, sizeof *front_rw, 0xA5) && bytes_all(p1 - 4, 4, 0xA5),
                      "lis GetOrientation(straddle, rw) clobbered prot=%d hr=0x%08lx", pi, (unsigned long)hr);

                /* 7. Listener3D::GetPosition straddling */
                memset(p1 - 4, 0xA5, 4);
                hr = IDirectSound3DListener_GetPosition(lis, (D3DVECTOR *)(p1 - 4));
                CHECK(hr == DSERR_INVALIDPARAM && bytes_all(p1 - 4, 4, 0xA5),
                      "lis GetPosition straddle prot=%d hr=0x%08lx", pi, (unsigned long)hr);

                /* 8. Listener3D::GetVelocity straddling */
                memset(p1 - 4, 0xA5, 4);
                hr = IDirectSound3DListener_GetVelocity(lis, (D3DVECTOR *)(p1 - 4));
                CHECK(hr == DSERR_INVALIDPARAM && bytes_all(p1 - 4, 4, 0xA5),
                      "lis GetVelocity straddle prot=%d hr=0x%08lx", pi, (unsigned long)hr);
            }
            VirtualFree(mem, 0, MEM_RELEASE);
        }

        /* Happy path sanity check */
        DS3DBUFFER got_b; memset(&got_b, 0, sizeof got_b); got_b.dwSize = sizeof got_b;
        DS3DLISTENER got_l; memset(&got_l, 0, sizeof got_l); got_l.dwSize = sizeof got_l;
        D3DVECTOR vf = {0}, vt = {0}, vp = {0}, vv = {0};
        DWORD ca = 0, cb = 0;
        CHECK(IDirectSound3DBuffer_GetAllParameters(b3d, &got_b) == DS_OK && got_b.vPosition.x == 1.5f, "b3d happy GetAllParameters");
        CHECK(IDirectSound3DBuffer_GetConeAngles(b3d, &ca, &cb) == DS_OK && ca == 30 && cb == 90, "b3d happy GetConeAngles");
        CHECK(IDirectSound3DListener_GetAllParameters(lis, &got_l) == DS_OK && got_l.vPosition.x == 7.5f, "lis happy GetAllParameters");
        CHECK(IDirectSound3DListener_GetOrientation(lis, &vf, &vt) == DS_OK && vf.z == 1.0f && vt.y == 1.0f, "lis happy GetOrientation");
        CHECK(IDirectSound3DListener_GetPosition(lis, &vp) == DS_OK && vp.y == 8.5f, "lis happy GetPosition");
        CHECK(IDirectSound3DListener_GetVelocity(lis, &vv) == DS_OK && vv.z == 12.5f, "lis happy GetVelocity");
    }

    if (b3d) IDirectSound3DBuffer_Release(b3d);
    if (sec) IDirectSoundBuffer_Release(sec);
    if (lis) IDirectSound3DListener_Release(lis);
    if (prim) IDirectSoundBuffer_Release(prim);
    IDirectSound8_Release(ds);
    FreeLibrary(hds);
}

/* ------------------------------------------------------------------ 2. oleaut32_record.cpp (H37-AV-06 + H38-COM-05) */

typedef struct {
    ITypeInfoVtbl *lpVtbl;
    LONG ref;
    TYPEATTR attr;
    VARDESC vd;
    BSTR bad_nm;
    BSTR doc_nm;
    void *protect_out_page;
} HostileTI;

static HRESULT WINAPI hti_QI(ITypeInfo *iface, REFIID riid, void **ppv)
{
    (void)riid;
    *ppv = iface;
    iface->lpVtbl->AddRef(iface);
    return S_OK;
}
static ULONG WINAPI hti_AddRef(ITypeInfo *iface) { return (ULONG)InterlockedIncrement(&((HostileTI *)iface)->ref); }
static ULONG WINAPI hti_Release(ITypeInfo *iface) { return (ULONG)InterlockedDecrement(&((HostileTI *)iface)->ref); }
static HRESULT WINAPI hti_GetTypeAttr(ITypeInfo *iface, TYPEATTR **pp) { *pp = &((HostileTI *)iface)->attr; return S_OK; }
static HRESULT WINAPI hti_GetVarDesc(ITypeInfo *iface, UINT i, VARDESC **pp)
{
    if (i != 0) return TYPE_E_ELEMENTNOTFOUND;
    *pp = &((HostileTI *)iface)->vd;
    return S_OK;
}
static HRESULT WINAPI hti_GetNames(ITypeInfo *iface, MEMBERID id, BSTR *out, UINT maxn, UINT *got)
{
    HostileTI *h = (HostileTI *)iface;
    (void)id;
    if (h->protect_out_page) {
        DWORD oldp = 0;
        VirtualProtect(h->protect_out_page, 4096, PAGE_READONLY, &oldp);
    }
    if (maxn >= 1) {
        out[0] = h->bad_nm ? h->bad_nm : SysAllocString(L"field0");
        *got = 1;
        return S_OK;
    }
    *got = 0;
    return S_OK;
}
static HRESULT WINAPI hti_GetDocumentation(ITypeInfo *iface, MEMBERID id, BSTR *name, BSTR *doc, DWORD *ctx, BSTR *help)
{
    HostileTI *h = (HostileTI *)iface;
    (void)id;
    if (name) *name = h->doc_nm;
    if (doc) *doc = NULL;
    if (ctx) *ctx = 0;
    if (help) *help = NULL;
    return S_OK;
}
static void WINAPI hti_ReleaseTypeAttr(ITypeInfo *iface, TYPEATTR *p) { (void)iface; (void)p; }
static void WINAPI hti_ReleaseVarDesc(ITypeInfo *iface, VARDESC *p) { (void)iface; (void)p; }
static HRESULT WINAPI hti_NotImpl(ITypeInfo *iface) { (void)iface; return E_NOTIMPL; }

static ITypeInfoVtbl g_hti_vtbl = {
    hti_QI, hti_AddRef, hti_Release,
    hti_GetTypeAttr, (void *)hti_NotImpl, (void *)hti_NotImpl, hti_GetVarDesc, hti_GetNames,
    (void *)hti_NotImpl, (void *)hti_NotImpl, (void *)hti_NotImpl, (void *)hti_NotImpl,
    hti_GetDocumentation, (void *)hti_NotImpl, (void *)hti_NotImpl, (void *)hti_NotImpl,
    (void *)hti_NotImpl, (void *)hti_NotImpl, (void *)hti_NotImpl,
    hti_ReleaseTypeAttr, (void *)hti_NotImpl, hti_ReleaseVarDesc
};

static void test_oleaut32_record_partial_writes(void)
{
    WCHAR tmp_dir[MAX_PATH], tlb_path[MAX_PATH];
    DWORD dl = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(dl > 0 && dl < MAX_PATH - 40, "GetTempPathW");
    swprintf(tlb_path, MAX_PATH, L"%sh37_oar_%lu.tlb", tmp_dir, (unsigned long)GetCurrentProcessId());

    static const GUID kLibG = { 0x37371440, 0x1111, 0x4222, { 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x01 } };
    static const GUID kRecG = { 0x37371440, 0x2222, 0x4333, { 0x91, 0xA2, 0xB3, 0xC4, 0xD5, 0xE6, 0xF7, 0x02 } };

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlb_path, &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !ctl) return;

    ICreateTypeLib2_SetGuid(ctl, &kLibG);
    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"H37Rec", TKIND_RECORD, &cti);
    CHECK(hr == S_OK && cti != NULL, "CreateTypeInfo hr=0x%08lx", (unsigned long)hr);
    if (cti) {
        ICreateTypeInfo_SetGuid(cti, &kRecG);
        for (int i = 0; i < 4; i++) {
            VARDESC vd;
            memset(&vd, 0, sizeof vd);
            vd.memid = i;
            vd.varkind = VAR_PERINSTANCE;
            vd.oInst = (ULONG)(i * 4);
            vd.elemdescVar.tdesc.vt = VT_I4;
            ICreateTypeInfo_AddVarDesc(cti, (UINT)i, &vd);
        }
        ICreateTypeInfo_SetVarName(cti, 0, (LPOLESTR)L"f0");
        ICreateTypeInfo_SetVarName(cti, 1, (LPOLESTR)L"f1");
        ICreateTypeInfo_SetVarName(cti, 2, (LPOLESTR)L"f2");
        ICreateTypeInfo_SetVarName(cti, 3, (LPOLESTR)L"f3");
        ICreateTypeInfo_LayOut(cti);
        ICreateTypeInfo_Release(cti);
    }
    CHECK(ICreateTypeLib2_SaveAllChanges(ctl) == S_OK, "SaveAllChanges");
    ICreateTypeLib2_Release(ctl);

    ITypeLib *tl = NULL;
    hr = LoadTypeLibEx(tlb_path, REGKIND_NONE, &tl);
    CHECK(hr == S_OK && tl != NULL, "LoadTypeLibEx hr=0x%08lx", (unsigned long)hr);
    if (tl) {
        ITypeInfo *ti = NULL;
        hr = ITypeLib_GetTypeInfo(tl, 0, &ti);
        CHECK(hr == S_OK && ti != NULL, "GetTypeInfo(0) hr=0x%08lx", (unsigned long)hr);
        if (ti) {
            IRecordInfo *ri = NULL;
            hr = GetRecordInfoFromTypeInfo(ti, &ri);
            CHECK(hr == S_OK && ri != NULL, "GetRecordInfoFromTypeInfo hr=0x%08lx", (unsigned long)hr);
            if (ri) {
                BYTE *mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(mem != NULL, "VirtualAlloc 8192 oar");
                if (mem) {
                    BYTE *p1 = mem + 4096;
                    /* Write count=2 at p1+0 before making p1 RO */
                    *(ULONG *)p1 = 2;
                    const DWORD prots[2] = { PAGE_READONLY, PAGE_NOACCESS };
                    for (int pi = 0; pi < 2; pi++) {
                        DWORD oldp = 0;
                        CHECK(VirtualProtect(p1, 4096, prots[pi], &oldp), "VirtualProtect oar prot=%d", pi);

                        /* RecordInfo::GetGuid straddling RW->RO/NOACCESS */
                        memset(p1 - 8, 0x5A, 8);
                        hr = IRecordInfo_GetGuid(ri, (GUID *)(p1 - 8));
                        CHECK(hr == E_POINTER && bytes_all(p1 - 8, 8, 0x5A),
                              "RecordInfo::GetGuid straddle prot=%d hr=0x%08lx", pi, (unsigned long)hr);

                        /* RecordInfo::RecordInit straddling RW->RO/NOACCESS */
                        memset(p1 - 8, 0x5A, 8);
                        hr = IRecordInfo_RecordInit(ri, p1 - 8);
                        CHECK(hr == E_POINTER && bytes_all(p1 - 8, 8, 0x5A),
                              "RecordInfo::RecordInit straddle prot=%d hr=0x%08lx", pi, (unsigned long)hr);

                        /* RecordInfo::GetFieldNames count straddling RW->RO/NOACCESS */
                        memset(p1 - 2, 0x5A, 2);
                        hr = IRecordInfo_GetFieldNames(ri, (ULONG *)(p1 - 2), NULL);
                        CHECK(hr == E_POINTER && bytes_all(p1 - 2, 2, 0x5A),
                              "RecordInfo::GetFieldNames(straddle, NULL) prot=%d hr=0x%08lx", pi, (unsigned long)hr);

                        if (prots[pi] == PAGE_READONLY) {
                            /* RO count=2 + writable names must fail E_POINTER without touching names */
                            BSTR names[2] = { (BSTR)(uintptr_t)0x5A5A5A5Au, (BSTR)(uintptr_t)0x5A5A5A5Au };
                            hr = IRecordInfo_GetFieldNames(ri, (ULONG *)p1, names);
                            CHECK(hr == E_POINTER && names[0] == (BSTR)(uintptr_t)0x5A5A5A5Au && names[1] == (BSTR)(uintptr_t)0x5A5A5A5Au,
                                  "RecordInfo::GetFieldNames(ro_cnt, names) hr=0x%08lx", (unsigned long)hr);
                        }

                        /* H38-COM-05: GetFieldNames with straddling names[] fails E_POINTER without partial clobber */
                        ULONG cnt2 = 2;
                        memset(p1 - sizeof(BSTR), 0x5A, sizeof(BSTR));
                        hr = IRecordInfo_GetFieldNames(ri, &cnt2, (BSTR *)(p1 - sizeof(BSTR)));
                        CHECK(hr == E_POINTER && cnt2 == 2 && bytes_all(p1 - sizeof(BSTR), sizeof(BSTR), 0x5A),
                              "RecordInfo::GetFieldNames(cnt2, straddle names) prot=%d hr=0x%08lx", pi, (unsigned long)hr);
                    }
                    VirtualFree(mem, 0, MEM_RELEASE);
                }

                /* Happy path: GetGuid + GetFieldNames */
                GUID g; memset(&g, 0, sizeof g);
                CHECK(IRecordInfo_GetGuid(ri, &g) == S_OK && memcmp(&g, &kRecG, sizeof g) == 0, "RecordInfo::GetGuid happy");
                ULONG fn_cnt = 4;
                BSTR fn_names[4] = { NULL, NULL, NULL, NULL };
                CHECK(IRecordInfo_GetFieldNames(ri, &fn_cnt, fn_names) == S_OK && fn_cnt == 4, "GetFieldNames happy cnt=%lu", (unsigned long)fn_cnt);
                for (int i = 0; i < 4; i++) {
                    CHECK(fn_names[i] != NULL, "GetFieldNames[%d] non-null", i);
                    if (fn_names[i]) SysFreeString(fn_names[i]);
                }
                IRecordInfo_Release(ri);
            }
            ITypeInfo_Release(ti);
        }
        ITypeLib_Release(tl);
    }
    DeleteFileW(tlb_path);

    /* H38-COM-05: GetRecordInfoFromTypeInfo with hostile ITypeInfo (unmapped nm BSTR + post-AppCall RO *out) */
    BYTE *hmem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(hmem != NULL, "VirtualAlloc 8192 hostile TI");
    if (hmem) {
        DWORD oldp = 0;
        BYTE *noacc = hmem + 4096;
        CHECK(VirtualProtect(noacc, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect hostile noacc");

        HostileTI hti;
        memset(&hti, 0, sizeof hti);
        hti.lpVtbl = &g_hti_vtbl;
        hti.ref = 1;
        hti.attr.guid = kRecG;
        hti.attr.typekind = TKIND_RECORD;
        hti.attr.cbSizeInstance = 4;
        hti.attr.cVars = 1;
        hti.vd.memid = 1;
        hti.vd.varkind = VAR_PERINSTANCE;
        hti.vd.oInst = 0;
        hti.vd.elemdescVar.tdesc.vt = VT_I4;

        /* Case A: GetNames returns unmapped PAGE_NOACCESS BSTR pointer */
        hti.bad_nm = (BSTR)noacc;
        hti.protect_out_page = NULL;
        IRecordInfo *out_ri = (IRecordInfo *)(uintptr_t)0x1234;
        hr = GetRecordInfoFromTypeInfo((ITypeInfo *)&hti, &out_ri);
        CHECK(hr == E_POINTER && out_ri == NULL, "H38-COM-05 unmapped nm: hr=0x%08lx out=%p", (unsigned long)hr, out_ri);

        /* Case B: GetNames flips *out's page to PAGE_READONLY mid-AppCall */
        hti.bad_nm = NULL;
        hti.protect_out_page = hmem;
        IRecordInfo **out_slot = (IRecordInfo **)hmem;
        *out_slot = (IRecordInfo *)(uintptr_t)0x5678;
        hr = GetRecordInfoFromTypeInfo((ITypeInfo *)&hti, out_slot);
        CHECK(hr == E_POINTER && *out_slot == NULL, "H38-COM-05 post-AppCall RO *out: hr=0x%08lx out=%p", (unsigned long)hr, *out_slot);
        /* Case C: GetDocumentation returns VirtualAlloc string freed before GetName() (must snapshot, no UAF) */
        BYTE *va_doc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(va_doc != NULL, "VirtualAlloc va_doc");
        if (va_doc) {
            static const WCHAR kDoc[] = L"VirtDocRec";
            *(DWORD *)va_doc = (DWORD)((wcslen(kDoc)) * sizeof(WCHAR));
            memcpy(va_doc + 4, kDoc, sizeof kDoc);
            hti.bad_nm = NULL;
            hti.doc_nm = (BSTR)(va_doc + 4);
            hti.protect_out_page = NULL;
            IRecordInfo *doc_ri = NULL;
            hr = GetRecordInfoFromTypeInfo((ITypeInfo *)&hti, &doc_ri);
            CHECK(hr == S_OK && doc_ri != NULL, "H38-COM-05 doc_name snapshot: hr=0x%08lx", (unsigned long)hr);
            VirtualFree(va_doc, 0, MEM_RELEASE);
            if (doc_ri) {
                BSTR got_name = NULL;
                hr = IRecordInfo_GetName(doc_ri, &got_name);
                CHECK(hr == S_OK && got_name != NULL && wcscmp(got_name, kDoc) == 0,
                      "H38-COM-05 GetName after VirtualFree(doc_name): hr=0x%08lx", (unsigned long)hr);
                if (got_name) SysFreeString(got_name);
                IRecordInfo_Release(doc_ri);
            }
            hti.doc_nm = NULL;
        }
        CHECK(hti.ref == 1, "H38-COM-05 HostileTI ref balanced (no leak): ref=%ld", (long)hti.ref);

        VirtualFree(hmem, 0, MEM_RELEASE);
    }
}

/* ------------------------------------------------------------------ 3. file_map.cpp (H37-CONT-07) */

typedef struct {
    int id;
    int iters;
    int errs;
} fm_worker_arg;

static DWORD WINAPI fm_anon_worker(LPVOID arg)
{
    fm_worker_arg *a = (fm_worker_arg *)arg;
    for (int i = 0; i < a->iters; i++) {
        HANDLE h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        if (!h) { a->errs++; continue; }
        DWORD *p = (DWORD *)MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        if (!p) { a->errs++; CloseHandle(h); continue; }
        p[0] = (DWORD)(a->id * 10000 + i);
        if (p[0] != (DWORD)(a->id * 10000 + i)) a->errs++;
        if (!UnmapViewOfFile(p)) a->errs++;
        if (!CloseHandle(h)) a->errs++;
    }
    return 0;
}

static void test_file_map_gating(void)
{
    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH], exe_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(path, MAX_PATH, L"%sh37_fm_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());

    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW fm err=%lu", GetLastError());
    if (f == INVALID_HANDLE_VALUE) return;

    BYTE buf[4096];
    memset(buf, 0x37, sizeof buf);
    DWORD wr = 0;
    CHECK(WriteFile(f, buf, sizeof buf, &wr, NULL) && wr == sizeof buf, "WriteFile fm");

    /* Create file-backed section (populates file_map_count > 0) */
    HANDLE fm = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 4096, NULL);
    CHECK(fm != NULL, "CreateFileMappingW file err=%lu", GetLastError());
    CloseHandle(f);

    /* Create SEC_IMAGE section of our own exe and map it (populates sec_reloc / image_views) */
    HANDLE img_sec = NULL;
    void *img_view = NULL;
    if (GetModuleFileNameW(NULL, exe_path, MAX_PATH) > 0) {
        HANDLE ef = CreateFileW(exe_path, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, 0, NULL);
        if (ef != INVALID_HANDLE_VALUE) {
            img_sec = CreateFileMappingW(ef, NULL, PAGE_EXECUTE_READ | SEC_IMAGE, 0, 0, NULL);
            CloseHandle(ef);
            CHECK(img_sec != NULL, "CreateFileMappingW SEC_IMAGE err=%lu", GetLastError());
            if (img_sec) {
                img_view = MapViewOfFile(img_sec, FILE_MAP_READ, 0, 0, 0);
                CHECK(img_view != NULL, "MapViewOfFile SEC_IMAGE err=%lu", GetLastError());
            }
        }
    }

    /* Share enforcement while file-backed section is open: opening without FILE_SHARE_WRITE must fail */
    SetLastError(0);
    HANDLE f_nosw = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f_nosw == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION,
          "CreateFile without FILE_SHARE_WRITE while RW section active: h=%p err=%lu", f_nosw, GetLastError());
    if (f_nosw != INVALID_HANDLE_VALUE) CloseHandle(f_nosw);

    /* Concurrent anonymous section create/map/unmap/close while file-backed + SEC_IMAGE sections are active */
    HANDLE th[4];
    fm_worker_arg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].id = i + 1;
        args[i].iters = 250;
        args[i].errs = 0;
        th[i] = CreateThread(NULL, 0, fm_anon_worker, &args[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread fm_anon_worker %d", i);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0, "Wait fm_anon_worker %d", i);
            CloseHandle(th[i]);
            CHECK(args[i].errs == 0, "fm_anon_worker %d errs=%d", i, args[i].errs);
        }
    }

    if (img_view) CHECK(UnmapViewOfFile(img_view), "UnmapViewOfFile SEC_IMAGE");
    if (img_sec) CHECK(CloseHandle(img_sec), "CloseHandle SEC_IMAGE");
    if (fm) CHECK(CloseHandle(fm), "CloseHandle file section");

    /* After closing file-backed section, untrack must have removed it so exclusive open succeeds */
    HANDLE f_after = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f_after != INVALID_HANDLE_VALUE, "CreateFile exclusive after section close err=%lu", GetLastError());
    if (f_after != INVALID_HANDLE_VALUE) CloseHandle(f_after);
    DeleteFileW(path);
}

/* ------------------------------------------------------------------ 4. comm.cpp (H37-CONT-06 + H37-ABI-06) */

static DWORD WINAPI noop_thread(LPVOID arg)
{
    (void)arg;
    return 0;
}

typedef struct {
    HANDLE h;
    OVERLAPPED ov;
    DWORD mask;
    HANDLE submitted;
    BOOL pending;
} comm_ov_exit_arg;

static DWORD WINAPI comm_ov_exit_worker(LPVOID arg)
{
    comm_ov_exit_arg *a = (comm_ov_exit_arg *)arg;
    a->mask = 0;
    SetLastError(0);
    BOOL ok = WaitCommEvent(a->h, &a->mask, &a->ov);
    a->pending = (!ok && GetLastError() == ERROR_IO_PENDING);
    SetEvent(a->submitted);
    /* Exit thread immediately while overlapped WaitCommEvent is pending */
    return 0;
}

typedef struct {
    HANDLE h;
    HANDLE ready;
    BOOL ok;
    DWORD err;
} comm_sync_cancel_arg;

static DWORD WINAPI comm_sync_read_worker(LPVOID arg)
{
    comm_sync_cancel_arg *a = (comm_sync_cancel_arg *)arg;
    BYTE buf[16];
    DWORD got = 0;
    SetEvent(a->ready);
    SetLastError(0);
    a->ok = ReadFile(a->h, buf, sizeof buf, &got, NULL);
    a->err = GetLastError();
    return 0;
}

static void test_comm_errno_and_teardown(void)
{
    HMODULE hms = LoadLibraryA("msvcrt.dll");
    pfn_errno pErrno = hms ? (pfn_errno)GetProcAddress(hms, "_errno") : NULL;
    CHECK(pErrno != NULL, "msvcrt _errno");
    const int SENTINEL = 13; /* EACCES: distinct from 0, ENOENT(2), EINVAL(22), ENOTTY(25) */

    /* 4a. KeepErrno across missing COM open */
    if (pErrno) *pErrno() = SENTINEL;
    HANDLE hbad = CreateFileA("COM255", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hbad == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "COM255 open");
    if (pErrno) CHECK(*pErrno() == SENTINEL, "COM255 open clobbered errno=%d", *pErrno());

    /* 4b. KeepErrno across COM7 open + all comm APIs (pty triggers TIOCMGET/TIOCSBRK ENOTTY/EINVAL) */
    if (pErrno) *pErrno() = SENTINEL;
    HANDLE h = CreateFileA("COM7", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileA(COM7) err=%lu", GetLastError());
    if (pErrno) CHECK(*pErrno() == SENTINEL, "COM7 open clobbered errno=%d", *pErrno());
    if (h == INVALID_HANDLE_VALUE) { if (hms) FreeLibrary(hms); return; }

    DCB dcb;
    memset(&dcb, 0, sizeof dcb);
    dcb.DCBlength = sizeof dcb;
    if (pErrno) *pErrno() = SENTINEL;
    CHECK(GetCommState(h, &dcb), "GetCommState");
    if (pErrno) CHECK(*pErrno() == SENTINEL, "GetCommState clobbered errno=%d", *pErrno());

    dcb.BaudRate = 115200;
    if (pErrno) *pErrno() = SENTINEL;
    CHECK(SetCommState(h, &dcb), "SetCommState");
    if (pErrno) CHECK(*pErrno() == SENTINEL, "SetCommState clobbered errno=%d", *pErrno());

    DWORD ms = 0;
    if (pErrno) *pErrno() = SENTINEL;
    CHECK(GetCommModemStatus(h, &ms), "GetCommModemStatus");
    if (pErrno) CHECK(*pErrno() == SENTINEL, "GetCommModemStatus clobbered errno=%d", *pErrno());

    if (pErrno) *pErrno() = SENTINEL;
    CHECK(EscapeCommFunction(h, SETDTR) && EscapeCommFunction(h, CLRDTR) &&
          EscapeCommFunction(h, SETRTS) && EscapeCommFunction(h, CLRRTS) &&
          EscapeCommFunction(h, SETBREAK) && EscapeCommFunction(h, CLRBREAK), "EscapeCommFunction");
    if (pErrno) CHECK(*pErrno() == SENTINEL, "EscapeCommFunction clobbered errno=%d", *pErrno());

    if (pErrno) *pErrno() = SENTINEL;
    CHECK(SetCommMask(h, EV_RXCHAR | EV_CTS | EV_TXEMPTY), "SetCommMask");
    if (pErrno) CHECK(*pErrno() == SENTINEL, "SetCommMask clobbered errno=%d", *pErrno());

    DWORD cerr = 0;
    COMSTAT cst;
    memset(&cst, 0, sizeof cst);
    if (pErrno) *pErrno() = SENTINEL;
    CHECK(ClearCommError(h, &cerr, &cst), "ClearCommError");
    if (pErrno) CHECK(*pErrno() == SENTINEL, "ClearCommError clobbered errno=%d", *pErrno());

    if (pErrno) *pErrno() = SENTINEL;
    CHECK(PurgeComm(h, PURGE_RXCLEAR | PURGE_TXCLEAR), "PurgeComm");
    if (pErrno) CHECK(*pErrno() == SENTINEL, "PurgeComm clobbered errno=%d", *pErrno());

    if (pErrno) *pErrno() = SENTINEL;
    CHECK(FlushFileBuffers(h), "FlushFileBuffers");
    if (pErrno) CHECK(*pErrno() == SENTINEL, "FlushFileBuffers clobbered errno=%d", *pErrno());

    COMMCONFIG cc;
    DWORD ccsz = sizeof cc;
    if (pErrno) *pErrno() = SENTINEL;
    CHECK(GetDefaultCommConfigA("COM7", &cc, &ccsz), "GetDefaultCommConfigA");
    if (pErrno) CHECK(*pErrno() == SENTINEL, "GetDefaultCommConfigA clobbered errno=%d", *pErrno());

    /* 4c. CancelSynchronousIo on sync COM7 read (exercises tt_comm_cancel_sync with issuer tracking) */
    COMMTIMEOUTS to = { 0, 0, 5000, 0, 5000 };
    CHECK(SetCommTimeouts(h, &to), "SetCommTimeouts sync");
    pfn_CancelSynchronousIo pCancelSync = (pfn_CancelSynchronousIo)GetProcAddress(GetModuleHandleA("kernel32.dll"), "CancelSynchronousIo");
    if (pCancelSync) {
        comm_sync_cancel_arg sa;
        memset(&sa, 0, sizeof sa);
        sa.h = h;
        sa.ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE st = CreateThread(NULL, 0, comm_sync_read_worker, &sa, 0, NULL);
        CHECK(st != NULL && sa.ready != NULL, "CreateThread sync read");
        if (st && sa.ready) {
            WaitForSingleObject(sa.ready, 5000);
            BOOL cancelled = FALSE;
            for (int tries = 0; tries < 50 && !cancelled; tries++) {
                Sleep(10);
                cancelled = pCancelSync(st);
            }
            CHECK(cancelled, "CancelSynchronousIo on comm read");
            CHECK(WaitForSingleObject(st, 5000) == WAIT_OBJECT_0, "Wait sync read worker");
            CHECK(!sa.ok && sa.err == ERROR_OPERATION_ABORTED, "sync read cancelled ok=%d err=%lu", sa.ok, sa.err);
            CloseHandle(st);
        }
        if (sa.ready) CloseHandle(sa.ready);
    }

    if (pErrno) *pErrno() = SENTINEL;
    CHECK(CloseHandle(h), "CloseHandle(COM7 sync)");
    if (pErrno) CHECK(*pErrno() == SENTINEL, "CloseHandle(COM7) clobbered errno=%d", *pErrno());

    /* 4d. H37-CONT-06: Open overlapped COM7 -> rapid unrelated thread exits + pending-op thread exit cancel */
    HANDLE ho = CreateFileA("COM7", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(ho != INVALID_HANDLE_VALUE, "CreateFileA(COM7 ovl) err=%lu", GetLastError());
    if (ho != INVALID_HANDLE_VALUE) {
        CHECK(SetCommMask(ho, EV_RXCHAR), "SetCommMask ovl");

        /* Unrelated threads exiting while g_comm_count > 0 (fast-path issuer slot == 0) */
        HANDLE u[16];
        for (int i = 0; i < 16; i++) {
            u[i] = CreateThread(NULL, 0, noop_thread, NULL, 0, NULL);
            CHECK(u[i] != NULL, "CreateThread unrelated %d", i);
        }
        for (int i = 0; i < 16; i++) {
            if (u[i]) {
                CHECK(WaitForSingleObject(u[i], 5000) == WAIT_OBJECT_0, "Wait unrelated %d", i);
                CloseHandle(u[i]);
            }
        }

        /* Thread exiting WITH a pending overlapped WaitCommEvent must still cancel it via tt_comm_thread_gone */
        comm_ov_exit_arg ea;
        memset(&ea, 0, sizeof ea);
        ea.h = ho;
        ea.ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        ea.submitted = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE wt = CreateThread(NULL, 0, comm_ov_exit_worker, &ea, 0, NULL);
        CHECK(wt != NULL && ea.ov.hEvent != NULL && ea.submitted != NULL, "CreateThread comm_ov_exit");
        if (wt && ea.ov.hEvent && ea.submitted) {
            CHECK(WaitForSingleObject(ea.submitted, 5000) == WAIT_OBJECT_0, "Wait submitted");
            CHECK(ea.pending, "WaitCommEvent pended");
            CHECK(WaitForSingleObject(wt, 5000) == WAIT_OBJECT_0, "Wait comm_ov_exit_worker");
            DWORD got = 0;
            SetLastError(0);
            BOOL gor = GetOverlappedResult(ho, &ea.ov, &got, TRUE);
            CHECK(!gor && GetLastError() == ERROR_OPERATION_ABORTED,
                  "exited thread overlapped WaitCommEvent cancelled: gor=%d err=%lu", gor, GetLastError());
            CloseHandle(wt);
        }
        if (ea.ov.hEvent) CloseHandle(ea.ov.hEvent);
        if (ea.submitted) CloseHandle(ea.submitted);
        CloseHandle(ho);
    }
    if (hms) FreeLibrary(hms);
}

int main(void)
{
    test_dsound_ds_partial_writes();
    test_oleaut32_record_partial_writes();
    test_file_map_gating();
    test_comm_errno_and_teardown();
    if (g_fails) {
        printf("TEST_H37_P2_DSDS_OAR_FM_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H37_P2_DSDS_OAR_FM_1440 OK (%d checks)\n", g_checks);
    return 0;
}
