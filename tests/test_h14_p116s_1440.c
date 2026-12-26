/*
 * Regression test for Hunt-14 Priority #6 Push 116 Stragglers:
 *   SIB-P6-11: avifil32!AVISaveVW 2-call ReadFormat TOCTOU heap OOB read & SEH unwind leak
 *   SIB-P6-16: credman CredEnumerate / CredReadDomainCredentials overflow-checked packing
 *   SIB-P6-13/14: non-throwing tt::try_make_shared / tt::try_make_unique across
 *                 cryptxml, wintrust_cat, oleaut32_ext, d2d1_effect, d2d1_target,
 *                 dmusic, wic_codecs, wic, crypto.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oaidl.h>
#include <oleauto.h>
#include <wincred.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH harness ---- */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* =====================================================================
 * 1. SIB-P6-11: avifil32!AVISaveVW 2-call ReadFormat TOCTOU & SEH unwind
 * ===================================================================== */
#define AVIERR_OK_T        ((HRESULT)0)
#define AVIERR_BADFORMAT_T ((HRESULT)0x80044066u)

typedef struct {
    DWORD fccType;
    DWORD fccHandler;
    DWORD dwFlags;
    DWORD dwCaps;
    WORD  wPriority;
    WORD  wLanguage;
    DWORD dwScale;
    DWORD dwRate;
    DWORD dwStart;
    DWORD dwLength;
    DWORD dwInitialFrames;
    DWORD dwSuggestedBufferSize;
    DWORD dwQuality;
    DWORD dwSampleSize;
    RECT  rcFrame;
    DWORD dwEditCount;
    DWORD dwFormatChangeCount;
    WCHAR szName[64];
} AVISTREAMINFOW_T;

struct MockAviStream;
typedef struct MockAviStreamVtbl {
    HRESULT (WINAPI *QueryInterface)(struct MockAviStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(struct MockAviStream *);
    ULONG   (WINAPI *Release)(struct MockAviStream *);
    HRESULT (WINAPI *Create)(struct MockAviStream *, LONG_PTR, LONG_PTR);
    HRESULT (WINAPI *Info)(struct MockAviStream *, AVISTREAMINFOW_T *, LONG);
    LONG    (WINAPI *FindSample)(struct MockAviStream *, LONG, LONG);
    HRESULT (WINAPI *ReadFormat)(struct MockAviStream *, LONG, void *, LONG *);
    HRESULT (WINAPI *SetFormat)(struct MockAviStream *, LONG, void *, LONG);
    HRESULT (WINAPI *Read)(struct MockAviStream *, LONG, LONG, void *, LONG, LONG *, LONG *);
    HRESULT (WINAPI *Write)(struct MockAviStream *, LONG, LONG, void *, LONG, DWORD, LONG *, LONG *);
    HRESULT (WINAPI *Delete)(struct MockAviStream *, LONG, LONG);
    HRESULT (WINAPI *ReadData)(struct MockAviStream *, DWORD, void *, LONG *);
    HRESULT (WINAPI *WriteData)(struct MockAviStream *, DWORD, void *, LONG);
    HRESULT (WINAPI *SetInfo)(struct MockAviStream *, AVISTREAMINFOW_T *, LONG);
} MockAviStreamVtbl;

enum {
    FMT_MODE_VALID = 0,
    FMT_MODE_INFLATE,
    FMT_MODE_NEGATIVE,
    FMT_MODE_ZERO,
    FMT_MODE_SHRINK,
    FMT_MODE_SEH
};

typedef struct MockAviStream {
    const MockAviStreamVtbl *lpVtbl;
    volatile LONG refs;
    int mode;
    int readfmt_calls;
} MockAviStream;

static HRESULT WINAPI ms_QI(MockAviStream *s, REFIID iid, void **out)
{
    (void)s; (void)iid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_AddRef(MockAviStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ms_Release(MockAviStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ms_Create(MockAviStream *s, LONG_PTR a, LONG_PTR b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI ms_Info(MockAviStream *s, AVISTREAMINFOW_T *psi, LONG lSize)
{
    (void)s;
    if (!psi || lSize < (LONG)sizeof(AVISTREAMINFOW_T)) return E_INVALIDARG;
    memset(psi, 0, sizeof(*psi));
    psi->fccType = 0x73646976u; /* 'vids' */
    psi->fccHandler = 0x20424944u; /* 'DIB ' */
    psi->dwScale = 1;
    psi->dwRate = 30;
    psi->dwStart = 0;
    psi->dwLength = 0;
    psi->rcFrame.right = 4;
    psi->rcFrame.bottom = 4;
    return AVIERR_OK_T;
}
static LONG WINAPI ms_FindSample(MockAviStream *s, LONG pos, LONG flags) { (void)s; (void)flags; return pos; }
static HRESULT WINAPI ms_ReadFormat(MockAviStream *s, LONG pos, void *lpFormat, LONG *lpcbFormat)
{
    (void)pos;
    if (!lpcbFormat) return E_INVALIDARG;
    s->readfmt_calls++;
    if (!lpFormat) {
        *lpcbFormat = (s->mode == FMT_MODE_SHRINK) ? 64 : (LONG)sizeof(BITMAPINFOHEADER);
        return AVIERR_OK_T;
    }
    if (s->mode == FMT_MODE_SEH) {
        RaiseException(0xE0144011u, 0, 0, NULL);
        return AVIERR_OK_T;
    }
    BITMAPINFOHEADER bih;
    memset(&bih, 0, sizeof(bih));
    bih.biSize = sizeof(bih);
    bih.biWidth = 4;
    bih.biHeight = 4;
    bih.biPlanes = 1;
    bih.biBitCount = 24;
    bih.biCompression = BI_RGB;
    bih.biSizeImage = 4 * 4 * 3;
    memcpy(lpFormat, &bih, sizeof(bih));
    if (s->mode == FMT_MODE_INFLATE) {
        *lpcbFormat = 0x100000; /* 1 MiB > 40-byte allocation */
    } else if (s->mode == FMT_MODE_NEGATIVE) {
        *lpcbFormat = -1;
    } else if (s->mode == FMT_MODE_ZERO) {
        *lpcbFormat = 0;
    } else {
        *lpcbFormat = (LONG)sizeof(BITMAPINFOHEADER);
    }
    return AVIERR_OK_T;
}
static HRESULT WINAPI ms_SetFormat(MockAviStream *s, LONG p, void *f, LONG cb) { (void)s; (void)p; (void)f; (void)cb; return E_NOTIMPL; }
static HRESULT WINAPI ms_Read(MockAviStream *s, LONG a, LONG b, void *c, LONG d, LONG *e, LONG *f)
{ (void)s; (void)a; (void)b; (void)c; (void)d; if (e) *e = 0; if (f) *f = 0; return AVIERR_OK_T; }
static HRESULT WINAPI ms_Write(MockAviStream *s, LONG a, LONG b, void *c, LONG d, DWORD e, LONG *f, LONG *g)
{ (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; return E_NOTIMPL; }
static HRESULT WINAPI ms_Delete(MockAviStream *s, LONG a, LONG b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI ms_ReadData(MockAviStream *s, DWORD a, void *b, LONG *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ms_WriteData(MockAviStream *s, DWORD a, void *b, LONG c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ms_SetInfo(MockAviStream *s, AVISTREAMINFOW_T *a, LONG b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }

static const MockAviStreamVtbl g_ms_vtbl = {
    ms_QI, ms_AddRef, ms_Release, ms_Create, ms_Info, ms_FindSample,
    ms_ReadFormat, ms_SetFormat, ms_Read, ms_Write, ms_Delete,
    ms_ReadData, ms_WriteData, ms_SetInfo
};

typedef void (WINAPI *pAVIFileInit)(void);
typedef void (WINAPI *pAVIFileExit)(void);
typedef HRESULT (WINAPI *pAVISaveVW)(const WCHAR *, const GUID *, void *, int, void **, void **);

struct avi_seh_ctx {
    pAVISaveVW save_vw;
    const WCHAR *path;
    void *stream;
};
static void run_avi_seh(void *arg)
{
    struct avi_seh_ctx *c = (struct avi_seh_ctx *)arg;
    void *streams[1] = { c->stream };
    c->save_vw(c->path, NULL, NULL, 1, streams, NULL);
}

static void test_sib_p6_11_avisavevw(const WCHAR *tmp_dir)
{
    HMODULE hAvi = LoadLibraryA("avifil32.dll");
    CHECK(hAvi != NULL, "LoadLibrary(avifil32.dll) failed");
    if (!hAvi) return;
    pAVIFileInit init_fn = (pAVIFileInit)GetProcAddress(hAvi, "AVIFileInit");
    pAVIFileExit exit_fn = (pAVIFileExit)GetProcAddress(hAvi, "AVIFileExit");
    pAVISaveVW save_vw = (pAVISaveVW)GetProcAddress(hAvi, "AVISaveVW");
    CHECK(init_fn && exit_fn && save_vw, "avifil32 exports missing");
    if (!init_fn || !exit_fn || !save_vw) { FreeLibrary(hAvi); return; }

    init_fn();

    WCHAR path[512];
    MockAviStream ms;
    void *streams[1] = { &ms };

    /* 1a. Inflated 2nd-call fmt_sz must fail with AVIERR_BADFORMAT (no OOB read!) */
    swprintf(path, 512, L"%ls\\p116s_inflate.avi", tmp_dir);
    ms.lpVtbl = &g_ms_vtbl; ms.refs = 1; ms.mode = FMT_MODE_INFLATE; ms.readfmt_calls = 0;
    HRESULT hr = save_vw(path, NULL, NULL, 1, streams, NULL);
    CHECK(hr == AVIERR_BADFORMAT_T, "AVISaveVW(inflate) expected AVIERR_BADFORMAT (0x80044066), got 0x%08lx", (unsigned long)hr);
    CHECK(ms.refs == 1, "AVISaveVW(inflate) leaked stream ref: %ld", (long)ms.refs);
    DeleteFileW(path);

    /* 1b. Negative 2nd-call fmt_sz must fail with AVIERR_BADFORMAT */
    swprintf(path, 512, L"%ls\\p116s_neg.avi", tmp_dir);
    ms.refs = 1; ms.mode = FMT_MODE_NEGATIVE; ms.readfmt_calls = 0;
    hr = save_vw(path, NULL, NULL, 1, streams, NULL);
    CHECK(hr == AVIERR_BADFORMAT_T, "AVISaveVW(negative) expected AVIERR_BADFORMAT (0x80044066), got 0x%08lx", (unsigned long)hr);
    CHECK(ms.refs == 1, "AVISaveVW(negative) leaked stream ref: %ld", (long)ms.refs);
    DeleteFileW(path);

    /* 1c. Zero 2nd-call fmt_sz must fail with AVIERR_BADFORMAT */
    swprintf(path, 512, L"%ls\\p116s_zero.avi", tmp_dir);
    ms.refs = 1; ms.mode = FMT_MODE_ZERO; ms.readfmt_calls = 0;
    hr = save_vw(path, NULL, NULL, 1, streams, NULL);
    CHECK(hr == AVIERR_BADFORMAT_T, "AVISaveVW(zero) expected AVIERR_BADFORMAT (0x80044066), got 0x%08lx", (unsigned long)hr);
    CHECK(ms.refs == 1, "AVISaveVW(zero) leaked stream ref: %ld", (long)ms.refs);
    DeleteFileW(path);

    /* 1d. SEH unwind inside 2nd ReadFormat must unwind cleanly without leaking stream or file */
    swprintf(path, 512, L"%ls\\p116s_seh.avi", tmp_dir);
    ms.refs = 1; ms.mode = FMT_MODE_SEH; ms.readfmt_calls = 0;
    struct seh_node sn = { 0, 0 };
    struct avi_seh_ctx ctx = { save_vw, path, &ms };
    int caught = seh_call(run_avi_seh, &ctx, &sn);
    CHECK(caught == 1 && sn.code == 0xE0144011u, "AVISaveVW(SEH) expected caught 0xE0144011, got caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
    CHECK(ms.refs == 1, "AVISaveVW(SEH) leaked stream ref on unwind: %ld", (long)ms.refs);
    CHECK(DeleteFileW(path) != 0, "AVISaveVW(SEH) output file stayed locked after unwind (err=%lu)", (unsigned long)GetLastError());

    /* 1e. Shrinking 2nd-call fmt_sz (64 -> 40) must succeed */
    swprintf(path, 512, L"%ls\\p116s_shrink.avi", tmp_dir);
    ms.refs = 1; ms.mode = FMT_MODE_SHRINK; ms.readfmt_calls = 0;
    hr = save_vw(path, NULL, NULL, 1, streams, NULL);
    CHECK(hr == AVIERR_OK_T, "AVISaveVW(shrink 64->40) failed: 0x%08lx", (unsigned long)hr);
    CHECK(ms.refs == 1, "AVISaveVW(shrink) leaked stream ref: %ld", (long)ms.refs);
    DeleteFileW(path);

    /* 1f. Normal valid 2nd-call fmt_sz (40 -> 40) must succeed */
    swprintf(path, 512, L"%ls\\p116s_valid.avi", tmp_dir);
    ms.refs = 1; ms.mode = FMT_MODE_VALID; ms.readfmt_calls = 0;
    hr = save_vw(path, NULL, NULL, 1, streams, NULL);
    CHECK(hr == AVIERR_OK_T, "AVISaveVW(valid 40->40) failed: 0x%08lx", (unsigned long)hr);
    CHECK(ms.refs == 1, "AVISaveVW(valid) leaked stream ref: %ld", (long)ms.refs);
    DeleteFileW(path);

    exit_fn();
    FreeLibrary(hAvi);
}

/* =====================================================================
 * 2. SIB-P6-16 & SIB-P6-13/14 smoke checks on modified subsystems
 * ===================================================================== */
static void test_credman_smoke(void)
{
    WCHAR target[] = L"TitaniaP116sCredTest";
    WCHAR user[] = L"p116s_user";
    BYTE secret[] = { 'p', '1', '1', '6', 's' };
    CREDENTIALW c;
    memset(&c, 0, sizeof(c));
    c.Type = CRED_TYPE_GENERIC;
    c.TargetName = target;
    c.CredentialBlobSize = sizeof(secret);
    c.CredentialBlob = secret;
    c.Persist = CRED_PERSIST_SESSION;
    c.UserName = user;

    CHECK(CredWriteW(&c, 0) != 0, "CredWriteW failed (%lu)", (unsigned long)GetLastError());
    DWORD cnt = 0;
    PCREDENTIALW *list = NULL;
    CHECK(CredEnumerateW(L"TitaniaP116s*", 0, &cnt, &list) != 0 && cnt >= 1 && list != NULL,
          "CredEnumerateW failed (%lu)", (unsigned long)GetLastError());
    if (list) CredFree(list);
    CHECK(CredDeleteW(target, CRED_TYPE_GENERIC, 0) != 0, "CredDeleteW failed (%lu)", (unsigned long)GetLastError());
}

static void test_bcrypt_multihash_smoke(void)
{
    HMODULE hBc = LoadLibraryA("bcrypt.dll");
    CHECK(hBc != NULL, "LoadLibrary(bcrypt.dll) failed");
    if (!hBc) return;
    typedef LONG (WINAPI *pOpenAlg)(void **, const WCHAR *, const WCHAR *, ULONG);
    typedef LONG (WINAPI *pCloseAlg)(void *, ULONG);
    typedef LONG (WINAPI *pCreateMH)(void *, void **, ULONG, BYTE *, ULONG, BYTE *, ULONG, ULONG);
    typedef LONG (WINAPI *pDestroyHash)(void *);
    pOpenAlg open_alg = (pOpenAlg)GetProcAddress(hBc, "BCryptOpenAlgorithmProvider");
    pCloseAlg close_alg = (pCloseAlg)GetProcAddress(hBc, "BCryptCloseAlgorithmProvider");
    pCreateMH create_mh = (pCreateMH)GetProcAddress(hBc, "BCryptCreateMultiHash");
    pDestroyHash destroy_h = (pDestroyHash)GetProcAddress(hBc, "BCryptDestroyHash");
    CHECK(open_alg && close_alg && create_mh && destroy_h, "bcrypt exports missing");
    if (open_alg && close_alg && create_mh && destroy_h) {
        void *alg = NULL, *mh = NULL;
        LONG st = open_alg(&alg, L"SHA256", NULL, 0);
        CHECK(st == 0 && alg != NULL, "BCryptOpenAlgorithmProvider failed: 0x%08lx", (unsigned long)st);
        if (st == 0 && alg) {
            st = create_mh(alg, &mh, 2, NULL, 0, NULL, 0, 0);
            CHECK(st == 0 && mh != NULL, "BCryptCreateMultiHash failed: 0x%08lx", (unsigned long)st);
            if (mh) destroy_h(mh);
            close_alg(alg, 0);
        }
    }
    FreeLibrary(hBc);
}

static void test_cryptxml_smoke(void)
{
    HMODULE hXml = LoadLibraryA("cryptxml.dll");
    CHECK(hXml != NULL, "LoadLibrary(cryptxml.dll) failed");
    if (!hXml) return;
    typedef struct { ULONG cbSize; const WCHAR *wszAlgorithm; ULONG cbEncoded; BYTE *pbEncoded; } CXML_ALG;
    typedef struct { DWORD dwCharset; ULONG cbData; BYTE *pbData; } CXML_BLOB;
    typedef HRESULT (WINAPI *pOpenEnc)(void *, DWORD, const WCHAR *, const void *, ULONG, const void *, void **);
    typedef HRESULT (WINAPI *pAddObj)(void *, DWORD, const void *, ULONG, const CXML_BLOB *, const void **);
    typedef HRESULT (WINAPI *pCreateRef)(void *, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const CXML_ALG *, ULONG, const CXML_ALG *, void **);
    typedef HRESULT (WINAPI *pClose)(void *);
    pOpenEnc open_enc = (pOpenEnc)GetProcAddress(hXml, "CryptXmlOpenToEncode");
    pAddObj add_obj = (pAddObj)GetProcAddress(hXml, "CryptXmlAddObject");
    pCreateRef create_ref = (pCreateRef)GetProcAddress(hXml, "CryptXmlCreateReference");
    pClose close_xml = (pClose)GetProcAddress(hXml, "CryptXmlClose");
    CHECK(open_enc && add_obj && create_ref && close_xml, "cryptxml exports missing");
    if (open_enc && add_obj && create_ref && close_xml) {
        void *hsig = NULL;
        HRESULT hr = open_enc(NULL, 0, L"sig1", NULL, 0, NULL, &hsig);
        CHECK(hr == S_OK && hsig != NULL, "CryptXmlOpenToEncode failed: 0x%08lx", (unsigned long)hr);
        if (hr == S_OK && hsig) {
            const char obj_xml[] = "<Object Id=\"obj1\">hello</Object>";
            CXML_BLOB blob = { 1 /* UTF8 */, (ULONG)(sizeof(obj_xml) - 1), (BYTE *)obj_xml };
            const void *pobj = NULL;
            hr = add_obj(hsig, 0, NULL, 0, &blob, &pobj);
            CHECK(hr == S_OK && pobj != NULL, "CryptXmlAddObject failed: 0x%08lx", (unsigned long)hr);

            CXML_ALG sha256 = { sizeof(CXML_ALG), L"http://www.w3.org/2001/04/xmlenc#sha256", 0, NULL };
            void *href = NULL;
            hr = create_ref(hsig, 0, L"ref1", L"#obj1", NULL, &sha256, 0, NULL, &href);
            CHECK(hr == S_OK && href != NULL, "CryptXmlCreateReference failed: 0x%08lx", (unsigned long)hr);
            if (href) close_xml(href);
            close_xml(hsig);
        }
    }
    FreeLibrary(hXml);
}

static void test_oleaut_typelib_smoke(const WCHAR *tmp_dir)
{
    WCHAR tlb_path[512];
    swprintf(tlb_path, 512, L"%ls\\p116s.tlb", tmp_dir);
    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(SYS_WIN32, tlb_path, &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 failed: 0x%08lx", (unsigned long)hr);
    if (hr == S_OK && ctl) {
        GUID cg = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_I4;
        v.lVal = 42;
        hr = ctl->lpVtbl->SetCustData(ctl, &cg, &v);
        CHECK(hr == S_OK, "ICreateTypeLib2::SetCustData failed: 0x%08lx", (unsigned long)hr);
        ICreateTypeInfo *cti = NULL;
        hr = ctl->lpVtbl->CreateTypeInfo(ctl, L"MyEnum", TKIND_ENUM, &cti);
        CHECK(hr == S_OK && cti != NULL, "CreateTypeInfo failed: 0x%08lx", (unsigned long)hr);
        if (cti) {
            VARDESC vd;
            memset(&vd, 0, sizeof(vd));
            vd.memid = 1;
            vd.varkind = VAR_CONST;
            vd.elemdescVar.tdesc.vt = VT_I4;
            vd.lpvarValue = &v;
            hr = cti->lpVtbl->AddVarDesc(cti, 0, &vd);
            CHECK(hr == S_OK, "AddVarDesc(VAR_CONST) failed: 0x%08lx", (unsigned long)hr);
            ICreateTypeInfo2 *cti2 = NULL;
            if (SUCCEEDED(cti->lpVtbl->QueryInterface(cti, &IID_ICreateTypeInfo2, (void **)&cti2)) && cti2) {
                hr = cti2->lpVtbl->SetCustData(cti2, &cg, &v);
                CHECK(hr == S_OK, "ICreateTypeInfo2::SetCustData failed: 0x%08lx", (unsigned long)hr);
                cti2->lpVtbl->Release(cti2);
            }
            cti->lpVtbl->Release(cti);
        }
        ctl->lpVtbl->Release(ctl);
    }
    DeleteFileW(tlb_path);
}

int main(void)
{
    WCHAR tmp_dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW failed");
    while (n > 0 && (tmp_dir[n - 1] == L'\\' || tmp_dir[n - 1] == L'/')) tmp_dir[--n] = 0;

    test_sib_p6_11_avisavevw(tmp_dir);
    test_credman_smoke();
    test_bcrypt_multihash_smoke();
    test_cryptxml_smoke();
    test_oleaut_typelib_smoke(tmp_dir);

    if (g_fails == 0) {
        printf("TEST_H14_P116S_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H14_P116S_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
