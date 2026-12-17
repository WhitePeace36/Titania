/* Wave 1071: sweep85 (live Windows 11 26100) parity for the shell ordinals and the Media Foundation byte streams.
 *  1. Exports Win11 26100 does not have: shell32 SheRemoveQuotesA/W, SheShortenPathA/W, PathIsTemporaryW by name
 *     (#714 stays), shlwapi #261 SHCreateTimerQueue / #262 SHDeleteTimerQueue.
 *  2. shlwapi #186 SHSimulateDrop: DragEnter's HRESULT is ignored, Drop gets the caller's effects back, TRUE after
 *     DragLeave.
 *  3. shlwapi #190 IUnknown_HandleIRestrict: E_NOTIMPL without an object or IServiceProvider, QueryService's
 *     failure as is, the handler's HRESULT, a NULL result faults (STATUS_ACCESS_VIOLATION).
 *  4. MFCreateTempFile / MFCreateFile MF_OPENMODE_RESET_IF_EXIST: needs write access and an existing file.
 *  5. A closed file byte stream: Close/Flush E_INVALIDARG, GetLength/IsEndOfStream/Read/Write MF_E_INVALIDREQUEST,
 *     no capabilities, SetLength E_UNEXPECTED; read-only SetLength E_FAIL.
 *  6. MFCreateStreamOnMFByteStream(Ex): counts untouched on failure, Seek rules and order, Commit/Revert
 *     STG_E_INVALIDFUNCTION, Clone shares the position, CopyTo writes empty chunks and reports nothing on failure,
 *     Ex refuses other IIDs with E_INVALIDARG.
 *  7. IMFByteStream::Seek reports the position when it fails; SetLength below the position pulls it back.
 *     File byte streams too; Seek from positions >= 2^63, nothing past 2^64.
 *  8. MFValidateMediaTypeSize: GUID_NULL takes any block, unknown format types MF_E_UNSUPPORTED_FORMAT.
 *  9. i386: every export pops exactly its stdcall arguments.
 * Prints WAVE_1071 OK. */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <mfobjects.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include "abi32.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

#define MF_E_INVALIDREQUEST_ ((HRESULT)0xC00D36B2)
#define MF_E_UNSUPPORTED_FORMAT_ ((HRESULT)0xC00D3E98)
#define DEAD 0xDEADu

static HMODULE shlwapi, shell32, mfplat;
static FARPROC ord(HMODULE m, int n) { return GetProcAddress(m, MAKEINTRESOURCEA(n)); }

static jmp_buf g_jmp;
static volatile LONG g_catch;
static volatile DWORD g_code;
static LONG CALLBACK veh(PEXCEPTION_POINTERS ep)
{
    if (!g_catch) return EXCEPTION_CONTINUE_SEARCH;
    g_catch = 0;
    g_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_jmp, 1);
}

static const GUID iid_unknown = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID iid_istream = { 0x0000000c, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID iid_ipersiststream = { 0x00000109, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID iid_mfbytestream = { 0xad4c1b00, 0x4bf7, 0x422f, { 0x91, 0x75, 0x75, 0x66, 0x93, 0xd9, 0x13, 0x0d } };
static const GUID iid_mfattributes = { 0x2cd2d921, 0xc447, 0x44a7, { 0xa1, 0x3c, 0x4a, 0xda, 0xbf, 0xc2, 0x47, 0xe3 } };
static const GUID iid_service_provider = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa } };
static const GUID sid_restriction = { 0xd12f26b2, 0xd90a, 0x11d0, { 0x83, 0x0d, 0x00, 0xaa, 0x00, 0x5b, 0x43, 0x83 } };
static const GUID iid_restrict = { 0xd12f26b1, 0xd90a, 0x11d0, { 0x83, 0x0d, 0x00, 0xaa, 0x00, 0x5b, 0x43, 0x83 } };
static const GUID mf_audio = { 0x73647561, 0, 0x10, { 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71 } };
static const GUID guid_null;

/* ------------------------------------------------------------ 1. exports */
static void test_exports(void)
{
    static const char *const gone[] = { "SheRemoveQuotesW", "SheRemoveQuotesA", "SheShortenPathW", "SheShortenPathA", "PathIsTemporaryW" };
    for (unsigned i = 0; i < sizeof gone / sizeof *gone; i++) {
        CHECK(!GetProcAddress(shell32, gone[i]));
        if (GetProcAddress(shell32, gone[i])) printf("shell32 still exports %s\n", gone[i]);
    }
    CHECK(!GetProcAddress(shlwapi, "PathIsTemporaryW"));
    CHECK(ord(shell32, 714) != NULL);   /* PathIsTemporaryW by ordinal */
    CHECK(!ord(shlwapi, 261) && !ord(shlwapi, 262));
    CHECK(!GetProcAddress(shlwapi, "SHCreateTimerQueue") && !GetProcAddress(shlwapi, "SHDeleteTimerQueue"));
    CHECK(ord(shlwapi, 264) && ord(shlwapi, 265));   /* the neighbours stay */
}

/* ------------------------------------------------------------ 2. SHSimulateDrop */
typedef struct { void **vtbl; } obj;
static ULONG STDMETHODCALLTYPE o_addref(obj *o) { (void)o; return 2; }
static ULONG STDMETHODCALLTYPE o_release(obj *o) { (void)o; return 1; }
static HRESULT STDMETHODCALLTYPE o_qi_none(obj *o, const GUID *iid, void **out) { (void)o; (void)iid; *out = NULL; return E_NOINTERFACE; }

static HRESULT enter_hr, drop_hr;
static int eff_mode;   /* 0: DragEnter sets 0, 1: sets DROPEFFECT_COPY, 2: leaves it */
static char trace[16];
static DWORD drop_saw, enter_keys;
static POINTL enter_pt;
static void note(char c) { size_t n = strlen(trace); if (n + 1 < sizeof trace) { trace[n] = c; trace[n + 1] = 0; } }
static HRESULT STDMETHODCALLTYPE dt_enter(obj *o, void *d, DWORD k, POINTL p, DWORD *e)
{
    (void)o; (void)d;
    note('E');
    enter_keys = k;
    enter_pt = p;
    if (eff_mode == 0) *e = 0;
    else if (eff_mode == 1) *e = DROPEFFECT_COPY;
    return enter_hr;
}
static HRESULT STDMETHODCALLTYPE dt_over(obj *o, DWORD k, POINTL p, DWORD *e) { (void)o; (void)k; (void)p; (void)e; note('O'); return S_OK; }
static HRESULT STDMETHODCALLTYPE dt_leave(obj *o) { (void)o; note('L'); return S_OK; }
static HRESULT STDMETHODCALLTYPE dt_drop(obj *o, void *d, DWORD k, POINTL p, DWORD *e) { (void)o; (void)d; (void)k; (void)p; note('D'); drop_saw = *e; return drop_hr; }
static void *dt_vtbl[] = { (void *)o_qi_none, (void *)o_addref, (void *)o_release, (void *)dt_enter, (void *)dt_over, (void *)dt_leave, (void *)dt_drop };
static obj drop_target = { dt_vtbl };

static HRESULT drop(HRESULT eh, HRESULT dh, int mode, DWORD keys, POINTL *pt, DWORD *eff)
{
    HRESULT (WINAPI *sim_drop)(void *, void *, DWORD, POINTL *, DWORD *) = (void *)ord(shlwapi, 186);
    enter_hr = eh;
    drop_hr = dh;
    eff_mode = mode;
    trace[0] = 0;
    drop_saw = DEAD;
    return sim_drop(&drop_target, NULL, keys, pt, eff);
}

static void test_simulate_drop(void)
{
    CHECK(ord(shlwapi, 186) != NULL);
    if (!ord(shlwapi, 186)) return;
    POINTL pt = { 57, 6 };
    DWORD eff = 7;
    /* DragEnter fails but leaves an effect: Drop runs with the caller's 7 again, its HRESULT comes back */
    CHECK(drop(E_FAIL, E_FAIL, 1, 0x19, &pt, &eff) == E_FAIL);
    CHECK(!strcmp(trace, "ED") && drop_saw == 7 && eff == 7 && enter_keys == 0x19 && enter_pt.x == 57 && enter_pt.y == 6);
    /* the caller allowed nothing, DragEnter set COPY: Drop still sees 0 */
    eff = 0;
    CHECK(drop(S_OK, S_FALSE, 1, 0x36, NULL, &eff) == S_FALSE);
    CHECK(!strcmp(trace, "ED") && drop_saw == 0 && eff == 0 && enter_pt.x == 0 && enter_pt.y == 0);
    /* DragEnter leaves no effect: DragLeave and TRUE, whatever DragEnter returned */
    eff = 7;
    CHECK(drop((HRESULT)0x80040100, (HRESULT)0x80040100, 0, 0x2B, &pt, &eff) == 1);
    CHECK(!strcmp(trace, "EL") && drop_saw == DEAD && eff == 0);
    CHECK(drop(E_FAIL, S_OK, 0, 0, NULL, NULL) == 1 && !strcmp(trace, "EL"));
    /* no effect pointer: link | move | copy, untouched by DragEnter */
    CHECK(drop(E_FAIL, (HRESULT)0x80040100, 2, 0x15, &pt, NULL) == (HRESULT)0x80040100);
    CHECK(!strcmp(trace, "ED") && drop_saw == 7);
    CHECK(drop(S_OK, E_FAIL, 1, 0x3F, &pt, NULL) == E_FAIL && drop_saw == 7);
    /* a caller's 0 that DragEnter leaves alone: DragLeave */
    eff = 0;
    CHECK(drop(S_FALSE, S_OK, 2, 0x28, NULL, &eff) == 1 && !strcmp(trace, "EL") && eff == 0);
}

/* ------------------------------------------------------------ 3. IUnknown_HandleIRestrict */
static int qi_sp, qs_calls, qs_ok, inner_calls, sp_mode;   /* 0: no IServiceProvider, 1: QueryService fails, 2: handler */
static HRESULT inner_hr;
static HRESULT STDMETHODCALLTYPE ir_is(obj *o, const GUID *id, DWORD action, VARIANT *v, DWORD *res)
{
    (void)o; (void)id; (void)action; (void)v;
    inner_calls++;
    *res = 1;
    return inner_hr;
}
static void *ir_vtbl[] = { (void *)o_qi_none, (void *)o_addref, (void *)o_release, (void *)ir_is };
static obj handler = { ir_vtbl };
static HRESULT STDMETHODCALLTYPE sp_qi(obj *o, const GUID *iid, void **out)
{
    *out = NULL;
    if (!memcmp(iid, &iid_service_provider, sizeof *iid)) {
        qi_sp++;
        if (sp_mode) { *out = o; return S_OK; }
    }
    return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE sp_qs(obj *o, const GUID *sid, const GUID *iid, void **out)
{
    (void)o;
    qs_calls++;
    qs_ok = !memcmp(sid, &sid_restriction, sizeof *sid) && !memcmp(iid, &iid_restrict, sizeof *iid);
    *out = NULL;
    if (sp_mode == 2) { *out = &handler; return S_OK; }
    return E_FAIL;
}
static void *sp_vtbl[] = { (void *)sp_qi, (void *)o_addref, (void *)o_release, (void *)sp_qs };
static obj provider = { sp_vtbl };

static void test_handle_irestrict(void)
{
    HRESULT (WINAPI *irestrict)(void *, const GUID *, DWORD, VARIANT *, DWORD *) = (void *)ord(shlwapi, 190);
    CHECK(irestrict != NULL);
    if (!irestrict) return;
    static const GUID group = { 1, 2, 3, { 4 } };
    DWORD res = DEAD;
    CHECK(irestrict(NULL, &group, 7, NULL, &res) == E_NOTIMPL && res == DEAD);
    sp_mode = 0;
    qi_sp = qs_calls = inner_calls = 0;
    CHECK(irestrict(&provider, &group, 7, NULL, &res) == E_NOTIMPL && qi_sp == 1 && !qs_calls);
    sp_mode = 1;
    CHECK(irestrict(&provider, &group, 7, NULL, &res) == E_FAIL && qs_calls == 1 && qs_ok && !inner_calls);
    sp_mode = 2;
    static const HRESULT hrs[] = { S_OK, S_FALSE, E_ACCESSDENIED };
    for (int i = 0; i < 3; i++) {
        inner_hr = hrs[i];
        res = 0;
        CHECK(irestrict(&provider, &group, 7, NULL, &res) == hrs[i] && res == 1);
    }
    CHECK(inner_calls == 3);
    /* a NULL result faults before the object is looked at */
    for (int i = 0; i < 2; i++) {
        qi_sp = 0;
        g_code = 0;
        if (!setjmp(g_jmp)) {
            g_catch = 1;
            irestrict(i ? &provider : NULL, &group, 7, NULL, NULL);
            g_catch = 0;
        }
        CHECK(g_code == EXCEPTION_ACCESS_VIOLATION && !qi_sp);
    }
}

/* ------------------------------------------------------------ 4-8. Media Foundation byte streams */
typedef HRESULT (WINAPI *startup_t)(ULONG, DWORD);
typedef HRESULT (WINAPI *temp_t)(DWORD, DWORD, DWORD, IMFByteStream **);
typedef HRESULT (WINAPI *file_t)(DWORD, DWORD, DWORD, const WCHAR *, IMFByteStream **);
typedef HRESULT (WINAPI *on_stream_t)(IStream *, IMFByteStream **);
typedef HRESULT (WINAPI *son_t)(IMFByteStream *, IStream **);
typedef HRESULT (WINAPI *son_ex_t)(IMFByteStream *, const GUID *, void **);
typedef HRESULT (WINAPI *validate_t)(GUID, BYTE *, UINT32);
typedef HRESULT (WINAPI *hglobal_t)(HGLOBAL, BOOL, IStream **);
static temp_t mk_temp;
static file_t mk_file;
static on_stream_t on_stream;
static son_t son;
static son_ex_t son_ex;
static validate_t validate;
static hglobal_t on_hglobal;

static LARGE_INTEGER li(LONGLONG v) { LARGE_INTEGER x; x.QuadPart = v; return x; }
static ULARGE_INTEGER uli(ULONGLONG v) { ULARGE_INTEGER x; x.QuadPart = v; return x; }
static ULONGLONG st_pos(IStream *s)
{
    ULARGE_INTEGER p;
    p.QuadPart = DEAD;
    return IStream_Seek(s, li(0), STREAM_SEEK_CUR, &p) == S_OK ? p.QuadPart : DEAD;
}

static void test_open_modes(void)
{
    IMFByteStream *bs = (IMFByteStream *)1;
    CHECK(mk_temp(MF_ACCESSMODE_READ, MF_OPENMODE_RESET_IF_EXIST, 2, &bs) == E_INVALIDARG && !bs);
    bs = (IMFByteStream *)1;
    CHECK(mk_temp(MF_ACCESSMODE_READWRITE, MF_OPENMODE_RESET_IF_EXIST, 1, &bs) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !bs);
    CHECK(mk_temp(MF_ACCESSMODE_READWRITE, MF_OPENMODE_FAIL_IF_NOT_EXIST, 0, &bs) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !bs);
    WCHAR path[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, path);
    lstrcatW(path, L"wave1071_reset.bin");
    DeleteFileW(path);
    CHECK(mk_file(MF_ACCESSMODE_WRITE, MF_OPENMODE_RESET_IF_EXIST, 0, path, &bs) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !bs);
    CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES);
    CHECK(mk_file(MF_ACCESSMODE_READ, MF_OPENMODE_RESET_IF_EXIST, 0, path, &bs) == E_INVALIDARG && !bs);
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, "0123456789", 10, &n, NULL) && n == 10);
    CloseHandle(f);
    CHECK(mk_file(MF_ACCESSMODE_READWRITE, MF_OPENMODE_RESET_IF_EXIST, 0, path, &bs) == S_OK && bs);
    if (bs) {
        QWORD len = DEAD;
        CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len == 0);   /* truncated */
        IMFByteStream_Release(bs);
    }
    DeleteFileW(path);
}

static void test_closed_file(void)
{
    IMFByteStream *bs = NULL;
    /* read-only temp file: writes are refused, SetLength fails with E_FAIL */
    CHECK(mk_temp(MF_ACCESSMODE_READ, MF_OPENMODE_DELETE_IF_EXIST, 0, &bs) == S_OK && bs);
    if (!bs) return;
    IStream *s = NULL, *dst = NULL;
    CHECK(son(bs, &s) == S_OK && s);
    if (!s) { IMFByteStream_Release(bs); return; }
    BYTE buf[64];
    ULONG io = DEAD;
    memset(buf, 7, sizeof buf);
    CHECK(IStream_Write(s, buf, 64, &io) == E_ACCESSDENIED && io == DEAD);
    CHECK(IMFByteStream_SetLength(bs, 5) == E_FAIL);
    DWORD caps = DEAD;
    CHECK(IMFByteStream_GetCapabilities(bs, &caps) == S_OK && caps == (MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE));

    CHECK(IMFByteStream_Close(bs) == S_OK);
    CHECK(IMFByteStream_Close(bs) == E_INVALIDARG);
    CHECK(IMFByteStream_Flush(bs) == E_INVALIDARG);
    QWORD len = DEAD, pos = DEAD;
    BOOL eos = 7;
    CHECK(IMFByteStream_GetCapabilities(bs, &caps) == S_OK && caps == 0);
    CHECK(IMFByteStream_GetLength(bs, &len) == MF_E_INVALIDREQUEST_ && len == DEAD);
    CHECK(IMFByteStream_GetCurrentPosition(bs, &pos) == S_OK && pos == 0);
    CHECK(IMFByteStream_IsEndOfStream(bs, &eos) == MF_E_INVALIDREQUEST_ && eos == 7);
    CHECK(IMFByteStream_Read(bs, buf, 4, &io) == MF_E_INVALIDREQUEST_);
    CHECK(IMFByteStream_Write(bs, buf, 4, &io) == MF_E_INVALIDREQUEST_);
    CHECK(IMFByteStream_SetLength(bs, 5) == E_UNEXPECTED);

    /* the IStream over it */
    io = DEAD;
    CHECK(IStream_Read(s, buf, 0, &io) == MF_E_INVALIDREQUEST_ && io == DEAD);
    CHECK(IStream_Read(s, buf, 7, &io) == MF_E_INVALIDREQUEST_ && io == DEAD);
    CHECK(IStream_Write(s, buf, 1, &io) == MF_E_INVALIDREQUEST_ && io == DEAD);
    ULARGE_INTEGER np = uli(DEAD);
    CHECK(IStream_Seek(s, li(1048576), 3, &np) == MF_E_INVALIDREQUEST_ && np.QuadPart == DEAD);   /* before the origin check */
    CHECK(IStream_Seek(s, li(5), STREAM_SEEK_SET, &np) == MF_E_INVALIDREQUEST_ && np.QuadPart == DEAD);
    STATSTG st;
    memset(&st, 0, sizeof st);
    CHECK(IStream_Stat(s, &st, STATFLAG_NONAME) == MF_E_INVALIDREQUEST_ && st.type == 0 && st.cbSize.QuadPart == 0);
    CHECK(IStream_SetSize(s, uli(1000)) == E_UNEXPECTED);
    IStream *cl = NULL;
    CHECK(IStream_Clone(s, &cl) == S_OK && cl);   /* a clone of a closed stream works and fails the same way */
    if (cl) {
        CHECK(IStream_Read(cl, buf, 16, &io) == MF_E_INVALIDREQUEST_ && io == DEAD);
        IStream_Release(cl);
    }

    /* CopyTo a closed destination: fails even with nothing to copy, the counts stay 0 */
    IMFByteStream *mem = NULL;
    IStream *hg = NULL;
    CHECK(on_hglobal(NULL, TRUE, &hg) == S_OK && hg && on_stream(hg, &mem) == S_OK && mem);
    if (mem && son(mem, &dst) == S_OK && dst) {
        ULARGE_INTEGER rd = uli(DEAD), wr = uli(DEAD);
        CHECK(IStream_CopyTo(dst, s, uli(4096), &rd, &wr) == MF_E_INVALIDREQUEST_ && rd.QuadPart == 0 && wr.QuadPart == 0);
        CHECK(IStream_Write(dst, buf, 64, &io) == S_OK && io == 64);
        CHECK(IStream_Seek(dst, li(0), STREAM_SEEK_SET, NULL) == S_OK);
        rd = wr = uli(DEAD);
        CHECK(IStream_CopyTo(dst, s, uli(4096), &rd, &wr) == MF_E_INVALIDREQUEST_ && rd.QuadPart == 0 && wr.QuadPart == 0);
        rd = wr = uli(DEAD);
        CHECK(IStream_CopyTo(dst, s, uli(0), &rd, &wr) == S_OK && rd.QuadPart == 0 && wr.QuadPart == 0);
        /* CopyTo from the closed stream */
        CHECK(IStream_CopyTo(s, dst, uli(100), &rd, &wr) == MF_E_INVALIDREQUEST_ && rd.QuadPart == 0 && wr.QuadPart == 0);
        IStream_Release(dst);
    }
    if (mem) IMFByteStream_Release(mem);
    if (hg) IStream_Release(hg);
    IStream_Release(s);
    IMFByteStream_Release(bs);
}

static void test_stream_wrapper(void)
{
    IStream *hg = NULL, *hg2 = NULL, *s = NULL, *s2 = NULL;
    IMFByteStream *bs = NULL, *bs2 = NULL;
    CHECK(on_hglobal(NULL, TRUE, &hg) == S_OK && on_stream(hg, &bs) == S_OK && bs);
    CHECK(on_hglobal(NULL, TRUE, &hg2) == S_OK && on_stream(hg2, &bs2) == S_OK && bs2);
    if (!bs || !bs2 || son(bs, &s) != S_OK || son(bs2, &s2) != S_OK) { printf("FAIL: no HGLOBAL byte streams\n"); fails++; return; }
    BYTE buf[256], in[256];
    for (int i = 0; i < 256; i++) buf[i] = (BYTE)(i * 3 + 1);
    ULONG io = 0;
    QWORD pos = DEAD, len = DEAD;

    /* Ex: only the stream's own interfaces */
    static const GUID *const bad[] = { &iid_ipersiststream, &iid_mfbytestream, &iid_mfattributes };
    for (int i = 0; i < 3; i++) {
        void *o = (void *)1;
        CHECK(son_ex(bs, bad[i], &o) == E_INVALIDARG && !o);
    }
    void *o = NULL;
    CHECK(son_ex(bs, &iid_istream, &o) == S_OK && o);
    if (o) IUnknown_Release((IUnknown *)o);
    o = NULL;
    CHECK(son_ex(bs, &iid_unknown, &o) == S_OK && o);
    if (o) IUnknown_Release((IUnknown *)o);

    /* Seek */
    ULARGE_INTEGER np = uli(DEAD);
    CHECK(IStream_Seek(s, li(5), STREAM_SEEK_END, &np) == E_INVALIDARG && np.QuadPart == DEAD);   /* past the end from END */
    CHECK(IMFByteStream_GetCurrentPosition(bs, &pos) == S_OK && pos == 0);
    CHECK(IStream_Seek(s, li(-100), STREAM_SEEK_END, &np) == E_INVALIDARG && np.QuadPart == DEAD);
    CHECK(IStream_Seek(s, li(17), 3, &np) == E_INVALIDARG && np.QuadPart == DEAD);
    CHECK(IStream_Seek(s, li(5), STREAM_SEEK_CUR, &np) == S_OK && np.QuadPart == 5);   /* past the end from CUR/SET is fine */
    CHECK(IStream_Seek(s, li(17), STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 17);
    CHECK(IStream_Seek(s, li(-1), STREAM_SEEK_CUR, &np) == S_OK && np.QuadPart == 16);
    CHECK(IStream_Seek(s, li(-17), STREAM_SEEK_CUR, &np) == E_INVALIDARG && st_pos(s) == 16);
    CHECK(IStream_Seek(s, li(0), STREAM_SEEK_SET, NULL) == S_OK);
    CHECK(IStream_Write(s, buf, 10, &io) == S_OK && io == 10);
    CHECK(IStream_Seek(s, li(-4), STREAM_SEEK_END, &np) == S_OK && np.QuadPart == 6);
    CHECK(IStream_Seek(s, li(0), STREAM_SEEK_END, &np) == S_OK && np.QuadPart == 10);

    /* IMFByteStream::Seek: an unknown origin or a negative position fails and reports where the stream is */
    pos = DEAD;
    CHECK(IMFByteStream_Seek(bs, (MFBYTESTREAM_SEEK_ORIGIN)2, -1, 0, &pos) == E_INVALIDARG && pos == 10);
    pos = DEAD;
    CHECK(IMFByteStream_Seek(bs, msoBegin, -1, 0, &pos) == E_INVALIDARG && pos == 10);
    pos = DEAD;
    CHECK(IMFByteStream_Seek(bs, msoCurrent, 0x100000, 0, &pos) == S_OK && pos == 0x10000A);
    CHECK(IMFByteStream_Seek(bs, msoBegin, 7, 0, NULL) == S_OK);

    /* SetSize below the position pulls it back: the next write lands at the new end */
    CHECK(IStream_SetSize(s, uli(0)) == S_OK);
    CHECK(IMFByteStream_GetCurrentPosition(bs, &pos) == S_OK && pos == 0);
    CHECK(IStream_Write(s, buf, 1, &io) == S_OK && io == 1);
    CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len == 1);
    CHECK(IStream_SetSize(s, uli(0x100)) == S_OK && st_pos(s) == 1);   /* growing leaves it */
    CHECK(IMFByteStream_SetLength(bs, 0) == S_OK && st_pos(s) == 0);

    /* Commit / Revert / region locks */
    CHECK(IStream_Commit(s, STGC_DEFAULT) == STG_E_INVALIDFUNCTION);
    CHECK(IStream_Commit(s, STGC_OVERWRITE) == STG_E_INVALIDFUNCTION);
    CHECK(IStream_Revert(s) == STG_E_INVALIDFUNCTION);
    CHECK(IStream_LockRegion(s, uli(0), uli(16), LOCK_WRITE) == STG_E_INVALIDFUNCTION);

    /* Clone: one more wrapper of the same byte stream (one position) */
    CHECK(IStream_Write(s, buf, 32, &io) == S_OK && io == 32);
    IStream *cl = NULL;
    CHECK(IStream_Clone(s, &cl) == S_OK && cl && cl != s);
    CHECK(IStream_Clone(s, NULL) == STG_E_INVALIDPOINTER);
    if (cl) {
        CHECK(IStream_Seek(cl, li(0), STREAM_SEEK_SET, NULL) == S_OK);
        memset(in, 0, sizeof in);
        CHECK(IStream_Read(cl, in, 16, &io) == S_OK && io == 16 && !memcmp(in, buf, 16));
        CHECK(st_pos(s) == 16);
        IStream_Release(cl);
    }

    /* CopyTo: counts on success, a short source stops it */
    ULARGE_INTEGER rd = uli(DEAD), wr = uli(DEAD);
    CHECK(IStream_CopyTo(s, s2, uli(8), &rd, &wr) == S_OK && rd.QuadPart == 8 && wr.QuadPart == 8);
    CHECK(IStream_CopyTo(s, s2, uli(100), &rd, &wr) == S_OK && rd.QuadPart == 8 && wr.QuadPart == 8);
    CHECK(IStream_CopyTo(s, s2, uli(100), &rd, &wr) == S_OK && rd.QuadPart == 0 && wr.QuadPart == 0);
    CHECK(IMFByteStream_GetLength(bs2, &len) == S_OK && len == 16);
    CHECK(IStream_Seek(s2, li(0), STREAM_SEEK_SET, NULL) == S_OK);
    memset(in, 0, sizeof in);
    CHECK(IStream_Read(s2, in, sizeof in, &io) == S_OK && io == 16 && !memcmp(in, buf + 16, 16));
    io = DEAD;
    CHECK(IStream_Read(s2, in, 4, &io) == S_OK && io == 0);   /* at the end */

    IStream_Release(s);
    IStream_Release(s2);
    IMFByteStream_Release(bs);
    IMFByteStream_Release(bs2);
    IStream_Release(hg);
    IStream_Release(hg2);
}

/* a file byte stream: SetLength below the position pulls it back; Seek works from 2^63 up and stops at 2^64 */
static void test_file_positions(void)
{
    IMFByteStream *bs = NULL;
    CHECK(mk_temp(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, 0, &bs) == S_OK && bs);
    if (!bs) return;
    const LONGLONG min64 = -0x7fffffffffffffffLL - 1;
    QWORD pos = DEAD, len = DEAD;
    ULONG io = 0;
    CHECK(IMFByteStream_Write(bs, (const BYTE *)"0123456789", 10, &io) == S_OK && io == 10);
    CHECK(IMFByteStream_SetLength(bs, 0x100) == S_OK);
    CHECK(IMFByteStream_GetCurrentPosition(bs, &pos) == S_OK && pos == 10);   /* growing leaves it */
    CHECK(IMFByteStream_SetLength(bs, 4) == S_OK);
    CHECK(IMFByteStream_GetCurrentPosition(bs, &pos) == S_OK && pos == 4);
    CHECK(IMFByteStream_Write(bs, (const BYTE *)"x", 1, &io) == S_OK && io == 1);   /* lands at the new end */
    CHECK(IMFByteStream_GetLength(bs, &len) == S_OK && len == 5);

    CHECK(IMFByteStream_SetCurrentPosition(bs, 1ULL << 63) == S_OK);
    pos = DEAD;
    CHECK(IMFByteStream_Seek(bs, msoCurrent, 0, 0, &pos) == S_OK && pos == 1ULL << 63);
    CHECK(IMFByteStream_Seek(bs, msoCurrent, -1, 0, &pos) == S_OK && pos == (1ULL << 63) - 1);
    CHECK(IMFByteStream_Seek(bs, msoCurrent, min64, 0, &pos) == E_INVALIDARG && pos == (1ULL << 63) - 1);
    CHECK(IMFByteStream_SetCurrentPosition(bs, ~0ULL - 1) == S_OK);
    CHECK(IMFByteStream_Seek(bs, msoCurrent, 1, 0, &pos) == S_OK && pos == ~0ULL);
    CHECK(IMFByteStream_Seek(bs, msoCurrent, 1, 0, &pos) == E_INVALIDARG && pos == ~0ULL);   /* past 2^64 */
    CHECK(IMFByteStream_Seek(bs, msoCurrent, 0x7fffffffffffffffLL, 0, &pos) == E_INVALIDARG && pos == ~0ULL);
    CHECK(IMFByteStream_Seek(bs, msoCurrent, min64, 0, &pos) == S_OK && pos == (1ULL << 63) - 1);
    IMFByteStream_Release(bs);
}

static void test_validate(void)
{
    static BYTE blk[1024];
    memset(blk, 0, sizeof blk);
    CHECK(validate(guid_null, blk, 87) == S_OK);
    CHECK(validate(guid_null, blk, 17) == S_OK);
    CHECK(validate(guid_null, blk, 0) == S_OK);
    CHECK(validate(guid_null, NULL, 0) == S_OK);
    CHECK(validate(mf_audio, blk, 1000) == MF_E_UNSUPPORTED_FORMAT_);
    static const GUID key = { 0x5357385a, 0x0001, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 1 } };
    CHECK(validate(key, blk, 88) == MF_E_UNSUPPORTED_FORMAT_);
    CHECK(validate(key, NULL, 88) == E_INVALIDARG);   /* a size without a block */
    static const GUID wave = { 0x05589f81, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
    CHECK(validate(wave, blk, 88) == S_OK);
    blk[16] = 87;   /* WAVEFORMATEX.cbSize past the block */
    CHECK(validate(wave, blk, 88) == (HRESULT)0xC00D36B4 /* MF_E_INVALIDMEDIATYPE */);
}

#ifdef __i386__
static void test_i386_arity(void)
{
    static DWORD res;
    static const struct { int n; const char *what; } calls[] = {   /* in the order of fns */
        { 5, "SHSimulateDrop" }, { 5, "IUnknown_HandleIRestrict" }, { 6, "MFValidateMediaTypeSize" },
        { 3, "MFCreateStreamOnMFByteStreamEx" }, { 2, "MFCreateStreamOnMFByteStream" }, { 1, "shell32 #714" },
    };
    FARPROC fns[6] = { ord(shlwapi, 186), ord(shlwapi, 190), GetProcAddress(mfplat, "MFValidateMediaTypeSize"),
                       GetProcAddress(mfplat, "MFCreateStreamOnMFByteStreamEx"), GetProcAddress(mfplat, "MFCreateStreamOnMFByteStream"),
                       ord(shell32, 714) };
    for (unsigned i = 0; i < sizeof calls / sizeof *calls; i++) {
        unsigned args[8] = { 0 }, eax = 0;
        if (i == 1) args[4] = (unsigned)(ULONG_PTR)&res;   /* a NULL result faults */
        CHECK(fns[i] != NULL);
        if (!fns[i]) continue;
        int drift = abi32_esp_drift((const void *)fns[i], args, calls[i].n, 0, &eax);
        if (drift) printf("%s drift %d bytes\n", calls[i].what, drift);
        CHECK(drift == 0);
    }
}
#endif

int main(void)
{
    shlwapi = LoadLibraryA("shlwapi.dll");
    shell32 = LoadLibraryA("shell32.dll");
    mfplat = LoadLibraryA("mfplat.dll");
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    CHECK(shlwapi && shell32 && mfplat && ole32);
    if (!shlwapi || !shell32 || !mfplat || !ole32) return 1;
    AddVectoredExceptionHandler(1, veh);
    test_exports();
    test_simulate_drop();
    test_handle_irestrict();

    startup_t startup = (startup_t)(void *)GetProcAddress(mfplat, "MFStartup");
    mk_temp = (temp_t)(void *)GetProcAddress(mfplat, "MFCreateTempFile");
    mk_file = (file_t)(void *)GetProcAddress(mfplat, "MFCreateFile");
    on_stream = (on_stream_t)(void *)GetProcAddress(mfplat, "MFCreateMFByteStreamOnStream");
    son = (son_t)(void *)GetProcAddress(mfplat, "MFCreateStreamOnMFByteStream");
    son_ex = (son_ex_t)(void *)GetProcAddress(mfplat, "MFCreateStreamOnMFByteStreamEx");
    validate = (validate_t)(void *)GetProcAddress(mfplat, "MFValidateMediaTypeSize");
    on_hglobal = (hglobal_t)(void *)GetProcAddress(ole32, "CreateStreamOnHGlobal");
    CHECK(startup && mk_temp && mk_file && on_stream && son && son_ex && validate && on_hglobal);
    if (startup && mk_temp && mk_file && on_stream && son && son_ex && validate && on_hglobal) {
        CHECK(startup(0x00020070, 1 /* MFSTARTUP_LITE */) == S_OK);
        test_open_modes();
        test_closed_file();
        test_stream_wrapper();
        test_file_positions();
        test_validate();
    }
#ifdef __i386__
    test_i386_arity();
#endif
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("WAVE_1071 OK\n");
    return 0;
}
