/* Wave 1010: Win11 26100 parity for Sweep Packs 61 and 63 (tools/win_probe/sweep6{1,3}_oracle.c):
 *   quartz (NULL out pointers raise an access violation as on Windows, IMemAllocator zeroes the actual
 *   properties), mmio memory files (data-end seek bound, bad origin rewinds, negative / bufferless reads give 0,
 *   a read-only memory file is writable, descend keeps its position, a failed chunk cannot be ascended, an
 *   unknown fccIOProc opens as a file), waveOut/midiOut error texts, crypt32 (short CryptBinaryToString sizes,
 *   CERT_SIMPLE_NAME_STR rejected, "#hex" values, signed path lengths), UrlCreateFromPath '?', structured
 *   storage (name before mode, open elements denied, rename checks the destination first, Seek/CopyTo), MSI
 *   (read-only INSERT, DIRECT databases saved on close), LZ past the end, cabinet (0-based iCabinet, no ERF for
 *   a non-cabinet, a corrupt folder still offers its file), setupapi (INF style, error line, empty name,
 *   SetupQueueCopyW NULL file), MapFileAndCheckSum / GetFileVersionInfoSize errors, PDH (parsed machine and
 *   instance index, CStatus of failed formatting), CredEnumerate flags.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <wincrypt.h>
#include <shlwapi.h>
#include <ole2.h>
#include <dshow.h>
#include <msi.h>
#include <msiquery.h>
#include <lzexpand.h>
#include <fci.h>
#include <fdi.h>
#include <setupapi.h>
#include <wincred.h>
#ifndef CRED_ENUMERATE_ALL_CREDENTIALS
#define CRED_ENUMERATE_ALL_CREDENTIALS 0x1
#endif
#include <io.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

static void *gp(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? (void *)GetProcAddress(m, fn) : NULL;
}
static char g_tmp[MAX_PATH];
static WCHAR g_tmpw[MAX_PATH];
static void tmp_a(char *out, const char *name) { snprintf(out, MAX_PATH, "%s%s", g_tmp, name); }
static void tmp_w(WCHAR *out, const WCHAR *name) { _snwprintf(out, MAX_PATH, L"%ls%ls", g_tmpw, name); out[MAX_PATH - 1] = 0; }
static void put_file(const char *path, const void *p, DWORD n)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w = 0;
    if (h != INVALID_HANDLE_VALUE) { WriteFile(h, p, n, &w, NULL); CloseHandle(h); }
}

/* ------------------------------------------------------------------ access violations Windows raises */
static jmp_buf g_jmp;
static volatile LONG g_in_probe;
static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_in_probe && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) { g_in_probe = 0; longjmp(g_jmp, 1); }
    return EXCEPTION_CONTINUE_SEARCH;
}
/* 1 when the statement raised an access violation */
#define RAISES_AV(stmt, out) do { \
    volatile int r_ = 0; \
    if (setjmp(g_jmp) == 0) { g_in_probe = 1; stmt; g_in_probe = 0; } else r_ = 1; \
    (out) = r_; \
} while (0)

/* ------------------------------------------------------------------ quartz */
static void test_dshow(void)
{
    IGraphBuilder *g = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g);
    CHECK(hr == S_OK && g, "FilterGraph %#lx", hr);
    if (!g) return;
    IMediaEventEx *me = NULL; IMediaSeeking *ms = NULL; IMediaPosition *mp = NULL;
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    IGraphBuilder_QueryInterface(g, &IID_IMediaSeeking, (void **)&ms);
    IGraphBuilder_QueryInterface(g, &IID_IMediaPosition, (void **)&mp);
    CHECK(me && ms && mp, "graph interfaces");
    PVOID veh = AddVectoredExceptionHandler(1, av_veh);
    int av;
    LONG code = 0; LONG_PTR p1 = 0, p2 = 0;
    if (me) {
        RAISES_AV(IMediaEventEx_GetEvent(me, NULL, &p1, &p2, 0), av);
        CHECK(av, "IMediaEventEx::GetEvent(NULL code) faults");
        RAISES_AV(IMediaEventEx_WaitForCompletion(me, 0, NULL), av);
        CHECK(av, "IMediaEventEx::WaitForCompletion(NULL) faults");
        hr = IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0);
        CHECK(hr == S_OK || hr == E_ABORT, "GetEvent with pointers %#lx", hr);
        if (hr == S_OK) IMediaEventEx_FreeEventParams(me, code, p1, p2);
    }
    if (ms) {
        DWORD caps = 0; double rate = 0;
        RAISES_AV(IMediaSeeking_GetCapabilities(ms, NULL), av);
        CHECK(av, "IMediaSeeking::GetCapabilities(NULL) faults");
        RAISES_AV(IMediaSeeking_GetRate(ms, NULL), av);
        CHECK(av, "IMediaSeeking::GetRate(NULL) faults");
        RAISES_AV(IMediaSeeking_SetTimeFormat(ms, NULL), av);
        CHECK(av, "IMediaSeeking::SetTimeFormat(NULL) faults");
        CHECK(IMediaSeeking_IsFormatSupported(ms, NULL) == E_NOTIMPL, "IsFormatSupported(NULL) on an empty graph");
        CHECK(IMediaSeeking_GetCapabilities(ms, &caps) == S_OK, "GetCapabilities");
        CHECK(IMediaSeeking_GetRate(ms, &rate) == S_OK && rate == 1.0, "GetRate %f", rate);
        CHECK(IMediaSeeking_SetTimeFormat(ms, &TIME_FORMAT_MEDIA_TIME) == S_OK, "SetTimeFormat(MEDIA_TIME)");
    }
    if (mp) {
        RAISES_AV(IMediaPosition_get_Duration(mp, NULL), av);
        CHECK(av, "IMediaPosition::get_Duration(NULL) faults");
    }
    IMemAllocator *a = NULL;
    hr = CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&a);
    CHECK(hr == S_OK && a, "MemoryAllocator %#lx", hr);
    if (a) {
        ALLOCATOR_PROPERTIES req = { 2, 100, 3, 0 }, act;
        memset(&act, 0xFF, sizeof act);
        CHECK(IMemAllocator_SetProperties(a, &req, &act) == VFW_E_BADALIGN, "bad alignment");
        CHECK(act.cBuffers == 0 && act.cbBuffer == 0 && act.cbAlign == 0 && act.cbPrefix == 0, "actual zeroed on failure");
        CHECK(IMemAllocator_SetProperties(a, &req, NULL) == E_POINTER, "NULL actual");
        RAISES_AV(IMemAllocator_SetProperties(a, NULL, &act), av);
        CHECK(av, "IMemAllocator::SetProperties(NULL request) faults");
        req.cbAlign = 16;
        CHECK(IMemAllocator_SetProperties(a, &req, &act) == S_OK && act.cBuffers == 2 && act.cbBuffer >= 100, "SetProperties");
        IMemAllocator_Release(a);
    }
    RemoveVectoredExceptionHandler(veh);
    if (mp) IMediaPosition_Release(mp);
    if (ms) IMediaSeeking_Release(ms);
    if (me) IMediaEventEx_Release(me);
    IGraphBuilder_Release(g);
}

/* ------------------------------------------------------------------ mmio */
static void test_mmio(void)
{
    MMIOINFO mi;
    memset(&mi, 0, sizeof mi);
    mi.fccIOProc = FOURCC_MEM;
    mi.cchBuffer = 64;
    HMMIO h = mmioOpenW(NULL, &mi, MMIO_READWRITE | MMIO_CREATE);
    CHECK(h != NULL, "MEM create");
    if (h) {
        CHECK(mmioWrite(h, "0123456789", 10) == 10, "write 10");
        CHECK(mmioSeek(h, 20, SEEK_SET) == -1 && mmioSeek(h, 0, SEEK_CUR) == 10, "seek past the data, inside the buffer");
        CHECK(mmioSeek(h, 10, SEEK_SET) == 10, "seek to the data end");
        CHECK(mmioSeek(h, 5, 7) == 0 && mmioSeek(h, 0, SEEK_CUR) == 0, "an unknown origin rewinds");
        char b[16];
        CHECK(mmioRead(h, b, -1) == 0 && mmioRead(h, b, -4) == 0, "negative read: 0");
        CHECK(mmioRead(h, b, 4) == 4 && !memcmp(b, "0123", 4), "read");
        mmioClose(h, 0);
    }
    /* a RIFF memory file: a chunk not found leaves the position where the search stopped (the end) */
    memset(&mi, 0, sizeof mi);
    mi.fccIOProc = FOURCC_MEM;
    mi.cchBuffer = 256;
    h = mmioOpenW(NULL, &mi, MMIO_READWRITE | MMIO_CREATE);
    CHECK(h != NULL, "MEM create 2");
    if (h) {
        MMCKINFO riff, fmt, ck;
        memset(&riff, 0, sizeof riff); memset(&fmt, 0, sizeof fmt);
        riff.fccType = mmioFOURCC('W', 'A', 'V', 'E');
        CHECK(mmioCreateChunk(h, &riff, MMIO_CREATERIFF) == 0, "riff");
        fmt.ckid = mmioFOURCC('f', 'm', 't', ' ');
        CHECK(mmioCreateChunk(h, &fmt, 0) == 0 && mmioWrite(h, "abcdefghijklmnop", 16) == 16, "fmt");
        CHECK(mmioAscend(h, &fmt, 0) == 0 && mmioAscend(h, &riff, 0) == 0, "ascend");
        LONG end = mmioSeek(h, 0, SEEK_CUR);
        CHECK(end == 36, "size %ld", end);
        mmioSeek(h, 0, SEEK_SET);
        memset(&ck, 0, sizeof ck);
        ck.fccType = mmioFOURCC('A', 'V', 'I', ' ');
        CHECK(mmioDescend(h, &ck, NULL, MMIO_FINDRIFF) == MMIOERR_CHUNKNOTFOUND, "no AVI form");
        CHECK(mmioSeek(h, 0, SEEK_CUR) == end, "position at the end after a failed descend (%ld)", mmioSeek(h, 0, SEEK_CUR));
        mmioClose(h, 0);
    }
    /* direct buffer writes (GetInfo, write at pchNext, SetInfo) are data: Ascend sizes the chunk exactly */
    memset(&mi, 0, sizeof mi);
    mi.fccIOProc = FOURCC_MEM;
    mi.cchBuffer = 256;
    h = mmioOpenW(NULL, &mi, MMIO_READWRITE | MMIO_CREATE);
    CHECK(h != NULL, "MEM create 3");
    if (h) {
        MMCKINFO ck; memset(&ck, 0, sizeof ck);
        ck.ckid = mmioFOURCC('d', 'a', 't', 'a');
        CHECK(mmioCreateChunk(h, &ck, 0) == 0, "data chunk");
        MMIOINFO io;
        CHECK(mmioGetInfo(h, &io, 0) == 0, "get info");
        memset(io.pchNext, 'x', 100);
        io.pchNext += 100;
        io.dwFlags |= MMIO_DIRTY;
        CHECK(mmioSetInfo(h, &io, 0) == 0, "set info");
        CHECK(mmioAscend(h, &ck, 0) == 0 && ck.cksize == 100, "ascend: cksize %lu", ck.cksize);
        CHECK(mmioSeek(h, 0, SEEK_CUR) == 108, "position after ascend %ld", mmioSeek(h, 0, SEEK_CUR));
        DWORD sz = 0;
        CHECK(mmioSeek(h, 4, SEEK_SET) == 4 && mmioRead(h, (char *)&sz, 4) == 4 && sz == 100, "header size %lu", sz);
        mmioClose(h, 0);
    }
    /* no buffer and no growth: chunks cannot be written, nor ascended (their data offset is already set) */
    memset(&mi, 0, sizeof mi);
    mi.fccIOProc = FOURCC_MEM;
    h = mmioOpenW(NULL, &mi, MMIO_READWRITE | MMIO_CREATE);
    CHECK(h != NULL, "MEM create, no buffer");
    if (h) {
        char b[4];
        MMCKINFO ck; memset(&ck, 0, sizeof ck);
        ck.ckid = mmioFOURCC('d', 'a', 't', 'a');
        CHECK(mmioRead(h, b, 4) == 0, "bufferless read: 0");
        CHECK(mmioCreateChunk(h, &ck, 0) == MMIOERR_CANNOTWRITE, "create chunk fails");
        CHECK(ck.dwDataOffset == 8, "data offset set before the write (%lu)", ck.dwDataOffset);
        CHECK(mmioAscend(h, &ck, 0) == MMIOERR_CANNOTSEEK, "ascend of the failed chunk");
        mmioClose(h, 0);
    }
    /* a memory file opened MMIO_READ writes into the caller's buffer */
    char ro[16] = "abcdefghijklmno";
    memset(&mi, 0, sizeof mi);
    mi.fccIOProc = FOURCC_MEM;
    mi.pchBuffer = ro;
    mi.cchBuffer = sizeof ro;
    h = mmioOpenW(NULL, &mi, MMIO_READ);
    CHECK(h != NULL, "MEM read-only");
    if (h) {
        CHECK(mmioWrite(h, "zz", 2) == 2, "write into a MMIO_READ memory file");
        mmioClose(h, 0);
        CHECK(ro[0] == 'z' && ro[1] == 'z' && ro[2] == 'c', "caller's buffer written");
    }
    /* an unknown fccIOProc: the file procedure */
    memset(&mi, 0, sizeof mi);
    mi.fccIOProc = mmioFOURCC('Z', 'Z', 'Z', 'Z');
    h = mmioOpenW(NULL, &mi, MMIO_READ);
    CHECK(h != NULL && mi.wErrorRet == 0, "unknown fccIOProc opens (%u)", mi.wErrorRet);
    if (h) mmioClose(h, 0);

    /* error texts: a zero size succeeds first; error 0's text */
    WCHAR wt[128]; char at[128];
    CHECK(waveOutGetErrorTextW(MMSYSERR_INVALPARAM, NULL, 0) == MMSYSERR_NOERROR, "size 0, NULL buffer");
    CHECK(waveOutGetErrorTextW(999, NULL, 0) == MMSYSERR_NOERROR, "size 0, unknown error");
    CHECK(waveOutGetErrorTextW(MMSYSERR_NOERROR, NULL, 8) == MMSYSERR_INVALPARAM, "NULL buffer with a size");
    CHECK(waveOutGetErrorTextW(MMSYSERR_NOERROR, wt, 128) == MMSYSERR_NOERROR && !wcscmp(wt, L"The specified command was carried out."),
          "error 0 text: %ls", wt);
    CHECK(midiOutGetErrorTextA(MMSYSERR_NOERROR, at, sizeof at) == MMSYSERR_NOERROR && !strcmp(at, "The specified command was carried out."),
          "midiOut error 0 text: %s", at);
    CHECK(waveInGetErrorTextA(MMSYSERR_BADDEVICEID, NULL, 0) == MMSYSERR_NOERROR, "waveIn size 0");
}

/* ------------------------------------------------------------------ crypt32 */
static void test_crypt(void)
{
    BYTE data[32];
    for (int i = 0; i < 32; i++) data[i] = (BYTE)(i * 7);
    char a[8]; WCHAR w[8];
    DWORD cch = 7;
    SetLastError(0);
    CHECK(!CryptBinaryToStringA(data, 32, CRYPT_STRING_BASE64, a, &cch) && GetLastError() == ERROR_MORE_DATA && cch == 7,
          "A short: size unchanged (%lu)", cch);
    cch = 2;
    CHECK(!CryptBinaryToStringW(data, 32, CRYPT_STRING_BASE64, w, &cch) && GetLastError() == ERROR_MORE_DATA && cch == 2,
          "W short: size unchanged (%lu)", cch);
    BYTE three[3] = { 1, 2, 3 };
    cch = 4;   /* one short of "AQID" + NUL: the size is reported */
    CHECK(!CryptBinaryToStringW(three, 3, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, w, &cch) && cch == 5, "one short: %lu", cch);

    BYTE enc[128]; DWORD len = sizeof enc; LPCWSTR err = (LPCWSTR)1;
    SetLastError(0);
    CHECK(!CertStrToNameW(X509_ASN_ENCODING, L"CN=x", CERT_SIMPLE_NAME_STR, NULL, enc, &len, &err) &&
          GetLastError() == (DWORD)E_INVALIDARG && err == NULL, "CERT_SIMPLE_NAME_STR rejected");
    static const BYTE want_hex[] = { 0x30, 0x10, 0x31, 0x0E, 0x30, 0x0C, 0x06, 0x03, 0x2A, 0x03, 0x04,
                                     0x04, 0x05, 0x04, 0x03, 0x41, 0x42, 0x43 };
    len = sizeof enc;
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"1.2.3.4=#0403414243", CERT_X500_NAME_STR, NULL, enc, &len, NULL) &&
          len == sizeof want_hex && !memcmp(enc, want_hex, len), "#hex value: an OCTET STRING of its bytes (%lu)", len);
    len = sizeof enc;
    /* 30 L 31 L 30 L 06 03 55 04 03 <tag>: a quoted #value stays a string, not an OCTET STRING */
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=\"#41\"", CERT_X500_NAME_STR, NULL, enc, &len, NULL) && len > 12 &&
          enc[6] == 0x06 && enc[11] != 0x04, "a quoted #value stays text");

    CERT_BASIC_CONSTRAINTS2_INFO bc2 = { FALSE, TRUE, 0xFFFFFFFFu };
    static const BYTE want_bc2[] = { 0x30, 0x03, 0x02, 0x01, 0xFF };
    len = sizeof enc;
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc2, enc, &len) && len == sizeof want_bc2 &&
          !memcmp(enc, want_bc2, len), "path length -1 is INTEGER -1 (%lu)", len);
    CERT_BASIC_CONSTRAINTS2_INFO back; DWORD bl = sizeof back;
    CHECK(CryptDecodeObject(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, want_bc2, sizeof want_bc2, 0, &back, &bl) &&
          back.fPathLenConstraint && back.dwPathLenConstraint == 0xFFFFFFFFu, "decodes back to 0xFFFFFFFF");
    bc2.dwPathLenConstraint = 3;
    len = sizeof enc;
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc2, enc, &len) && len == 5 && enc[4] == 3, "path length 3");
    BYTE st = 0x80;
    CERT_BASIC_CONSTRAINTS_INFO bc1; memset(&bc1, 0, sizeof bc1);
    bc1.SubjectType.cbData = 1; bc1.SubjectType.pbData = &st; bc1.SubjectType.cUnusedBits = 7;
    bc1.fPathLenConstraint = TRUE; bc1.dwPathLenConstraint = 0xFFFFFFFFu;
    len = sizeof enc;
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS, &bc1, enc, &len) && len >= 3 &&
          !memcmp(enc + len - 3, "\x02\x01\xFF", 3), "BASIC_CONSTRAINTS path length -1 (%lu)", len);

    /* CredEnumerate: a filter with CRED_ENUMERATE_ALL_CREDENTIALS is a flag error */
    DWORD n = 0; PCREDENTIALW *arr = NULL;
    SetLastError(0);
    CHECK(!CredEnumerateW(L"TitaniaW1010*", CRED_ENUMERATE_ALL_CREDENTIALS, &n, &arr) && GetLastError() == ERROR_INVALID_FLAGS,
          "CredEnumerateW filter + ALL");
}

/* ------------------------------------------------------------------ UrlCreateFromPath */
static void test_url(void)
{
    WCHAR u[128]; DWORD n = 128;
    CHECK(UrlCreateFromPathW(L"\\\\?\\C:\\x\\..\\y", u, &n, 0) == S_OK && !wcscmp(u, L"file://%3F/C:/x/../y"), "%ls", u);
    char ua[128]; n = sizeof ua;
    CHECK(UrlCreateFromPathA("\\\\?\\C:\\x\\..\\y", ua, &n, 0) == S_OK && !strcmp(ua, "file://%3F/C:/x/../y"), "%s", ua);
}

/* ------------------------------------------------------------------ structured storage */
typedef struct { IStream iface; LONG writes; } stub_stream;
static HRESULT STDMETHODCALLTYPE ss_qi(IStream *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ss_addref(IStream *s) { (void)s; return 2; }
static ULONG STDMETHODCALLTYPE ss_release(IStream *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE ss_read(IStream *s, void *p, ULONG n, ULONG *got) { (void)s; (void)p; (void)n; (void)got; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ss_write(IStream *s, const void *p, ULONG n, ULONG *put)
{
    (void)p;
    ((stub_stream *)s)->writes++;
    if (put) *put = n;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ss_seek(IStream *s, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *np) { (void)s; (void)m; (void)o; (void)np; return STG_E_REVERTED; }
static HRESULT STDMETHODCALLTYPE ss_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ss_copyto(IStream *s, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ss_commit(IStream *s, DWORD f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ss_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ss_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)s; (void)o; (void)n; (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ss_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ss_clone(IStream *s, IStream **c) { (void)s; *c = NULL; return E_NOTIMPL; }
static IStreamVtbl ss_vtbl = { ss_qi, ss_addref, ss_release, ss_read, ss_write, ss_seek, ss_setsize, ss_copyto,
                               ss_commit, ss_revert, ss_lock, ss_lock, ss_stat, ss_clone };

static void test_storage(void)
{
    const DWORD RW_EX = STGM_READWRITE | STGM_SHARE_EXCLUSIVE;
    WCHAR f[MAX_PATH];
    tmp_w(f, L"w1010.stg");
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(f, RW_EX | STGM_CREATE, 0, &stg);
    CHECK(hr == S_OK && stg, "StgCreateDocfile %#lx", hr);
    if (!stg) return;
    IStream *s = NULL, *t = NULL, *x = NULL;
    IStorage *sub = NULL;
    /* the name is checked before the mode */
    CHECK(IStorage_CreateStream(stg, L"a!b", STGM_READWRITE, 0, 0, &x) == STG_E_INVALIDNAME, "create: name before mode");
    CHECK(IStorage_OpenStream(stg, L"a/b", NULL, STGM_READ, 0, &x) == STG_E_INVALIDNAME, "open: name before mode");
    CHECK(IStorage_CreateStorage(stg, L"a\\b", STGM_READWRITE, 0, 0, &sub) == STG_E_INVALIDNAME, "create storage: bad name");
    CHECK(IStorage_OpenStorage(stg, L"a:b", NULL, STGM_READ, NULL, 0, &sub) == STG_E_INVALIDNAME, "open storage: bad name");
    CHECK(IStorage_CreateStream(stg, L"s", RW_EX, 0, 0, &s) == S_OK, "create s");
    CHECK(IStorage_CreateStream(stg, L"t", RW_EX, 0, 0, &t) == S_OK && IStream_Release(t) == 0, "create t");
    /* STGM_CREATE replaces an open stream, which is reverted (Win11 26100: Wine ole32:storage32 test_storage_stream
     * passes on Windows; Titania since 2337147a); without it an open element is denied before anything else */
    CHECK(IStorage_CreateStream(stg, L"s", RW_EX | STGM_CREATE, 0, 0, &x) == S_OK && x, "re-create an open stream");
    if (x) {
        CHECK(IStream_Write(s, "x", 1, NULL) == STG_E_REVERTED, "the replaced stream is reverted");
        IStream_Release(s); s = x; x = NULL;
    }
    CHECK(IStorage_CreateStream(stg, L"s", RW_EX, 0, 0, &x) == STG_E_ACCESSDENIED, "create over an open stream");
    CHECK(IStorage_OpenStorage(stg, L"s", NULL, RW_EX, NULL, 0, &sub) == STG_E_ACCESSDENIED, "open storage over an open stream");
    CHECK(IStorage_CreateStream(stg, L"t", RW_EX, 0, 0, &x) == STG_E_FILEALREADYEXISTS, "a closed one exists");
    /* rename: the destination first */
    CHECK(IStorage_RenameElement(stg, L"zz", L"s") == STG_E_ACCESSDENIED, "rename onto an open element");
    CHECK(IStorage_RenameElement(stg, L"zz", L"t") == STG_E_ACCESSDENIED, "rename onto an existing element");   /* Windows 11, wave_1010:373 */
    CHECK(IStorage_RenameElement(stg, L"zz", L"q") == STG_E_FILENOTFOUND, "rename of a missing element");
    /* Seek zeroes the new position first */
    LARGE_INTEGER zero; zero.QuadPart = 0;
    ULARGE_INTEGER np; np.QuadPart = 0xFFFFFFFFFFull;
    CHECK(IStream_Seek(s, zero, 99, &np) == STG_E_INVALIDFUNCTION && np.QuadPart == 0, "bad origin: 0 (%llu)", (unsigned long long)np.QuadPart);
    /* CopyTo asks the destination for its position first */
    CHECK(IStream_Write(s, "hello", 5, NULL) == S_OK, "write");
    LARGE_INTEGER z; z.QuadPart = 0;
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
    stub_stream dst = { { &ss_vtbl }, 0 };
    ULARGE_INTEGER n5, rd, wr; n5.QuadPart = 5; rd.QuadPart = wr.QuadPart = 77;
    CHECK(IStream_CopyTo(s, &dst.iface, n5, &rd, &wr) == STG_E_REVERTED && rd.QuadPart == 0 && wr.QuadPart == 0 && dst.writes == 0,
          "CopyTo a destination whose Seek fails");
    IStream_Release(s);
    IStorage_Release(stg);
    DeleteFileW(f);
}

/* ------------------------------------------------------------------ MSI */
static UINT sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE v = 0;
    UINT r = MsiDatabaseOpenViewA(db, q, &v);
    if (!r) { r = MsiViewExecute(v, 0); MsiViewClose(v); }
    if (v) MsiCloseHandle(v);
    return r;
}
static int rows(MSIHANDLE db, const char *q)
{
    MSIHANDLE v = 0, rec = 0;
    int n = -1;
    if (MsiDatabaseOpenViewA(db, q, &v) || MsiViewExecute(v, 0)) { if (v) MsiCloseHandle(v); return -1; }
    for (n = 0; !MsiViewFetch(v, &rec); n++) MsiCloseHandle(rec);
    MsiViewClose(v);
    MsiCloseHandle(v);
    return n;
}
static void test_msi(void)
{
    char p[MAX_PATH], p2[MAX_PATH];
    MSIHANDLE db = 0;
    tmp_a(p, "w1010.msi");
    tmp_a(p2, "w1010_cd.msi");
    DeleteFileA(p); DeleteFileA(p2);
    CHECK(MsiOpenDatabaseA(p, MSIDBOPEN_CREATE, &db) == 0, "create");
    CHECK(sql(db, "CREATE TABLE `T` (`K` INT NOT NULL PRIMARY KEY `K`)") == 0, "table");
    CHECK(MsiDatabaseCommit(db) == 0, "commit");
    MsiCloseHandle(db);
    /* read-only: only TEMPORARY rows */
    CHECK(MsiOpenDatabaseA(p, MSIDBOPEN_READONLY, &db) == 0, "read-only");
    CHECK(sql(db, "INSERT INTO `T` (`K`) VALUES (1)") == ERROR_FUNCTION_FAILED, "INSERT into a read-only database");
    CHECK(sql(db, "INSERT INTO `T` (`K`) VALUES (2) TEMPORARY") == 0, "INSERT TEMPORARY");
    MsiCloseHandle(db);
    /* DIRECT: changes are saved when the handle closes */
    CHECK(MsiOpenDatabaseA(p, MSIDBOPEN_DIRECT, &db) == 0, "direct");
    CHECK(sql(db, "INSERT INTO `T` (`K`) VALUES (3)") == 0, "INSERT direct");
    MsiCloseHandle(db);
    CHECK(MsiOpenDatabaseA(p, MSIDBOPEN_READONLY, &db) == 0, "reopen");
    CHECK(rows(db, "SELECT `K` FROM `T` WHERE `K` = 3") == 1, "the DIRECT row persisted");
    CHECK(rows(db, "SELECT `K` FROM `T`") == 1, "the TEMPORARY row did not");
    MsiCloseHandle(db);
    /* a deletion too (win26100 sweep63 fuzz.msi_db.073-075, 096: DELETE in DIRECT, no commit, reopened, its key is free again) */
    CHECK(MsiOpenDatabaseA(p, MSIDBOPEN_DIRECT, &db) == 0, "direct 2");
    CHECK(sql(db, "DELETE FROM `T` WHERE `K` = 3") == 0, "DELETE direct");
    MsiCloseHandle(db);
    CHECK(MsiOpenDatabaseA(p, MSIDBOPEN_READONLY, &db) == 0, "reopen after DELETE");
    CHECK(rows(db, "SELECT `K` FROM `T`") == 0, "the DIRECT deletion persisted");
    MsiCloseHandle(db);
    /* TRANSACT: nothing without a commit */
    CHECK(MsiOpenDatabaseA(p, MSIDBOPEN_TRANSACT, &db) == 0, "transact");
    CHECK(sql(db, "INSERT INTO `T` (`K`) VALUES (4)") == 0, "INSERT transact");
    MsiCloseHandle(db);
    CHECK(MsiOpenDatabaseA(p, MSIDBOPEN_READONLY, &db) == 0, "reopen 2");
    CHECK(rows(db, "SELECT `K` FROM `T` WHERE `K` = 4") == 0, "an uncommitted TRANSACT row is gone");
    MsiCloseHandle(db);
    /* CREATEDIRECT: the new database and its table stay */
    CHECK(MsiOpenDatabaseA(p2, MSIDBOPEN_CREATEDIRECT, &db) == 0, "createdirect");
    CHECK(sql(db, "CREATE TABLE `U` (`K` INT NOT NULL PRIMARY KEY `K`)") == 0, "table U");
    MsiCloseHandle(db);
    CHECK(GetFileAttributesA(p2) != INVALID_FILE_ATTRIBUTES, "the CREATEDIRECT file exists");
    CHECK(MsiOpenDatabaseA(p2, MSIDBOPEN_READONLY, &db) == 0 && MsiDatabaseIsTablePersistentA(db, "U") == MSICONDITION_TRUE,
          "its table persisted");
    MsiCloseHandle(db);
    DeleteFileA(p); DeleteFileA(p2);
}

/* ------------------------------------------------------------------ LZ */
static const unsigned char lz_sample[] = {   /* "This is a test file." (20 bytes), as tests/files.c */
    0x53, 0x5A, 0x44, 0x44, 0x88, 0xF0, 0x27, 0x33, 0x41, 0x74, 0x14, 0x00, 0x00, 0x00, 0xDF, 0x54, 0x68, 0x69,
    0x73, 0x20, 0xF2, 0xF0, 0x61, 0x20, 0xFF, 0x74, 0x65, 0x73, 0x74, 0x20, 0x66, 0x69, 0x6C, 0x03, 0x65, 0x2E };
static void test_lz(void)
{
    char p[MAX_PATH], buf[32];
    OFSTRUCT ofs;
    tmp_a(p, "w1010.tx_");
    put_file(p, lz_sample, sizeof lz_sample);
    INT h = LZOpenFileA(p, &ofs, OF_READ);
    CHECK(h >= 0, "LZOpenFileA %d", h);
    if (h < 0) return;
    CHECK(LZRead(h, buf, 32) == 20 && !memcmp(buf, "This is a test file.", 20), "read all");
    CHECK(LZRead(h, buf, 8) == 0, "at the end: 0, not LZERROR_READ");
    CHECK(LZSeek(h, 10, 2) == 30 && LZRead(h, buf, 4) == 0, "past the end: allowed, reads nothing");
    CHECK(LZSeek(h, -1, 0) == LZERROR_BADVALUE && LZSeek(h, 0, 1) == 30, "negative: an error that moves nothing");
    CHECK(LZSeek(h, 5, 0) == 5 && LZRead(h, buf, 4) == 4 && !memcmp(buf, "is a", 4), "back inside");
    LZClose(h);
    DeleteFileA(p);
}

/* ------------------------------------------------------------------ cabinet */
static void *DIAMONDAPI c_alloc(ULONG cb) { return HeapAlloc(GetProcessHeap(), 0, cb); }
static void DIAMONDAPI c_free(void *m) { HeapFree(GetProcessHeap(), 0, m); }
static INT_PTR DIAMONDAPI fci_open(char *f, int o, int m, int *e, void *pv) { (void)pv; int r = _open(f, o, m); if (r == -1) *e = errno; return r; }
static UINT DIAMONDAPI fci_read(INT_PTR h, void *b, UINT n, int *e, void *pv) { (void)pv; int r = _read((int)h, b, n); if (r == -1) *e = errno; return (UINT)r; }
static UINT DIAMONDAPI fci_write(INT_PTR h, void *b, UINT n, int *e, void *pv) { (void)pv; int r = _write((int)h, b, n); if (r == -1) *e = errno; return (UINT)r; }
static int DIAMONDAPI fci_close(INT_PTR h, int *e, void *pv) { (void)pv; int r = _close((int)h); if (r == -1) *e = errno; return r; }
static LONG DIAMONDAPI fci_seek(INT_PTR h, LONG d, int t, int *e, void *pv) { (void)pv; LONG r = _lseek((int)h, d, t); if (r == -1) *e = errno; return r; }
static int DIAMONDAPI fci_delete(char *f, int *e, void *pv) { (void)pv; int r = remove(f); if (r == -1) *e = errno; return r; }
static BOOL DIAMONDAPI fci_temp(char *name, int cb, void *pv) { (void)pv; static int seq; snprintf(name, (size_t)cb, "%sw1010_fci_%d.tmp", g_tmp, ++seq); return TRUE; }
static int DIAMONDAPI fci_placed(PCCAB c, char *f, LONG cb, BOOL cont, void *pv) { (void)c; (void)f; (void)cb; (void)cont; (void)pv; return 0; }
static BOOL DIAMONDAPI fci_next(PCCAB c, ULONG prev, void *pv) { (void)c; (void)prev; (void)pv; return TRUE; }
static LONG DIAMONDAPI fci_status(UINT t, ULONG a, ULONG b, void *pv) { (void)t; (void)a; (void)b; (void)pv; return 0; }
static INT_PTR DIAMONDAPI fci_info(char *name, USHORT *d, USHORT *t, USHORT *at, int *e, void *pv)
{
    (void)pv;
    *d = 0x5B7D; *t = 0x6000; *at = 0x20;
    int r = _open(name, _O_BINARY | _O_RDONLY, 0);
    if (r == -1) *e = errno;
    return r;
}
static INT_PTR DIAMONDAPI fdi_open(char *f, int o, int m) { return _open(f, o, m); }
static UINT DIAMONDAPI fdi_read(INT_PTR h, void *b, UINT n) { return (UINT)_read((int)h, b, n); }
static UINT DIAMONDAPI fdi_write(INT_PTR h, void *b, UINT n) { return (UINT)_write((int)h, b, n); }
static int DIAMONDAPI fdi_close(INT_PTR h) { return _close((int)h); }
static LONG DIAMONDAPI fdi_seek(INT_PTR h, LONG d, int t) { return _lseek((int)h, d, t); }
static int g_copy_files, g_closed;
static INT_PTR DIAMONDAPI fdi_notify(FDINOTIFICATIONTYPE t, PFDINOTIFICATION n)
{
    (void)n;
    if (t == fdintCOPY_FILE) { g_copy_files++; return 0; }   /* skip: no target */
    if (t == fdintCLOSE_FILE_INFO) g_closed++;
    return 0;
}
static void test_cabinet(void)
{
    char src[MAX_PATH], cab[MAX_PATH], bad[MAX_PATH];
    tmp_a(src, "w1010_src.bin");
    tmp_a(cab, "w1010.cab");
    tmp_a(bad, "w1010_bad.cab");
    char payload[100];
    for (int i = 0; i < 100; i++) payload[i] = (char)('a' + i % 26);
    put_file(src, payload, sizeof payload);
    CCAB cc;
    memset(&cc, 0, sizeof cc);
    cc.cb = 0x7FFFFFFF; cc.cbFolderThresh = 0x7FFFFFFF; cc.iCab = 1; cc.iDisk = 1; cc.setID = 1010;
    snprintf(cc.szCab, sizeof cc.szCab, "w1010.cab");
    snprintf(cc.szCabPath, sizeof cc.szCabPath, "%s", g_tmp);
    ERF erf; memset(&erf, 0, sizeof erf);
    HFCI fci = FCICreate(&erf, fci_placed, c_alloc, c_free, fci_open, fci_read, fci_write, fci_close, fci_seek, fci_delete, fci_temp, &cc, NULL);
    CHECK(fci != NULL, "FCICreate");
    if (!fci) return;
    CHECK(FCIAddFile(fci, src, "f.bin", FALSE, fci_next, fci_status, fci_info, tcompTYPE_NONE), "FCIAddFile");
    CHECK(FCIFlushCabinet(fci, FALSE, fci_next, fci_status), "FCIFlushCabinet");
    FCIDestroy(fci);

    ERF ferf; memset(&ferf, 0, sizeof ferf);
    HFDI fdi = FDICreate(c_alloc, c_free, fdi_open, fdi_read, fdi_write, fdi_close, fdi_seek, cpuUNKNOWN, &ferf);
    CHECK(fdi != NULL, "FDICreate");
    if (!fdi) return;
    FDICABINETINFO ci; memset(&ci, 0, sizeof ci);
    int fd = _open(cab, _O_BINARY | _O_RDONLY);
    CHECK(fd >= 0 && FDIIsCabinet(fdi, fd, &ci) && ci.cFiles == 1 && ci.setID == 1010 && ci.iCabinet == 0,
          "iCabinet is 0-based (%u)", ci.iCabinet);
    if (fd >= 0) _close(fd);
    /* not a cabinet: FALSE, the ERF untouched */
    fd = _open(src, _O_BINARY | _O_RDONLY);
    ferf.erfOper = 77; ferf.fError = FALSE;
    CHECK(fd >= 0 && !FDIIsCabinet(fdi, fd, &ci) && ferf.erfOper == 77 && !ferf.fError, "not a cabinet: no error (%d)", ferf.erfOper);
    if (fd >= 0) _close(fd);
    /* the folder's data offset bent past the end: the file is still offered, then the copy fails */
    char raw[512];
    fd = _open(cab, _O_BINARY | _O_RDONLY);
    int n = fd >= 0 ? _read(fd, raw, sizeof raw) : -1;
    if (fd >= 0) _close(fd);
    CHECK(n > 44 && n < (int)sizeof raw, "cab size %d", n);
    if (n > 44) {
        raw[37] ^= 0x10;
        put_file(bad, raw, (DWORD)n);
        g_copy_files = g_closed = 0;
        memset(&ferf, 0, sizeof ferf);
        char dir[MAX_PATH]; snprintf(dir, sizeof dir, "%s", g_tmp);
        CHECK(!FDICopy(fdi, (char *)"w1010_bad.cab", dir, 0, fdi_notify, NULL, NULL), "corrupt copy fails");
        CHECK(ferf.erfOper == FDIERROR_CORRUPT_CABINET && g_copy_files == 1 && g_closed == 0,
              "offered once, then corrupt (oper %d, offered %d)", ferf.erfOper, g_copy_files);
        g_copy_files = g_closed = 0;
        CHECK(FDICopy(fdi, (char *)"w1010.cab", dir, 0, fdi_notify, NULL, NULL) && g_copy_files == 1, "the intact cabinet");
    }
    FDIDestroy(fdi);
    DeleteFileA(src); DeleteFileA(cab); DeleteFileA(bad);
}

/* ------------------------------------------------------------------ setupapi */
static void test_setupapi(void)
{
    static const char inf[] = "[Version]\r\nSignature=\"$Windows NT$\"\r\n\r\n[S]\r\nk=1\r\n";
    char pa[MAX_PATH]; WCHAR pw[MAX_PATH], miss[MAX_PATH];
    tmp_a(pa, "w1010.inf");
    tmp_w(pw, L"w1010.inf");
    tmp_w(miss, L"w1010_missing.inf");
    put_file(pa, inf, sizeof inf - 1);
    UINT line = 0xABCD;
    SetLastError(0);
    HINF h = SetupOpenInfFileW(pw, NULL, INF_STYLE_OLDNT, &line);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_WRONG_INF_STYLE && line == 0, "Windows 4 INF opened OLDNT-only");
    line = 0xABCD;
    h = SetupOpenInfFileW(pw, NULL, 0x40 /* INF_STYLE_CACHE_IGNORE */, &line);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_WRONG_INF_STYLE && line == 0, "no style bit");
    h = SetupOpenInfFileW(pw, NULL, INF_STYLE_WIN4 | INF_STYLE_OLDNT, &line);
    CHECK(h != INVALID_HANDLE_VALUE, "WIN4|OLDNT");
    if (h != INVALID_HANDLE_VALUE) SetupCloseInfFile(h);
    line = 0xABCD;
    SetLastError(0);
    h = SetupOpenInfFileW(miss, NULL, INF_STYLE_WIN4, &line);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND && line == 0, "missing: line cleared (%u)", line);
    SetLastError(0);
    h = SetupOpenInfFileW(L"", NULL, INF_STYLE_WIN4, &line);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "empty name");
    HSPFILEQ q = SetupOpenFileQueue();
    CHECK(q && q != INVALID_HANDLE_VALUE, "queue");
    if (q && q != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        CHECK(!SetupQueueCopyW(q, L"C:\\W1010Src", NULL, NULL, L"desc", NULL, L"C:\\W1010Dst", NULL, 0) &&
              GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "SetupQueueCopyW NULL file");
        SetupCloseFileQueue(q);
    }
    DeleteFileA(pa);
}

/* ------------------------------------------------------------------ imagehlp / version */
static void test_image(void)
{
    typedef DWORD (WINAPI *mapck_t)(PCWSTR, PDWORD, PDWORD);
    mapck_t mapck = (mapck_t)gp("imagehlp.dll", "MapFileAndCheckSumW");
    CHECK(mapck != NULL, "MapFileAndCheckSumW");
    if (mapck) {
        WCHAR p[MAX_PATH]; DWORD hs = 0xABCD, cs = 0xABCD;
        tmp_w(p, L"w1010_nodir\\x.exe");
        SetLastError(0);
        CHECK(mapck(p, &hs, &cs) == 1 /* CHECKSUM_OPEN_FAILURE */ && GetLastError() == ERROR_PATH_NOT_FOUND && hs == 0xABCD,
              "missing directory");
        SetLastError(0);
        CHECK(mapck(g_tmpw, &hs, &cs) == 1 && GetLastError() == ERROR_PATH_NOT_FOUND, "a directory with a trailing separator");
        WCHAR self[MAX_PATH];
        GetModuleFileNameW(NULL, self, MAX_PATH);
        SetLastError(0);
        CHECK(mapck(self, &hs, &cs) == 0 && cs != 0 && cs != 0xABCD, "own image");
    }
    WCHAR self[MAX_PATH]; DWORD hnd = 0xABCD;
    GetModuleFileNameW(NULL, self, MAX_PATH);
    SetLastError(0);
    CHECK(GetFileVersionInfoSizeW(self, &hnd) == 0 && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND,
          "resources without RT_VERSION");
}

/* ------------------------------------------------------------------ pdh */
typedef struct { LPWSTR szMachineName, szObjectName, szInstanceName, szParentInstance; DWORD dwInstanceIndex; LPWSTR szCounterName; } PE_W;
typedef struct { DWORD CStatus; union { LONG longValue; double doubleValue; LONGLONG largeValue; } u; } FMTV;
static void test_pdh(void)
{
    typedef LONG (WINAPI *parse_t)(LPCWSTR, PE_W *, DWORD *, DWORD);
    typedef LONG (WINAPI *open_t)(LPCWSTR, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *add_t)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *fmt_t)(HANDLE, DWORD, DWORD *, FMTV *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    parse_t parse = (parse_t)gp("pdh.dll", "PdhParseCounterPathW");
    open_t open_q = (open_t)gp("pdh.dll", "PdhOpenQueryW");
    add_t add = (add_t)gp("pdh.dll", "PdhAddEnglishCounterW");
    fmt_t fmt = (fmt_t)gp("pdh.dll", "PdhGetFormattedCounterValue");
    close_t close_q = (close_t)gp("pdh.dll", "PdhCloseQuery");
    CHECK(parse && open_q && add && fmt && close_q, "pdh exports");
    if (!parse || !open_q || !add || !fmt || !close_q) return;
    ULONG_PTR raw[128];
    PE_W *e = (PE_W *)raw;
    DWORD sz = sizeof raw;
    CHECK(parse(L"\\Memory\\Available Bytes", e, &sz, 0) == 0 && e->szMachineName && e->szMachineName[0] == L'\\' &&
          e->szMachineName[2] && e->dwInstanceIndex == 0xFFFFFFFFu && e->szInstanceName == NULL, "no instance: index -1, local machine");
    sz = sizeof raw;
    CHECK(parse(L"\\Process(svchost#2)\\Handle Count", e, &sz, 0) == 0 && e->dwInstanceIndex == 2, "instance #2");
    sz = sizeof raw;
    CHECK(parse(L"\\Processor(_Total)\\% Processor Time", e, &sz, 0) == 0 && e->dwInstanceIndex == 0, "instance, no index");
    sz = sizeof raw;
    CHECK((DWORD)parse(L"", e, &sz, 0) == 0xC0000BBDu /* PDH_INVALID_ARGUMENT */, "empty path");
    sz = sizeof raw;
    CHECK((DWORD)parse(L"\\Processor(_Total", e, &sz, 0) == 0xC0000BC4u /* PDH_INVALID_PATH */, "bad path");

    HANDLE q = NULL, c = NULL;
    FMTV v; DWORD ty;
    memset(&v, 0, sizeof v);
    CHECK((DWORD)fmt(NULL, 0x200 /* PDH_FMT_DOUBLE */, &ty, &v) == 0xC0000BBCu && v.CStatus == 0xFFFFFFFFu, "NULL counter: CStatus -1");
    memset(&v, 0, sizeof v);
    CHECK((DWORD)fmt(NULL, 7, &ty, &v) == 0xC0000BBDu && v.CStatus == 0xFFFFFFFFu, "bad format: CStatus -1");
    CHECK(open_q(NULL, 0, &q) == 0 && add(q, L"\\Processor(_Total)\\% Processor Time", 0, &c) == 0, "query + counter");
    if (c) {
        memset(&v, 0, sizeof v);
        CHECK((DWORD)fmt(c, 0x200, &ty, &v) == 0xC0000BC6u /* PDH_INVALID_DATA */ && v.CStatus == 0xC0000BFAu,
              "before the first collection (%#lx)", v.CStatus);
        memset(&v, 0, sizeof v);
        CHECK((DWORD)fmt(c, 0x300, &ty, &v) == 0xC0000BBDu && v.CStatus == 0xFFFFFFFFu, "invalid format on a counter");
    }
    if (q) close_q(q);
}

int main(void)
{
    DWORD n = GetTempPathA(MAX_PATH - 40, g_tmp);
    if (!n || n >= MAX_PATH - 40) strcpy(g_tmp, ".\\");
    MultiByteToWideChar(CP_ACP, 0, g_tmp, -1, g_tmpw, MAX_PATH);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_dshow();
    test_mmio();
    test_crypt();
    test_url();
    test_storage();
    test_msi();
    test_lz();
    test_cabinet();
    test_setupapi();
    test_image();
    test_pdh();
    CoUninitialize();
    if (g_fail) { printf("WAVE_1010 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1010 OK\n");
    return 0;
}
