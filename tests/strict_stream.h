/* A program's own stream over an array that fails on any access at or past its end, as Guild Wars 2's (Arena's
 * Array.h asserts "Index: 332324, Count: 332324" on a Read at the end of its resource stream). Windows' readers
 * read what their format needs, inside the stream; a Read at or past the end, a Read crossing it (strict_cross)
 * or a Seek past it is counted and fails. Shared by the tests of every reader of program-supplied streams.
 *
 *   strict_stream t; strict_stream_init(&t, data, size);  ...  IStream *s = &t.iface;  ...  CHECK(strict_stream_ok(&t));
 *
 * Define STRICT_STREAM_MF before including (after mfobjects.h) for the IMFByteStream variant (strict_mfstream),
 * STRICT_STREAM_LOCKBYTES for ILockBytes (strict_lockbytes). */
#ifndef STRICT_STREAM_H
#define STRICT_STREAM_H
#include <string.h>

typedef struct strict_stream {
    IStream iface;
    LONG ref;
    const BYTE *data;
    ULONG size, pos;
    int reads, bad_reads, seeks, bad_seeks, stats;
    BOOL strict_cross;       /* a Read with pos + n > size fails too (a stream that asserts on the last index of the range) */
    HRESULT stat_hr;         /* Stat fails with this when set */
    BOOL stat_override;      /* Stat reports stat_size instead of size */
    ULONGLONG stat_size;
    HRESULT seek_set_hr;     /* a STREAM_SEEK_SET Seek fails with this when set (a forward-only stream) */
    HRESULT seek_hr;         /* every Seek fails with this when set (a stream without Seek support) */
} strict_stream;

static strict_stream *strict_of_(IStream *s) { return (strict_stream *)s; }
static HRESULT STDMETHODCALLTYPE strict_qi_(IStream *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStream) || IsEqualIID(iid, &IID_ISequentialStream)) {
        *o = s; InterlockedIncrement(&strict_of_(s)->ref); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE strict_addref_(IStream *s) { return InterlockedIncrement(&strict_of_(s)->ref); }
static ULONG STDMETHODCALLTYPE strict_release_(IStream *s) { return InterlockedDecrement(&strict_of_(s)->ref); }   /* caller owns it */
static HRESULT STDMETHODCALLTYPE strict_read_(IStream *s, void *buf, ULONG n, ULONG *got)
{
    strict_stream *t = strict_of_(s);
    t->reads++;
    if (got) *got = 0;
    if (t->pos >= t->size || (t->strict_cross && n > t->size - t->pos)) {
        t->bad_reads++;
        printf("strict_stream: Read of %lu at %lu of a %lu-byte stream\n", (unsigned long)n, (unsigned long)t->pos, (unsigned long)t->size);
        return E_FAIL;   /* the program's assertion */
    }
    ULONG k = n < t->size - t->pos ? n : t->size - t->pos;
    memcpy(buf, t->data + t->pos, k); t->pos += k;
    if (got) *got = k;
    return k == n ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE strict_write_(IStream *s, const void *b, ULONG n, ULONG *w) { (void)s; (void)b; (void)n; if (w) *w = 0; return STG_E_ACCESSDENIED; }
static HRESULT STDMETHODCALLTYPE strict_seek_(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *np)
{
    strict_stream *t = strict_of_(s);
    t->seeks++;
    if (t->seek_hr) return t->seek_hr;
    LONGLONG base = origin == STREAM_SEEK_SET ? 0 : origin == STREAM_SEEK_CUR ? (LONGLONG)t->pos : origin == STREAM_SEEK_END ? (LONGLONG)t->size : -1;
    if (base < 0) return STG_E_INVALIDFUNCTION;
    if (origin == STREAM_SEEK_SET && t->seek_set_hr) return t->seek_set_hr;
    LONGLONG p = base + move.QuadPart;
    if (p < 0 || p > (LONGLONG)t->size) {
        t->bad_seeks++;
        printf("strict_stream: Seek to %lld of a %lu-byte stream\n", p, (unsigned long)t->size);
        return STG_E_INVALIDFUNCTION;
    }
    t->pos = (ULONG)p;
    if (np) np->QuadPart = (ULONGLONG)p;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE strict_setsize_(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return STG_E_ACCESSDENIED; }
static HRESULT STDMETHODCALLTYPE strict_copyto_(IStream *s, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE strict_commit_(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE strict_revert_(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE strict_lock_(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD ty) { (void)s; (void)o; (void)n; (void)ty; return STG_E_INVALIDFUNCTION; }
static HRESULT STDMETHODCALLTYPE strict_stat_(IStream *s, STATSTG *st, DWORD f)
{
    strict_stream *t = strict_of_(s);
    (void)f;
    t->stats++;
    if (t->stat_hr) return t->stat_hr;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->grfMode = STGM_READ;
    st->cbSize.QuadPart = t->stat_override ? t->stat_size : t->size;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE strict_clone_(IStream *s, IStream **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static IStreamVtbl strict_stream_vtbl = { strict_qi_, strict_addref_, strict_release_, strict_read_, strict_write_, strict_seek_,
                                          strict_setsize_, strict_copyto_, strict_commit_, strict_revert_, strict_lock_, strict_lock_,
                                          strict_stat_, strict_clone_ };
static void strict_stream_init(strict_stream *t, const void *data, ULONG size)
{
    memset(t, 0, sizeof *t);
    t->iface.lpVtbl = &strict_stream_vtbl;
    t->ref = 1;
    t->data = (const BYTE *)data;
    t->size = size;
    t->strict_cross = TRUE;
}
#define strict_stream_ok(t) ((t)->bad_reads == 0 && (t)->bad_seeks == 0)

#ifdef STRICT_STREAM_MF
/* the same over IMFByteStream: SetCurrentPosition past the end and Read at/crossing the end count as bad */
typedef struct strict_mfstream {
    IMFByteStream iface;
    LONG ref;
    const BYTE *data;
    QWORD size, pos;
    int reads, bad_reads, seeks, bad_seeks, lengths;
    BOOL strict_cross;
    BOOL end_ok;             /* a Read at the end is still counted but returns S_OK with 0 bytes (unknown-length readers) */
    HRESULT length_hr;       /* GetLength fails with this when set */
    BOOL length_unknown;     /* GetLength succeeds with (QWORD)-1, MF's unknown length */
    QWORD grow_to;           /* a GetLength at the end grows the stream to this (a file still being written) */
    BOOL no_seek;            /* capabilities lack IS_SEEKABLE; SetCurrentPosition/Seek fail (a live or pipe stream) */
} strict_mfstream;
static strict_mfstream *strict_mf_of_(IMFByteStream *s) { return (strict_mfstream *)s; }
static HRESULT STDMETHODCALLTYPE strict_mf_qi_(IMFByteStream *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFByteStream)) { *o = s; InterlockedIncrement(&strict_mf_of_(s)->ref); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE strict_mf_addref_(IMFByteStream *s) { return InterlockedIncrement(&strict_mf_of_(s)->ref); }
static ULONG STDMETHODCALLTYPE strict_mf_release_(IMFByteStream *s) { return InterlockedDecrement(&strict_mf_of_(s)->ref); }
static HRESULT STDMETHODCALLTYPE strict_mf_caps_(IMFByteStream *s, DWORD *c) { *c = MFBYTESTREAM_IS_READABLE | (strict_mf_of_(s)->no_seek ? 0 : MFBYTESTREAM_IS_SEEKABLE); return S_OK; }
static HRESULT STDMETHODCALLTYPE strict_mf_getlen_(IMFByteStream *s, QWORD *l)
{
    strict_mfstream *t = strict_mf_of_(s);
    t->lengths++;
    if (t->length_hr) return t->length_hr;
    if (t->grow_to && t->pos >= t->size) t->size = t->grow_to;
    *l = t->length_unknown ? ~(QWORD)0 : t->size;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE strict_mf_setlen_(IMFByteStream *s, QWORD l) { (void)s; (void)l; return E_ACCESSDENIED; }
static HRESULT STDMETHODCALLTYPE strict_mf_getpos_(IMFByteStream *s, QWORD *p) { *p = strict_mf_of_(s)->pos; return S_OK; }
static HRESULT STDMETHODCALLTYPE strict_mf_setpos_(IMFByteStream *s, QWORD p)
{
    strict_mfstream *t = strict_mf_of_(s);
    t->seeks++;
    if (t->no_seek) return E_NOTIMPL;
    if (p > t->size) {
        t->bad_seeks++;
        printf("strict_mfstream: SetCurrentPosition(%llu) of a %llu-byte stream\n", (unsigned long long)p, (unsigned long long)t->size);
        return E_INVALIDARG;
    }
    t->pos = p;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE strict_mf_eos_(IMFByteStream *s, BOOL *e) { *e = strict_mf_of_(s)->pos >= strict_mf_of_(s)->size; return S_OK; }
static HRESULT STDMETHODCALLTYPE strict_mf_read_(IMFByteStream *s, BYTE *b, ULONG n, ULONG *got)
{
    strict_mfstream *t = strict_mf_of_(s);
    t->reads++;
    *got = 0;
    if (t->end_ok && t->pos >= t->size) { t->bad_reads++; return S_OK; }
    if (t->pos >= t->size || (t->strict_cross && n > t->size - t->pos)) {
        t->bad_reads++;
        printf("strict_mfstream: Read of %lu at %llu of a %llu-byte stream\n", (unsigned long)n, (unsigned long long)t->pos, (unsigned long long)t->size);
        return E_FAIL;
    }
    ULONG k = n < t->size - t->pos ? n : (ULONG)(t->size - t->pos);
    memcpy(b, t->data + t->pos, k); t->pos += k;
    *got = k;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE strict_mf_beginread_(IMFByteStream *t, BYTE *b, ULONG n, IMFAsyncCallback *c, IUnknown *s) { (void)t; (void)b; (void)n; (void)c; (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE strict_mf_endread_(IMFByteStream *t, IMFAsyncResult *r, ULONG *n) { (void)t; (void)r; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE strict_mf_write_(IMFByteStream *t, const BYTE *b, ULONG n, ULONG *w) { (void)t; (void)b; (void)n; (void)w; return E_ACCESSDENIED; }
static HRESULT STDMETHODCALLTYPE strict_mf_beginwrite_(IMFByteStream *t, const BYTE *b, ULONG n, IMFAsyncCallback *c, IUnknown *s) { (void)t; (void)b; (void)n; (void)c; (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE strict_mf_endwrite_(IMFByteStream *t, IMFAsyncResult *r, ULONG *n) { (void)t; (void)r; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE strict_mf_seek_(IMFByteStream *s, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD f, QWORD *pos)
{
    strict_mfstream *t = strict_mf_of_(s);
    (void)f;
    LONGLONG p = (o == msoBegin ? 0 : (LONGLONG)t->pos) + off;
    if (p < 0) return E_INVALIDARG;
    HRESULT hr = strict_mf_setpos_(s, (QWORD)p);
    if (pos) *pos = t->pos;
    return hr;
}
static HRESULT STDMETHODCALLTYPE strict_mf_flush_(IMFByteStream *t) { (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE strict_mf_close_(IMFByteStream *t) { (void)t; return S_OK; }
static IMFByteStreamVtbl strict_mfstream_vtbl = { strict_mf_qi_, strict_mf_addref_, strict_mf_release_, strict_mf_caps_, strict_mf_getlen_,
    strict_mf_setlen_, strict_mf_getpos_, strict_mf_setpos_, strict_mf_eos_, strict_mf_read_, strict_mf_beginread_, strict_mf_endread_,
    strict_mf_write_, strict_mf_beginwrite_, strict_mf_endwrite_, strict_mf_seek_, strict_mf_flush_, strict_mf_close_ };
static void strict_mfstream_init(strict_mfstream *t, const void *data, QWORD size)
{
    memset(t, 0, sizeof *t);
    t->iface.lpVtbl = &strict_mfstream_vtbl;
    t->ref = 1;
    t->data = (const BYTE *)data;
    t->size = size;
    t->strict_cross = TRUE;
}
#endif
#ifdef STRICT_STREAM_LOCKBYTES
/* a program's ILockBytes over an array: ReadAt at or past the end counts as bad and fails; crossing it is allowed
 * (a docfile's sectors are read whole) unless strict_cross */
typedef struct strict_lockbytes {
    ILockBytes iface;
    LONG ref;
    const BYTE *data;
    ULONG size;
    int reads, bad_reads;
    BOOL strict_cross;
} strict_lockbytes;
static strict_lockbytes *strict_lb_of_(ILockBytes *l) { return (strict_lockbytes *)l; }
static HRESULT STDMETHODCALLTYPE strict_lb_qi_(ILockBytes *l, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ILockBytes)) { *o = l; InterlockedIncrement(&strict_lb_of_(l)->ref); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE strict_lb_addref_(ILockBytes *l) { return InterlockedIncrement(&strict_lb_of_(l)->ref); }
static ULONG STDMETHODCALLTYPE strict_lb_release_(ILockBytes *l) { return InterlockedDecrement(&strict_lb_of_(l)->ref); }
static HRESULT STDMETHODCALLTYPE strict_lb_readat_(ILockBytes *l, ULARGE_INTEGER off, void *buf, ULONG n, ULONG *got)
{
    strict_lockbytes *t = strict_lb_of_(l);
    t->reads++;
    if (got) *got = 0;
    if (off.QuadPart >= t->size || (t->strict_cross && n > t->size - off.QuadPart)) {
        t->bad_reads++;
        printf("strict_lockbytes: ReadAt %lu at %llu of a %lu-byte array\n", (unsigned long)n, (unsigned long long)off.QuadPart, (unsigned long)t->size);
        return STG_E_READFAULT;
    }
    ULONG k = n < t->size - (ULONG)off.QuadPart ? n : t->size - (ULONG)off.QuadPart;
    memcpy(buf, t->data + off.QuadPart, k);
    if (got) *got = k;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE strict_lb_writeat_(ILockBytes *l, ULARGE_INTEGER off, const void *b, ULONG n, ULONG *w) { (void)l; (void)off; (void)b; (void)n; if (w) *w = 0; return STG_E_ACCESSDENIED; }
static HRESULT STDMETHODCALLTYPE strict_lb_flush_(ILockBytes *l) { (void)l; return S_OK; }
static HRESULT STDMETHODCALLTYPE strict_lb_setsize_(ILockBytes *l, ULARGE_INTEGER n) { (void)l; (void)n; return STG_E_ACCESSDENIED; }
static HRESULT STDMETHODCALLTYPE strict_lb_lock_(ILockBytes *l, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD ty) { (void)l; (void)o; (void)n; (void)ty; return STG_E_INVALIDFUNCTION; }
static HRESULT STDMETHODCALLTYPE strict_lb_stat_(ILockBytes *l, STATSTG *st, DWORD f)
{
    (void)f;
    memset(st, 0, sizeof *st);
    st->type = STGTY_LOCKBYTES;
    st->cbSize.QuadPart = strict_lb_of_(l)->size;
    return S_OK;
}
static ILockBytesVtbl strict_lockbytes_vtbl = { strict_lb_qi_, strict_lb_addref_, strict_lb_release_, strict_lb_readat_, strict_lb_writeat_,
                                                strict_lb_flush_, strict_lb_setsize_, strict_lb_lock_, strict_lb_lock_, strict_lb_stat_ };
static void strict_lockbytes_init(strict_lockbytes *t, const void *data, ULONG size)
{
    memset(t, 0, sizeof *t);
    t->iface.lpVtbl = &strict_lockbytes_vtbl;
    t->ref = 1;
    t->data = (const BYTE *)data;
    t->size = size;
}
#endif
#endif
