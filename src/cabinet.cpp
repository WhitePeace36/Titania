/*
 * cabinet.dll: the File Decompression Interface (FDICreate, FDIIsCabinet, FDICopy, FDIDestroy) on the
 * host cabinet reader (src/cab.cpp). All I/O goes through the caller's callbacks, as on Windows
 * (bootstrappers such as WiX Burn read cabinets embedded in their own executable that way); files
 * are announced, written and closed one at a time in folder order, in one decompression pass.
 * DIAMONDAPI is cdecl, for the exports and the callbacks.
 */
#include "cab.h"
#include "util/box_vec.h"
#include "util/code_ptr.h"
#include "util/endian.h"
#include "util/file_save.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "util/win_path.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>
#include <algorithm>
#include <climits>
#include <cstring>
#include <memory>
#include <unordered_map>

namespace {

typedef void *(CDECL *alloc_t)(ULONG);
typedef void (CDECL *free_t)(void *);
typedef INT_PTR (CDECL *open_t)(char *, int, int);
typedef UINT (CDECL *rw_t)(INT_PTR, void *, UINT);
typedef int (CDECL *close_t)(INT_PTR);
typedef LONG (CDECL *seek_t)(INT_PTR, LONG, int);

struct ERF_ { int oper, type; BOOL error; };
enum { FDIERROR_NONE, FDIERROR_CABINET_NOT_FOUND, FDIERROR_NOT_A_CABINET, FDIERROR_UNKNOWN_CABINET_VERSION, FDIERROR_CORRUPT_CABINET,
       FDIERROR_ALLOC_FAIL, FDIERROR_BAD_COMPR_TYPE, FDIERROR_MDI_FAIL, FDIERROR_TARGET_FILE, FDIERROR_RESERVE_MISMATCH,
       FDIERROR_WRONG_CABINET, FDIERROR_USER_ABORT };

struct FDI {
    uint32_t magic;
    alloc_t alloc; free_t free; open_t open; rw_t read, write; close_t close; seek_t seek;
    ERF_ *erf;
    int in_copy;
    bool destroyed;
};
const uint32_t FDI_MAGIC = 0x46444954;   /* "TIDF" */

struct FDICABINETINFO_ { LONG cbCabinet; USHORT cFolders, cFiles, setID, iCabinet; BOOL fReserve, hasprev, hasnext; };
struct FDINOTIFICATION_ {
    LONG cb;
    char *psz1, *psz2, *psz3;
    void *pv;
    INT_PTR hf;
    USHORT date, time, attribs, setID, iCabinet, iFolder;
    int fdie;
};
typedef INT_PTR (CDECL *notify_t)(int, FDINOTIFICATION_ *);
enum { fdintCABINET_INFO, fdintPARTIAL_FILE, fdintCOPY_FILE, fdintCLOSE_FILE_INFO, fdintNEXT_CABINET, fdintENUMERATE };

void set_erf(FDI *f, int oper)
{
    if (!f || f->destroyed || !f->erf || !tt_mem_writable(f->erf, sizeof(ERF_))) return;
    ERF_ e{ oper, 0, TRUE };
    (void)tt_probe_poke_copy(f->erf, &e, sizeof(e));
}
/* Guest-addressable (< 2 GiB on non-LAA i386), SEH-unwind-safe staging buffer. */
struct CabGuestBuf {
    void *p_ = nullptr;
    size_t cap_ = 0;
    tt::UnwindUndo undo_;
    __attribute__((always_inline)) CabGuestBuf()
        : undo_(nullptr, [](void *q) { tt_heap_free(q); }) {}
    __attribute__((always_inline)) ~CabGuestBuf() { undo_.end(); tt_heap_free(p_); }
    void *reserve(size_t bytes, bool zero = false) {
        size_t need = bytes ? bytes : 1;
        if (need > cap_) {
            void *np = tt_heap_alloc(need, zero);
            if (!np) return nullptr;
            undo_.held(np);
            tt_heap_free(p_);
            p_ = np;
            cap_ = need;
        } else if (zero) {
            memset(p_, 0, need);
        }
        return p_;
    }
    char *copy_a(const std::string &s) {
        char *dst = (char *)reserve(s.size() + 1);
        if (dst) { memcpy(dst, s.data(), s.size()); dst[s.size()] = '\0'; }
        return dst;
    }
    CabGuestBuf(const CabGuestBuf &) = delete;
    CabGuestBuf &operator=(const CabGuestBuf &) = delete;
};

/* a cabinet read through the caller's handle (offsets relative to where it was positioned) */
void cab_on_handle(tt_cab &c, seek_t sk, rw_t rd, INT_PTR hf, LONG base)
{
    c.read = [sk, rd, hf, base](uint64_t off, void *buf, size_t n) {
        if (base < 0 || off > (uint64_t)INT32_MAX - (uint64_t)base) return false;
        if (!tt_code_callable((const void *)sk) || !tt_code_callable((const void *)rd)) return false;
        LONG spos;
        { tt::AppCall ac; spos = sk(hf, (LONG)((uint64_t)base + off), 0 /* SEEK_SET */); }
        if (spos == -1) return false;
        CabGuestBuf gbuf;
        uint8_t *p = (uint8_t *)buf;
        while (n) {
            UINT chunk = n > 0x10000 ? 0x10000 : (UINT)n;
            void *gp = gbuf.reserve(chunk);
            if (!gp) return false;
            UINT r;
            { tt::AppCall ac; r = rd(hf, gp, chunk); }
            /* a short read is the end of the program's data: no read at it (bug: one more, the GW2 crash class) */
            if (r == 0 || r == (UINT)-1 || r > chunk) return false;
            memcpy(p, gp, r);
            p += r; n -= r;
            if (r < chunk && n) return false;
        }
        return true;
    };
}
FDI *fdi_of(void *h)
{
    if (!h || !tt_mem_writable(h, sizeof(FDI))) return nullptr;
    FDI *f = (FDI *)h;
    return f->magic == FDI_MAGIC ? f : nullptr;
}
/* defers FDIDestroy's free until active FDICopy/FDIIsCabinet callbacks unwind */
void fdi_release_use(void *p)
{
    FDI *f = (FDI *)p;
    if (!f || !tt_mem_writable(f, sizeof(FDI))) return;
    free_t fr = f->free;
    if (--f->in_copy == 0 && f->destroyed && tt_code_callable((const void *)fr)) {
        tt::AppCall ac;
        fr(f);
    }
}
struct FdiUseDone {
    FDI *f;
    tt::UnwindUndo &u;
    ~FdiUseDone() { u.end(); fdi_release_use(f); }
};
struct FdiCopyCleanup {
    close_t cl = nullptr;
    INT_PTR hf = -1;
    std::vector<INT_PTR> handles;
    std::vector<bool> started;
    tt_cab c;
    std::string cab_dir;
    std::string path;
    std::string disp_name;
};
void fdi_unwind_copy(void *p)
{
    auto *cc = (FdiCopyCleanup *)p;
    if (!cc) return;
    tt::UnwindUndo cont(cc, fdi_unwind_copy);
    close_t cl = cc->cl;
    if (tt_code_callable((const void *)cl)) {
        while (!cc->handles.empty()) {
            INT_PTR fh = cc->handles.back();
            cc->handles.pop_back();
            if (fh && fh != -1) { tt::AppCall ac; cl(fh); }
        }
        if (cc->hf != -1) {
            INT_PTR hf = cc->hf;
            cc->hf = -1;
            tt::AppCall ac;
            cl(hf);
        }
    }
    cont.end();
    delete cc;
}

} // namespace

static CDECL void *tt_FDICreate(alloc_t a, free_t fr, open_t op, rw_t rd, rw_t wr, close_t cl, seek_t sk, int cpu, ERF_ *erf)
{
    (void)cpu;
    bool erf_ok = (erf && tt_mem_writable(erf, sizeof(ERF_)));
    if (!tt_code_callable((const void *)a) || !tt_code_callable((const void *)fr)) {
        if (erf_ok) { erf->oper = FDIERROR_ALLOC_FAIL; erf->type = 0; erf->error = TRUE; }
        return nullptr;
    }
    FDI *f = nullptr;
    { tt::AppCall ac; f = (FDI *)a(sizeof(FDI)); }
    if (!f || !tt_mem_writable(f, sizeof(FDI))) {
        if (erf_ok) { erf->oper = FDIERROR_ALLOC_FAIL; erf->type = 0; erf->error = TRUE; }
        return nullptr;
    }
    f->magic = FDI_MAGIC; f->alloc = a; f->free = fr; f->open = op; f->read = rd; f->write = wr; f->close = cl; f->seek = sk; f->erf = erf_ok ? erf : nullptr;
    f->in_copy = 0; f->destroyed = false;
    return f;
}
static CDECL BOOL tt_FDIDestroy(void *h)
{
    FDI *f = fdi_of(h);
    if (!f) return FALSE;
    tt::kill_magic(f->magic);
    if (f->in_copy > 0) {
        f->destroyed = true;
        return TRUE;
    }
    free_t fr = f->free;
    if (tt_code_callable((const void *)fr)) {
        tt::AppCall ac;
        fr(f);
    }
    return TRUE;
}
static CDECL BOOL tt_FDIIsCabinet(void *h, INT_PTR hf, FDICABINETINFO_ *info)
{
    FDI *f = fdi_of(h);
    if (!f) return FALSE;
    f->in_copy++;
    tt::UnwindUndo use_undo(f, fdi_release_use);
    FdiUseDone use_done{f, use_undo};
    seek_t sk = f->seek; rw_t rd = f->read;
    if (!info || !tt_mem_writable(info, sizeof(FDICABINETINFO_)) ||
        !tt_code_callable((const void *)sk) || !tt_code_callable((const void *)rd)) {
        set_erf(f, FDIERROR_NOT_A_CABINET);
        return FALSE;
    }
    DWORD saved_err = tt_get_last_error();
    LONG base;
    { tt::AppCall ac; base = sk(hf, 0, 1 /* SEEK_CUR */); }
    if (base < 0) { tt_set_last_error(saved_err); return FALSE; }   /* Win11 26100 (S146-WO-34): bad seek leaves ERF untouched */
    auto *cp = new (std::nothrow) tt_cab();
    if (!cp) { tt_set_last_error(saved_err); set_erf(f, FDIERROR_ALLOC_FAIL); return FALSE; }
    std::unique_ptr<tt_cab> cp_own(cp);
    tt::UnwindUndo cab_undo(cp, [](void *p) { delete static_cast<tt_cab *>(p); });
    tt_cab &c = *cp;
    cab_on_handle(c, sk, rd, hf, base);
    bool ok = c.open();
    { tt::AppCall ac; sk(hf, base, 0); }
    tt_set_last_error(saved_err);
    if (!ok) {
        if (c.error == "unsupported cabinet version") set_erf(f, FDIERROR_UNKNOWN_CABINET_VERSION);
        return FALSE;   /* Win11 26100: non-cabinet/short leaves ERF alone; bad version sets FDIERROR_UNKNOWN_CABINET_VERSION (3) */
    }
    FDICABINETINFO_ out{};
    out.cbCabinet = (LONG)c.size;
    out.cFolders = (USHORT)c.folders.size();
    out.cFiles = (USHORT)c.files.size();
    out.setID = c.set_id;
    out.iCabinet = c.index;
    out.fReserve = (c.flags & 4) != 0;
    out.hasprev = (c.flags & 1) != 0;
    out.hasnext = (c.flags & 2) != 0;
    if (!tt_mem_writable(info, sizeof(out)) || !tt_probe_poke_copy(info, &out, sizeof(out))) {
        set_erf(f, FDIERROR_NOT_A_CABINET);
        return FALSE;
    }
    return TRUE;
}
static CDECL BOOL tt_FDICopy(void *h, char *cabinet, char *cabpath, int flags, notify_t notify, void *decrypt, void *user)
{
    (void)flags; (void)decrypt;
    FDI *f = fdi_of(h);
    if (!f) return FALSE;
    f->in_copy++;
    tt::UnwindUndo use_undo(f, fdi_release_use);
    FdiUseDone use_done{f, use_undo};
    open_t op = f->open; rw_t rd = f->read, wr = f->write; close_t cl = f->close; seek_t sk = f->seek;
    auto *cc = new (std::nothrow) FdiCopyCleanup();
    if (!cc) { set_erf(f, FDIERROR_ALLOC_FAIL); return FALSE; }
    cc->cl = cl;
    {
        std::string cab_name;
        bool str_oom = false;
        if (!cabinet || !tt_peek_guest_astr(cabinet, cab_name, false, &str_oom) ||
            (cabpath && !tt_peek_guest_astr(cabpath, cc->cab_dir, false, &str_oom)) ||
            !tt_code_callable((const void *)notify) || !tt_code_callable((const void *)op) ||
            !tt_code_callable((const void *)rd) || !tt_code_callable((const void *)cl) ||
            !tt_code_callable((const void *)sk)) {
            delete cc;
            set_erf(f, str_oom ? FDIERROR_ALLOC_FAIL : FDIERROR_CABINET_NOT_FOUND);
            return FALSE;
        }
        size_t pneed = 0;
        if (!tt::checked_add(cc->cab_dir.size(), cab_name.size(), &pneed) ||
            !tt::try_str_reserve(cc->path, pneed)) {
            delete cc;
            set_erf(f, FDIERROR_ALLOC_FAIL);
            return FALSE;
        }
        cc->path.assign(cc->cab_dir);
        cc->path.append(cab_name);
    }
    tt::UnwindUndo copy_undo(cc, fdi_unwind_copy);
    CabGuestBuf g_s1, g_s2, g_s3, g_notif, g_chunk;
    char *g_path = g_s1.copy_a(cc->path);
    if (!g_path) { copy_undo.end(); delete cc; set_erf(f, FDIERROR_ALLOC_FAIL); return FALSE; }
    INT_PTR hf;
    { tt::AppCall ac; hf = op(g_path, 0x8000 /* _O_BINARY | _O_RDONLY */, 0x0180 /* _S_IREAD | _S_IWRITE */); }
    if (hf == -1) { copy_undo.end(); delete cc; set_erf(f, FDIERROR_CABINET_NOT_FOUND); return FALSE; }
    cc->hf = hf;
    tt_cab &c = cc->c;
    cab_on_handle(c, sk, rd, hf, 0);
    if (!c.open()) {
        copy_undo.end();
        fdi_unwind_copy(cc);
        set_erf(f, FDIERROR_NOT_A_CABINET);
        return FALSE;
    }
    auto *gn = (FDINOTIFICATION_ *)g_notif.reserve(sizeof(FDINOTIFICATION_), true);
    char *g_next = g_s1.copy_a(c.next_cab);
    char *g_empty = g_s2.copy_a(std::string());
    char *g_cpath = g_s3.copy_a(cc->cab_dir);
    if (!gn || !g_next || !g_empty || !g_cpath) {
        copy_undo.end();
        fdi_unwind_copy(cc);
        set_erf(f, FDIERROR_ALLOC_FAIL);
        return FALSE;
    }
    gn->psz1 = g_next; gn->psz2 = g_empty; gn->psz3 = g_cpath;
    gn->pv = user; gn->setID = c.set_id; gn->iCabinet = c.index;
    INT_PTR nr;
    { tt::AppCall ac; nr = notify(fdintCABINET_INFO, gn); }
    if (nr == -1) {
        copy_undo.end();
        fdi_unwind_copy(cc);
        set_erf(f, FDIERROR_USER_ABORT);
        return FALSE;
    }
    if (!tt::try_vec_grow(cc->handles, c.files.size()) || !tt::try_vec_grow(cc->started, c.files.size())) {
        copy_undo.end();
        fdi_unwind_copy(cc);
        set_erf(f, FDIERROR_ALLOC_FAIL);
        return FALSE;
    }
    cc->handles.assign(c.files.size(), 0);
    cc->started.assign(c.files.size(), false);
    struct ExtractCtx {
        FdiCopyCleanup *cc;
        CabGuestBuf *g_s1, *g_notif, *g_chunk;
        notify_t notify;
        rw_t wr;
        void *user;
        bool abort = false, target_error = false;
        void announce(size_t i) {
            tt_cab &c = cc->c;
            cc->started[i] = true;
            const tt_cab_file &cf = c.files[i];
            if (cf.attribs & 0x80) {
                if (!tt::try_str_reserve(cc->disp_name, cf.name.size())) { abort = true; return; }
                cc->disp_name = cf.name;
            } else {
                tt::UA ua(cf.name.c_str(), tt_file_cp());
                if (!ua.c_str()) { abort = true; return; }
                size_t ulen = strlen(ua.c_str());
                if (!tt::try_str_reserve(cc->disp_name, ulen)) { abort = true; return; }
                cc->disp_name.assign(ua.c_str(), ulen);
            }
            auto *gm = (FDINOTIFICATION_ *)g_notif->reserve(sizeof(FDINOTIFICATION_), true);
            char *g_disp = g_s1->copy_a(cc->disp_name);
            cc->disp_name.clear();
            if (!gm || !g_disp) { abort = true; return; }
            gm->cb = (LONG)cf.size; gm->psz1 = g_disp; gm->pv = user;
            gm->date = cf.date; gm->time = cf.time; gm->attribs = cf.attribs; gm->iFolder = cf.folder; gm->setID = c.set_id; gm->iCabinet = c.index;
            INT_PTR r;
            { tt::AppCall ac; r = notify(fdintCOPY_FILE, gm); }
            TT_TRACE("FDICopy: %s (%u bytes) -> handle %p\n", cf.name.c_str(), cf.size, (void *)r);
            if (r == -1) { abort = true; return; }
            cc->handles[i] = r;
        }
    } ctx{ cc, &g_s1, &g_notif, &g_chunk, notify, wr, user };
    static_assert(std::is_trivially_destructible_v<ExtractCtx>);
    auto extract_cb = [&ctx](size_t i, const uint8_t *d, size_t len, bool last) -> bool {
        FdiCopyCleanup *cc = ctx.cc;
        tt_cab &c = cc->c;
        if (!cc->started[i]) { ctx.announce(i); if (ctx.abort) return false; }
        INT_PTR fh = cc->handles[i];
        if (fh && len) {
            if (!tt_code_callable((const void *)ctx.wr)) { ctx.target_error = true; return false; }
            void *gd = ctx.g_chunk->reserve(len);
            if (!gd) { ctx.target_error = true; return false; }
            memcpy(gd, d, len);
            UINT w;
            { tt::AppCall ac; w = ctx.wr(fh, gd, (UINT)len); }
            if (w != (UINT)len) { ctx.target_error = true; return false; }
        }
        if (last && fh) {
            const tt_cab_file &cf = c.files[i];
            if (cf.attribs & 0x80) {
                if (!tt::try_str_reserve(cc->disp_name, cf.name.size())) { ctx.abort = true; return false; }
                cc->disp_name = cf.name;
            } else {
                tt::UA ua(cf.name.c_str(), tt_file_cp());
                if (!ua.c_str()) { ctx.abort = true; return false; }
                size_t ulen = strlen(ua.c_str());
                if (!tt::try_str_reserve(cc->disp_name, ulen)) { ctx.abort = true; return false; }
                cc->disp_name.assign(ua.c_str(), ulen);
            }
            auto *gm = (FDINOTIFICATION_ *)ctx.g_notif->reserve(sizeof(FDINOTIFICATION_), true);
            char *g_disp = ctx.g_s1->copy_a(cc->disp_name);
            cc->disp_name.clear();
            if (!gm || !g_disp) { ctx.abort = true; return false; }
            gm->cb = 0; gm->psz1 = g_disp; gm->pv = ctx.user; gm->hf = fh;
            gm->date = cf.date; gm->time = cf.time; gm->attribs = cf.attribs & ~0x80; gm->iFolder = cf.folder; gm->setID = c.set_id; gm->iCabinet = c.index;
            if (cf.attribs & 0x80) gm->cb = 1;   /* _A_NAME_IS_UTF: cb is TRUE when the name is UTF-8 */
            cc->handles[i] = 0;   /* callback owns closing m.hf */
            INT_PTR cr;
            { tt::AppCall ac; cr = ctx.notify(fdintCLOSE_FILE_INFO, gm); }
            if (!cr) { ctx.abort = true; return false; }
        }
        return true;
    };
    static_assert(sizeof(extract_cb) <= sizeof(void *), "std::function must stay in SOO");
    bool ok = c.extract(extract_cb);
    /* Win11 offers a file (fdintCOPY_FILE) before reading its data: a folder that fails to decode between files
     * still announces the next one, then the copy fails */
    if (!ok && !ctx.abort && !ctx.target_error && std::all_of(cc->handles.begin(), cc->handles.end(), [](INT_PTR x) { return !x; }))
        for (size_t i = 0; i < c.files.size(); i++)
            if (!cc->started[i]) { ctx.announce(i); break; }
    int err_op = FDIERROR_NONE;
    if (!ok) {
        err_op = ctx.abort ? FDIERROR_USER_ABORT : ctx.target_error ? FDIERROR_TARGET_FILE : c.error.find("compress") != std::string::npos ? FDIERROR_BAD_COMPR_TYPE : FDIERROR_CORRUPT_CABINET;
        if (!c.error.empty()) tt_log("cabinet: %s: %s\n", cc->path.c_str(), c.error.c_str());
    }
    copy_undo.end();
    fdi_unwind_copy(cc);
    if (!ok) {
        set_erf(f, err_op);
        return FALSE;
    }
    return TRUE;
}
static CDECL BOOL tt_FDITruncateCabinet(void *h, char *name, USHORT folder)
{
    FDI *f = fdi_of(h);
    if (f) set_erf(f, FDIERROR_MDI_FAIL);
    return FALSE;
}
struct DLLVERSIONINFO_ { DWORD size, major, minor, build, platform; };
static WINAPI LONG tt_DllGetVersion_cabinet(DLLVERSIONINFO_ *v)
{
    if (!v || !tt_mem_writable(v, sizeof *v) || v->size < sizeof *v) return (LONG)0x80070057;
    v->major = 5; v->minor = 0; v->build = 1; v->platform = 2;
    return 0;
}

static WINAPI const char *tt_GetDllVersion(void)
{
    static char *s_ver = nullptr;
    char *cur = __atomic_load_n(&s_ver, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    static const char lit[] = "5.0.2147.1";
    char *p = static_cast<char *>(tt_heap_alloc(sizeof(lit), false));
    if (!p) return nullptr;
    memcpy(p, lit, sizeof(lit));
    char *expected = nullptr;
    if (!__atomic_compare_exchange_n(&s_ver, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return expected;
    }
    return p;
}

/* ------------------------------------------------------------------ File Compression Interface (FCI) */

namespace {

enum {
    FCIERR_NONE = 0,
    FCIERR_OPEN_SRC = 1,
    FCIERR_READ_SRC = 2,
    FCIERR_ALLOC_FAIL = 3,
    FCIERR_TEMP_FILE = 4,
    FCIERR_BAD_COMPR_TYPE = 5,
    FCIERR_CAB_FILE = 6,
    FCIERR_USER_ABORT = 7,
    FCIERR_MCI_FAIL = 8
};

constexpr UINT   FCI_STATUS_FILE    = 0;
constexpr UINT   FCI_STATUS_FOLDER  = 1;
constexpr UINT   FCI_STATUS_CABINET = 2;
constexpr size_t FCI_MAX_CHUNK      = 32768u;
constexpr uint32_t FCI_MAGIC        = 0x46434954u; /* "TICF" */

#if !TT_64
#pragma pack(push, 4)
#endif
struct CCAB_ {
    ULONG  cb;
    ULONG  cbFolderThresh;
    UINT   cbReserveCFHeader;
    UINT   cbReserveCFFolder;
    UINT   cbReserveCFData;
    int    iCab;
    int    iDisk;
    int    fFailOnIncompressible;
    USHORT setID;
    char   szDisk[256];
    char   szCab[256];
    char   szCabPath[256];
};
#if !TT_64
#pragma pack(pop)
#endif
static_assert(sizeof(CCAB_) == 804, "CCAB ABI size");

typedef void *(CDECL *fci_alloc_t)(ULONG cb);
typedef void (CDECL *fci_free_t)(void *memory);
typedef INT_PTR (CDECL *fci_open_t)(char *pszFile, int oflag, int pmode, int *err, void *pv);
typedef UINT (CDECL *fci_read_t)(INT_PTR hf, void *memory, UINT cb, int *err, void *pv);
typedef UINT (CDECL *fci_write_t)(INT_PTR hf, void *memory, UINT cb, int *err, void *pv);
typedef int (CDECL *fci_close_t)(INT_PTR hf, int *err, void *pv);
typedef LONG (CDECL *fci_seek_t)(INT_PTR hf, LONG dist, int seektype, int *err, void *pv);
typedef int (CDECL *fci_delete_t)(char *pszFile, int *err, void *pv);
typedef BOOL (CDECL *fci_get_temp_t)(char *pszTempName, int cbTempName, void *pv);
typedef int (CDECL *fci_file_placed_t)(CCAB_ *pccab, char *pszFile, LONG cbFile, BOOL fContinuation, void *pv);
typedef BOOL (CDECL *fci_get_next_cab_t)(CCAB_ *pccab, ULONG cbPrevCab, void *pv);
typedef LONG (CDECL *fci_status_t)(UINT typeStatus, ULONG cb1, ULONG cb2, void *pv);
typedef INT_PTR (CDECL *fci_get_open_info_t)(char *pszName, USHORT *pdate, USHORT *ptime, USHORT *pattribs, int *err, void *pv);

struct FciDataBlock {
    uint16_t             uncomp_len = 0;
    std::vector<uint8_t> comp;
};

struct FciFileEntry {
    std::string name;
    uint32_t    size = 0;
    uint32_t    uoff = 0;
    uint16_t    folder = 0;
    uint16_t    date = 0;
    uint16_t    time = 0;
    uint16_t    attribs = 0;
};

struct FciFolder {
    uint16_t                  comp_type = 0;
    std::vector<FciDataBlock> blocks;
};

struct FciOpenFolder {
    bool                      active = false;
    uint16_t                  comp_type = 0;
    uint32_t                  uncomp_bytes = 0;
    std::vector<uint8_t>      pending;
    std::vector<uint8_t>      mszip_hist;
    std::vector<FciDataBlock> blocks;
    std::vector<FciFileEntry> files;
};

struct FCIState {
    ERF_             *erf = nullptr;
    fci_file_placed_t file_placed = nullptr;
    fci_alloc_t       alloc = nullptr;
    fci_free_t        free = nullptr;
    fci_open_t        open = nullptr;
    fci_read_t        read = nullptr;
    fci_write_t       write = nullptr;
    fci_close_t       close = nullptr;
    fci_seek_t        seek = nullptr;
    fci_delete_t      del = nullptr;
    fci_get_temp_t    get_temp = nullptr;
    CCAB_             ccab = {};
    void             *pv = nullptr;

    std::string               prev_cab;
    std::string               prev_disk;
    FciOpenFolder             cur_folder;
    std::vector<FciFolder>    folders;
    std::vector<FciFileEntry> files;
    uint16_t                  cab_index = 0;   /* the header's iCabinet: this context's cabinets from 0, whatever CCAB.iCab says */
    INT_PTR                   temp_hf = -1;
    std::string               temp_path;
    struct FCIHandle         *fh = nullptr;
    int                       in_call = 0;
    bool                      destroyed = false;
};

struct FCIHandle {
    uint32_t  magic;
    FCIState *st;
};

static inline void fci_set_erf(FCIState *st, int oper, int type)
{
    if (!st || st->destroyed || !st->erf || !tt_mem_writable(st->erf, sizeof(ERF_))) return;
    ERF_ e{ oper, type, TRUE };
    (void)tt_probe_poke_copy(st->erf, &e, sizeof(e));
}

struct FciOpenHandle {
    fci_close_t close_fn = nullptr;
    INT_PTR hf = -1;
    void *pv = nullptr;
    uint8_t *rbuf = nullptr;
    size_t rbuf_sz = 0;
    ~FciOpenHandle() { tt_heap_free(rbuf); }
};
static void fci_unwind_close(void *p)
{
    auto *oh = (FciOpenHandle *)p;
    if (!oh) return;
    fci_close_t cl = oh->close_fn;
    INT_PTR hf = oh->hf;
    void *pv = oh->pv;
    delete oh;
    if (hf != -1 && tt_code_callable((const void *)cl)) {
        int cerr = 0;
        tt::AppCall ac;
        cl(hf, &cerr, pv);
    }
}
struct FciCreateCleanup {
    FCIState *st = nullptr;
    FCIHandle *fh = nullptr;
    fci_free_t free_fn = nullptr;
};
static void fci_unwind_create(void *p)
{
    auto *cc = (FciCreateCleanup *)p;
    if (!cc) return;
    FCIState *st = cc->st;
    FCIHandle *fh = cc->fh;
    fci_free_t fn = cc->free_fn;
    delete cc;
    delete st;
    if (fh && tt_code_callable((const void *)fn)) {
        tt::AppCall ac;
        fn(fh);
    }
}
struct FciFreeCleanup {
    fci_free_t free_fn = nullptr;
    FCIHandle *fh = nullptr;
};
static void fci_unwind_free(void *p)
{
    auto *fc = (FciFreeCleanup *)p;
    if (!fc) return;
    fci_free_t fn = fc->free_fn;
    FCIHandle *fh = fc->fh;
    delete fc;
    if (fh && tt_code_callable((const void *)fn)) {
        tt::AppCall ac;
        fn(fh);
    }
}

static void fci_finish_destroy(FCIState *st)
{
    if (!st) return;
    FCIHandle *fh = st->fh;
    fci_free_t fn_free = st->free;
    fci_close_t fn_close = st->close;
    fci_delete_t fn_del = st->del;
    INT_PTR temp_hf = st->temp_hf;
    std::string temp_path = std::move(st->temp_path);
    void *pv = st->pv;
    delete st;

    auto *fc = new (std::nothrow) FciFreeCleanup{ fn_free, fh };
    {
        tt::UnwindUndo free_undo(fc, fci_unwind_free);
        CabGuestBuf g_del, g_err;
        int *p_err = (int *)g_err.reserve(sizeof(int), true);
        char *g_tmp = (!temp_path.empty() && tt_code_callable((const void *)fn_del))
                      ? g_del.copy_a(temp_path) : nullptr;
        /* Release stack std::string buffer before guest AppCalls so SEH unwind cannot leak it. */
        std::string().swap(temp_path);
        if (temp_hf != -1 && tt_code_callable((const void *)fn_close)) {
            int io_err = 0;
            int *ep = p_err ? p_err : &io_err;
            *ep = 0;
            tt::AppCall ac;
            fn_close(temp_hf, ep, pv);
        }
        if (g_tmp) {
            int io_err = 0;
            int *ep = p_err ? p_err : &io_err;
            *ep = 0;
            tt::AppCall ac;
            fn_del(g_tmp, ep, pv);
        }
        free_undo.end();
    }
    delete fc;
    if (fh && tt_code_callable((const void *)fn_free)) {
        tt::AppCall ac;
        fn_free(fh);
    }
}

/* defers FCIDestroy's free until active FCIAddFile/FCIFlushFolder/FCIFlushCabinet callbacks unwind */
static void fci_release_use(void *p)
{
    FCIState *st = (FCIState *)p;
    if (!st) return;
    if (--st->in_call == 0 && st->destroyed)
        fci_finish_destroy(st);
}
struct FciUseDone {
    FCIState *st;
    tt::UnwindUndo &u;
    ~FciUseDone() { u.end(); fci_release_use(st); }
};

static FCIHandle *fci_of(void *h)
{
    if (!h || !tt_mem_readable(h, sizeof(FCIHandle))) return nullptr;
    FCIHandle *fh = (FCIHandle *)h;
    return (fh->magic == FCI_MAGIC && fh->st) ? fh : nullptr;
}

/* [MS-CAB] 2.1.4 CSUMCompute */
static uint32_t cab_csum(const uint8_t *pv, uint32_t cb, uint32_t seed)
{
    uint32_t csum = seed;
    uint32_t cUlong = cb / 4;
    const uint8_t *pb = pv;
    while (cUlong-- > 0) {
        uint32_t ul = (uint32_t)pb[0] | ((uint32_t)pb[1] << 8) | ((uint32_t)pb[2] << 16) | ((uint32_t)pb[3] << 24);
        csum ^= ul;
        pb += 4;
    }
    uint32_t ul = 0;
    switch (cb & 3) {
    case 3: ul |= (uint32_t)(*pb++) << 16; [[fallthrough]];
    case 2: ul |= (uint32_t)(*pb++) << 8;  [[fallthrough]];
    case 1: ul |= (uint32_t)(*pb++);       break;
    default: break;
    }
    csum ^= ul;
    return csum;
}

static inline void fci_put16(std::vector<uint8_t> &out, uint16_t v)
{
    out.push_back((uint8_t)(v & 0xFF));
    out.push_back((uint8_t)((v >> 8) & 0xFF));
}

static inline void fci_put32(std::vector<uint8_t> &out, uint32_t v)
{
    out.push_back((uint8_t)(v & 0xFF));
    out.push_back((uint8_t)((v >> 8) & 0xFF));
    out.push_back((uint8_t)((v >> 16) & 0xFF));
    out.push_back((uint8_t)((v >> 24) & 0xFF));
}

static inline void fci_patch16(std::vector<uint8_t> &out, size_t off, uint16_t v)
{
    out[off]     = (uint8_t)(v & 0xFF);
    out[off + 1] = (uint8_t)((v >> 8) & 0xFF);
}

static inline void fci_patch32(std::vector<uint8_t> &out, size_t off, uint32_t v)
{
    out[off]     = (uint8_t)(v & 0xFF);
    out[off + 1] = (uint8_t)((v >> 8) & 0xFF);
    out[off + 2] = (uint8_t)((v >> 16) & 0xFF);
    out[off + 3] = (uint8_t)((v >> 24) & 0xFF);
}

static bool fci_emit_block(FCIState *st, const uint8_t *data, uint16_t ulen, fci_status_t pfnfcis)
{
    if (ulen == 0 || ulen > FCI_MAX_CHUNK) {
        fci_set_erf(st, FCIERR_MCI_FAIL, 0);
        return false;
    }
    if (st->cur_folder.blocks.size() >= 65535u) {
        fci_set_erf(st, FCIERR_CAB_FILE, 0);
        return false;
    }

    FciDataBlock blk;
    blk.uncomp_len = ulen;
    if (st->cur_folder.comp_type == 0) {
        if (!tt::try_vec_grow(blk.comp, ulen)) {
            fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
            return false;
        }
        blk.comp.assign(data, data + ulen);
    } else if (st->cur_folder.comp_type == 1) {
        z_stream zs = {};
        if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
            fci_set_erf(st, FCIERR_MCI_FAIL, 0);
            return false;
        }
        if (!st->cur_folder.mszip_hist.empty()) {
            if (deflateSetDictionary(&zs, st->cur_folder.mszip_hist.data(), (uInt)st->cur_folder.mszip_hist.size()) != Z_OK) {
                deflateEnd(&zs);
                fci_set_erf(st, FCIERR_MCI_FAIL, 0);
                return false;
            }
        }
        uLong bound = deflateBound(&zs, (uLong)ulen) + 16;
        if (!tt::try_vec_grow(blk.comp, 2u + bound)) {
            deflateEnd(&zs);
            fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
            return false;
        }
        blk.comp.resize(2 + bound);
        blk.comp[0] = 'C';
        blk.comp[1] = 'K';
        zs.next_in = (Bytef *)data;
        zs.avail_in = (uInt)ulen;
        zs.next_out = blk.comp.data() + 2;
        zs.avail_out = (uInt)bound;
        int r = deflate(&zs, Z_FINISH);
        size_t produced = (size_t)(zs.next_out - (blk.comp.data() + 2));
        deflateEnd(&zs);
        if (r != Z_STREAM_END || produced > 0xFFFDu) {
            fci_set_erf(st, FCIERR_MCI_FAIL, 0);
            return false;
        }
        blk.comp.resize(2 + produced);

        /* Maintain 32 KiB sliding history dictionary across CFDATA blocks within the folder */
        if (ulen >= FCI_MAX_CHUNK) {
            if (!tt::try_vec_grow(st->cur_folder.mszip_hist, FCI_MAX_CHUNK)) {
                fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
                return false;
            }
            st->cur_folder.mszip_hist.assign(data + ulen - FCI_MAX_CHUNK, data + ulen);
        } else {
            if (!tt::try_vec_grow(st->cur_folder.mszip_hist, st->cur_folder.mszip_hist.size() + ulen)) {
                fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
                return false;
            }
            st->cur_folder.mszip_hist.insert(st->cur_folder.mszip_hist.end(), data, data + ulen);
            if (st->cur_folder.mszip_hist.size() > FCI_MAX_CHUNK) {
                size_t drop = st->cur_folder.mszip_hist.size() - FCI_MAX_CHUNK;
                st->cur_folder.mszip_hist.erase(st->cur_folder.mszip_hist.begin(),
                                                st->cur_folder.mszip_hist.begin() + (ptrdiff_t)drop);
            }
        }
    } else {
        fci_set_erf(st, FCIERR_BAD_COMPR_TYPE, 0);
        return false;
    }

    if (!tt::try_vec_grow(st->cur_folder.blocks, st->cur_folder.blocks.size() + 1)) {
        fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
        return false;
    }
    ULONG cb_comp = (ULONG)blk.comp.size();
    st->cur_folder.blocks.push_back(std::move(blk));
    if (pfnfcis) {
        if (!tt_code_callable((const void *)pfnfcis)) {
            fci_set_erf(st, FCIERR_USER_ABORT, 0);
            return false;
        }
        LONG sr;
        { tt::AppCall ac; sr = pfnfcis(FCI_STATUS_FILE, cb_comp, (ULONG)ulen, st->pv); }
        if (sr == -1) {
            fci_set_erf(st, FCIERR_USER_ABORT, 0);
            return false;
        }
    }
    return true;
}

static bool fci_flush_folder_impl(FCIState *st, fci_get_next_cab_t pfnfcignc, fci_status_t pfnfcis)
{
    (void)pfnfcignc;
    if (!st->cur_folder.active) return true;

    if (!st->cur_folder.pending.empty()) {
        if (!fci_emit_block(st, st->cur_folder.pending.data(), (uint16_t)st->cur_folder.pending.size(), pfnfcis))
            return false;
        st->cur_folder.pending.clear();
    }

    if (st->folders.size() >= 65535u) {
        fci_set_erf(st, FCIERR_CAB_FILE, 0);
        return false;
    }

    uint64_t folder_bytes = 0;
    for (const auto &b : st->cur_folder.blocks) folder_bytes += b.comp.size();
    if (pfnfcis) {
        if (!tt_code_callable((const void *)pfnfcis)) {
            fci_set_erf(st, FCIERR_USER_ABORT, 0);
            return false;
        }
        ULONG fb = folder_bytes > 0xFFFFFFFFull ? 0xFFFFFFFFu : (ULONG)folder_bytes;
        LONG sr;
        { tt::AppCall ac; sr = pfnfcis(FCI_STATUS_FOLDER, fb, fb, st->pv); }
        if (sr == -1) {
            fci_set_erf(st, FCIERR_USER_ABORT, 0);
            return false;
        }
    }

    uint16_t folder_idx = (uint16_t)st->folders.size();
    if (st->files.size() + st->cur_folder.files.size() > 65535u) {
        fci_set_erf(st, FCIERR_CAB_FILE, 0);
        return false;
    }

    /* Invoke file_placed callbacks before committing folder/files so an abort leaves state intact */
    if (st->file_placed) {
        if (!tt_code_callable((const void *)st->file_placed)) {
            fci_set_erf(st, FCIERR_USER_ABORT, 0);
            return false;
        }
        CabGuestBuf g_ccab_buf, g_name_buf;
        auto *g_ccab = (CCAB_ *)g_ccab_buf.reserve(sizeof(CCAB_));
        if (!g_ccab) { fci_set_erf(st, FCIERR_ALLOC_FAIL, 0); return false; }
        *g_ccab = st->ccab;
        for (const auto &fe : st->cur_folder.files) {
            char *g_name = g_name_buf.copy_a(fe.name);
            if (!g_name) { fci_set_erf(st, FCIERR_ALLOC_FAIL, 0); return false; }
            int pr;
            { tt::AppCall ac; pr = st->file_placed(g_ccab, g_name, (LONG)fe.size, FALSE, st->pv); }
            if (pr == -1) {
                fci_set_erf(st, FCIERR_USER_ABORT, 0);
                return false;
            }
        }
    }

    if (!tt::try_vec_grow(st->folders, st->folders.size() + 1) ||
        !tt::try_vec_grow(st->files, st->files.size() + st->cur_folder.files.size())) {
        fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
        return false;
    }

    FciFolder completed;
    completed.comp_type = st->cur_folder.comp_type;
    completed.blocks = std::move(st->cur_folder.blocks);
    st->folders.push_back(std::move(completed));

    for (auto &fe : st->cur_folder.files) {
        fe.folder = folder_idx;
        st->files.push_back(std::move(fe));
    }

    st->cur_folder = FciOpenFolder{};
    return true;
}

static bool fci_emit_one_cabinet(FCIState *st, BOOL fGetNextCab, fci_get_next_cab_t pfnfcignc, fci_status_t pfnfcis)
{
    if (st->folders.size() > 65535u || st->files.size() > 65535u) {
        fci_set_erf(st, FCIERR_CAB_FILE, 0);
        return false;
    }

    CCAB_ next_ccab = st->ccab;
    size_t next_cab_len = 0, next_disk_len = 0;
    if (fGetNextCab) {
        next_ccab.iCab++;
        if (pfnfcignc) {
            if (!tt_code_callable((const void *)pfnfcignc)) {
                fci_set_erf(st, FCIERR_USER_ABORT, 0);
                return false;
            }
            CabGuestBuf g_next_buf;
            auto *g_next = (CCAB_ *)g_next_buf.reserve(sizeof(CCAB_));
            if (!g_next) { fci_set_erf(st, FCIERR_ALLOC_FAIL, 0); return false; }
            *g_next = next_ccab;
            BOOL gr;
            { tt::AppCall ac; gr = pfnfcignc(g_next, 0, st->pv); }
            if (!gr) {
                fci_set_erf(st, FCIERR_USER_ABORT, 0);
                return false;
            }
            if (!tt_probe_peek_copy(&next_ccab, g_next, sizeof(next_ccab))) {
                fci_set_erf(st, FCIERR_USER_ABORT, 0);
                return false;
            }
        }
        if (next_ccab.cbReserveCFHeader > 60000u ||
            next_ccab.cbReserveCFFolder > 255u ||
            next_ccab.cbReserveCFData > 255u) {
            fci_set_erf(st, FCIERR_CAB_FILE, 0);
            return false;
        }
        next_cab_len = strnlen(next_ccab.szCab, sizeof(next_ccab.szCab));
        next_disk_len = strnlen(next_ccab.szDisk, sizeof(next_ccab.szDisk));
    }

    bool has_reserve = (st->ccab.cbReserveCFHeader || st->ccab.cbReserveCFFolder || st->ccab.cbReserveCFData);
    uint16_t flags = 0;
    if (!st->prev_cab.empty()) flags |= 0x0001u;
    if (fGetNextCab)           flags |= 0x0002u;
    if (has_reserve)           flags |= 0x0004u;

    auto *cab_p = new (std::nothrow) std::vector<uint8_t>();
    if (!cab_p) {
        fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
        return false;
    }
    std::unique_ptr<std::vector<uint8_t>> cab_own(cab_p);
    tt::UnwindUndo cab_undo(cab_p, [](void *p) { delete static_cast<std::vector<uint8_t> *>(p); });
    auto &cab = *cab_p;
    if (!tt::try_vec_grow(cab, 4096)) {
        fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
        return false;
    }

    /* CFHEADER (36 bytes) */
    cab.push_back('M'); cab.push_back('S'); cab.push_back('C'); cab.push_back('F');
    fci_put32(cab, 0);                          /* reserved1 */
    fci_put32(cab, 0);                          /* cbCabinet (patched at offset 8) */
    fci_put32(cab, 0);                          /* reserved2 */
    fci_put32(cab, 0);                          /* coffFiles (patched at offset 16) */
    fci_put32(cab, 0);                          /* reserved3 */
    cab.push_back(3);                           /* versionMinor */
    cab.push_back(1);                           /* versionMajor */
    fci_put16(cab, (uint16_t)st->folders.size());
    fci_put16(cab, (uint16_t)st->files.size());
    fci_put16(cab, flags);
    fci_put16(cab, st->ccab.setID);
    fci_put16(cab, st->cab_index);   /* Win11: 0 for the first cabinet with CCAB.iCab 0 or 1 */

    if (has_reserve) {
        if (!tt::try_vec_grow(cab, cab.size() + 4u + st->ccab.cbReserveCFHeader)) {
            fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
            return false;
        }
        fci_put16(cab, (uint16_t)st->ccab.cbReserveCFHeader);
        cab.push_back((uint8_t)st->ccab.cbReserveCFFolder);
        cab.push_back((uint8_t)st->ccab.cbReserveCFData);
        cab.resize(cab.size() + st->ccab.cbReserveCFHeader, 0);
    }
    if (flags & 0x0001u) {
        size_t need = st->prev_cab.size() + 1u + st->prev_disk.size() + 1u;
        if (!tt::try_vec_grow(cab, cab.size() + need)) {
            fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
            return false;
        }
        cab.insert(cab.end(), st->prev_cab.begin(), st->prev_cab.end());
        cab.push_back(0);
        cab.insert(cab.end(), st->prev_disk.begin(), st->prev_disk.end());
        cab.push_back(0);
    }
    if (flags & 0x0002u) {
        size_t need = next_cab_len + 1u + next_disk_len + 1u;
        if (!tt::try_vec_grow(cab, cab.size() + need)) {
            fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
            return false;
        }
        cab.insert(cab.end(), (const uint8_t *)next_ccab.szCab, (const uint8_t *)next_ccab.szCab + next_cab_len);
        cab.push_back(0);
        cab.insert(cab.end(), (const uint8_t *)next_ccab.szDisk, (const uint8_t *)next_ccab.szDisk + next_disk_len);
        cab.push_back(0);
    }

    /* CFFOLDER table placeholder */
    size_t folders_off = cab.size();
    size_t folder_rec_sz = 8u + st->ccab.cbReserveCFFolder;
    size_t folders_bytes = 0, after_folders = 0;
    if (__builtin_mul_overflow(st->folders.size(), folder_rec_sz, &folders_bytes) ||
        __builtin_add_overflow(folders_off, folders_bytes, &after_folders) ||
        after_folders > 0x7FFFFFFFull) {
        fci_set_erf(st, FCIERR_CAB_FILE, 0);
        return false;
    }
    if (!tt::try_vec_grow(cab, after_folders)) {
        fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
        return false;
    }
    cab.resize(after_folders, 0);

    /* CFFILE table */
    fci_patch32(cab, 16, (uint32_t)cab.size());
    for (const auto &fe : st->files) {
        size_t need = 0;
        if (!tt::checked_add(fe.name.size(), (size_t)17u, &need) ||
            need > 0x7FFFFFFFull || cab.size() > 0x7FFFFFFFull - need) {
            fci_set_erf(st, FCIERR_CAB_FILE, 0);
            return false;
        }
        if (!tt::try_vec_grow(cab, cab.size() + need)) {
            fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
            return false;
        }
        fci_put32(cab, fe.size);
        fci_put32(cab, fe.uoff);
        fci_put16(cab, fe.folder);
        fci_put16(cab, fe.date);
        fci_put16(cab, fe.time);
        fci_put16(cab, fe.attribs);
        cab.insert(cab.end(), fe.name.begin(), fe.name.end());
        cab.push_back(0);
    }

    /* CFDATA blocks (csum_tmp scoped so it is destroyed before any guest AppCall) */
    {
        std::vector<uint8_t> csum_tmp;
        for (size_t fi = 0; fi < st->folders.size(); fi++) {
            if (cab.size() > 0x7FFFFFFFull || st->folders[fi].blocks.size() > 65535u) {
                fci_set_erf(st, FCIERR_CAB_FILE, 0);
                return false;
            }
            size_t f_entry = folders_off + fi * folder_rec_sz;
            fci_patch32(cab, f_entry + 0, (uint32_t)cab.size());
            fci_patch16(cab, f_entry + 4, (uint16_t)st->folders[fi].blocks.size());
            fci_patch16(cab, f_entry + 6, st->folders[fi].comp_type);

            for (const auto &blk : st->folders[fi].blocks) {
                uint16_t cbData = (uint16_t)blk.comp.size();
                uint16_t cbUncomp = blk.uncomp_len;
                uint8_t len_hdr[4] = {
                    (uint8_t)(cbData & 0xFF), (uint8_t)(cbData >> 8),
                    (uint8_t)(cbUncomp & 0xFF), (uint8_t)(cbUncomp >> 8)
                };
                uint32_t csum_data = 0;
                if (st->ccab.cbReserveCFData == 0) {
                    csum_data = cbData ? cab_csum(blk.comp.data(), cbData, 0) : 0;
                } else {
                    size_t csum_len = (size_t)st->ccab.cbReserveCFData + cbData;
                    if (!tt::try_vec_grow(csum_tmp, csum_len)) {
                        fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
                        return false;
                    }
                    csum_tmp.assign(csum_len, 0);
                    if (cbData) memcpy(csum_tmp.data() + st->ccab.cbReserveCFData, blk.comp.data(), cbData);
                    csum_data = cab_csum(csum_tmp.data(), (uint32_t)csum_tmp.size(), 0);
                }
                uint32_t csum = cab_csum(len_hdr, 4, csum_data);

                size_t need = 8u + st->ccab.cbReserveCFData + cbData;
                if (cab.size() > 0x7FFFFFFFull - need) {
                    fci_set_erf(st, FCIERR_CAB_FILE, 0);
                    return false;
                }
                if (!tt::try_vec_grow(cab, cab.size() + need)) {
                    fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
                    return false;
                }
                fci_put32(cab, csum);
                fci_put16(cab, cbData);
                fci_put16(cab, cbUncomp);
                if (st->ccab.cbReserveCFData)
                    cab.resize(cab.size() + st->ccab.cbReserveCFData, 0);
                if (cbData)
                    cab.insert(cab.end(), blk.comp.begin(), blk.comp.end());
            }
        }
    }

    fci_patch32(cab, 8, (uint32_t)cab.size());

    if (pfnfcis) {
        if (!tt_code_callable((const void *)pfnfcis)) {
            fci_set_erf(st, FCIERR_USER_ABORT, 0);
            return false;
        }
        LONG sr;
        { tt::AppCall ac; sr = pfnfcis(FCI_STATUS_CABINET, (ULONG)cab.size(), (ULONG)cab.size(), st->pv); }
        if (sr == -1) {
            fci_set_erf(st, FCIERR_USER_ABORT, 0);
            return false;
        }
    }

    if (!tt_code_callable((const void *)st->open) || !tt_code_callable((const void *)st->write) ||
        !tt_code_callable((const void *)st->close)) {
        fci_set_erf(st, FCIERR_CAB_FILE, 0);
        return false;
    }

    size_t cab_path_len = strnlen(st->ccab.szCabPath, sizeof(st->ccab.szCabPath));
    size_t cab_name_len = strnlen(st->ccab.szCab, sizeof(st->ccab.szCab));
    CabGuestBuf g_path_buf, g_io_buf, g_err_buf;
    char *g_full_path = (char *)g_path_buf.reserve(cab_path_len + cab_name_len + 1u);
    int *g_err = (int *)g_err_buf.reserve(sizeof(int), true);
    if (!g_full_path || !g_err) {
        fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
        return false;
    }
    if (cab_path_len) memcpy(g_full_path, st->ccab.szCabPath, cab_path_len);
    if (cab_name_len) memcpy(g_full_path + cab_path_len, st->ccab.szCab, cab_name_len);
    g_full_path[cab_path_len + cab_name_len] = '\0';

    /* _O_RDWR | _O_CREAT | _O_TRUNC | _O_BINARY = 0x8302; _S_IREAD | _S_IWRITE = 0x0180 */
    INT_PTR hf;
    { tt::AppCall ac; hf = st->open(g_full_path, 0x8302, 0x0180, g_err, st->pv); }
    if (hf == -1) {
        int io_err = 0;
        (void)tt_probe_peek_copy(&io_err, g_err, sizeof(io_err));
        fci_set_erf(st, FCIERR_CAB_FILE, io_err);
        return false;
    }

    auto *oh = new (std::nothrow) FciOpenHandle{ st->close, hf, st->pv };
    if (!oh) {
        int z = 0;
        (void)tt_probe_poke_copy(g_err, &z, sizeof(z));
        { tt::AppCall ac; st->close(hf, g_err, st->pv); }
        fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
        return false;
    }
    tt::UnwindUndo hf_undo(oh, fci_unwind_close);

    size_t written_total = 0;
    while (written_total < cab.size()) {
        UINT chunk = (cab.size() - written_total > 65536u) ? 65536u : (UINT)(cab.size() - written_total);
        void *g_chunk = g_io_buf.reserve(chunk);
        if (!g_chunk) {
            hf_undo.end();
            fci_unwind_close(oh);
            fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
            return false;
        }
        memcpy(g_chunk, cab.data() + written_total, chunk);
        int z = 0;
        (void)tt_probe_poke_copy(g_err, &z, sizeof(z));
        UINT w;
        { tt::AppCall ac; w = st->write(hf, g_chunk, chunk, g_err, st->pv); }
        if (w != chunk) {
            int io_err = 0;
            (void)tt_probe_peek_copy(&io_err, g_err, sizeof(io_err));
            hf_undo.end();
            fci_unwind_close(oh);
            fci_set_erf(st, FCIERR_CAB_FILE, io_err);
            return false;
        }
        written_total += w;
    }

    hf_undo.end();
    delete oh;
    {
        int z = 0;
        (void)tt_probe_poke_copy(g_err, &z, sizeof(z));
    }
    int cr;
    { tt::AppCall ac; cr = st->close(hf, g_err, st->pv); }
    if (cr != 0) {
        int io_err = 0;
        (void)tt_probe_peek_copy(&io_err, g_err, sizeof(io_err));
        fci_set_erf(st, FCIERR_CAB_FILE, io_err);
        return false;
    }

    st->folders.clear();
    st->files.clear();
    st->cab_index++;
    if (fGetNextCab) {
        size_t prev_cab_len = strnlen(st->ccab.szCab, sizeof(st->ccab.szCab));
        size_t prev_disk_len = strnlen(st->ccab.szDisk, sizeof(st->ccab.szDisk));
        if (!tt::try_str_reserve(st->prev_cab, prev_cab_len) ||
            !tt::try_str_reserve(st->prev_disk, prev_disk_len)) {
            fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
            return false;
        }
        st->prev_cab.assign(st->ccab.szCab, prev_cab_len);
        st->prev_disk.assign(st->ccab.szDisk, prev_disk_len);
        st->ccab = next_ccab;
    } else {
        st->prev_cab.clear();
        st->prev_disk.clear();
        st->ccab.iCab++;
    }
    return true;
}

static bool fci_flush_cabinet_impl(FCIState *st, BOOL fGetNextCab, fci_get_next_cab_t pfnfcignc, fci_status_t pfnfcis)
{
    if (!fci_flush_folder_impl(st, pfnfcignc, pfnfcis))
        return false;

    /* Split across multiple cabinets when CCAB.cb is exceeded on a multi-block folder */
    if (st->ccab.cb > 0 && st->folders.size() == 1 && st->folders[0].blocks.size() > 1) {
        uint64_t est = 64u + st->ccab.cbReserveCFHeader + 8u + st->ccab.cbReserveCFFolder;
        for (const auto &fe : st->files) est += 17u + fe.name.size();
        for (const auto &blk : st->folders[0].blocks) est += 8u + st->ccab.cbReserveCFData + blk.comp.size();
        if (est > (uint64_t)st->ccab.cb) {
            struct FciSplitState {
                FciFolder all_folder;
                std::vector<FciFileEntry> all_files;
            };
            auto *sp = new (std::nothrow) FciSplitState();
            if (!sp) {
                fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
                return false;
            }
            std::unique_ptr<FciSplitState> sp_own(sp);
            tt::UnwindUndo sp_undo(sp, [](void *p) { delete static_cast<FciSplitState *>(p); });
            sp->all_folder = std::move(st->folders[0]);
            sp->all_files = std::move(st->files);
            st->folders.clear();
            st->files.clear();
            size_t blk_i = 0;
            uint64_t uoff_cur = 0;
            while (blk_i < sp->all_folder.blocks.size()) {
                uint64_t budget = st->ccab.cb > 0 ? (uint64_t)st->ccab.cb : 0x7FFFFFFFull;
                uint64_t overhead = 128u + st->ccab.cbReserveCFHeader + 8u + st->ccab.cbReserveCFFolder;
                for (const auto &fe : sp->all_files) overhead += 17u + fe.name.size();
                uint64_t used = overhead;
                size_t blk_end = blk_i;
                uint64_t uoff_next = uoff_cur;
                while (blk_end < sp->all_folder.blocks.size()) {
                    uint64_t bsz = 8u + st->ccab.cbReserveCFData + sp->all_folder.blocks[blk_end].comp.size();
                    if (blk_end > blk_i && (used + bsz > budget || (blk_end - blk_i) >= 65535u)) break;
                    used += bsz;
                    uoff_next += sp->all_folder.blocks[blk_end].uncomp_len;
                    blk_end++;
                }
                bool more = (blk_end < sp->all_folder.blocks.size());
                size_t nblks = blk_end - blk_i;
                FciFolder part;
                part.comp_type = sp->all_folder.comp_type;
                if (!tt::try_vec_grow(part.blocks, nblks) || !tt::try_vec_grow(st->folders, 1)) {
                    fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
                    return false;
                }
                for (size_t k = blk_i; k < blk_end; k++)
                    part.blocks.push_back(std::move(sp->all_folder.blocks[k]));
                st->folders.clear();
                st->folders.push_back(std::move(part));
                st->files.clear();
                for (const auto &fe : sp->all_files) {
                    uint64_t fs = fe.uoff, fend = fs + fe.size;
                    bool in_slice = (fe.size == 0) ? (fs >= uoff_cur && (fs < uoff_next || (!more && fs == uoff_next)))
                                                   : (fs < uoff_next && fend > uoff_cur);
                    if (!in_slice) continue;
                    FciFileEntry copy;
                    if (!tt::try_str_reserve(copy.name, fe.name.size()) ||
                        !tt::try_vec_grow(st->files, st->files.size() + 1)) {
                        fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
                        return false;
                    }
                    copy.name = fe.name;
                    copy.size = fe.size;
                    copy.uoff = fe.uoff;
                    copy.date = fe.date;
                    copy.time = fe.time;
                    copy.attribs = fe.attribs;
                    bool from_prev = (fs < uoff_cur);
                    bool to_next = more && (fend > uoff_next);
                    copy.folder = (from_prev && to_next) ? 0xFFFFu : from_prev ? 0xFFFDu : to_next ? 0xFFFEu : 0u;
                    st->files.push_back(std::move(copy));
                }
                if (!fci_emit_one_cabinet(st, more ? TRUE : fGetNextCab, pfnfcignc, pfnfcis))
                    return false;
                blk_i = blk_end;
                uoff_cur = uoff_next;
            }
            return true;
        }
    }
    return fci_emit_one_cabinet(st, fGetNextCab, pfnfcignc, pfnfcis);
}

} // namespace

static CDECL void *tt_FCICreate(ERF_ *perf, fci_file_placed_t pfnfcifp, fci_alloc_t pfna, fci_free_t pfnf,
                                fci_open_t pfnopen, fci_read_t pfnread, fci_write_t pfnwrite,
                                fci_close_t pfnclose, fci_seek_t pfnseek, fci_delete_t pfndelete,
                                fci_get_temp_t pfnfcigtf, CCAB_ *pccab, void *pv)
{
    if (perf && !tt_mem_writable(perf, sizeof(ERF_))) return nullptr;
    auto fail_erf = [&](int oper, int type) -> void * {
        if (perf) { perf->oper = oper; perf->type = type; perf->error = TRUE; }
        return nullptr;
    };
    if (!tt_code_callable((const void *)pfna) || !tt_code_callable((const void *)pfnf) ||
        !tt_code_callable((const void *)pfnopen) || !tt_code_callable((const void *)pfnread) ||
        !tt_code_callable((const void *)pfnwrite) || !tt_code_callable((const void *)pfnclose) ||
        !tt_code_callable((const void *)pfnseek) || !tt_code_callable((const void *)pfndelete) ||
        !tt_code_callable((const void *)pfnfcigtf) ||
        (pfnfcifp && !tt_code_callable((const void *)pfnfcifp)) || !pccab)
        return fail_erf(FCIERR_ALLOC_FAIL, 0);
    if (!tt_mem_readable(pccab, sizeof(CCAB_)))
        return fail_erf(FCIERR_ALLOC_FAIL, 0);
    if (pccab->cbReserveCFHeader > 60000u || pccab->cbReserveCFFolder > 255u || pccab->cbReserveCFData > 255u)
        return fail_erf(FCIERR_CAB_FILE, 0);

    FCIHandle *fh = nullptr;
    { tt::AppCall ac; fh = (FCIHandle *)pfna(sizeof(FCIHandle)); }
    if (!fh || !tt_mem_writable(fh, sizeof(FCIHandle))) return fail_erf(FCIERR_ALLOC_FAIL, 8);

    FCIState *st = new (std::nothrow) FCIState();
    auto *cc = st ? new (std::nothrow) FciCreateCleanup{ st, fh, pfnf } : nullptr;
    if (!st || !cc) {
        delete cc;
        delete st;
        { tt::AppCall ac; pfnf(fh); }
        return fail_erf(FCIERR_ALLOC_FAIL, 8);
    }

    st->erf = perf;
    st->file_placed = pfnfcifp;
    st->alloc = pfna;
    st->free = pfnf;
    st->open = pfnopen;
    st->read = pfnread;
    st->write = pfnwrite;
    st->close = pfnclose;
    st->seek = pfnseek;
    st->del = pfndelete;
    st->get_temp = pfnfcigtf;
    st->ccab = *pccab;
    st->pv = pv;

    tt::UnwindUndo create_undo(cc, fci_unwind_create);

    /* Win11 cabinet.dll!FCICreate creates/opens scratch temp files via pfnfcigtf + pfnopen,
     * failing with FCIERR_TEMP_FILE if either callback fails. Close and delete on FCIDestroy. */
    char tmp_name[260] = {};
    BOOL got_tmp;
    { tt::AppCall ac; got_tmp = pfnfcigtf(tmp_name, (int)sizeof(tmp_name), pv); }
    if (!got_tmp) {
        create_undo.end();
        fci_unwind_create(cc);
        return fail_erf(FCIERR_TEMP_FILE, 0);
    }
    tmp_name[sizeof(tmp_name) - 1] = '\0';
    if (!tmp_name[0]) {
        create_undo.end();
        fci_unwind_create(cc);
        return fail_erf(FCIERR_TEMP_FILE, 0);
    }
    int tmp_err = 0;
    INT_PTR tmp_hf;
    { tt::AppCall ac; tmp_hf = pfnopen(tmp_name, 0x8302 /* _O_RDWR|_O_CREAT|_O_TRUNC|_O_BINARY */,
                                       0x0180 /* _S_IREAD|_S_IWRITE */, &tmp_err, pv); }
    if (tmp_hf == -1) {
        create_undo.end();
        fci_unwind_create(cc);
        return fail_erf(FCIERR_TEMP_FILE, tmp_err);
    }
    create_undo.end();
    delete cc;
    st->temp_hf = tmp_hf;
    st->temp_path = tmp_name;
    st->fh = fh;

    fh->magic = FCI_MAGIC;
    fh->st = st;
    if (perf) { perf->oper = FCIERR_NONE; perf->type = 0; perf->error = FALSE; }
    return fh;
}

static CDECL BOOL tt_FCIAddFile(void *hfci, char *pszSourceFile, char *pszFileName, BOOL fExecute,
                                fci_get_next_cab_t pfnfcignc, fci_status_t pfnfcis,
                                fci_get_open_info_t pfnfcigoi, USHORT typeCompress)
{
    FCIHandle *fh = fci_of(hfci);
    if (!fh) return FALSE;
    FCIState *st = fh->st;
    st->in_call++;
    tt::UnwindUndo use_undo(st, fci_release_use);
    FciUseDone use_done{ st, use_undo };

    if (!pszSourceFile || !pszFileName || !tt_code_callable((const void *)pfnfcigoi) ||
        !tt_code_callable((const void *)st->read) || !tt_code_callable((const void *)st->close)) {
        fci_set_erf(st, FCIERR_OPEN_SRC, 0);
        return FALSE;
    }
    tt::Box<std::string> name_snap_b;
    if (!name_snap_b) {
        fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
        return FALSE;
    }
    {
        std::string src_snap;
        bool str_oom = false;
        if (!tt_peek_guest_astr(pszSourceFile, src_snap, false, &str_oom) || src_snap.empty() ||
            !tt_peek_guest_astr(pszFileName, *name_snap_b, false, &str_oom) || name_snap_b->empty()) {
            fci_set_erf(st, str_oom ? FCIERR_ALLOC_FAIL : FCIERR_OPEN_SRC, 0);
            return FALSE;
        }
    }

    USHORT comp_kind = (USHORT)(typeCompress & 0x000Fu);
    if (comp_kind != 0 && comp_kind != 1) {
        int oper = comp_kind == 0x000Fu ? FCIERR_READ_SRC /* Win11 26100 tcompBAD -> 2 */
                 : comp_kind == 3u      ? FCIERR_MCI_FAIL /* Win11 26100 tcompTYPE_LZX -> 8 */
                 : FCIERR_BAD_COMPR_TYPE;
        fci_set_erf(st, oper, 0);
        return FALSE;
    }

    /* Flush existing folder when compression changes or folder threshold is reached */
    if (st->cur_folder.active &&
        (st->cur_folder.comp_type != comp_kind ||
         (st->ccab.cbFolderThresh > 0 && st->cur_folder.uncomp_bytes >= st->ccab.cbFolderThresh))) {
        if (!fci_flush_folder_impl(st, pfnfcignc, pfnfcis))
            return FALSE;
    }

    USHORT fdate = 0, ftime = 0, fattribs = 0;
    int io_err = 0;
    INT_PTR hf_src;
    { tt::AppCall ac; hf_src = pfnfcigoi(pszSourceFile, &fdate, &ftime, &fattribs, &io_err, st->pv); }
    if (hf_src == -1) {
        fci_set_erf(st, FCIERR_OPEN_SRC, io_err);
        return FALSE;
    }

    auto *oh = new (std::nothrow) FciOpenHandle{ st->close, hf_src, st->pv, nullptr, 0 };
    if (!oh || !(oh->rbuf = (uint8_t *)tt_heap_alloc(FCI_MAX_CHUNK, false))) {
        delete oh;
        int cerr = 0;
        { tt::AppCall ac; st->close(hf_src, &cerr, st->pv); }
        fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
        return FALSE;
    }
    oh->rbuf_sz = FCI_MAX_CHUNK;
    tt::UnwindUndo src_undo(oh, fci_unwind_close);

    fattribs = (USHORT)((fattribs & 0x00A7u) | (fExecute ? 0x0040u : 0u));

    if (!st->cur_folder.active) {
        st->cur_folder.active = true;
        st->cur_folder.comp_type = comp_kind;
        st->cur_folder.uncomp_bytes = 0;
    }

    uint32_t file_uoff = st->cur_folder.uncomp_bytes;
    uint32_t file_size = 0;

    for (;;) {
        UINT r;
        { tt::AppCall ac; r = st->read(hf_src, oh->rbuf, (UINT)oh->rbuf_sz, &io_err, st->pv); }
        if (r == (UINT)-1 || r > oh->rbuf_sz) {
            src_undo.end();
            fci_unwind_close(oh);
            fci_set_erf(st, FCIERR_READ_SRC, io_err);
            return FALSE;
        }
        if (r == 0) break;

        uint32_t next_fsize = 0, next_folder_bytes = 0;
        if (__builtin_add_overflow(file_size, (uint32_t)r, &next_fsize) ||
            __builtin_add_overflow(st->cur_folder.uncomp_bytes, (uint32_t)r, &next_folder_bytes) ||
            next_folder_bytes > 0x7FFFFFFFu) {
            src_undo.end();
            fci_unwind_close(oh);
            fci_set_erf(st, FCIERR_CAB_FILE, 0);
            return FALSE;
        }
        if (!tt::try_vec_grow(st->cur_folder.pending, st->cur_folder.pending.size() + r)) {
            src_undo.end();
            fci_unwind_close(oh);
            fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
            return FALSE;
        }
        file_size = next_fsize;
        st->cur_folder.uncomp_bytes = next_folder_bytes;
        st->cur_folder.pending.insert(st->cur_folder.pending.end(), oh->rbuf, oh->rbuf + r);

        while (st->cur_folder.pending.size() >= FCI_MAX_CHUNK) {
            if (!fci_emit_block(st, st->cur_folder.pending.data(), (uint16_t)FCI_MAX_CHUNK, pfnfcis)) {
                src_undo.end();
                fci_unwind_close(oh);
                return FALSE;
            }
            st->cur_folder.pending.erase(st->cur_folder.pending.begin(),
                                         st->cur_folder.pending.begin() + (ptrdiff_t)FCI_MAX_CHUNK);
        }
    }

    src_undo.end();
    delete oh;
    { tt::AppCall ac; st->close(hf_src, &io_err, st->pv); }

    FciFileEntry fe;
    if (!tt::try_vec_grow(st->cur_folder.files, st->cur_folder.files.size() + 1)) {
        fci_set_erf(st, FCIERR_ALLOC_FAIL, 0);
        return FALSE;
    }
    fe.name = std::move(*name_snap_b);
    fe.size = file_size;
    fe.uoff = file_uoff;
    fe.folder = 0;
    fe.date = fdate;
    fe.time = ftime;
    fe.attribs = fattribs;
    st->cur_folder.files.push_back(std::move(fe));
    return TRUE;
}

static CDECL BOOL tt_FCIFlushFolder(void *hfci, fci_get_next_cab_t pfnfcignc, fci_status_t pfnfcis)
{
    FCIHandle *fh = fci_of(hfci);
    if (!fh) return FALSE;
    FCIState *st = fh->st;
    st->in_call++;
    tt::UnwindUndo use_undo(st, fci_release_use);
    FciUseDone use_done{ st, use_undo };
    return fci_flush_folder_impl(st, pfnfcignc, pfnfcis) ? TRUE : FALSE;
}

static CDECL BOOL tt_FCIFlushCabinet(void *hfci, BOOL fGetNextCab, fci_get_next_cab_t pfnfcignc, fci_status_t pfnfcis)
{
    FCIHandle *fh = fci_of(hfci);
    if (!fh) return FALSE;
    FCIState *st = fh->st;
    st->in_call++;
    tt::UnwindUndo use_undo(st, fci_release_use);
    FciUseDone use_done{ st, use_undo };
    return fci_flush_cabinet_impl(st, fGetNextCab, pfnfcignc, pfnfcis) ? TRUE : FALSE;
}

static CDECL BOOL tt_FCIDestroy(void *hfci)
{
    if (!hfci || !tt_mem_writable(hfci, sizeof(FCIHandle))) return FALSE;
    FCIHandle *fh = fci_of(hfci);
    if (!fh) return FALSE;
    FCIState *st = fh->st;
    tt::kill_magic(fh->magic);
    fh->st = nullptr;
    if (st->in_call > 0) {
        st->destroyed = true;
        return TRUE;
    }
    fci_finish_destroy(st);
    return TRUE;
}

/* ------------------------------------------------------------------ Extract / DeleteExtractedFiles */

namespace {

constexpr INT EXTRACT_FILLFILELIST_ = 0x00000001;
constexpr INT EXTRACT_EXTRACTFILES_ = 0x00000002;

struct FILELIST_ {
    LPSTR      FileName;
    FILELIST_ *next;
    BOOL       DoExtract;
};

struct SESSION_ {
    INT        FileSize;
    ERF_       Error;
    FILELIST_ *FileList;
    INT        FileCount;
    INT        Operation;
    char       Destination[MAX_PATH];
    char       CurrentFile[MAX_PATH];
    char       Reserved[MAX_PATH];
    FILELIST_ *FilterList;
};

static bool safe_cab_relpath(const std::string &name)
{
    if (name.empty()) return false;
    if (name[0] == '/' || name[0] == '\\') return false;
    if (name.size() >= 2 && name[1] == ':') return false;
    size_t i = 0;
    while (i <= name.size()) {
        size_t j = name.find_first_of("/\\", i);
        if (j == std::string::npos) j = name.size();
        size_t len = j - i;
        if (!tt_is_safe_win_child_name(name.data() + i, len)) return false;
        if (j == name.size()) break;
        i = j + 1;
    }
    return true;
}

static FILELIST_ *flist_find(FILELIST_ *head, const char *name)
{
    size_t name_len = strlen(name);
    FILELIST_ *slow = head;
    bool adv_slow = false;
    for (FILELIST_ *cur = head; cur; ) {
        FILELIST_ node{};
        if (!tt_peek_copy(&node, cur, sizeof node)) break;
        if (node.FileName) {
            std::string fn;
            if (tt_peek_guest_astr(node.FileName, fn) &&
                fn.size() == name_len && strncasecmp(fn.c_str(), name, name_len) == 0)
                return cur;
        }
        cur = node.next;
        if (adv_slow) {
            FILELIST_ snode{};
            if (!tt_peek_copy(&snode, slow, sizeof snode)) break;
            slow = snode.next;
        }
        adv_slow = !adv_slow;
        if (cur && cur == slow) break;
    }
    return nullptr;
}

static int open_extract_dest_fd(int root_fd, const std::string &rel, int &err_out)
{
    if (root_fd < 0) { err_out = ENOENT; return -1; }
    int cur = root_fd;
    bool own_cur = false;
    size_t i = 0;
    for (;;) {
        size_t j = rel.find_first_of("/\\", i);
        bool is_last = (j == std::string::npos);
        std::string comp = is_last ? rel.substr(i) : rel.substr(i, j - i);
        if (!tt_is_safe_win_child_name(comp)) {
            if (own_cur) close(cur);
            err_out = EINVAL;
            return -1;
        }
        if (is_last) {
            int fd;
            struct stat held;   /* a file another program keeps to itself is not cut (32 there) */
            if (!fstatat(cur, comp.c_str(), &held, 0) && tt_share_check(held.st_dev, held.st_ino, 2 /* FILE_WRITE_DATA */, 7)) {
                if (own_cur) close(cur);
                err_out = EBUSY;
                return -1;
            }
            do {
                fd = openat(cur, comp.c_str(),
                            O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
            } while (fd < 0 && errno == EINTR);
            if (fd < 0) {
                err_out = errno;
                if (own_cur) close(cur);
                return -1;
            }
            struct stat ost = {};
            if (fstat(fd, &ost) != 0 || !S_ISREG(ost.st_mode)) {
                err_out = EACCES;
                close(fd);
                if (own_cur) close(cur);
                return -1;
            }
            if (own_cur) close(cur);
            return fd;
        }
        int next;
        do {
            next = openat(cur, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        } while (next < 0 && errno == EINTR);
        if (next < 0 && errno == ENOENT) {
            if (mkdirat(cur, comp.c_str(), 0755) == 0 || errno == EEXIST) {
                do {
                    next = openat(cur, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                } while (next < 0 && errno == EINTR);
            }
        }
        if (next < 0) {
            err_out = errno;
            if (own_cur) close(cur);
            return -1;
        }
        if (own_cur) close(cur);
        cur = next;
        own_cur = true;
        i = j + 1;
    }
}

} // namespace

static WINAPI LONG tt_Extract(SESSION_ *dest, const char *szCabName)
{
    if (!dest || !szCabName) return (LONG)0x80070057; /* E_INVALIDARG */
    if (!tt_mem_writable(dest, sizeof(SESSION_))) return (LONG)0x80070057;
    std::string cab_win;
    bool cab_oom = false;
    if (!tt_peek_guest_astr(szCabName, cab_win, false, &cab_oom))
        return cab_oom ? (LONG)0x8007000Eu /* E_OUTOFMEMORY */ : (LONG)0x80070057;

    dest->Error = {};
    if (cab_win.empty()) {
        dest->Error.oper = FDIERROR_CABINET_NOT_FOUND;
        dest->Error.error = TRUE;
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return (LONG)0x80070003; /* HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) */
    }
    tt::AU cab_u8(cab_win.c_str(), tt_file_cp());
    char *cab_unix = cab_u8.c_str() ? tt_win_to_unix(cab_u8.c_str()) : nullptr;
    if (!cab_unix) return (LONG)0x80004005; /* E_FAIL */
    int cfd;
    do {
        cfd = open(cab_unix, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    } while (cfd < 0 && errno == EINTR);
    if (cfd < 0) {
        int saved_errno = errno;
        DWORD werr = ERROR_FILE_NOT_FOUND;
        if (saved_errno == ENOTDIR) {
            werr = ERROR_PATH_NOT_FOUND;
        } else if (saved_errno == ENOENT) {
            const char *slash = strrchr(cab_unix, '/');
            if (slash && slash > cab_unix) {
                std::string parent(cab_unix, (size_t)(slash - cab_unix));
                struct stat pst;
                if (stat(parent.c_str(), &pst) != 0 || !S_ISDIR(pst.st_mode))
                    werr = ERROR_PATH_NOT_FOUND;
            }
        }
        free(cab_unix);
        dest->Error.oper = FDIERROR_CABINET_NOT_FOUND;
        dest->Error.error = TRUE;
        tt_set_last_error(werr);
        return (LONG)(0x80070000u | werr);
    }
    free(cab_unix);
    struct stat cst = {};
    if (fstat(cfd, &cst) != 0 || !S_ISREG(cst.st_mode)) {
        close(cfd);
        dest->Error.oper = FDIERROR_NOT_A_CABINET;
        dest->Error.error = TRUE;
        return (LONG)0x80004005;
    }

    tt_cab cab;
    tt_cab_from_fd(cab, cfd);
    if (!cab.open()) {
        close(cfd);
        dest->Error.oper = FDIERROR_NOT_A_CABINET;
        dest->Error.error = TRUE;
        return (LONG)0x80004005;
    }

    std::string dst_win(dest->Destination, strnlen(dest->Destination, sizeof(dest->Destination)));
    int dst_dir_fd = -1;
    tt::AU dst_u8(dst_win.empty() ? "." : dst_win.c_str(), tt_file_cp());
    if (char *du = dst_u8.c_str() ? tt_win_to_unix(dst_u8.c_str()) : nullptr) {
        do {
            dst_dir_fd = open(du, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        } while (dst_dir_fd < 0 && errno == EINTR);
        free(du);
    }
    bool do_fill = (dest->Operation & EXTRACT_FILLFILELIST_) != 0;
    bool do_extract = (dest->Operation & EXTRACT_EXTRACTFILES_) != 0;
    uint64_t filled_size = 0;
    if (do_fill) dest->FileSize = 0;

    size_t nfiles = cab.files.size();
    std::vector<bool> want;
    std::vector<FILELIST_ *> nodes;
    std::vector<FILELIST_ *> fnodes;
    std::vector<std::string> acp_names;
    constexpr size_t bits_per_word = sizeof(unsigned long) * 8u;
    const size_t want_bytes = ((nfiles / bits_per_word) + 1u) * sizeof(unsigned long) + 64u;
    if ((nfiles && !tt::try_alloc_probe(want_bytes)) ||
        !tt::try_vec_grow(nodes, nfiles) ||
        !tt::try_vec_grow(fnodes, nfiles) ||
        !tt::try_vec_grow(acp_names, nfiles)) {
        if (dst_dir_fd >= 0) close(dst_dir_fd);
        close(cfd);
        return (LONG)0x8007000E;
    }
    want.assign(nfiles, false);
    nodes.assign(nfiles, nullptr);
    fnodes.assign(nfiles, nullptr);
    acp_names.resize(nfiles);
    bool any_want = false;

    for (size_t i = 0; i < nfiles; i++) {
        const std::string &nm = cab.files[i].name;
        tt::UA ua(nm.c_str(), tt_file_cp());
        if (!ua.c_str()) {
            if (dst_dir_fd >= 0) close(dst_dir_fd);
            close(cfd);
            return (LONG)0x8007000E;
        }
        size_t ulen = strlen(ua.c_str());
        if (!tt::try_str_reserve(acp_names[i], ulen)) {
            if (dst_dir_fd >= 0) close(dst_dir_fd);
            close(cfd);
            return (LONG)0x8007000E;
        }
        acp_names[i].assign(ua.c_str(), ulen);
        const std::string &nm_a = acp_names[i];
        FILELIST_ *node = do_fill ? nullptr : flist_find(dest->FileList, nm_a.c_str());
        FILELIST_ *fnode = flist_find(dest->FilterList, nm_a.c_str());
        nodes[i] = node;
        fnodes[i] = fnode;
        /* Extract if (EXTRACT_EXTRACTFILES or in FilterList) AND (not in FileList or DoExtract==TRUE) */
        bool should_extract = (do_extract && (!node || node->DoExtract)) ||
                              (fnode != nullptr && (!node || node->DoExtract));
        if (should_extract && safe_cab_relpath(nm)) {
            want[i] = true;
            any_want = true;
        }
    }

    auto make_full_win = [&](const std::string &rel) {
        std::string full_win = dst_win;
        if (!full_win.empty() && full_win.back() != '\\' && full_win.back() != '/')
            full_win.push_back('\\');
        full_win += rel;
        return full_win;
    };

    auto visit_file = [&](size_t i) -> bool {
        const std::string &nm_a = acp_names[i];
        std::string full_win = make_full_win(nm_a);
        snprintf(dest->CurrentFile, sizeof(dest->CurrentFile), "%s", full_win.c_str());
        if (do_fill) {
            FILELIST_ *node = (FILELIST_ *)tt_heap_alloc(sizeof(FILELIST_), true);
            char *fn = (char *)tt_heap_alloc(nm_a.size() + 1, false);
            if (!node || !fn) {
                tt_heap_free(node);
                tt_heap_free(fn);
                return false;
            }
            memcpy(fn, nm_a.c_str(), nm_a.size() + 1);
            node->FileName = fn;
            /* Windows cabinet!Extract prepends each file (LIFO singly-linked list) */
            node->next = dest->FileList;
            node->DoExtract = TRUE;
            dest->FileList = node;
            nodes[i] = node;
            dest->FileCount++;
            filled_size += cab.files[i].size;
            dest->FileSize = (filled_size > (uint64_t)INT_MAX) ? INT_MAX : (INT)filled_size;
        }
        return true;
    };

    if (!any_want) {
        if (dst_dir_fd >= 0) close(dst_dir_fd);
        if (do_fill) {
            for (size_t i = 0; i < cab.files.size(); i++) {
                if (!visit_file(i)) { close(cfd); return (LONG)0x8007000E; }
            }
        }
        close(cfd);
        return 0; /* S_OK */
    }

    std::vector<int> out_fds;
    std::vector<uint8_t> started;
    if (!tt::try_vec_grow(out_fds, nfiles) || !tt::try_vec_grow(started, nfiles)) {
        if (dst_dir_fd >= 0) close(dst_dir_fd);
        close(cfd);
        return (LONG)0x8007000E;
    }
    out_fds.assign(nfiles, -1);
    started.assign(nfiles, 0);
    size_t next_i = 0;
    bool io_fail = false, oom = false;
    int io_err = 0;
    bool ok = cab.extract([&](size_t idx, const uint8_t *data, size_t n, bool last) -> bool {
        if (!started[idx]) {
            started[idx] = 1;
            while (next_i <= idx) {
                if (!visit_file(next_i++)) { oom = true; return false; }
            }
            int fd = open_extract_dest_fd(dst_dir_fd, cab.files[idx].name, io_err);
            if (fd < 0) { io_fail = true; return false; }
            out_fds[idx] = fd;
        }
        if (n > 0) {
            size_t off = 0;
            while (off < n) {
                ssize_t w;
                do {
                    w = write(out_fds[idx], data + off, n - off);
                } while (w < 0 && errno == EINTR);
                if (w <= 0) { io_err = errno; io_fail = true; return false; }
                off += (size_t)w;
            }
        }
        if (last && out_fds[idx] >= 0) {
            const int e = close(out_fds[idx]) ? errno : 0;
            out_fds[idx] = -1;
            if (e) { io_err = e; io_fail = true; return false; }
            if (nodes[idx] && tt_mem_writable(nodes[idx], sizeof(FILELIST_)))
                nodes[idx]->DoExtract = FALSE;
            if (fnodes[idx] && fnodes[idx] != nodes[idx] && tt_mem_writable(fnodes[idx], sizeof(FILELIST_)))
                fnodes[idx]->DoExtract = FALSE;
        }
        return true;
    }, want);

    for (int fd : out_fds) if (fd >= 0) close(fd);
    if (dst_dir_fd >= 0) close(dst_dir_fd);
    close(cfd);
    if (oom) return (LONG)0x8007000E;
    if (!ok || io_fail) {
        dest->Error.oper = io_fail ? FDIERROR_USER_ABORT : FDIERROR_CORRUPT_CABINET;
        dest->Error.type = 0;
        dest->Error.error = TRUE;
        if (io_fail && (io_err == EACCES || io_err == EPERM || io_err == EROFS))
            return (LONG)0x80070005; /* HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) */
        return (LONG)0x80004005; /* E_FAIL */
    }
    while (next_i < cab.files.size()) {
        if (!visit_file(next_i++)) return (LONG)0x8007000E;
    }
    return 0; /* S_OK */
}

static WINAPI void tt_DeleteExtractedFiles(SESSION_ *ps)
{
    if (!ps || !tt_mem_writable(ps, sizeof(SESSION_))) return;
    std::string dst_win(ps->Destination, strnlen(ps->Destination, sizeof(ps->Destination)));
    FILELIST_ *cur = ps->FileList;
    /* Detect any cycle via Floyd before freeing nodes (avoids UAF on tortoise pointer). */
    auto peek_next = [](FILELIST_ *p, FILELIST_ **out) -> bool {
        FILELIST_ n{};
        if (!p || !tt_peek_copy(&n, p, sizeof n)) return false;
        *out = n.next;
        return true;
    };
    FILELIST_ *stop_after = nullptr;
    {
        FILELIST_ *slow = cur, *fast = cur;
        while (fast) {
            FILELIST_ *f1 = nullptr, *f2 = nullptr, *s1 = nullptr;
            if (!peek_next(fast, &f1) || !f1 || !peek_next(f1, &f2)) break;
            if (!peek_next(slow, &s1)) break;
            slow = s1;
            fast = f2;
            if (slow == fast) {
                slow = cur;
                while (slow != fast) {
                    if (!peek_next(slow, &s1) || !peek_next(fast, &f1)) break;
                    slow = s1;
                    fast = f1;
                }
                if (slow == fast) {
                    FILELIST_ *tail = slow, *tn = nullptr;
                    while (peek_next(tail, &tn) && tn != slow) tail = tn;
                    stop_after = tail;
                }
                break;
            }
        }
    }
    while (cur) {
        FILELIST_ node{};
        if (!tt_peek_copy(&node, cur, sizeof node)) break;
        FILELIST_ *next = node.next;
        BOOL was_extracted = !node.DoExtract;
        if (node.FileName) {
            if (was_extracted) {
                std::string rel;
                if (tt_peek_guest_astr(node.FileName, rel) && !rel.empty()) {
                    if (safe_cab_relpath(rel)) {
                        std::string full_win = dst_win;
                        if (!full_win.empty() && full_win.back() != '\\' && full_win.back() != '/')
                            full_win.push_back('\\');
                        full_win += rel;
                        tt::AU full_u8(full_win.c_str(), tt_file_cp());
                        char *up = full_u8.c_str() ? tt_win_to_unix(full_u8.c_str()) : nullptr;
                        if (up) {
                            unlink(up);
                            free(up);
                        }
                    }
                }
            }
            tt_heap_free(node.FileName);
        }
        bool done = (cur == stop_after);
        tt_heap_free(cur);
        if (done) break;
        cur = next;
    }
    ps->FileList = nullptr;
    ps->FileCount = 0;
}

/* ------------------------------------------------------------------ Windows Compression API (compressapi.h) */

namespace {

constexpr DWORD COMP_ERR_INVALID_HANDLE     = 6;
constexpr DWORD COMP_ERR_NOT_ENOUGH_MEMORY  = 8;
constexpr DWORD COMP_ERR_NOT_SUPPORTED      = 50;
constexpr DWORD COMP_ERR_INVALID_PARAMETER  = 87;
constexpr DWORD COMP_ERR_INSUFFICIENT_BUF   = 122;
constexpr DWORD COMP_ERR_BAD_BUFFER         = 605;
constexpr DWORD COMP_ERR_NOACCESS           = 998;
constexpr DWORD COMP_ERR_UNSUPPORTED_TYPE   = 1630;

constexpr DWORD COMP_ALG_INVALID     = 0;
constexpr DWORD COMP_ALG_NULL        = 1;
constexpr DWORD COMP_ALG_MSZIP       = 2;
constexpr DWORD COMP_ALG_XPRESS      = 3;
constexpr DWORD COMP_ALG_XPRESS_HUFF = 4;
constexpr DWORD COMP_ALG_LZMS        = 5;
constexpr DWORD COMP_RAW_FLAG        = (1u << 29);

constexpr int COMP_INFO_INVALID    = 0;
constexpr int COMP_INFO_BLOCK_SIZE = 1;
constexpr int COMP_INFO_LEVEL      = 2;

constexpr uint32_t MSZIP_BLOCK_SIZE = 32768u;
constexpr uint32_t XPRESS_DEFAULT_BLOCK_SIZE = 65536u;
constexpr size_t COMP_BUFMODE_HDR_SIZE = 24;
constexpr uint8_t COMP_BUFMODE_MAGIC[4] = { 0x0A, 0x51, 0xE5, 0xC0 };

typedef void *(CDECL *PFN_COMPRESS_ALLOCATE_)(void *UserContext, SIZE_T Size);
typedef void (CDECL *PFN_COMPRESS_FREE_)(void *UserContext, void *Memory);

struct COMPRESS_ALLOCATION_ROUTINES_ {
    PFN_COMPRESS_ALLOCATE_ Allocate;
    PFN_COMPRESS_FREE_     Free;
    void                  *UserContext;
};
static_assert(sizeof(COMPRESS_ALLOCATION_ROUTINES_) == (TT_64 ? 24 : 12), "COMPRESS_ALLOCATION_ROUTINES ABI size");

inline void wr_le16(std::vector<uint8_t> &out, uint16_t v)
{
    out.push_back((uint8_t)(v & 0xFF));
    out.push_back((uint8_t)((v >> 8) & 0xFF));
}
inline void wr_le32(std::vector<uint8_t> &out, uint32_t v)
{
    out.push_back((uint8_t)(v & 0xFF));
    out.push_back((uint8_t)((v >> 8) & 0xFF));
    out.push_back((uint8_t)((v >> 16) & 0xFF));
    out.push_back((uint8_t)((v >> 24) & 0xFF));
}
inline void wr_le64(std::vector<uint8_t> &out, uint64_t v)
{
    wr_le32(out, (uint32_t)(v & 0xFFFFFFFFu));
    wr_le32(out, (uint32_t)(v >> 32));
}
inline void patch_le16(std::vector<uint8_t> &out, size_t off, uint16_t v) { tt_wr16_le(out.data() + off, v); }
inline void patch_le32(std::vector<uint8_t> &out, size_t off, uint32_t v) { tt_wr32_le(out.data() + off, v); }
inline uint16_t rd_le16(const uint8_t *p) { return tt_rd16_le(p); }
inline uint32_t rd_le32(const uint8_t *p) { return tt_rd32_le(p); }
inline uint64_t rd_le64(const uint8_t *p) { return tt_rd64_le(p); }

/* ---- MSZIP raw codec: sequential 'CK' + RFC 1951 raw deflate 32 KiB chunks ---- */

bool mszip_compress_raw(const uint8_t *in, size_t in_size, uint32_t level, std::vector<uint8_t> &out)
{
    out.clear();
    int zlevel = level ? 9 : 6;
    if (in_size == 0) {
        /* Valid empty MSZIP block: 'CK' + final empty raw deflate block */
        if (!tt::try_vec_grow(out, out.size() + 4)) return false;
        out.push_back('C');
        out.push_back('K');
        out.push_back(0x03);
        out.push_back(0x00);
        return true;
    }
    size_t pos = 0;
    while (pos < in_size) {
        size_t chunk = std::min<size_t>(in_size - pos, MSZIP_BLOCK_SIZE);
        z_stream zs = {};
        if (deflateInit2(&zs, zlevel, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK)
            return false;
        uLong bound = deflateBound(&zs, (uLong)chunk) + 16;
        size_t base = out.size(), need = 0;
        if (!tt::checked_add(base, (size_t)2u, &need) || !tt::checked_add(need, (size_t)bound, &need) ||
            !tt::try_vec_grow(out, need)) {
            deflateEnd(&zs);
            return false;
        }
        out.resize(need);
        uint8_t *dst = out.data() + base;
        dst[0] = 'C';
        dst[1] = 'K';
        zs.next_in = (Bytef *)(in + pos);
        zs.avail_in = (uInt)chunk;
        zs.next_out = dst + 2;
        zs.avail_out = (uInt)bound;
        int r = deflate(&zs, Z_FINISH);
        size_t produced = (size_t)(zs.next_out - (dst + 2));
        deflateEnd(&zs);
        if (r != Z_STREAM_END) return false;
        out.resize(base + 2 + produced);
        pos += chunk;
    }
    return true;
}

/* Decoder output: p holds cap bytes (the caller's buffer, never a growing vector: a tiny stream can claim 4 GiB);
 * a null p only counts, so a size query needs no memory */
struct OutBuf {
    uint8_t *p;
    size_t n, cap;
};

bool mszip_decompress_raw(const uint8_t *in, size_t in_size, OutBuf &o, DWORD *err)
{
    o.n = 0;
    if (in_size == 0) { *err = COMP_ERR_BAD_BUFFER; return false; }
    std::vector<uint8_t> block(MSZIP_BLOCK_SIZE + 1);
    size_t pos = 0;
    while (pos < in_size) {
        if (in_size - pos < 2 || in[pos] != 'C' || in[pos + 1] != 'K') {
            *err = COMP_ERR_BAD_BUFFER;
            return false;
        }
        pos += 2;
        if (pos >= in_size) { *err = COMP_ERR_BAD_BUFFER; return false; }
        z_stream zs = {};
        if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) { *err = COMP_ERR_NOT_ENOUGH_MEMORY; return false; }
        size_t avail = std::min<size_t>(in_size - pos, (size_t)UINT_MAX);
        zs.next_in = (Bytef *)(in + pos);
        zs.avail_in = (uInt)avail;
        zs.next_out = block.data();
        zs.avail_out = (uInt)block.size();
        int r = inflate(&zs, Z_FINISH);
        size_t consumed = (size_t)(zs.next_in - (in + pos));
        size_t produced = block.size() - zs.avail_out;
        inflateEnd(&zs);
        if (r != Z_STREAM_END || consumed == 0 || produced > MSZIP_BLOCK_SIZE) {
            *err = COMP_ERR_BAD_BUFFER;
            return false;
        }
        if (produced > o.cap - o.n) {
            *err = COMP_ERR_NOT_ENOUGH_MEMORY;
            return false;
        }
        if (o.p && produced) memcpy(o.p + o.n, block.data(), produced);
        o.n += produced;
        pos += consumed;
    }
    return true;
}

/* ---- XPRESS Plain LZ77 ([MS-XCA] 2.3 / 2.4) ---- */

inline uint32_t lz77_hash3(const uint8_t *p)
{
    uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
    return (v * 2654435761u) >> 19; /* 13-bit hash -> 8192 buckets */
}

bool xpress_compress_raw(const uint8_t *in, size_t in_size, uint32_t level, std::vector<uint8_t> &out)
{
    out.clear();
    if (in_size == 0) {
        /* [MS-XCA] 2.3.4: unused trailing indicator bits are padded with 1s */
        wr_le32(out, 0xFFFFFFFFu);
        return true;
    }
    constexpr size_t HASH_SIZE = 8192;
    constexpr size_t MAX_DIST = 8192;
    constexpr size_t WIN_MASK = MAX_DIST - 1;
    std::vector<int64_t> head(HASH_SIZE, -1);
    std::vector<int64_t> prev(MAX_DIST, -1);
    int max_chain = level ? 16 : 4;

    uint32_t flags = 0;
    int flag_count = 0;
    size_t flag_pos = 0;

    bool has_nibble = false;
    size_t nibble_pos = 0;

    auto push_flag = [&](uint32_t bit) {
        if (flag_count == 0) {
            flag_pos = out.size();
            wr_le32(out, 0);
        }
        flags = (flags << 1) | (bit & 1u);
        flag_count++;
        if (flag_count == 32) {
            patch_le32(out, flag_pos, flags);
            flags = 0;
            flag_count = 0;
        }
    };

    size_t pos = 0;
    while (pos < in_size) {
        size_t best_len = 0;
        size_t best_dist = 0;
        if (in_size - pos >= 3) {
            uint32_t h = lz77_hash3(in + pos);
            int64_t cand = head[h];
            prev[pos & WIN_MASK] = cand;
            head[h] = (int64_t)pos;
            int steps = 0;
            while (cand >= 0 && steps < max_chain) {
                if ((size_t)cand >= pos) break;
                size_t dist = pos - (size_t)cand;
                if (dist == 0 || dist > MAX_DIST) break;
                const uint8_t *a = in + cand;
                const uint8_t *b = in + pos;
                size_t max_l = std::min<size_t>(in_size - pos, 65535u + 3u);
                if (a[0] == b[0] && a[1] == b[1] && a[2] == b[2]) {
                    size_t l = 3;
                    while (l < max_l && a[l] == b[l]) l++;
                    if (l > best_len) {
                        best_len = l;
                        best_dist = dist;
                        if (best_len >= 279) break;
                    }
                }
                int64_t next_cand = prev[(size_t)cand & WIN_MASK];
                if (next_cand >= cand) break;
                cand = next_cand;
                steps++;
            }
        }

        if (best_len >= 3) {
            push_flag(1);
            size_t len_m3 = best_len - 3;
            uint16_t low_len = (len_m3 < 7) ? (uint16_t)len_m3 : 7u;
            uint16_t match_word = (uint16_t)(((best_dist - 1) << 3) | low_len);
            wr_le16(out, match_word);
            if (len_m3 >= 7) {
                size_t rem = len_m3 - 7;
                uint8_t nib = (rem < 15) ? (uint8_t)rem : 15u;
                if (!has_nibble) {
                    nibble_pos = out.size();
                    out.push_back(nib);
                    has_nibble = true;
                } else {
                    out[nibble_pos] |= (uint8_t)(nib << 4);
                    has_nibble = false;
                }
                if (rem >= 15) {
                    size_t rem2 = rem - 15;
                    if (rem2 < 255) {
                        out.push_back((uint8_t)rem2);
                    } else if (len_m3 <= 65535u) {
                        out.push_back(255);
                        wr_le16(out, (uint16_t)len_m3);
                    } else {
                        out.push_back(255);
                        wr_le16(out, 0);
                        wr_le32(out, (uint32_t)len_m3);
                    }
                }
            }
            /* Insert skipped positions into hash table for better ratio */
            for (size_t k = 1; k < best_len; k++) {
                size_t p2 = pos + k;
                if (in_size - p2 >= 3) {
                    uint32_t h2 = lz77_hash3(in + p2);
                    prev[p2 & WIN_MASK] = head[h2];
                    head[h2] = (int64_t)p2;
                }
            }
            pos += best_len;
        } else {
            push_flag(0);
            out.push_back(in[pos]);
            pos++;
        }
    }

    if (flag_count > 0) {
        /* [MS-XCA] 2.3.4: pad unused low indicator bits with 1s */
        int rem = 32 - flag_count;
        flags = (flags << rem) | ((1u << rem) - 1u);
        patch_le32(out, flag_pos, flags);
    } else {
        wr_le32(out, 0xFFFFFFFFu);   /* a full last word: the end needs a word of its own (a match bit at the end of input) */
    }
    return true;
}

/* LZ77 match copy, byte by byte: an overlapping match (dist < len) repeats its pattern */
void copy_match(OutBuf &o, size_t dist, size_t len)
{
    if (o.p)
        for (size_t k = 0; k < len; k++)
            o.p[o.n + k] = o.p[o.n + k - dist];
    o.n += len;
}

bool xpress_decompress_raw(const uint8_t *in, size_t in_size, OutBuf &o, DWORD *err)
{
    o.n = 0;
    if (in_size == 0) { *err = COMP_ERR_BAD_BUFFER; return false; }
    size_t pos = 0;
    uint32_t flags = 0;
    int flag_bits = 0;
    bool has_nibble = false;
    uint8_t saved_nibble = 0;

    while (true) {
        if (flag_bits == 0) {
            /* the end is a match bit at the end of input; running out where a flags word belongs is truncation */
            if (in_size - pos < 4) { *err = COMP_ERR_BAD_BUFFER; return false; }
            flags = rd_le32(in + pos);
            pos += 4;
            flag_bits = 32;
        }
        uint32_t bit = (flags >> 31) & 1u;
        flags <<= 1;
        flag_bits--;
        if (bit == 0) {
            /* [MS-XCA] 2.4.4: 0 bit requires a literal byte */
            if (pos >= in_size) { *err = COMP_ERR_BAD_BUFFER; return false; }
            if (o.n >= o.cap) { *err = COMP_ERR_NOT_ENOUGH_MEMORY; return false; }
            if (o.p) o.p[o.n] = in[pos];
            o.n++;
            pos++;
        } else {
            if (pos == in_size) {
                /* [MS-XCA] 2.4.4: bit == 1 at exact end of input is EOF
                 * (remaining padding bits are all 1s, or all 0s after a single 1 EOF marker) */
                uint32_t all_ones = (flag_bits == 0) ? 0u : (0xFFFFFFFFu << (32 - flag_bits));
                if (flags != all_ones && flags != 0u) { *err = COMP_ERR_BAD_BUFFER; return false; }
                break;
            }
            if (in_size - pos < 2) { *err = COMP_ERR_BAD_BUFFER; return false; }
            uint16_t mw = rd_le16(in + pos);
            pos += 2;
            size_t dist = (size_t)(mw >> 3) + 1;
            size_t len = (size_t)(mw & 7u);
            if (len == 7) {
                uint8_t nib;
                if (!has_nibble) {
                    if (pos >= in_size) { *err = COMP_ERR_BAD_BUFFER; return false; }
                    uint8_t b = in[pos++];
                    nib = b & 0x0Fu;
                    saved_nibble = (uint8_t)(b >> 4);
                    has_nibble = true;
                } else {
                    nib = saved_nibble;
                    has_nibble = false;
                }
                len = (size_t)nib;
                if (len == 15) {
                    if (pos >= in_size) { *err = COMP_ERR_BAD_BUFFER; return false; }
                    uint8_t b2 = in[pos++];
                    if (b2 == 255) {
                        if (in_size - pos < 2) { *err = COMP_ERR_BAD_BUFFER; return false; }
                        uint32_t ext = rd_le16(in + pos);
                        pos += 2;
                        if (ext == 0) {
                            if (in_size - pos < 4) { *err = COMP_ERR_BAD_BUFFER; return false; }
                            ext = rd_le32(in + pos);
                            pos += 4;
                        }
                        if (ext < 22) { *err = COMP_ERR_BAD_BUFFER; return false; }
                        len = (size_t)ext;
                    } else {
                        len = (size_t)b2 + 22;
                    }
                } else {
                    len += 7;
                }
            }
            if (len > SIZE_MAX - 3) { *err = COMP_ERR_BAD_BUFFER; return false; } /* i386: 32-bit length wrap */
            len += 3;
            if (dist == 0 || dist > o.n) { *err = COMP_ERR_BAD_BUFFER; return false; }
            /* a match past cap still fills the buffer up to its end (fragment callers keep that tail) */
            bool full = len > o.cap - o.n;
            if (full) len = o.cap - o.n;
            copy_match(o, dist, len);
            if (full) { *err = COMP_ERR_NOT_ENOUGH_MEMORY; return false; }
        }
    }
    return true;
}

/* ---- XPRESS Huffman ([MS-XCA] 2.1 / 2.2) ---- */

constexpr size_t XHUFF_CHUNK_SIZE = 65536;
constexpr size_t XHUFF_NUM_SYMS   = 512;
constexpr int    XHUFF_MAX_BITS   = 15;

bool build_huffman_lengths(const uint32_t freq[XHUFF_NUM_SYMS], uint8_t lens[XHUFF_NUM_SYMS])
{
    memset(lens, 0, XHUFF_NUM_SYMS);
    struct Node {
        uint64_t weight;
        int left, right, sym;
    };
    std::vector<Node> nodes;
    nodes.reserve(XHUFF_NUM_SYMS * 2);
    std::vector<int> active;
    active.reserve(XHUFF_NUM_SYMS);

    for (int s = 0; s < (int)XHUFF_NUM_SYMS; s++) {
        if (freq[s] > 0) {
            int idx = (int)nodes.size();
            nodes.push_back({ freq[s], -1, -1, s });
            active.push_back(idx);
        }
    }
    /* Ensure at least 2 symbols so every code has length >= 1 and Kraft sum == 32768 */
    if (active.empty()) {
        lens[256] = 1;
        lens[0] = 1;
        return true;
    }
    if (active.size() == 1) {
        int s0 = nodes[active[0]].sym;
        int s1 = (s0 == 0) ? 1 : 0;
        lens[s0] = 1;
        lens[s1] = 1;
        return true;
    }

    while (active.size() > 1) {
        /* Pick two smallest-weight nodes */
        size_t i1 = 0;
        for (size_t i = 1; i < active.size(); i++)
            if (nodes[active[i]].weight < nodes[active[i1]].weight) i1 = i;
        int n1 = active[i1];
        active[i1] = active.back();
        active.pop_back();

        size_t i2 = 0;
        for (size_t i = 1; i < active.size(); i++)
            if (nodes[active[i]].weight < nodes[active[i2]].weight) i2 = i;
        int n2 = active[i2];
        active[i2] = active.back();
        active.pop_back();

        int parent = (int)nodes.size();
        nodes.push_back({ nodes[n1].weight + nodes[n2].weight, n1, n2, -1 });
        active.push_back(parent);
    }

    /* Compute depths iteratively */
    std::vector<std::pair<int, int>> stack;
    stack.push_back({ active[0], 0 });
    while (!stack.empty()) {
        auto [idx, depth] = stack.back();
        stack.pop_back();
        const Node &nd = nodes[idx];
        if (nd.sym >= 0) {
            lens[nd.sym] = (uint8_t)std::min(depth, XHUFF_MAX_BITS);
        } else {
            stack.push_back({ nd.left, depth + 1 });
            stack.push_back({ nd.right, depth + 1 });
        }
    }

    /* Enforce exact Kraft sum == 32768 after clamping to 15 bits */
    uint32_t kraft = 0;
    for (size_t s = 0; s < XHUFF_NUM_SYMS; s++)
        if (lens[s] > 0) kraft += (1u << (XHUFF_MAX_BITS - lens[s]));

    while (kraft > (1u << XHUFF_MAX_BITS)) {
        /* Increase length of a symbol with lens[s] < 15 (deepest / lowest freq first) */
        int best = -1;
        for (int s = 0; s < (int)XHUFF_NUM_SYMS; s++) {
            if (lens[s] > 0 && lens[s] < XHUFF_MAX_BITS) {
                if (best < 0 || lens[s] > lens[best] || (lens[s] == lens[best] && freq[s] < freq[best]))
                    best = s;
            }
        }
        if (best < 0) return false;
        kraft -= (1u << (XHUFF_MAX_BITS - lens[best]));
        lens[best]++;
        kraft += (1u << (XHUFF_MAX_BITS - lens[best]));
    }
    while (kraft < (1u << XHUFF_MAX_BITS)) {
        uint32_t deficit = (1u << XHUFF_MAX_BITS) - kraft;
        int best = -1;
        for (int s = 0; s < (int)XHUFF_NUM_SYMS; s++) {
            if (lens[s] > 1) {
                uint32_t gain = (1u << (XHUFF_MAX_BITS - lens[s]));
                if (gain <= deficit) {
                    if (best < 0 || freq[s] > freq[best]) best = s;
                }
            }
        }
        if (best < 0) return false;
        kraft += (1u << (XHUFF_MAX_BITS - lens[best]));
        lens[best]--;
    }
    return kraft == (1u << XHUFF_MAX_BITS);
}

void build_canonical_codes(const uint8_t lens[XHUFF_NUM_SYMS], uint16_t codes[XHUFF_NUM_SYMS])
{
    memset(codes, 0, sizeof(uint16_t) * XHUFF_NUM_SYMS);
    uint32_t count[XHUFF_MAX_BITS + 1] = {};
    for (size_t s = 0; s < XHUFF_NUM_SYMS; s++)
        if (lens[s] > 0 && lens[s] <= XHUFF_MAX_BITS) count[lens[s]]++;
    uint32_t next_code[XHUFF_MAX_BITS + 1] = {};
    uint32_t code = 0;
    for (int bits = 1; bits <= XHUFF_MAX_BITS; bits++) {
        code = (code + count[bits - 1]) << 1;
        next_code[bits] = code;
    }
    for (size_t s = 0; s < XHUFF_NUM_SYMS; s++) {
        if (lens[s] > 0) codes[s] = (uint16_t)next_code[lens[s]]++;
    }
}

bool xhuff_compress_chunk(const uint8_t *in, size_t chunk_len, uint32_t level, bool is_last, std::vector<uint8_t> &out)
{
    struct Token {
        uint16_t sym;
        uint16_t dist_extra;
        uint8_t  dist_bits;
        uint32_t len_m3;
    };
    std::vector<Token> tokens;
    tokens.reserve(chunk_len + 1);
    uint32_t freq[XHUFF_NUM_SYMS] = {};

    if (chunk_len > 0) {
        constexpr size_t HASH_SIZE = 8192;
        std::vector<int32_t> head(HASH_SIZE, -1);
        std::vector<int32_t> prev(chunk_len, -1);
        int max_chain = level ? 16 : 4;

        size_t pos = 0;
        while (pos < chunk_len) {
            size_t best_len = 0;
            size_t best_dist = 0;
            if (chunk_len - pos >= 3) {
                uint32_t h = lz77_hash3(in + pos);
                int32_t cand = head[h];
                prev[pos] = cand;
                head[h] = (int32_t)pos;
                int steps = 0;
                while (cand >= 0 && steps < max_chain) {
                    size_t dist = pos - (size_t)cand;
                    if (dist == 0 || dist > 65535u) break;
                    const uint8_t *a = in + cand;
                    const uint8_t *b = in + pos;
                    size_t max_l = std::min<size_t>(chunk_len - pos, 65535u);
                    if (a[0] == b[0] && a[1] == b[1] && a[2] == b[2]) {
                        size_t l = 3;
                        while (l < max_l && a[l] == b[l]) l++;
                        /* Reserve symbol 256 (dist=1, len=3) exclusively for EOF */
                        if (!(dist == 1 && l == 3) && l > best_len) {
                            best_len = l;
                            best_dist = dist;
                            if (best_len >= 272) break;
                        }
                    }
                    cand = prev[(size_t)cand];
                    steps++;
                }
            }
            if (best_len >= 3) {
                uint8_t dbits = 0;
                size_t d = best_dist;
                while (d > 1) { d >>= 1; dbits++; }
                uint16_t dextra = (uint16_t)(best_dist - ((size_t)1u << dbits));
                uint32_t lm3 = (uint32_t)(best_len - 3);
                uint16_t lnib = (lm3 < 15) ? (uint16_t)lm3 : 15u;
                uint16_t sym = (uint16_t)(256u + ((uint16_t)dbits << 4) + lnib);
                tokens.push_back({ sym, dextra, dbits, lm3 });
                freq[sym]++;
                for (size_t k = 1; k < best_len; k++) {
                    size_t p2 = pos + k;
                    if (chunk_len - p2 >= 3) {
                        uint32_t h2 = lz77_hash3(in + p2);
                        prev[p2] = head[h2];
                        head[h2] = (int32_t)p2;
                    }
                }
                pos += best_len;
            } else {
                uint16_t sym = in[pos];
                tokens.push_back({ sym, 0, 0, 0 });
                freq[sym]++;
                pos++;
            }
        }
    }
    /* [MS-XCA] 2.1.4: emit EOF symbol 256 only on the final chunk (intermediate 64 KiB chunks end at 65536B) */
    if (is_last) {
        tokens.push_back({ 256, 0, 0, 0 });
        freq[256]++;
    }

    uint8_t lens[XHUFF_NUM_SYMS];
    uint16_t codes[XHUFF_NUM_SYMS];
    if (!build_huffman_lengths(freq, lens)) return false;
    build_canonical_codes(lens, codes);

    /* Emit 256-byte code length table */
    for (size_t i = 0; i < 256; i++)
        out.push_back((uint8_t)((lens[2 * i] & 0x0Fu) | ((lens[2 * i + 1] & 0x0Fu) << 4)));

    /* [MS-XCA] 2.1.4: reserve two 16-bit prefetch words; refill strictly when bits > 16
     * (matches decoder ExtraBitCount < 0 so interleaved extra-length bytes stay synchronized) */
    size_t pos0 = out.size();
    wr_le16(out, 0);
    size_t pos1 = out.size();
    wr_le16(out, 0);
    uint64_t bitbuf = 0;
    int bits = 0;

    auto emit_bits = [&](uint32_t val, int n) {
        if (n <= 0) return;
        bitbuf = (bitbuf << n) | (uint64_t)(val & ((1u << n) - 1u));
        bits += n;
        if (bits > 16) {
            uint16_t w = (uint16_t)(bitbuf >> (bits - 16));
            bits -= 16;
            bitbuf &= (1ull << bits) - 1ull;
            patch_le16(out, pos0, w);
            pos0 = pos1;
            pos1 = out.size();
            wr_le16(out, 0);
        }
    };

    for (const Token &t : tokens) {
        emit_bits(codes[t.sym], lens[t.sym]);
        if (t.sym > 256) {
            uint32_t lnib = (t.sym - 256) & 0x0Fu;
            if (lnib == 15) {
                uint32_t rem = t.len_m3 - 15;
                if (rem < 255) {
                    out.push_back((uint8_t)rem);
                } else if (t.len_m3 <= 65535u) {
                    out.push_back(255);
                    wr_le16(out, (uint16_t)t.len_m3);
                } else {
                    out.push_back(255);
                    wr_le16(out, 0);
                    wr_le32(out, t.len_m3);
                }
            }
            if (t.dist_bits > 0) emit_bits(t.dist_extra, t.dist_bits);
        }
    }

    /* Flush remaining bits (0..16) into pos0 (pos1 stays 0) */
    uint16_t tail = bits > 0 ? (uint16_t)(bitbuf << (16 - bits)) : 0;
    patch_le16(out, pos0, tail);
    patch_le16(out, pos1, 0);
    return true;
}

bool xhuff_compress_raw(const uint8_t *in, size_t in_size, uint32_t level, std::vector<uint8_t> &out)
{
    out.clear();
    if (in_size == 0)
        return xhuff_compress_chunk(nullptr, 0, level, true, out);
    size_t pos = 0;
    while (pos < in_size) {
        size_t chunk = std::min<size_t>(in_size - pos, XHUFF_CHUNK_SIZE);
        bool is_last = (pos + chunk == in_size);
        if (!xhuff_compress_chunk(in + pos, chunk, level, is_last, out)) return false;
        pos += chunk;
    }
    return true;
}

bool xhuff_decompress_raw(const uint8_t *in, size_t in_size, OutBuf &o, DWORD *err)
{
    o.n = 0;
    if (in_size < 260) { *err = COMP_ERR_BAD_BUFFER; return false; }

    std::vector<uint16_t> lut(1u << XHUFF_MAX_BITS);
    size_t pos = 0;

    while (pos < in_size) {
        if (in_size - pos < 260) { *err = COMP_ERR_BAD_BUFFER; return false; }
        uint8_t lens[XHUFF_NUM_SYMS];
        uint32_t kraft = 0;
        for (size_t i = 0; i < 256; i++) {
            uint8_t b = in[pos + i];
            lens[2 * i]     = b & 0x0Fu;
            lens[2 * i + 1] = (uint8_t)(b >> 4);
            if (lens[2 * i])     kraft += (1u << (XHUFF_MAX_BITS - lens[2 * i]));
            if (lens[2 * i + 1]) kraft += (1u << (XHUFF_MAX_BITS - lens[2 * i + 1]));
        }
        pos += 256;
        if (kraft != (1u << XHUFF_MAX_BITS)) { *err = COMP_ERR_BAD_BUFFER; return false; }

        uint16_t codes[XHUFF_NUM_SYMS];
        build_canonical_codes(lens, codes);
        for (size_t s = 0; s < XHUFF_NUM_SYMS; s++) {
            if (lens[s] == 0) continue;
            uint32_t span = 1u << (XHUFF_MAX_BITS - lens[s]);
            uint32_t base_idx = (uint32_t)codes[s] << (XHUFF_MAX_BITS - lens[s]);
            if (base_idx + span > lut.size()) { *err = COMP_ERR_BAD_BUFFER; return false; }
            for (uint32_t j = 0; j < span; j++)
                lut[base_idx + j] = (uint16_t)s;
        }

        uint16_t w0 = rd_le16(in + pos); pos += 2;
        uint16_t w1 = rd_le16(in + pos); pos += 2;
        uint32_t bitbuf = ((uint32_t)w0 << 16) | (uint32_t)w1;
        int extra_bits = 16; /* [MS-XCA] ExtraBitCount: refill strictly when < 0 */
        int valid_bits = 32; /* real unread bits remaining in bitbuf */

        auto consume_bits = [&](int n, uint32_t *val) -> bool {
            if (n == 0) { if (val) *val = 0; return true; }
            if (n > valid_bits) return false;
            if (val) *val = bitbuf >> (32 - n);
            bitbuf <<= n;
            extra_bits -= n;
            valid_bits -= n;
            if (extra_bits < 0) {
                if (in_size - pos >= 2) {
                    uint16_t w = rd_le16(in + pos);
                    pos += 2;
                    bitbuf |= (uint32_t)w << (-extra_bits);
                    valid_bits += 16;
                } else if (in_size - pos == 1) {
                    return false;
                }
                extra_bits += 16;
            }
            return true;
        };

        size_t chunk_start = o.n;
        bool saw_eof = false;
        while (true) {
            if (o.n - chunk_start >= XHUFF_CHUNK_SIZE) {   /* a match may run past it: the next starts there */
                /* [MS-XCA] 2.2.4: 64 KiB chunk complete; start next chunk if >= 260B follow,
                 * finish immediately if at EOF, or consume final EOF symbol 256 if <= 2B remain. */
                if (pos == in_size || in_size - pos >= 260) {
                    saw_eof = true;
                    break;
                }
            }
            uint16_t sym = lut[bitbuf >> (32 - XHUFF_MAX_BITS)];
            int clen = lens[sym];
            if (clen == 0 || clen > XHUFF_MAX_BITS) { *err = COMP_ERR_BAD_BUFFER; return false; }
            if (!consume_bits(clen, nullptr)) { *err = COMP_ERR_BAD_BUFFER; return false; }

            if (sym < 256) {
                if (o.n >= o.cap || o.n - chunk_start >= XHUFF_CHUNK_SIZE) {
                    *err = (o.n >= o.cap) ? COMP_ERR_NOT_ENOUGH_MEMORY : COMP_ERR_BAD_BUFFER;
                    return false;
                }
                if (o.p) o.p[o.n] = (uint8_t)sym;
                o.n++;
            } else if (sym == 256) {
                saw_eof = true;
                break;
            } else {
                uint32_t sym_idx = (uint32_t)(sym - 256);
                int dbits = (int)(sym_idx >> 4);
                size_t len_m3 = (size_t)(sym_idx & 0x0Fu);
                if (len_m3 == 15) {
                    if (pos >= in_size) { *err = COMP_ERR_BAD_BUFFER; return false; }
                    uint8_t b = in[pos++];
                    if (b == 255) {
                        if (in_size - pos < 2) { *err = COMP_ERR_BAD_BUFFER; return false; }
                        uint32_t ext = rd_le16(in + pos);
                        pos += 2;
                        if (ext == 0) {
                            if (in_size - pos < 4) { *err = COMP_ERR_BAD_BUFFER; return false; }
                            ext = rd_le32(in + pos);
                            pos += 4;
                        }
                        if (ext < 15) { *err = COMP_ERR_BAD_BUFFER; return false; }
                        len_m3 = (size_t)ext;
                    } else {
                        len_m3 = (size_t)b + 15;
                    }
                }
                uint32_t dextra = 0;
                if (!consume_bits(dbits, &dextra)) { *err = COMP_ERR_BAD_BUFFER; return false; }
                size_t dist = ((size_t)1u << dbits) + (size_t)dextra;
                if (len_m3 > SIZE_MAX - 3) { *err = COMP_ERR_BAD_BUFFER; return false; } /* i386: 32-bit length wrap */
                size_t len = len_m3 + 3;
                /* [MS-XCA] 2.2.4: the window is the whole output so far (earlier chunks too), a match may cross the chunk end */
                if (dist == 0 || dist > o.n || o.n - chunk_start >= XHUFF_CHUNK_SIZE) { *err = COMP_ERR_BAD_BUFFER; return false; }
                bool full = len > o.cap - o.n; /* fill up to cap, like xpress above */
                if (full) len = o.cap - o.n;
                copy_match(o, dist, len);
                if (full) { *err = COMP_ERR_NOT_ENOUGH_MEMORY; return false; }
            }
        }
        if (!saw_eof) { *err = COMP_ERR_BAD_BUFFER; return false; }
        /* Non-final chunk must be a full 64 KiB chunk */
        if (pos < in_size && o.n - chunk_start < XHUFF_CHUNK_SIZE) {
            *err = COMP_ERR_BAD_BUFFER;
            return false;
        }
    }
    return true;
}

/* ---- Raw / Buffer Mode dispatch + Handle Table ---- */

bool compress_raw_algo(DWORD algo, const uint8_t *in, size_t in_size, uint32_t level, std::vector<uint8_t> &out)
{
    switch (algo) {
    case COMP_ALG_NULL:        out.assign(in, in + in_size); return true;
    case COMP_ALG_MSZIP:       return mszip_compress_raw(in, in_size, level, out);
    case COMP_ALG_XPRESS:      return xpress_compress_raw(in, in_size, level, out);
    case COMP_ALG_XPRESS_HUFF: return xhuff_compress_raw(in, in_size, level, out);
    case COMP_ALG_LZMS: {
        tt::TryBuf tb;
        if (!tt_lzms_compress(in, in_size, level != 0, tb)) return false;
        out.clear();
        if (tb.size()) out.assign((const uint8_t *)tb.data(), (const uint8_t *)tb.data() + tb.size());
        return true;
    }
    default:                   return false;
    }
}

bool decompress_raw_algo(DWORD algo, const uint8_t *in, size_t in_size, OutBuf &o, DWORD *err)
{
    switch (algo) {
    case COMP_ALG_NULL:
        if (in_size > o.cap) { *err = COMP_ERR_NOT_ENOUGH_MEMORY; return false; }
        if (o.p && in_size) memcpy(o.p, in, in_size);
        o.n = in_size;
        return true;
    case COMP_ALG_MSZIP:       return mszip_decompress_raw(in, in_size, o, err);
    case COMP_ALG_XPRESS:      return xpress_decompress_raw(in, in_size, o, err);
    case COMP_ALG_XPRESS_HUFF: return xhuff_decompress_raw(in, in_size, o, err);
    case COMP_ALG_LZMS:        /* an LZMS block does not record its size: cap is the exact size, and it cannot only count */
        if (!o.p || !tt_lzms_decompress(in, in_size, o.p, o.cap)) { *err = COMP_ERR_BAD_BUFFER; return false; }
        o.n = o.cap;
        return true;
    default:                   *err = COMP_ERR_NOT_SUPPORTED; return false;
    }
}

/*
 * Buffer Mode container (24-byte header + framed raw blocks; COMPRESS_RAW uses the direct
 * interoperable [MS-MCI] MSZIP, [MS-XCA] XPRESS / XPRESS_HUFF and LZMS (src/lzms.cpp) wire formats):
 *   0..3:   0x0A, 0x51, 0xE5, 0xC0 (signature)
 *   4..5:   uint16_t hdr_size = 0x0018 (24)
 *   6:      uint8_t  algo (2=MSZIP, 3=XPRESS, 4=XPRESS_HUFF, 5=LZMS)
 *   7:      uint8_t  flags = 0
 *   8..15:  uint64_t total_uncomp
 *   16..19: uint32_t block_size
 *   20..23: uint32_t nblocks
 *   then nblocks x { uint32_t ulen, uint32_t clen, uint8_t payload[clen] }
 */
bool compress_buffer_mode(DWORD algo, uint32_t block_size, uint32_t level, const uint8_t *in, size_t in_size, std::vector<uint8_t> &out)
{
    out.clear();
    uint32_t eff_bs = block_size ? block_size : (algo == COMP_ALG_MSZIP ? MSZIP_BLOCK_SIZE : XPRESS_DEFAULT_BLOCK_SIZE);
    uint32_t nblocks = 0;
    if (in_size) {
        uint64_t nb = ((uint64_t)in_size - 1u) / (uint64_t)eff_bs + 1u;
        if (nb > UINT32_MAX) return false;
        nblocks = (uint32_t)nb;
    }

    out.insert(out.end(), COMP_BUFMODE_MAGIC, COMP_BUFMODE_MAGIC + 4);
    wr_le16(out, (uint16_t)COMP_BUFMODE_HDR_SIZE);
    out.push_back((uint8_t)algo);
    out.push_back(0);
    wr_le64(out, (uint64_t)in_size);
    wr_le32(out, eff_bs);
    wr_le32(out, nblocks);

    std::vector<uint8_t> blk;
    size_t pos = 0;
    for (uint32_t b = 0; b < nblocks; b++) {
        size_t chunk = std::min<size_t>(in_size - pos, eff_bs);
        if (!compress_raw_algo(algo, in + pos, chunk, level, blk)) return false;
        if (blk.size() > UINT32_MAX) return false;
        size_t hdr_need = 0;
        if (!tt::checked_add(out.size(), (size_t)8u, &hdr_need) || !tt::try_vec_grow(out, hdr_need)) return false;
        wr_le32(out, (uint32_t)chunk);
        wr_le32(out, (uint32_t)blk.size());
        if (!blk.empty()) {
            size_t base = out.size(), need = 0;
            if (!tt::checked_add(base, blk.size(), &need) || !tt::try_vec_grow(out, need)) return false;
            out.resize(need);
            memcpy(out.data() + base, blk.data(), blk.size());
        }
        pos += chunk;
    }
    return true;
}

/* Checks the header and sets *total; decodes into dst only when cap holds *total bytes (else
 * COMP_ERR_INSUFFICIENT_BUF before any decoding: Windows sizes the output from the header) */
bool decompress_buffer_mode(DWORD algo, const uint8_t *in, size_t in_size, uint8_t *dst, size_t cap, size_t *total, DWORD *err)
{
    if (in_size < COMP_BUFMODE_HDR_SIZE ||
        memcmp(in, COMP_BUFMODE_MAGIC, 4) != 0 ||
        rd_le16(in + 4) != COMP_BUFMODE_HDR_SIZE || in[6] != (uint8_t)algo || in[7] != 0) {
        *err = COMP_ERR_BAD_BUFFER;
        return false;
    }
    uint64_t total_uncomp = rd_le64(in + 8);
    uint32_t block_size   = rd_le32(in + 16);
    uint32_t nblocks      = rd_le32(in + 20);

    if (total_uncomp > (uint64_t)SIZE_MAX) {
        *err = COMP_ERR_NOT_ENOUGH_MEMORY;
        return false;
    }
    size_t rem_in = in_size - COMP_BUFMODE_HDR_SIZE;
    bool bad = total_uncomp == 0
        ? nblocks != 0 || rem_in != 0
        : block_size == 0 || nblocks == 0 || (uint64_t)nblocks > total_uncomp ||
          (uint64_t)nblocks > rem_in / 9u || (uint64_t)nblocks * (uint64_t)block_size < total_uncomp;
    if (bad) {
        *err = COMP_ERR_BAD_BUFFER;
        return false;
    }
    *total = (size_t)total_uncomp;
    if (!dst || cap < *total) {
        *err = COMP_ERR_INSUFFICIENT_BUF;
        return false;
    }
    if (*total && !tt_mem_writable(dst, *total)) {
        *err = COMP_ERR_NOACCESS;
        return false;
    }

    size_t pos = COMP_BUFMODE_HDR_SIZE, done = 0;
    for (uint32_t b = 0; b < nblocks; b++) {
        if (in_size - pos < 8) { *err = COMP_ERR_BAD_BUFFER; return false; }
        uint32_t ulen = rd_le32(in + pos);
        uint32_t clen = rd_le32(in + pos + 4);
        pos += 8;
        if (ulen == 0 || ulen > block_size || clen == 0 || (size_t)clen > in_size - pos || ulen > *total - done) {
            *err = COMP_ERR_BAD_BUFFER;
            return false;
        }
        OutBuf blk{dst + done, 0, ulen};
        DWORD sub_err = COMP_ERR_BAD_BUFFER;
        if (!decompress_raw_algo(algo, in + pos, clen, blk, &sub_err) || blk.n != ulen) {
            /* A block overrunning its declared ulen is corrupt compressed data, not host OOM */
            *err = COMP_ERR_BAD_BUFFER;
            return false;
        }
        done += ulen;
        pos += clen;
    }
    if (pos != in_size || done != *total) {
        *err = COMP_ERR_BAD_BUFFER;
        return false;
    }
    return true;
}

struct CompObj {
    bool is_compressor = false;
    DWORD algo = 0;
    bool raw = false;
    pthread_mutex_t cfg_lock = PTHREAD_MUTEX_INITIALIZER;
    uint32_t block_size = 0;
    uint32_t level = 0;
    PFN_COMPRESS_ALLOCATE_ alloc_fn = nullptr;
    PFN_COMPRESS_FREE_     free_fn  = nullptr;
    void                  *alloc_ctx = nullptr;
    void                  *scratch = nullptr; /* owned via alloc_fn/free_fn, freed strictly unlocked */

    ~CompObj() {
        pthread_mutex_destroy(&cfg_lock);
    }
};

struct CompObjDeleter {
    void operator()(CompObj *p) const noexcept
    {
        if (!p) return;
        void *s = p->scratch;
        p->scratch = nullptr;
        PFN_COMPRESS_FREE_ ffn = p->free_fn;
        void *ctx = p->alloc_ctx;
        delete p;
        if (s && tt_code_callable((const void *)ffn)) {
            tt::AppCall ac;
            ffn(ctx, s);
        }
    }
};

struct CompWorkUnwind {
    std::shared_ptr<CompObj> obj;
    void *ptr = nullptr;
};
void comp_unwind_work(void *p)
{
    auto *w = (CompWorkUnwind *)p;
    if (!w) return;
    void *ptr = w->ptr;
    w->ptr = nullptr;
    PFN_COMPRESS_FREE_ ffn = w->obj ? w->obj->free_fn : nullptr;
    void *ctx = w->obj ? w->obj->alloc_ctx : nullptr;
    if (ptr && tt_code_callable((const void *)ffn)) {
        tt::UnwindUndo drop_w(w, [](void *q) { delete static_cast<CompWorkUnwind *>(q); });
        {
            tt::AppCall ac;
            ffn(ctx, ptr);
        }
        drop_w.end();
    }
    delete w;
}
struct CompWorkDone {
    CompWorkUnwind *cw = nullptr;
    tt::UnwindUndo &u;
    ~CompWorkDone() {
        if (cw) {
            u.end();
            comp_unwind_work(cw);
        }
    }
};

pthread_mutex_t comp_table_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, std::shared_ptr<CompObj>> comp_table;
uint64_t comp_next_id = 1;

std::shared_ptr<CompObj> lookup_comp_obj(void *h, bool want_compressor)
{
    if (!h) return nullptr;
    pthread_mutex_lock(&comp_table_lock);
    auto it = comp_table.find((uintptr_t)h);
    std::shared_ptr<CompObj> obj;
    if (it != comp_table.end() && it->second->is_compressor == want_compressor)
        obj = it->second;
    pthread_mutex_unlock(&comp_table_lock);
    return obj;
}

BOOL create_comp_obj(DWORD algorithm, COMPRESS_ALLOCATION_ROUTINES_ *routines, void **out_handle, bool is_compressor)
{
    if (!out_handle) { tt_set_last_error(COMP_ERR_INVALID_PARAMETER); return FALSE; }
    if (algorithm & ~(0xFFu | COMP_RAW_FLAG)) {
        tt_set_last_error(COMP_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    bool raw = (algorithm & COMP_RAW_FLAG) != 0;
    DWORD base_algo = algorithm & 0xFFu;
    if (base_algo == COMP_ALG_INVALID || base_algo > COMP_ALG_LZMS) {
        tt_set_last_error(COMP_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(out_handle, sizeof(void *))) { tt_set_last_error(COMP_ERR_NOACCESS); return FALSE; }
    *out_handle = nullptr;

    PFN_COMPRESS_ALLOCATE_ afn = nullptr;
    PFN_COMPRESS_FREE_ ffn = nullptr;
    void *actx = nullptr;
    if (routines) {
        COMPRESS_ALLOCATION_ROUTINES_ r{};
        if (!tt_mem_readable(routines, sizeof(r)) || !tt_peek_copy(&r, routines, sizeof(r))) {
            tt_set_last_error(COMP_ERR_NOACCESS);
            return FALSE;
        }
        if (!tt_code_callable((const void *)r.Allocate) ||
            !tt_code_callable((const void *)r.Free)) {
            tt_set_last_error(COMP_ERR_INVALID_PARAMETER);
            return FALSE;
        }
        afn = r.Allocate;
        ffn = r.Free;
        actx = r.UserContext;
    }

    /* Invoke custom guest allocator strictly UNLOCKED */
    void *scratch = nullptr;
    if (afn) {
        { tt::AppCall ac; scratch = afn(actx, 4096); }
        if (!scratch) {
            tt_set_last_error(COMP_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }

    auto obj = tt::try_wrap_shared<CompObj>(new (std::nothrow) CompObj(), CompObjDeleter{});
    if (!obj) {
        if (scratch && ffn && tt_code_callable((const void *)ffn)) {
            tt::AppCall ac;
            ffn(actx, scratch);
        }
        tt_set_last_error(COMP_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    obj->is_compressor = is_compressor;
    obj->algo = base_algo;
    obj->raw = raw;
    obj->block_size = (base_algo == COMP_ALG_MSZIP) ? MSZIP_BLOCK_SIZE : XPRESS_DEFAULT_BLOCK_SIZE;
    obj->level = 0;
    obj->alloc_fn = afn;
    obj->free_fn = ffn;
    obj->alloc_ctx = actx;
    obj->scratch = scratch;

    pthread_mutex_lock(&comp_table_lock);
    if (!tt::try_hash_insert_probe(comp_table)) {
        pthread_mutex_unlock(&comp_table_lock);
        obj.reset(); /* runs guest Free callback strictly UNLOCKED */
        tt_set_last_error(COMP_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    uintptr_t hval = 0;
    for (;;) {
        uint64_t id = comp_next_id++;
        if (id == 0) id = comp_next_id++;
        uintptr_t cand = (uintptr_t)((id << 4) | (is_compressor ? 0xCu : 0xDu));
        if (cand != 0 && comp_table.find(cand) == comp_table.end()) {
            hval = cand;
            comp_table.emplace(hval, std::move(obj));
            break;
        }
    }
    pthread_mutex_unlock(&comp_table_lock);

    if (!tt_poke(out_handle, (void *)hval)) {
        std::shared_ptr<CompObj> doomed;
        pthread_mutex_lock(&comp_table_lock);
        auto it = comp_table.find(hval);
        if (it != comp_table.end()) {
            doomed = std::move(it->second);
            comp_table.erase(it);
        }
        pthread_mutex_unlock(&comp_table_lock);
        doomed.reset(); /* runs guest Free callback strictly UNLOCKED */
        tt_set_last_error(COMP_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

BOOL close_comp_obj(void *h, bool is_compressor)
{
    if (!h) { tt_set_last_error(COMP_ERR_INVALID_HANDLE); return FALSE; }
    std::shared_ptr<CompObj> doomed;
    pthread_mutex_lock(&comp_table_lock);
    auto it = comp_table.find((uintptr_t)h);
    if (it != comp_table.end() && it->second->is_compressor == is_compressor) {
        doomed = std::move(it->second);
        comp_table.erase(it);
    }
    pthread_mutex_unlock(&comp_table_lock);
    if (!doomed) { tt_set_last_error(COMP_ERR_INVALID_HANDLE); return FALSE; }
    /* doomed drops here strictly UNLOCKED -> guest Free callback runs unlocked */
    doomed.reset();
    return TRUE;
}

} // namespace

bool tt_xca_compress(unsigned format, const uint8_t *in, size_t n, bool max_effort, std::vector<uint8_t> &out)
{
    return (format == COMP_ALG_XPRESS || format == COMP_ALG_XPRESS_HUFF) && compress_raw_algo(format, in, n, max_effort, out);
}

tt_xca_result tt_xca_decompress(unsigned format, const uint8_t *in, size_t n, uint8_t *dst, size_t max_out, size_t *produced)
{
    DWORD err = 0;
    *produced = 0;
    if (format != COMP_ALG_XPRESS && format != COMP_ALG_XPRESS_HUFF) return TT_XCA_BAD;
    OutBuf o{dst, 0, max_out};
    bool ok = decompress_raw_algo(format, in, n, o, &err);
    *produced = o.n;
    if (ok) return TT_XCA_OK;
    return err == COMP_ERR_NOT_ENOUGH_MEMORY ? TT_XCA_FULL : TT_XCA_BAD;
}

static WINAPI BOOL tt_CreateCompressor(DWORD Algorithm, COMPRESS_ALLOCATION_ROUTINES_ *AllocationRoutines, void **CompressorHandle)
{
    return create_comp_obj(Algorithm, AllocationRoutines, CompressorHandle, true);
}

static WINAPI BOOL tt_SetCompressorInformation(void *CompressorHandle, int CompressInformationClass, const void *CompressInformation, SIZE_T CompressInformationSize)
{
    auto obj = lookup_comp_obj(CompressorHandle, true);
    if (!obj) { tt_set_last_error(COMP_ERR_INVALID_HANDLE); return FALSE; }
    if (!CompressInformation || CompressInformationSize != sizeof(DWORD)) {
        tt_set_last_error(COMP_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_readable(CompressInformation, sizeof(DWORD))) {
        tt_set_last_error(COMP_ERR_NOACCESS);
        return FALSE;
    }
    DWORD val = 0;
    memcpy(&val, CompressInformation, sizeof(DWORD));
    switch (CompressInformationClass) {
    case COMP_INFO_BLOCK_SIZE:
        if (obj->raw) { tt_set_last_error(COMP_ERR_NOT_SUPPORTED); return FALSE; }
        if (obj->algo == COMP_ALG_MSZIP) {
            if (val != MSZIP_BLOCK_SIZE) { tt_set_last_error(COMP_ERR_INVALID_PARAMETER); return FALSE; }
        } else {
            if (val < 4096 || val > (16u * 1024u * 1024u)) { tt_set_last_error(COMP_ERR_INVALID_PARAMETER); return FALSE; }
        }
        pthread_mutex_lock(&obj->cfg_lock);
        obj->block_size = val;
        pthread_mutex_unlock(&obj->cfg_lock);
        return TRUE;
    case COMP_INFO_LEVEL:
        if (obj->algo != COMP_ALG_XPRESS && obj->algo != COMP_ALG_XPRESS_HUFF) {
            tt_set_last_error(COMP_ERR_UNSUPPORTED_TYPE);
            return FALSE;
        }
        if (val > 1) { tt_set_last_error(COMP_ERR_INVALID_PARAMETER); return FALSE; }
        pthread_mutex_lock(&obj->cfg_lock);
        obj->level = val;
        pthread_mutex_unlock(&obj->cfg_lock);
        return TRUE;
    default:
        tt_set_last_error(COMP_ERR_UNSUPPORTED_TYPE);
        return FALSE;
    }
}

static WINAPI BOOL tt_QueryCompressorInformation(void *CompressorHandle, int CompressInformationClass, void *CompressInformation, SIZE_T CompressInformationSize)
{
    auto obj = lookup_comp_obj(CompressorHandle, true);
    if (!obj) { tt_set_last_error(COMP_ERR_INVALID_HANDLE); return FALSE; }
    if (!CompressInformation || CompressInformationSize != sizeof(DWORD)) {
        tt_set_last_error(COMP_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(CompressInformation, sizeof(DWORD))) {
        tt_set_last_error(COMP_ERR_NOACCESS);
        return FALSE;
    }
    DWORD val = 0;
    switch (CompressInformationClass) {
    case COMP_INFO_BLOCK_SIZE:
        pthread_mutex_lock(&obj->cfg_lock);
        val = obj->block_size;
        pthread_mutex_unlock(&obj->cfg_lock);
        memcpy(CompressInformation, &val, sizeof(DWORD));
        return TRUE;
    case COMP_INFO_LEVEL:
        if (obj->algo != COMP_ALG_XPRESS && obj->algo != COMP_ALG_XPRESS_HUFF) {
            tt_set_last_error(COMP_ERR_UNSUPPORTED_TYPE);
            return FALSE;
        }
        pthread_mutex_lock(&obj->cfg_lock);
        val = obj->level;
        pthread_mutex_unlock(&obj->cfg_lock);
        memcpy(CompressInformation, &val, sizeof(DWORD));
        return TRUE;
    default:
        tt_set_last_error(COMP_ERR_UNSUPPORTED_TYPE);
        return FALSE;
    }
}

static BOOL compress_body(CompObj *co, const void *UncompressedData, SIZE_T UncompressedDataSize,
                          void *CompressedBuffer, SIZE_T CompressedBufferSize, SIZE_T *CompressedDataSize)
{
    pthread_mutex_lock(&co->cfg_lock);
    uint32_t block_size = co->block_size;
    uint32_t level = co->level;
    pthread_mutex_unlock(&co->cfg_lock);

    std::vector<uint8_t> out;
    tt::TryBuf lzms_out;
    const uint8_t *out_ptr = nullptr;
    size_t out_len = 0;
    bool ok;
    if (co->raw && co->algo == COMP_ALG_LZMS) {
        ok = tt_lzms_compress((const uint8_t *)UncompressedData, (size_t)UncompressedDataSize, level != 0, lzms_out);
        out_ptr = (const uint8_t *)lzms_out.data();
        out_len = lzms_out.size();
    } else {
        ok = co->raw
            ? compress_raw_algo(co->algo, (const uint8_t *)UncompressedData, (size_t)UncompressedDataSize, level, out)
            : compress_buffer_mode(co->algo, block_size, level, (const uint8_t *)UncompressedData, (size_t)UncompressedDataSize, out);
        out_ptr = out.data();
        out_len = out.size();
    }
    if (!ok) {
        tt_set_last_error(COMP_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }

    *CompressedDataSize = (SIZE_T)out_len;
    if (!CompressedBuffer || CompressedBufferSize < (SIZE_T)out_len) {
        tt_set_last_error(COMP_ERR_INSUFFICIENT_BUF);
        return FALSE;
    }
    if (out_len) {
        if (!tt_mem_writable(CompressedBuffer, out_len)) {
            tt_set_last_error(COMP_ERR_NOACCESS);
            return FALSE;
        }
        memcpy(CompressedBuffer, out_ptr, out_len);
    }
    return TRUE;
}

static WINAPI BOOL tt_Compress(void *CompressorHandle, const void *UncompressedData, SIZE_T UncompressedDataSize,
                               void *CompressedBuffer, SIZE_T CompressedBufferSize, SIZE_T *CompressedDataSize)
{
    auto obj = lookup_comp_obj(CompressorHandle, true);
    if (!obj) { tt_set_last_error(COMP_ERR_INVALID_HANDLE); return FALSE; }
    if (!CompressedDataSize) { tt_set_last_error(COMP_ERR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(CompressedDataSize, sizeof(SIZE_T))) { tt_set_last_error(COMP_ERR_NOACCESS); return FALSE; }
    if (UncompressedDataSize == 0) { *CompressedDataSize = 0; tt_set_last_error(COMP_ERR_INVALID_PARAMETER); return FALSE; }
    if (!UncompressedData) { tt_set_last_error(COMP_ERR_INVALID_PARAMETER); return FALSE; }
    if (CompressedBufferSize > 0 && !CompressedBuffer) { tt_set_last_error(COMP_ERR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(UncompressedData, (size_t)UncompressedDataSize)) {
        tt_set_last_error(COMP_ERR_NOACCESS);
        return FALSE;
    }

    if (!obj->alloc_fn)
        return compress_body(obj.get(), UncompressedData, UncompressedDataSize, CompressedBuffer, CompressedBufferSize, CompressedDataSize);

    /* Optional guest working-buffer allocation strictly UNLOCKED, SEH-unwind safe */
    auto *cw = new (std::nothrow) CompWorkUnwind{ std::move(obj), nullptr };
    if (!cw) { tt_set_last_error(COMP_ERR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo work_undo(cw, comp_unwind_work);
    CompWorkDone work_done{cw, work_undo};
    CompObj *co = cw->obj.get();
    if (!tt_code_callable((const void *)co->alloc_fn)) {
        tt_set_last_error(COMP_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    { tt::AppCall ac; cw->ptr = co->alloc_fn(co->alloc_ctx, 1024); }
    if (!cw->ptr) { tt_set_last_error(COMP_ERR_NOT_ENOUGH_MEMORY); return FALSE; }
    return compress_body(co, UncompressedData, UncompressedDataSize, CompressedBuffer, CompressedBufferSize, CompressedDataSize);
}

static WINAPI BOOL tt_ResetCompressor(void *CompressorHandle)
{
    auto obj = lookup_comp_obj(CompressorHandle, true);
    if (!obj) { tt_set_last_error(COMP_ERR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_CloseCompressor(void *CompressorHandle)
{
    return close_comp_obj(CompressorHandle, true);
}

static WINAPI BOOL tt_CreateDecompressor(DWORD Algorithm, COMPRESS_ALLOCATION_ROUTINES_ *AllocationRoutines, void **DecompressorHandle)
{
    return create_comp_obj(Algorithm, AllocationRoutines, DecompressorHandle, false);
}

static WINAPI BOOL tt_SetDecompressorInformation(void *DecompressorHandle, int CompressInformationClass, const void *CompressInformation, SIZE_T CompressInformationSize)
{
    auto obj = lookup_comp_obj(DecompressorHandle, false);
    if (!obj) { tt_set_last_error(COMP_ERR_INVALID_HANDLE); return FALSE; }
    if (!CompressInformation || CompressInformationSize != sizeof(DWORD)) {
        tt_set_last_error(COMP_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_readable(CompressInformation, sizeof(DWORD))) {
        tt_set_last_error(COMP_ERR_NOACCESS);
        return FALSE;
    }
    DWORD val = 0;
    memcpy(&val, CompressInformation, sizeof(DWORD));
    switch (CompressInformationClass) {
    case COMP_INFO_BLOCK_SIZE:
        if (obj->raw) { tt_set_last_error(COMP_ERR_NOT_SUPPORTED); return FALSE; }
        if (obj->algo == COMP_ALG_MSZIP) {
            if (val != MSZIP_BLOCK_SIZE) { tt_set_last_error(COMP_ERR_INVALID_PARAMETER); return FALSE; }
        } else {
            if (val < 4096 || val > (16u * 1024u * 1024u)) { tt_set_last_error(COMP_ERR_INVALID_PARAMETER); return FALSE; }
        }
        pthread_mutex_lock(&obj->cfg_lock);
        obj->block_size = val;
        pthread_mutex_unlock(&obj->cfg_lock);
        return TRUE;
    case COMP_INFO_LEVEL:
        tt_set_last_error(COMP_ERR_NOT_SUPPORTED);
        return FALSE;
    default:
        tt_set_last_error(COMP_ERR_UNSUPPORTED_TYPE);
        return FALSE;
    }
}

static WINAPI BOOL tt_QueryDecompressorInformation(void *DecompressorHandle, int CompressInformationClass, void *CompressInformation, SIZE_T CompressInformationSize)
{
    auto obj = lookup_comp_obj(DecompressorHandle, false);
    if (!obj) { tt_set_last_error(COMP_ERR_INVALID_HANDLE); return FALSE; }
    if (!CompressInformation || CompressInformationSize != sizeof(DWORD)) {
        tt_set_last_error(COMP_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(CompressInformation, sizeof(DWORD))) {
        tt_set_last_error(COMP_ERR_NOACCESS);
        return FALSE;
    }
    switch (CompressInformationClass) {
    case COMP_INFO_BLOCK_SIZE: {
        pthread_mutex_lock(&obj->cfg_lock);
        DWORD val = obj->block_size;
        pthread_mutex_unlock(&obj->cfg_lock);
        memcpy(CompressInformation, &val, sizeof(DWORD));
        return TRUE;
    }
    case COMP_INFO_LEVEL:
        tt_set_last_error(COMP_ERR_NOT_SUPPORTED);
        return FALSE;
    default:
        tt_set_last_error(COMP_ERR_UNSUPPORTED_TYPE);
        return FALSE;
    }
}

static BOOL decompress_body(CompObj *co, const void *CompressedData, SIZE_T CompressedDataSize,
                            void *UncompressedBuffer, SIZE_T UncompressedBufferSize, SIZE_T *UncompressedDataSize)
{
    /* raw LZMS decodes exactly UncompressedBufferSize bytes (the caller keeps the original size), in place */
    if (co->raw && co->algo == COMP_ALG_LZMS) {
        DWORD lerr = 0;
        if (UncompressedBufferSize && !tt_mem_writable(UncompressedBuffer, (size_t)UncompressedBufferSize)) lerr = COMP_ERR_NOACCESS;
        else if (!tt_lzms_decompress((const uint8_t *)CompressedData, (size_t)CompressedDataSize, (uint8_t *)UncompressedBuffer,
                                     (size_t)UncompressedBufferSize)) lerr = COMP_ERR_BAD_BUFFER;
        else *UncompressedDataSize = UncompressedBufferSize;
        if (lerr) tt_set_last_error(lerr);
        return !lerr;
    }

    DWORD err = COMP_ERR_BAD_BUFFER;
    const uint8_t *in = (const uint8_t *)CompressedData;
    if (!co->raw) {
        size_t total = 0;
        bool ok = decompress_buffer_mode(co->algo, in, (size_t)CompressedDataSize, (uint8_t *)UncompressedBuffer,
                                         (size_t)UncompressedBufferSize, &total, &err);
        if (ok || err == COMP_ERR_INSUFFICIENT_BUF) *UncompressedDataSize = total;
        if (!ok) tt_set_last_error(err);
        return ok;
    }
    /* a raw stream does not record its size: decode into the caller's buffer; if it is too small (or a size
     * query), count the whole output without storing it to report the size needed */
    if (UncompressedBuffer) {
        /* a large scratch buffer: count first and probe only what the decode will write (each decoder writes
         * below its final o.n), so untouched pages stay unfaulted, as on Windows */
        size_t probe = (size_t)UncompressedBufferSize;
        if (probe > 1024 * 1024) {
            OutBuf c{nullptr, 0, probe};
            DWORD cerr = 0;
            if (decompress_raw_algo(co->algo, in, (size_t)CompressedDataSize, c, &cerr) ||
                cerr != COMP_ERR_NOT_ENOUGH_MEMORY) probe = c.n;
        }
        if (probe && !tt_mem_writable(UncompressedBuffer, probe)) {
            tt_set_last_error(COMP_ERR_NOACCESS);
            return FALSE;
        }
        OutBuf o{(uint8_t *)UncompressedBuffer, 0, (size_t)UncompressedBufferSize};
        if (decompress_raw_algo(co->algo, in, (size_t)CompressedDataSize, o, &err)) {
            *UncompressedDataSize = o.n;
            return TRUE;
        }
        if (err != COMP_ERR_NOT_ENOUGH_MEMORY) { tt_set_last_error(err); return FALSE; }
    }
    OutBuf count{nullptr, 0, SIZE_MAX};
    if (decompress_raw_algo(co->algo, in, (size_t)CompressedDataSize, count, &err)) {
        *UncompressedDataSize = count.n;
        err = COMP_ERR_INSUFFICIENT_BUF;
    }
    tt_set_last_error(err);
    return FALSE;
}

static WINAPI BOOL tt_Decompress(void *DecompressorHandle, const void *CompressedData, SIZE_T CompressedDataSize,
                                 void *UncompressedBuffer, SIZE_T UncompressedBufferSize, SIZE_T *UncompressedDataSize)
{
    auto obj = lookup_comp_obj(DecompressorHandle, false);
    if (!obj) { tt_set_last_error(COMP_ERR_INVALID_HANDLE); return FALSE; }
    if (!UncompressedDataSize) { tt_set_last_error(COMP_ERR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(UncompressedDataSize, sizeof(SIZE_T))) { tt_set_last_error(COMP_ERR_NOACCESS); return FALSE; }
    if (CompressedDataSize > 0 && !CompressedData) { tt_set_last_error(COMP_ERR_INVALID_PARAMETER); return FALSE; }
    if (UncompressedBufferSize > 0 && !UncompressedBuffer) { tt_set_last_error(COMP_ERR_INVALID_PARAMETER); return FALSE; }
    if (CompressedDataSize == 0) { tt_set_last_error(COMP_ERR_INSUFFICIENT_BUF); return FALSE; }
    if (!tt_mem_readable(CompressedData, (size_t)CompressedDataSize)) {
        tt_set_last_error(COMP_ERR_NOACCESS);
        return FALSE;
    }
    if (obj->raw && !UncompressedBuffer) {
        tt_set_last_error(COMP_ERR_INVALID_PARAMETER);
        return FALSE;
    }

    if (!obj->alloc_fn)
        return decompress_body(obj.get(), CompressedData, CompressedDataSize, UncompressedBuffer, UncompressedBufferSize, UncompressedDataSize);

    /* Optional guest working-buffer allocation strictly UNLOCKED, SEH-unwind safe */
    auto *cw = new (std::nothrow) CompWorkUnwind{ std::move(obj), nullptr };
    if (!cw) { tt_set_last_error(COMP_ERR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo work_undo(cw, comp_unwind_work);
    CompWorkDone work_done{cw, work_undo};
    CompObj *co = cw->obj.get();
    if (!tt_code_callable((const void *)co->alloc_fn)) {
        tt_set_last_error(COMP_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    { tt::AppCall ac; cw->ptr = co->alloc_fn(co->alloc_ctx, 1024); }
    if (!cw->ptr) { tt_set_last_error(COMP_ERR_NOT_ENOUGH_MEMORY); return FALSE; }
    return decompress_body(co, CompressedData, CompressedDataSize, UncompressedBuffer, UncompressedBufferSize, UncompressedDataSize);
}

static WINAPI BOOL tt_ResetDecompressor(void *DecompressorHandle)
{
    auto obj = lookup_comp_obj(DecompressorHandle, false);
    if (!obj) { tt_set_last_error(COMP_ERR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_CloseDecompressor(void *DecompressorHandle)
{
    return close_comp_obj(DecompressorHandle, false);
}

TT_EXPORTS("cabinet", cabinet,
    TT_X(GetDllVersion),
    { "DllGetVersion", (void *)tt_DllGetVersion_cabinet },
    TT_X(Extract),
    TT_X(DeleteExtractedFiles),
    TT_X(FCICreate), TT_X(FCIAddFile), TT_X(FCIFlushFolder), TT_X(FCIFlushCabinet), TT_X(FCIDestroy),
    TT_X(FDICreate), TT_X(FDIDestroy), TT_X(FDIIsCabinet), TT_X(FDICopy), TT_X(FDITruncateCabinet),
    TT_X(CreateCompressor),
    TT_X(SetCompressorInformation),   { "#31", (void *)tt_SetCompressorInformation },
    TT_X(QueryCompressorInformation), { "#32", (void *)tt_QueryCompressorInformation },
    TT_X(Compress),
    TT_X(ResetCompressor),            { "#34", (void *)tt_ResetCompressor },
    TT_X(CloseCompressor),
    TT_X(CreateDecompressor),
    TT_X(SetDecompressorInformation),   { "#41", (void *)tt_SetDecompressorInformation },
    TT_X(QueryDecompressorInformation), { "#42", (void *)tt_QueryDecompressorInformation },
    TT_X(Decompress),
    TT_X(ResetDecompressor),            { "#44", (void *)tt_ResetDecompressor },
    TT_X(CloseDecompressor))
