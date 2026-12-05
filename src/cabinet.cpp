/*
 * cabinet.dll: the File Decompression Interface (FDICreate, FDIIsCabinet, FDICopy, FDIDestroy) on the
 * host cabinet reader (src/cab.cpp). All I/O goes through the caller's callbacks, as on Windows
 * (bootstrappers such as WiX Burn read cabinets embedded in their own executable that way); files
 * are announced, written and closed one at a time in folder order, in one decompression pass.
 * DIAMONDAPI is cdecl, for the exports and the callbacks.
 */
#include "cab.h"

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
    if (!f || !f->erf) return;
    f->erf->oper = oper; f->erf->type = 0; f->erf->error = TRUE;
}
/* a cabinet read through the caller's handle (offsets relative to where it was positioned) */
void cab_on_handle(tt_cab &c, FDI *f, INT_PTR hf, LONG base)
{
    c.read = [f, hf, base](uint64_t off, void *buf, size_t n) {
        if (f->seek(hf, (LONG)(base + off), 0 /* SEEK_SET */) == -1) return false;
        uint8_t *p = (uint8_t *)buf;
        while (n) {
            UINT chunk = n > 0x10000 ? 0x10000 : (UINT)n;
            UINT r = f->read(hf, p, chunk);
            /* a short read is the end of the program's data: no read at it (bug: one more, the GW2 crash class) */
            if (r == 0 || r == (UINT)-1 || r > chunk) return false;
            p += r; n -= r;
            if (r < chunk && n) return false;
        }
        return true;
    };
}
FDI *fdi_of(void *h) { FDI *f = (FDI *)h; return f && f->magic == FDI_MAGIC ? f : nullptr; }

} // namespace

static CDECL void *tt_FDICreate(alloc_t a, free_t fr, open_t op, rw_t rd, rw_t wr, close_t cl, seek_t sk, int cpu, ERF_ *erf)
{
    if (!a || !fr || !op || !rd || !wr || !cl || !sk) { if (erf) { erf->oper = FDIERROR_ALLOC_FAIL; erf->error = TRUE; } return nullptr; }
    FDI *f = (FDI *)a(sizeof(FDI));
    if (!f) { if (erf) { erf->oper = FDIERROR_ALLOC_FAIL; erf->type = 8; erf->error = TRUE; } return nullptr; }
    f->magic = FDI_MAGIC; f->alloc = a; f->free = fr; f->open = op; f->read = rd; f->write = wr; f->close = cl; f->seek = sk; f->erf = erf;
    return f;
}
static CDECL BOOL tt_FDIDestroy(void *h)
{
    FDI *f = fdi_of(h);
    if (!f) return FALSE;
    tt::kill_magic(f->magic);
    f->free(f);
    return TRUE;
}
static CDECL BOOL tt_FDIIsCabinet(void *h, INT_PTR hf, FDICABINETINFO_ *info)
{
    FDI *f = fdi_of(h);
    if (!f) return FALSE;
    if (!info) { set_erf(f, FDIERROR_NOT_A_CABINET); return FALSE; }
    LONG base = f->seek(hf, 0, 1 /* SEEK_CUR */);
    tt_cab c;
    cab_on_handle(c, f, hf, base < 0 ? 0 : base);
    bool ok = c.open();
    f->seek(hf, base < 0 ? 0 : base, 0);
    if (!ok) { set_erf(f, FDIERROR_NOT_A_CABINET); return FALSE; }
    info->cbCabinet = (LONG)c.size; info->cFolders = (USHORT)c.folders.size(); info->cFiles = (USHORT)c.files.size();
    info->setID = c.set_id; info->iCabinet = c.index;
    info->fReserve = (c.flags & 4) != 0; info->hasprev = (c.flags & 1) != 0; info->hasnext = (c.flags & 2) != 0;
    return TRUE;
}
static CDECL BOOL tt_FDICopy(void *h, char *cabinet, char *cabpath, int flags, notify_t notify, void *decrypt, void *user)
{
    FDI *f = fdi_of(h);
    if (!f) return FALSE;
    if (!cabinet || !notify) { set_erf(f, FDIERROR_CABINET_NOT_FOUND); return FALSE; }
    std::string path = std::string(cabpath ? cabpath : "") + cabinet;
    INT_PTR hf = f->open((char *)path.c_str(), 0x8000 /* _O_BINARY | _O_RDONLY */, 0);
    if (hf == -1 || hf == 0) { set_erf(f, FDIERROR_CABINET_NOT_FOUND); return FALSE; }
    tt_cab c;
    cab_on_handle(c, f, hf, 0);
    if (!c.open()) { f->close(hf); set_erf(f, FDIERROR_NOT_A_CABINET); return FALSE; }
    FDINOTIFICATION_ n = {};
    std::string next = c.next_cab, cpath = cabpath ? cabpath : "", empty;
    n.psz1 = (char *)next.c_str(); n.psz2 = (char *)empty.c_str(); n.psz3 = (char *)cpath.c_str();
    n.pv = user; n.setID = c.set_id; n.iCabinet = c.index;
    if (notify(fdintCABINET_INFO, &n) == -1) { f->close(hf); set_erf(f, FDIERROR_USER_ABORT); return FALSE; }
    std::vector<INT_PTR> handles(c.files.size(), 0);
    std::vector<bool> started(c.files.size());
    bool abort = false, target_error = false;
    auto announce = [&](size_t i) {
        started[i] = true;
        const tt_cab_file &cf = c.files[i];
        FDINOTIFICATION_ m = {};
        m.cb = (LONG)cf.size; m.psz1 = (char *)cf.name.c_str(); m.pv = user;
        m.date = cf.date; m.time = cf.time; m.attribs = cf.attribs; m.iFolder = cf.folder; m.setID = c.set_id; m.iCabinet = c.index;
        INT_PTR r = notify(fdintCOPY_FILE, &m);
        TT_TRACE("FDICopy: %s (%u bytes) -> handle %p\n", cf.name.c_str(), cf.size, (void *)r);
        if (r == -1) { abort = true; return; }
        handles[i] = r;
    };
    bool ok = c.extract([&](size_t i, const uint8_t *d, size_t len, bool last) {
        if (!started[i]) { announce(i); if (abort) return false; }
        INT_PTR fh = handles[i];
        if (fh && len && f->write(fh, (void *)d, (UINT)len) != (UINT)len) { target_error = true; return false; }
        if (last && fh) {
            const tt_cab_file &cf = c.files[i];
            FDINOTIFICATION_ m = {};
            m.cb = 0; m.psz1 = (char *)cf.name.c_str(); m.pv = user; m.hf = fh;
            m.date = cf.date; m.time = cf.time; m.attribs = cf.attribs & ~0x80; m.iFolder = cf.folder; m.setID = c.set_id; m.iCabinet = c.index;
            if (cf.attribs & 0x80) m.cb = 1;   /* _A_NAME_IS_UTF: cb is TRUE when the name is UTF-8 */
            handles[i] = 0;   /* callback owns closing m.hf */
            if (!notify(fdintCLOSE_FILE_INFO, &m)) { abort = true; return false; }
        }
        return true;
    });
    for (INT_PTR fh : handles) if (fh && fh != -1) f->close(fh);
    f->close(hf);
    if (!ok) {
        set_erf(f, abort ? FDIERROR_USER_ABORT : target_error ? FDIERROR_TARGET_FILE : c.error.find("compress") != std::string::npos ? FDIERROR_BAD_COMPR_TYPE : FDIERROR_CORRUPT_CABINET);
        if (!c.error.empty()) tt_log("cabinet: %s: %s\n", path.c_str(), c.error.c_str());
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
    if (!v || v->size < sizeof *v) return (LONG)0x80070057;
    v->major = 5; v->minor = 0; v->build = 1; v->platform = 2;
    return 0;
}

TT_EXPORTS("cabinet", cabinet,
    TT_X(FDICreate), TT_X(FDIDestroy), TT_X(FDIIsCabinet), TT_X(FDICopy), TT_X(FDITruncateCabinet),
    { "DllGetVersion", (void *)tt_DllGetVersion_cabinet })
