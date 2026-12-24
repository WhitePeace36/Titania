/*
 * Compound files ([MS-CFB]): the one implementation behind ole32's structured storage
 * (src/ole32_storage.cpp), the Windows Installer database (src/msi_db.cpp) and Authenticode's
 * signature of MSI files (src/crypt_msg.cpp).
 *
 *  - Backing: the bytes (a Win32 file, an ILockBytes, memory).
 *  - File: one compound file: header, FAT/DIFAT, mini FAT, directory, read and write of streams,
 *    sector allocation, the red-black sibling trees. Versions 3 (512-byte sectors) and 4 (4096).
 *    Everything read from the file is validated before use: sector numbers against the FAT and the
 *    file, chains for cycles and length, the directory tree for loops, shared or unused entries and
 *    names; no allocation is larger than the file can justify. Metadata lives in memory and goes to
 *    the backing in flush(); stream data is written in place, except in shadow mode (a transacted
 *    root's commit): then nothing the file on disk uses is overwritten, new metadata goes to new
 *    sectors and the header is written last, so a failed or interrupted commit leaves the old file.
 *  - Tree: what IStorage works on (a File, or an Overlay over a storage of another Tree).
 *  - Overlay: a transacted view of a storage: changes stay in memory (copy on write per stream)
 *    until commit() applies them to the base tree; revert() drops them.
 * Not thread-safe: the caller serialises (one lock per compound file, src/ole32_storage.cpp).
 */
#pragma once
#include "titania.h"
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <memory>

typedef LONG HRESULT;
#ifndef S_OK
#define S_OK ((HRESULT)0)
#define S_FALSE ((HRESULT)1)
#endif

namespace cfb {

typedef std::u16string ustr;

enum : uint32_t { MAXREGSECT = 0xFFFFFFFA, DIFSECT = 0xFFFFFFFC, FATSECT = 0xFFFFFFFD, ENDOFCHAIN = 0xFFFFFFFE,
                  FREESECT = 0xFFFFFFFF, NOSTREAM = 0xFFFFFFFF };
enum : uint8_t { T_EMPTY = 0, T_STORAGE = 1, T_STREAM = 2, T_ROOT = 5 };

constexpr HRESULT STG_E_INVALIDFUNCTION = (HRESULT)0x80030001, STG_E_FILENOTFOUND = (HRESULT)0x80030002,
    STG_E_PATHNOTFOUND = (HRESULT)0x80030003, STG_E_ACCESSDENIED = (HRESULT)0x80030005,
    STG_E_INVALIDHANDLE = (HRESULT)0x80030006, STG_E_INSUFFICIENTMEMORY = (HRESULT)0x80030008,
    STG_E_INVALIDPOINTER = (HRESULT)0x80030009, STG_E_NOMOREFILES = (HRESULT)0x80030012,
    STG_E_SEEKERROR = (HRESULT)0x80030019, STG_E_WRITEFAULT = (HRESULT)0x8003001D, STG_E_READFAULT = (HRESULT)0x8003001E,
    STG_E_SHAREVIOLATION = (HRESULT)0x80030020, STG_E_LOCKVIOLATION = (HRESULT)0x80030021,
    STG_E_FILEALREADYEXISTS = (HRESULT)0x80030050, STG_E_INVALIDPARAMETER = (HRESULT)0x80030057,
    STG_E_MEDIUMFULL = (HRESULT)0x80030070, STG_E_PROPSETMISMATCHED = (HRESULT)0x800300F0,
    STG_E_INVALIDHEADER = (HRESULT)0x800300FB, STG_E_INVALIDNAME = (HRESULT)0x800300FC,
    STG_E_UNIMPLEMENTEDFUNCTION = (HRESULT)0x800300FE, STG_E_INVALIDFLAG = (HRESULT)0x800300FF,
    STG_E_INUSE = (HRESULT)0x80030100, STG_E_NOTCURRENT = (HRESULT)0x80030101, STG_E_REVERTED = (HRESULT)0x80030102,
    STG_E_CANTSAVE = (HRESULT)0x80030103, STG_E_OLDFORMAT = (HRESULT)0x80030104,
    STG_E_DOCFILECORRUPT = (HRESULT)0x80030109, STG_E_DOCFILETOOLARGE = (HRESULT)0x80030111,
    STG_S_CONVERTED = (HRESULT)0x00030200;

/* the bytes of a compound file */
struct Backing {
    virtual ~Backing() {}
    virtual HRESULT read(uint64_t off, void *buf, size_t n, size_t *got) = 0;   /* short at the end */
    virtual HRESULT write(uint64_t off, const void *buf, size_t n) = 0;
    virtual HRESULT size(uint64_t *n) = 0;
    virtual HRESULT set_size(uint64_t n) = 0;
    virtual HRESULT flush() { return S_OK; }
    virtual bool supports_locking() const { return true; }
};
/* memory the caller keeps alive; read only */
struct MemBacking final : Backing {
    const uint8_t *p; size_t n;
    MemBacking(const void *d, size_t len) : p((const uint8_t *)d), n(len) {}
    HRESULT read(uint64_t off, void *buf, size_t len, size_t *got) override;
    HRESULT write(uint64_t, const void *, size_t) override { return STG_E_ACCESSDENIED; }
    HRESULT size(uint64_t *len) override { *len = n; return S_OK; }
    HRESULT set_size(uint64_t) override { return STG_E_ACCESSDENIED; }
};
/* a growable byte buffer whose allocation failure is an error (no exceptions: std::vector would abort) */
struct Buf {
    uint8_t *p = nullptr; size_t n = 0, cap = 0;
    Buf() = default;
    Buf(const Buf &) = delete;
    Buf &operator=(const Buf &) = delete;
    ~Buf() { free(p); }
    bool resize(uint64_t len);       /* new bytes are zero */
    void clear() { free(p); p = nullptr; n = cap = 0; }
    uint8_t *data() { return p; }
    size_t size() const { return n; }
};
/* a growable byte buffer */
struct VecBacking final : Backing {
    Buf v;
    HRESULT read(uint64_t off, void *buf, size_t len, size_t *got) override;
    HRESULT write(uint64_t off, const void *buf, size_t len) override;
    HRESULT size(uint64_t *len) override { *len = v.size(); return S_OK; }
    HRESULT set_size(uint64_t len) override;
};

/* an element as IStorage sees it */
struct Info {
    ustr name;
    uint8_t type = T_EMPTY;
    uint8_t clsid[16] = {};
    uint32_t state = 0;
    uint64_t ctime = 0, mtime = 0;   /* FILETIME */
    uint64_t size = 0;               /* streams */
};
struct Entry : Info {
    uint8_t color = 1;
    uint32_t left = NOSTREAM, right = NOSTREAM, child = NOSTREAM, start = ENDOFCHAIN;
};

/* the directory order: shorter names first, then by Windows' upper case (RtlUpcaseUnicodeChar) */
int name_cmp(const ustr &a, const ustr &b);
/* a name IStorage accepts: 1..31 characters, none of \ / : ! */
bool name_valid(const ustr &n);
uint64_t filetime_now();

/* changes to an element's metadata (null: unchanged) */
struct InfoSet {
    const uint8_t *clsid = nullptr;
    uint32_t state_bits = 0, state_mask = 0;
    const uint64_t *ctime = nullptr, *mtime = nullptr;
};

/* a tree of storages and streams; node ids are the tree's own, 0 is never a child */
struct Tree {
    uint32_t root = 0;
    virtual ~Tree() {}
    virtual HRESULT info(uint32_t n, Info &out) = 0;
    virtual HRESULT kids(uint32_t n, std::vector<uint32_t> &out) = 0;            /* in directory order */
    virtual HRESULT find(uint32_t parent, const ustr &name, uint32_t *out) = 0;   /* STG_E_FILENOTFOUND */
    virtual HRESULT create(uint32_t parent, const ustr &name, uint8_t type, uint32_t *out) = 0;
    virtual HRESULT destroy(uint32_t n) = 0;                                       /* with everything below */
    virtual HRESULT rename(uint32_t n, const ustr &name) = 0;
    virtual HRESULT set_info(uint32_t n, const InfoSet &s) = 0;
    virtual HRESULT read(uint32_t n, uint64_t off, void *buf, size_t len, size_t *got) = 0;
    virtual HRESULT write(uint32_t n, uint64_t off, const void *buf, size_t len) = 0;
    virtual HRESULT set_size(uint32_t n, uint64_t size) = 0;
    /* a token for the node as it is now: an object opened on it is reverted once alive() fails */
    virtual uint32_t gen(uint32_t n) = 0;
    virtual bool alive(uint32_t n, uint32_t g) = 0;
    virtual uint32_t up(uint32_t n) = 0;                                            /* the parent, NOSTREAM for the root */
};

class File : public Tree {
public:
    Backing *bk = nullptr;
    bool writable = false;
    uint32_t shift = 9, ss = 512, mini_cutoff = 4096;
    std::vector<Entry> dir;

    /* open an existing compound file: STG_E_FILEALREADYEXISTS when it is not one (no signature),
     * STG_E_INVALIDHEADER / STG_E_DOCFILECORRUPT when it is damaged */
    HRESULT open(Backing *b, bool write);
    /* a new, empty compound file of version 3 or 4 (the backing is truncated, unless keep_tail: a transacted
     * StgCreateDocfileOnILockBytes leaves the ILockBytes its old size, Win11 26100) */
    HRESULT create(Backing *b, int version, bool keep_tail = false);
    HRESULT flush();                     /* the metadata to the backing (nothing when nothing changed) */
    void interrupted() { if (in_flush) mark_all_dirty(); }   /* a call was left by an exception out of the backing */
    bool dirty() const { return modified || hdr_dirty || !tree_dirty.empty(); }
    /* shadow mode for an atomic commit: begin, change, flush() (ends it); on any error reload() */
    void begin_shadow();
    /* drop everything in memory and read the file again; entries keep generations `gens` (by index) */
    HRESULT reload(const std::vector<uint32_t> &gens);
    const std::vector<uint32_t> &gens() const { return egen; }
    /* another writer committed since this File read the file (the header's transaction signature) */
    bool changed_on_disk();

    /* Tree */
    HRESULT info(uint32_t n, Info &out) override;
    HRESULT kids(uint32_t n, std::vector<uint32_t> &out) override;
    HRESULT find(uint32_t parent, const ustr &name, uint32_t *out) override;
    HRESULT create(uint32_t parent, const ustr &name, uint8_t type, uint32_t *out) override;
    HRESULT destroy(uint32_t n) override;
    HRESULT rename(uint32_t n, const ustr &name) override;
    HRESULT set_info(uint32_t n, const InfoSet &s) override;
    HRESULT read(uint32_t n, uint64_t off, void *buf, size_t len, size_t *got) override;
    HRESULT write(uint32_t n, uint64_t off, const void *buf, size_t len) override;
    HRESULT set_size(uint32_t n, uint64_t size) override;
    uint32_t gen(uint32_t n) override { return n < egen.size() ? egen[n] : 0; }
    bool alive(uint32_t n, uint32_t g) override { return n < dir.size() && dir[n].type != T_EMPTY && egen[n] == g; }
    uint32_t up(uint32_t n) override { return n < parent.size() ? parent[n] : NOSTREAM; }

    /* read-only helpers (MSI, Authenticode) */
    /* (const: they only fill the chain cache) */
    std::vector<uint32_t> children(uint32_t idx) const { std::vector<uint32_t> v; const_cast<File *>(this)->kids(idx, v); return v; }
    bool read_stream(uint32_t idx, std::vector<uint8_t> &out) const;
    bool stream_sectors(uint32_t idx, std::vector<uint32_t> &secs) const;   /* regular (not mini) streams */
    bool read_at(const std::vector<uint32_t> &secs, uint64_t off, void *buf, size_t n) const;
    const uint8_t *root_clsid() const { return dir.empty() ? nullptr : dir[0].clsid; }

private:
    uint32_t per = 128;                   /* 32-bit entries per sector */
    uint64_t file_secs = 0;               /* sectors the backing holds */
    std::vector<uint32_t> fat, fat_secs, difat_secs, minifat, minifat_secs, dir_secs;
    std::vector<uint32_t> parent, egen, free_entries;
    std::vector<bool> fat_dirty, minifat_dirty, dir_dirty;
    bool hdr_dirty = false, modified = false, shadow = false, no_trim = false;
    std::vector<uint8_t> disk_used;       /* shadow mode: the sectors the file on disk uses */
    uint32_t free_hint = 0, mini_free_hint = 0, gen_next = 1;
    std::unordered_map<uint32_t, std::vector<uint32_t>> chains;   /* entry -> its sectors (cache) */
    std::unordered_set<uint32_t> tree_dirty;                       /* storages needing lazy RB-tree rebuild */
    uint8_t hdr_clsid[16] = {};
    uint32_t txsig = 0;

    uint64_t sec_off(uint32_t s) const { return ((uint64_t)s + 1) << shift; }
    HRESULT follow(uint32_t start, std::vector<uint32_t> &out, uint64_t max, bool exact_end);
    HRESULT get_chain(uint32_t idx, const std::vector<uint32_t> *&out);
    bool is_mini(uint32_t idx, uint64_t size) const { return idx != 0 && size < mini_cutoff; }
    HRESULT alloc_sector(uint32_t *out);
    HRESULT alloc_mini(uint32_t *out);
    void set_fat(uint32_t s, uint32_t v);
    void set_minifat(uint32_t s, uint32_t v);
    HRESULT resize(uint32_t idx, uint64_t n, uint64_t zero_from, uint64_t zero_to);
    HRESULT io(uint32_t idx, uint64_t off, void *buf, size_t len, bool wr);
    HRESULT alloc_entry(uint32_t *out);
    void collect_kids(uint32_t storage, std::vector<uint32_t> &out);
    void rebuild_from(uint32_t storage, const std::vector<uint32_t> &sorted_kids);
    void rebuild(uint32_t storage);
    void flush_trees();
    bool sectors_dirty() const;           /* metadata is waiting to be written */
    HRESULT flush_once(bool last, size_t &wrote);
    struct Part { uint32_t sec; std::vector<bool> *flags; size_t k; };   /* a metadata sector and its dirty flag (null: DIFAT, hdr_dirty) */
    void dirty_again(const Part &p);
    std::vector<Part> todo;               /* what flush_once writes, from done on not begun yet */
    size_t done = 0;
    void mark_all_dirty();                /* a flush was not finished: nothing counts as written */
    bool in_flush = false;
    unsigned flushes = 0;                 /* whole ones so far */
    void free_entry(uint32_t idx);
    void mark_dir(uint32_t idx) { if (idx / (ss / 128) < dir_dirty.size()) dir_dirty[idx / (ss / 128)] = true; modified = true; }
    HRESULT write_sector_data(uint32_t s, const void *p, size_t n);
    bool on_disk(uint32_t s) const { return shadow && s < disk_used.size() && disk_used[s]; }
    HRESULT fresh(uint32_t idx, size_t k);
    HRESULT relocate(std::vector<uint32_t> &secs, size_t k, uint32_t mark);
    HRESULT check_writable();
};

/* a transacted view of storage `base_node` of `base` */
class Overlay final : public Tree {
public:
    Overlay(Tree *b, uint32_t base_node);
    HRESULT commit();       /* apply the changes to the base tree */
    /* commit() in steps, for an atomic root commit: apply(); then finish() on success, or
     * undo(saved) after the base was reloaded */
    HRESULT apply();
    void finish();
    std::vector<uint32_t> saved() const { std::vector<uint32_t> v; for (auto &n : nodes) v.push_back(n.b); return v; }
    void undo(const std::vector<uint32_t> &b);
    /* hold everything in memory and forget the base's elements: the next commit replaces the
     * base storage's contents (after another writer changed the file) */
    HRESULT detach();
    void revert();          /* drop them; objects opened below the root are reverted */
    bool base_alive() { return base->alive(base_root, base_gen); }

    HRESULT info(uint32_t n, Info &out) override;
    HRESULT kids(uint32_t n, std::vector<uint32_t> &out) override;
    HRESULT find(uint32_t parent, const ustr &name, uint32_t *out) override;
    HRESULT create(uint32_t parent, const ustr &name, uint8_t type, uint32_t *out) override;
    HRESULT destroy(uint32_t n) override;
    HRESULT rename(uint32_t n, const ustr &name) override;
    HRESULT set_info(uint32_t n, const InfoSet &s) override;
    HRESULT read(uint32_t n, uint64_t off, void *buf, size_t len, size_t *got) override;
    HRESULT write(uint32_t n, uint64_t off, const void *buf, size_t len) override;
    HRESULT set_size(uint32_t n, uint64_t size) override;
    uint32_t gen(uint32_t n) override { return n < nodes.size() && !nodes[n].dead ? nodes[n].gen : 0; }
    bool alive(uint32_t n, uint32_t g) override { return base_alive() && n < nodes.size() && !nodes[n].dead && nodes[n].gen == g; }
    uint32_t up(uint32_t n) override { return n < nodes.size() ? nodes[n].up : NOSTREAM; }

private:
    struct Node {
        Info inf;
        uint32_t b = NOSTREAM;              /* the element in the base tree, or NOSTREAM (new) */
        uint32_t up = NOSTREAM;
        std::vector<uint32_t> kids;
        bool loaded = false, own = false, dirty = false, dead = false;
        std::shared_ptr<Buf> data;          /* own: the stream's new contents */
        uint32_t gen = 0;
    };
    struct Applied {
        std::shared_ptr<Buf> data;
        Info inf;
        bool data_applied = false;
        bool info_applied = false;
    };
    Tree *base;
    uint32_t base_root, base_gen, gen_next = 1;
    std::vector<Node> nodes;
    std::unordered_map<uint32_t, Applied> applied;
    HRESULT load(uint32_t n);
    HRESULT cow(uint32_t n);
    using Work = std::vector<std::pair<uint32_t, uint32_t>>;   /* storages still to commit: node, base node */
    HRESULT commit_dir(uint32_t on, uint32_t bn, Work &work);
    HRESULT commit_new(uint32_t on, uint32_t bparent, Work &work);
};

/* copy element `from` of tree `src` into node `to` of tree `dst` (same type): a stream's data, or a
 * storage's class, state bits and contents, merged into what `to` holds (CopyTo semantics: existing
 * elements of the same name are replaced). `skip` names top-level elements to leave out. */
HRESULT copy_element(Tree *src, uint32_t from, Tree *dst, uint32_t to, const std::vector<ustr> *skip, bool skip_storages, bool skip_streams);

/* storages nested deeper than this are not copied into a program's own IStorage (recursion bound; real files nest a few levels) */
constexpr int MAX_DEPTH = 200;
/* false when n bytes cannot be allocated (checked before vectors sized from file contents) */
bool can_alloc(uint64_t n);

} // namespace cfb
