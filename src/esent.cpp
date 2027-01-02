/*
 * esent.dll: Extensible Storage Engine (JET Blue) implementation.
 *
 * Provides thread-safe JET instances, system parameters, sessions, nested transactions
 * (with snapshot rollback), attached/opened databases (with on-disk persistence),
 * tables, column schemas, cursors, record insertion/update/deletion, column retrieval,
 * and schema queries (JetGetTableColumnInfoW).
 */
#include "titania.h"
#include "rpc_server_flag.h"
#include "util/code_ptr.h"
#include "util/completing.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/flock_ns.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/rwlock.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <atomic>
#include <dirent.h>
#include <map>
#include <memory>
#include <new>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

extern int tt_sync_folder(const char *path);   /* process_env.cpp */

namespace {

/* Standard JET_ERR return codes (values as in the Windows SDK's esent.h) */
constexpr LONG JET_errSuccess             = 0;
constexpr LONG JET_wrnColumnNull          = 1004;
constexpr LONG JET_wrnBufferTruncated     = 1006;
constexpr LONG JET_wrnDatabaseAttached    = 1007;
constexpr LONG JET_wrnSeekNotEqual        = 1039;
constexpr LONG JET_wrnColumnMaxTruncated  = 1512;
constexpr LONG JET_errInvalidName         = -1002;
constexpr LONG JET_errInvalidParameter    = -1003;
constexpr LONG JET_errOutOfMemory         = -1011;
constexpr LONG JET_errOutOfDatabaseSpace  = -1012;
constexpr LONG JET_errDiskIO              = -1022;
constexpr LONG JET_errNotInitialized      = -1029;
constexpr LONG JET_errDiskFull            = -1808;
constexpr LONG JET_errPermissionDenied    = -1809;
constexpr LONG JET_errAlreadyInitialized  = -1030;
constexpr LONG JET_errBufferTooSmall      = -1038;
constexpr LONG JET_errInvalidBufferSize   = -1047;
constexpr LONG JET_errInvalidInstance     = -1115;
constexpr LONG JET_errNotInTransaction    = -1054;
constexpr LONG JET_errInvalidSesid        = -1104;
constexpr LONG JET_errDatabaseDuplicate   = -1201;
constexpr LONG JET_errDatabaseNotFound    = -1203;
constexpr LONG JET_errDatabaseCorrupted   = -1206;
constexpr LONG JET_errDatabaseSharingViolation = -1215;
constexpr LONG JET_errInvalidDatabaseId   = -1010;
constexpr LONG JET_errTableDuplicate      = -1303;
constexpr LONG JET_errObjectNotFound      = -1305;
constexpr LONG JET_errInvalidTableId      = -1310;
constexpr LONG JET_errNullInvalid         = -1504;
constexpr LONG JET_errColumnNotFound      = -1507;
constexpr LONG JET_errColumnDuplicate     = -1508;
constexpr LONG JET_errInvalidColumnType   = -1511;
constexpr LONG JET_errRecordDeleted       = -1017;
constexpr LONG JET_errNoCurrentRecord     = -1603;
constexpr LONG JET_errAlreadyPrepared     = -1607;
constexpr LONG JET_errUpdateNotPrepared   = -1609;
constexpr LONG JET_errFileNotFound        = -1811;
constexpr LONG JET_errFileAccessDenied    = -1032;
constexpr LONG JET_errFeatureNotAvailable = -1001;
constexpr LONG JET_errIndexNotFound       = -1404;
constexpr LONG JET_errIndexDuplicate      = -1403;
constexpr LONG JET_errRecordNotFound      = -1601;
constexpr LONG JET_errKeyNotMade          = -1608;
constexpr LONG JET_errLSNotSet                  = -3002;
constexpr LONG JET_errNoBackupDirectory         = -503;
constexpr LONG JET_errBackupInProgress          = -505;
constexpr LONG JET_errNoBackup                  = -520;
constexpr LONG JET_errInvalidGrbit              = -900;
constexpr LONG JET_errRunningInMultiInstanceMode = -1081;
constexpr LONG JET_errInvalidOperation          = -1906;
constexpr LONG JET_errOSSnapshotInvalidSequence = -2401;
constexpr LONG JET_errOSSnapshotNotAllowed      = -2403;
constexpr LONG JET_errOSSnapshotInvalidSnapId   = -2404;

struct JET_RECPOS_ {
    ULONG cbStruct;
    ULONG centriesLT;
    ULONG centriesInRange;
    ULONG centriesTotal;
};

struct JET_SETCOLUMN_ {
    ULONG columnid;
    const void *pvData;
    ULONG cbData;
    ULONG grbit;
    ULONG ibLongValue;
    ULONG itagSequence;
    LONG err;
};

struct JET_RETRIEVECOLUMN_ {
    ULONG columnid;
    void *pvData;
    ULONG cbData;
    ULONG cbActual;
    ULONG grbit;
    ULONG ibLongValue;
    ULONG itagSequence;
    ULONG columnidNextTagged;
    LONG err;
};

/* JET_Move special offsets */
constexpr LONG JET_MoveFirst_    = (LONG)0x80000000u;
constexpr LONG JET_MovePrevious_ = -1;
constexpr LONG JET_MoveNext_     = 1;
constexpr LONG JET_MoveLast_     = 0x7fffffff;

/* JET_PrepareUpdate modes */
constexpr ULONG JET_prepInsert_        = 0;
constexpr ULONG JET_prepReplace_       = 2;
constexpr ULONG JET_prepCancel_        = 3;
constexpr ULONG JET_prepReplaceNoLock_ = 4;

/* JET_RetrieveColumn / JET_SetColumn / Table / Column / Index / Seek flags */
constexpr ULONG JET_bitRetrieveCopy_      = 0x00000001u;
constexpr ULONG JET_bitSetAppendLV_       = 0x00000001u;
constexpr ULONG JET_bitSetOverwriteLV_    = 0x00000004u;
constexpr ULONG JET_bitSetZeroLength_     = 0x00000020u;
constexpr ULONG JET_bitTableReadOnly_     = 0x00000004u;
constexpr ULONG JET_bitDbReadOnly_        = 0x00000001u;
constexpr ULONG JET_bitColumnFixed_       = 0x00000001u;
constexpr ULONG JET_bitColumnTagged_      = 0x00000002u;
constexpr ULONG JET_bitColumnNotNULL_     = 0x00000004u;
constexpr ULONG JET_bitColumnUpdatable_   = 0x00000020u;
constexpr ULONG JET_bitColumnMultiValued_ = 0x00000400u;
constexpr ULONG JET_bitColumnEscrowUpdate_= 0x00000800u;
constexpr ULONG JET_bitIndexUnique_       = 0x00000001u;
constexpr ULONG JET_bitIndexPrimary_      = 0x00000002u;
constexpr ULONG JET_bitIndexIgnoreNull_   = 0x00000008u;
constexpr ULONG JET_bitSeekEQ_            = 0x00000001u;
constexpr ULONG JET_bitSeekLT_            = 0x00000002u;
constexpr ULONG JET_bitSeekLE_            = 0x00000004u;
constexpr ULONG JET_bitSeekGE_            = 0x00000008u;
constexpr ULONG JET_bitSeekGT_            = 0x00000010u;
constexpr ULONG JET_bitSetIndexRange_     = 0x00000020u;
constexpr ULONG JET_bitRangeInclusive_    = 0x00000001u;
constexpr ULONG JET_bitRangeUpperLimit_   = 0x00000002u;
constexpr ULONG JET_bitRangeRemove_       = 0x00000008u;

/* JET_GetTableColumnInfo info levels */
constexpr ULONG JET_ColInfo_        = 0;
constexpr ULONG JET_ColInfoList_    = 1;
constexpr ULONG JET_ColInfoBase_    = 4;
constexpr ULONG JET_ColInfoByColid_ = 6;

/* Column types */
constexpr ULONG JET_coltypNil_          = 0;
constexpr ULONG JET_coltypBit_          = 1;
constexpr ULONG JET_coltypUnsignedByte_ = 2;
constexpr ULONG JET_coltypShort_        = 3;
constexpr ULONG JET_coltypLong_         = 4;
constexpr ULONG JET_coltypCurrency_     = 5;
constexpr ULONG JET_coltypIEEESingle_   = 6;
constexpr ULONG JET_coltypIEEEDouble_   = 7;
constexpr ULONG JET_coltypDateTime_     = 8;
constexpr ULONG JET_coltypBinary_       = 9;
constexpr ULONG JET_coltypText_         = 10;
constexpr ULONG JET_coltypLongBinary_   = 11;
constexpr ULONG JET_coltypLongText_     = 12;
constexpr ULONG JET_coltypUnsignedLong_ = 14;
constexpr ULONG JET_coltypLongLong_     = 15;
constexpr ULONG JET_coltypGUID_         = 16;
constexpr ULONG JET_coltypUnsignedShort_= 17;

/* Windows ABI structures (matching esent.h on x86 and x64) */
struct JET_COLUMNDEF_ {
    ULONG cbStruct;
    ULONG columnid;
    ULONG coltyp;
    WORD  wCountry;
    WORD  langid;
    WORD  cp;
    WORD  wCollate;
    ULONG cbMax;
    ULONG grbit;
};

struct JET_COLUMNBASE_A_ {
    ULONG cbStruct;
    ULONG columnid;
    ULONG coltyp;
    WORD  wCountry;
    WORD  langid;
    WORD  cp;
    WORD  wFiller;
    ULONG cbMax;
    ULONG grbit;
    char  szBaseTableName[256];
    char  szBaseColumnName[256];
};
static_assert(sizeof(JET_COLUMNBASE_A_) == 540);

struct alignas(8) JET_RECSIZE_ {
    uint64_t cbData;
    uint64_t cbLongValueData;
    uint64_t cbOverhead;
    uint64_t cbLongValueOverhead;
    uint64_t cNonTaggedColumns;
    uint64_t cTaggedColumns;
    uint64_t cLongValues;
    uint64_t cMultiValues;
};
static_assert(sizeof(JET_RECSIZE_) == 64);

struct JET_COLUMNBASE_W_ {
    ULONG cbStruct;
    ULONG columnid;
    ULONG coltyp;
    WORD  wCountry;
    WORD  langid;
    WORD  cp;
    WORD  wFiller;
    ULONG cbMax;
    ULONG grbit;
    WCHAR szBaseTableName[256];
    WCHAR szBaseColumnName[256];
};

struct JET_COLUMNLIST_ {
    ULONG     cbStruct;
    ULONG_PTR tableid;
    ULONG     cRecord;
    ULONG     columnidPresentationOrder;
    ULONG     columnidcolumnname;
    ULONG     columnidcolumnid;
    ULONG     columnidcoltyp;
    ULONG     columnidCountry;
    ULONG     columnidLangid;
    ULONG     columnidCp;
    ULONG     columnidCollate;
    ULONG     columnidcbMax;
    ULONG     columnidgrbit;
    ULONG     columnidDefault;
    ULONG     columnidBaseTableName;
    ULONG     columnidBaseColumnName;
    ULONG     columnidDefinitionName;
};

struct JET_RETINFO_ {
    ULONG cbStruct;
    ULONG ibLongValue;
    ULONG itagSequence;
    ULONG columnidNextTagged;
};

struct JET_SETINFO_ {
    ULONG cbStruct;
    ULONG ibLongValue;
    ULONG itagSequence;
};

/* Copy-on-write fallible byte buffer (O(1) non-throwing copies, no std::bad_alloc SIGABRT). */
struct SharedBytes {
    std::shared_ptr<tt::TryBuf> buf;
    const BYTE *data() const { return buf ? reinterpret_cast<const BYTE *>(buf->data()) : nullptr; }
    size_t size() const { return buf ? buf->size() : 0; }
    bool empty() const { return !buf || buf->size() == 0; }
    void clear() { buf.reset(); }
    bool operator==(const std::vector<BYTE> &rhs) const
    {
        return size() == rhs.size() && (empty() || memcmp(data(), rhs.data(), size()) == 0);
    }
    bool try_assign(const void *src, size_t n)
    {
        if (!n) { buf.reset(); return true; }
        auto nb = tt::try_make_shared<tt::TryBuf>();
        if (!nb || !nb->append(src, n)) return false;
        buf = std::move(nb);
        return true;
    }
    LONG try_peek_assign(const void *guest_src, size_t n)
    {
        if (!n) { buf.reset(); return JET_errSuccess; }
        auto nb = tt::try_make_shared<tt::TryBuf>();
        if (!nb) return JET_errOutOfMemory;
        BYTE chunk[2048];
        for (size_t off = 0; off < n; ) {
            size_t take = n - off < sizeof(chunk) ? n - off : sizeof(chunk);
            if (!tt_peek_copy(chunk, (const BYTE *)guest_src + off, take)) return JET_errInvalidParameter;
            if (!nb->append(chunk, take)) return JET_errOutOfMemory;
            off += take;
        }
        buf = std::move(nb);
        return JET_errSuccess;
    }
    bool try_append(const void *src, size_t n)
    {
        if (!n) return true;
        if (buf && buf.use_count() == 1) {
            uintptr_t p = (uintptr_t)buf->data(), s = (uintptr_t)src;
            if (!p || (s < p ? (p - s >= n) : (s - p >= buf->size())))
                return buf->append(src, n);
        }
        auto nb = tt::try_make_shared<tt::TryBuf>();
        if (!nb) return false;
        if (buf && buf->size() && !nb->append(buf->data(), buf->size())) return false;
        if (!nb->append(src, n)) return false;
        buf = std::move(nb);
        return true;
    }
    bool try_overwrite(size_t off, const void *src, size_t n)
    {
        size_t old_sz = size();
        size_t end = 0;
        if (__builtin_add_overflow(off, n, &end)) return false;
        auto nb = tt::try_make_shared<tt::TryBuf>();
        if (!nb) return false;
        size_t pre = off < old_sz ? off : old_sz;
        if (pre && !nb->append(data(), pre)) return false;
        if (off > old_sz) {
            BYTE zeros[2048] = {};
            size_t pad = off - old_sz;
            while (pad > 0) {
                size_t z = pad < sizeof(zeros) ? pad : sizeof(zeros);
                if (!nb->append(zeros, z)) return false;
                pad -= z;
            }
        }
        if (n && !nb->append(src, n)) return false;
        if (end < old_sz && !nb->append(data() + end, old_sz - end)) return false;
        buf = std::move(nb);
        return true;
    }
};

struct ColumnDef {
    std::string name;
    ULONG columnid = 0;
    ULONG coltyp = 0;
    WORD  wCountry = 1;
    WORD  langid = 0x0409;
    WORD  cp = 1200;
    WORD  wCollate = 0;
    ULONG cbMax = 0;
    ULONG grbit = 0;
    bool  has_default = false;
    SharedBytes default_val;
};

struct RowData {
    ULONG id = 0;
    bool deleted = false;
    std::map<ULONG, SharedBytes> values;
    std::map<ULONG, std::vector<SharedBytes>> multi_values;
};

struct IndexCol {
    ULONG colid = 0;
    bool desc = false;
};

struct EseCacheMutex {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    EseCacheMutex() = default;
    EseCacheMutex(const EseCacheMutex &) {}
    EseCacheMutex(EseCacheMutex &&) noexcept {}
    EseCacheMutex &operator=(const EseCacheMutex &) { return *this; }
    EseCacheMutex &operator=(EseCacheMutex &&) noexcept { return *this; }
    ~EseCacheMutex() { pthread_mutex_destroy(&mu); }
};

struct IndexOrderCache {
    struct Node {
        size_t left = SIZE_MAX;
        size_t right = SIZE_MAX;
        size_t parent = SIZE_MAX;
        size_t sz = 0;      /* subtree size; 0 means row_idx is not in tree */
        uint8_t height = 0; /* AVL height: 1 for leaf, 0 when absent */
    };

    uint64_t gen = 0;
    size_t root = SIZE_MAX;
    std::vector<Node> nodes; /* indexed directly by TableData::rows index */
    mutable EseCacheMutex mu;

    size_t size() const { return root == SIZE_MAX ? 0 : nodes[root].sz; }
    bool empty() const { return root == SIZE_MAX; }
    bool contains(size_t u) const { return u < nodes.size() && nodes[u].sz != 0; }
    size_t node_sz(size_t u) const { return u == SIZE_MAX ? 0 : nodes[u].sz; }
    uint8_t node_h(size_t u) const { return u == SIZE_MAX ? 0 : nodes[u].height; }

    void pull(size_t u) {
        Node &n = nodes[u];
        n.sz = 1 + node_sz(n.left) + node_sz(n.right);
        uint8_t hl = node_h(n.left), hr = node_h(n.right);
        n.height = (uint8_t)(1 + (hl > hr ? hl : hr));
    }
    int bf(size_t u) const {
        return (int)node_h(nodes[u].left) - (int)node_h(nodes[u].right);
    }
    void set_child(size_t p, size_t old_c, size_t new_c) {
        if (p == SIZE_MAX) root = new_c;
        else if (nodes[p].left == old_c) nodes[p].left = new_c;
        else nodes[p].right = new_c;
        if (new_c != SIZE_MAX) nodes[new_c].parent = p;
    }
    size_t rot_left(size_t x) {
        size_t y = nodes[x].right;
        size_t p = nodes[x].parent;
        size_t yl = nodes[y].left;
        nodes[x].right = yl;
        if (yl != SIZE_MAX) nodes[yl].parent = x;
        nodes[y].left = x;
        nodes[x].parent = y;
        set_child(p, x, y);
        pull(x);
        pull(y);
        return y;
    }
    size_t rot_right(size_t x) {
        size_t y = nodes[x].left;
        size_t p = nodes[x].parent;
        size_t yr = nodes[y].right;
        nodes[x].left = yr;
        if (yr != SIZE_MAX) nodes[yr].parent = x;
        nodes[y].right = x;
        nodes[x].parent = y;
        set_child(p, x, y);
        pull(x);
        pull(y);
        return y;
    }
    void rebalance_up(size_t u) {
        while (u != SIZE_MAX) {
            pull(u);
            int b = bf(u);
            if (b > 1) {
                if (bf(nodes[u].left) < 0) rot_left(nodes[u].left);
                u = rot_right(u);
            } else if (b < -1) {
                if (bf(nodes[u].right) > 0) rot_right(nodes[u].right);
                u = rot_left(u);
            }
            u = nodes[u].parent;
        }
    }
    void ensure_slot(size_t u) {
        if (u >= nodes.size()) nodes.resize(u + 1);
    }
    template <class Less>
    void insert(size_t u, Less less) {
        ensure_slot(u);
        if (nodes[u].sz != 0) return;
        nodes[u] = { SIZE_MAX, SIZE_MAX, SIZE_MAX, 1, 1 };
        if (root == SIZE_MAX) { root = u; return; }
        size_t cur = root, p = SIZE_MAX;
        bool go_left = false;
        while (cur != SIZE_MAX) {
            p = cur;
            if (less(u, cur)) { cur = nodes[cur].left; go_left = true; }
            else { cur = nodes[cur].right; go_left = false; }
        }
        nodes[u].parent = p;
        if (go_left) nodes[p].left = u;
        else nodes[p].right = u;
        rebalance_up(p);
    }
    void erase(size_t u) {
        if (!contains(u)) return;
        if (nodes[u].left != SIZE_MAX && nodes[u].right != SIZE_MAX) {
            size_t s = nodes[u].right;
            while (nodes[s].left != SIZE_MAX) s = nodes[s].left;
            size_t up = nodes[u].parent, ul = nodes[u].left, ur = nodes[u].right;
            size_t sp = nodes[s].parent, sr = nodes[s].right;
            size_t rebal = (sp == u) ? s : sp;
            if (sp == u) {
                set_child(up, u, s);
                nodes[s].left = ul;
                nodes[ul].parent = s;
            } else {
                set_child(sp, s, sr);
                set_child(up, u, s);
                nodes[s].left = ul;
                nodes[ul].parent = s;
                nodes[s].right = ur;
                nodes[ur].parent = s;
            }
            nodes[u] = {};
            rebalance_up(rebal);
            return;
        }
        size_t child = (nodes[u].left != SIZE_MAX) ? nodes[u].left : nodes[u].right;
        size_t p = nodes[u].parent;
        set_child(p, u, child);
        nodes[u] = {};
        rebalance_up(p);
    }
    size_t first() const {
        if (root == SIZE_MAX) return SIZE_MAX;
        size_t u = root;
        while (nodes[u].left != SIZE_MAX) u = nodes[u].left;
        return u;
    }
    size_t last() const {
        if (root == SIZE_MAX) return SIZE_MAX;
        size_t u = root;
        while (nodes[u].right != SIZE_MAX) u = nodes[u].right;
        return u;
    }
    size_t next(size_t u) const {
        if (!contains(u)) return SIZE_MAX;
        if (nodes[u].right != SIZE_MAX) {
            u = nodes[u].right;
            while (nodes[u].left != SIZE_MAX) u = nodes[u].left;
            return u;
        }
        size_t p = nodes[u].parent;
        while (p != SIZE_MAX && nodes[p].right == u) { u = p; p = nodes[p].parent; }
        return p;
    }
    size_t prev(size_t u) const {
        if (!contains(u)) return SIZE_MAX;
        if (nodes[u].left != SIZE_MAX) {
            u = nodes[u].left;
            while (nodes[u].right != SIZE_MAX) u = nodes[u].right;
            return u;
        }
        size_t p = nodes[u].parent;
        while (p != SIZE_MAX && nodes[p].left == u) { u = p; p = nodes[p].parent; }
        return p;
    }
    size_t rank(size_t u) const {
        if (!contains(u)) return SIZE_MAX;
        size_t r = node_sz(nodes[u].left);
        while (nodes[u].parent != SIZE_MAX) {
            size_t p = nodes[u].parent;
            if (nodes[p].right == u) r += 1 + node_sz(nodes[p].left);
            u = p;
        }
        return r;
    }
    size_t at(size_t k) const {
        size_t u = root;
        while (u != SIZE_MAX) {
            size_t ls = node_sz(nodes[u].left);
            if (k < ls) u = nodes[u].left;
            else if (k == ls) return u;
            else { k -= ls + 1; u = nodes[u].right; }
        }
        return SIZE_MAX;
    }
    template <class IsLess>
    std::pair<size_t, size_t> lower_bound(IsLess is_less) const {
        size_t u = root, ans_u = SIZE_MAX, ans_r = size(), cur_r = 0;
        while (u != SIZE_MAX) {
            size_t ls = node_sz(nodes[u].left);
            if (is_less(u)) {
                cur_r += ls + 1;
                u = nodes[u].right;
            } else {
                ans_u = u;
                ans_r = cur_r + ls;
                u = nodes[u].left;
            }
        }
        return { ans_r, ans_u };
    }
    size_t build_sorted_rec(const std::vector<size_t> &sorted, size_t lo, size_t hi, size_t parent) {
        if (lo >= hi) return SIZE_MAX;
        size_t mid = lo + (hi - lo) / 2;
        size_t u = sorted[mid];
        nodes[u].parent = parent;
        nodes[u].left = build_sorted_rec(sorted, lo, mid, u);
        nodes[u].right = build_sorted_rec(sorted, mid + 1, hi, u);
        pull(u);
        return u;
    }
    void build_from_sorted(const std::vector<size_t> &sorted, size_t num_rows) {
        nodes.assign(num_rows, Node{});
        root = build_sorted_rec(sorted, 0, sorted.size(), SIZE_MAX);
    }
};

struct IndexDef {
    std::string name;
    ULONG grbit = 0;
    std::vector<IndexCol> cols;
    mutable IndexOrderCache cache;
};

/* Fallible column vector (prevents throwing std::vector::push_back SIGABRT on unbounded guest ccolumn). */
struct ColVec {
    ColumnDef *p_ = nullptr;
    size_t n_ = 0, cap_ = 0;
    ColVec() = default;
    ColVec(ColVec &&o) noexcept : p_(o.p_), n_(o.n_), cap_(o.cap_) { o.p_ = nullptr; o.n_ = o.cap_ = 0; }
    ColVec &operator=(ColVec &&o) noexcept {
        if (this != &o) { delete[] p_; p_ = o.p_; n_ = o.n_; cap_ = o.cap_; o.p_ = nullptr; o.n_ = o.cap_ = 0; }
        return *this;
    }
    ColVec(const ColVec &o) { if (o.n_ && try_reserve(o.n_)) { for (size_t i = 0; i < o.n_; i++) p_[i] = o.p_[i]; n_ = o.n_; } }
    ColVec &operator=(const ColVec &o) { if (this != &o) { ColVec t(o); *this = std::move(t); } return *this; }
    ~ColVec() { delete[] p_; }
    size_t size() const { return n_; }
    bool empty() const { return n_ == 0; }
    ColumnDef &operator[](size_t i) { return p_[i]; }
    const ColumnDef &operator[](size_t i) const { return p_[i]; }
    ColumnDef *begin() { return p_; }
    ColumnDef *end() { return p_ + n_; }
    const ColumnDef *begin() const { return p_; }
    const ColumnDef *end() const { return p_ + n_; }
    std::reverse_iterator<ColumnDef *> rbegin() { return std::reverse_iterator<ColumnDef *>(end()); }
    std::reverse_iterator<ColumnDef *> rend() { return std::reverse_iterator<ColumnDef *>(begin()); }
    bool try_reserve(size_t need)
    {
        if (need <= cap_) return true;
        size_t nc = cap_ ? cap_ : 8u;
        while (nc < need) {
            if (nc > SIZE_MAX / 2u) { nc = need; break; }
            nc *= 2u;
        }
        ColumnDef *q = new (std::nothrow) ColumnDef[nc];
        if (!q && nc > need) { nc = need; q = new (std::nothrow) ColumnDef[nc]; }
        if (!q) return false;
        for (size_t i = 0; i < n_; i++) q[i] = std::move(p_[i]);
        delete[] p_;
        p_ = q; cap_ = nc;
        return true;
    }
    bool try_push_back(ColumnDef &&c)
    {
        if (n_ == cap_ && !try_reserve(n_ + 1)) return false;
        p_[n_++] = std::move(c);
        return true;
    }
    bool try_push_back(const ColumnDef &c) { ColumnDef copy(c); return try_push_back(std::move(copy)); }
    void push_back(ColumnDef &&c) { (void)try_push_back(std::move(c)); }
    void push_back(const ColumnDef &c) { (void)try_push_back(c); }
    void pop_back() { if (n_) { p_[n_ - 1] = ColumnDef{}; n_--; } }
    void erase(ColumnDef *it)
    {
        size_t idx = (size_t)(it - p_);
        for (size_t i = idx + 1; i < n_; i++) p_[i - 1] = std::move(p_[i]);
        pop_back();
    }
};

struct TableData {
    std::string name;
    ULONG next_colid = 1;
    ULONG next_fixed_colid = 1;
    ULONG next_var_colid = 128;
    ULONG next_tagged_colid = 256;
    ULONG next_rowid = 1;
    uint64_t gen = 1;
    ColVec columns;
    std::vector<RowData> rows;
    std::vector<size_t> free_rows; /* indices in rows[] with deleted == true */
    std::unordered_map<ULONG, size_t> rowid_to_idx; /* live row.id -> rows[] index */
    std::map<std::string, IndexDef> indexes; /* lower_name -> IndexDef */
    std::string primary_index;               /* lower_name of primary index */
    mutable IndexOrderCache default_cache;
    size_t live_row_count() const { return rows.size() - free_rows.size(); }
};

template <class T>
class EseRef {
    T *p_ = nullptr;
public:
    EseRef() = default;
    EseRef(std::nullptr_t) noexcept {}
    explicit EseRef(T *p) noexcept : p_(p) {}
    EseRef(const EseRef &o) noexcept : p_(o.p_) { if (p_) p_->refs.fetch_add(1, std::memory_order_relaxed); }
    EseRef(EseRef &&o) noexcept : p_(o.p_) { o.p_ = nullptr; }
    ~EseRef() { reset(); }
    EseRef &operator=(const EseRef &o) noexcept {
        if (this != &o) {
            if (o.p_) o.p_->refs.fetch_add(1, std::memory_order_relaxed);
            reset();
            p_ = o.p_;
        }
        return *this;
    }
    EseRef &operator=(EseRef &&o) noexcept {
        if (this != &o) { reset(); p_ = o.p_; o.p_ = nullptr; }
        return *this;
    }
    EseRef &operator=(std::nullptr_t) noexcept { reset(); return *this; }
    void reset(T *p = nullptr) noexcept {
        T *old = p_;
        p_ = p;
        if (old && old->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete old;
    }
    T *get() const noexcept { return p_; }
    T *operator->() const noexcept { return p_; }
    T &operator*() const noexcept { return *p_; }
    explicit operator bool() const noexcept { return p_ != nullptr; }
};

struct DbIoState {
    std::atomic<uint32_t> refs{1};
    std::string unix_path;
    pthread_mutex_t io_lock = PTHREAD_MUTEX_INITIALIZER;     /* serializes disk I/O for this unix_path off g_ese_lock */
    pthread_mutex_t state_mu = PTHREAD_MUTEX_INITIALIZER;    /* leaf lock for gen/saving/cv/dirty, never held across disk I/O */
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    uint64_t save_gen = 0;
    uint64_t flushed_gen = 0;
    tt_completing saving;   /* serialize_db_for_save .. flush_db_saves */
    /* under io_lock: the file while an instance of this process has it attached (else -1), its flock, and that instance */
    int held = -1;
    bool shared = false;
    ULONG_PTR owner = 0;
    ~DbIoState() { pthread_cond_destroy(&cv); pthread_mutex_destroy(&state_mu); pthread_mutex_destroy(&io_lock); }
};

struct DatabaseData {
    std::atomic<uint32_t> refs{1};
    pthread_rwlock_t db_lock = PTHREAD_RWLOCK_INITIALIZER;   /* wrlock by mutators (before g_ese_lock), rdlock by off-g_ese_lock serialize_database() */
    std::string path_key;   /* lowercase normalized Windows path */
    std::string unix_path;  /* host path for persistence */
    bool dirty = false;
    bool attached = true;
    bool read_only = false; /* JET_bitDbReadOnly: others may read the file too, nobody writes */
    ULONG max_pages = 0;
    std::map<std::string, TableData> tables; /* keyed by lowercase table name */
    EseRef<DbIoState> io;
    ~DatabaseData() { pthread_rwlock_destroy(&db_lock); }
};

struct EseInstance {
    ULONG_PTR handle = 0;
    std::string name;
    bool multi_instance = false;
    bool initialized = false;
    bool service_stopped = false;
    bool backup_active = false;
    ULONG backup_grbit = 0;
    bool surrogate_backup_active = false;
    ULONG surrogate_lgen_first = 0;
    ULONG surrogate_lgen_last = 0;
    bool snapshot_active = false;
    std::string snapshot_name;
    ULONG log_gen_truncated = 0;
    std::map<ULONG, ULONG_PTR> num_params;
    std::map<ULONG, std::string> str_params;
    std::map<std::pair<ULONG, ULONG>, ULONG_PTR> res_params;
    std::set<std::string> reseed_dbs;
    std::map<std::string, EseRef<DatabaseData>> databases; /* path_key -> db */
};

struct TxUndoEntry {
    enum Kind {
        ROW_INSERT,
        ROW_REPLACE,
        ROW_DELETE,
        ROW_ESCROW,
        TABLE_CREATE,
        TABLE_SNAPSHOT,
        TABLE_RENAME,
        COL_ADD,
        COL_RENAME,
        COL_DEFAULT,
        INDEX_CREATE,
        INDEX_DELETE,
    } kind = ROW_INSERT;
    std::string db_key;
    std::string table_key;
    std::string aux_key;
    std::string old_str;
    size_t idx = 0;
    ULONG ulong_val = 0;
    bool flag = false;
    SharedBytes bytes;
    RowData old_row;
    IndexDef old_index;
    std::unique_ptr<TableData> old_table;
};

struct EseSession {
    ULONG_PTR handle = 0;
    ULONG_PTR inst_handle = 0;
    ULONG_PTR context = 0;
    std::string user;
    std::map<ULONG, std::string> open_dbs; /* dbid -> path_key */
    ULONG next_dbid = 1;
    /* Lightweight undo log + savepoint marks for O(1) JetBeginTransaction / nested rollback */
    std::vector<TxUndoEntry> tx_undo;
    std::vector<size_t> tx_marks;
};

struct EseCursor {
    pthread_mutex_t cur_mu = PTHREAD_MUTEX_INITIALIZER; /* guards cursor position/key/range under ScopedRdLock(g_ese_lock) */
    ULONG_PTR handle = 0;
    ULONG_PTR sesid = 0;
    ULONG dbid = 0;
    std::string db_key;
    std::string table_key;
    bool is_temp = false;
    bool read_only = false;
    TableData temp_table;
    int64_t row_index = -1; /* -1 = before first / after last */
    int64_t deleted_pos = -1;
    bool deleted = false;
    bool after_last = false;
    bool seek_miss = false;
    std::vector<BYTE> seek_miss_key;
    bool range_active = false;
    bool range_upper = false;
    bool range_inclusive = false;
    std::vector<BYTE> range_key;
    ULONG deleted_rowid = 0;
    bool update_prepared = false;
    ULONG update_mode = 0;
    RowData update_buf;
    std::string current_index;
    std::vector<BYTE> key_buf;
    bool key_ready = false;
    ULONG_PTR ls_val = 0;
    bool ls_set = false;
    ~EseCursor() { pthread_mutex_destroy(&cur_mu); }
};

template <class M>
static inline bool ese_map_node_probe_bytes(const M &, size_t *out, size_t extra = 0) noexcept
{
    size_t need = 0;
    if (__builtin_add_overflow(sizeof(typename M::value_type), (size_t)(sizeof(void *) * 4u + 64u), &need) ||
        __builtin_add_overflow(need, extra, &need))
        return false;
    *out = need;
    return true;
}
template <class M>
static inline bool ese_map_node_oom_ok(const M &m, size_t extra = 0) noexcept
{
    size_t need = 0;
    return ese_map_node_probe_bytes(m, &need, extra) && tt::try_alloc_probe(need);
}
static inline bool ese_try_copy_str(std::string &dst, const std::string &src) noexcept
{
    if (!tt::try_str_reserve(dst, src.size())) return false;
    dst = src;
    return true;
}
static inline bool ese_ascii_ieq(const std::string &a, const std::string &b) noexcept
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        unsigned char ca = (unsigned char)a[i], cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + ('a' - 'A'));
        if (ca != cb) return false;
    }
    return true;
}
static inline bool ese_try_copy_row(const RowData &src, RowData &dst) noexcept
{
    dst.id = src.id;
    dst.deleted = src.deleted;
    dst.values.clear();
    dst.multi_values.clear();
    for (const auto &kv : src.values) {
        if (!ese_map_node_oom_ok(dst.values)) { dst = {}; return false; }
        dst.values.emplace(kv.first, kv.second);
    }
    for (const auto &kv : src.multi_values) {
        std::vector<SharedBytes> mv;
        if (!tt::try_vec_grow(mv, kv.second.size()) || !ese_map_node_oom_ok(dst.multi_values)) { dst = {}; return false; }
        mv = kv.second;
        dst.multi_values.emplace(kv.first, std::move(mv));
    }
    return true;
}
static inline bool ese_try_copy_table(const TableData &src, TableData &dst) noexcept
{
    dst = {};
    if (!ese_try_copy_str(dst.name, src.name) || !ese_try_copy_str(dst.primary_index, src.primary_index))
        return false;
    dst.next_colid = src.next_colid;
    dst.next_fixed_colid = src.next_fixed_colid;
    dst.next_var_colid = src.next_var_colid;
    dst.next_tagged_colid = src.next_tagged_colid;
    dst.next_rowid = src.next_rowid;
    dst.gen = src.gen;
    if (!src.columns.empty() && !dst.columns.try_reserve(src.columns.size())) return false;
    for (const auto &c : src.columns) {
        ColumnDef cc;
        if (!ese_try_copy_str(cc.name, c.name)) return false;
        cc.columnid = c.columnid; cc.coltyp = c.coltyp; cc.wCountry = c.wCountry;
        cc.langid = c.langid; cc.cp = c.cp; cc.wCollate = c.wCollate;
        cc.cbMax = c.cbMax; cc.grbit = c.grbit; cc.has_default = c.has_default;
        cc.default_val = c.default_val;
        if (!dst.columns.try_push_back(std::move(cc))) return false;
    }
    if (!tt::try_vec_grow(dst.rows, src.rows.size()) || !tt::try_vec_grow(dst.free_rows, src.free_rows.size()))
        return false;
    for (const auto &r : src.rows) {
        RowData rc;
        if (!ese_try_copy_row(r, rc)) return false;
        dst.rows.push_back(std::move(rc));
    }
    dst.free_rows = src.free_rows;
    for (const auto &kv : src.rowid_to_idx) {
        if (!tt::try_hash_insert_probe(dst.rowid_to_idx)) return false;
        dst.rowid_to_idx.emplace(kv.first, kv.second);
    }
    for (const auto &kv : src.indexes) {
        std::string ik;
        IndexDef id;
        if (!ese_try_copy_str(ik, kv.first) || !ese_try_copy_str(id.name, kv.second.name) ||
            !tt::try_vec_grow(id.cols, kv.second.cols.size()))
            return false;
        id.grbit = kv.second.grbit;
        id.cols = kv.second.cols;
        if (!ese_map_node_oom_ok(dst.indexes)) return false;
        dst.indexes.emplace(std::move(ik), std::move(id));
    }
    return true;
}

pthread_rwlock_t g_ese_lock = PTHREAD_RWLOCK_INITIALIZER;
pthread_mutex_t g_db_io_map_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<std::string, EseRef<DbIoState>> g_db_io_map;

EseRef<DbIoState> db_io_for(const std::string &unix_path)
{
    if (unix_path.empty()) return nullptr;
    tt::SysvScopedLock l(g_db_io_map_lock);
    auto it = g_db_io_map.find(unix_path);
    if (it != g_db_io_map.end()) return it->second;
    EseRef<DbIoState> sp(new (std::nothrow) DbIoState());
    std::string k;
    if (!sp || !ese_try_copy_str(sp->unix_path, unix_path) || !ese_try_copy_str(k, unix_path) ||
        !ese_map_node_oom_ok(g_db_io_map))
        return nullptr;
    g_db_io_map.emplace(std::move(k), sp);
    return sp;
}
static void db_io_prune(EseRef<DbIoState> &io)
{
    if (!io) return;
    EseRef<DbIoState> map_ref;
    {
        tt::SysvScopedLock l(g_db_io_map_lock);
        auto it = g_db_io_map.find(io->unix_path);
        if (it != g_db_io_map.end() && it->second.get() == io.get() &&
            io->refs.load(std::memory_order_acquire) == 2 && io->held < 0) {
            tt::SysvScopedLock sl(io->state_mu);
            if (!io->saving.under_way) {
                map_ref = std::move(it->second);
                g_db_io_map.erase(it);
            }
        }
    }
    io.reset();
    map_ref.reset();
}
struct DbIoPruneGuard {
    EseRef<DbIoState> *io = nullptr;
    EseRef<DatabaseData> *db = nullptr;
    bool armed = true;
    DbIoPruneGuard(EseRef<DbIoState> *i, EseRef<DatabaseData> *d = nullptr) : io(i), db(d) {}
    void disarm() { armed = false; }
    ~DbIoPruneGuard()
    {
        if (!armed) return;
        if (db) db->reset();
        if (io) db_io_prune(*io);
    }
    DbIoPruneGuard(const DbIoPruneGuard &) = delete;
    DbIoPruneGuard &operator=(const DbIoPruneGuard &) = delete;
};
void wait_db_io_idle(const EseRef<DbIoState> &io)
{
    if (!io) return;
    tt::SysvScopedLock sl(io->state_mu);
    io->saving.wait(&io->cv, &io->state_mu);
}
ULONG_PTR g_next_inst = 0x45530001u;
ULONG_PTR g_next_ses  = 0x45531001u;
ULONG_PTR g_next_tbl  = 0x45532001u;
std::map<ULONG, ULONG_PTR> g_global_num_params;
std::map<ULONG, std::string> g_global_str_params;
std::map<ULONG_PTR, std::unique_ptr<EseInstance>> g_instances;
std::map<ULONG_PTR, std::unique_ptr<EseSession>> g_sessions;
std::map<ULONG_PTR, std::unique_ptr<EseCursor>> g_cursors;

std::string to_lower_ascii(const std::string &s)
{
    std::string r = s;
    for (char &c : r) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    return r;
}

std::string wstr_to_utf8(const WCHAR *w)
{
    if (!w) return {};
    tt::U8 u(w);
    return u.c_str() ? std::string(u.c_str()) : std::string();
}

bool read_jet_wstr(const WCHAR *w, std::string &out, size_t = 0)
{
    out.clear();
    std::u16string tmp;
    if (!tt_peek_guest_wstr(w, tmp)) return false;
    if (!tmp.empty()) out = wstr_to_utf8((const WCHAR *)tmp.c_str());
    return true;
}

/* One key for every spelling of a database's path: two attached copies of one file would overwrite each other */
std::string db_key_for(const std::string &wpath, std::string *unix_path = nullptr)
{
    char *up = wpath.empty() ? nullptr : tt_win_to_unix(wpath.c_str());
    std::string u = up ? up : "";
    free(up);
    if (unix_path) *unix_path = u;
    return to_lower_ascii(u.empty() ? wpath : u);
}

bool write_u32(tt::TryBuf &buf, uint32_t v)
{
    BYTE b[4]; memcpy(b, &v, 4);
    return buf.append(b, 4);
}
bool write_u16(tt::TryBuf &buf, uint16_t v)
{
    BYTE b[2]; memcpy(b, &v, 2);
    return buf.append(b, 2);
}
bool write_str(tt::TryBuf &buf, const std::string &s)
{
    if (s.size() > (size_t)UINT32_MAX) return false;
    return write_u32(buf, (uint32_t)s.size()) && buf.append(s.data(), s.size());
}
bool fread_u32(FILE *f, uint32_t &out)
{
    BYTE b[4];
    if (fread(b, 1, 4, f) != 4) return false;
    memcpy(&out, b, 4);
    return true;
}
bool fread_u16(FILE *f, uint16_t &out)
{
    BYTE b[2];
    if (fread(b, 1, 2, f) != 2) return false;
    memcpy(&out, b, 2);
    return true;
}
LONG fread_str(FILE *f, uint64_t &rem, std::string &out)
{
    uint32_t n = 0;
    if (rem < 4 || !fread_u32(f, n)) return JET_errDatabaseCorrupted;
    rem -= 4;
    if (n > rem) return JET_errDatabaseCorrupted;
    rem -= n;
    if (!n) { out.clear(); return JET_errSuccess; }
    tt::TryBuf tb;
    BYTE chunk[2048];
    for (size_t left = n; left > 0; ) {
        size_t take = left < sizeof(chunk) ? left : sizeof(chunk);
        if (fread(chunk, 1, take, f) != take) return JET_errDatabaseCorrupted;
        if (!tb.append(chunk, take)) return JET_errOutOfMemory;
        left -= take;
    }
    if (tb.size() > out.max_size()) return JET_errOutOfMemory;
    if (tb.size() > out.capacity()) {
        std::string().swap(out);
        size_t probe = 0;
        if (!tt::checked_add(tb.size(), (size_t)65u, &probe) || !tt::try_alloc_probe(probe))
            return JET_errOutOfMemory;
    }
    out.assign(tb.data(), tb.size());
    return JET_errSuccess;
}
LONG fread_shared_bytes(FILE *f, uint64_t &rem, SharedBytes &out)
{
    uint32_t n = 0;
    if (rem < 4 || !fread_u32(f, n)) return JET_errDatabaseCorrupted;
    rem -= 4;
    if (n > rem) return JET_errDatabaseCorrupted;
    rem -= n;
    if (!n) { out.clear(); return JET_errSuccess; }
    auto nb = tt::try_make_shared<tt::TryBuf>();
    if (!nb) return JET_errOutOfMemory;
    BYTE chunk[2048];
    for (size_t left = n; left > 0; ) {
        size_t take = left < sizeof(chunk) ? left : sizeof(chunk);
        if (fread(chunk, 1, take, f) != take) return JET_errDatabaseCorrupted;
        if (!nb->append(chunk, take)) return JET_errOutOfMemory;
        left -= take;
    }
    out.buf = std::move(nb);
    return JET_errSuccess;
}

static const char ESE_MAGIC[8] = { 'T','T','E','S','E','0','1','\0' };

static LONG jet_err_from_errno(int e)
{
    if (e == ENOSPC || e == EDQUOT) return JET_errDiskFull;
    if (e == EACCES || e == EPERM || e == EROFS) return JET_errFileAccessDenied;
    return JET_errDiskIO;
}

static LONG keep_err(LONG a, LONG b) { return a < 0 ? a : b; }

static bool on_smb(int fd)
{
    struct statfs s;
    return !fstatfs(fd, &s) && ((uint32_t)s.f_type == 0xFF534D42u || (uint32_t)s.f_type == 0xFE534D42u);
}
static int open_null()
{
    int fd;
    do { fd = open("/dev/null", O_RDWR | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    return fd;
}

/* A database belongs to one process at a time (its rows are kept in memory, a save writes the whole file): an flock on
 * the file itself, which goes with the process. LOCK_SH: attached for reading only. JET_errFileAccessDenied: another
 * instance has it, here or in another process. A file system without flock: fd is open, nothing is locked.
 * On an SMB share a lock keeps this process from reading the file as well, and an open file cannot be replaced: there fd
 * is /dev/null, nothing is locked. */
[[nodiscard]] static LONG db_file_lock(const std::string &path, int op, int &fd)
{
    for (int tries = 0;; tries++) {
        do fd = open(path.c_str(), (op == LOCK_SH ? O_RDONLY : O_RDWR) | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
        while (fd < 0 && errno == EINTR);
        if (fd < 0 && errno != ENOENT && op != LOCK_SH) { /* (a write-protected file can be locked too) */
            do fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
            while (fd < 0 && errno == EINTR);
        }
        if (fd < 0) return errno == ENOENT || errno == ENOTDIR ? JET_errFileNotFound : jet_err_from_errno(errno);
        if (on_smb(fd)) {
            close(fd);
            fd = open_null();
            return fd < 0 ? jet_err_from_errno(errno) : JET_errSuccess;
        }
        if (tt_flock_eintr_blocked(fd, op | LOCK_NB) && errno == EWOULDBLOCK) {
            close(fd);
            fd = -1;
            return JET_errFileAccessDenied;
        }
        struct stat a, b;
        if (!fstat(fd, &a) && !stat(path.c_str(), &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino) return JET_errSuccess;
        if (tries == 100) return JET_errSuccess;   /* a file system whose inode numbers change */
        close(fd);   /* a save put a new file there meanwhile */
    }
}
static void db_file_unlock(int &fd)
{
    if (fd < 0) return;
    int r;
    do { r = flock(fd, LOCK_UN); } while (r < 0 && errno == EINTR); /* also for a child that is between fork and exec */
    close(fd);
    fd = -1;
}
/* what an instance held after its last save */
static void db_io_release(const EseRef<DbIoState> &io)
{
    if (!io) return;
    tt::SysvScopedLock io_lk(io->io_lock);
    db_file_unlock(io->held);
}

/* Crash-safe replace: write a unique temp file next to the database, flush it, then rename() over the old
 * file, so a crash, kill or full disk leaves either the old or the new database, never a truncated one.
 * excl=true uses RENAME_NOREPLACE (without it a hard link) so !overwrite never clobbers an existing file.
 * held: the lock of an attached database, which moves to the new file; nullptr: refused while an instance has the file. */
template <class WriteFn>
[[nodiscard]] static LONG write_file_atomic_fn(const std::string &path, WriteFn &&write_fn, bool excl = false, int *held = nullptr)
{
    static std::atomic<unsigned> seq{ 0 };
    if (excl) {
        struct stat st;
        if (stat(path.c_str(), &st) == 0) return JET_errDatabaseDuplicate;
    }
    struct Lock { int fd = -1; ~Lock() { db_file_unlock(fd); } } old;
    if (!excl && !held) {
        LONG e = db_file_lock(path, LOCK_EX, old.fd);
        if (e < 0 && e != JET_errFileNotFound) return e;
    }
    std::string tmp;
    int fd = -1;
    for (int tries = 0; fd < 0 && tries < 16; tries++) {
        tmp = path + ".tt-tmp." + std::to_string(getpid()) + "." + std::to_string(seq.fetch_add(1));
        do { fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666); } while (fd < 0 && errno == EINTR);
        if (fd < 0 && errno != EEXIST) return jet_err_from_errno(errno);
    }
    if (fd < 0) return JET_errDiskIO;
    int err = write_fn(fd);
    if (!err) err = tt_fd_sync(fd, true);
    if (held && !on_smb(fd)) {
        (void)tt_flock_eintr_blocked(fd, LOCK_EX | LOCK_NB);   /* before others can see it by its name */
    } else {
        if (close(fd) != 0 && !err) err = errno;
        fd = held ? open_null() : -1;
        if (held && fd < 0 && !err) err = errno;
    }
    if (!err) {
        if (excl) {
            if (renameat2(AT_FDCWD, tmp.c_str(), AT_FDCWD, path.c_str(), RENAME_NOREPLACE) != 0) {
                err = errno;
                if (err == EINVAL || err == ENOSYS || err == EOPNOTSUPP) {   /* 9p, NFS, FUSE */
                    err = 0;
                    if (link(tmp.c_str(), path.c_str()) == 0) unlink(tmp.c_str());
                    else if (errno != EPERM && errno != ENOSYS && errno != EOPNOTSUPP) err = errno;
                    else if (rename(tmp.c_str(), path.c_str()) != 0) err = errno;   /* no links either; the name was free above */
                }
            }
        } else if (rename(tmp.c_str(), path.c_str()) != 0) {
            err = errno;
        }
    }
    if (held) {
        if (!err) std::swap(fd, *held);
        db_file_unlock(fd);
    }
    if (err) {
        unlink(tmp.c_str());
        if (excl && err == EEXIST) return JET_errDatabaseDuplicate;
        return jet_err_from_errno(err);
    }
    /* make the rename itself durable; failure here leaves a consistent file either way */
    (void)tt_sync_folder(path.c_str());
    return JET_errSuccess;
}

[[nodiscard]] static LONG write_file_atomic(const std::string &path, const tt::TryBuf &data, bool excl = false, int *held = nullptr)
{
    return write_file_atomic_fn(path, [&](int fd) -> int {
        return tt_write_all_fd(fd, data.data(), data.size()) ? 0 : errno;
    }, excl, held);
}

LONG serialize_database(const DatabaseData &db, tt::TryBuf &out)
{
    out = tt::TryBuf{};
    if (!out.append(ESE_MAGIC, 8) || !write_u32(out, (uint32_t)db.tables.size()))
        return JET_errOutOfMemory;
    for (const auto &kv : db.tables) {
        const TableData &t = kv.second;
        if (!write_str(out, t.name) ||
            !write_u32(out, t.next_colid) ||
            !write_u32(out, t.next_rowid) ||
            !write_u32(out, (uint32_t)t.columns.size()))
            return JET_errOutOfMemory;
        for (const ColumnDef &c : t.columns) {
            BYTE has_def = c.has_default ? 1 : 0;
            if (!write_str(out, c.name) ||
                !write_u32(out, c.columnid) ||
                !write_u32(out, c.coltyp) ||
                !write_u16(out, c.wCountry) ||
                !write_u16(out, c.langid) ||
                !write_u16(out, c.cp) ||
                !write_u16(out, c.wCollate) ||
                !write_u32(out, c.cbMax) ||
                !write_u32(out, c.grbit) ||
                !out.append(&has_def, 1) ||
                !write_u32(out, (uint32_t)c.default_val.size()) ||
                (c.default_val.size() && !out.append(c.default_val.data(), c.default_val.size())))
                return JET_errOutOfMemory;
        }
        if (!write_u32(out, (uint32_t)t.live_row_count())) return JET_errOutOfMemory;
        for (const RowData &r : t.rows) {
            if (r.deleted) continue;
            if (!write_u32(out, r.id) || !write_u32(out, (uint32_t)r.values.size()))
                return JET_errOutOfMemory;
            for (const auto &cv : r.values) {
                if (!write_u32(out, cv.first) ||
                    !write_u32(out, (uint32_t)cv.second.size()) ||
                    (cv.second.size() && !out.append(cv.second.data(), cv.second.size())))
                    return JET_errOutOfMemory;
            }
        }
    }
    return JET_errSuccess;
}

struct PendingDbSave {
    EseRef<DatabaseData> db;
    EseRef<DbIoState> io;
    std::string path;
    tt::TryBuf data;
    uint64_t gen = 0;
};

static inline void mark_db_dirty(DatabaseData *db)
{
    if (!db) return;
    if (db->io) {
        tt::SysvScopedLock sl(db->io->state_mu);
        db->dirty = true;
    } else {
        db->dirty = true;
    }
}

static inline bool is_db_dirty_or_saving(const DatabaseData *db, bool *out_dirty = nullptr, bool *out_saving = nullptr)
{
    if (!db || db->unix_path.empty()) {
        if (out_dirty) *out_dirty = false;
        if (out_saving) *out_saving = false;
        return false;
    }
    bool d = false, s = false;
    if (db->io) {
        tt::SysvScopedLock sl(db->io->state_mu);
        d = db->dirty;
        s = db->io->saving.under_way != 0;
    } else {
        d = db->dirty;
    }
    if (out_dirty) *out_dirty = d;
    if (out_saving) *out_saving = s;
    return d || s;
}

/* Serialize db off g_ese_lock under per-db ScopedRdLock(db->db_lock); disk I/O runs next under per-path io_lock.
 * What was queued must be flushed: until then the thread cannot be stopped (util/completing.h). */
[[nodiscard]] LONG serialize_db_for_save(const EseRef<DatabaseData> &db, std::vector<PendingDbSave> &saves,
                                         std::vector<EseRef<DbIoState>> *waits = nullptr)
{
    if (!db || db->unix_path.empty()) return JET_errSuccess;
    EseRef<DbIoState> io = db->io;
    if (!io) {
        io = db_io_for(db->unix_path);
        if (!io) return JET_errOutOfMemory;
    }
    tt::SysvScopedRdLock dbl(db->db_lock);
    PendingDbSave s;
    bool claimed = false;
    {
        tt::SysvScopedLock sl(io->state_mu);
        if (db->dirty) {
            db->dirty = false;
            s.gen = ++io->save_gen;
            io->saving.begin();
            claimed = true;
        } else if (waits && io->saving.under_way) {
            if (!tt::try_vec_grow(*waits, waits->size() + 1u)) return JET_errOutOfMemory;
            waits->push_back(io);
        }
    }
    if (!claimed) return JET_errSuccess;
    s.db = db;
    s.io = io;
    if (!ese_try_copy_str(s.path, db->unix_path)) {
        tt::SysvScopedLock sl(io->state_mu);
        db->dirty = true;
        io->saving.end(&io->cv);
        return JET_errOutOfMemory;
    }
    LONG err = serialize_database(*db, s.data);
    if (err < 0) {
        tt::SysvScopedLock sl(io->state_mu);
        db->dirty = true;
        io->saving.end(&io->cv);
        return err;
    }
    if (!tt::try_vec_grow(saves, saves.size() + 1u) ||
        (waits && !tt::try_vec_grow(*waits, waits->size() + 1u))) {
        tt::SysvScopedLock sl(io->state_mu);
        db->dirty = true;
        io->saving.end(&io->cv);
        return JET_errOutOfMemory;
    }
    saves.push_back(std::move(s));
    if (waits) waits->push_back(io);
    return JET_errSuccess;
}

/* Perform durable disk I/O off g_ese_lock under per-unix_path io_lock (io_lock is never taken inside g_ese_lock). */
[[nodiscard]] LONG flush_db_saves(const std::vector<PendingDbSave> &saves)
{
    LONG first_err = JET_errSuccess;
    for (const auto &s : saves) {
        if (!s.db || !s.io || s.path.empty()) continue;
        LONG err = JET_errSuccess;
        {
            tt::SysvScopedLock io_lk(s.io->io_lock);
            bool skip = false;
            {
                tt::SysvScopedLock sl(s.io->state_mu);
                skip = (s.gen <= s.io->flushed_gen);
            }
            if (!skip) {
                err = write_file_atomic(s.path, s.data, false, &s.io->held);
                if (err == JET_errSuccess) {
                    tt::SysvScopedLock sl(s.io->state_mu);
                    if (s.gen > s.io->flushed_gen) s.io->flushed_gen = s.gen;
                }
            }
        }
        if (err < 0) {
            {
                tt::SysvScopedLock sl(s.io->state_mu);
                s.db->dirty = true;
            }
            if (first_err == JET_errSuccess) first_err = err;
        }
        {
            tt::SysvScopedLock sl(s.io->state_mu);
            s.io->saving.end(&s.io->cv);
        }
    }
    return first_err;
}

[[nodiscard]] LONG save_and_flush_dbs(const std::vector<EseRef<DatabaseData>> &dbs, bool wait_barriers = false)
{
    std::vector<PendingDbSave> saves;
    std::vector<EseRef<DbIoState>> waits;
    LONG err = JET_errSuccess;
    for (const auto &db : dbs)
        err = keep_err(err, serialize_db_for_save(db, saves, wait_barriers ? &waits : nullptr));
    err = keep_err(err, flush_db_saves(saves));
    if (wait_barriers) {
        for (const auto &io : waits) wait_db_io_idle(io);
    }
    return err;
}

/* Used only by off-lock stack-local DatabaseData helpers (JetCompact / JetUpgradeDatabase). */
[[nodiscard]] LONG save_database_to_disk(DatabaseData &db, int *held)
{
    if (db.unix_path.empty()) return JET_errSuccess;
    tt::TryBuf out;
    LONG err = serialize_database(db, out);
    if (err < 0) return err;
    err = write_file_atomic(db.unix_path, out, false, held);
    if (err == JET_errSuccess) db.dirty = false;
    return err;
}

LONG load_database_from_disk(const std::string &unix_path, DatabaseData &db)
{
    int fd;
    do {
        fd = open(unix_path.c_str(), O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return JET_errFileNotFound;
    struct stat st = {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return JET_errFileAccessDenied;
    }
    if (st.st_size < 12) {
        close(fd);
        return JET_errDatabaseCorrupted;
    }
    FILE *f = fdopen(fd, "rb");
    if (!f) { close(fd); return JET_errFileAccessDenied; }
    struct FileCloser { FILE *fp; ~FileCloser() { if (fp) fclose(fp); } } closer{ f };

    BYTE hdr[8];
    if (fread(hdr, 1, 8, f) != 8) return JET_errFileAccessDenied;
    if (memcmp(hdr, ESE_MAGIC, 8) != 0) return JET_errDatabaseCorrupted;

    uint64_t rem = (uint64_t)st.st_size - 8;
    uint32_t ntables = 0;
    if (rem < 4 || !fread_u32(f, ntables)) return JET_errDatabaseCorrupted;
    rem -= 4;
    db.tables.clear();
    for (uint32_t ti = 0; ti < ntables; ti++) {
        TableData t;
        uint32_t ncols = 0, nrows = 0;
        LONG serr = fread_str(f, rem, t.name);
        if (serr < 0) return serr;
        if (rem < 12 || !fread_u32(f, t.next_colid) || !fread_u32(f, t.next_rowid) || !fread_u32(f, ncols))
            return JET_errDatabaseCorrupted;
        rem -= 12;
        for (uint32_t ci = 0; ci < ncols; ci++) {
            ColumnDef c;
            BYTE has_def = 0;
            LONG cerr = fread_str(f, rem, c.name);
            if (cerr < 0) return cerr;
            if (rem < 25 ||
                !fread_u32(f, c.columnid) || !fread_u32(f, c.coltyp) ||
                !fread_u16(f, c.wCountry) || !fread_u16(f, c.langid) ||
                !fread_u16(f, c.cp) || !fread_u16(f, c.wCollate) ||
                !fread_u32(f, c.cbMax) || !fread_u32(f, c.grbit) ||
                fread(&has_def, 1, 1, f) != 1)
                return JET_errDatabaseCorrupted;
            rem -= 25;
            c.has_default = has_def != 0;
            LONG derr = fread_shared_bytes(f, rem, c.default_val);
            if (derr < 0) return derr;
            if (c.columnid >= 256) t.next_tagged_colid = std::max(t.next_tagged_colid, c.columnid + 1);
            else if (c.columnid >= 128) t.next_var_colid = std::max(t.next_var_colid, c.columnid + 1);
            else if (c.columnid >= 1) t.next_fixed_colid = std::max(t.next_fixed_colid, c.columnid + 1);
            if (!t.columns.try_push_back(std::move(c))) return JET_errOutOfMemory;
        }
        if (rem < 4 || !fread_u32(f, nrows)) return JET_errDatabaseCorrupted;
        rem -= 4;
        for (uint32_t ri = 0; ri < nrows; ri++) {
            RowData r;
            uint32_t nvals = 0;
            if (rem < 8 || !fread_u32(f, r.id) || !fread_u32(f, nvals))
                return JET_errDatabaseCorrupted;
            rem -= 8;
            for (uint32_t vi = 0; vi < nvals; vi++) {
                uint32_t cid = 0;
                if (rem < 4 || !fread_u32(f, cid)) return JET_errDatabaseCorrupted;
                rem -= 4;
                SharedBytes sb;
                LONG verr = fread_shared_bytes(f, rem, sb);
                if (verr < 0) return verr;
                r.values[cid] = std::move(sb);
            }
            t.rowid_to_idx[r.id] = t.rows.size();
            t.rows.push_back(std::move(r));
        }
        std::string key = to_lower_ascii(t.name);
        db.tables[key] = std::move(t);
    }
    return JET_errSuccess;
}

EseInstance *find_instance(ULONG_PTR h)
{
    auto it = g_instances.find(h);
    return it == g_instances.end() ? nullptr : it->second.get();
}

EseSession *find_session(ULONG_PTR s, EseInstance **out_inst = nullptr)
{
    auto it = g_sessions.find(s);
    if (it == g_sessions.end()) return nullptr;
    EseInstance *inst = find_instance(it->second->inst_handle);
    if (!inst) return nullptr;
    if (out_inst) *out_inst = inst;
    return it->second.get();
}

TableData *resolve_cursor_table(EseCursor *cur, EseInstance *inst, DatabaseData **out_db = nullptr,
                                EseRef<DatabaseData> *out_db_sp = nullptr)
{
    if (cur->is_temp) {
        if (out_db) *out_db = nullptr;
        if (out_db_sp) out_db_sp->reset();
        return &cur->temp_table;
    }
    auto dit = inst->databases.find(cur->db_key);
    if (dit == inst->databases.end()) return nullptr;
    if (out_db) *out_db = dit->second.get();
    if (out_db_sp) *out_db_sp = dit->second;
    auto tit = dit->second->tables.find(cur->table_key);
    if (tit == dit->second->tables.end()) return nullptr;
    return &tit->second;
}

ColumnDef *find_col_by_name(TableData &t, const std::string &name)
{
    for (auto &c : t.columns)
        if (ese_ascii_ieq(c.name, name)) return &c;
    return nullptr;
}

ColumnDef *find_col_by_id(TableData &t, ULONG id)
{
    for (auto &c : t.columns)
        if (c.columnid == id) return &c;
    return nullptr;
}

const ColumnDef *find_col_by_id_c(const TableData &t, ULONG id)
{
    for (const auto &c : t.columns)
        if (c.columnid == id) return &c;
    return nullptr;
}

ULONG alloc_colid(TableData &t, ULONG coltyp, ULONG grbit)
{
    if ((grbit & JET_bitColumnTagged_) || coltyp == JET_coltypLongBinary_ || coltyp == JET_coltypLongText_)
        return t.next_tagged_colid++;
    if (!(grbit & JET_bitColumnFixed_) && (coltyp == JET_coltypBinary_ || coltyp == JET_coltypText_))
        return t.next_var_colid++;
    return t.next_fixed_colid++;
}

const IndexDef *active_index(const TableData &t, const EseCursor *cur)
{
    if (!cur->current_index.empty()) {
        auto it = t.indexes.find(to_lower_ascii(cur->current_index));
        return it == t.indexes.end() ? nullptr : &it->second;
    }
    if (!t.primary_index.empty()) {
        auto it = t.indexes.find(t.primary_index);
        return it == t.indexes.end() ? nullptr : &it->second;
    }
    return nullptr;
}

const SharedBytes *row_col_val(const RowData &row, const ColumnDef *col)
{
    if (!col) return nullptr;
    auto it = row.values.find(col->columnid);
    if (it != row.values.end()) return &it->second;
    if (col->has_default) return &col->default_val;
    return nullptr;
}

int compare_col_bytes(const ColumnDef *col, const BYTE *a, size_t alen, const BYTE *b, size_t blen)
{
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    if (col) {
        switch (col->coltyp) {
        case JET_coltypBit_:
        case JET_coltypUnsignedByte_:
            if (alen >= 1 && blen >= 1) return (a[0] < b[0]) ? -1 : (a[0] > b[0] ? 1 : 0);
            break;
        case JET_coltypShort_:
            if (alen >= 2 && blen >= 2) {
                int16_t va = 0, vb = 0; memcpy(&va, a, 2); memcpy(&vb, b, 2);
                return (va < vb) ? -1 : (va > vb ? 1 : 0);
            }
            break;
        case JET_coltypUnsignedShort_:
            if (alen >= 2 && blen >= 2) {
                uint16_t va = 0, vb = 0; memcpy(&va, a, 2); memcpy(&vb, b, 2);
                return (va < vb) ? -1 : (va > vb ? 1 : 0);
            }
            break;
        case JET_coltypLong_:
            if (alen >= 4 && blen >= 4) {
                int32_t va = 0, vb = 0; memcpy(&va, a, 4); memcpy(&vb, b, 4);
                return (va < vb) ? -1 : (va > vb ? 1 : 0);
            }
            break;
        case JET_coltypUnsignedLong_:
            if (alen >= 4 && blen >= 4) {
                uint32_t va = 0, vb = 0; memcpy(&va, a, 4); memcpy(&vb, b, 4);
                return (va < vb) ? -1 : (va > vb ? 1 : 0);
            }
            break;
        case JET_coltypCurrency_:
        case JET_coltypLongLong_:
            if (alen >= 8 && blen >= 8) {
                int64_t va = 0, vb = 0; memcpy(&va, a, 8); memcpy(&vb, b, 8);
                return (va < vb) ? -1 : (va > vb ? 1 : 0);
            }
            break;
        case JET_coltypIEEESingle_:
            if (alen >= 4 && blen >= 4) {
                float va = 0, vb = 0; memcpy(&va, a, 4); memcpy(&vb, b, 4);
                return (va < vb) ? -1 : (va > vb ? 1 : 0);
            }
            break;
        case JET_coltypIEEEDouble_:
        case JET_coltypDateTime_:
            if (alen >= 8 && blen >= 8) {
                double va = 0, vb = 0; memcpy(&va, a, 8); memcpy(&vb, b, 8);
                return (va < vb) ? -1 : (va > vb ? 1 : 0);
            }
            break;
        case JET_coltypText_:
        case JET_coltypLongText_:
            if (col->cp == 1200) {
                size_t na = alen / 2, nb = blen / 2, mn = std::min(na, nb);
                for (size_t i = 0; i < mn; i++) {
                    uint16_t wa = 0, wb = 0;
                    memcpy(&wa, a + i * 2, 2); memcpy(&wb, b + i * 2, 2);
                    if (wa >= 'A' && wa <= 'Z') wa += 32;
                    if (wb >= 'A' && wb <= 'Z') wb += 32;
                    if (wa != wb) return wa < wb ? -1 : 1;
                }
                return (na < nb) ? -1 : (na > nb ? 1 : 0);
            }
            break;
        default: break;
        }
    }
    size_t mn = std::min(alen, blen);
    int r = mn ? memcmp(a, b, mn) : 0;
    if (r != 0) return r < 0 ? -1 : 1;
    return (alen < blen) ? -1 : (alen > blen ? 1 : 0);
}

size_t fixed_col_width(ULONG ct)
{
    switch (ct) {
    case JET_coltypBit_: case JET_coltypUnsignedByte_: return 1;
    case JET_coltypShort_: case JET_coltypUnsignedShort_: return 2;
    case JET_coltypLong_: case JET_coltypUnsignedLong_: case JET_coltypIEEESingle_: return 4;
    case JET_coltypCurrency_: case JET_coltypIEEEDouble_: case JET_coltypDateTime_: case JET_coltypLongLong_: return 8;
    case JET_coltypGUID_: return 16;
    default: return 0;
    }
}

static std::vector<const ColumnDef *> resolve_index_cols(const TableData &t, const IndexDef *idx)
{
    std::vector<const ColumnDef *> cols;
    if (!idx) return cols;
    cols.reserve(idx->cols.size());
    for (const auto &ic : idx->cols) cols.push_back(find_col_by_id_c(t, ic.colid));
    return cols;
}

static bool row_included_in_index(const TableData &t, const IndexDef *idx,
                                  const std::vector<const ColumnDef *> &cols, size_t row_idx)
{
    if (!idx || !(idx->grbit & JET_bitIndexIgnoreNull_) || idx->cols.empty()) return true;
    const RowData &row = t.rows[row_idx];
    for (size_t k = 0; k < cols.size(); k++) {
        if (row_col_val(row, cols[k])) return true;
    }
    return false;
}

static int compare_rows_by_index(const TableData &t, const IndexDef *idx,
                                 const std::vector<const ColumnDef *> &cols, size_t ia, size_t ib)
{
    const RowData &ra = t.rows[ia], &rb = t.rows[ib];
    for (size_t k = 0; k < idx->cols.size(); k++) {
        const ColumnDef *col = cols[k];
        const auto *va = row_col_val(ra, col);
        const auto *vb = row_col_val(rb, col);
        int c = compare_col_bytes(col,
                                  va ? va->data() : nullptr, va ? va->size() : 0,
                                  vb ? vb->data() : nullptr, vb ? vb->size() : 0);
        if (idx->cols[k].desc) c = -c;
        if (c != 0) return c;
    }
    return ra.id < rb.id ? -1 : (ra.id > rb.id ? 1 : 0);
}

std::vector<size_t> build_index_order(const TableData &t, const IndexDef *idx)
{
    std::vector<const ColumnDef *> cols = resolve_index_cols(t, idx);
    std::vector<size_t> order;
    order.reserve(t.live_row_count());
    bool sorted_id = true;
    ULONG prev_id = 0;
    for (size_t i = 0; i < t.rows.size(); i++) {
        if (t.rows[i].deleted) continue;
        if (!row_included_in_index(t, idx, cols, i)) continue;
        if (!order.empty() && t.rows[i].id < prev_id) sorted_id = false;
        prev_id = t.rows[i].id;
        order.push_back(i);
    }
    if (!idx || idx->cols.empty()) {
        if (!sorted_id) {
            std::sort(order.begin(), order.end(), [&](size_t ia, size_t ib) {
                return t.rows[ia].id < t.rows[ib].id;
            });
        }
        return order;
    }
    std::sort(order.begin(), order.end(), [&](size_t ia, size_t ib) {
        return compare_rows_by_index(t, idx, cols, ia, ib) < 0;
    });
    return order;
}

static void index_on_row_insert(TableData &t, uint64_t prev_gen, size_t row_idx)
{
    if (t.default_cache.gen == prev_gen) {
        t.default_cache.insert(row_idx, [&](size_t a, size_t b) { return t.rows[a].id < t.rows[b].id; });
        t.default_cache.gen = t.gen;
    }
    for (auto &kv : t.indexes) {
        IndexDef &idx = kv.second;
        IndexOrderCache &c = idx.cache;
        if (c.gen != prev_gen) continue;
        std::vector<const ColumnDef *> cols = resolve_index_cols(t, &idx);
        if (!row_included_in_index(t, &idx, cols, row_idx)) {
            c.ensure_slot(row_idx);
            c.gen = t.gen;
            continue;
        }
        if (idx.cols.empty()) {
            c.insert(row_idx, [&](size_t a, size_t b) { return t.rows[a].id < t.rows[b].id; });
        } else {
            c.insert(row_idx, [&](size_t a, size_t b) { return compare_rows_by_index(t, &idx, cols, a, b) < 0; });
        }
        c.gen = t.gen;
    }
}

static void index_on_row_replace(TableData &t, uint64_t prev_gen, size_t row_idx)
{
    if (t.default_cache.gen == prev_gen) t.default_cache.gen = t.gen;
    for (auto &kv : t.indexes) {
        IndexDef &idx = kv.second;
        IndexOrderCache &c = idx.cache;
        if (c.gen != prev_gen) continue;
        if (idx.cols.empty()) { c.gen = t.gen; continue; }
        std::vector<const ColumnDef *> cols = resolve_index_cols(t, &idx);
        bool inc = row_included_in_index(t, &idx, cols, row_idx);
        bool was = c.contains(row_idx);
        if (!inc && !was) { c.gen = t.gen; continue; }
        if (inc && was) {
            size_t pr = c.prev(row_idx), nx = c.next(row_idx);
            bool ok_l = (pr == SIZE_MAX) || compare_rows_by_index(t, &idx, cols, pr, row_idx) < 0;
            bool ok_r = (nx == SIZE_MAX) || compare_rows_by_index(t, &idx, cols, row_idx, nx) < 0;
            if (ok_l && ok_r) { c.gen = t.gen; continue; }
        }
        if (was) c.erase(row_idx);
        if (inc) c.insert(row_idx, [&](size_t a, size_t b) { return compare_rows_by_index(t, &idx, cols, a, b) < 0; });
        c.gen = t.gen;
    }
}

static void index_on_row_delete(TableData &t, uint64_t prev_gen, size_t del_idx)
{
    if (t.default_cache.gen == prev_gen) {
        t.default_cache.erase(del_idx);
        t.default_cache.gen = t.gen;
    }
    for (auto &kv : t.indexes) {
        IndexOrderCache &c = kv.second.cache;
        if (c.gen == prev_gen) {
            c.erase(del_idx);
            c.gen = t.gen;
        }
    }
}

struct DbMutLock {
    EseRef<DatabaseData> db;
    bool locked = false;
    __attribute__((always_inline)) explicit DbMutLock(EseRef<DatabaseData> d = nullptr) { lock(std::move(d)); }
    __attribute__((always_inline)) void lock(EseRef<DatabaseData> d)
    {
        unlock();
        db = std::move(d);
        if (db) { tt::tt_rwlock_wrlock_sysv(&db->db_lock); locked = true; }
    }
    __attribute__((always_inline)) void unlock()
    {
        if (locked) { tt::tt_rwlock_unlock_sysv(&db->db_lock); locked = false; }
        db.reset();
    }
    __attribute__((always_inline)) ~DbMutLock() { unlock(); }
    DbMutLock(const DbMutLock &) = delete;
    DbMutLock &operator=(const DbMutLock &) = delete;
};

struct DbMultiMutLock {
    std::vector<EseRef<DatabaseData>> dbs;
    DbMultiMutLock() = default;
    void lock_sorted(std::vector<EseRef<DatabaseData>> list)
    {
        unlock();
        std::sort(list.begin(), list.end(), [](const EseRef<DatabaseData> &a, const EseRef<DatabaseData> &b) {
            return a.get() < b.get();
        });
        list.erase(std::unique(list.begin(), list.end(), [](const EseRef<DatabaseData> &a, const EseRef<DatabaseData> &b) {
            return a.get() == b.get();
        }), list.end());
        for (auto &d : list) {
            if (d) { tt::tt_rwlock_wrlock_sysv(&d->db_lock); dbs.push_back(std::move(d)); }
        }
    }
    bool contains(const DatabaseData *p) const
    {
        for (const auto &d : dbs) if (d.get() == p) return true;
        return false;
    }
    void unlock()
    {
        for (size_t i = dbs.size(); i-- > 0; ) tt::tt_rwlock_unlock_sysv(&dbs[i]->db_lock);
        dbs.clear();
    }
    ~DbMultiMutLock() { unlock(); }
    DbMultiMutLock(const DbMultiMutLock &) = delete;
    DbMultiMutLock &operator=(const DbMultiMutLock &) = delete;
};

EseRef<DatabaseData> peek_db_by_id(ULONG_PTR sesid, ULONG dbid)
{
    tt::SysvScopedRdLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses || !inst) return nullptr;
    auto oit = ses->open_dbs.find(dbid);
    if (oit == ses->open_dbs.end()) return nullptr;
    auto dit = inst->databases.find(oit->second);
    return dit == inst->databases.end() ? nullptr : dit->second;
}

EseRef<DatabaseData> peek_db_by_cursor(ULONG_PTR sesid, ULONG_PTR tableid)
{
    tt::SysvScopedRdLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses || !inst) return nullptr;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid || cit->second->is_temp) return nullptr;
    auto dit = inst->databases.find(cit->second->db_key);
    return dit == inst->databases.end() ? nullptr : dit->second;
}

std::vector<EseRef<DatabaseData>> peek_instance_dbs(ULONG_PTR sesid)
{
    std::vector<EseRef<DatabaseData>> out;
    tt::SysvScopedRdLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    if (!find_session(sesid, &inst) || !inst) return out;
    if (!tt::try_vec_grow(out, inst->databases.size())) return out;
    for (const auto &kv : inst->databases) out.push_back(kv.second);
    return out;
}

const IndexOrderCache &get_index_order(const TableData &t, const IndexDef *idx)
{
    IndexOrderCache &c = idx ? idx->cache : t.default_cache;
    if (__atomic_load_n(&c.gen, __ATOMIC_ACQUIRE) == t.gen) return c;
    tt::SysvScopedLock l(c.mu.mu);
    if (__atomic_load_n(&c.gen, __ATOMIC_ACQUIRE) == t.gen) return c;
    std::vector<size_t> order = build_index_order(t, idx);
    c.build_from_sorted(order, t.rows.size());
    __atomic_store_n(&c.gen, t.gen, __ATOMIC_RELEASE);
    return c;
}

int compare_row_to_key(const TableData &t, const IndexDef *idx, const RowData &row, const std::vector<BYTE> &key_buf)
{
    if (!idx || idx->cols.empty()) {
        for (const auto &kv : row.values)
            if (kv.second == key_buf) return 0;
        return -1;
    }
    size_t off = 0;
    for (const auto &ic : idx->cols) {
        if (off >= key_buf.size()) return 0;
        const ColumnDef *col = find_col_by_id_c(t, ic.colid);
        size_t w = col ? fixed_col_width(col->coltyp) : 0;
        size_t take = (w && off + w <= key_buf.size()) ? w : (key_buf.size() - off);
        const auto *rv = row_col_val(row, col);
        int c = compare_col_bytes(col,
                                  rv ? rv->data() : nullptr, rv ? rv->size() : 0,
                                  key_buf.data() + off, take);
        if (ic.desc) c = -c;
        if (c != 0) return c;
        off += take;
    }
    return 0;
}

bool row_in_cursor_range(const TableData &t, const EseCursor *cur, const RowData &row)
{
    if (!cur->range_active) return true;
    const IndexDef *idx = active_index(t, cur);
    int c = compare_row_to_key(t, idx, row, cur->range_key);
    if (cur->range_upper) return cur->range_inclusive ? (c <= 0) : (c < 0);
    return cur->range_inclusive ? (c >= 0) : (c > 0);
}

std::vector<BYTE> make_bookmark(const TableData &t, const RowData &row)
{
    if (!t.primary_index.empty()) {
        auto it = t.indexes.find(t.primary_index);
        if (it != t.indexes.end() && it->second.cols.size() == 1) {
            const ColumnDef *col = find_col_by_id_c(t, it->second.cols[0].colid);
            if (col && col->coltyp == JET_coltypLong_) {
                int32_t v = 0;
                const auto *rv = row_col_val(row, col);
                if (rv && rv->size() >= 4) memcpy(&v, rv->data(), 4);
                uint32_t u = (uint32_t)v ^ 0x80000000u;
                if (it->second.cols[0].desc) u = ~u;
                return { 0x7Fu, (BYTE)(u >> 24), (BYTE)(u >> 16), (BYTE)(u >> 8), (BYTE)u };
            }
        }
    }
    std::vector<BYTE> bm(sizeof(ULONG));
    memcpy(bm.data(), &row.id, sizeof(ULONG));
    return bm;
}

bool valid_coltyp(ULONG ct)
{
    return (ct >= JET_coltypBit_ && ct <= JET_coltypLongText_) ||
           (ct >= JET_coltypUnsignedLong_ && ct <= JET_coltypUnsignedShort_);
}

ULONG default_cbmax_for_coltyp(ULONG ct)
{
    switch (ct) {
    case JET_coltypBit_: case JET_coltypUnsignedByte_: return 1;
    case JET_coltypShort_: case JET_coltypUnsignedShort_: return 2;
    case JET_coltypLong_: case JET_coltypUnsignedLong_: case JET_coltypIEEESingle_: return 4;
    case JET_coltypCurrency_: case JET_coltypIEEEDouble_: case JET_coltypDateTime_: case JET_coltypLongLong_: return 8;
    case JET_coltypGUID_: return 16;
    case JET_coltypBinary_: case JET_coltypText_: return 255;
    default: return 0x7fffffff;
    }
}

void write_wstr_fixed(WCHAR *dst, size_t cap, const std::string &src)
{
    memset(dst, 0, cap * sizeof(WCHAR));
    if (!cap) return;
    WCHAR *w = tt_a2w(src.c_str(), -1, 65001);
    if (!w) return;
    size_t n = tt_wcslen(w);
    if (n >= cap) n = cap - 1;
    memcpy(dst, w, n * sizeof(WCHAR));
    dst[n] = 0;
    free(w);
}

} /* anonymous namespace */

static bool ese_copy_global_params_locked(EseInstance &inst)
{
    for (const auto &kv : g_global_num_params) {
        if (!tt::try_alloc_probe(sizeof(decltype(inst.num_params)::value_type) + sizeof(void *) * 4u + 64u))
            return false;
        inst.num_params.emplace(kv.first, kv.second);
    }
    for (const auto &kv : g_global_str_params) {
        std::string vcopy;
        if (!tt::try_str_reserve(vcopy, kv.second.size()) ||
            !tt::try_alloc_probe(sizeof(decltype(inst.str_params)::value_type) + sizeof(void *) * 4u + 64u))
            return false;
        vcopy = kv.second;
        inst.str_params.emplace(kv.first, std::move(vcopy));
    }
    return true;
}

static WINAPI LONG tt_JetCreateInstanceW(ULONG_PTR *pinstance, const WCHAR *szInstanceName)
{
    if (!pinstance || !tt_mem_writable(pinstance, sizeof(*pinstance)))
        return JET_errInvalidParameter;
    std::string inst_name = "default";
    if (szInstanceName && !read_jet_wstr(szInstanceName, inst_name))
        return JET_errInvalidParameter;
    ULONG_PTR h = 0;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (!tt::try_alloc_probe(sizeof(decltype(g_instances)::value_type) + sizeof(void *) * 4u + 64u))
            return JET_errOutOfMemory;
        std::unique_ptr<EseInstance> inst(new (std::nothrow) EseInstance());
        if (!inst) return JET_errOutOfMemory;
        if (!ese_copy_global_params_locked(*inst)) return JET_errOutOfMemory;
        inst->handle = g_next_inst++;
        inst->name = std::move(inst_name);
        inst->multi_instance = true;
        h = inst->handle;
        g_instances[h] = std::move(inst);
    }
    if (!tt_poke(pinstance, h)) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        g_instances.erase(h);
        return JET_errInvalidParameter;
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetCreateInstanceA(ULONG_PTR *pinstance, const char *szInstanceName)
{
    if (!szInstanceName) return tt_JetCreateInstanceW(pinstance, nullptr);
    std::string name_a;
    if (!tt_read_guest_astr(szInstanceName, name_a)) return JET_errInvalidParameter;
    tt::A16 w(name_a.c_str());
    if (!w.c_str()) return JET_errOutOfMemory;
    return tt_JetCreateInstanceW(pinstance, w.c_str());
}

static WINAPI LONG tt_JetSetSystemParameterW(ULONG_PTR *pinstance, ULONG_PTR sesid, ULONG paramid, ULONG_PTR lParam, const WCHAR *szParam)
{
    (void)sesid;
    if (paramid > 300u) return JET_errInvalidParameter;
    ULONG_PTR inst_val = 0;
    if (pinstance) {
        if (!tt_mem_readable(pinstance, sizeof(*pinstance)))
            return JET_errInvalidParameter;
        inst_val = *pinstance;
    }
    std::string sval;
    if (szParam && !read_jet_wstr(szParam, sval, 32768))
        return JET_errInvalidParameter;
    tt::SysvScopedWrLock lk(g_ese_lock);
    if (!pinstance || inst_val == 0) {
        if (!g_global_num_params.count(paramid) &&
            !tt::try_alloc_probe(sizeof(decltype(g_global_num_params)::value_type) + sizeof(void *) * 4u + 64u))
            return JET_errOutOfMemory;
        if (szParam && !g_global_str_params.count(paramid) &&
            !tt::try_alloc_probe(sizeof(decltype(g_global_str_params)::value_type) + sizeof(void *) * 4u + 64u))
            return JET_errOutOfMemory;
        g_global_num_params[paramid] = lParam;
        if (szParam) g_global_str_params[paramid] = std::move(sval);
        return JET_errSuccess;
    }
    EseInstance *inst = find_instance(inst_val);
    if (!inst) return JET_errInvalidInstance;
    if (!inst->num_params.count(paramid) &&
        !tt::try_alloc_probe(sizeof(decltype(inst->num_params)::value_type) + sizeof(void *) * 4u + 64u))
        return JET_errOutOfMemory;
    if (szParam && !inst->str_params.count(paramid) &&
        !tt::try_alloc_probe(sizeof(decltype(inst->str_params)::value_type) + sizeof(void *) * 4u + 64u))
        return JET_errOutOfMemory;
    inst->num_params[paramid] = lParam;
    if (szParam) inst->str_params[paramid] = std::move(sval);
    return JET_errSuccess;
}

static LONG ese_get_sys_param_raw(ULONG_PTR instance, ULONG paramid,
                                  ULONG_PTR *plParam, ULONG_PTR *num_out,
                                  void *szParam, ULONG cbMax, bool want_sz, std::string *str_out)
{
    bool pl_ok = !plParam || tt_mem_writable(plParam, sizeof(*plParam));
    bool sz_ok = !want_sz || tt_mem_writable(szParam, cbMax);
    tt::SysvScopedRdLock lk(g_ese_lock);
    const std::map<ULONG, ULONG_PTR> *nm = &g_global_num_params;
    const std::map<ULONG, std::string> *sm = &g_global_str_params;
    if (instance != 0) {
        EseInstance *inst = find_instance(instance);
        if (!inst) return JET_errInvalidInstance;
        nm = &inst->num_params;
        sm = &inst->str_params;
    }
    if (plParam) {
        if (!pl_ok) return JET_errInvalidParameter;
        auto it = nm->find(paramid);
        *num_out = (it != nm->end()) ? it->second : (paramid == 12u /* JET_paramMaxSessions */ ? 126u : 0u);
    }
    if (want_sz) {
        if (!sz_ok) return JET_errInvalidParameter;
        auto it = sm->find(paramid);
        if (it != sm->end() && !it->second.empty()) {
            if (!tt::try_str_reset_resize(*str_out, it->second.size())) return JET_errOutOfMemory;
            memcpy(str_out->data(), it->second.data(), it->second.size());
        }
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetGetSystemParameterW(ULONG_PTR instance, ULONG_PTR sesid, ULONG paramid, ULONG_PTR *plParam, WCHAR *szParam, ULONG cbMax)
{
    (void)sesid;
    bool want_sz = szParam && cbMax >= sizeof(WCHAR);
    ULONG_PTR num_val = 0;
    std::string str_val;
    LONG r = ese_get_sys_param_raw(instance, paramid, plParam, &num_val, szParam, cbMax, want_sz, &str_val);
    if (r < 0) return r;
    if (plParam && !tt_poke_copy(plParam, &num_val, sizeof(num_val))) return JET_errInvalidParameter;
    if (want_sz) {
        std::u16string ws;
        if (!tt_utf8_to_u16(str_val, ws)) return JET_errOutOfMemory;
        size_t max_chars = cbMax / sizeof(WCHAR) - 1u;
        size_t copy = std::min(ws.size(), max_chars);
        WCHAR nul = 0;
        if ((copy && !tt_poke_copy(szParam, ws.data(), copy * sizeof(WCHAR))) ||
            !tt_poke_copy(szParam + copy, &nul, sizeof(nul)))
            return JET_errInvalidParameter;
        if (ws.size() > max_chars) return JET_wrnBufferTruncated;
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetInit2(ULONG_PTR *pinstance, ULONG grbit)
{
    (void)grbit;
    tt_rpc_server_start();   /* sweep229 rpc2.*.JetInit.*; JetCreateInstanceW does not */
    ULONG_PTR in_inst = 0;
    if (pinstance) {
        if (!tt_mem_writable(pinstance, sizeof(*pinstance)))
            return JET_errInvalidParameter;
        in_inst = *pinstance;
    }
    ULONG_PTR out_inst = 0;
    bool write_out = false;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (!pinstance) {
            /* Default implicit instance accessible via handle 0 (legacy JetInit(NULL) pattern) */
            EseInstance *existing = find_instance(0);
            if (existing) {
                if (existing->initialized) return JET_errAlreadyInitialized;
                existing->initialized = true;
                return JET_errSuccess;
            }
            if (!tt::try_alloc_probe(sizeof(decltype(g_instances)::value_type) + sizeof(void *) * 4u + 64u))
                return JET_errOutOfMemory;
            std::unique_ptr<EseInstance> inst(new (std::nothrow) EseInstance());
            if (!inst) return JET_errOutOfMemory;
            if (!ese_copy_global_params_locked(*inst)) return JET_errOutOfMemory;
            inst->handle = 0;
            inst->name = "default";
            inst->initialized = true;
            g_instances[0] = std::move(inst);
            return JET_errSuccess;
        }
        if (in_inst == 0) {
            if (!tt::try_alloc_probe(sizeof(decltype(g_instances)::value_type) + sizeof(void *) * 4u + 64u))
                return JET_errOutOfMemory;
            std::unique_ptr<EseInstance> inst(new (std::nothrow) EseInstance());
            if (!inst) return JET_errOutOfMemory;
            if (!ese_copy_global_params_locked(*inst)) return JET_errOutOfMemory;
            inst->handle = g_next_inst++;
            inst->name = "default";
            inst->initialized = true;
            out_inst = inst->handle;
            g_instances[out_inst] = std::move(inst);
            write_out = true;
        } else {
            EseInstance *inst = find_instance(in_inst);
            if (!inst) return JET_errInvalidInstance;
            if (inst->initialized) return JET_errAlreadyInitialized;
            inst->initialized = true;
        }
    }
    if (write_out && !tt_poke(pinstance, out_inst)) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        g_instances.erase(out_inst);
        return JET_errInvalidParameter;
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetInit(ULONG_PTR *pinstance)
{
    return tt_JetInit2(pinstance, 0);
}

static WINAPI LONG tt_JetTerm2(ULONG_PTR instance, ULONG grbit)
{
    (void)grbit;
    std::unique_ptr<EseInstance> owned_inst;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        auto iit = g_instances.find(instance);
        if (iit == g_instances.end()) return JET_errInvalidInstance;
        owned_inst = std::move(iit->second);
        g_instances.erase(iit);
        /* Close all sessions and cursors belonging to this instance */
        for (auto it = g_sessions.begin(); it != g_sessions.end(); ) {
            if (it->second->inst_handle == instance) {
                ULONG_PTR sid = it->first;
                for (auto cit = g_cursors.begin(); cit != g_cursors.end(); ) {
                    if (cit->second->sesid == sid) cit = g_cursors.erase(cit);
                    else ++cit;
                }
                it = g_sessions.erase(it);
            } else {
                ++it;
            }
        }
    }
    std::vector<EseRef<DatabaseData>> to_save;
    std::vector<EseRef<DbIoState>> ios;
    for (auto &kv : owned_inst->databases) {
        to_save.push_back(kv.second);
        if (kv.second->io) ios.push_back(kv.second->io);
    }
    LONG err = save_and_flush_dbs(to_save, true);
    to_save.clear();
    owned_inst.reset();
    for (auto &io : ios) {
        db_io_release(io);
        db_io_prune(io);
    }
    return err;
}

static WINAPI LONG tt_JetTerm(ULONG_PTR instance)
{
    return tt_JetTerm2(instance, 0);
}

static WINAPI LONG tt_JetBeginSessionW(ULONG_PTR instance, ULONG_PTR *psesid, const WCHAR *szUserName, const WCHAR *szPassword)
{
    (void)szPassword;
    if (!psesid || !tt_mem_writable(psesid, sizeof(*psesid)))
        return JET_errInvalidParameter;
    std::string user = "admin";
    if (szUserName && !read_jet_wstr(szUserName, user))
        return JET_errInvalidParameter;
    std::unique_ptr<EseSession> ses(new (std::nothrow) EseSession());
    if (!ses) return JET_errOutOfMemory;
    EseSession *raw = ses.get();
    ULONG_PTR h = 0;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = find_instance(instance);
        if (!inst) return instance == 0 ? JET_errInvalidParameter : JET_errInvalidInstance;
        if (!inst->initialized) return JET_errNotInitialized;
        if (!tt::try_alloc_probe(sizeof(decltype(g_sessions)::value_type) + sizeof(void *) * 4u + 64u))
            return JET_errOutOfMemory;
        ses->handle = g_next_ses++;
        ses->inst_handle = instance;
        ses->user = std::move(user);
        h = ses->handle;
        g_sessions.emplace(h, std::move(ses));
    }
    if (!tt_poke(psesid, h)) {
        std::unique_ptr<EseSession> drop;
        {
            tt::SysvScopedWrLock lk(g_ese_lock);
            auto it = g_sessions.find(h);
            if (it != g_sessions.end() && it->second.get() == raw) {
                drop = std::move(it->second);
                g_sessions.erase(it);
            }
        }
        return JET_errInvalidParameter;
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetEndSession(ULONG_PTR sesid, ULONG grbit)
{
    (void)grbit;
    tt::SysvScopedWrLock lk(g_ese_lock);
    if (g_sessions.find(sesid) == g_sessions.end())
        return JET_errInvalidSesid;
    for (auto cit = g_cursors.begin(); cit != g_cursors.end(); ) {
        if (cit->second->sesid == sesid) cit = g_cursors.erase(cit);
        else ++cit;
    }
    g_sessions.erase(sesid);
    return JET_errSuccess;
}

static WINAPI LONG tt_JetCreateDatabase2W(ULONG_PTR sesid, const WCHAR *szFilename, ULONG cpgDatabaseSizeMax, ULONG *pdbid, ULONG grbit)
{
    (void)cpgDatabaseSizeMax;
    if (!szFilename || !pdbid || !tt_mem_writable(pdbid, sizeof(*pdbid)))
        return JET_errInvalidParameter;
    std::string wpath;
    if (!read_jet_wstr(szFilename, wpath, 32768) || wpath.empty()) return JET_errInvalidParameter;
    std::string unix_path;
    std::string key = db_key_for(wpath, &unix_path);

    bool overwrite = (grbit & 0x00000200u) != 0; /* JET_bitDbOverwriteExisting */
    ULONG_PTR inst_h = 0;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses) return JET_errInvalidSesid;
        if (!overwrite && inst->databases.count(key))
            return JET_errDatabaseDuplicate;
        inst_h = ses->inst_handle;
    }
    auto io = db_io_for(unix_path);
    if (!unix_path.empty() && !io) return JET_errOutOfMemory;
    EseRef<DatabaseData> db;
    DbIoPruneGuard io_prune(&io, &db);
    wait_db_io_idle(io);
    db.reset(new (std::nothrow) DatabaseData());
    if (!db) return JET_errOutOfMemory;
    db->path_key = key;
    db->unix_path = unix_path;
    db->attached = true;
    db->dirty = false;
    db->io = io;
    bool mine = false;   /* attached to this instance already */
    if (!unix_path.empty()) {
        tt::SysvScopedLock io_lk(io->io_lock);
        tt::TryBuf out;
        if (serialize_database(*db, out) < 0)
            return JET_errFileAccessDenied;
        mine = io->held >= 0;
        if (mine && (io->owner != inst_h || io->shared)) return overwrite ? JET_errDatabaseSharingViolation : JET_errDatabaseDuplicate;
        LONG werr;
        for (int tries = 0;; tries++) {
            if (overwrite && io->held < 0) {
                werr = db_file_lock(unix_path, LOCK_EX, io->held);
                if (werr < 0 && werr != JET_errFileNotFound) return werr;
            }
            /* no file yet: another process that makes it at the same moment is not overwritten either */
            werr = write_file_atomic(unix_path, out, !overwrite || (io->held < 0 && tries < 4), &io->held);
            if (werr != JET_errDatabaseDuplicate || !overwrite) break;
        }
        if (werr < 0) {
            if (!mine) db_file_unlock(io->held);
            return werr == JET_errDatabaseDuplicate || werr == JET_errDiskFull ? werr : JET_errFileAccessDenied;
        }
        io->owner = inst_h;
        io->shared = false;
        {
            tt::SysvScopedLock sl(io->state_mu);
            io->flushed_gen = ++io->save_gen;
        }
    }
    ULONG id = 0;
    bool ok = false, oom = false;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (ses) {
            auto dbit = inst->databases.find(key);
            bool ins_db = (dbit == inst->databases.end());
            std::string k1, k2;
            size_t n1 = 0, n2 = 0, need = 0;
            if ((ins_db && !ese_try_copy_str(k1, key)) || !ese_try_copy_str(k2, key) ||
                (ins_db && !ese_map_node_probe_bytes(inst->databases, &n1)) ||
                !ese_map_node_probe_bytes(ses->open_dbs, &n2) ||
                __builtin_add_overflow(n1, n2, &need) || !tt::try_alloc_probe(need)) {
                oom = true;
            } else {
                if (ins_db) inst->databases.emplace(std::move(k1), db);
                else dbit->second = db;
                id = ses->next_dbid++;
                ses->open_dbs.emplace(id, std::move(k2));
                ok = true;
            }
        }
    }
    if (ok) {
        io_prune.disarm();
        *pdbid = id;
        return JET_errSuccess;
    }
    if (!mine) db_io_release(io);   /* the session ended meanwhile or OOM */
    return oom ? JET_errOutOfMemory : JET_errInvalidSesid;
}

static WINAPI LONG tt_JetCreateDatabaseW(ULONG_PTR sesid, const WCHAR *szFilename, const WCHAR *szConnect, ULONG *pdbid, ULONG grbit)
{
    (void)szConnect;
    return tt_JetCreateDatabase2W(sesid, szFilename, 0, pdbid, grbit);
}

static WINAPI LONG tt_JetAttachDatabase2W(ULONG_PTR sesid, const WCHAR *szFilename, ULONG cpgDatabaseSizeMax, ULONG grbit)
{
    (void)cpgDatabaseSizeMax;
    if (!szFilename) return JET_errInvalidParameter;
    std::string wpath;
    if (!read_jet_wstr(szFilename, wpath, 32768) || wpath.empty()) return JET_errInvalidParameter;
    std::string unix_path;
    std::string key = db_key_for(wpath, &unix_path);

    ULONG_PTR inst_h = 0;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses) return JET_errInvalidSesid;
        auto it = inst->databases.find(key);
        if (it != inst->databases.end() && it->second->attached)
            return JET_wrnDatabaseAttached;
        inst_h = ses->inst_handle;
    }

    if (unix_path.empty()) return JET_errFileNotFound;
    auto io = db_io_for(unix_path);
    if (!io) return JET_errOutOfMemory;
    EseRef<DatabaseData> db;
    DbIoPruneGuard io_prune(&io, &db);
    wait_db_io_idle(io);
    db.reset(new (std::nothrow) DatabaseData());
    if (!db) return JET_errOutOfMemory;
    db->path_key = key;
    db->unix_path = unix_path;
    db->attached = true;
    db->read_only = (grbit & JET_bitDbReadOnly_) != 0;
    db->io = io;
    {
        tt::SysvScopedLock io_lk(io->io_lock);   /* until the database is in the list: another thread finds both or neither */
        bool taken = io->held >= 0;          /* attached in this process */
        if (!taken) {
            LONG err = db_file_lock(unix_path, db->read_only ? LOCK_SH : LOCK_EX, io->held);
            if (err == JET_errSuccess) err = load_database_from_disk(unix_path, *db);
            if (err != JET_errSuccess) {
                db_file_unlock(io->held);
                return err;
            }
            io->owner = inst_h;
            io->shared = db->read_only;
        }
        {
            tt::SysvScopedWrLock lk(g_ese_lock);
            EseInstance *inst = nullptr;
            EseSession *ses = find_session(sesid, &inst);
            if (taken)   /* by this instance: another thread was faster */
                return ses && inst->databases.count(key) ? JET_wrnDatabaseAttached : JET_errDatabaseSharingViolation;
            if (ses) {
                auto dbit = inst->databases.find(key);
                if (dbit != inst->databases.end()) {
                    dbit->second = db;
                    io_prune.disarm();
                    return JET_errSuccess;
                }
                std::string kcopy;
                if (!ese_try_copy_str(kcopy, key) || !ese_map_node_oom_ok(inst->databases)) {
                    lk.unlock();
                    db_file_unlock(io->held);
                    return JET_errOutOfMemory;
                }
                inst->databases.emplace(std::move(kcopy), db);
                io_prune.disarm();
                return JET_errSuccess;
            }
        }
        db_file_unlock(io->held);   /* the session ended meanwhile */
    }
    return JET_errInvalidSesid;
}

static WINAPI LONG tt_JetAttachDatabaseW(ULONG_PTR sesid, const WCHAR *szFilename, ULONG grbit)
{
    return tt_JetAttachDatabase2W(sesid, szFilename, 0, grbit);
}

static WINAPI LONG tt_JetDetachDatabaseW(ULONG_PTR sesid, const WCHAR *szFilename)
{
    std::string key;
    if (szFilename) {
        std::string fname;
        if (!read_jet_wstr(szFilename, fname))
            return JET_errInvalidParameter;
        key = db_key_for(fname);
    }
    /* it stays attached until everything is saved, and when that fails */
    for (;;) {
        std::vector<EseRef<DatabaseData>> to_save;
        std::vector<EseRef<DbIoState>> ios;
        {
            tt::SysvScopedRdLock lk(g_ese_lock);
            EseInstance *inst = nullptr;
            EseSession *ses = find_session(sesid, &inst);
            if (!ses) return JET_errInvalidSesid;
            if (szFilename && !inst->databases.count(key)) return JET_errDatabaseNotFound;
            if (!tt::try_vec_grow(to_save, inst->databases.size())) return JET_errOutOfMemory;
            for (auto &kv : inst->databases) {
                if (szFilename && kv.first != key) continue;
                if (is_db_dirty_or_saving(kv.second.get()))
                    to_save.push_back(kv.second);
            }
        }
        if (!to_save.empty()) {
            LONG err = save_and_flush_dbs(to_save, true);
            if (err < 0) return err;
            continue;
        }
        {
            tt::SysvScopedWrLock lk(g_ese_lock);
            EseInstance *inst = nullptr;
            EseSession *ses = find_session(sesid, &inst);
            if (!ses) return JET_errInvalidSesid;
            if (szFilename && !inst->databases.count(key)) return JET_errDatabaseNotFound;
            if (!tt::try_vec_grow(to_save, inst->databases.size()) || !tt::try_vec_grow(ios, inst->databases.size()))
                return JET_errOutOfMemory;
            for (auto &kv : inst->databases) {
                if (szFilename && kv.first != key) continue;
                if (is_db_dirty_or_saving(kv.second.get()))
                    to_save.push_back(kv.second);
                else if (kv.second->io)
                    ios.push_back(kv.second->io);
            }
            if (to_save.empty()) {
                if (szFilename) inst->databases.erase(key);
                else inst->databases.clear();
            }
        }
        if (to_save.empty()) {
            for (auto &io : ios) {
                db_io_release(io);
                db_io_prune(io);
            }
            return JET_errSuccess;
        }
        LONG err = save_and_flush_dbs(to_save, true);
        if (err < 0) return err;
    }
}

static WINAPI LONG tt_JetOpenDatabaseW(ULONG_PTR sesid, const WCHAR *szFilename, const WCHAR *szConnect, ULONG *pdbid, ULONG grbit)
{
    (void)szConnect; (void)grbit;
    if (!szFilename || !pdbid || !tt_mem_writable(pdbid, sizeof(*pdbid)))
        return JET_errInvalidParameter;
    std::string wpath;
    if (!read_jet_wstr(szFilename, wpath, 32768) || wpath.empty()) return JET_errInvalidParameter;
    std::string key = db_key_for(wpath);
    if (key.empty()) return JET_errInvalidParameter;

    ULONG id = 0;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses) return JET_errInvalidSesid;
        auto it = inst->databases.find(key);
        if (it == inst->databases.end() || !it->second->attached)
            return JET_errDatabaseNotFound;
        if (!ese_map_node_oom_ok(ses->open_dbs)) return JET_errOutOfMemory;
        id = ses->next_dbid++;
        ses->open_dbs.emplace(id, std::move(key));
    }
    *pdbid = id;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetCloseDatabase(ULONG_PTR sesid, ULONG dbid, ULONG grbit)
{
    (void)grbit;
    EseRef<DatabaseData> save_db;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses) return JET_errInvalidSesid;
        auto it = ses->open_dbs.find(dbid);
        if (it == ses->open_dbs.end()) return JET_errInvalidDatabaseId;
        auto dit = inst->databases.find(it->second);
        if (dit != inst->databases.end())
            save_db = dit->second;
        ses->open_dbs.erase(it);
    }
    return save_db ? save_and_flush_dbs({ save_db }, true) : JET_errSuccess;
}

static WINAPI LONG tt_JetCreateTableW(ULONG_PTR sesid, ULONG dbid, const WCHAR *szTableName, ULONG lPages, ULONG lDensity, ULONG_PTR *ptableid)
{
    (void)lPages; (void)lDensity;
    if (!ptableid || !tt_mem_writable(ptableid, sizeof(*ptableid)))
        return JET_errInvalidParameter;
    if (!szTableName) return JET_errInvalidName;
    std::string tname;
    if (!read_jet_wstr(szTableName, tname, 1024)) return JET_errInvalidParameter;
    if (tname.empty()) return JET_errInvalidName;
    std::string tkey = to_lower_ascii(tname);

    EseRef<DatabaseData> save_db;
    ULONG_PTR h = 0;
    DbMutLock db_lk(peek_db_by_id(sesid, dbid));
    for (;;) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses) return JET_errInvalidSesid;
        auto oit = ses->open_dbs.find(dbid);
        if (oit == ses->open_dbs.end()) return JET_errInvalidDatabaseId;
        auto dit = inst->databases.find(oit->second);
        if (dit == inst->databases.end()) return JET_errInvalidDatabaseId;
        if (dit->second.get() != db_lk.db.get()) {
            EseRef<DatabaseData> next_db = dit->second;
            lk.unlock();
            db_lk.lock(std::move(next_db));
            continue;
        }
        DatabaseData &db = *dit->second;
        if (db.read_only) return JET_errPermissionDenied;
        if (db.tables.count(tkey)) return JET_errTableDuplicate;
        std::unique_ptr<EseCursor> cur(new (std::nothrow) EseCursor());
        if (!cur) return JET_errOutOfMemory;
        TableData td;
        std::string tk_copy;
        if (!ese_try_copy_str(td.name, tname) || !ese_try_copy_str(tk_copy, tkey) ||
            !ese_try_copy_str(cur->db_key, oit->second) || !ese_try_copy_str(cur->table_key, tkey))
            return JET_errOutOfMemory;
        TxUndoEntry u;
        bool in_tx = !ses->tx_marks.empty();
        if (in_tx) {
            u.kind = TxUndoEntry::TABLE_CREATE;
            if (!ese_try_copy_str(u.db_key, oit->second) || !ese_try_copy_str(u.table_key, tkey) ||
                !tt::try_vec_grow(ses->tx_undo, ses->tx_undo.size() + 1u))
                return JET_errOutOfMemory;
        }
        size_t n1 = 0, n2 = 0, need = 0;
        if (!ese_map_node_probe_bytes(db.tables, &n1) || !ese_map_node_probe_bytes(g_cursors, &n2) ||
            __builtin_add_overflow(n1, n2, &need) || !tt::try_alloc_probe(need))
            return JET_errOutOfMemory;
        db.tables.emplace(std::move(tk_copy), std::move(td));
        if (in_tx) ses->tx_undo.push_back(std::move(u));
        mark_db_dirty(&db);
        if (!in_tx) save_db = dit->second;

        cur->handle = g_next_tbl++;
        cur->sesid = sesid;
        cur->dbid = dbid;
        cur->row_index = -1;
        h = cur->handle;
        g_cursors.emplace(h, std::move(cur));
        break;
    }
    db_lk.unlock();
    LONG err = save_db ? save_and_flush_dbs({ save_db }, true) : JET_errSuccess;
    if (err < 0) {   /* as a commit that fails: the table stays in memory for the next save; nobody knows the cursor */
        tt::SysvScopedWrLock lk(g_ese_lock);
        g_cursors.erase(h);
        return err;
    }
    if (!tt_poke(ptableid, h)) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        g_cursors.erase(h);
        return JET_errInvalidParameter;
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetDeleteTableW(ULONG_PTR sesid, ULONG dbid, const WCHAR *szTableName)
{
    if (!szTableName) return JET_errInvalidName;
    std::string tname;
    if (!read_jet_wstr(szTableName, tname, 1024)) return JET_errInvalidParameter;
    std::string tkey = to_lower_ascii(tname);
    if (tkey.empty()) return JET_errInvalidName;
    EseRef<DatabaseData> save_db;
    DbMutLock db_lk(peek_db_by_id(sesid, dbid));
    for (;;) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses) return JET_errInvalidSesid;
        auto oit = ses->open_dbs.find(dbid);
        if (oit == ses->open_dbs.end()) return JET_errInvalidDatabaseId;
        auto dit = inst->databases.find(oit->second);
        if (dit == inst->databases.end()) return JET_errInvalidDatabaseId;
        if (dit->second.get() != db_lk.db.get()) {
            EseRef<DatabaseData> next_db = dit->second;
            lk.unlock();
            db_lk.lock(std::move(next_db));
            continue;
        }
        if (dit->second->read_only) return JET_errPermissionDenied;
        auto tit = dit->second->tables.find(tkey);
        if (tit == dit->second->tables.end()) return JET_errObjectNotFound;
        if (!ses->tx_marks.empty()) {
            std::unique_ptr<TableData> old_tbl(new (std::nothrow) TableData());
            TxUndoEntry u;
            u.kind = TxUndoEntry::TABLE_SNAPSHOT;
            if (!old_tbl || !ese_try_copy_str(u.db_key, oit->second) || !ese_try_copy_str(u.table_key, tkey) ||
                !tt::try_vec_grow(ses->tx_undo, ses->tx_undo.size() + 1u))
                return JET_errOutOfMemory;
            *old_tbl = std::move(tit->second);
            u.old_table = std::move(old_tbl);
            ses->tx_undo.push_back(std::move(u));
        }
        dit->second->tables.erase(tit);
        mark_db_dirty(dit->second.get());
        if (ses->tx_marks.empty()) save_db = dit->second;
        break;
    }
    db_lk.unlock();
    return save_db ? save_and_flush_dbs({ save_db }, true) : JET_errSuccess;
}

static WINAPI LONG tt_JetAddColumnW(ULONG_PTR sesid, ULONG_PTR tableid, const WCHAR *szColumnName,
                                    const JET_COLUMNDEF_ *pcolumndef, const void *pvDefault, ULONG cbDefault, ULONG *pcolumnid)
{
    if (!pcolumndef || !tt_mem_readable(pcolumndef, sizeof(*pcolumndef)))
        return JET_errInvalidParameter;
    if (pcolumnid && !tt_mem_writable(pcolumnid, sizeof(*pcolumnid)))
        return JET_errInvalidParameter;
    if (cbDefault && (!pvDefault || !tt_mem_readable(pvDefault, cbDefault)))
        return JET_errInvalidParameter;
    if (!szColumnName) return JET_errInvalidName;
    JET_COLUMNDEF_ cdef{};
    if (!tt_peek_copy(&cdef, pcolumndef, sizeof(cdef)))
        return JET_errInvalidParameter;
    if (cdef.cbStruct != sizeof(JET_COLUMNDEF_))
        return JET_errInvalidParameter;
    if (!valid_coltyp(cdef.coltyp))
        return JET_errInvalidColumnType;
    std::string cname;
    if (!read_jet_wstr(szColumnName, cname)) return JET_errInvalidParameter;
    if (cname.empty()) return JET_errInvalidName;
    SharedBytes def_bytes;
    if (pvDefault && cbDefault) {
        LONG perr = def_bytes.try_peek_assign(pvDefault, cbDefault);
        if (perr < 0) return perr;
    }

    EseRef<DatabaseData> save_db;
    ULONG cid = 0;
    DbMutLock db_lk(peek_db_by_cursor(sesid, tableid));
    for (;;) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid)
            return JET_errInvalidTableId;
        if (cit->second->read_only) return JET_errPermissionDenied;
        DatabaseData *db = nullptr;
        EseRef<DatabaseData> db_sp;
        TableData *t = resolve_cursor_table(cit->second.get(), inst, &db, &db_sp);
        if (!t) return JET_errInvalidTableId;
        if (db != db_lk.db.get()) {
            lk.unlock();
            db_lk.lock(std::move(db_sp));
            continue;
        }
        if (find_col_by_name(*t, cname)) return JET_errColumnDuplicate;

        ColumnDef c;
        if (!ese_try_copy_str(c.name, cname) || !t->columns.try_reserve(t->columns.size() + 1u))
            return JET_errOutOfMemory;
        TxUndoEntry u;
        bool in_tx = db && !ses->tx_marks.empty();
        if (in_tx) {
            u.kind = TxUndoEntry::COL_ADD;
            if (!ese_try_copy_str(u.db_key, cit->second->db_key) ||
                !ese_try_copy_str(u.table_key, cit->second->table_key) ||
                !tt::try_vec_grow(ses->tx_undo, ses->tx_undo.size() + 1u))
                return JET_errOutOfMemory;
        }
        c.columnid = alloc_colid(*t, cdef.coltyp, cdef.grbit);
        c.coltyp = cdef.coltyp;
        c.wCountry = cdef.wCountry ? cdef.wCountry : 1;
        c.langid = cdef.langid ? cdef.langid : 0x0409;
        bool is_text = (cdef.coltyp == JET_coltypText_ || cdef.coltyp == JET_coltypLongText_);
        c.cp = is_text ? (cdef.cp ? cdef.cp : 1200) : 0;
        c.wCollate = cdef.wCollate;
        c.cbMax = cdef.cbMax ? cdef.cbMax : default_cbmax_for_coltyp(cdef.coltyp);
        c.grbit = cdef.grbit;
        if (!def_bytes.empty()) {
            c.has_default = true;
            c.default_val = std::move(def_bytes);
        }
        cid = c.columnid;
        if (!t->columns.try_push_back(std::move(c))) return JET_errOutOfMemory;
        t->gen++;
        if (db) {
            if (in_tx) {
                u.ulong_val = cid;
                ses->tx_undo.push_back(std::move(u));
            }
            mark_db_dirty(db);
            if (ses->tx_marks.empty()) save_db = std::move(db_sp);
        }
        break;
    }
    db_lk.unlock();
    LONG err = save_db ? save_and_flush_dbs({ save_db }, true) : JET_errSuccess;
    if (err < 0) return err;
    if (pcolumnid) *pcolumnid = cid;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetOpenTableW(ULONG_PTR sesid, ULONG dbid, const WCHAR *szTableName,
                                    const void *pvParameters, ULONG cbParameters, ULONG grbit, ULONG_PTR *ptableid)
{
    (void)pvParameters; (void)cbParameters; (void)grbit;
    if (!ptableid || !tt_mem_writable(ptableid, sizeof(*ptableid)))
        return JET_errInvalidParameter;
    if (!szTableName) return JET_errInvalidName;
    std::string tname;
    if (!read_jet_wstr(szTableName, tname, 1024)) return JET_errInvalidParameter;
    std::string tkey = to_lower_ascii(tname);
    if (tkey.empty()) return JET_errInvalidName;

    ULONG_PTR h = 0;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses) return JET_errInvalidSesid;
        auto oit = ses->open_dbs.find(dbid);
        if (oit == ses->open_dbs.end()) return JET_errInvalidDatabaseId;
        auto dit = inst->databases.find(oit->second);
        if (dit == inst->databases.end()) return JET_errInvalidDatabaseId;
        auto tit = dit->second->tables.find(tkey);
        if (tit == dit->second->tables.end()) return JET_errObjectNotFound;

        std::unique_ptr<EseCursor> cur(new (std::nothrow) EseCursor());
        if (!cur || !ese_try_copy_str(cur->db_key, oit->second) || !ese_try_copy_str(cur->table_key, tkey))
            return JET_errOutOfMemory;
        cur->sesid = sesid;
        cur->dbid = dbid;
        cur->read_only = (grbit & JET_bitTableReadOnly_) || dit->second->read_only;
        const auto &ic = get_index_order(tit->second, active_index(tit->second, cur.get()));
        cur->row_index = ic.empty() ? -1 : (int64_t)ic.first();
        if (!ese_map_node_oom_ok(g_cursors)) return JET_errOutOfMemory;
        cur->handle = g_next_tbl++;
        h = cur->handle;
        g_cursors.emplace(h, std::move(cur));
    }
    if (!tt_poke(ptableid, h)) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        g_cursors.erase(h);
        return JET_errInvalidParameter;
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetCloseTable(ULONG_PTR sesid, ULONG_PTR tableid)
{
    tt::SysvScopedWrLock lk(g_ese_lock);
    if (g_sessions.find(sesid) == g_sessions.end())
        return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid)
        return JET_errInvalidTableId;
    g_cursors.erase(cit);
    return JET_errSuccess;
}

static WINAPI LONG tt_JetBeginTransaction(ULONG_PTR sesid)
{
    tt::SysvScopedWrLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    if (!tt::try_vec_grow(ses->tx_marks, ses->tx_marks.size() + 1u)) return JET_errOutOfMemory;
    ses->tx_marks.push_back(ses->tx_undo.size());
    return JET_errSuccess;
}

static WINAPI LONG tt_JetCommitTransaction(ULONG_PTR sesid, ULONG grbit)
{
    (void)grbit;
    std::vector<EseRef<DatabaseData>> to_save;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses) return JET_errInvalidSesid;
        if (ses->tx_marks.empty()) return JET_errNotInTransaction;
        if (ses->tx_marks.size() == 1u && !tt::try_vec_grow(to_save, inst->databases.size()))
            return JET_errOutOfMemory;
        ses->tx_marks.pop_back();
        if (ses->tx_marks.empty()) {
            ses->tx_undo.clear();
            /* the data stays committed in memory (and dirty on failure, so the next save retries); report the failed flush */
            for (auto &kv : inst->databases) {
                if (is_db_dirty_or_saving(kv.second.get())) to_save.push_back(kv.second);
            }
        }
    }
    return to_save.empty() ? JET_errSuccess : save_and_flush_dbs(to_save, true);
}

static WINAPI LONG tt_JetRollback(ULONG_PTR sesid, ULONG grbit)
{
    DbMultiMutLock db_lks;
    db_lks.lock_sorted(peek_instance_dbs(sesid));
    for (;;) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses) return JET_errInvalidSesid;
        if (ses->tx_marks.empty()) return JET_errNotInTransaction;
        bool missing = false;
        for (const auto &kv : inst->databases) {
            if (!db_lks.contains(kv.second.get())) { missing = true; break; }
        }
        if (missing) {
            std::vector<EseRef<DatabaseData>> all;
            if (!tt::try_vec_grow(all, inst->databases.size())) return JET_errOutOfMemory;
            for (const auto &kv : inst->databases) all.push_back(kv.second);
            lk.unlock();
            db_lks.lock_sorted(std::move(all));
            continue;
        }
        std::vector<std::pair<EseCursor *, ULONG>> saved_pos;
        if (!tt::try_vec_grow(saved_pos, g_cursors.size())) return JET_errOutOfMemory;
        bool rollback_all = (grbit & 0x00000001u) != 0; /* JET_bitRollbackAll */
        size_t target = rollback_all ? 0 : ses->tx_marks.back();
        if (rollback_all) ses->tx_marks.clear();
        else ses->tx_marks.pop_back();
        /* Preserve each cursor's current record identity across rollback (Windows ESENT keeps cursor on its row if it still exists). */
        for (auto &ckv : g_cursors) {
            EseCursor *c = ckv.second.get();
            if (c->sesid != sesid) continue;
            ULONG rid = 0;
            if (c->deleted) {
                rid = c->deleted_rowid;
            } else if (c->row_index >= 0) {
                TableData *t = resolve_cursor_table(c, inst);
                if (t && (size_t)c->row_index < t->rows.size() && !t->rows[(size_t)c->row_index].deleted) rid = t->rows[(size_t)c->row_index].id;
            }
            saved_pos.push_back({ c, rid });
        }
        auto unfree_slot = [](TableData &td, size_t idx) {
            if (!td.free_rows.empty() && td.free_rows.back() == idx) {
                td.free_rows.pop_back();
            } else {
                auto fit = std::find(td.free_rows.begin(), td.free_rows.end(), idx);
                if (fit != td.free_rows.end()) {
                    *fit = td.free_rows.back();
                    td.free_rows.pop_back();
                }
            }
        };
        while (ses->tx_undo.size() > target) {
            TxUndoEntry u = std::move(ses->tx_undo.back());
            ses->tx_undo.pop_back();
            auto dit = inst->databases.find(u.db_key);
            if (dit == inst->databases.end()) continue;
            DatabaseData &db = *dit->second;
            mark_db_dirty(&db);
        switch (u.kind) {
        case TxUndoEntry::ROW_INSERT: {
            auto tit = db.tables.find(u.table_key);
            if (tit != db.tables.end()) {
                TableData &td = tit->second;
                if (u.idx < td.rows.size() && !td.rows[u.idx].deleted && td.rows[u.idx].id == u.ulong_val) {
                    td.rowid_to_idx.erase(u.ulong_val);
                    if (!u.flag && u.idx + 1 == td.rows.size()) {
                        td.rows.pop_back();
                    } else {
                        td.rows[u.idx] = {};
                        td.rows[u.idx].deleted = true;
                        if (tt::try_vec_grow(td.free_rows, td.free_rows.size() + 1u))
                            td.free_rows.push_back(u.idx);
                    }
                }
                if (td.next_rowid == u.ulong_val + 1) td.next_rowid = u.ulong_val;
                td.gen++;
            }
            break;
        }
        case TxUndoEntry::ROW_REPLACE: {
            auto tit = db.tables.find(u.table_key);
            if (tit != db.tables.end() && u.idx < tit->second.rows.size()) {
                TableData &td = tit->second;
                bool was_deleted = td.rows[u.idx].deleted;
                if (!was_deleted && td.rows[u.idx].id != u.old_row.id)
                    td.rowid_to_idx.erase(td.rows[u.idx].id);
                td.rows[u.idx] = std::move(u.old_row);
                td.rows[u.idx].deleted = false;
                if (td.rowid_to_idx.count(td.rows[u.idx].id) || tt::try_hash_insert_probe(td.rowid_to_idx))
                    td.rowid_to_idx[td.rows[u.idx].id] = u.idx;
                if (was_deleted) unfree_slot(td, u.idx);
                td.gen++;
            }
            break;
        }
        case TxUndoEntry::ROW_DELETE: {
            auto tit = db.tables.find(u.table_key);
            if (tit != db.tables.end() && u.idx < tit->second.rows.size()) {
                TableData &td = tit->second;
                bool was_deleted = td.rows[u.idx].deleted;
                td.rows[u.idx] = std::move(u.old_row);
                td.rows[u.idx].deleted = false;
                if (td.rowid_to_idx.count(td.rows[u.idx].id) || tt::try_hash_insert_probe(td.rowid_to_idx))
                    td.rowid_to_idx[td.rows[u.idx].id] = u.idx;
                if (was_deleted) unfree_slot(td, u.idx);
                td.gen++;
            }
            break;
        }
        case TxUndoEntry::ROW_ESCROW: {
            auto tit = db.tables.find(u.table_key);
            if (tit != db.tables.end() && u.idx < tit->second.rows.size()) {
                auto &vals = tit->second.rows[u.idx].values;
                if (u.flag) {
                    auto vit = vals.find(u.ulong_val);
                    if (vit != vals.end()) vit->second = std::move(u.bytes);
                    else if (ese_map_node_oom_ok(vals)) vals.emplace(u.ulong_val, std::move(u.bytes));
                } else {
                    vals.erase(u.ulong_val);
                }
                tit->second.gen++;
            }
            break;
        }
        case TxUndoEntry::TABLE_CREATE:
            db.tables.erase(u.table_key);
            break;
        case TxUndoEntry::TABLE_SNAPSHOT:
            if (u.old_table) {
                auto oit = db.tables.find(u.table_key);
                if (oit != db.tables.end()) {
                    u.old_table->next_rowid = std::max(u.old_table->next_rowid, oit->second.next_rowid);
                    u.old_table->next_colid = std::max(u.old_table->next_colid, oit->second.next_colid);
                    u.old_table->next_fixed_colid = std::max(u.old_table->next_fixed_colid, oit->second.next_fixed_colid);
                    u.old_table->next_var_colid = std::max(u.old_table->next_var_colid, oit->second.next_var_colid);
                    u.old_table->next_tagged_colid = std::max(u.old_table->next_tagged_colid, oit->second.next_tagged_colid);
                    u.old_table->gen++;
                    oit->second = std::move(*u.old_table);
                } else if (ese_map_node_oom_ok(db.tables)) {
                    u.old_table->gen++;
                    db.tables.emplace(std::move(u.table_key), std::move(*u.old_table));
                }
            }
            break;
        case TxUndoEntry::TABLE_RENAME: {
            auto tit = db.tables.find(u.aux_key);
            if (tit != db.tables.end()) {
                auto nh = db.tables.extract(tit);
                nh.key() = std::move(u.table_key);
                nh.mapped().name = std::move(u.old_str);
                db.tables.erase(nh.key());
                db.tables.insert(std::move(nh));
            }
            break;
        }
        case TxUndoEntry::COL_ADD: {
            auto tit = db.tables.find(u.table_key);
            if (tit != db.tables.end()) {
                auto &cols = tit->second.columns;
                for (auto it = cols.rbegin(); it != cols.rend(); ++it) {
                    if (it->columnid == u.ulong_val) {
                        cols.erase(std::next(it).base());
                        tit->second.gen++;
                        break;
                    }
                }
            }
            break;
        }
        case TxUndoEntry::COL_RENAME: {
            auto tit = db.tables.find(u.table_key);
            if (tit != db.tables.end()) {
                if (ColumnDef *col = find_col_by_id(tit->second, u.ulong_val))
                    col->name = std::move(u.old_str);
            }
            break;
        }
        case TxUndoEntry::COL_DEFAULT: {
            auto tit = db.tables.find(u.table_key);
            if (tit != db.tables.end()) {
                if (ColumnDef *col = find_col_by_id(tit->second, u.ulong_val)) {
                    col->has_default = u.flag;
                    col->default_val = std::move(u.bytes);
                    tit->second.gen++;
                }
            }
            break;
        }
        case TxUndoEntry::INDEX_CREATE: {
            auto tit = db.tables.find(u.table_key);
            if (tit != db.tables.end()) {
                tit->second.indexes.erase(u.aux_key);
                tit->second.primary_index = std::move(u.old_str);
                tit->second.gen++;
            }
            break;
        }
        case TxUndoEntry::INDEX_DELETE: {
            auto tit = db.tables.find(u.table_key);
            if (tit != db.tables.end()) {
                auto iit = tit->second.indexes.find(u.aux_key);
                if (iit != tit->second.indexes.end()) iit->second = std::move(u.old_index);
                else if (ese_map_node_oom_ok(tit->second.indexes)) tit->second.indexes.emplace(std::move(u.aux_key), std::move(u.old_index));
                tit->second.primary_index = std::move(u.old_str);
                tit->second.gen++;
            }
            break;
        }
        }
    }
    for (auto &sp : saved_pos) {
        EseCursor *c = sp.first;
        c->update_prepared = false;
        c->range_active = false;
        TableData *t = resolve_cursor_table(c, inst);
        int64_t found = -1;
        if (t && sp.second) {
            auto rit = t->rowid_to_idx.find(sp.second);
            if (rit != t->rowid_to_idx.end() && rit->second < t->rows.size() &&
                !t->rows[rit->second].deleted && t->rows[rit->second].id == sp.second) {
                found = (int64_t)rit->second;
            }
        }
        if (found >= 0) {
            c->row_index = found;
            c->deleted = false;
            c->after_last = false;
            c->seek_miss = false;
            c->deleted_rowid = 0;
        } else if (c->deleted && t) {
            if (c->row_index > (int64_t)t->rows.size()) c->row_index = (int64_t)t->rows.size();
        } else {
            c->row_index = -1;
            c->deleted = false;
            c->after_last = false;
            c->seek_miss = false;
            c->deleted_rowid = 0;
        }
    }
    return JET_errSuccess;
    }
}

static inline LONG cursor_row_err(const EseCursor *cur, const TableData *t)
{
    if (cur->deleted) return JET_errRecordDeleted;
    if (cur->row_index < 0 || (size_t)cur->row_index >= t->rows.size() || t->rows[(size_t)cur->row_index].deleted)
        return JET_errNoCurrentRecord;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetPrepareUpdate(ULONG_PTR sesid, ULONG_PTR tableid, ULONG prep)
{
    tt::SysvScopedWrLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid)
        return JET_errInvalidTableId;
    EseCursor *cur = cit->second.get();
    TableData *t = resolve_cursor_table(cur, inst);
    if (!t) return JET_errInvalidTableId;

    if (prep == JET_prepCancel_) {
        if (!cur->update_prepared) return JET_errUpdateNotPrepared;
        cur->update_prepared = false;
        cur->update_buf = {};
        return JET_errSuccess;
    }
    if (cur->read_only) return JET_errPermissionDenied;
    if (cur->update_prepared) return JET_errAlreadyPrepared;
    if (prep == JET_prepInsert_) {
        RowData buf;
        for (const auto &c : t->columns) {
            if (c.has_default) {
                if (!ese_map_node_oom_ok(buf.values)) return JET_errOutOfMemory;
                buf.values.emplace(c.columnid, c.default_val);
            }
        }
        cur->update_prepared = true;
        cur->update_mode = JET_prepInsert_;
        cur->update_buf = std::move(buf);
        return JET_errSuccess;
    }
    if (prep == JET_prepReplace_ || prep == JET_prepReplaceNoLock_) {
        if (LONG ce = cursor_row_err(cur, t)) return ce;
        RowData buf;
        if (!ese_try_copy_row(t->rows[(size_t)cur->row_index], buf)) return JET_errOutOfMemory;
        cur->update_prepared = true;
        cur->update_mode = JET_prepReplace_;
        cur->update_buf = std::move(buf);
        return JET_errSuccess;
    }
    return JET_errInvalidParameter;
}

static WINAPI LONG tt_JetSetColumn(ULONG_PTR sesid, ULONG_PTR tableid, ULONG columnid,
                                   const void *pvData, ULONG cbData, ULONG grbit, const JET_SETINFO_ *psetinfo)
{
    if (cbData && (!pvData || !tt_mem_readable(pvData, cbData)))
        return JET_errInvalidParameter;
    ULONG ib_lv = 0;
    ULONG itag = 1;
    if (psetinfo) {
        if (!tt_mem_readable(psetinfo, sizeof(*psetinfo)) || psetinfo->cbStruct < sizeof(*psetinfo))
            return JET_errInvalidParameter;
        ib_lv = psetinfo->ibLongValue;
        itag = psetinfo->itagSequence;
    }
    /* Windows ESE Long Value spec limit is 2 GiB - 1 (0x7FFFFFFF). */
    constexpr uint64_t ESE_LV_MAX_BYTES = 0x7FFFFFFFull;
    SharedBytes in_data;
    if (cbData && cbData <= ESE_LV_MAX_BYTES) {
        LONG perr = in_data.try_peek_assign(pvData, cbData);
        if (perr < 0) return perr;
    }
    tt::SysvScopedWrLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid)
        return JET_errInvalidTableId;
    EseCursor *cur = cit->second.get();
    if (cur->read_only) return JET_errPermissionDenied;
    if (!cur->update_prepared) return JET_errUpdateNotPrepared;
    TableData *t = resolve_cursor_table(cur, inst);
    if (!t) return JET_errInvalidTableId;
    ColumnDef *col = find_col_by_id(*t, columnid);
    if (!col) return JET_errColumnNotFound;

    if (cbData > ESE_LV_MAX_BYTES) return JET_errInvalidBufferSize;
    if (grbit & JET_bitSetOverwriteLV_) {
        if ((uint64_t)ib_lv + (uint64_t)cbData > ESE_LV_MAX_BYTES)
            return JET_errInvalidBufferSize;
    }
    bool is_lv = (col->coltyp == JET_coltypLongBinary_ || col->coltyp == JET_coltypLongText_);
    if (is_lv && (grbit & (JET_bitSetAppendLV_ | JET_bitSetOverwriteLV_)) && ses->tx_marks.empty())
        return JET_errNotInTransaction;

    LONG warn = JET_errSuccess;
    ULONG eff_cb = cbData;
    if ((col->coltyp == JET_coltypText_ || col->coltyp == JET_coltypBinary_) && col->cbMax > 0 && eff_cb > col->cbMax) {
        eff_cb = col->cbMax;
        warn = JET_wrnColumnMaxTruncated;
    }

    if (col->grbit & JET_bitColumnMultiValued_) {
        auto mvit = cur->update_buf.multi_values.find(columnid);
        if (cbData == 0 && !(grbit & JET_bitSetZeroLength_)) {
            if (mvit == cur->update_buf.multi_values.end()) {
                cur->update_buf.values.erase(columnid);
                return JET_errSuccess;
            }
            auto &mv = mvit->second;
            bool will_nonempty = false;
            if (itag == 0 || (itag == 1 && mv.size() <= 1)) will_nonempty = false;
            else if (itag >= 1 && itag <= mv.size()) will_nonempty = (mv.size() > 1);
            else will_nonempty = !mv.empty();
            if (will_nonempty && cur->update_buf.values.find(columnid) == cur->update_buf.values.end() &&
                !ese_map_node_oom_ok(cur->update_buf.values))
                return JET_errOutOfMemory;
            if (itag == 0 || (itag == 1 && mv.size() <= 1)) {
                mv.clear();
            } else if (itag >= 1 && itag <= mv.size()) {
                mv.erase(mv.begin() + (itag - 1));
            }
            if (mv.empty()) cur->update_buf.values.erase(columnid);
            else cur->update_buf.values[columnid] = mv[0];
            return JET_errSuccess;
        }
        SharedBytes val;
        if (eff_cb == cbData) {
            val = in_data;
        } else if (eff_cb) {
            if (!val.try_assign(in_data.data(), eff_cb)) return JET_errOutOfMemory;
        }
        bool need_mv_node = (mvit == cur->update_buf.multi_values.end());
        bool need_val_node = (cur->update_buf.values.find(columnid) == cur->update_buf.values.end());
        std::vector<SharedBytes> fresh_mv;
        if (need_mv_node) {
            if (!tt::try_vec_grow(fresh_mv, 1u)) return JET_errOutOfMemory;
        } else if (itag == 0 || itag > mvit->second.size()) {
            if (!tt::try_vec_grow(mvit->second, mvit->second.size() + 1u)) return JET_errOutOfMemory;
        }
        size_t n1 = 0, n2 = 0, need = 0;
        if ((need_mv_node && !ese_map_node_probe_bytes(cur->update_buf.multi_values, &n1)) ||
            (need_val_node && !ese_map_node_probe_bytes(cur->update_buf.values, &n2)) ||
            __builtin_add_overflow(n1, n2, &need) ||
            (need && !tt::try_alloc_probe(need)))
            return JET_errOutOfMemory;
        if (need_mv_node) {
            fresh_mv.push_back(std::move(val));
            mvit = cur->update_buf.multi_values.emplace(columnid, std::move(fresh_mv)).first;
        } else {
            auto &mv = mvit->second;
            if (itag == 0 || itag > mv.size()) mv.push_back(std::move(val));
            else mv[itag - 1] = std::move(val);
        }
        cur->update_buf.values[columnid] = mvit->second[0];
        return warn;
    }

    if (cbData == 0) {
        if (grbit & JET_bitSetZeroLength_) {
            auto vit = cur->update_buf.values.find(columnid);
            if (vit != cur->update_buf.values.end()) vit->second.clear();
            else {
                if (!ese_map_node_oom_ok(cur->update_buf.values)) return JET_errOutOfMemory;
                cur->update_buf.values.emplace(columnid, SharedBytes{});
            }
        } else {
            cur->update_buf.values.erase(columnid);
        }
        return JET_errSuccess;
    }
    auto vit = cur->update_buf.values.find(columnid);
    if (vit == cur->update_buf.values.end()) {
        SharedBytes nv;
        if (grbit & JET_bitSetAppendLV_) {
            if ((uint64_t)eff_cb > ESE_LV_MAX_BYTES) return JET_errInvalidBufferSize;
            if (!nv.try_append(in_data.data(), eff_cb)) return JET_errOutOfMemory;
        } else if (grbit & JET_bitSetOverwriteLV_) {
            if (!nv.try_overwrite(ib_lv, in_data.data(), eff_cb)) return JET_errOutOfMemory;
        } else if (eff_cb == cbData) {
            nv = std::move(in_data);
        } else {
            if (!nv.try_assign(in_data.data(), eff_cb)) return JET_errOutOfMemory;
        }
        if (!ese_map_node_oom_ok(cur->update_buf.values)) return JET_errOutOfMemory;
        cur->update_buf.values.emplace(columnid, std::move(nv));
    } else {
        auto &dst = vit->second;
        if (grbit & JET_bitSetAppendLV_) {
            if ((uint64_t)dst.size() + (uint64_t)eff_cb > ESE_LV_MAX_BYTES)
                return JET_errInvalidBufferSize;
            if (!dst.try_append(in_data.data(), eff_cb)) return JET_errOutOfMemory;
        } else if (grbit & JET_bitSetOverwriteLV_) {
            if (!dst.try_overwrite(ib_lv, in_data.data(), eff_cb)) return JET_errOutOfMemory;
        } else if (eff_cb == cbData) {
            dst = std::move(in_data);
        } else {
            if (!dst.try_assign(in_data.data(), eff_cb)) return JET_errOutOfMemory;
        }
    }
    return warn;
}

static WINAPI LONG tt_JetUpdate(ULONG_PTR sesid, ULONG_PTR tableid, void *pvBookmark, ULONG cbBookmark, ULONG *pcbActual)
{
    if (cbBookmark && pvBookmark && !tt_mem_writable(pvBookmark, cbBookmark))
        return JET_errInvalidParameter;
    if (pcbActual && !tt_mem_writable(pcbActual, sizeof(*pcbActual)))
        return JET_errInvalidParameter;

    EseRef<DatabaseData> save_db;
    std::vector<BYTE> bm;
    DbMutLock db_lk(peek_db_by_cursor(sesid, tableid));
    for (;;) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid)
            return JET_errInvalidTableId;
        EseCursor *cur = cit->second.get();
        if (!cur->update_prepared) return JET_errUpdateNotPrepared;
        DatabaseData *db = nullptr;
        EseRef<DatabaseData> db_sp;
        TableData *t = resolve_cursor_table(cur, inst, &db, &db_sp);
        if (!t) return JET_errInvalidTableId;
        if (db != db_lk.db.get()) {
            lk.unlock();
            db_lk.lock(std::move(db_sp));
            continue;
        }

        for (const auto &c : t->columns) {
            if ((c.grbit & JET_bitColumnNotNULL_) && !cur->update_buf.values.count(c.columnid) && !c.has_default)
                return JET_errNullInvalid;
        }

        if (cur->update_mode == JET_prepInsert_) {
            ULONG prev_next_rowid = t->next_rowid;
            bool reused = !t->free_rows.empty();
            bool in_tx = db && !ses->tx_marks.empty();
            TxUndoEntry u;
            if (in_tx) {
                u.kind = TxUndoEntry::ROW_INSERT;
                if (!ese_try_copy_str(u.db_key, cur->db_key) || !ese_try_copy_str(u.table_key, cur->table_key) ||
                    !tt::try_vec_grow(ses->tx_undo, ses->tx_undo.size() + 1u))
                    return JET_errOutOfMemory;
            }
            if (!reused && !tt::try_vec_grow(t->rows, t->rows.size() + 1u))
                return JET_errOutOfMemory;
            cur->update_buf.id = prev_next_rowid;
            cur->update_buf.deleted = false;
            bm = make_bookmark(*t, cur->update_buf);
            if (!tt::try_hash_insert_probe(t->rowid_to_idx)) return JET_errOutOfMemory;
            t->next_rowid++;
            uint64_t prev_gen = t->gen;
            size_t row_idx;
            if (reused) {
                row_idx = t->free_rows.back();
                t->free_rows.pop_back();
                t->rows[row_idx] = std::move(cur->update_buf);
                t->rows[row_idx].deleted = false;
            } else {
                row_idx = t->rows.size();
                t->rows.push_back(std::move(cur->update_buf));
            }
            t->rowid_to_idx[t->rows[row_idx].id] = row_idx;
            t->gen++;
            index_on_row_insert(*t, prev_gen, row_idx);
            if (in_tx) {
                u.idx = row_idx;
                u.flag = reused;
                u.ulong_val = prev_next_rowid;
                ses->tx_undo.push_back(std::move(u));
            }
        } else {
            if (LONG ce = cursor_row_err(cur, t)) return ce;
            size_t row_idx = (size_t)cur->row_index;
            ULONG rowid = t->rows[row_idx].id;
            bool in_tx = db && !ses->tx_marks.empty();
            TxUndoEntry u;
            if (in_tx) {
                u.kind = TxUndoEntry::ROW_REPLACE;
                if (!ese_try_copy_str(u.db_key, cur->db_key) || !ese_try_copy_str(u.table_key, cur->table_key) ||
                    !tt::try_vec_grow(ses->tx_undo, ses->tx_undo.size() + 1u))
                    return JET_errOutOfMemory;
            }
            cur->update_buf.id = rowid;
            bm = make_bookmark(*t, cur->update_buf);
            if (in_tx) {
                u.idx = row_idx;
                u.old_row = std::move(t->rows[row_idx]);
                ses->tx_undo.push_back(std::move(u));
            }
            uint64_t prev_gen = t->gen;
            t->rows[row_idx] = std::move(cur->update_buf);
            t->gen++;
            index_on_row_replace(*t, prev_gen, row_idx);
        }
        cur->update_prepared = false;
        cur->update_buf = {};
        if (db) {
            mark_db_dirty(db);
            if (ses->tx_marks.empty()) save_db = std::move(db_sp);
        }
        break;
    }
    db_lk.unlock();
    LONG err = save_db ? save_and_flush_dbs({ save_db }, true) : JET_errSuccess;
    if (err < 0) return err;
    if (pcbActual) *pcbActual = (ULONG)bm.size();
    if (pvBookmark) {
        if (cbBookmark < bm.size()) return JET_errBufferTooSmall;
        memcpy(pvBookmark, bm.data(), bm.size());
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetDelete(ULONG_PTR sesid, ULONG_PTR tableid)
{
    EseRef<DatabaseData> save_db;
    DbMutLock db_lk(peek_db_by_cursor(sesid, tableid));
    for (;;) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid)
            return JET_errInvalidTableId;
        EseCursor *cur = cit->second.get();
        if (cur->read_only) return JET_errPermissionDenied;
        DatabaseData *db = nullptr;
        EseRef<DatabaseData> db_sp;
        TableData *t = resolve_cursor_table(cur, inst, &db, &db_sp);
        if (!t) return JET_errInvalidTableId;
        if (db != db_lk.db.get()) {
            lk.unlock();
            db_lk.lock(std::move(db_sp));
            continue;
        }
        if (LONG ce = cursor_row_err(cur, t)) return ce;
        int64_t del_idx = cur->row_index;
        const auto &ic = get_index_order(*t, active_index(*t, cur));
        size_t dp = ic.rank((size_t)del_idx);
        int64_t del_pos = (dp != SIZE_MAX) ? (int64_t)dp : 0;
        ULONG del_id = t->rows[(size_t)del_idx].id;
        bool in_tx = db && !ses->tx_marks.empty();
        TxUndoEntry u;
        if (in_tx) {
            u.kind = TxUndoEntry::ROW_DELETE;
            if (!ese_try_copy_str(u.db_key, cur->db_key) || !ese_try_copy_str(u.table_key, cur->table_key) ||
                !tt::try_vec_grow(ses->tx_undo, ses->tx_undo.size() + 1u))
                return JET_errOutOfMemory;
        }
        if (!tt::try_vec_grow(t->free_rows, t->free_rows.size() + 1u)) return JET_errOutOfMemory;
        if (in_tx) {
            u.idx = (size_t)del_idx;
            u.old_row = std::move(t->rows[(size_t)del_idx]);
            ses->tx_undo.push_back(std::move(u));
        }
        uint64_t prev_gen = t->gen;
        t->rowid_to_idx.erase(del_id);
        t->rows[(size_t)del_idx] = {};
        t->rows[(size_t)del_idx].deleted = true;
        t->free_rows.push_back((size_t)del_idx);
        t->gen++;
        index_on_row_delete(*t, prev_gen, (size_t)del_idx);
        cur->deleted = true;
        cur->deleted_pos = del_pos;
        cur->after_last = false;
        cur->seek_miss = false;
        cur->range_active = false;
        cur->deleted_rowid = del_id;
        if (!cur->is_temp) {
            for (auto &ckv : g_cursors) {
                EseCursor *oc = ckv.second.get();
                if (oc == cur || oc->is_temp ||
                    oc->db_key != cur->db_key || oc->table_key != cur->table_key)
                    continue;
                EseInstance *oc_inst = nullptr;
                if (!find_session(oc->sesid, &oc_inst) || oc_inst != inst) continue;
                if (!oc->deleted && oc->row_index == del_idx) {
                    oc->deleted = true;
                    oc->deleted_pos = del_pos;
                    oc->after_last = false;
                    oc->deleted_rowid = del_id;
                }
            }
        }
        if (db) {
            mark_db_dirty(db);
            if (ses->tx_marks.empty()) save_db = std::move(db_sp);
        }
        break;
    }
    db_lk.unlock();
    return save_db ? save_and_flush_dbs({ save_db }, true) : JET_errSuccess;
}

static WINAPI LONG tt_JetMove(ULONG_PTR sesid, ULONG_PTR tableid, LONG cRow, ULONG grbit)
{
    (void)grbit;
    tt::SysvScopedRdLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *ses = find_session(sesid, &inst);
    if (!ses) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid)
        return JET_errInvalidTableId;
    EseCursor *cur = cit->second.get();
    tt::SysvScopedLock clk(cur->cur_mu);
    TableData *t = resolve_cursor_table(cur, inst);
    if (!t) return JET_errInvalidTableId;
    if (cRow == 0) return cursor_row_err(cur, t);
    const IndexDef *idx = active_index(*t, cur);
    const auto &ic = get_index_order(*t, idx);
    if (ic.empty()) {
        cur->row_index = -1;
        cur->deleted = false;
        cur->seek_miss = false;
        cur->range_active = false;
        cur->after_last = (cRow > 0 && cRow != JET_MoveFirst_);
        return JET_errNoCurrentRecord;
    }
    int64_t n = (int64_t)ic.size();
    if (cRow == JET_MoveFirst_) {
        cur->row_index = (int64_t)ic.first();
        cur->deleted = false;
        cur->after_last = false;
        cur->seek_miss = false;
        cur->range_active = false;
        return JET_errSuccess;
    }
    if (cRow == JET_MoveLast_) {
        cur->row_index = (int64_t)ic.last();
        cur->deleted = false;
        cur->after_last = false;
        cur->seek_miss = false;
        cur->range_active = false;
        return JET_errSuccess;
    }
    int64_t target_pos;
    if (cur->deleted) {
        target_pos = (cRow > 0) ? (cur->deleted_pos + (int64_t)cRow - 1) : (cur->deleted_pos + (int64_t)cRow);
    } else if (cur->seek_miss) {
        if (cRow > 0) {
            int64_t first_gt = n;
            if (idx && !idx->cols.empty()) {
                auto [r, u] = ic.lower_bound([&](size_t ridx) {
                    return compare_row_to_key(*t, idx, t->rows[ridx], cur->seek_miss_key) <= 0;
                });
                (void)u;
                first_gt = (int64_t)r;
            } else {
                int64_t i = 0;
                for (size_t u = ic.first(); u != SIZE_MAX; u = ic.next(u), i++) {
                    if (compare_row_to_key(*t, idx, t->rows[u], cur->seek_miss_key) > 0) {
                        first_gt = i;
                        break;
                    }
                }
            }
            target_pos = first_gt + (int64_t)cRow - 1;
        } else {
            target_pos = -1;
        }
    } else if (cur->row_index < 0) {
        if (!cur->after_last)
            target_pos = (cRow > 0) ? ((int64_t)cRow - 1) : -1;
        else
            target_pos = (cRow < 0) ? (n + (int64_t)cRow) : n;
    } else {
        size_t cp = ic.rank((size_t)cur->row_index);
        int64_t cur_pos = (cp != SIZE_MAX) ? (int64_t)cp : -1;
        target_pos = (cur_pos < 0) ? (cRow > 0 ? n : -1) : (cur_pos + (int64_t)cRow);
    }
    cur->deleted = false;
    cur->seek_miss = false;
    if (target_pos < 0) {
        cur->row_index = -1;
        cur->after_last = false;
        cur->range_active = false;
        return JET_errNoCurrentRecord;
    }
    if (target_pos >= n) {
        cur->row_index = -1;
        cur->after_last = true;
        cur->range_active = false;
        return JET_errNoCurrentRecord;
    }
    int64_t new_row = (int64_t)ic.at((size_t)target_pos);
    if (cur->range_active && !row_in_cursor_range(*t, cur, t->rows[(size_t)new_row])) {
        cur->row_index = -1;
        cur->after_last = (cRow > 0);
        cur->range_active = false;
        return JET_errNoCurrentRecord;
    }
    cur->row_index = new_row;
    cur->after_last = false;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetRetrieveColumn(ULONG_PTR sesid, ULONG_PTR tableid, ULONG columnid,
                                        void *pvData, ULONG cbData, ULONG *pcbActual, ULONG grbit, JET_RETINFO_ *pretinfo)
{
    if (cbData && (!pvData || !tt_mem_writable(pvData, cbData)))
        return JET_errInvalidParameter;
    if (pcbActual && !tt_mem_writable(pcbActual, sizeof(*pcbActual)))
        return JET_errInvalidParameter;
    ULONG ib_lv = 0;
    ULONG itag = 1;
    if (pretinfo) {
        if (!tt_mem_readable(pretinfo, sizeof(*pretinfo)) || pretinfo->cbStruct < sizeof(*pretinfo))
            return JET_errInvalidParameter;
        ib_lv = pretinfo->ibLongValue;
        if (pretinfo->itagSequence) itag = pretinfo->itagSequence;
    }

    ULONG out_actual = 0;
    bool set_actual = false;
    std::vector<BYTE> out_data;
    LONG rc = JET_errSuccess;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid)
            return JET_errInvalidTableId;
        EseCursor *cur = cit->second.get();
        tt::SysvScopedLock clk(cur->cur_mu);
        TableData *t = resolve_cursor_table(cur, inst);
        if (!t) return JET_errInvalidTableId;
        ColumnDef *col = find_col_by_id(*t, columnid);
        if (!col) return JET_errColumnNotFound;

        const RowData *row = nullptr;
        if ((grbit & JET_bitRetrieveCopy_) && cur->update_prepared) {
            row = &cur->update_buf;
        } else {
            if (LONG ce = cursor_row_err(cur, t)) return ce;
            row = &t->rows[(size_t)cur->row_index];
        }

        const SharedBytes *val = nullptr;
        if (col->grbit & JET_bitColumnMultiValued_) {
            auto mit = row->multi_values.find(columnid);
            if (mit != row->multi_values.end() && itag >= 1 && itag <= mit->second.size()) {
                val = &mit->second[itag - 1];
            } else if (itag == 1) {
                auto vit = row->values.find(columnid);
                if (vit != row->values.end()) val = &vit->second;
                else if (col->has_default) val = &col->default_val;
            }
            if (!val) {
                set_actual = true;
                out_actual = 0;
                rc = JET_wrnColumnNull;
            }
        } else {
            auto vit = row->values.find(columnid);
            if (vit != row->values.end()) {
                val = &vit->second;
            } else if (col->has_default) {
                val = &col->default_val;
            } else {
                set_actual = true;
                out_actual = 0;
                rc = JET_wrnColumnNull;
            }
        }
        if (val) {
            set_actual = true;
            if (ib_lv >= val->size()) {
                out_actual = 0;
                rc = JET_errSuccess;
            } else {
                ULONG avail = (ULONG)(val->size() - ib_lv);
                out_actual = avail;
                ULONG to_copy = std::min(avail, cbData);
                if (to_copy && pvData) {
                    if (!tt::try_vec_grow(out_data, to_copy)) return JET_errOutOfMemory;
                    out_data.assign(val->data() + ib_lv, val->data() + ib_lv + to_copy);
                }
                rc = (cbData < avail) ? JET_wrnBufferTruncated : JET_errSuccess;
            }
        }
    }
    if (set_actual && pcbActual) *pcbActual = out_actual;
    if (!out_data.empty()) memcpy(pvData, out_data.data(), out_data.size());
    return rc;
}

static WINAPI LONG tt_JetGetTableColumnInfoW(ULONG_PTR sesid, ULONG_PTR tableid, const WCHAR *szColumnName,
                                             void *pvResult, ULONG cbMax, ULONG InfoLevel)
{
    if (!pvResult || !cbMax || !tt_mem_writable(pvResult, cbMax))
        return JET_errInvalidParameter;
    bool colid_ok = false, cname_ok = false;
    ULONG in_cid = 0;
    std::string in_cname;
    if (InfoLevel == JET_ColInfoByColid_) {
        colid_ok = szColumnName && tt_mem_readable(szColumnName, sizeof(ULONG));
        if (colid_ok) memcpy(&in_cid, szColumnName, sizeof(ULONG));
    } else if (InfoLevel == JET_ColInfo_ || InfoLevel == JET_ColInfoBase_) {
        cname_ok = read_jet_wstr(szColumnName, in_cname, 65536);
    }

    if (InfoLevel == JET_ColInfo_ || InfoLevel == JET_ColInfoByColid_) {
        JET_COLUMNDEF_ def = {};
        {
            tt::SysvScopedRdLock lk(g_ese_lock);
            EseInstance *inst = nullptr;
            EseSession *ses = find_session(sesid, &inst);
            if (!ses) return JET_errInvalidSesid;
            auto cit = g_cursors.find(tableid);
            if (cit == g_cursors.end() || cit->second->sesid != sesid)
                return JET_errInvalidTableId;
            EseCursor *cur = cit->second.get();
            TableData *t = resolve_cursor_table(cur, inst);
            if (!t) return JET_errInvalidTableId;
            if (cbMax < sizeof(JET_COLUMNDEF_)) return JET_errBufferTooSmall;
            ColumnDef *col = nullptr;
            if (InfoLevel == JET_ColInfoByColid_) {
                if (!colid_ok) return JET_errInvalidParameter;
                col = find_col_by_id(*t, in_cid);
            } else {
                if (!cname_ok) return JET_errInvalidParameter;
                col = find_col_by_name(*t, in_cname);
            }
            if (!col) return JET_errColumnNotFound;
            def.cbStruct = sizeof(def);
            def.columnid = col->columnid;
            def.coltyp   = col->coltyp;
            def.wCountry = col->wCountry;
            def.langid   = col->langid;
            def.cp       = col->cp;
            def.wCollate = col->wCollate;
            def.cbMax    = col->cbMax;
            def.grbit    = col->grbit;
            if (!cur->read_only) def.grbit |= JET_bitColumnUpdatable_;
        }
        memcpy(pvResult, &def, sizeof(def));
        return JET_errSuccess;
    }
    if (InfoLevel == JET_ColInfoBase_) {
        JET_COLUMNBASE_W_ base = {};
        {
            tt::SysvScopedRdLock lk(g_ese_lock);
            EseInstance *inst = nullptr;
            EseSession *ses = find_session(sesid, &inst);
            if (!ses) return JET_errInvalidSesid;
            auto cit = g_cursors.find(tableid);
            if (cit == g_cursors.end() || cit->second->sesid != sesid)
                return JET_errInvalidTableId;
            EseCursor *cur = cit->second.get();
            TableData *t = resolve_cursor_table(cur, inst);
            if (!t) return JET_errInvalidTableId;
            if (cbMax < sizeof(JET_COLUMNBASE_W_)) return JET_errInvalidBufferSize;
            if (!cname_ok) return JET_errInvalidParameter;
            ColumnDef *col = find_col_by_name(*t, in_cname);
            if (!col) return JET_errColumnNotFound;
            base.cbStruct = sizeof(base);
            base.columnid = col->columnid;
            base.coltyp   = col->coltyp;
            base.wCountry = col->wCountry;
            base.langid   = col->langid;
            base.cp       = col->cp;
            base.cbMax    = col->cbMax;
            base.grbit    = col->grbit;
            write_wstr_fixed(base.szBaseTableName, 256, t->name);
            write_wstr_fixed(base.szBaseColumnName, 256, col->name);
        }
        memcpy(pvResult, &base, sizeof(base));
        return JET_errSuccess;
    }
    if (InfoLevel == JET_ColInfoList_) {
        JET_COLUMNLIST_ list = {};
        {
            tt::SysvScopedWrLock lk(g_ese_lock);
            EseInstance *inst = nullptr;
            EseSession *ses = find_session(sesid, &inst);
            if (!ses) return JET_errInvalidSesid;
            auto cit = g_cursors.find(tableid);
            if (cit == g_cursors.end() || cit->second->sesid != sesid)
                return JET_errInvalidTableId;
            EseCursor *cur = cit->second.get();
            TableData *t = resolve_cursor_table(cur, inst);
            if (!t) return JET_errInvalidTableId;
            if (cbMax < sizeof(JET_COLUMNLIST_)) return JET_errInvalidBufferSize;
            std::unique_ptr<EseCursor> tmp(new (std::nothrow) EseCursor());
            if (!tmp || !tmp->temp_table.columns.try_reserve(14u) ||
                !tt::try_vec_grow(tmp->temp_table.rows, t->columns.size()))
                return JET_errOutOfMemory;
            tmp->sesid = sesid;
            tmp->is_temp = true;
            tmp->temp_table.name = "$ColumnList";
            /* Define standard metadata columns */
            bool meta_ok = true;
            auto add_meta_col = [&](const char *n, ULONG ct, ULONG mx) -> ULONG {
                if (!meta_ok) return 0;
                ColumnDef mc;
                size_t nlen = strlen(n);
                if (!tt::try_str_reserve(mc.name, nlen)) { meta_ok = false; return 0; }
                mc.name.assign(n, nlen);
                ULONG cid = tmp->temp_table.next_colid++;
                mc.columnid = cid;
                mc.coltyp = ct;
                mc.cbMax = mx;
                if (!tmp->temp_table.columns.try_push_back(std::move(mc))) { meta_ok = false; return 0; }
                return cid;
            };
            ULONG c_ord  = add_meta_col("PresentationOrder", JET_coltypLong_, 4);
            ULONG c_name = add_meta_col("ColumnName", JET_coltypText_, 512);
            ULONG c_id   = add_meta_col("ColumnId", JET_coltypLong_, 4);
            ULONG c_typ  = add_meta_col("ColTyp", JET_coltypLong_, 4);
            ULONG c_ctry = add_meta_col("Country", JET_coltypShort_, 2);
            ULONG c_lang = add_meta_col("Langid", JET_coltypShort_, 2);
            ULONG c_cp   = add_meta_col("Cp", JET_coltypShort_, 2);
            ULONG c_coll = add_meta_col("Collate", JET_coltypShort_, 2);
            ULONG c_max  = add_meta_col("cbMax", JET_coltypLong_, 4);
            ULONG c_grb  = add_meta_col("grbit", JET_coltypLong_, 4);
            ULONG c_def  = add_meta_col("Default", JET_coltypBinary_, 255);
            ULONG c_btbl = add_meta_col("BaseTableName", JET_coltypText_, 512);
            ULONG c_bcol = add_meta_col("BaseColumnName", JET_coltypText_, 512);
            ULONG c_defn = add_meta_col("DefinitionName", JET_coltypText_, 512);
            if (!meta_ok) return JET_errOutOfMemory;

            auto push_val = [](RowData &r, ULONG cid, SharedBytes &&sb) -> bool {
                if (!ese_map_node_oom_ok(r.values)) return false;
                r.values.emplace(cid, std::move(sb));
                return true;
            };
            auto push_u32 = [&](RowData &r, ULONG cid, ULONG v) -> bool {
                BYTE b[4]; memcpy(b, &v, 4);
                SharedBytes sb;
                return sb.try_assign(b, 4) && push_val(r, cid, std::move(sb));
            };
            auto push_u16 = [&](RowData &r, ULONG cid, WORD v) -> bool {
                BYTE b[2]; memcpy(b, &v, 2);
                SharedBytes sb;
                return sb.try_assign(b, 2) && push_val(r, cid, std::move(sb));
            };
            auto push_ws = [&](RowData &r, ULONG cid, const std::string &s) -> bool {
                WCHAR *w = tt_a2w(s.c_str(), -1, 65001);
                if (!w) return s.empty();
                size_t bytes = tt_wcslen(w) * sizeof(WCHAR);
                SharedBytes sb;
                bool ok = sb.try_assign(w, bytes);
                free(w);
                return ok && push_val(r, cid, std::move(sb));
            };
            for (size_t i = 0; i < t->columns.size(); i++) {
                const ColumnDef &col = t->columns[i];
                RowData r;
                r.id = tmp->temp_table.next_rowid++;
                if (!push_u32(r, c_ord, (ULONG)i) ||
                    !push_ws(r, c_name, col.name) ||
                    !push_u32(r, c_id, col.columnid) ||
                    !push_u32(r, c_typ, col.coltyp) ||
                    !push_u16(r, c_ctry, col.wCountry) ||
                    !push_u16(r, c_lang, col.langid) ||
                    !push_u16(r, c_cp, col.cp) ||
                    !push_u16(r, c_coll, col.wCollate) ||
                    !push_u32(r, c_max, col.cbMax) ||
                    !push_u32(r, c_grb, col.grbit) ||
                    !push_ws(r, c_btbl, t->name) ||
                    !push_ws(r, c_bcol, col.name) ||
                    !push_ws(r, c_defn, col.name))
                    return JET_errOutOfMemory;
                if (col.has_default) {
                    if (!ese_map_node_oom_ok(r.values)) return JET_errOutOfMemory;
                    r.values.emplace(c_def, col.default_val);
                }
                if (!tt::try_hash_insert_probe(tmp->temp_table.rowid_to_idx)) return JET_errOutOfMemory;
                tmp->temp_table.rowid_to_idx[r.id] = tmp->temp_table.rows.size();
                tmp->temp_table.rows.push_back(std::move(r));
            }
            if (!ese_map_node_oom_ok(g_cursors)) return JET_errOutOfMemory;
            tmp->handle = g_next_tbl++;
            tmp->row_index = tmp->temp_table.rows.empty() ? -1 : 0;
            ULONG_PTR th = tmp->handle;
            ULONG nrec = (ULONG)tmp->temp_table.rows.size();
            g_cursors.emplace(th, std::move(tmp));

            list.cbStruct = sizeof(list);
            list.tableid = th;
            list.cRecord = nrec;
            list.columnidPresentationOrder = c_ord;
            list.columnidcolumnname = c_name;
            list.columnidcolumnid = c_id;
            list.columnidcoltyp = c_typ;
            list.columnidCountry = c_ctry;
            list.columnidLangid = c_lang;
            list.columnidCp = c_cp;
            list.columnidCollate = c_coll;
            list.columnidcbMax = c_max;
            list.columnidgrbit = c_grb;
            list.columnidDefault = c_def;
            list.columnidBaseTableName = c_btbl;
            list.columnidBaseColumnName = c_bcol;
            list.columnidDefinitionName = c_defn;
        }
        memcpy(pvResult, &list, sizeof(list));
        return JET_errSuccess;
    }
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid)
            return JET_errInvalidTableId;
        if (!resolve_cursor_table(cit->second.get(), inst)) return JET_errInvalidTableId;
    }
    return JET_errInvalidParameter;
}

/* ================================================================== Full ESE API Surface (304 exports -> 336/336) */

namespace {
struct A2WOpt {
    WCHAR *buf = nullptr;
    bool invalid = false;
    explicit A2WOpt(const char *s)
    {
        if (!s) return;
        size_t len = 0;
        if (!tt_peek_len(s, &len) || len > (size_t)INT_MAX) {
            invalid = true;
            return;
        }
        buf = tt_acp2w(s, (int)len);
        if (!buf) invalid = true;
    }
    ~A2WOpt() { free(buf); }
    const WCHAR *get() const { return buf; }
};
} // anonymous namespace

/* ---- ANSI / Neutral wrappers for core W APIs ---- */

static WINAPI LONG tt_JetCreateInstance2W(ULONG_PTR *pinstance, const WCHAR *szInstanceName, const WCHAR *szDisplayName, ULONG grbit)
{
    (void)grbit;
    size_t tmp = 0;
    if (szDisplayName && !tt_peek_len(szDisplayName, &tmp)) return JET_errInvalidParameter;
    return tt_JetCreateInstanceW(pinstance, szInstanceName);
}
static WINAPI LONG tt_JetCreateInstance2A(ULONG_PTR *pinstance, const char *szInstanceName, const char *szDisplayName, ULONG grbit)
{
    (void)grbit;
    A2WOpt n(szInstanceName), d(szDisplayName);
    if (n.invalid || d.invalid) return JET_errInvalidParameter;
    return tt_JetCreateInstanceW(pinstance, n.get());
}

static WINAPI LONG tt_JetSetSystemParameterA(ULONG_PTR *pinstance, ULONG_PTR sesid, ULONG paramid, ULONG_PTR lParam, const char *szParam)
{
    A2WOpt w(szParam);
    if (w.invalid) return JET_errInvalidParameter;
    return tt_JetSetSystemParameterW(pinstance, sesid, paramid, lParam, w.get());
}

static WINAPI LONG tt_JetGetSystemParameterA(ULONG_PTR instance, ULONG_PTR sesid, ULONG paramid, ULONG_PTR *plParam, char *szParam, ULONG cbMax)
{
    (void)sesid;
    bool want_sz = szParam && cbMax != 0;
    ULONG_PTR num_val = 0;
    std::string str_val;
    LONG r = ese_get_sys_param_raw(instance, paramid, plParam, &num_val, szParam, cbMax, want_sz, &str_val);
    if (r < 0) return r;
    if (plParam && !tt_poke_copy(plParam, &num_val, sizeof(num_val))) return JET_errInvalidParameter;
    if (want_sz) {
        std::u16string ws;
        std::string as;
        if (!tt_utf8_to_u16(str_val, ws) || !tt_u16_to_acp(ws, as)) return JET_errOutOfMemory;
        size_t max_chars = (size_t)cbMax - 1u;
        size_t copy = std::min(as.size(), max_chars);
        char nul = 0;
        if ((copy && !tt_poke_copy(szParam, as.data(), copy)) ||
            !tt_poke_copy(szParam + copy, &nul, 1u))
            return JET_errInvalidParameter;
        if (as.size() > max_chars) return JET_wrnBufferTruncated;
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetInit3W(ULONG_PTR *pinstance, void *prstInfo, ULONG grbit)
{
    (void)prstInfo;
    return tt_JetInit2(pinstance, grbit);
}
static WINAPI LONG tt_JetInit3A(ULONG_PTR *pinstance, void *prstInfo, ULONG grbit)
{
    (void)prstInfo;
    return tt_JetInit2(pinstance, grbit);
}

static WINAPI LONG tt_JetEnableMultiInstanceW(void *psetsysparam, ULONG csetsysparam, ULONG *pcsetsucceed)
{
    (void)psetsysparam; (void)csetsysparam;
    if (pcsetsucceed) {
        if (!tt_mem_writable(pcsetsucceed, sizeof(ULONG))) return JET_errInvalidParameter;
        *pcsetsucceed = csetsysparam;
    }
    return JET_errSuccess;
}
static WINAPI LONG tt_JetEnableMultiInstanceA(void *psetsysparam, ULONG csetsysparam, ULONG *pcsetsucceed)
{
    return tt_JetEnableMultiInstanceW(psetsysparam, csetsysparam, pcsetsucceed);
}

static WINAPI LONG tt_JetGetInstanceInfoW(ULONG *pcInstanceInfo, void **paInstanceInfo)
{
    if (!pcInstanceInfo || !paInstanceInfo ||
        !tt_mem_writable(pcInstanceInfo, sizeof(ULONG)) ||
        !tt_mem_writable(paInstanceInfo, sizeof(void *))) return JET_errInvalidParameter;
    *pcInstanceInfo = 0;
    *paInstanceInfo = nullptr;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetGetInstanceInfoA(ULONG *pcInstanceInfo, void **paInstanceInfo)
{
    return tt_JetGetInstanceInfoW(pcInstanceInfo, paInstanceInfo);
}

static WINAPI LONG tt_JetGetInstanceMiscInfo(ULONG_PTR instance, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    (void)infoLevel;
    if (!pvResult || !cbMax || !tt_mem_writable(pvResult, cbMax)) return JET_errInvalidParameter;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        if (!find_instance(instance)) return JET_errInvalidInstance;
    }
    memset(pvResult, 0, cbMax);
    return JET_errSuccess;
}

static WINAPI LONG tt_JetGetVersion(ULONG_PTR sesid, ULONG *pwVersion)
{
    if (!pwVersion || !tt_mem_writable(pwVersion, sizeof(ULONG))) return JET_errInvalidParameter;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
    }
    *pwVersion = 0x00000620u; /* ESE version */
    return JET_errSuccess;
}

static WINAPI LONG tt_JetBeginSessionA(ULONG_PTR instance, ULONG_PTR *psesid, const char *szUserName, const char *szPassword)
{
    A2WOpt u(szUserName), p(szPassword);
    if (u.invalid || p.invalid) return JET_errInvalidParameter;
    return tt_JetBeginSessionW(instance, psesid, u.get(), p.get());
}

static WINAPI LONG tt_JetDupSession(ULONG_PTR sesid, ULONG_PTR *psesid)
{
    if (!psesid || !tt_mem_writable(psesid, sizeof(ULONG_PTR))) return JET_errInvalidParameter;
    ULONG_PTR zero = 0;
    if (!tt_poke(psesid, zero)) return JET_errInvalidParameter;
    std::unique_ptr<EseSession> ns(new (std::nothrow) EseSession());
    if (!ns) return JET_errOutOfMemory;
    EseSession *raw = ns.get();
    ULONG_PTR h = 0;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseSession *src = find_session(sesid);
        if (!src) return JET_errInvalidSesid;
        if (!tt::try_str_reserve(ns->user, src->user.size()))
            return JET_errOutOfMemory;
        ns->user = src->user;
        for (const auto &kv : src->open_dbs) {
            std::string kcopy;
            if (!tt::try_str_reserve(kcopy, kv.second.size()) ||
                !tt::try_alloc_probe(sizeof(decltype(ns->open_dbs)::value_type) + sizeof(void *) * 4u + 64u))
                return JET_errOutOfMemory;
            kcopy = kv.second;
            ns->open_dbs.emplace(kv.first, std::move(kcopy));
        }
        if (!tt::try_alloc_probe(sizeof(decltype(g_sessions)::value_type) + sizeof(void *) * 4u + 64u))
            return JET_errOutOfMemory;
        ns->handle = g_next_ses++;
        ns->inst_handle = src->inst_handle;
        ns->next_dbid = src->next_dbid;
        h = ns->handle;
        g_sessions.emplace(h, std::move(ns));
    }
    if (!tt_poke(psesid, h)) {
        std::unique_ptr<EseSession> drop;
        {
            tt::SysvScopedWrLock lk(g_ese_lock);
            auto it = g_sessions.find(h);
            if (it != g_sessions.end() && it->second.get() == raw) {
                drop = std::move(it->second);
                g_sessions.erase(it);
            }
        }
        return JET_errInvalidParameter;
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetSetSessionContext(ULONG_PTR sesid, ULONG_PTR ulContext)
{
    tt::SysvScopedWrLock lk(g_ese_lock);
    EseSession *s = find_session(sesid);
    if (!s) return JET_errInvalidSesid;
    s->context = ulContext;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetResetSessionContext(ULONG_PTR sesid)
{
    tt::SysvScopedWrLock lk(g_ese_lock);
    EseSession *s = find_session(sesid);
    if (!s) return JET_errInvalidSesid;
    s->context = 0;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetGetSessionInfo(ULONG_PTR sesid, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    (void)infoLevel;
    if (!pvResult || !cbMax || !tt_mem_writable(pvResult, cbMax)) return JET_errInvalidParameter;
    ULONG level = 0;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        EseSession *s = find_session(sesid);
        if (!s) return JET_errInvalidSesid;
        level = (ULONG)s->tx_marks.size();
    }
    memset(pvResult, 0, cbMax);
    if (cbMax >= sizeof(ULONG))
        memcpy(pvResult, &level, sizeof(ULONG));
    return JET_errSuccess;
}

static WINAPI LONG tt_JetBeginTransaction2(ULONG_PTR sesid, ULONG grbit)
{
    (void)grbit;
    return tt_JetBeginTransaction(sesid);
}

static WINAPI LONG tt_JetPrepareToCommitTransaction(ULONG_PTR sesid, const void *pvData, ULONG cbData, ULONG grbit)
{
    (void)grbit;
    if (cbData && (!pvData || !tt_mem_readable(pvData, cbData))) return JET_errInvalidParameter;
    tt::SysvScopedWrLock lk(g_ese_lock);
    EseSession *s = find_session(sesid);
    if (!s) return JET_errInvalidSesid;
    if (s->tx_marks.empty()) return JET_errNotInTransaction;
    return JET_errSuccess;
}

/* ---- Database A / streaming / size / info APIs ---- */

static WINAPI LONG tt_JetCreateDatabaseA(ULONG_PTR sesid, const char *szFilename, const char *szConnect, ULONG *pdbid, ULONG grbit)
{
    A2WOpt f(szFilename), c(szConnect);
    if (f.invalid || c.invalid) return JET_errInvalidParameter;
    return tt_JetCreateDatabaseW(sesid, f.get(), c.get(), pdbid, grbit);
}
static WINAPI LONG tt_JetCreateDatabase2A(ULONG_PTR sesid, const char *szFilename, ULONG cpgMax, ULONG *pdbid, ULONG grbit)
{
    A2WOpt f(szFilename);
    if (f.invalid) return JET_errInvalidParameter;
    return tt_JetCreateDatabase2W(sesid, f.get(), cpgMax, pdbid, grbit);
}
static WINAPI LONG tt_JetCreateDatabaseWithStreamingW(ULONG_PTR sesid, const WCHAR *szFilename, const WCHAR *szSLV, const WCHAR *szSLVRoot, ULONG cpgMax, ULONG *pdbid, ULONG grbit)
{
    size_t tmp = 0;
    if ((szSLV && !tt_peek_len(szSLV, &tmp)) || (szSLVRoot && !tt_peek_len(szSLVRoot, &tmp)))
        return JET_errInvalidParameter;
    return tt_JetCreateDatabase2W(sesid, szFilename, cpgMax, pdbid, grbit);
}
static WINAPI LONG tt_JetCreateDatabaseWithStreamingA(ULONG_PTR sesid, const char *szFilename, const char *szSLV, const char *szSLVRoot, ULONG cpgMax, ULONG *pdbid, ULONG grbit)
{
    A2WOpt s1(szSLV), s2(szSLVRoot);
    if (s1.invalid || s2.invalid) return JET_errInvalidParameter;
    return tt_JetCreateDatabase2A(sesid, szFilename, cpgMax, pdbid, grbit);
}
static WINAPI LONG tt_JetAttachDatabaseA(ULONG_PTR sesid, const char *szFilename, ULONG grbit)
{
    A2WOpt f(szFilename);
    if (f.invalid) return JET_errInvalidParameter;
    return tt_JetAttachDatabaseW(sesid, f.get(), grbit);
}
static WINAPI LONG tt_JetAttachDatabase2A(ULONG_PTR sesid, const char *szFilename, ULONG cpgMax, ULONG grbit)
{
    A2WOpt f(szFilename);
    if (f.invalid) return JET_errInvalidParameter;
    return tt_JetAttachDatabase2W(sesid, f.get(), cpgMax, grbit);
}
static WINAPI LONG tt_JetAttachDatabaseWithStreamingW(ULONG_PTR sesid, const WCHAR *szFilename, const WCHAR *szSLV, const WCHAR *szSLVRoot, ULONG cpgMax, ULONG grbit)
{
    size_t tmp = 0;
    if ((szSLV && !tt_peek_len(szSLV, &tmp)) || (szSLVRoot && !tt_peek_len(szSLVRoot, &tmp)))
        return JET_errInvalidParameter;
    return tt_JetAttachDatabase2W(sesid, szFilename, cpgMax, grbit);
}
static WINAPI LONG tt_JetAttachDatabaseWithStreamingA(ULONG_PTR sesid, const char *szFilename, const char *szSLV, const char *szSLVRoot, ULONG cpgMax, ULONG grbit)
{
    A2WOpt s1(szSLV), s2(szSLVRoot);
    if (s1.invalid || s2.invalid) return JET_errInvalidParameter;
    return tt_JetAttachDatabase2A(sesid, szFilename, cpgMax, grbit);
}
static WINAPI LONG tt_JetDetachDatabaseA(ULONG_PTR sesid, const char *szFilename)
{
    A2WOpt f(szFilename);
    if (f.invalid) return JET_errInvalidParameter;
    return tt_JetDetachDatabaseW(sesid, f.get());
}
static WINAPI LONG tt_JetDetachDatabase2W(ULONG_PTR sesid, const WCHAR *szFilename, ULONG grbit)
{
    (void)grbit;
    return tt_JetDetachDatabaseW(sesid, szFilename);
}
static WINAPI LONG tt_JetDetachDatabase2A(ULONG_PTR sesid, const char *szFilename, ULONG grbit)
{
    (void)grbit;
    return tt_JetDetachDatabaseA(sesid, szFilename);
}
static WINAPI LONG tt_JetOpenDatabaseA(ULONG_PTR sesid, const char *szFilename, const char *szConnect, ULONG *pdbid, ULONG grbit)
{
    A2WOpt f(szFilename), c(szConnect);
    if (f.invalid || c.invalid) return JET_errInvalidParameter;
    return tt_JetOpenDatabaseW(sesid, f.get(), c.get(), pdbid, grbit);
}

static WINAPI LONG tt_JetGetMaxDatabaseSize(ULONG_PTR sesid, ULONG dbid, ULONG *pcpg, ULONG grbit)
{
    (void)grbit;
    if (!pcpg || !tt_mem_writable(pcpg, sizeof(ULONG))) return JET_errInvalidParameter;
    ULONG max_p = 0;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *s = find_session(sesid, &inst);
        if (!s || !inst) return JET_errInvalidSesid;
        auto it = s->open_dbs.find(dbid);
        if (it == s->open_dbs.end()) return JET_errInvalidDatabaseId;
        auto dit = inst->databases.find(it->second);
        if (dit == inst->databases.end()) return JET_errInvalidDatabaseId;
        max_p = dit->second->max_pages;
    }
    *pcpg = max_p;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetSetMaxDatabaseSize(ULONG_PTR sesid, ULONG dbid, ULONG cpg, ULONG grbit)
{
    (void)grbit;
    tt::SysvScopedWrLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *s = find_session(sesid, &inst);
    if (!s || !inst) return JET_errInvalidSesid;
    auto it = s->open_dbs.find(dbid);
    if (it == s->open_dbs.end()) return JET_errInvalidDatabaseId;
    auto dit = inst->databases.find(it->second);
    if (dit == inst->databases.end()) return JET_errInvalidDatabaseId;
    dit->second->max_pages = cpg;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetGrowDatabase(ULONG_PTR sesid, ULONG dbid, ULONG cpg, ULONG *pcpgReal)
{
    if (pcpgReal && !tt_mem_writable(pcpgReal, sizeof(ULONG))) return JET_errInvalidParameter;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *s = find_session(sesid, &inst);
        if (!s || !inst) return JET_errInvalidSesid;
        if (!s->open_dbs.count(dbid)) return JET_errInvalidDatabaseId;
    }
    if (pcpgReal) *pcpgReal = cpg;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetSetDatabaseSizeW(ULONG_PTR sesid, const WCHAR *szDatabaseName, ULONG cpg, ULONG *pcpgReal)
{
    if (!szDatabaseName || !tt_mem_readable(szDatabaseName, sizeof(WCHAR))) return JET_errInvalidParameter;
    if (pcpgReal && !tt_mem_writable(pcpgReal, sizeof(ULONG))) return JET_errInvalidParameter;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
    }
    if (pcpgReal) *pcpgReal = cpg;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetSetDatabaseSizeA(ULONG_PTR sesid, const char *szDatabaseName, ULONG cpg, ULONG *pcpgReal)
{
    A2WOpt d(szDatabaseName);
    if (d.invalid) return JET_errInvalidParameter;
    return tt_JetSetDatabaseSizeW(sesid, d.get(), cpg, pcpgReal);
}

static WINAPI LONG tt_JetGetDatabaseInfoW(ULONG_PTR sesid, ULONG dbid, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    if (!pvResult || !cbMax || !tt_mem_writable(pvResult, cbMax)) return JET_errInvalidParameter;
    std::string db_path;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *s = find_session(sesid, &inst);
        if (!s || !inst) return JET_errInvalidSesid;
        auto it = s->open_dbs.find(dbid);
        if (it == s->open_dbs.end()) return JET_errInvalidDatabaseId;
        if (infoLevel == 0 /* JET_DbInfoFilename */) db_path = it->second;
    }
    memset(pvResult, 0, cbMax);
    if (infoLevel == 0 /* JET_DbInfoFilename */) {
        WCHAR *w = tt_a2w(db_path.c_str(), -1, 65001);
        if (w) {
            size_t bytes = (tt_wcslen(w) + 1) * sizeof(WCHAR);
            if (bytes > cbMax) { free(w); return JET_errBufferTooSmall; }
            memcpy(pvResult, w, bytes);
            free(w);
        }
    } else if (cbMax >= sizeof(ULONG)) {
        ULONG val = (infoLevel == 10 /* JET_DbInfoPageSize */) ? 8192u : 1u;
        memcpy(pvResult, &val, sizeof(ULONG));
    }
    return JET_errSuccess;
}
static WINAPI LONG tt_JetGetDatabaseInfoA(ULONG_PTR sesid, ULONG dbid, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    if (!pvResult || !cbMax || !tt_mem_writable(pvResult, cbMax)) return JET_errInvalidParameter;
    std::string db_path;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *s = find_session(sesid, &inst);
        if (!s || !inst) return JET_errInvalidSesid;
        auto it = s->open_dbs.find(dbid);
        if (it == s->open_dbs.end()) return JET_errInvalidDatabaseId;
        if (infoLevel == 0 /* JET_DbInfoFilename */) db_path = it->second;
    }
    memset(pvResult, 0, cbMax);
    if (infoLevel == 0 /* JET_DbInfoFilename */) {
        std::string acp = tt_u16_to_acp(tt_utf8_to_u16(db_path));
        if (acp.size() + 1 > cbMax) return JET_errBufferTooSmall;
        memcpy(pvResult, acp.c_str(), acp.size() + 1);
    } else if (cbMax >= sizeof(ULONG)) {
        ULONG val = (infoLevel == 10 /* JET_DbInfoPageSize */) ? 8192u : 1u;
        memcpy(pvResult, &val, sizeof(ULONG));
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetGetDatabaseFileInfoW(const WCHAR *szDatabaseName, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    if (!szDatabaseName || !tt_mem_readable(szDatabaseName, sizeof(WCHAR)) ||
        !pvResult || !cbMax || !tt_mem_writable(pvResult, cbMax)) return JET_errInvalidParameter;
    memset(pvResult, 0, cbMax);
    if (cbMax >= sizeof(ULONG)) {
        ULONG val = (infoLevel == 10 /* JET_DbInfoPageSize */) ? 8192u : 0u;
        memcpy(pvResult, &val, sizeof(ULONG));
    }
    return JET_errSuccess;
}
static WINAPI LONG tt_JetGetDatabaseFileInfoA(const char *szDatabaseName, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    A2WOpt d(szDatabaseName);
    if (d.invalid) return JET_errInvalidParameter;
    return tt_JetGetDatabaseFileInfoW(d.get(), pvResult, cbMax, infoLevel);
}

/* ---- Table, Column & Index APIs ---- */

static WINAPI LONG tt_JetCreateTableA(ULONG_PTR sesid, ULONG dbid, const char *szTableName, ULONG lPages, ULONG lDensity, ULONG_PTR *ptableid)
{
    A2WOpt t(szTableName);
    if (t.invalid) return JET_errInvalidParameter;
    return tt_JetCreateTableW(sesid, dbid, t.get(), lPages, lDensity, ptableid);
}
static WINAPI LONG tt_JetDeleteTableA(ULONG_PTR sesid, ULONG dbid, const char *szTableName)
{
    A2WOpt t(szTableName);
    if (t.invalid) return JET_errInvalidParameter;
    return tt_JetDeleteTableW(sesid, dbid, t.get());
}
static WINAPI LONG tt_JetOpenTableA(ULONG_PTR sesid, ULONG dbid, const char *szTableName, const void *pvParams, ULONG cbParams, ULONG grbit, ULONG_PTR *ptableid)
{
    A2WOpt t(szTableName);
    if (t.invalid) return JET_errInvalidParameter;
    return tt_JetOpenTableW(sesid, dbid, t.get(), pvParams, cbParams, grbit, ptableid);
}
static WINAPI LONG tt_JetAddColumnA(ULONG_PTR sesid, ULONG_PTR tableid, const char *szColumnName,
    const JET_COLUMNDEF_ *pcolumndef, const void *pvDefault, ULONG cbDefault, ULONG *pcolumnid)
{
    A2WOpt c(szColumnName);
    if (c.invalid) return JET_errInvalidParameter;
    return tt_JetAddColumnW(sesid, tableid, c.get(), pcolumndef, pvDefault, cbDefault, pcolumnid);
}
static WINAPI LONG tt_JetGetTableColumnInfoA(ULONG_PTR sesid, ULONG_PTR tableid, const char *szColumnName,
    void *pvResult, ULONG cbMax, ULONG InfoLevel)
{
    if (InfoLevel == JET_ColInfoByColid_) {
        if (!szColumnName || !tt_mem_readable(szColumnName, sizeof(ULONG))) return JET_errInvalidParameter;
        return tt_JetGetTableColumnInfoW(sesid, tableid, (const WCHAR *)szColumnName, pvResult, cbMax, InfoLevel);
    }
    A2WOpt c(szColumnName);
    if (c.invalid) return JET_errInvalidParameter;
    if (InfoLevel == JET_ColInfoBase_) {
        if (!pvResult || cbMax < sizeof(JET_COLUMNBASE_A_) || !tt_mem_writable(pvResult, sizeof(JET_COLUMNBASE_A_)))
            return JET_errInvalidBufferSize;
        JET_COLUMNBASE_W_ bw = {};
        LONG r = tt_JetGetTableColumnInfoW(sesid, tableid, c.get(), &bw, sizeof(bw), InfoLevel);
        if (r != JET_errSuccess) return r;
        JET_COLUMNBASE_A_ ba = {};
        ba.cbStruct = sizeof(ba);
        ba.columnid = bw.columnid;
        ba.coltyp = bw.coltyp;
        ba.wCountry = bw.wCountry;
        ba.langid = bw.langid;
        ba.cp = bw.cp;
        ba.wFiller = bw.wFiller;
        ba.cbMax = bw.cbMax;
        ba.grbit = bw.grbit;
        tt::A8 bt(bw.szBaseTableName), bc(bw.szBaseColumnName);
        if (bt.c_str()) { strncpy(ba.szBaseTableName, bt.c_str(), sizeof(ba.szBaseTableName) - 1); ba.szBaseTableName[sizeof(ba.szBaseTableName) - 1] = 0; }
        if (bc.c_str()) { strncpy(ba.szBaseColumnName, bc.c_str(), sizeof(ba.szBaseColumnName) - 1); ba.szBaseColumnName[sizeof(ba.szBaseColumnName) - 1] = 0; }
        memcpy(pvResult, &ba, sizeof(ba));
        return JET_errSuccess;
    }
    return tt_JetGetTableColumnInfoW(sesid, tableid, c.get(), pvResult, cbMax, InfoLevel);
}

static WINAPI LONG tt_JetRenameTableW(ULONG_PTR sesid, ULONG dbid, const WCHAR *szName, const WCHAR *szNameNew)
{
    std::string old_name_s, new_name;
    if (!read_jet_wstr(szName, old_name_s) || !read_jet_wstr(szNameNew, new_name))
        return JET_errInvalidParameter;
    std::string old_k = to_lower_ascii(old_name_s);
    std::string new_k = to_lower_ascii(new_name);
    if (old_k.empty() || new_k.empty()) return JET_errInvalidParameter;
    DbMutLock db_lk(peek_db_by_id(sesid, dbid));
    for (;;) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *s = find_session(sesid, &inst);
        if (!s || !inst) return JET_errInvalidSesid;
        auto it = s->open_dbs.find(dbid);
        if (it == s->open_dbs.end()) return JET_errInvalidDatabaseId;
        auto dit = inst->databases.find(it->second);
        if (dit == inst->databases.end()) return JET_errInvalidDatabaseId;
        if (dit->second.get() != db_lk.db.get()) {
            EseRef<DatabaseData> next_db = dit->second;
            lk.unlock();
            db_lk.lock(std::move(next_db));
            continue;
        }
        if (dit->second->read_only) return JET_errPermissionDenied;
        auto tit = dit->second->tables.find(old_k);
        if (tit == dit->second->tables.end()) return JET_errObjectNotFound;
        if (old_k != new_k && dit->second->tables.count(new_k)) return JET_errTableDuplicate;
        std::string new_name_copy, new_k_copy;
        if (!ese_try_copy_str(new_name_copy, new_name) || !ese_try_copy_str(new_k_copy, new_k))
            return JET_errOutOfMemory;
        bool in_tx = !s->tx_marks.empty();
        TxUndoEntry u;
        if (in_tx) {
            u.kind = TxUndoEntry::TABLE_RENAME;
            if (!ese_try_copy_str(u.db_key, it->second) || !ese_try_copy_str(u.table_key, old_k) ||
                !ese_try_copy_str(u.aux_key, new_k) || !ese_try_copy_str(u.old_str, tit->second.name) ||
                !tt::try_vec_grow(s->tx_undo, s->tx_undo.size() + 1u))
                return JET_errOutOfMemory;
        }
        auto nh = dit->second->tables.extract(tit);
        nh.key() = std::move(new_k_copy);
        nh.mapped().name = std::move(new_name_copy);
        dit->second->tables.insert(std::move(nh));
        if (in_tx) s->tx_undo.push_back(std::move(u));
        mark_db_dirty(dit->second.get());
        return JET_errSuccess;
    }
}
static WINAPI LONG tt_JetRenameTableA(ULONG_PTR sesid, ULONG dbid, const char *szName, const char *szNameNew)
{
    A2WOpt o(szName), n(szNameNew);
    if (o.invalid || n.invalid) return JET_errInvalidParameter;
    return tt_JetRenameTableW(sesid, dbid, o.get(), n.get());
}

static WINAPI LONG tt_JetDeleteColumn2W(ULONG_PTR sesid, ULONG_PTR tableid, const WCHAR *szColumnName, ULONG grbit)
{
    (void)grbit;
    std::string col_s;
    if (!read_jet_wstr(szColumnName, col_s)) return JET_errInvalidParameter;
    DbMutLock db_lk(peek_db_by_cursor(sesid, tableid));
    for (;;) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses || !inst) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        if (cit->second->read_only) return JET_errPermissionDenied;
        DatabaseData *db = nullptr;
        EseRef<DatabaseData> db_sp;
        TableData *t = resolve_cursor_table(cit->second.get(), inst, &db, &db_sp);
        if (!t) return JET_errInvalidTableId;
        if (db != db_lk.db.get()) {
            lk.unlock();
            db_lk.lock(std::move(db_sp));
            continue;
        }
        for (auto it = t->columns.begin(); it != t->columns.end(); ++it) {
            if (ese_ascii_ieq(it->name, col_s)) {
                if (db && !ses->tx_marks.empty()) {
                    std::unique_ptr<TableData> old_tbl(new (std::nothrow) TableData());
                    TxUndoEntry u;
                    u.kind = TxUndoEntry::TABLE_SNAPSHOT;
                    if (!old_tbl || !ese_try_copy_table(*t, *old_tbl) ||
                        !ese_try_copy_str(u.db_key, cit->second->db_key) ||
                        !ese_try_copy_str(u.table_key, cit->second->table_key) ||
                        !tt::try_vec_grow(ses->tx_undo, ses->tx_undo.size() + 1u))
                        return JET_errOutOfMemory;
                    u.old_table = std::move(old_tbl);
                    ses->tx_undo.push_back(std::move(u));
                }
                ULONG cid = it->columnid;
                t->columns.erase(it);
                for (auto &row : t->rows) if (!row.deleted) row.values.erase(cid);
                t->gen++;
                if (db) mark_db_dirty(db);
                return JET_errSuccess;
            }
        }
        return JET_errColumnNotFound;
    }
}
static WINAPI LONG tt_JetDeleteColumn2A(ULONG_PTR sesid, ULONG_PTR tableid, const char *szColumnName, ULONG grbit)
{
    A2WOpt c(szColumnName);
    if (c.invalid) return JET_errInvalidParameter;
    return tt_JetDeleteColumn2W(sesid, tableid, c.get(), grbit);
}
static WINAPI LONG tt_JetDeleteColumnW(ULONG_PTR sesid, ULONG_PTR tableid, const WCHAR *szColumnName)
{
    return tt_JetDeleteColumn2W(sesid, tableid, szColumnName, 0);
}
static WINAPI LONG tt_JetDeleteColumnA(ULONG_PTR sesid, ULONG_PTR tableid, const char *szColumnName)
{
    return tt_JetDeleteColumn2A(sesid, tableid, szColumnName, 0);
}

static WINAPI LONG tt_JetRenameColumnW(ULONG_PTR sesid, ULONG_PTR tableid, const WCHAR *szName, const WCHAR *szNameNew, ULONG grbit)
{
    (void)grbit;
    std::string old_name_s, new_name;
    if (!read_jet_wstr(szName, old_name_s) || !read_jet_wstr(szNameNew, new_name))
        return JET_errInvalidParameter;
    DbMutLock db_lk(peek_db_by_cursor(sesid, tableid));
    for (;;) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses || !inst) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        if (cit->second->read_only) return JET_errPermissionDenied;
        DatabaseData *db = nullptr;
        EseRef<DatabaseData> db_sp;
        TableData *t = resolve_cursor_table(cit->second.get(), inst, &db, &db_sp);
        if (!t) return JET_errInvalidTableId;
        if (db != db_lk.db.get()) {
            lk.unlock();
            db_lk.lock(std::move(db_sp));
            continue;
        }
        size_t target_idx = SIZE_MAX;
        for (size_t i = 0; i < t->columns.size(); i++) {
            if (ese_ascii_ieq(t->columns[i].name, old_name_s)) target_idx = i;
            else if (ese_ascii_ieq(t->columns[i].name, new_name)) return JET_errColumnDuplicate;
        }
        if (target_idx == SIZE_MAX) return JET_errColumnNotFound;
        std::string new_name_copy;
        if (!ese_try_copy_str(new_name_copy, new_name)) return JET_errOutOfMemory;
        if (db && !ses->tx_marks.empty()) {
            TxUndoEntry u;
            u.kind = TxUndoEntry::COL_RENAME;
            if (!ese_try_copy_str(u.db_key, cit->second->db_key) ||
                !ese_try_copy_str(u.table_key, cit->second->table_key) ||
                !tt::try_vec_grow(ses->tx_undo, ses->tx_undo.size() + 1u))
                return JET_errOutOfMemory;
            u.idx = target_idx;
            u.ulong_val = t->columns[target_idx].columnid;
            u.old_str = std::move(t->columns[target_idx].name);
            ses->tx_undo.push_back(std::move(u));
        }
        t->columns[target_idx].name = std::move(new_name_copy);
        if (db) mark_db_dirty(db);
        return JET_errSuccess;
    }
}
static WINAPI LONG tt_JetRenameColumnA(ULONG_PTR sesid, ULONG_PTR tableid, const char *szName, const char *szNameNew, ULONG grbit)
{
    A2WOpt o(szName), n(szNameNew);
    if (o.invalid || n.invalid) return JET_errInvalidParameter;
    return tt_JetRenameColumnW(sesid, tableid, o.get(), n.get(), grbit);
}

static WINAPI LONG tt_JetSetColumnDefaultValueW(ULONG_PTR sesid, ULONG dbid, const WCHAR *szTableName,
    const WCHAR *szColumnName, const void *pvData, ULONG cbData, ULONG grbit)
{
    (void)grbit;
    std::string tbl_s, col_s;
    if (!read_jet_wstr(szTableName, tbl_s) || !read_jet_wstr(szColumnName, col_s))
        return JET_errInvalidParameter;
    if (cbData && (!pvData || !tt_mem_readable(pvData, cbData))) return JET_errInvalidParameter;
    std::string tk = to_lower_ascii(tbl_s);
    SharedBytes def_bytes;
    if (cbData) {
        LONG perr = def_bytes.try_peek_assign(pvData, cbData);
        if (perr < 0) return perr;
    }
    DbMutLock db_lk(peek_db_by_id(sesid, dbid));
    for (;;) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *s = find_session(sesid, &inst);
        if (!s || !inst) return JET_errInvalidSesid;
        auto it = s->open_dbs.find(dbid);
        if (it == s->open_dbs.end()) return JET_errInvalidDatabaseId;
        auto dit = inst->databases.find(it->second);
        if (dit == inst->databases.end()) return JET_errInvalidDatabaseId;
        if (dit->second.get() != db_lk.db.get()) {
            EseRef<DatabaseData> next_db = dit->second;
            lk.unlock();
            db_lk.lock(std::move(next_db));
            continue;
        }
        if (dit->second->read_only) return JET_errPermissionDenied;
        auto tit = dit->second->tables.find(tk);
        if (tit == dit->second->tables.end()) return JET_errObjectNotFound;
        for (size_t ci = 0; ci < tit->second.columns.size(); ci++) {
            auto &col = tit->second.columns[ci];
            if (ese_ascii_ieq(col.name, col_s)) {
                if (!s->tx_marks.empty()) {
                    TxUndoEntry u;
                    u.kind = TxUndoEntry::COL_DEFAULT;
                    if (!ese_try_copy_str(u.db_key, it->second) || !ese_try_copy_str(u.table_key, tk) ||
                        !tt::try_vec_grow(s->tx_undo, s->tx_undo.size() + 1u))
                        return JET_errOutOfMemory;
                    u.idx = ci;
                    u.ulong_val = col.columnid;
                    u.flag = col.has_default;
                    u.bytes = col.default_val;
                    s->tx_undo.push_back(std::move(u));
                }
                if (cbData) {
                    col.has_default = true;
                    col.default_val = std::move(def_bytes);
                } else {
                    col.has_default = false;
                    col.default_val.clear();
                }
                tit->second.gen++;
                mark_db_dirty(dit->second.get());
                return JET_errSuccess;
            }
        }
        return JET_errColumnNotFound;
    }
}
static WINAPI LONG tt_JetSetColumnDefaultValueA(ULONG_PTR sesid, ULONG dbid, const char *szTableName,
    const char *szColumnName, const void *pvData, ULONG cbData, ULONG grbit)
{
    A2WOpt t(szTableName), c(szColumnName);
    if (t.invalid || c.invalid) return JET_errInvalidParameter;
    return tt_JetSetColumnDefaultValueW(sesid, dbid, t.get(), c.get(), pvData, cbData, grbit);
}

static WINAPI LONG tt_JetCreateIndexW(ULONG_PTR sesid, ULONG_PTR tableid, const WCHAR *szIndexName,
    ULONG grbit, const WCHAR *szKey, ULONG cbKey, ULONG lDensity)
{
    (void)lDensity;
    if (!szIndexName) return JET_errInvalidName;
    std::string name;
    if (!read_jet_wstr(szIndexName, name)) return JET_errInvalidParameter;
    if (cbKey && (!szKey || !tt_mem_readable(szKey, cbKey))) return JET_errInvalidParameter;
    std::string key = to_lower_ascii(name);
    if (key.empty()) return JET_errInvalidName;

    std::vector<std::pair<std::string, bool>> parsed_cols;
    if (szKey && cbKey >= sizeof(WCHAR)) {
        size_t nchars = cbKey / sizeof(WCHAR);
        std::vector<WCHAR> ksnap;
        if (!tt::try_vec_grow(ksnap, nchars)) return JET_errOutOfMemory;
        ksnap.resize(nchars);
        if (!tt_peek_copy(ksnap.data(), szKey, nchars * sizeof(WCHAR))) return JET_errInvalidParameter;
        size_t pos = 0;
        while (pos < nchars && ksnap[pos] != 0) {
            size_t start = pos;
            while (pos < nchars && ksnap[pos] != 0) pos++;
            bool desc = false;
            if (start < pos && (ksnap[start] == u'+' || ksnap[start] == u'-')) {
                desc = (ksnap[start] == u'-');
                start++;
            }
            std::string colname;
            if (!tt_u16_to_utf8(ksnap.data() + start, pos - start, colname)) return JET_errOutOfMemory;
            if (!colname.empty()) {
                if (!tt::try_vec_grow(parsed_cols, parsed_cols.size() + 1u)) return JET_errOutOfMemory;
                parsed_cols.push_back({ std::move(colname), desc });
            }
            if (pos < nchars) pos++;
        }
    }

    DbMutLock db_lk(peek_db_by_cursor(sesid, tableid));
    for (;;) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses || !inst) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        if (cit->second->read_only) return JET_errPermissionDenied;
        DatabaseData *db = nullptr;
        EseRef<DatabaseData> db_sp;
        TableData *t = resolve_cursor_table(cit->second.get(), inst, &db, &db_sp);
        if (!t) return JET_errInvalidTableId;
        if (db != db_lk.db.get()) {
            lk.unlock();
            db_lk.lock(std::move(db_sp));
            continue;
        }

        std::vector<IndexCol> icols;
        if (!tt::try_vec_grow(icols, parsed_cols.size())) return JET_errOutOfMemory;
        for (const auto &pc : parsed_cols) {
            ColumnDef *c = find_col_by_name(*t, pc.first);
            if (!c) return JET_errColumnNotFound;
            icols.push_back({ c->columnid, pc.second });
        }
        if (t->indexes.count(key)) return JET_errIndexDuplicate;

        IndexDef def;
        std::string key_copy, prim_copy;
        if (!ese_try_copy_str(def.name, name) || !ese_try_copy_str(key_copy, key) ||
            ((grbit & JET_bitIndexPrimary_) && !ese_try_copy_str(prim_copy, key)))
            return JET_errOutOfMemory;
        bool in_tx = db && !ses->tx_marks.empty();
        TxUndoEntry u;
        if (in_tx) {
            u.kind = TxUndoEntry::INDEX_CREATE;
            if (!ese_try_copy_str(u.db_key, cit->second->db_key) ||
                !ese_try_copy_str(u.table_key, cit->second->table_key) ||
                !ese_try_copy_str(u.aux_key, key) ||
                !ese_try_copy_str(u.old_str, t->primary_index) ||
                !tt::try_vec_grow(ses->tx_undo, ses->tx_undo.size() + 1u))
                return JET_errOutOfMemory;
        }
        if (!ese_map_node_oom_ok(t->indexes)) return JET_errOutOfMemory;
        if (in_tx) ses->tx_undo.push_back(std::move(u));
        def.grbit = grbit;
        def.cols = std::move(icols);
        t->indexes.emplace(std::move(key_copy), std::move(def));
        if (grbit & JET_bitIndexPrimary_) t->primary_index = std::move(prim_copy);
        t->gen++;
        if (db) mark_db_dirty(db);
        return JET_errSuccess;
    }
}
static WINAPI LONG tt_JetCreateIndexA(ULONG_PTR sesid, ULONG_PTR tableid, const char *szIndexName,
    ULONG grbit, const char *szKey, ULONG cbKey, ULONG lDensity)
{
    A2WOpt n(szIndexName);
    if (n.invalid) return JET_errInvalidParameter;
    std::u16string wkey;
    if (cbKey) {
        if (!szKey || !tt_mem_readable(szKey, cbKey)) return JET_errInvalidParameter;
        std::string akey;
        if (!tt::try_str_reset_resize(akey, cbKey)) return JET_errOutOfMemory;
        if (!tt_peek_copy(&akey[0], szKey, cbKey)) return JET_errInvalidParameter;
        if (!tt_acp_to_u16(akey, wkey)) return JET_errOutOfMemory;
    }
    if (wkey.size() > (size_t)(UINT32_MAX / sizeof(WCHAR))) return JET_errOutOfMemory;
    return tt_JetCreateIndexW(sesid, tableid, n.get(), grbit, wkey.empty() ? nullptr : (const WCHAR *)wkey.data(),
                              (ULONG)(wkey.size() * sizeof(WCHAR)), lDensity);
}
static WINAPI LONG tt_JetCreateIndex2W(ULONG_PTR sesid, ULONG_PTR tableid, void *pindexcreate, ULONG cIndexCreate)
{
    if (cIndexCreate && (!pindexcreate || !tt_mem_readable(pindexcreate, sizeof(ULONG)))) return JET_errInvalidParameter;
    tt::SysvScopedWrLock lk(g_ese_lock);
    if (!find_session(sesid)) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetCreateIndex2A(ULONG_PTR sesid, ULONG_PTR tableid, void *pindexcreate, ULONG cIndexCreate)
{
    return tt_JetCreateIndex2W(sesid, tableid, pindexcreate, cIndexCreate);
}
static WINAPI LONG tt_JetCreateIndex3W(ULONG_PTR sesid, ULONG_PTR tableid, void *pindexcreate, ULONG cIndexCreate)
{
    return tt_JetCreateIndex2W(sesid, tableid, pindexcreate, cIndexCreate);
}
static WINAPI LONG tt_JetCreateIndex3A(ULONG_PTR sesid, ULONG_PTR tableid, void *pindexcreate, ULONG cIndexCreate)
{
    return tt_JetCreateIndex2W(sesid, tableid, pindexcreate, cIndexCreate);
}

static WINAPI LONG tt_JetDeleteIndexW(ULONG_PTR sesid, ULONG_PTR tableid, const WCHAR *szIndexName)
{
    if (!szIndexName) return JET_errInvalidName;
    std::string idx_s;
    if (!read_jet_wstr(szIndexName, idx_s)) return JET_errInvalidParameter;
    std::string key = to_lower_ascii(idx_s);
    if (key.empty()) return JET_errInvalidName;
    DbMutLock db_lk(peek_db_by_cursor(sesid, tableid));
    for (;;) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses || !inst) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        if (cit->second->read_only) return JET_errPermissionDenied;
        DatabaseData *db = nullptr;
        EseRef<DatabaseData> db_sp;
        TableData *t = resolve_cursor_table(cit->second.get(), inst, &db, &db_sp);
        if (!t) return JET_errInvalidTableId;
        if (db != db_lk.db.get()) {
            lk.unlock();
            db_lk.lock(std::move(db_sp));
            continue;
        }
        auto iit = t->indexes.find(key);
        if (iit == t->indexes.end()) return JET_errIndexNotFound;
        if (db && !ses->tx_marks.empty()) {
            TxUndoEntry u;
            u.kind = TxUndoEntry::INDEX_DELETE;
            if (!ese_try_copy_str(u.db_key, cit->second->db_key) ||
                !ese_try_copy_str(u.table_key, cit->second->table_key) ||
                !ese_try_copy_str(u.aux_key, key) ||
                !ese_try_copy_str(u.old_str, t->primary_index) ||
                !tt::try_vec_grow(ses->tx_undo, ses->tx_undo.size() + 1u))
                return JET_errOutOfMemory;
            u.old_index = std::move(iit->second);
            ses->tx_undo.push_back(std::move(u));
        }
        t->indexes.erase(iit);
        if (t->primary_index == key) t->primary_index.clear();
        t->gen++;
        if (db) mark_db_dirty(db);
        return JET_errSuccess;
    }
}
static WINAPI LONG tt_JetDeleteIndexA(ULONG_PTR sesid, ULONG_PTR tableid, const char *szIndexName)
{
    A2WOpt n(szIndexName);
    if (n.invalid) return JET_errInvalidParameter;
    return tt_JetDeleteIndexW(sesid, tableid, n.get());
}

static WINAPI LONG tt_JetCreateTableColumnIndexW(ULONG_PTR sesid, ULONG dbid, void *ptablecreate)
{
    if (!ptablecreate || !tt_mem_readable(ptablecreate, sizeof(ULONG) + sizeof(void *))) return JET_errInvalidParameter;
    tt::SysvScopedWrLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *s = find_session(sesid, &inst);
    if (!s || !inst) return JET_errInvalidSesid;
    if (!s->open_dbs.count(dbid)) return JET_errInvalidDatabaseId;
    return JET_errFeatureNotAvailable;
}
static WINAPI LONG tt_JetCreateTableColumnIndexA(ULONG_PTR sesid, ULONG dbid, void *ptablecreate) { return tt_JetCreateTableColumnIndexW(sesid, dbid, ptablecreate); }
static WINAPI LONG tt_JetCreateTableColumnIndex2W(ULONG_PTR sesid, ULONG dbid, void *ptablecreate) { return tt_JetCreateTableColumnIndexW(sesid, dbid, ptablecreate); }
static WINAPI LONG tt_JetCreateTableColumnIndex2A(ULONG_PTR sesid, ULONG dbid, void *ptablecreate) { return tt_JetCreateTableColumnIndexW(sesid, dbid, ptablecreate); }
static WINAPI LONG tt_JetCreateTableColumnIndex3W(ULONG_PTR sesid, ULONG dbid, void *ptablecreate) { return tt_JetCreateTableColumnIndexW(sesid, dbid, ptablecreate); }
static WINAPI LONG tt_JetCreateTableColumnIndex3A(ULONG_PTR sesid, ULONG dbid, void *ptablecreate) { return tt_JetCreateTableColumnIndexW(sesid, dbid, ptablecreate); }

static WINAPI LONG tt_JetSetCurrentIndex4W(ULONG_PTR sesid, ULONG_PTR tableid, const WCHAR *szIndexName, void *pindexid, ULONG grbit, ULONG itagSequence)
{
    (void)pindexid; (void)grbit; (void)itagSequence;
    std::string idx_name;
    if (szIndexName && !read_jet_wstr(szIndexName, idx_name)) return JET_errInvalidParameter;
    std::string idx_key = idx_name.empty() ? std::string() : to_lower_ascii(idx_name);
    tt::SysvScopedRdLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    if (!find_session(sesid, &inst) || !inst) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    EseCursor *cur = cit->second.get();
    tt::SysvScopedLock clk(cur->cur_mu);
    TableData *t = resolve_cursor_table(cur, inst);
    if (!t) return JET_errInvalidTableId;
    if (idx_name.empty()) {
        cur->current_index.clear();
    } else {
        auto it = t->indexes.find(idx_key);
        if (it == t->indexes.end()) return JET_errIndexNotFound;
        if (!tt::try_str_reserve(cur->current_index, it->second.name.size())) return JET_errOutOfMemory;
        cur->current_index = it->second.name;
    }
    cur->deleted = false;
    cur->after_last = false;
    cur->seek_miss = false;
    cur->range_active = false;
    const auto &ic = get_index_order(*t, active_index(*t, cur));
    cur->row_index = ic.empty() ? -1 : (int64_t)ic.first();
    return JET_errSuccess;
}
static WINAPI LONG tt_JetSetCurrentIndex4A(ULONG_PTR sesid, ULONG_PTR tableid, const char *szIndexName, void *pindexid, ULONG grbit, ULONG itagSequence)
{
    A2WOpt n(szIndexName);
    if (n.invalid) return JET_errInvalidParameter;
    return tt_JetSetCurrentIndex4W(sesid, tableid, n.get(), pindexid, grbit, itagSequence);
}
static WINAPI LONG tt_JetSetCurrentIndex3W(ULONG_PTR sesid, ULONG_PTR tableid, const WCHAR *szIndexName, ULONG grbit, ULONG itagSequence)
{
    return tt_JetSetCurrentIndex4W(sesid, tableid, szIndexName, nullptr, grbit, itagSequence);
}
static WINAPI LONG tt_JetSetCurrentIndex3A(ULONG_PTR sesid, ULONG_PTR tableid, const char *szIndexName, ULONG grbit, ULONG itagSequence)
{
    return tt_JetSetCurrentIndex4A(sesid, tableid, szIndexName, nullptr, grbit, itagSequence);
}
static WINAPI LONG tt_JetSetCurrentIndex2W(ULONG_PTR sesid, ULONG_PTR tableid, const WCHAR *szIndexName, ULONG grbit)
{
    return tt_JetSetCurrentIndex4W(sesid, tableid, szIndexName, nullptr, grbit, 1);
}
static WINAPI LONG tt_JetSetCurrentIndex2A(ULONG_PTR sesid, ULONG_PTR tableid, const char *szIndexName, ULONG grbit)
{
    return tt_JetSetCurrentIndex4A(sesid, tableid, szIndexName, nullptr, grbit, 1);
}
static WINAPI LONG tt_JetSetCurrentIndexW(ULONG_PTR sesid, ULONG_PTR tableid, const WCHAR *szIndexName)
{
    return tt_JetSetCurrentIndex4W(sesid, tableid, szIndexName, nullptr, 0, 1);
}
static WINAPI LONG tt_JetSetCurrentIndexA(ULONG_PTR sesid, ULONG_PTR tableid, const char *szIndexName)
{
    return tt_JetSetCurrentIndex4A(sesid, tableid, szIndexName, nullptr, 0, 1);
}

static WINAPI LONG tt_JetGetCurrentIndexW(ULONG_PTR sesid, ULONG_PTR tableid, WCHAR *szIndexName, ULONG cbMax)
{
    if (!szIndexName || !cbMax || !tt_mem_writable(szIndexName, cbMax)) return JET_errInvalidParameter;
    std::string idx_name;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        tt::SysvScopedLock clk(cit->second->cur_mu);
        if (!tt::try_str_reserve(idx_name, cit->second->current_index.size())) return JET_errOutOfMemory;
        idx_name = cit->second->current_index;
    }
    WCHAR *w = tt_a2w(idx_name.c_str(), -1, 65001);
    if (!w) return JET_errOutOfMemory;
    size_t bytes = (tt_wcslen(w) + 1) * sizeof(WCHAR);
    if (bytes > cbMax) { free(w); return JET_errBufferTooSmall; }
    bool ok = tt_poke_copy(szIndexName, w, bytes);
    free(w);
    return ok ? JET_errSuccess : JET_errInvalidParameter;
}
static WINAPI LONG tt_JetGetCurrentIndexA(ULONG_PTR sesid, ULONG_PTR tableid, char *szIndexName, ULONG cbMax)
{
    if (!szIndexName || !cbMax || !tt_mem_writable(szIndexName, cbMax)) return JET_errInvalidParameter;
    std::string idx_name;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        tt::SysvScopedLock clk(cit->second->cur_mu);
        if (!tt::try_str_reserve(idx_name, cit->second->current_index.size())) return JET_errOutOfMemory;
        idx_name = cit->second->current_index;
    }
    std::string acp = tt_u16_to_acp(tt_utf8_to_u16(idx_name));
    if (acp.size() + 1 > cbMax) return JET_errBufferTooSmall;
    return tt_poke_copy(szIndexName, acp.c_str(), acp.size() + 1) ? JET_errSuccess : JET_errInvalidParameter;
}

/* ---- Cursor, Temp Table, Multi-Column, Bookmark, Key & Position APIs ---- */

static WINAPI LONG tt_JetDupCursor(ULONG_PTR sesid, ULONG_PTR tableid, ULONG_PTR *ptableid, ULONG grbit)
{
    (void)grbit;
    if (!ptableid || !tt_mem_writable(ptableid, sizeof(ULONG_PTR))) return JET_errInvalidParameter;
    *ptableid = 0;
    ULONG_PTR h = 0;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        std::unique_ptr<EseCursor> nc(new (std::nothrow) EseCursor());
        if (!nc || !ese_try_copy_str(nc->db_key, cit->second->db_key) ||
            !ese_try_copy_str(nc->table_key, cit->second->table_key) ||
            !tt::try_vec_grow(nc->seek_miss_key, cit->second->seek_miss_key.size()) ||
            !ese_try_copy_str(nc->current_index, cit->second->current_index) ||
            (cit->second->is_temp && !ese_try_copy_table(cit->second->temp_table, nc->temp_table)) ||
            !ese_map_node_oom_ok(g_cursors))
            return JET_errOutOfMemory;
        nc->handle = g_next_tbl++;
        nc->sesid = sesid;
        nc->dbid = cit->second->dbid;
        nc->is_temp = cit->second->is_temp;
        nc->read_only = cit->second->read_only;
        nc->row_index = cit->second->row_index;
        nc->deleted_pos = cit->second->deleted_pos;
        nc->deleted = cit->second->deleted;
        nc->after_last = cit->second->after_last;
        nc->seek_miss = cit->second->seek_miss;
        nc->seek_miss_key = cit->second->seek_miss_key;
        nc->deleted_rowid = cit->second->deleted_rowid;
        h = nc->handle;
        g_cursors.emplace(h, std::move(nc));
    }
    if (!tt_poke(ptableid, h)) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        g_cursors.erase(h);
        return JET_errInvalidParameter;
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetOpenTempTable3(ULONG_PTR sesid, const JET_COLUMNDEF_ *prgcolumndef, ULONG ccolumn,
    void *pidxunicode, ULONG grbit, ULONG_PTR *ptableid, ULONG *prgcolumnid)
{
    (void)pidxunicode; (void)grbit;
    if (!ptableid || !tt_mem_writable(ptableid, sizeof(ULONG_PTR))) return JET_errInvalidParameter;
    *ptableid = 0;
    tt::TryBuf defs_tb, cids_tb;
    if (ccolumn) {
        size_t def_bytes = 0, id_bytes = 0;
        if (!prgcolumndef || !prgcolumnid ||
            !tt::checked_mul((size_t)ccolumn, sizeof(JET_COLUMNDEF_), &def_bytes) ||
            !tt::checked_mul((size_t)ccolumn, sizeof(ULONG), &id_bytes) ||
            !tt_mem_readable(prgcolumndef, def_bytes) ||
            !tt_mem_writable(prgcolumnid, id_bytes)) return JET_errInvalidParameter;
        BYTE chunk[2048];
        for (size_t off = 0; off < def_bytes; ) {
            size_t take = def_bytes - off < sizeof(chunk) ? def_bytes - off : sizeof(chunk);
            if (!tt_peek_copy(chunk, (const BYTE *)prgcolumndef + off, take)) return JET_errInvalidParameter;
            if (!defs_tb.append(chunk, take)) return JET_errOutOfMemory;
            off += take;
        }
    }
    const auto *defs = ccolumn ? reinterpret_cast<const JET_COLUMNDEF_ *>(defs_tb.data()) : nullptr;
    std::unique_ptr<EseCursor> tmp(new (std::nothrow) EseCursor());
    if (!tmp) return JET_errOutOfMemory;
    tmp->sesid = sesid;
    tmp->is_temp = true;
    tmp->temp_table.name = "$temp";
    if (ccolumn && !tmp->temp_table.columns.try_reserve(ccolumn)) return JET_errOutOfMemory;
    for (ULONG i = 0; i < ccolumn; i++) {
        ColumnDef cd;
        cd.name = "col" + std::to_string(i);
        cd.columnid = tmp->temp_table.next_colid++;
        cd.coltyp = defs[i].coltyp;
        cd.wCountry = defs[i].wCountry;
        cd.langid = defs[i].langid;
        cd.cp = defs[i].cp;
        cd.wCollate = defs[i].wCollate;
        cd.cbMax = defs[i].cbMax;
        cd.grbit = defs[i].grbit;
        if (!cids_tb.append(&cd.columnid, sizeof(ULONG)) ||
            !tmp->temp_table.columns.try_push_back(std::move(cd)))
            return JET_errOutOfMemory;
    }
    ULONG_PTR h = 0;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
        if (!ese_map_node_oom_ok(g_cursors)) return JET_errOutOfMemory;
        tmp->handle = g_next_tbl++;
        h = tmp->handle;
        g_cursors.emplace(h, std::move(tmp));
    }
    if (ccolumn && !tt_poke_copy(prgcolumnid, cids_tb.data(), cids_tb.size())) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        g_cursors.erase(h);
        return JET_errInvalidParameter;
    }
    if (!tt_poke(ptableid, h)) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        g_cursors.erase(h);
        return JET_errInvalidParameter;
    }
    return JET_errSuccess;
}
static WINAPI LONG tt_JetOpenTempTable2(ULONG_PTR sesid, const JET_COLUMNDEF_ *prgcolumndef, ULONG ccolumn,
    ULONG lcid, ULONG grbit, ULONG_PTR *ptableid, ULONG *prgcolumnid)
{
    (void)lcid;
    return tt_JetOpenTempTable3(sesid, prgcolumndef, ccolumn, nullptr, grbit, ptableid, prgcolumnid);
}
static WINAPI LONG tt_JetOpenTempTable(ULONG_PTR sesid, const JET_COLUMNDEF_ *prgcolumndef, ULONG ccolumn,
    ULONG grbit, ULONG_PTR *ptableid, ULONG *prgcolumnid)
{
    return tt_JetOpenTempTable3(sesid, prgcolumndef, ccolumn, nullptr, grbit, ptableid, prgcolumnid);
}
static WINAPI LONG tt_JetOpenTemporaryTable(ULONG_PTR sesid, void *popentemporarytable)
{
    if (!popentemporarytable || !tt_mem_writable(popentemporarytable, sizeof(ULONG))) return JET_errInvalidParameter;
    tt::SysvScopedWrLock lk(g_ese_lock);
    if (!find_session(sesid)) return JET_errInvalidSesid;
    return JET_errFeatureNotAvailable;
}

static WINAPI LONG tt_JetSetColumns(ULONG_PTR sesid, ULONG_PTR tableid, JET_SETCOLUMN_ *psetcolumn, ULONG csetcolumn)
{
    if (csetcolumn) {
        size_t bytes = 0;
        if (!psetcolumn || !tt::checked_mul((size_t)csetcolumn, sizeof(JET_SETCOLUMN_), &bytes) ||
            !tt_mem_writable(psetcolumn, bytes))
            return JET_errInvalidParameter;
    }
    LONG ret = JET_errSuccess;
    for (ULONG i = 0; i < csetcolumn; i++) {
        JET_SETINFO_ si = { sizeof(si), psetcolumn[i].ibLongValue, psetcolumn[i].itagSequence };
        LONG r = tt_JetSetColumn(sesid, tableid, psetcolumn[i].columnid, psetcolumn[i].pvData,
                                 psetcolumn[i].cbData, psetcolumn[i].grbit, &si);
        psetcolumn[i].err = r;
        if (r < 0 && ret >= 0) ret = r;
    }
    return ret;
}

static WINAPI LONG tt_JetRetrieveColumns(ULONG_PTR sesid, ULONG_PTR tableid, JET_RETRIEVECOLUMN_ *pretrievecolumn, ULONG cretrievecolumn)
{
    if (cretrievecolumn) {
        size_t bytes = 0;
        if (!pretrievecolumn || !tt::checked_mul((size_t)cretrievecolumn, sizeof(JET_RETRIEVECOLUMN_), &bytes) ||
            !tt_mem_writable(pretrievecolumn, bytes))
            return JET_errInvalidParameter;
    }
    LONG ret = JET_errSuccess;
    for (ULONG i = 0; i < cretrievecolumn; i++) {
        JET_RETINFO_ ri = { sizeof(ri), pretrievecolumn[i].ibLongValue, pretrievecolumn[i].itagSequence, 0 };
        ULONG actual = 0;
        LONG r = tt_JetRetrieveColumn(sesid, tableid, pretrievecolumn[i].columnid, pretrievecolumn[i].pvData,
                                      pretrievecolumn[i].cbData, &actual, pretrievecolumn[i].grbit, &ri);
        pretrievecolumn[i].cbActual = actual;
        pretrievecolumn[i].columnidNextTagged = ri.columnidNextTagged;
        pretrievecolumn[i].err = r;
        if (r < 0 && ret >= 0) ret = r;
        else if (r > 0 && ret == JET_errSuccess) ret = r;
    }
    return ret;
}

static WINAPI LONG tt_JetEnumerateColumns(ULONG_PTR sesid, ULONG_PTR tableid, ULONG cEnumColumnId, void *rgEnumColumnId,
    ULONG *pcEnumColumn, void **prgEnumColumn, void *pfnRealloc, void *pvReallocContext, ULONG cbDataMost, ULONG grbit)
{
    (void)cEnumColumnId; (void)rgEnumColumnId; (void)pfnRealloc; (void)pvReallocContext; (void)cbDataMost; (void)grbit;
    if (!pcEnumColumn || !prgEnumColumn || !tt_mem_writable(pcEnumColumn, sizeof(ULONG)) || !tt_mem_writable(prgEnumColumn, sizeof(void *)))
        return JET_errInvalidParameter;
    *pcEnumColumn = 0;
    *prgEnumColumn = nullptr;
    tt::SysvScopedRdLock lk(g_ese_lock);
    if (!find_session(sesid)) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetRetrieveTaggedColumnList(ULONG_PTR sesid, ULONG_PTR tableid, ULONG *pcColumns,
    void *pvData, ULONG cbDataMax, ULONG *pcbDataActual, ULONG grbit)
{
    (void)pvData; (void)cbDataMax; (void)grbit;
    if (pcColumns && !tt_mem_writable(pcColumns, sizeof(ULONG))) return JET_errInvalidParameter;
    if (pcbDataActual && !tt_mem_writable(pcbDataActual, sizeof(ULONG))) return JET_errInvalidParameter;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    }
    if (pcColumns) *pcColumns = 0;
    if (pcbDataActual) *pcbDataActual = 0;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetUpdate2(ULONG_PTR sesid, ULONG_PTR tableid, void *pvBookmark, ULONG cbBookmark, ULONG *pcbActual, ULONG grbit)
{
    (void)grbit;
    return tt_JetUpdate(sesid, tableid, pvBookmark, cbBookmark, pcbActual);
}

static WINAPI LONG tt_JetEscrowUpdate(ULONG_PTR sesid, ULONG_PTR tableid, ULONG columnid,
    void *pv, ULONG cbMax, void *pvOld, ULONG cbOldMax, ULONG *pcbOldActual, ULONG grbit)
{
    (void)grbit;
    if (!pv || cbMax != 4 || !tt_mem_readable(pv, 4)) return JET_errInvalidParameter;
    if (pvOld && cbOldMax && !tt_mem_writable(pvOld, cbOldMax)) return JET_errInvalidParameter;
    if (pcbOldActual && !tt_mem_writable(pcbOldActual, sizeof(ULONG))) return JET_errInvalidParameter;
    LONG delta = 0, cur_val = 0;
    memcpy(&delta, pv, 4);
    DbMutLock db_lk(peek_db_by_cursor(sesid, tableid));
    for (;;) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *ses = find_session(sesid, &inst);
        if (!ses || !inst) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        EseCursor *cur = cit->second.get();
        DatabaseData *db = nullptr;
        EseRef<DatabaseData> db_sp;
        TableData *t = resolve_cursor_table(cur, inst, &db, &db_sp);
        if (!t) return JET_errInvalidTableId;
        if (db != db_lk.db.get()) {
            lk.unlock();
            db_lk.lock(std::move(db_sp));
            continue;
        }
        ColumnDef *col = find_col_by_id(*t, columnid);
        if (!col) return JET_errColumnNotFound;
        if ((col->grbit & JET_bitColumnEscrowUpdate_) && ses->tx_marks.empty())
            return JET_errNotInTransaction;
        if (cur->read_only) return JET_errPermissionDenied;
        if (cur->seek_miss) {
            cur->seek_miss = false;
            cur->after_last = false;
            return JET_errRecordDeleted;
        }
        if (LONG ce = cursor_row_err(cur, t)) return ce;
        size_t row_idx = (size_t)cur->row_index;
        RowData &row = t->rows[row_idx];
        auto vit = row.values.find(columnid);
        if (vit != row.values.end() && vit->second.size() >= 4) memcpy(&cur_val, vit->second.data(), 4);
        else if (col->has_default && col->default_val.size() >= 4) memcpy(&cur_val, col->default_val.data(), 4);
        LONG next = cur_val + delta;
        BYTE b[4]; memcpy(b, &next, 4);
        SharedBytes nv;
        if (!nv.try_assign(b, 4)) return JET_errOutOfMemory;
        bool in_tx = db && !ses->tx_marks.empty();
        TxUndoEntry u;
        if (in_tx) {
            u.kind = TxUndoEntry::ROW_ESCROW;
            if (!ese_try_copy_str(u.db_key, cur->db_key) || !ese_try_copy_str(u.table_key, cur->table_key) ||
                !tt::try_vec_grow(ses->tx_undo, ses->tx_undo.size() + 1u))
                return JET_errOutOfMemory;
            u.idx = row_idx;
            u.ulong_val = columnid;
            u.flag = (vit != row.values.end());
            if (u.flag) u.bytes = vit->second;
        }
        if (vit == row.values.end() && !ese_map_node_oom_ok(row.values)) return JET_errOutOfMemory;
        if (in_tx) ses->tx_undo.push_back(std::move(u));
        uint64_t prev_gen = t->gen;
        if (vit != row.values.end()) vit->second = std::move(nv);
        else row.values.emplace(columnid, std::move(nv));
        t->gen++;
        index_on_row_replace(*t, prev_gen, row_idx);
        if (db) mark_db_dirty(db);
        break;
    }
    if (pcbOldActual) *pcbOldActual = 4;
    if (pvOld && cbOldMax >= 4) memcpy(pvOld, &cur_val, 4);
    return JET_errSuccess;
}

static WINAPI LONG tt_JetMakeKey(ULONG_PTR sesid, ULONG_PTR tableid, const void *pvData, ULONG cbData, ULONG grbit)
{
    constexpr size_t MAX_JET_KEY_SIZE = 2048;
    if (cbData > MAX_JET_KEY_SIZE) return JET_errInvalidBufferSize;
    if (cbData && (!pvData || !tt_mem_readable(pvData, cbData))) return JET_errInvalidParameter;
    BYTE tmp[MAX_JET_KEY_SIZE];
    if (cbData) memcpy(tmp, pvData, cbData);
    tt::SysvScopedRdLock lk(g_ese_lock);
    if (!find_session(sesid)) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    tt::SysvScopedLock clk(cit->second->cur_mu);
    bool new_key = (grbit & 0x00000001u /* JET_bitNewKey */) != 0;
    size_t cur_len = new_key ? 0 : cit->second->key_buf.size();
    if (cbData > MAX_JET_KEY_SIZE - cur_len) return JET_errInvalidBufferSize;
    if (cbData && !tt::try_vec_grow(cit->second->key_buf, cur_len + cbData)) return JET_errOutOfMemory;
    if (new_key) cit->second->key_buf.clear();
    if (cbData) cit->second->key_buf.insert(cit->second->key_buf.end(), tmp, tmp + cbData);
    cit->second->key_ready = true;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetRetrieveKey(ULONG_PTR sesid, ULONG_PTR tableid, void *pvData, ULONG cbMax, ULONG *pcbActual, ULONG grbit)
{
    (void)grbit;
    if (pcbActual && !tt_mem_writable(pcbActual, sizeof(ULONG))) return JET_errInvalidParameter;
    if (pvData && cbMax && !tt_mem_writable(pvData, cbMax)) return JET_errInvalidParameter;
    std::vector<BYTE> k;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        tt::SysvScopedLock clk(cit->second->cur_mu);
        if (!cit->second->key_buf.empty()) {
            if (!tt::try_vec_grow(k, cit->second->key_buf.size())) return JET_errOutOfMemory;
            k.assign(cit->second->key_buf.begin(), cit->second->key_buf.end());
        }
    }
    ULONG actual = (ULONG)k.size();
    if (pcbActual && !tt_poke_copy(pcbActual, &actual, sizeof(actual))) return JET_errInvalidParameter;
    if (pvData && cbMax) {
        size_t copy = std::min<size_t>(cbMax, k.size());
        if (copy && !tt_poke_copy(pvData, k.data(), copy)) return JET_errInvalidParameter;
        if (copy < k.size()) return JET_wrnBufferTruncated;
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetSeek(ULONG_PTR sesid, ULONG_PTR tableid, ULONG grbit)
{
    tt::SysvScopedRdLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    if (!find_session(sesid, &inst) || !inst) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    EseCursor *cur = cit->second.get();
    tt::SysvScopedLock clk(cur->cur_mu);
    if (!cur->key_ready) return JET_errKeyNotMade;
    cur->key_ready = false;
    cur->range_active = false;
    TableData *t = resolve_cursor_table(cur, inst);
    if (!t) return JET_errInvalidTableId;
    const IndexDef *idx = active_index(*t, cur);
    const auto &ic = get_index_order(*t, idx);
    ULONG mode = grbit & 0x1Fu;
    if (mode == 0) mode = JET_bitSeekEQ_;

    int64_t found_row = -1;
    LONG rc = JET_errSuccess;
    if (idx && !idx->cols.empty()) {
        if (mode == JET_bitSeekEQ_) {
            auto [pos, u] = ic.lower_bound([&](size_t ridx) {
                return compare_row_to_key(*t, idx, t->rows[ridx], cur->key_buf) < 0;
            });
            (void)pos;
            if (u != SIZE_MAX && compare_row_to_key(*t, idx, t->rows[u], cur->key_buf) == 0)
                found_row = (int64_t)u;
        } else if (mode == JET_bitSeekGE_) {
            auto [pos, u] = ic.lower_bound([&](size_t ridx) {
                return compare_row_to_key(*t, idx, t->rows[ridx], cur->key_buf) < 0;
            });
            (void)pos;
            if (u != SIZE_MAX) {
                found_row = (int64_t)u;
                if (compare_row_to_key(*t, idx, t->rows[u], cur->key_buf) != 0) rc = JET_wrnSeekNotEqual;
            }
        } else if (mode == JET_bitSeekGT_) {
            auto [pos, u] = ic.lower_bound([&](size_t ridx) {
                return compare_row_to_key(*t, idx, t->rows[ridx], cur->key_buf) <= 0;
            });
            (void)pos;
            if (u != SIZE_MAX) found_row = (int64_t)u;
        } else if (mode == JET_bitSeekLE_) {
            auto [pos, u] = ic.lower_bound([&](size_t ridx) {
                return compare_row_to_key(*t, idx, t->rows[ridx], cur->key_buf) <= 0;
            });
            if (pos > 0) {
                size_t p = (u != SIZE_MAX) ? ic.prev(u) : ic.last();
                found_row = (int64_t)p;
                if (compare_row_to_key(*t, idx, t->rows[p], cur->key_buf) != 0) rc = JET_wrnSeekNotEqual;
            }
        } else if (mode == JET_bitSeekLT_) {
            auto [pos, u] = ic.lower_bound([&](size_t ridx) {
                return compare_row_to_key(*t, idx, t->rows[ridx], cur->key_buf) < 0;
            });
            if (pos > 0) {
                size_t p = (u != SIZE_MAX) ? ic.prev(u) : ic.last();
                found_row = (int64_t)p;
            }
        } else {
            return JET_errInvalidParameter;
        }
    } else if (mode == JET_bitSeekEQ_) {
        for (size_t u = ic.first(); u != SIZE_MAX; u = ic.next(u)) {
            if (compare_row_to_key(*t, idx, t->rows[u], cur->key_buf) == 0) {
                found_row = (int64_t)u;
                break;
            }
        }
    } else if (mode == JET_bitSeekGE_) {
        for (size_t u = ic.first(); u != SIZE_MAX; u = ic.next(u)) {
            int c = compare_row_to_key(*t, idx, t->rows[u], cur->key_buf);
            if (c >= 0) {
                found_row = (int64_t)u;
                if (c != 0) rc = JET_wrnSeekNotEqual;
                break;
            }
        }
    } else if (mode == JET_bitSeekGT_) {
        for (size_t u = ic.first(); u != SIZE_MAX; u = ic.next(u)) {
            if (compare_row_to_key(*t, idx, t->rows[u], cur->key_buf) > 0) {
                found_row = (int64_t)u;
                break;
            }
        }
    } else if (mode == JET_bitSeekLE_) {
        for (size_t u = ic.last(); u != SIZE_MAX; u = ic.prev(u)) {
            int c = compare_row_to_key(*t, idx, t->rows[u], cur->key_buf);
            if (c <= 0) {
                found_row = (int64_t)u;
                if (c != 0) rc = JET_wrnSeekNotEqual;
                break;
            }
        }
    } else if (mode == JET_bitSeekLT_) {
        for (size_t u = ic.last(); u != SIZE_MAX; u = ic.prev(u)) {
            if (compare_row_to_key(*t, idx, t->rows[u], cur->key_buf) < 0) {
                found_row = (int64_t)u;
                break;
            }
        }
    } else {
        return JET_errInvalidParameter;
    }

    if (found_row >= 0) {
        cur->row_index = found_row;
        cur->deleted = false;
        cur->after_last = false;
        cur->seek_miss = false;
        if ((grbit & JET_bitSetIndexRange_) && mode == JET_bitSeekEQ_) {
            cur->range_active = true;
            cur->range_upper = true;
            cur->range_inclusive = true;
            cur->range_key = cur->key_buf;
        }
        return rc;
    }
    cur->row_index = -1;
    cur->deleted = false;
    cur->after_last = false;
    cur->seek_miss = true;
    cur->seek_miss_key = cur->key_buf;
    return JET_errRecordNotFound;
}

static WINAPI LONG tt_JetSetIndexRange(ULONG_PTR sesid, ULONG_PTR tableid, ULONG grbit)
{
    tt::SysvScopedRdLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    if (!find_session(sesid, &inst) || !inst) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    EseCursor *cur = cit->second.get();
    tt::SysvScopedLock clk(cur->cur_mu);
    if (grbit & JET_bitRangeRemove_) {
        cur->range_active = false;
        return JET_errSuccess;
    }
    TableData *t = resolve_cursor_table(cur, inst);
    if (!t) return JET_errInvalidTableId;
    if (LONG ce = cursor_row_err(cur, t)) return ce;
    if (!cur->key_ready) return JET_errKeyNotMade;
    cur->key_ready = false;
    cur->range_active = true;
    cur->range_upper = (grbit & JET_bitRangeUpperLimit_) != 0;
    cur->range_inclusive = (grbit & JET_bitRangeInclusive_) != 0;
    cur->range_key = cur->key_buf;
    if (!row_in_cursor_range(*t, cur, t->rows[(size_t)cur->row_index])) {
        cur->range_active = false;
        cur->row_index = -1;
        cur->after_last = cur->range_upper;
        cur->seek_miss = false;
        return JET_errNoCurrentRecord;
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetIntersectIndexes(ULONG_PTR sesid, void *rgindexrange, ULONG cindexrange, void *precordlist, ULONG grbit)
{
    (void)rgindexrange; (void)cindexrange; (void)grbit;
    if (!precordlist || !tt_mem_writable(precordlist, sizeof(ULONG))) return JET_errInvalidParameter;
    tt::SysvScopedWrLock lk(g_ese_lock);
    if (!find_session(sesid)) return JET_errInvalidSesid;
    return JET_errNoCurrentRecord;
}

static WINAPI LONG tt_JetPrereadKeys(ULONG_PTR sesid, ULONG_PTR tableid, const void **rgpvKeys, const ULONG *rgcbKeys,
    LONG ckeys, LONG *pckeysPreread, ULONG grbit)
{
    (void)rgpvKeys; (void)rgcbKeys; (void)grbit;
    if (pckeysPreread && !tt_mem_writable(pckeysPreread, sizeof(LONG))) return JET_errInvalidParameter;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    }
    if (pckeysPreread) *pckeysPreread = ckeys > 0 ? ckeys : 0;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetGetBookmark(ULONG_PTR sesid, ULONG_PTR tableid, void *pvBookmark, ULONG cbMax, ULONG *pcbActual)
{
    if (pcbActual && !tt_mem_writable(pcbActual, sizeof(ULONG))) return JET_errInvalidParameter;
    if (pvBookmark && cbMax && !tt_mem_writable(pvBookmark, cbMax)) return JET_errInvalidParameter;
    std::vector<BYTE> bm;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        if (!find_session(sesid, &inst) || !inst) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        tt::SysvScopedLock clk(cit->second->cur_mu);
        TableData *t = resolve_cursor_table(cit->second.get(), inst);
        if (!t) return JET_errNoCurrentRecord;
        if (LONG ce = cursor_row_err(cit->second.get(), t)) return ce;
        bm = make_bookmark(*t, t->rows[(size_t)cit->second->row_index]);
    }
    ULONG bsz = (ULONG)bm.size();
    if (pcbActual && !tt_poke(pcbActual, bsz)) return JET_errInvalidParameter;
    if (!pvBookmark || cbMax < bm.size()) return JET_errBufferTooSmall;
    if (!bm.empty() && !tt_poke_copy(pvBookmark, bm.data(), bm.size())) return JET_errInvalidParameter;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetGotoBookmark(ULONG_PTR sesid, ULONG_PTR tableid, void *pvBookmark, ULONG cbBookmark)
{
    if (!pvBookmark || cbBookmark == 0 || cbBookmark > 256 || !tt_mem_readable(pvBookmark, cbBookmark))
        return JET_errInvalidParameter;
    std::vector<BYTE> want;
    if (!tt::try_vec_grow(want, cbBookmark)) return JET_errOutOfMemory;
    want.resize(cbBookmark);
    if (!tt_peek_copy(want.data(), pvBookmark, cbBookmark)) return JET_errInvalidParameter;
    tt::SysvScopedRdLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    if (!find_session(sesid, &inst) || !inst) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    EseCursor *cur = cit->second.get();
    tt::SysvScopedLock clk(cur->cur_mu);
    TableData *t = resolve_cursor_table(cur, inst);
    if (!t) return JET_errInvalidTableId;
    for (size_t i = 0; i < t->rows.size(); i++) {
        if (t->rows[i].deleted) continue;
        if (make_bookmark(*t, t->rows[i]) == want) {
            cur->row_index = (int64_t)i;
            cur->deleted = false;
            cur->after_last = false;
            cur->seek_miss = false;
            cur->range_active = false;
            return JET_errSuccess;
        }
    }
    return JET_errRecordNotFound;
}

static WINAPI LONG tt_JetGetSecondaryIndexBookmark(ULONG_PTR sesid, ULONG_PTR tableid,
    void *pvSecondaryKey, ULONG cbSecondaryKeyMax, ULONG *pcbSecondaryKeyActual,
    void *pvPrimaryBookmark, ULONG cbPrimaryBookmarkMax, ULONG *pcbPrimaryBookmarkActual, ULONG grbit)
{
    (void)pvSecondaryKey; (void)cbSecondaryKeyMax; (void)grbit;
    if (pcbSecondaryKeyActual) {
        if (!tt_mem_writable(pcbSecondaryKeyActual, sizeof(ULONG))) return JET_errInvalidParameter;
        *pcbSecondaryKeyActual = 0;
    }
    return tt_JetGetBookmark(sesid, tableid, pvPrimaryBookmark, cbPrimaryBookmarkMax, pcbPrimaryBookmarkActual);
}

static WINAPI LONG tt_JetGotoSecondaryIndexBookmark(ULONG_PTR sesid, ULONG_PTR tableid,
    void *pvSecondaryKey, ULONG cbSecondaryKey, void *pvPrimaryBookmark, ULONG cbPrimaryBookmark, ULONG grbit)
{
    (void)pvSecondaryKey; (void)cbSecondaryKey; (void)grbit;
    return tt_JetGotoBookmark(sesid, tableid, pvPrimaryBookmark, cbPrimaryBookmark);
}

static WINAPI LONG tt_JetGetRecordPosition(ULONG_PTR sesid, ULONG_PTR tableid, JET_RECPOS_ *precpos, ULONG cbRecpos)
{
    if (!precpos || cbRecpos < sizeof(JET_RECPOS_) || !tt_mem_writable(precpos, sizeof(JET_RECPOS_))) return JET_errInvalidParameter;
    JET_RECPOS_ rp = {};
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        if (!find_session(sesid, &inst) || !inst) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        tt::SysvScopedLock clk(cit->second->cur_mu);
        TableData *t = resolve_cursor_table(cit->second.get(), inst);
        if (!t) return JET_errNoCurrentRecord;
        if (LONG ce = cursor_row_err(cit->second.get(), t)) return ce;
        const auto &ic = get_index_order(*t, active_index(*t, cit->second.get()));
        size_t pos = ic.rank((size_t)cit->second->row_index);
        if (pos == SIZE_MAX) return JET_errNoCurrentRecord;
        rp.cbStruct = sizeof(JET_RECPOS_);
        rp.centriesLT = (ULONG)pos;
        rp.centriesInRange = 1;
        rp.centriesTotal = (ULONG)ic.size();
    }
    *precpos = rp;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetGotoPosition(ULONG_PTR sesid, ULONG_PTR tableid, JET_RECPOS_ *precpos)
{
    if (!precpos || !tt_mem_readable(precpos, sizeof(JET_RECPOS_))) return JET_errInvalidParameter;
    JET_RECPOS_ rp = *precpos;
    tt::SysvScopedRdLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    if (!find_session(sesid, &inst) || !inst) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    tt::SysvScopedLock clk(cit->second->cur_mu);
    TableData *t = resolve_cursor_table(cit->second.get(), inst);
    if (!t) return JET_errNoCurrentRecord;
    const auto &ic = get_index_order(*t, active_index(*t, cit->second.get()));
    if (ic.empty()) return JET_errNoCurrentRecord;
    ULONG pos = rp.centriesTotal ? (ULONG)((uint64_t)rp.centriesLT * ic.size() / rp.centriesTotal) : 0;
    if (pos >= ic.size()) pos = (ULONG)(ic.size() - 1);
    cit->second->row_index = (int64_t)ic.at(pos);
    cit->second->deleted = false;
    cit->second->after_last = false;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetGetRecordSize(ULONG_PTR sesid, ULONG_PTR tableid, void *precsize, ULONG grbit)
{
    (void)grbit;
    if (!precsize || !tt_mem_writable(precsize, sizeof(JET_RECSIZE_))) return JET_errInvalidParameter;
    JET_RECSIZE_ rs = {};
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        if (!find_session(sesid, &inst) || !inst) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        tt::SysvScopedLock clk(cit->second->cur_mu);
        TableData *t = resolve_cursor_table(cit->second.get(), inst);
        if (!t) return JET_errNoCurrentRecord;
        if (LONG ce = cursor_row_err(cit->second.get(), t)) return ce;
        const RowData &row = t->rows[(size_t)cit->second->row_index];
        for (const auto &kv : row.values) {
            rs.cbData += kv.second.size();
            rs.cNonTaggedColumns++;
        }
    }
    memcpy(precsize, &rs, sizeof(rs));
    return JET_errSuccess;
}
static WINAPI LONG tt_JetGetRecordSize2(ULONG_PTR sesid, ULONG_PTR tableid, void *precsize, ULONG grbit)
{
    return tt_JetGetRecordSize(sesid, tableid, precsize, grbit);
}

static WINAPI LONG tt_JetIndexRecordCount(ULONG_PTR sesid, ULONG_PTR tableid, ULONG *pcrec, ULONG crecMax)
{
    if (!pcrec || !tt_mem_writable(pcrec, sizeof(ULONG))) return JET_errInvalidParameter;
    *pcrec = 0;
    ULONG cnt = 0;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        if (!find_session(sesid, &inst) || !inst) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        EseCursor *cur = cit->second.get();
        tt::SysvScopedLock clk(cur->cur_mu);
        TableData *t = resolve_cursor_table(cur, inst);
        if (!t) return JET_errInvalidTableId;
        if (LONG ce = cursor_row_err(cur, t)) return ce;
        const auto &ic = get_index_order(*t, active_index(*t, cur));
        size_t start = ic.rank((size_t)cur->row_index);
        if (start == SIZE_MAX) return JET_errNoCurrentRecord;
        if (!cur->range_active) {
            size_t rem = ic.size() - start;
            if (crecMax && rem > crecMax) rem = crecMax;
            cnt = (ULONG)rem;
        } else {
            for (size_t u = (size_t)cur->row_index; u != SIZE_MAX; u = ic.next(u)) {
                if (!row_in_cursor_range(*t, cur, t->rows[u])) break;
                cnt++;
                if (crecMax && cnt >= crecMax) break;
            }
        }
    }
    *pcrec = cnt;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetGetCursorInfo(ULONG_PTR sesid, ULONG_PTR tableid, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    (void)infoLevel;
    if (pvResult && cbMax && !tt_mem_writable(pvResult, cbMax)) return JET_errInvalidParameter;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    }
    if (pvResult && cbMax) memset(pvResult, 0, cbMax);
    return JET_errSuccess;
}

static WINAPI LONG tt_JetGetLock(ULONG_PTR sesid, ULONG_PTR tableid, ULONG grbit)
{
    (void)grbit;
    tt::SysvScopedRdLock lk(g_ese_lock);
    if (!find_session(sesid)) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetSetTableSequential(ULONG_PTR sesid, ULONG_PTR tableid, ULONG grbit)
{
    (void)grbit;
    tt::SysvScopedRdLock lk(g_ese_lock);
    if (!find_session(sesid)) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetResetTableSequential(ULONG_PTR sesid, ULONG_PTR tableid, ULONG grbit)
{
    return tt_JetSetTableSequential(sesid, tableid, grbit);
}

static WINAPI LONG tt_JetSetLS(ULONG_PTR sesid, ULONG_PTR tableid, ULONG_PTR ls, ULONG grbit)
{
    tt::SysvScopedRdLock lk(g_ese_lock);
    if (!find_session(sesid)) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    tt::SysvScopedLock clk(cit->second->cur_mu);
    if (grbit & 0x00000001u /* JET_bitLSReset */) { cit->second->ls_set = false; cit->second->ls_val = 0; }
    else { cit->second->ls_set = true; cit->second->ls_val = ls; }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetGetLS(ULONG_PTR sesid, ULONG_PTR tableid, ULONG_PTR *pls, ULONG grbit)
{
    if (!pls || !tt_mem_writable(pls, sizeof(ULONG_PTR))) return JET_errInvalidParameter;
    bool is_set = false;
    ULONG_PTR val = 0;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        tt::SysvScopedLock clk(cit->second->cur_mu);
        is_set = cit->second->ls_set;
        if (is_set) {
            val = cit->second->ls_val;
            if (grbit & 0x00000001u /* JET_bitLSReset */) { cit->second->ls_set = false; cit->second->ls_val = 0; }
        }
    }
    *pls = is_set ? val : 0;
    return is_set ? JET_errSuccess : JET_errLSNotSet;
}

/* ---- Metadata / Schema Info APIs ---- */

static WINAPI LONG tt_JetGetColumnInfoW(ULONG_PTR sesid, ULONG dbid, const WCHAR *szTableName,
    const WCHAR *szColumnName, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    ULONG_PTR tbl = 0;
    LONG r = tt_JetOpenTableW(sesid, dbid, szTableName, nullptr, 0, 0, &tbl);
    if (r != JET_errSuccess) return r;
    r = tt_JetGetTableColumnInfoW(sesid, tbl, szColumnName, pvResult, cbMax, infoLevel);
    tt_JetCloseTable(sesid, tbl);
    return r;
}
static WINAPI LONG tt_JetGetColumnInfoA(ULONG_PTR sesid, ULONG dbid, const char *szTableName,
    const char *szColumnName, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    A2WOpt t(szTableName);
    if (t.invalid) return JET_errInvalidParameter;
    ULONG_PTR tbl = 0;
    LONG r = tt_JetOpenTableW(sesid, dbid, t.get(), nullptr, 0, 0, &tbl);
    if (r != JET_errSuccess) return r;
    r = tt_JetGetTableColumnInfoA(sesid, tbl, szColumnName, pvResult, cbMax, infoLevel);
    tt_JetCloseTable(sesid, tbl);
    return r;
}

static WINAPI LONG tt_JetGetTableInfoW(ULONG_PTR sesid, ULONG_PTR tableid, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    if (!pvResult || !cbMax || !tt_mem_writable(pvResult, cbMax)) return JET_errInvalidParameter;
    std::string tname;
    ULONG dbid = 0;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        if (!find_session(sesid, &inst) || !inst) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        TableData *t = resolve_cursor_table(cit->second.get(), inst);
        if (!t) return JET_errInvalidTableId;
        if (infoLevel == 1 /* JET_TblInfoName */) tname = t->name;
        else if (infoLevel == 2 /* JET_TblInfoDbid */) dbid = cit->second->dbid;
    }
    memset(pvResult, 0, cbMax);
    if (infoLevel == 1 /* JET_TblInfoName */) {
        WCHAR *w = tt_a2w(tname.c_str(), -1, 65001);
        if (w) {
            size_t bytes = (tt_wcslen(w) + 1) * sizeof(WCHAR);
            if (bytes > cbMax) { free(w); return JET_errBufferTooSmall; }
            memcpy(pvResult, w, bytes);
            free(w);
        }
    } else if (infoLevel == 2 /* JET_TblInfoDbid */ && cbMax >= sizeof(ULONG)) {
        memcpy(pvResult, &dbid, sizeof(ULONG));
    }
    return JET_errSuccess;
}
static WINAPI LONG tt_JetGetTableInfoA(ULONG_PTR sesid, ULONG_PTR tableid, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    if (!pvResult || !cbMax || !tt_mem_writable(pvResult, cbMax)) return JET_errInvalidParameter;
    std::string tname;
    ULONG dbid = 0;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        if (!find_session(sesid, &inst) || !inst) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
        TableData *t = resolve_cursor_table(cit->second.get(), inst);
        if (!t) return JET_errInvalidTableId;
        if (infoLevel == 1) tname = t->name;
        else if (infoLevel == 2) dbid = cit->second->dbid;
    }
    memset(pvResult, 0, cbMax);
    if (infoLevel == 1) {
        std::string acp = tt_u16_to_acp(tt_utf8_to_u16(tname));
        if (acp.size() + 1 > cbMax) return JET_errBufferTooSmall;
        memcpy(pvResult, acp.c_str(), acp.size() + 1);
    } else if (infoLevel == 2 && cbMax >= sizeof(ULONG)) {
        memcpy(pvResult, &dbid, sizeof(ULONG));
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetGetTableIndexInfoW(ULONG_PTR sesid, ULONG_PTR tableid, const WCHAR *szIndexName, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    (void)infoLevel;
    size_t tmp = 0;
    if (szIndexName && !tt_peek_len(szIndexName, &tmp)) return JET_errInvalidParameter;
    if (!pvResult || !cbMax || !tt_mem_writable(pvResult, cbMax)) return JET_errInvalidParameter;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    }
    memset(pvResult, 0, cbMax);
    return JET_errSuccess;
}
static WINAPI LONG tt_JetGetTableIndexInfoA(ULONG_PTR sesid, ULONG_PTR tableid, const char *szIndexName, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    A2WOpt n(szIndexName);
    if (n.invalid) return JET_errInvalidParameter;
    return tt_JetGetTableIndexInfoW(sesid, tableid, n.get(), pvResult, cbMax, infoLevel);
}
static WINAPI LONG tt_JetGetIndexInfoW(ULONG_PTR sesid, ULONG dbid, const WCHAR *szTableName, const WCHAR *szIndexName, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    ULONG_PTR tbl = 0;
    LONG r = tt_JetOpenTableW(sesid, dbid, szTableName, nullptr, 0, 0, &tbl);
    if (r != JET_errSuccess) return r;
    r = tt_JetGetTableIndexInfoW(sesid, tbl, szIndexName, pvResult, cbMax, infoLevel);
    tt_JetCloseTable(sesid, tbl);
    return r;
}
static WINAPI LONG tt_JetGetIndexInfoA(ULONG_PTR sesid, ULONG dbid, const char *szTableName, const char *szIndexName, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    A2WOpt t(szTableName), n(szIndexName);
    if (t.invalid || n.invalid) return JET_errInvalidParameter;
    return tt_JetGetIndexInfoW(sesid, dbid, t.get(), n.get(), pvResult, cbMax, infoLevel);
}

static WINAPI LONG tt_JetGetObjectInfoW(ULONG_PTR sesid, ULONG dbid, ULONG objtyp, const WCHAR *szContainer,
    const WCHAR *szObjectName, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    (void)objtyp; (void)infoLevel;
    size_t tmp = 0;
    if ((szContainer && !tt_peek_len(szContainer, &tmp)) ||
        (szObjectName && !tt_peek_len(szObjectName, &tmp))) return JET_errInvalidParameter;
    if (!pvResult || !cbMax || !tt_mem_writable(pvResult, cbMax)) return JET_errInvalidParameter;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *s = find_session(sesid, &inst);
        if (!s || !inst) return JET_errInvalidSesid;
        if (!s->open_dbs.count(dbid)) return JET_errInvalidDatabaseId;
    }
    memset(pvResult, 0, cbMax);
    return JET_errSuccess;
}
static WINAPI LONG tt_JetGetObjectInfoA(ULONG_PTR sesid, ULONG dbid, ULONG objtyp, const char *szContainer,
    const char *szObjectName, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    A2WOpt c(szContainer), o(szObjectName);
    if (c.invalid || o.invalid) return JET_errInvalidParameter;
    return tt_JetGetObjectInfoW(sesid, dbid, objtyp, c.get(), o.get(), pvResult, cbMax, infoLevel);
}

/* ---- Misc / Stats / Resource / Callback / Maintenance / Backup / Snapshot / DebugExtension APIs ---- */

struct EseFileHandle {
    std::atomic<uint32_t> refs{ 1 };
    int fd = -1;
    ULONG_PTR inst = 0;
    std::string unix_path;
    ~EseFileHandle() { if (fd >= 0) close(fd); }
};
struct EseSnapshot {
    enum State { PREPARED = 1, FROZEN = 2, THAWED = 3 };
    State state = PREPARED;
    ULONG grbit = 0;
    std::vector<ULONG_PTR> instances;
    bool log_truncated = false;
};
struct JET_SNPROG_ {
    ULONG cbStruct;
    ULONG cunitDone;
    ULONG cunitTotal;
};
struct JET_PAGEINFO_ {
    ULONG pgno;
    ULONG fPageIsInitialized;
    ULONG fCorrectableError;
    ULONG checksumActual;
    ULONG checksumExpected;
    ULONG dbtime;
    ULONG structure;
    ULONG flags;
};

static std::unordered_set<void *> g_ese_buffers;
static std::map<ULONG_PTR, EseRef<EseFileHandle>> g_ese_files;
static ULONG_PTR g_next_file_h = 0x45534001u;
static std::map<ULONG_PTR, EseSnapshot> g_snapshots;
static ULONG_PTR g_next_snap_id = 0x534E4150u;
static std::map<std::pair<ULONG, ULONG>, ULONG_PTR> g_global_res_params;
static std::atomic<ULONG> g_crash_dump_grbit{ 0 };
static std::map<ULONG, ULONG_PTR> g_trace_tags;
static std::atomic<ULONG> g_dbgext_notify{ 0 };
static std::atomic<uint64_t> g_dbgext_arg{ 0 };

static EseInstance *resolve_inst_or_default(ULONG_PTR inst_h, bool allow_default)
{
    if (inst_h != 0) return find_instance(inst_h);
    if (!allow_default) return nullptr;
    if (EseInstance *d = find_instance(0)) return d;
    for (auto &kv : g_instances)
        if (kv.second->initialized) return kv.second.get();
    return g_instances.empty() ? nullptr : g_instances.begin()->second.get();
}

static bool read_guest_wstr_ese(const WCHAR *ws, std::string &out)
{
    return read_jet_wstr(ws, out);
}

static bool copy_host_file_atomic(const std::string &src_path, const std::string &dst_path, LONG &out_err)
{
    struct stat st{};
    int src_fd = tt_open_regular_ro(src_path.c_str(), &st);
    if (src_fd < 0) {
        if (errno == ENOENT) out_err = JET_errFileNotFound;
        else if (errno == EISDIR) out_err = JET_errInvalidParameter;
        else out_err = jet_err_from_errno(errno);
        return false;
    }
    if (st.st_size < 0) {
        close(src_fd);
        out_err = JET_errDiskIO;
        return false;
    }
    uint64_t fsz = (uint64_t)st.st_size;
    bool try_sparse = fsz > 0 && (uint64_t)st.st_blocks * 512ull < fsz;
    out_err = write_file_atomic_fn(dst_path, [&](int dst_fd) -> int {
        std::unique_ptr<BYTE[]> hb(fsz > 2048 ? new (std::nothrow) BYTE[65536] : nullptr);
        BYTE sb[2048];
        BYTE *buf = hb ? hb.get() : sb;
        size_t bsz = hb ? 65536u : sizeof(sb);
        uint64_t off = 0;
        auto trunc_eof = [&]() -> int {
            int r;
            do { r = ftruncate(dst_fd, (off_t)fsz); } while (r < 0 && errno == EINTR);
            return r == 0 ? 0 : errno;
        };
        while (off < fsz) {
            uint64_t data_end = fsz;
            if (try_sparse) {
                off_t d = lseek(src_fd, (off_t)off, SEEK_DATA);
                if (d < 0) {
                    if (errno == ENXIO) {
                        return trunc_eof();
                    }
                    try_sparse = false;
                } else if ((uint64_t)d >= fsz) {
                    return trunc_eof();
                } else {
                    if ((uint64_t)d > off) {
                        if (lseek(dst_fd, d, SEEK_SET) < 0) return errno;
                        off = (uint64_t)d;
                    }
                    off_t h = lseek(src_fd, (off_t)off, SEEK_HOLE);
                    if (h < 0 || (uint64_t)h <= off) {
                        try_sparse = false;
                    } else if ((uint64_t)h < fsz) {
                        data_end = (uint64_t)h;
                    }
                }
            }
            while (off < data_end) {
                size_t want = (size_t)std::min<uint64_t>(bsz, data_end - off);
                ssize_t r = tt_pread_some(src_fd, buf, want, off);
                if (r < 0) return errno;
                if (r == 0) return 0;
                if (!tt_write_all_fd(dst_fd, buf, (size_t)r)) return errno;
                off += (uint64_t)r;
            }
        }
        return 0;
    });
    close(src_fd);
    return out_err == JET_errSuccess;
}

static WINAPI LONG tt_JetFreeBuffer(char *pbBuf)
{
    if (!pbBuf) return JET_errSuccess;
    bool owned = false;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        owned = g_ese_buffers.erase(pbBuf) > 0;
    }
    if (owned) tt_heap_free(pbBuf);
    return JET_errSuccess;
}
static WINAPI LONG tt_JetIdle(ULONG_PTR sesid, ULONG grbit)
{
    (void)grbit;
    tt::SysvScopedWrLock lk(g_ese_lock);
    return find_session(sesid) ? JET_errSuccess : JET_errInvalidSesid;
}
static WINAPI LONG tt_JetComputeStats(ULONG_PTR sesid, ULONG_PTR tableid)
{
    tt::SysvScopedWrLock lk(g_ese_lock);
    if (!find_session(sesid)) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    return (cit != g_cursors.end() && cit->second->sesid == sesid) ? JET_errSuccess : JET_errInvalidTableId;
}
static WINAPI LONG tt_JetGetThreadStats(void *pvResult, ULONG cbMax)
{
    if (!pvResult || !cbMax || !tt_mem_writable(pvResult, cbMax)) return JET_errInvalidParameter;
    memset(pvResult, 0, cbMax);
    if (cbMax >= sizeof(ULONG)) {
        ULONG cb = cbMax;
        memcpy(pvResult, &cb, sizeof(ULONG));
    }
    return JET_errSuccess;
}
static WINAPI LONG tt_JetGetCounter(ULONG_PTR sesid, ULONG cid, ULONG *pval)
{
    (void)cid;
    if (!pval || !tt_mem_writable(pval, sizeof(ULONG))) return JET_errInvalidParameter;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
    }
    *pval = 0;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetResetCounter(ULONG_PTR sesid, ULONG cid)
{
    (void)cid;
    tt::SysvScopedWrLock lk(g_ese_lock);
    return find_session(sesid) ? JET_errSuccess : JET_errInvalidSesid;
}
static WINAPI LONG tt_JetGetResourceParam(ULONG_PTR instance, ULONG resoper, ULONG resid, ULONG_PTR *plParam)
{
    if (!plParam || !tt_mem_writable(plParam, sizeof(ULONG_PTR))) return JET_errInvalidParameter;
    if (resoper == 0 || resid == 0) return JET_errInvalidParameter;
    ULONG_PTR val = 0;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        auto key = std::make_pair(resoper, resid);
        if (instance != 0) {
            EseInstance *inst = find_instance(instance);
            if (!inst) return JET_errInvalidInstance;
            auto it = inst->res_params.find(key);
            val = (it != inst->res_params.end()) ? it->second : 0;
        } else {
            auto it = g_global_res_params.find(key);
            val = (it != g_global_res_params.end()) ? it->second : 0;
        }
    }
    *plParam = val;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetSetResourceParam(ULONG_PTR instance, ULONG resoper, ULONG resid, ULONG_PTR lParam)
{
    if (resoper == 0 || resid == 0) return JET_errInvalidParameter;
    tt::SysvScopedWrLock lk(g_ese_lock);
    auto key = std::make_pair(resoper, resid);
    if (instance != 0) {
        EseInstance *inst = find_instance(instance);
        if (!inst) return JET_errInvalidInstance;
        if (inst->res_params.find(key) == inst->res_params.end() && !ese_map_node_oom_ok(inst->res_params))
            return JET_errOutOfMemory;
        inst->res_params[key] = lParam;
    } else {
        if (g_global_res_params.find(key) == g_global_res_params.end() && !ese_map_node_oom_ok(g_global_res_params))
            return JET_errOutOfMemory;
        g_global_res_params[key] = lParam;
    }
    return JET_errSuccess;
}
static WINAPI LONG tt_JetConfigureProcessForCrashDump(ULONG grbit)
{
    /* Valid JET_bitConfigDump* flags occupy bits 0..7 (0x000000FF) */
    if (grbit & ~0x000000FFu) return JET_errInvalidGrbit;
    g_crash_dump_grbit.store(grbit, std::memory_order_relaxed);
    return JET_errSuccess;
}
static WINAPI LONG tt_JetRegisterCallback(ULONG_PTR sesid, ULONG_PTR tableid, ULONG cbtyp, void *pCallback, void *pvContext, ULONG_PTR *phCallbackId)
{
    (void)cbtyp; (void)pCallback; (void)pvContext;
    if (!phCallbackId || !tt_mem_writable(phCallbackId, sizeof(ULONG_PTR))) return JET_errInvalidParameter;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
        auto cit = g_cursors.find(tableid);
        if (cit == g_cursors.end() || cit->second->sesid != sesid) return JET_errInvalidTableId;
    }
    *phCallbackId = 1;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetUnregisterCallback(ULONG_PTR sesid, ULONG_PTR tableid, ULONG cbtyp, ULONG_PTR hCallbackId)
{
    (void)cbtyp; (void)hCallbackId;
    tt::SysvScopedWrLock lk(g_ese_lock);
    if (!find_session(sesid)) return JET_errInvalidSesid;
    auto cit = g_cursors.find(tableid);
    return (cit != g_cursors.end() && cit->second->sesid == sesid) ? JET_errSuccess : JET_errInvalidTableId;
}
static WINAPI LONG tt_JetTracing(ULONG op, ULONG tag, ULONG_PTR val)
{
    /* JET_traceop: 0=SetEmitCallback, 1=SetTag, 2=SetGlobal, 3=GetTag */
    if (op > 4u) return JET_errInvalidParameter;
    tt::SysvScopedWrLock lk(g_ese_lock);
    ULONG tkey = (op << 16) | (tag & 0xFFFFu);
    if (g_trace_tags.find(tkey) == g_trace_tags.end() && !ese_map_node_oom_ok(g_trace_tags))
        return JET_errOutOfMemory;
    g_trace_tags[tkey] = val;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetStopServiceInstance(ULONG_PTR instance)
{
    std::vector<EseRef<DatabaseData>> to_save;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = resolve_inst_or_default(instance, instance == 0);
        if (!inst) return instance ? JET_errInvalidInstance : JET_errNotInitialized;
        if (!tt::try_vec_grow(to_save, inst->databases.size())) return JET_errOutOfMemory;
        for (auto &kv : inst->databases)
            to_save.push_back(kv.second);
        inst->service_stopped = true;
    }
    return save_and_flush_dbs(to_save, true);
}
static WINAPI LONG tt_JetStopService(void) { return tt_JetStopServiceInstance(0); }
static WINAPI LONG tt_JetStopBackupInstance(ULONG_PTR instance)
{
    tt::SysvScopedWrLock lk(g_ese_lock);
    EseInstance *inst = resolve_inst_or_default(instance, instance == 0);
    if (!inst) return instance ? JET_errInvalidInstance : JET_errNotInitialized;
    inst->backup_active = false;
    inst->surrogate_backup_active = false;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetStopBackup(void) { return tt_JetStopBackupInstance(0); }
static WINAPI LONG tt_JetTruncateLogInstance(ULONG_PTR instance)
{
    std::vector<EseRef<DatabaseData>> to_save;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = resolve_inst_or_default(instance, instance == 0);
        if (!inst) return instance ? JET_errInvalidInstance : JET_errNotInitialized;
        if (!inst->initialized) return JET_errNotInitialized;
        if (!tt::try_vec_grow(to_save, inst->databases.size())) return JET_errOutOfMemory;
        for (auto &kv : inst->databases)
            to_save.push_back(kv.second);
        inst->log_gen_truncated++;
    }
    return save_and_flush_dbs(to_save, true);
}
static WINAPI LONG tt_JetTruncateLog(void) { return tt_JetTruncateLogInstance(0); }

/* Backup, Restore, External Backup/File, Log, Snapshot, Defrag, Compact, Upgrade, Maintenance */
static void jet_call_status(void *pfn, ULONG_PTR sesid, ULONG snp, ULONG snt, JET_SNPROG_ *prog)
{
    typedef LONG (WINAPI *pfn_status_t)(ULONG_PTR, ULONG, ULONG, void *);
    tt::AppCall app;
    ((pfn_status_t)pfn)(sesid, snp, snt, prog);
}

static std::string strip_trailing_slashes_ese(std::string p)
{
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    return p;
}
static bool ensure_real_dir_ese(const std::string &path)
{
    std::string p = strip_trailing_slashes_ese(path);
    if (p.empty()) return false;
    if (mkdir(p.c_str(), 0777) != 0 && errno != EEXIST)
        return false;
    int dfd;
    do { dfd = open(p.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (dfd < 0 && errno == EINTR);
    if (dfd < 0) return false;
    close(dfd);
    return true;
}

static LONG jet_backup_work(ULONG_PTR inst_h, bool allow_default, const WCHAR *szBackupPath, ULONG grbit, void *pfnStatus)
{
    (void)grbit;
    if (!allow_default && inst_h == 0) return JET_errInvalidParameter;
    if (pfnStatus && !tt_code_callable((const void *)pfnStatus))
        return JET_errInvalidParameter;
    std::string bpath_utf8;
    if (!szBackupPath || !read_guest_wstr_ese(szBackupPath, bpath_utf8) || bpath_utf8.empty())
        return JET_errInvalidParameter;
    char *up = tt_win_to_unix(bpath_utf8.c_str());
    if (!up) return JET_errNoBackupDirectory;
    std::string backup_dir(up);
    free(up);

    std::vector<std::pair<std::string, std::string>> to_copy;
    std::vector<EseRef<DatabaseData>> to_save;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        EseInstance *inst = resolve_inst_or_default(inst_h, allow_default);
        if (!inst) return allow_default ? JET_errNotInitialized : JET_errInvalidInstance;
        if (inst->backup_active) return JET_errBackupInProgress;
        if (!tt::try_vec_grow(to_save, inst->databases.size()) || !tt::try_vec_grow(to_copy, inst->databases.size()))
            return JET_errOutOfMemory;
        for (auto &kv : inst->databases) {
            to_save.push_back(kv.second);
            if (!kv.second->unix_path.empty()) {
                std::string p1, p2;
                const std::string &upath = kv.second->unix_path;
                size_t slash = upath.find_last_of("/\\");
                size_t b_off = (slash == std::string::npos) ? 0u : slash + 1u;
                size_t b_len = upath.size() - b_off;
                if (!ese_try_copy_str(p1, upath) || !tt::try_str_reserve(p2, b_len))
                    return JET_errOutOfMemory;
                p2.assign(upath.data() + b_off, b_len);
                to_copy.emplace_back(std::move(p1), std::move(p2));
            }
        }
    }
    LONG ferr = save_and_flush_dbs(to_save, true);
    if (ferr < 0) return ferr;
    backup_dir = strip_trailing_slashes_ese(backup_dir);
    if (!ensure_real_dir_ese(backup_dir))
        return JET_errNoBackupDirectory;
    for (const auto &p : to_copy) {
        LONG ce = JET_errSuccess;
        if (!copy_host_file_atomic(p.first, backup_dir + "/" + p.second, ce))
            return ce;
    }
    return JET_errSuccess;
}

static void jet_backup_notify(void *pfnStatus)
{
    if (!pfnStatus) return;
    JET_SNPROG_ prog = { sizeof(JET_SNPROG_), 100, 100 };
    jet_call_status(pfnStatus, 0, 0 /* JET_snpBackup */, 0 /* JET_sntBegin */, &prog);
    jet_call_status(pfnStatus, 0, 0 /* JET_snpBackup */, 2 /* JET_sntComplete */, &prog);
}

static LONG jet_backup_impl(ULONG_PTR inst_h, bool allow_default, const WCHAR *szBackupPath, ULONG grbit, void *pfnStatus)
{
    LONG err = jet_backup_work(inst_h, allow_default, szBackupPath, grbit, pfnStatus);
    if (err == JET_errSuccess) jet_backup_notify(pfnStatus);
    return err;
}

static WINAPI LONG tt_JetBackupW(const WCHAR *szBackupPath, ULONG grbit, void *pfnStatus)
{
    return jet_backup_impl(0, true, szBackupPath, grbit, pfnStatus);
}
static WINAPI LONG tt_JetBackupA(const char *szBackupPath, ULONG grbit, void *pfnStatus)
{
    LONG err;
    {
        A2WOpt p(szBackupPath);
        if (p.invalid || !p.get()) return JET_errInvalidParameter;
        err = jet_backup_work(0, true, p.get(), grbit, pfnStatus);
    }
    if (err == JET_errSuccess) jet_backup_notify(pfnStatus);
    return err;
}
static WINAPI LONG tt_JetBackupInstanceW(ULONG_PTR inst, const WCHAR *szBackupPath, ULONG grbit, void *pfnStatus)
{
    return jet_backup_impl(inst, false, szBackupPath, grbit, pfnStatus);
}
static WINAPI LONG tt_JetBackupInstanceA(ULONG_PTR inst, const char *szBackupPath, ULONG grbit, void *pfnStatus)
{
    LONG err;
    {
        A2WOpt p(szBackupPath);
        if (p.invalid || !p.get()) return JET_errInvalidParameter;
        err = jet_backup_work(inst, false, p.get(), grbit, pfnStatus);
    }
    if (err == JET_errSuccess) jet_backup_notify(pfnStatus);
    return err;
}
static WINAPI LONG tt_JetBeginExternalBackupInstance(ULONG_PTR inst_h, ULONG grbit)
{
    std::vector<EseRef<DatabaseData>> to_save;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = resolve_inst_or_default(inst_h, inst_h == 0);
        if (!inst) return inst_h ? JET_errInvalidInstance : JET_errNotInitialized;
        if (inst->backup_active) return JET_errBackupInProgress;
        if (!tt::try_vec_grow(to_save, inst->databases.size())) return JET_errOutOfMemory;
        for (auto &kv : inst->databases)
            to_save.push_back(kv.second);
        inst->backup_active = true;
        inst->backup_grbit = grbit;
    }
    LONG err = save_and_flush_dbs(to_save, true);
    if (err < 0) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (EseInstance *inst = resolve_inst_or_default(inst_h, inst_h == 0)) inst->backup_active = false;
    }
    return err;
}
static WINAPI LONG tt_JetBeginExternalBackup(ULONG grbit)
{
    return tt_JetBeginExternalBackupInstance(0, grbit);
}
static bool valid_backup_end_grbit(ULONG grbit)
{
    /* Must specify exactly one of JET_bitBackupEndNormal (0x1) or JET_bitBackupEndAbort (0x2); optional JET_bitBackupTruncateDone (0x100). */
    constexpr ULONG kEndMask = 0x0001u | 0x0002u;
    if (grbit & ~(kEndMask | 0x0100u)) return false;
    ULONG mode = grbit & kEndMask;
    return mode == 0x0001u || mode == 0x0002u;
}
static WINAPI LONG tt_JetEndExternalBackupInstance2(ULONG_PTR inst_h, ULONG grbit)
{
    if (!valid_backup_end_grbit(grbit)) return JET_errInvalidParameter;
    tt::SysvScopedWrLock lk(g_ese_lock);
    EseInstance *inst = resolve_inst_or_default(inst_h, inst_h == 0);
    if (!inst) return inst_h ? JET_errInvalidInstance : JET_errNotInitialized;
    if (!inst->backup_active) return JET_errNoBackup;
    inst->backup_active = false;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetEndExternalBackupInstance(ULONG_PTR inst_h)
{
    return tt_JetEndExternalBackupInstance2(inst_h, 0x0001u /* JET_bitBackupEndNormal */);
}
static WINAPI LONG tt_JetEndExternalBackup(void)
{
    return tt_JetEndExternalBackupInstance2(0, 0x0001u /* JET_bitBackupEndNormal */);
}
static WINAPI LONG tt_JetBeginSurrogateBackup(ULONG_PTR inst_h, ULONG lgenFirst, ULONG lgenLast, ULONG grbit)
{
    if (grbit == 0 || lgenFirst > lgenLast) return JET_errInvalidParameter;
    tt::ScopedWrLock lk(g_ese_lock);
    EseInstance *inst = find_instance(inst_h);
    if (!inst) return JET_errInvalidInstance;
    if (inst->surrogate_backup_active) return JET_errBackupInProgress;
    inst->surrogate_backup_active = true;
    inst->surrogate_lgen_first = lgenFirst;
    inst->surrogate_lgen_last = lgenLast;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetEndSurrogateBackup(ULONG_PTR inst_h, ULONG grbit)
{
    if (!valid_backup_end_grbit(grbit)) return JET_errInvalidParameter;
    tt::ScopedWrLock lk(g_ese_lock);
    EseInstance *inst = find_instance(inst_h);
    if (!inst) return JET_errInvalidInstance;
    if (!inst->surrogate_backup_active) return JET_errNoBackup;
    inst->surrogate_backup_active = false;
    return JET_errSuccess;
}

static WINAPI LONG tt_JetGetAttachInfoW(void *pv, ULONG cbMax, ULONG *pcbActual)
{
    if (pcbActual && !tt_mem_writable(pcbActual, sizeof(ULONG))) return JET_errInvalidParameter;
    if (pv && cbMax && !tt_mem_writable(pv, cbMax)) return JET_errInvalidParameter;
    if (pcbActual) *pcbActual = 0;
    if (pv && cbMax >= sizeof(WCHAR)) memset(pv, 0, sizeof(WCHAR));
    return JET_errSuccess;
}
static WINAPI LONG tt_JetGetAttachInfoA(void *pv, ULONG cbMax, ULONG *pcbActual)
{
    if (pcbActual && !tt_mem_writable(pcbActual, sizeof(ULONG))) return JET_errInvalidParameter;
    if (pv && cbMax && !tt_mem_writable(pv, cbMax)) return JET_errInvalidParameter;
    if (pcbActual) *pcbActual = 0;
    if (pv && cbMax >= 1) *(BYTE *)pv = 0;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetGetAttachInfoInstanceW(ULONG_PTR inst, void *pv, ULONG cbMax, ULONG *pcbActual) { (void)inst; return tt_JetGetAttachInfoW(pv, cbMax, pcbActual); }
static WINAPI LONG tt_JetGetAttachInfoInstanceA(ULONG_PTR inst, void *pv, ULONG cbMax, ULONG *pcbActual) { (void)inst; return tt_JetGetAttachInfoA(pv, cbMax, pcbActual); }
static WINAPI LONG tt_JetGetLogInfoW(void *pv, ULONG cbMax, ULONG *pcbActual) { return tt_JetGetAttachInfoW(pv, cbMax, pcbActual); }
static WINAPI LONG tt_JetGetLogInfoA(void *pv, ULONG cbMax, ULONG *pcbActual) { return tt_JetGetAttachInfoA(pv, cbMax, pcbActual); }
static WINAPI LONG tt_JetGetLogInfoInstanceW(ULONG_PTR inst, void *pv, ULONG cbMax, ULONG *pcbActual) { (void)inst; return tt_JetGetAttachInfoW(pv, cbMax, pcbActual); }
static WINAPI LONG tt_JetGetLogInfoInstanceA(ULONG_PTR inst, void *pv, ULONG cbMax, ULONG *pcbActual) { (void)inst; return tt_JetGetAttachInfoA(pv, cbMax, pcbActual); }
static WINAPI LONG tt_JetGetLogInfoInstance2W(ULONG_PTR inst, void *pv, ULONG cbMax, ULONG *pcbActual, void *pLogInfo) { (void)inst; (void)pLogInfo; return tt_JetGetAttachInfoW(pv, cbMax, pcbActual); }
static WINAPI LONG tt_JetGetLogInfoInstance2A(ULONG_PTR inst, void *pv, ULONG cbMax, ULONG *pcbActual, void *pLogInfo) { (void)inst; (void)pLogInfo; return tt_JetGetAttachInfoA(pv, cbMax, pcbActual); }
static WINAPI LONG tt_JetGetTruncateLogInfoInstanceW(ULONG_PTR inst, void *pv, ULONG cbMax, ULONG *pcbActual) { (void)inst; return tt_JetGetAttachInfoW(pv, cbMax, pcbActual); }
static WINAPI LONG tt_JetGetTruncateLogInfoInstanceA(ULONG_PTR inst, void *pv, ULONG cbMax, ULONG *pcbActual) { (void)inst; return tt_JetGetAttachInfoA(pv, cbMax, pcbActual); }
static WINAPI LONG tt_JetGetLogFileInfoW(const WCHAR *szLog, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    (void)szLog; (void)infoLevel;
    if (!pvResult || !cbMax || !tt_mem_writable(pvResult, cbMax)) return JET_errInvalidParameter;
    memset(pvResult, 0, cbMax);
    return JET_errFileNotFound;
}
static WINAPI LONG tt_JetGetLogFileInfoA(const char *szLog, void *pvResult, ULONG cbMax, ULONG infoLevel)
{
    A2WOpt l(szLog);
    if (l.invalid) return JET_errInvalidParameter;
    return tt_JetGetLogFileInfoW(l.get(), pvResult, cbMax, infoLevel);
}
static WINAPI LONG tt_JetRemoveLogfileW(const WCHAR *szDb, const WCHAR *szLog, ULONG grbit)
{
    (void)grbit;
    std::string db_s, log_s;
    if (!szDb || !szLog || !read_guest_wstr_ese(szDb, db_s) || !read_guest_wstr_ese(szLog, log_s) ||
        db_s.empty() || log_s.empty()) return JET_errInvalidParameter;
    char *up = tt_win_to_unix(log_s.c_str());
    if (!up) return JET_errFileNotFound;
    std::string ulog(up);
    free(up);
    if (unlink(ulog.c_str()) != 0)
        return errno == ENOENT ? JET_errFileNotFound : jet_err_from_errno(errno);
    return JET_errSuccess;
}
static WINAPI LONG tt_JetRemoveLogfileA(const char *szDb, const char *szLog, ULONG grbit)
{
    A2WOpt d(szDb), l(szLog);
    if (d.invalid || l.invalid || !d.get() || !l.get()) return JET_errInvalidParameter;
    return tt_JetRemoveLogfileW(d.get(), l.get(), grbit);
}

static LONG jet_open_file_impl(ULONG_PTR inst_h, bool check_inst, const WCHAR *szFile, ULONG_PTR *phf, ULONG *pulLow, ULONG *pulHigh)
{
    ULONG_PTR z_hf = 0;
    ULONG z_ul = 0;
    if (!phf || !tt_probe_poke_copy(phf, &z_hf, sizeof z_hf)) return JET_errInvalidParameter;
    if (pulLow && !tt_probe_poke_copy(pulLow, &z_ul, sizeof z_ul)) return JET_errInvalidParameter;
    if (pulHigh && !tt_probe_poke_copy(pulHigh, &z_ul, sizeof z_ul)) return JET_errInvalidParameter;
    std::string futf8;
    if (!szFile || !read_guest_wstr_ese(szFile, futf8) || futf8.empty()) return JET_errInvalidParameter;
    if (check_inst) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (!find_instance(inst_h)) return JET_errInvalidInstance;
    } else {
        tt::SysvScopedWrLock lk(g_ese_lock);
        for (const auto &kv : g_instances)
            if (kv.second->multi_instance) return JET_errRunningInMultiInstanceMode;
    }
    char *up = tt_win_to_unix(futf8.c_str());
    if (!up) return JET_errFileNotFound;
    std::string upath(up);
    free(up);
    struct stat st{};
    int fd = tt_open_regular_ro(upath.c_str(), &st);
    if (fd < 0) return errno == ENOENT ? JET_errFileNotFound : jet_err_from_errno(errno);
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    uint64_t fsz = st.st_size > 0 ? (uint64_t)st.st_size : 0;
    EseRef<EseFileHandle> fh(new (std::nothrow) EseFileHandle());
    if (!fh) { close(fd); return JET_errOutOfMemory; }
    fh->fd = fd;
    fh->inst = inst_h;
    fh->unix_path = std::move(upath);
    ULONG_PTR h = 0;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (!tt::try_alloc_probe(sizeof(std::pair<const ULONG_PTR, EseRef<EseFileHandle>>) + 64u))
            return JET_errOutOfMemory;
        h = g_next_file_h++;
        g_ese_files[h] = std::move(fh);
    }
    ULONG lo = (ULONG)(fsz & 0xFFFFFFFFull), hi = (ULONG)(fsz >> 32);
    if ((pulLow && !tt_probe_poke_copy(pulLow, &lo, sizeof lo)) ||
        (pulHigh && !tt_probe_poke_copy(pulHigh, &hi, sizeof hi)) ||
        !tt_probe_poke_copy(phf, &h, sizeof h)) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        g_ese_files.erase(h);
        return JET_errInvalidParameter;
    }
    return JET_errSuccess;
}

static WINAPI LONG tt_JetOpenFileW(const WCHAR *szFile, ULONG_PTR *phf, ULONG *pulLow, ULONG *pulHigh)
{
    return jet_open_file_impl(0, false, szFile, phf, pulLow, pulHigh);
}
static WINAPI LONG tt_JetOpenFileA(const char *szFile, ULONG_PTR *phf, ULONG *pulLow, ULONG *pulHigh)
{
    A2WOpt f(szFile);
    if (f.invalid || !f.get()) return JET_errInvalidParameter;
    return jet_open_file_impl(0, false, f.get(), phf, pulLow, pulHigh);
}
static WINAPI LONG tt_JetOpenFileInstanceW(ULONG_PTR inst, const WCHAR *szFile, ULONG_PTR *phf, ULONG *pulLow, ULONG *pulHigh)
{
    return jet_open_file_impl(inst, true, szFile, phf, pulLow, pulHigh);
}
static WINAPI LONG tt_JetOpenFileInstanceA(ULONG_PTR inst, const char *szFile, ULONG_PTR *phf, ULONG *pulLow, ULONG *pulHigh)
{
    A2WOpt f(szFile);
    if (f.invalid || !f.get()) return JET_errInvalidParameter;
    return jet_open_file_impl(inst, true, f.get(), phf, pulLow, pulHigh);
}
static WINAPI LONG tt_JetOpenFileSectionInstanceW(ULONG_PTR inst, const WCHAR *szFile, ULONG_PTR *phf, LONG iSec, LONG cSec, ULONG *pulLow, ULONG *pulHigh, LONG lRes, ULONG grbit)
{
    (void)iSec; (void)cSec; (void)lRes; (void)grbit;
    return jet_open_file_impl(inst, true, szFile, phf, pulLow, pulHigh);
}
static WINAPI LONG tt_JetOpenFileSectionInstanceA(ULONG_PTR inst, const char *szFile, ULONG_PTR *phf, LONG iSec, LONG cSec, ULONG *pulLow, ULONG *pulHigh, LONG lRes, ULONG grbit)
{
    A2WOpt f(szFile);
    if (f.invalid || !f.get()) return JET_errInvalidParameter;
    return tt_JetOpenFileSectionInstanceW(inst, f.get(), phf, iSec, cSec, pulLow, pulHigh, lRes, grbit);
}
static WINAPI LONG tt_JetReadFileInstance(ULONG_PTR inst, ULONG_PTR hf, void *pv, ULONG cb, ULONG *pcbActual)
{
    if (pcbActual && !tt_mem_writable(pcbActual, sizeof(ULONG))) return JET_errInvalidParameter;
    if (pcbActual) *pcbActual = 0;
    if (cb && (!pv || !tt_mem_writable(pv, cb))) return JET_errInvalidParameter;
    EseRef<EseFileHandle> fh;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (inst && !find_instance(inst)) return JET_errInvalidInstance;
        auto it = g_ese_files.find(hf);
        if (it == g_ese_files.end() || !it->second || (inst && it->second->inst && it->second->inst != inst))
            return JET_errInvalidParameter;
        fh = it->second;
    }
    if (cb == 0) return JET_errSuccess;
    ssize_t n;
    do { n = read(fh->fd, pv, cb); } while (n < 0 && errno == EINTR);
    if (n < 0) return jet_err_from_errno(errno);
    if (pcbActual) *pcbActual = (ULONG)n;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetReadFile(ULONG_PTR hf, void *pv, ULONG cb, ULONG *pcbActual)
{
    return tt_JetReadFileInstance(0, hf, pv, cb, pcbActual);
}
static WINAPI LONG tt_JetCloseFileInstance(ULONG_PTR inst, ULONG_PTR hf)
{
    EseRef<EseFileHandle> fh;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (inst && !find_instance(inst)) return JET_errInvalidInstance;
        auto it = g_ese_files.find(hf);
        if (it == g_ese_files.end() || !it->second || (inst && it->second->inst && it->second->inst != inst))
            return JET_errInvalidParameter;
        fh = std::move(it->second);
        g_ese_files.erase(it);
    }
    return JET_errSuccess;
}
static WINAPI LONG tt_JetCloseFile(ULONG_PTR hf) { return tt_JetCloseFileInstance(0, hf); }

static LONG jet_restore_work(ULONG_PTR inst_h, bool check_inst, const WCHAR *szSrc, const WCHAR *szDest, void *pfn)
{
    if (pfn && !tt_code_callable((const void *)pfn)) return JET_errInvalidParameter;
    std::string src_s, dst_s;
    if (!szSrc || !read_guest_wstr_ese(szSrc, src_s) || src_s.empty()) return JET_errInvalidParameter;
    if (szDest && !read_guest_wstr_ese(szDest, dst_s)) return JET_errInvalidParameter;
    if (check_inst) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (!find_instance(inst_h)) return JET_errInvalidInstance;
    } else {
        tt::SysvScopedWrLock lk(g_ese_lock);
        for (const auto &kv : g_instances)
            if (kv.second->multi_instance) return JET_errRunningInMultiInstanceMode;
    }
    char *usrc = tt_win_to_unix(src_s.c_str());
    if (!usrc) return JET_errNoBackupDirectory;
    std::string src_dir(usrc);
    free(usrc);
    src_dir = strip_trailing_slashes_ese(src_dir);
    int sdfd;
    do { sdfd = open(src_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (sdfd < 0 && errno == EINTR);
    if (sdfd < 0)
        return JET_errNoBackupDirectory;
    if (szDest && !dst_s.empty()) {
        char *udst = tt_win_to_unix(dst_s.c_str());
        if (!udst) { close(sdfd); return JET_errInvalidParameter; }
        std::string dst_dir = strip_trailing_slashes_ese(std::string(udst));
        free(udst);
        if (!ensure_real_dir_ese(dst_dir)) {
            close(sdfd);
            return JET_errNoBackupDirectory;
        }
        if (dst_dir != src_dir) {
            DIR *d = fdopendir(sdfd);
            if (!d) { close(sdfd); return JET_errDiskIO; }
            sdfd = -1;
            struct dirent *ent = nullptr;
            while ((ent = readdir(d)) != nullptr) {
                if (ent->d_name[0] == '.') continue;
                struct stat est{};
                if (fstatat(dirfd(d), ent->d_name, &est, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(est.st_mode)) {
                    std::string sp = src_dir + "/" + ent->d_name;
                    LONG ce = JET_errSuccess;
                    if (!copy_host_file_atomic(sp, dst_dir + "/" + ent->d_name, ce)) {
                        closedir(d);
                        return ce;
                    }
                }
            }
            closedir(d);
        }
    }
    if (sdfd >= 0) close(sdfd);
    return JET_errSuccess;
}

static void jet_restore_notify(void *pfn)
{
    if (!pfn) return;
    JET_SNPROG_ prog = { sizeof(JET_SNPROG_), 100, 100 };
    jet_call_status(pfn, 0, 1 /* JET_snpRestore */, 2 /* JET_sntComplete */, &prog);
}

static LONG jet_restore_impl(ULONG_PTR inst_h, bool check_inst, const WCHAR *szSrc, const WCHAR *szDest, void *pfn)
{
    LONG err = jet_restore_work(inst_h, check_inst, szSrc, szDest, pfn);
    if (err == JET_errSuccess) jet_restore_notify(pfn);
    return err;
}

static WINAPI LONG tt_JetRestoreW(const WCHAR *sz, void *pfn) { return jet_restore_impl(0, false, sz, nullptr, pfn); }
static WINAPI LONG tt_JetRestoreA(const char *sz, void *pfn)
{
    LONG err;
    {
        A2WOpt s(sz);
        if (s.invalid || !s.get()) return JET_errInvalidParameter;
        err = jet_restore_work(0, false, s.get(), nullptr, pfn);
    }
    if (err == JET_errSuccess) jet_restore_notify(pfn);
    return err;
}
static WINAPI LONG tt_JetRestore2W(const WCHAR *sz, const WCHAR *szDest, void *pfn) { return jet_restore_impl(0, false, sz, szDest, pfn); }
static WINAPI LONG tt_JetRestore2A(const char *sz, const char *szDest, void *pfn)
{
    LONG err;
    {
        A2WOpt s(sz), d(szDest);
        if (s.invalid || d.invalid || !s.get()) return JET_errInvalidParameter;
        err = jet_restore_work(0, false, s.get(), d.get(), pfn);
    }
    if (err == JET_errSuccess) jet_restore_notify(pfn);
    return err;
}
static WINAPI LONG tt_JetRestoreInstanceW(ULONG_PTR inst, const WCHAR *sz, const WCHAR *szDest, void *pfn)
{
    return jet_restore_impl(inst, true, sz, szDest, pfn);
}
static WINAPI LONG tt_JetRestoreInstanceA(ULONG_PTR inst, const char *sz, const char *szDest, void *pfn)
{
    LONG err;
    {
        A2WOpt s(sz), d(szDest);
        if (s.invalid || d.invalid || !s.get()) return JET_errInvalidParameter;
        err = jet_restore_work(inst, true, s.get(), d.get(), pfn);
    }
    if (err == JET_errSuccess) jet_restore_notify(pfn);
    return err;
}
static WINAPI LONG tt_JetExternalRestoreW(WCHAR *a1, WCHAR *a2, void *a3, LONG a4, WCHAR *a5, LONG a6, LONG a7, void *a8)
{
    (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7;
    return jet_restore_impl(0, false, a1, nullptr, a8);
}
static WINAPI LONG tt_JetExternalRestoreA(char *a1, char *a2, void *a3, LONG a4, char *a5, LONG a6, LONG a7, void *a8)
{
    (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7;
    LONG err;
    {
        A2WOpt s(a1);
        if (s.invalid || !s.get()) return JET_errInvalidParameter;
        err = jet_restore_work(0, false, s.get(), nullptr, a8);
    }
    if (err == JET_errSuccess) jet_restore_notify(a8);
    return err;
}
static WINAPI LONG tt_JetExternalRestore2W(WCHAR *a1, WCHAR *a2, void *a3, LONG a4, WCHAR *a5, LONG a6, LONG a7, WCHAR *a8, ULONG a9, void *a10)
{
    (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9;
    return jet_restore_impl(0, false, a1, nullptr, a10);
}
static WINAPI LONG tt_JetExternalRestore2A(char *a1, char *a2, void *a3, LONG a4, char *a5, LONG a6, LONG a7, char *a8, ULONG a9, void *a10)
{
    (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9;
    LONG err;
    {
        A2WOpt s(a1);
        if (s.invalid || !s.get()) return JET_errInvalidParameter;
        err = jet_restore_work(0, false, s.get(), nullptr, a10);
    }
    if (err == JET_errSuccess) jet_restore_notify(a10);
    return err;
}

static WINAPI LONG tt_JetOSSnapshotPrepare(ULONG_PTR *psnapId, ULONG grbit)
{
    if (!psnapId || !tt_mem_writable(psnapId, sizeof(ULONG_PTR))) return JET_errInvalidParameter;
    ULONG_PTR id = 0;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (!ese_map_node_oom_ok(g_snapshots)) return JET_errOutOfMemory;
        id = g_next_snap_id++;
        EseSnapshot snap;
        snap.state = EseSnapshot::PREPARED;
        snap.grbit = grbit;
        g_snapshots.emplace(id, std::move(snap));
    }
    if (!tt_poke(psnapId, id)) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        g_snapshots.erase(id);
        return JET_errInvalidParameter;
    }
    return JET_errSuccess;
}
static WINAPI LONG tt_JetOSSnapshotPrepareInstance(ULONG_PTR snapId, ULONG_PTR inst_h, ULONG grbit)
{
    (void)grbit;
    tt::SysvScopedWrLock lk(g_ese_lock);
    auto sit = g_snapshots.find(snapId);
    if (sit == g_snapshots.end()) return JET_errOSSnapshotInvalidSnapId;
    if (sit->second.state != EseSnapshot::PREPARED) return JET_errOSSnapshotInvalidSequence;
    EseInstance *inst = find_instance(inst_h);
    if (!inst) return JET_errInvalidInstance;
    auto cit = inst->num_params.find(17 /* JET_paramCircularLog */);
    bool circular_log = (cit != inst->num_params.end() && cit->second != 0);
    if (inst->backup_active || inst->surrogate_backup_active ||
        (circular_log && !(sit->second.grbit & 0x00000002u /* JET_bitCopySnapshot */)))
        return JET_errOSSnapshotNotAllowed;
    if (!tt::try_vec_grow(sit->second.instances, sit->second.instances.size() + 1u))
        return JET_errOutOfMemory;
    sit->second.instances.push_back(inst_h);
    return JET_errSuccess;
}
static WINAPI LONG tt_JetOSSnapshotFreezeW(ULONG_PTR snapId, ULONG *pcInstanceInfo, void **paInstanceInfo, ULONG grbit)
{
    (void)grbit;
    if (pcInstanceInfo && !tt_mem_writable(pcInstanceInfo, sizeof(ULONG))) return JET_errInvalidParameter;
    if (paInstanceInfo && !tt_mem_writable(paInstanceInfo, sizeof(void *))) return JET_errInvalidParameter;
    std::vector<EseRef<DatabaseData>> to_save;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        auto sit = g_snapshots.find(snapId);
        if (sit == g_snapshots.end()) return JET_errOSSnapshotInvalidSnapId;
        if (sit->second.state != EseSnapshot::PREPARED) return JET_errOSSnapshotInvalidSequence;
        size_t total_dbs = 0;
        for (auto &kv : g_instances) {
            if (!tt::checked_add(total_dbs, kv.second->databases.size(), &total_dbs))
                return JET_errOutOfMemory;
        }
        if (!tt::try_vec_grow(to_save, total_dbs)) return JET_errOutOfMemory;
        for (auto &kv : g_instances)
            for (auto &dbkv : kv.second->databases)
                to_save.push_back(dbkv.second);
        sit->second.state = EseSnapshot::FROZEN;
    }
    LONG err = save_and_flush_dbs(to_save, true);
    if (err < 0) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        auto sit = g_snapshots.find(snapId);
        if (sit != g_snapshots.end()) sit->second.state = EseSnapshot::PREPARED;
        return err;
    }
    if (pcInstanceInfo) *pcInstanceInfo = 0;
    if (paInstanceInfo) *paInstanceInfo = nullptr;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetOSSnapshotFreezeA(ULONG_PTR snapId, ULONG *pcInstanceInfo, void **paInstanceInfo, ULONG grbit)
{
    return tt_JetOSSnapshotFreezeW(snapId, pcInstanceInfo, paInstanceInfo, grbit);
}
static WINAPI LONG tt_JetOSSnapshotGetFreezeInfoW(ULONG_PTR snapId, ULONG *pcInstanceInfo, void **paInstanceInfo, ULONG grbit)
{
    (void)grbit;
    if (pcInstanceInfo && !tt_mem_writable(pcInstanceInfo, sizeof(ULONG))) return JET_errInvalidParameter;
    if (paInstanceInfo && !tt_mem_writable(paInstanceInfo, sizeof(void *))) return JET_errInvalidParameter;
    {
        tt::ScopedRdLock lk(g_ese_lock);
        auto sit = g_snapshots.find(snapId);
        if (sit == g_snapshots.end()) return JET_errOSSnapshotInvalidSnapId;
        if (sit->second.state != EseSnapshot::FROZEN) return JET_errOSSnapshotInvalidSequence;
    }
    if (pcInstanceInfo) *pcInstanceInfo = 0;
    if (paInstanceInfo) *paInstanceInfo = nullptr;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetOSSnapshotGetFreezeInfoA(ULONG_PTR snapId, ULONG *pcInstanceInfo, void **paInstanceInfo, ULONG grbit)
{
    return tt_JetOSSnapshotGetFreezeInfoW(snapId, pcInstanceInfo, paInstanceInfo, grbit);
}
static WINAPI LONG tt_JetOSSnapshotThaw(ULONG_PTR snapId, ULONG grbit)
{
    (void)grbit;
    tt::SysvScopedWrLock lk(g_ese_lock);
    auto sit = g_snapshots.find(snapId);
    if (sit == g_snapshots.end()) return JET_errOSSnapshotInvalidSnapId;
    if (sit->second.state != EseSnapshot::FROZEN) return JET_errOSSnapshotInvalidSequence;
    if (sit->second.grbit & 0x00000004u /* JET_bitContinueAfterThaw */)
        sit->second.state = EseSnapshot::THAWED;
    else
        g_snapshots.erase(sit);
    return JET_errSuccess;
}
static WINAPI LONG tt_JetOSSnapshotAbort(ULONG_PTR snapId, ULONG grbit)
{
    (void)grbit;
    tt::SysvScopedWrLock lk(g_ese_lock);
    auto sit = g_snapshots.find(snapId);
    if (sit == g_snapshots.end()) return JET_errOSSnapshotInvalidSnapId;
    g_snapshots.erase(sit);
    return JET_errSuccess;
}
static WINAPI LONG tt_JetOSSnapshotEnd(ULONG_PTR snapId, ULONG grbit)
{
    (void)grbit;
    tt::SysvScopedWrLock lk(g_ese_lock);
    auto sit = g_snapshots.find(snapId);
    if (sit == g_snapshots.end()) return JET_errOSSnapshotInvalidSnapId;
    g_snapshots.erase(sit);
    return JET_errSuccess;
}
static WINAPI LONG tt_JetOSSnapshotTruncateLog(ULONG_PTR snapId, ULONG grbit)
{
    (void)grbit;
    tt::ScopedWrLock lk(g_ese_lock);
    auto sit = g_snapshots.find(snapId);
    if (sit == g_snapshots.end()) return JET_errOSSnapshotInvalidSnapId;
    if (sit->second.state != EseSnapshot::THAWED && sit->second.state != EseSnapshot::FROZEN)
        return JET_errOSSnapshotInvalidSequence;
    sit->second.log_truncated = true;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetOSSnapshotTruncateLogInstance(ULONG_PTR snapId, ULONG_PTR inst_h, ULONG grbit)
{
    (void)grbit;
    tt::ScopedWrLock lk(g_ese_lock);
    auto sit = g_snapshots.find(snapId);
    if (sit == g_snapshots.end()) return JET_errOSSnapshotInvalidSnapId;
    if (sit->second.state != EseSnapshot::THAWED && sit->second.state != EseSnapshot::FROZEN)
        return JET_errOSSnapshotInvalidSequence;
    EseInstance *inst = find_instance(inst_h);
    if (!inst) return JET_errInvalidInstance;
    inst->log_gen_truncated++;
    sit->second.log_truncated = true;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetSnapshotStartW(ULONG_PTR inst_h, const WCHAR *szSnap, ULONG grbit)
{
    (void)grbit;
    std::string sname;
    if (!szSnap || !read_guest_wstr_ese(szSnap, sname) || sname.empty()) return JET_errInvalidParameter;
    std::vector<EseRef<DatabaseData>> to_save;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = find_instance(inst_h);
        if (!inst) return JET_errInvalidInstance;
        if (inst->snapshot_active) return JET_errOSSnapshotInvalidSequence;
        if (!tt::try_vec_grow(to_save, inst->databases.size())) return JET_errOutOfMemory;
        for (auto &kv : inst->databases)
            to_save.push_back(kv.second);
        inst->snapshot_active = true;
        inst->snapshot_name = std::move(sname);
    }
    LONG err = save_and_flush_dbs(to_save, true);
    if (err < 0) {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (EseInstance *inst = find_instance(inst_h)) inst->snapshot_active = false;
    }
    return err;
}
static WINAPI LONG tt_JetSnapshotStartA(ULONG_PTR inst_h, const char *szSnap, ULONG grbit)
{
    A2WOpt s(szSnap);
    if (s.invalid || !s.get()) return JET_errInvalidParameter;
    return tt_JetSnapshotStartW(inst_h, s.get(), grbit);
}
static WINAPI LONG tt_JetSnapshotStop(ULONG_PTR inst_h, ULONG grbit)
{
    (void)grbit;
    tt::ScopedWrLock lk(g_ese_lock);
    EseInstance *inst = find_instance(inst_h);
    if (!inst) return JET_errInvalidInstance;
    if (!inst->snapshot_active) return JET_errOSSnapshotInvalidSequence;
    inst->snapshot_active = false;
    inst->snapshot_name.clear();
    return JET_errSuccess;
}

static LONG jet_compact_work(ULONG_PTR sesid, const WCHAR *szSrc, const WCHAR *szDst, void *pfn, void *pConv, ULONG grbit)
{
    (void)pConv; (void)grbit;
    if (pfn && !tt_code_callable((const void *)pfn)) return JET_errInvalidParameter;
    std::string src_s, dst_s;
    if (!szSrc || !szDst || !read_guest_wstr_ese(szSrc, src_s) || !read_guest_wstr_ese(szDst, dst_s) ||
        src_s.empty() || dst_s.empty()) return JET_errInvalidParameter;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
    }
    char *usrc = tt_win_to_unix(src_s.c_str());
    char *udst = tt_win_to_unix(dst_s.c_str());
    if (!usrc || !udst) { free(usrc); free(udst); return JET_errDatabaseNotFound; }
    std::string src_u(usrc), dst_u(udst);
    free(usrc); free(udst);
    DatabaseData db;
    /* after the background saves of a detached/attached copy (src or dst), under each path's io_lock in turn */
    auto src_io = db_io_for(src_u);
    if (!src_io) return JET_errOutOfMemory;
    DbIoPruneGuard src_prune(&src_io);
    wait_db_io_idle(src_io);
    LONG err;
    { tt::SysvScopedLock io_lk(src_io->io_lock); err = load_database_from_disk(src_u, db); }
    if (err == JET_errFileNotFound) return JET_errDatabaseNotFound;
    if (err < 0) return err;
    db.unix_path = dst_u;
    auto dst_io = db_io_for(dst_u);
    if (!dst_io) return JET_errOutOfMemory;
    DbIoPruneGuard dst_prune(&dst_io);
    wait_db_io_idle(dst_io);
    { tt::SysvScopedLock io_lk(dst_io->io_lock); err = save_database_to_disk(db, dst_io->held >= 0 ? &dst_io->held : nullptr); }
    return err < 0 ? err : JET_errSuccess;
}
static WINAPI LONG tt_JetCompactW(ULONG_PTR sesid, const WCHAR *szSrc, const WCHAR *szDst, void *pfn, void *pConv, ULONG grbit)
{
    LONG err = jet_compact_work(sesid, szSrc, szDst, pfn, pConv, grbit);
    if (err == JET_errSuccess && pfn) {
        JET_SNPROG_ prog = { sizeof(JET_SNPROG_), 100, 100 };
        jet_call_status(pfn, sesid, 2 /* JET_snpCompact */, 2 /* JET_sntComplete */, &prog);
    }
    return err;
}
static WINAPI LONG tt_JetCompactA(ULONG_PTR sesid, const char *szSrc, const char *szDst, void *pfn, void *pConv, ULONG grbit)
{
    LONG err;
    {
        A2WOpt s(szSrc), d(szDst);
        if (s.invalid || d.invalid || !s.get() || !d.get()) return JET_errInvalidParameter;
        err = jet_compact_work(sesid, s.get(), d.get(), pfn, pConv, grbit);
    }
    if (err == JET_errSuccess && pfn) {
        JET_SNPROG_ prog = { sizeof(JET_SNPROG_), 100, 100 };
        jet_call_status(pfn, sesid, 2 /* JET_snpCompact */, 2 /* JET_sntComplete */, &prog);
    }
    return err;
}
static LONG jet_defrag3_work(ULONG_PTR sesid, ULONG dbid, const WCHAR *szTable, ULONG *pcPasses, ULONG *pcSec, ULONG csecMax, void *pfn, ULONG grbit)
{
    (void)csecMax; (void)grbit;
    if (pfn && !tt_code_callable((const void *)pfn)) return JET_errInvalidParameter;
    std::string tbl_s;
    if (szTable && !read_guest_wstr_ese(szTable, tbl_s)) return JET_errInvalidParameter;
    std::string tbl_k = tbl_s.empty() ? std::string() : to_lower_ascii(tbl_s);
    if (pcPasses && !tt_mem_writable(pcPasses, sizeof(ULONG))) return JET_errInvalidParameter;
    if (pcSec && !tt_mem_writable(pcSec, sizeof(ULONG))) return JET_errInvalidParameter;
    EseRef<DatabaseData> save_db;
    {
        tt::SysvScopedRdLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *s = find_session(sesid, &inst);
        if (!s || !inst) return JET_errInvalidSesid;
        auto oit = s->open_dbs.find(dbid);
        if (oit == s->open_dbs.end()) return JET_errInvalidDatabaseId;
        auto dit = inst->databases.find(oit->second);
        if (dit == inst->databases.end()) return JET_errInvalidDatabaseId;
        if (!tbl_k.empty() && !dit->second->tables.count(tbl_k))
            return JET_errObjectNotFound;
        save_db = dit->second;
    }
    LONG err = save_db ? save_and_flush_dbs({ save_db }, true) : JET_errSuccess;
    if (err < 0) return err;
    if (pcPasses) *pcPasses = 1;
    if (pcSec) *pcSec = 0;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetDefragment3W(ULONG_PTR sesid, ULONG dbid, const WCHAR *szTable, ULONG *pcPasses, ULONG *pcSec, ULONG csecMax, void *pfn, ULONG grbit)
{
    LONG err = jet_defrag3_work(sesid, dbid, szTable, pcPasses, pcSec, csecMax, pfn, grbit);
    if (err == JET_errSuccess && pfn) {
        JET_SNPROG_ prog = { sizeof(JET_SNPROG_), 100, 100 };
        jet_call_status(pfn, sesid, 4 /* JET_snpDefragment */, 2 /* JET_sntComplete */, &prog);
    }
    return err;
}
static WINAPI LONG tt_JetDefragment3A(ULONG_PTR sesid, ULONG dbid, const char *szTable, ULONG *pcPasses, ULONG *pcSec, ULONG csecMax, void *pfn, ULONG grbit)
{
    LONG err;
    {
        A2WOpt t(szTable);
        if (t.invalid) return JET_errInvalidParameter;
        err = jet_defrag3_work(sesid, dbid, t.get(), pcPasses, pcSec, csecMax, pfn, grbit);
    }
    if (err == JET_errSuccess && pfn) {
        JET_SNPROG_ prog = { sizeof(JET_SNPROG_), 100, 100 };
        jet_call_status(pfn, sesid, 4 /* JET_snpDefragment */, 2 /* JET_sntComplete */, &prog);
    }
    return err;
}
static WINAPI LONG tt_JetDefragment2W(ULONG_PTR sesid, ULONG dbid, const WCHAR *szTable, ULONG *pcPasses, ULONG *pcSec, void *pfn, ULONG grbit)
{
    return tt_JetDefragment3W(sesid, dbid, szTable, pcPasses, pcSec, 0, pfn, grbit);
}
static WINAPI LONG tt_JetDefragment2A(ULONG_PTR sesid, ULONG dbid, const char *szTable, ULONG *pcPasses, ULONG *pcSec, void *pfn, ULONG grbit)
{
    return tt_JetDefragment3A(sesid, dbid, szTable, pcPasses, pcSec, 0, pfn, grbit);
}
static WINAPI LONG tt_JetDefragmentW(ULONG_PTR sesid, ULONG dbid, const WCHAR *szTable, ULONG *pcPasses, ULONG *pcSec, ULONG grbit)
{
    return tt_JetDefragment3W(sesid, dbid, szTable, pcPasses, pcSec, 0, nullptr, grbit);
}
static WINAPI LONG tt_JetDefragmentA(ULONG_PTR sesid, ULONG dbid, const char *szTable, ULONG *pcPasses, ULONG *pcSec, ULONG grbit)
{
    return tt_JetDefragment3A(sesid, dbid, szTable, pcPasses, pcSec, 0, nullptr, grbit);
}
static WINAPI LONG tt_JetConvertDDLW(ULONG_PTR sesid, ULONG dbid, ULONG op, void *pvParam, ULONG cbParam)
{
    if (cbParam && (!pvParam || !tt_mem_readable(pvParam, cbParam))) return JET_errInvalidParameter;
    tt::SysvScopedWrLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *s = find_session(sesid, &inst);
    if (!s || !inst) return JET_errInvalidSesid;
    if (!s->open_dbs.count(dbid)) return JET_errInvalidDatabaseId;
    if (op == 0) return JET_errInvalidParameter;
    return JET_errFeatureNotAvailable;
}
static WINAPI LONG tt_JetConvertDDLA(ULONG_PTR sesid, ULONG dbid, ULONG op, void *pvParam, ULONG cbParam)
{
    return tt_JetConvertDDLW(sesid, dbid, op, pvParam, cbParam);
}
static WINAPI LONG tt_JetUpgradeDatabaseW(ULONG_PTR sesid, const WCHAR *szFile, const WCHAR *szSLV, ULONG grbit)
{
    (void)grbit;
    std::string f_s, slv_s;
    if (!szFile || !read_guest_wstr_ese(szFile, f_s) || f_s.empty()) return JET_errInvalidParameter;
    if (szSLV && !read_guest_wstr_ese(szSLV, slv_s)) return JET_errInvalidParameter;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        if (!find_session(sesid)) return JET_errInvalidSesid;
    }
    char *uf = tt_win_to_unix(f_s.c_str());
    if (!uf) return JET_errFileNotFound;
    std::string upath(uf);
    free(uf);
    DatabaseData db;
    auto io = db_io_for(upath);
    if (!io) return JET_errOutOfMemory;
    DbIoPruneGuard io_prune(&io);
    wait_db_io_idle(io);   /* a detach's background save lands first */
    tt::SysvScopedLock io_lk(io->io_lock);
    LONG err = load_database_from_disk(upath, db);
    if (err < 0) return err;
    db.unix_path = upath;
    return save_database_to_disk(db, io->held >= 0 ? &io->held : nullptr);
}
static WINAPI LONG tt_JetUpgradeDatabaseA(ULONG_PTR sesid, const char *szFile, const char *szSLV, ULONG grbit)
{
    A2WOpt f(szFile), s(szSLV);
    if (f.invalid || s.invalid || !f.get()) return JET_errInvalidParameter;
    return tt_JetUpgradeDatabaseW(sesid, f.get(), s.get(), grbit);
}
static WINAPI LONG tt_JetDBUtilitiesW(void *pdbutil)
{
    if (!pdbutil || !tt_mem_readable(pdbutil, sizeof(ULONG) * 2)) return JET_errInvalidParameter;
    ULONG hdr[2] = {};
    memcpy(hdr, pdbutil, sizeof(hdr));
    if (hdr[0] < sizeof(ULONG) * 2 || hdr[1] == 0) return JET_errInvalidParameter;
    return JET_errFeatureNotAvailable;
}
static WINAPI LONG tt_JetDBUtilitiesA(void *pdbutil) { return tt_JetDBUtilitiesW(pdbutil); }
static WINAPI LONG tt_JetDatabaseScan(ULONG_PTR sesid, ULONG dbid, ULONG *pcsecMax, ULONG csecSleep, void *pfn, ULONG grbit)
{
    (void)csecSleep; (void)grbit;
    if (pfn && !tt_code_callable((const void *)pfn)) return JET_errInvalidParameter;
    if (pcsecMax && !tt_mem_writable(pcsecMax, sizeof(ULONG))) return JET_errInvalidParameter;
    ULONG rows_checked = 0;
    {
        tt::SysvScopedWrLock lk(g_ese_lock);
        EseInstance *inst = nullptr;
        EseSession *s = find_session(sesid, &inst);
        if (!s || !inst) return JET_errInvalidSesid;
        auto oit = s->open_dbs.find(dbid);
        if (oit == s->open_dbs.end()) return JET_errInvalidDatabaseId;
        auto dit = inst->databases.find(oit->second);
        if (dit == inst->databases.end()) return JET_errInvalidDatabaseId;
        for (const auto &tkv : dit->second->tables)
            rows_checked += (ULONG)tkv.second.live_row_count();
    }
    if (pcsecMax) *pcsecMax = 0;
    if (pfn) {
        JET_SNPROG_ prog = { sizeof(JET_SNPROG_), rows_checked, rows_checked };
        jet_call_status(pfn, sesid, 8 /* JET_snpScrub */, 2 /* JET_sntComplete */, &prog);
    }
    return JET_errSuccess;
}
static WINAPI LONG tt_JetGetDatabasePages(ULONG_PTR sesid, ULONG dbid, ULONG pgnoStart, ULONG cpg, void *pv, ULONG cb, ULONG *pcbActual, ULONG grbit)
{
    (void)pgnoStart; (void)grbit;
    if (pcbActual && !tt_mem_writable(pcbActual, sizeof(ULONG))) return JET_errInvalidParameter;
    if (pcbActual) *pcbActual = 0;
    if (!cpg || !pv || !cb || !tt_mem_writable(pv, cb)) return JET_errInvalidParameter;
    tt::SysvScopedRdLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *s = find_session(sesid, &inst);
    if (!s || !inst) return JET_errInvalidSesid;
    if (!s->open_dbs.count(dbid)) return JET_errInvalidDatabaseId;
    return JET_errFeatureNotAvailable;
}
static WINAPI LONG tt_JetPatchDatabasePagesW(ULONG_PTR sesid, ULONG dbid, ULONG pgnoStart, ULONG cpg, void *pv, ULONG cb, ULONG grbit)
{
    (void)pgnoStart; (void)grbit;
    if (!cpg || !pv || !cb || !tt_mem_readable(pv, cb)) return JET_errInvalidParameter;
    tt::SysvScopedWrLock lk(g_ese_lock);
    EseInstance *inst = nullptr;
    EseSession *s = find_session(sesid, &inst);
    if (!s || !inst) return JET_errInvalidSesid;
    if (!s->open_dbs.count(dbid)) return JET_errInvalidDatabaseId;
    return JET_errFeatureNotAvailable;
}
static WINAPI LONG tt_JetPatchDatabasePagesA(ULONG_PTR sesid, ULONG dbid, ULONG pgnoStart, ULONG cpg, void *pv, ULONG cb, ULONG grbit)
{
    return tt_JetPatchDatabasePagesW(sesid, dbid, pgnoStart, cpg, pv, cb, grbit);
}
static WINAPI LONG tt_JetGetPageInfo2(const void *pvPages, ULONG cbPages, void *rgPageInfo, ULONG cbPageInfo, ULONG grbit, ULONG infoLevel)
{
    (void)grbit;
    if (!pvPages || !rgPageInfo || cbPages < 4096u || (cbPages & 4095u) != 0) return JET_errInvalidParameter;
    if (infoLevel > 1u) return JET_errInvalidParameter;
    if (cbPageInfo < sizeof(JET_PAGEINFO_)) return JET_errInvalidBufferSize;
    if (!tt_mem_readable(pvPages, cbPages) || !tt_mem_writable(rgPageInfo, cbPageInfo))
        return JET_errInvalidParameter;
    ULONG n_pages = cbPages / 4096u;
    ULONG n_info = cbPageInfo / (ULONG)sizeof(JET_PAGEINFO_);
    ULONG n = n_pages < n_info ? n_pages : n_info;
    memset(rgPageInfo, 0, cbPageInfo);
    const BYTE *p = (const BYTE *)pvPages;
    JET_PAGEINFO_ *out = (JET_PAGEINFO_ *)rgPageInfo;
    for (ULONG i = 0; i < n; i++) {
        const BYTE *pg = p + (size_t)i * 4096u;
        bool nonzero = false;
        ULONG xor_csum = 0;
        for (size_t j = 0; j < 4096u; j += 4) {
            ULONG w = 0;
            memcpy(&w, pg + j, 4);
            if (w) nonzero = true;
            if (j >= 4) xor_csum ^= w;
        }
        ULONG stored_csum = 0;
        memcpy(&stored_csum, pg, 4);
        out[i].pgno = i + 1;
        out[i].fPageIsInitialized = nonzero ? 1u : 0u;
        out[i].checksumActual = stored_csum;
        out[i].checksumExpected = xor_csum;
    }
    return JET_errSuccess;
}
static WINAPI LONG tt_JetGetPageInfo(const void *pvPages, ULONG cbPages, void *rgPageInfo, ULONG cbPageInfo, ULONG grbit, ULONG infoLevel)
{
    return tt_JetGetPageInfo2(pvPages, cbPages, rgPageInfo, cbPageInfo, grbit, infoLevel);
}
static WINAPI LONG tt_JetBeginDatabaseIncrementalReseedW(ULONG_PTR inst_h, const WCHAR *szDb, ULONG grbit)
{
    (void)grbit;
    std::string db_s;
    if (!szDb || !read_guest_wstr_ese(szDb, db_s) || db_s.empty()) return JET_errInvalidParameter;
    std::string key = to_lower_ascii(db_s);
    tt::SysvScopedWrLock lk(g_ese_lock);
    EseInstance *inst = find_instance(inst_h);
    if (!inst) return JET_errInvalidInstance;
    if (inst->reseed_dbs.count(key)) return JET_errInvalidOperation;
    if (!ese_map_node_oom_ok(inst->reseed_dbs)) return JET_errOutOfMemory;
    inst->reseed_dbs.insert(std::move(key));
    return JET_errSuccess;
}
static WINAPI LONG tt_JetBeginDatabaseIncrementalReseedA(ULONG_PTR inst_h, const char *szDb, ULONG grbit)
{
    A2WOpt d(szDb);
    if (d.invalid || !d.get()) return JET_errInvalidParameter;
    return tt_JetBeginDatabaseIncrementalReseedW(inst_h, d.get(), grbit);
}
static WINAPI LONG tt_JetEndDatabaseIncrementalReseedW(ULONG_PTR inst_h, const WCHAR *szDb, LONG genMin, LONG genDiv, LONG genMax, ULONG grbit)
{
    (void)genDiv; (void)grbit;
    std::string db_s;
    if (!szDb || !read_guest_wstr_ese(szDb, db_s) || db_s.empty() || genMin > genMax) return JET_errInvalidParameter;
    std::string key = to_lower_ascii(db_s);
    tt::SysvScopedWrLock lk(g_ese_lock);
    EseInstance *inst = find_instance(inst_h);
    if (!inst) return JET_errInvalidInstance;
    if (!inst->reseed_dbs.erase(key)) return JET_errInvalidOperation;
    return JET_errSuccess;
}
static WINAPI LONG tt_JetEndDatabaseIncrementalReseedA(ULONG_PTR inst_h, const char *szDb, LONG genMin, LONG genDiv, LONG genMax, ULONG grbit)
{
    A2WOpt d(szDb);
    if (d.invalid || !d.get()) return JET_errInvalidParameter;
    return tt_JetEndDatabaseIncrementalReseedW(inst_h, d.get(), genMin, genDiv, genMax, grbit);
}
static WINAPI LONG tt_JetEnableFaultInjection(ULONG id, ULONG tag, ULONG prob, ULONG grbit)
{
    (void)tag;
    if (prob > 1000000u) return JET_errInvalidParameter;
    if (grbit & ~0xFFFFu) return JET_errInvalidGrbit;
    if (id == 0) return JET_errInvalidParameter;
    /* Retail Windows 11 esent.dll returns JET_errFeatureNotAvailable for fault injection */
    return JET_errFeatureNotAvailable;
}
static WINAPI LONG tt_JetTest(ULONG op, void *arg)
{
    if (arg && !tt_mem_readable(arg, sizeof(ULONG))) return JET_errInvalidParameter;
    if (op == 0) return JET_errInvalidParameter;
    return JET_errFeatureNotAvailable;
}

/* Debugger extension exports (exact dbgeng.h ABI: DebugExtensionNotify takes ULONG + uint64_t = @12 on i386!) */
static WINAPI LONG tt_esent_DebugExtensionInitialize(ULONG *version, ULONG *flags)
{
    if (!version || !flags || !tt_mem_writable(version, sizeof(ULONG)) || !tt_mem_writable(flags, sizeof(ULONG)))
        return (LONG)0x80070057u /* E_INVALIDARG */;
    *version = 0x00010000u;
    *flags = 0;
    return 0 /* S_OK */;
}
static WINAPI void tt_esent_DebugExtensionNotify(ULONG notify, uint64_t argument)
{
    g_dbgext_notify.store(notify, std::memory_order_relaxed);
    g_dbgext_arg.store(argument, std::memory_order_relaxed);
}
static WINAPI void tt_esent_DebugExtensionUninitialize(void) {}

TT_EXPORTS("esent", esent,
    { "DebugExtensionInitialize", (void *)tt_esent_DebugExtensionInitialize },
    { "DebugExtensionNotify", (void *)tt_esent_DebugExtensionNotify },
    { "DebugExtensionUninitialize", (void *)tt_esent_DebugExtensionUninitialize },
    { "JetAddColumn", (void *)tt_JetAddColumnA }, TT_X(JetAddColumnA), TT_X(JetAddColumnW),
    { "JetAttachDatabase", (void *)tt_JetAttachDatabaseA }, TT_X(JetAttachDatabaseA), TT_X(JetAttachDatabaseW),
    { "JetAttachDatabase2", (void *)tt_JetAttachDatabase2A }, TT_X(JetAttachDatabase2A), TT_X(JetAttachDatabase2W),
    { "JetAttachDatabaseWithStreaming", (void *)tt_JetAttachDatabaseWithStreamingA }, TT_X(JetAttachDatabaseWithStreamingA), TT_X(JetAttachDatabaseWithStreamingW),
    { "JetBackup", (void *)tt_JetBackupA }, TT_X(JetBackupA), TT_X(JetBackupW),
    { "JetBackupInstance", (void *)tt_JetBackupInstanceA }, TT_X(JetBackupInstanceA), TT_X(JetBackupInstanceW),
    { "JetBeginDatabaseIncrementalReseed", (void *)tt_JetBeginDatabaseIncrementalReseedA }, TT_X(JetBeginDatabaseIncrementalReseedA), TT_X(JetBeginDatabaseIncrementalReseedW),
    TT_X(JetBeginExternalBackup), TT_X(JetBeginExternalBackupInstance),
    { "JetBeginSession", (void *)tt_JetBeginSessionA }, TT_X(JetBeginSessionA), TT_X(JetBeginSessionW),
    TT_X(JetBeginSurrogateBackup), TT_X(JetBeginTransaction), TT_X(JetBeginTransaction2),
    TT_X(JetCloseDatabase), TT_X(JetCloseFile), TT_X(JetCloseFileInstance), TT_X(JetCloseTable),
    TT_X(JetCommitTransaction),
    { "JetCompact", (void *)tt_JetCompactA }, TT_X(JetCompactA), TT_X(JetCompactW),
    TT_X(JetComputeStats), TT_X(JetConfigureProcessForCrashDump),
    { "JetConvertDDL", (void *)tt_JetConvertDDLA }, TT_X(JetConvertDDLA), TT_X(JetConvertDDLW),
    { "JetCreateDatabase", (void *)tt_JetCreateDatabaseA }, TT_X(JetCreateDatabaseA), TT_X(JetCreateDatabaseW),
    { "JetCreateDatabase2", (void *)tt_JetCreateDatabase2A }, TT_X(JetCreateDatabase2A), TT_X(JetCreateDatabase2W),
    { "JetCreateDatabaseWithStreaming", (void *)tt_JetCreateDatabaseWithStreamingA }, TT_X(JetCreateDatabaseWithStreamingA), TT_X(JetCreateDatabaseWithStreamingW),
    { "JetCreateIndex", (void *)tt_JetCreateIndexA }, TT_X(JetCreateIndexA), TT_X(JetCreateIndexW),
    { "JetCreateIndex2", (void *)tt_JetCreateIndex2A }, TT_X(JetCreateIndex2A), TT_X(JetCreateIndex2W),
    TT_X(JetCreateIndex3A), TT_X(JetCreateIndex3W),
    { "JetCreateInstance", (void *)tt_JetCreateInstanceA }, TT_X(JetCreateInstanceA), TT_X(JetCreateInstanceW),
    { "JetCreateInstance2", (void *)tt_JetCreateInstance2A }, TT_X(JetCreateInstance2A), TT_X(JetCreateInstance2W),
    { "JetCreateTable", (void *)tt_JetCreateTableA }, TT_X(JetCreateTableA), TT_X(JetCreateTableW),
    { "JetCreateTableColumnIndex", (void *)tt_JetCreateTableColumnIndexA }, TT_X(JetCreateTableColumnIndexA), TT_X(JetCreateTableColumnIndexW),
    { "JetCreateTableColumnIndex2", (void *)tt_JetCreateTableColumnIndex2A }, TT_X(JetCreateTableColumnIndex2A), TT_X(JetCreateTableColumnIndex2W),
    TT_X(JetCreateTableColumnIndex3A), TT_X(JetCreateTableColumnIndex3W),
    { "JetDBUtilities", (void *)tt_JetDBUtilitiesA }, TT_X(JetDBUtilitiesA), TT_X(JetDBUtilitiesW),
    TT_X(JetDatabaseScan),
    { "JetDefragment", (void *)tt_JetDefragmentA }, TT_X(JetDefragmentA), TT_X(JetDefragmentW),
    { "JetDefragment2", (void *)tt_JetDefragment2A }, TT_X(JetDefragment2A), TT_X(JetDefragment2W),
    { "JetDefragment3", (void *)tt_JetDefragment3A }, TT_X(JetDefragment3A), TT_X(JetDefragment3W),
    TT_X(JetDelete),
    { "JetDeleteColumn", (void *)tt_JetDeleteColumnA }, TT_X(JetDeleteColumnA), TT_X(JetDeleteColumnW),
    { "JetDeleteColumn2", (void *)tt_JetDeleteColumn2A }, TT_X(JetDeleteColumn2A), TT_X(JetDeleteColumn2W),
    { "JetDeleteIndex", (void *)tt_JetDeleteIndexA }, TT_X(JetDeleteIndexA), TT_X(JetDeleteIndexW),
    { "JetDeleteTable", (void *)tt_JetDeleteTableA }, TT_X(JetDeleteTableA), TT_X(JetDeleteTableW),
    { "JetDetachDatabase", (void *)tt_JetDetachDatabaseA }, TT_X(JetDetachDatabaseA), TT_X(JetDetachDatabaseW),
    { "JetDetachDatabase2", (void *)tt_JetDetachDatabase2A }, TT_X(JetDetachDatabase2A), TT_X(JetDetachDatabase2W),
    TT_X(JetDupCursor), TT_X(JetDupSession), TT_X(JetEnableFaultInjection),
    { "JetEnableMultiInstance", (void *)tt_JetEnableMultiInstanceA }, TT_X(JetEnableMultiInstanceA), TT_X(JetEnableMultiInstanceW),
    { "JetEndDatabaseIncrementalReseed", (void *)tt_JetEndDatabaseIncrementalReseedA }, TT_X(JetEndDatabaseIncrementalReseedA), TT_X(JetEndDatabaseIncrementalReseedW),
    TT_X(JetEndExternalBackup), TT_X(JetEndExternalBackupInstance), TT_X(JetEndExternalBackupInstance2),
    TT_X(JetEndSession), TT_X(JetEndSurrogateBackup), TT_X(JetEnumerateColumns), TT_X(JetEscrowUpdate),
    { "JetExternalRestore", (void *)tt_JetExternalRestoreA }, TT_X(JetExternalRestoreA), TT_X(JetExternalRestoreW),
    { "JetExternalRestore2", (void *)tt_JetExternalRestore2A }, TT_X(JetExternalRestore2A), TT_X(JetExternalRestore2W),
    TT_X(JetFreeBuffer),
    { "JetGetAttachInfo", (void *)tt_JetGetAttachInfoA }, TT_X(JetGetAttachInfoA), TT_X(JetGetAttachInfoW),
    { "JetGetAttachInfoInstance", (void *)tt_JetGetAttachInfoInstanceA }, TT_X(JetGetAttachInfoInstanceA), TT_X(JetGetAttachInfoInstanceW),
    TT_X(JetGetBookmark),
    { "JetGetColumnInfo", (void *)tt_JetGetColumnInfoA }, TT_X(JetGetColumnInfoA), TT_X(JetGetColumnInfoW),
    TT_X(JetGetCounter),
    { "JetGetCurrentIndex", (void *)tt_JetGetCurrentIndexA }, TT_X(JetGetCurrentIndexA), TT_X(JetGetCurrentIndexW),
    TT_X(JetGetCursorInfo),
    { "JetGetDatabaseFileInfo", (void *)tt_JetGetDatabaseFileInfoA }, TT_X(JetGetDatabaseFileInfoA), TT_X(JetGetDatabaseFileInfoW),
    { "JetGetDatabaseInfo", (void *)tt_JetGetDatabaseInfoA }, TT_X(JetGetDatabaseInfoA), TT_X(JetGetDatabaseInfoW),
    TT_X(JetGetDatabasePages),
    { "JetGetIndexInfo", (void *)tt_JetGetIndexInfoA }, TT_X(JetGetIndexInfoA), TT_X(JetGetIndexInfoW),
    { "JetGetInstanceInfo", (void *)tt_JetGetInstanceInfoA }, TT_X(JetGetInstanceInfoA), TT_X(JetGetInstanceInfoW),
    TT_X(JetGetInstanceMiscInfo), TT_X(JetGetLS), TT_X(JetGetLock),
    { "JetGetLogFileInfo", (void *)tt_JetGetLogFileInfoA }, TT_X(JetGetLogFileInfoA), TT_X(JetGetLogFileInfoW),
    { "JetGetLogInfo", (void *)tt_JetGetLogInfoA }, TT_X(JetGetLogInfoA), TT_X(JetGetLogInfoW),
    { "JetGetLogInfoInstance", (void *)tt_JetGetLogInfoInstanceA }, TT_X(JetGetLogInfoInstanceA), TT_X(JetGetLogInfoInstanceW),
    { "JetGetLogInfoInstance2", (void *)tt_JetGetLogInfoInstance2A }, TT_X(JetGetLogInfoInstance2A), TT_X(JetGetLogInfoInstance2W),
    TT_X(JetGetMaxDatabaseSize),
    { "JetGetObjectInfo", (void *)tt_JetGetObjectInfoA }, TT_X(JetGetObjectInfoA), TT_X(JetGetObjectInfoW),
    TT_X(JetGetPageInfo), TT_X(JetGetPageInfo2), TT_X(JetGetRecordPosition), TT_X(JetGetRecordSize), TT_X(JetGetRecordSize2),
    TT_X(JetGetResourceParam), TT_X(JetGetSecondaryIndexBookmark), TT_X(JetGetSessionInfo),
    { "JetGetSystemParameter", (void *)tt_JetGetSystemParameterA }, TT_X(JetGetSystemParameterA), TT_X(JetGetSystemParameterW),
    { "JetGetTableColumnInfo", (void *)tt_JetGetTableColumnInfoA }, TT_X(JetGetTableColumnInfoA), TT_X(JetGetTableColumnInfoW),
    { "JetGetTableIndexInfo", (void *)tt_JetGetTableIndexInfoA }, TT_X(JetGetTableIndexInfoA), TT_X(JetGetTableIndexInfoW),
    { "JetGetTableInfo", (void *)tt_JetGetTableInfoA }, TT_X(JetGetTableInfoA), TT_X(JetGetTableInfoW),
    TT_X(JetGetThreadStats),
    { "JetGetTruncateLogInfoInstance", (void *)tt_JetGetTruncateLogInfoInstanceA }, TT_X(JetGetTruncateLogInfoInstanceA), TT_X(JetGetTruncateLogInfoInstanceW),
    TT_X(JetGetVersion), TT_X(JetGotoBookmark), TT_X(JetGotoPosition), TT_X(JetGotoSecondaryIndexBookmark),
    TT_X(JetGrowDatabase), TT_X(JetIdle), TT_X(JetIndexRecordCount),
    TT_X(JetInit), TT_X(JetInit2),
    { "JetInit3", (void *)tt_JetInit3A }, TT_X(JetInit3A), TT_X(JetInit3W),
    TT_X(JetIntersectIndexes), TT_X(JetMakeKey), TT_X(JetMove),
    TT_X(JetOSSnapshotAbort), TT_X(JetOSSnapshotEnd),
    { "JetOSSnapshotFreeze", (void *)tt_JetOSSnapshotFreezeA }, TT_X(JetOSSnapshotFreezeA), TT_X(JetOSSnapshotFreezeW),
    { "JetOSSnapshotGetFreezeInfo", (void *)tt_JetOSSnapshotGetFreezeInfoA }, TT_X(JetOSSnapshotGetFreezeInfoA), TT_X(JetOSSnapshotGetFreezeInfoW),
    TT_X(JetOSSnapshotPrepare), TT_X(JetOSSnapshotPrepareInstance), TT_X(JetOSSnapshotThaw),
    TT_X(JetOSSnapshotTruncateLog), TT_X(JetOSSnapshotTruncateLogInstance),
    { "JetOpenDatabase", (void *)tt_JetOpenDatabaseA }, TT_X(JetOpenDatabaseA), TT_X(JetOpenDatabaseW),
    { "JetOpenFile", (void *)tt_JetOpenFileA }, TT_X(JetOpenFileA), TT_X(JetOpenFileW),
    { "JetOpenFileInstance", (void *)tt_JetOpenFileInstanceA }, TT_X(JetOpenFileInstanceA), TT_X(JetOpenFileInstanceW),
    { "JetOpenFileSectionInstance", (void *)tt_JetOpenFileSectionInstanceA }, TT_X(JetOpenFileSectionInstanceA), TT_X(JetOpenFileSectionInstanceW),
    { "JetOpenTable", (void *)tt_JetOpenTableA }, TT_X(JetOpenTableA), TT_X(JetOpenTableW),
    TT_X(JetOpenTempTable), TT_X(JetOpenTempTable2), TT_X(JetOpenTempTable3), TT_X(JetOpenTemporaryTable),
    { "JetPatchDatabasePages", (void *)tt_JetPatchDatabasePagesA }, TT_X(JetPatchDatabasePagesA), TT_X(JetPatchDatabasePagesW),
    TT_X(JetPrepareToCommitTransaction), TT_X(JetPrepareUpdate), TT_X(JetPrereadKeys),
    TT_X(JetReadFile), TT_X(JetReadFileInstance), TT_X(JetRegisterCallback),
    TT_X(JetRemoveLogfileA), TT_X(JetRemoveLogfileW),
    { "JetRenameColumn", (void *)tt_JetRenameColumnA }, TT_X(JetRenameColumnA), TT_X(JetRenameColumnW),
    { "JetRenameTable", (void *)tt_JetRenameTableA }, TT_X(JetRenameTableA), TT_X(JetRenameTableW),
    TT_X(JetResetCounter), TT_X(JetResetSessionContext), TT_X(JetResetTableSequential),
    { "JetRestore", (void *)tt_JetRestoreA }, TT_X(JetRestoreA), TT_X(JetRestoreW),
    { "JetRestore2", (void *)tt_JetRestore2A }, TT_X(JetRestore2A), TT_X(JetRestore2W),
    { "JetRestoreInstance", (void *)tt_JetRestoreInstanceA }, TT_X(JetRestoreInstanceA), TT_X(JetRestoreInstanceW),
    TT_X(JetRetrieveColumn), TT_X(JetRetrieveColumns), TT_X(JetRetrieveKey), TT_X(JetRetrieveTaggedColumnList),
    TT_X(JetRollback), TT_X(JetSeek), TT_X(JetSetColumn),
    { "JetSetColumnDefaultValue", (void *)tt_JetSetColumnDefaultValueA }, TT_X(JetSetColumnDefaultValueA), TT_X(JetSetColumnDefaultValueW),
    TT_X(JetSetColumns),
    { "JetSetCurrentIndex", (void *)tt_JetSetCurrentIndexA }, TT_X(JetSetCurrentIndexA), TT_X(JetSetCurrentIndexW),
    { "JetSetCurrentIndex2", (void *)tt_JetSetCurrentIndex2A }, TT_X(JetSetCurrentIndex2A), TT_X(JetSetCurrentIndex2W),
    { "JetSetCurrentIndex3", (void *)tt_JetSetCurrentIndex3A }, TT_X(JetSetCurrentIndex3A), TT_X(JetSetCurrentIndex3W),
    { "JetSetCurrentIndex4", (void *)tt_JetSetCurrentIndex4A }, TT_X(JetSetCurrentIndex4A), TT_X(JetSetCurrentIndex4W),
    { "JetSetDatabaseSize", (void *)tt_JetSetDatabaseSizeA }, TT_X(JetSetDatabaseSizeA), TT_X(JetSetDatabaseSizeW),
    TT_X(JetSetIndexRange), TT_X(JetSetLS), TT_X(JetSetMaxDatabaseSize), TT_X(JetSetResourceParam),
    TT_X(JetSetSessionContext),
    { "JetSetSystemParameter", (void *)tt_JetSetSystemParameterA }, TT_X(JetSetSystemParameterA), TT_X(JetSetSystemParameterW),
    TT_X(JetSetTableSequential),
    { "JetSnapshotStart", (void *)tt_JetSnapshotStartA }, TT_X(JetSnapshotStartA), TT_X(JetSnapshotStartW),
    TT_X(JetSnapshotStop), TT_X(JetStopBackup), TT_X(JetStopBackupInstance),
    TT_X(JetStopService), TT_X(JetStopServiceInstance), TT_X(JetTerm), TT_X(JetTerm2),
    TT_X(JetTest), TT_X(JetTracing), TT_X(JetTruncateLog), TT_X(JetTruncateLogInstance),
    TT_X(JetUnregisterCallback), TT_X(JetUpdate), TT_X(JetUpdate2),
    { "JetUpgradeDatabase", (void *)tt_JetUpgradeDatabaseA }, TT_X(JetUpgradeDatabaseA), TT_X(JetUpgradeDatabaseW))
