/*
 * ntdll's tree containers, with Windows' structure layouts (programs embed them and walk the
 * links themselves; tests/rtl.c has the cases):
 *
 *   splay links     RtlSplay, RtlDelete, RtlDeleteNoSplay, Rtl{Subtree,Real}{Successor,Predecessor};
 *                   a root's Parent points to itself
 *   generic tables  RTL_GENERIC_TABLE: a splay tree plus a list in insertion order;
 *                   RtlGetElementGenericTable indexes the insertion order
 *   AVL tables      RTL_AVL_TABLE: an AVL tree under the BalancedRoot sentinel (the real root is
 *                   BalancedRoot.RightChild); RtlGetElementGenericTableAvl indexes the sort order
 *   red-black trees RtlRbInsertNodeEx/RtlRbRemoveNode on RTL_RB_TREE { Root, Min }
 *
 * Compare routines get (table, the caller's key buffer, an element) - the key first.
 * Element memory is AllocateRoutine(table, header + size); the caller's data starts after the
 * header (8-aligned), the free routine gets the allocation back.
 */
#include "titania.h"

#define TT_NOSP __attribute__((no_stack_protector))

namespace {

static inline void rtl_copy(void *dst, const void *src, ULONG n)
{
    if (!n) return;
    size_t cnt = n;
    __asm__ volatile("cld; rep movsb" : "+D"(dst), "+S"(src), "+c"(cnt) :: "memory", "cc");
}

enum { GenericLessThan, GenericGreaterThan, GenericEqual };
enum { TableEmptyTree, TableFoundNode, TableInsertAsLeft, TableInsertAsRight };

struct LIST_ENTRY_ { LIST_ENTRY_ *Flink, *Blink; };
struct SPLAY { SPLAY *Parent, *LeftChild, *RightChild; };

struct GENERIC_TABLE;
typedef int (WINAPI *gcompare_t)(GENERIC_TABLE *, void *, void *);
typedef void *(WINAPI *galloc_t)(GENERIC_TABLE *, ULONG);
typedef void (WINAPI *gfree_t)(GENERIC_TABLE *, void *);
struct GENERIC_TABLE {
    SPLAY *TableRoot;
    LIST_ENTRY_ InsertOrderList;
    LIST_ENTRY_ *OrderedPointer;
    ULONG WhichOrderedElement, NumberGenericTableElements;
    gcompare_t CompareRoutine;
    galloc_t AllocateRoutine;
    gfree_t FreeRoutine;
    void *TableContext;
};
/* data: 40 (x64) / 24 (x86): 8-aligned as MSVC lays it out (GCC -m32 aligns long long members to 4) */
struct generic_entry { SPLAY links; LIST_ENTRY_ list; alignas(8) LONGLONG data; };
static_assert(offsetof(generic_entry, data) == (sizeof(void *) == 8 ? 40 : 24), "generic table header");
constexpr ULONG GENERIC_HEADER = offsetof(generic_entry, data);

inline bool is_root(const SPLAY *n) { return n->Parent == n; }
inline bool is_left(const SPLAY *n) { return !is_root(n) && n->Parent->LeftChild == n; }
inline bool is_right(const SPLAY *n) { return !is_root(n) && n->Parent->RightChild == n; }
inline void init_links(SPLAY *n) { n->Parent = n; n->LeftChild = n->RightChild = NULL; }
inline void *gdata(SPLAY *n) { return (char *)n + GENERIC_HEADER; }
inline SPLAY *gnode(void *data) { return (SPLAY *)((char *)data - GENERIC_HEADER); }
inline LIST_ENTRY_ *glist(SPLAY *n) { return &((generic_entry *)n)->list; }
inline void *gdata_of_list(LIST_ENTRY_ *l) { return (char *)l - offsetof(generic_entry, list) + GENERIC_HEADER; }

/* y takes x's place under x's parent (or as the root) */
WINAPI void splay_replace(SPLAY *x, SPLAY *y, SPLAY **root)
{
    if (is_root(x)) *root = y;
    else if (x->Parent->LeftChild == x) x->Parent->LeftChild = y;
    else x->Parent->RightChild = y;
    if (y) y->Parent = is_root(x) ? y : x->Parent;
}
WINAPI void rotate_left(SPLAY *x)
{
    SPLAY *y = x->RightChild;
    x->RightChild = y->LeftChild;
    if (y->LeftChild) y->LeftChild->Parent = x;
    if (is_root(x)) y->Parent = y;
    else { y->Parent = x->Parent; if (x->Parent->LeftChild == x) x->Parent->LeftChild = y; else x->Parent->RightChild = y; }
    y->LeftChild = x; x->Parent = y;
}
WINAPI void rotate_right(SPLAY *x)
{
    SPLAY *y = x->LeftChild;
    x->LeftChild = y->RightChild;
    if (y->RightChild) y->RightChild->Parent = x;
    if (is_root(x)) y->Parent = y;
    else { y->Parent = x->Parent; if (x->Parent->LeftChild == x) x->Parent->LeftChild = y; else x->Parent->RightChild = y; }
    y->RightChild = x; x->Parent = y;
}
WINAPI SPLAY *splay(SPLAY *n)
{
    while (!is_root(n)) {
        SPLAY *p = n->Parent;
        if (is_root(p)) { if (p->LeftChild == n) rotate_right(p); else rotate_left(p); }
        else if (is_left(p) && is_left(n)) { rotate_right(p->Parent); rotate_right(n->Parent); }
        else if (is_right(p) && is_right(n)) { rotate_left(p->Parent); rotate_left(n->Parent); }
        else if (is_right(p)) { rotate_right(p); rotate_left(n->Parent); }   /* n is a left child */
        else { rotate_left(p); rotate_right(n->Parent); }
    }
    return n;
}
WINAPI SPLAY *subtree_pred(SPLAY *n) { SPLAY *c = n->LeftChild; if (!c) return NULL; while (c->RightChild) c = c->RightChild; return c; }
WINAPI SPLAY *subtree_succ(SPLAY *n) { SPLAY *c = n->RightChild; if (!c) return NULL; while (c->LeftChild) c = c->LeftChild; return c; }
WINAPI SPLAY *real_pred(SPLAY *n)
{
    if (SPLAY *c = subtree_pred(n)) return c;
    while (is_left(n)) n = n->Parent;
    return is_right(n) ? n->Parent : NULL;
}
WINAPI SPLAY *real_succ(SPLAY *n)
{
    if (SPLAY *c = subtree_succ(n)) return c;
    while (is_right(n)) n = n->Parent;
    return is_left(n) ? n->Parent : NULL;
}
/* unlinks n (*root changes when n was the root); returns the node to splay, NULL when n was the
 * root with at most one child */
WINAPI SPLAY *splay_unlink(SPLAY *n, SPLAY **root)
{
    if (!n->LeftChild || !n->RightChild) {
        SPLAY *c = n->LeftChild ? n->LeftChild : n->RightChild;
        bool was_root = is_root(n);
        splay_replace(n, c, root);
        return was_root ? NULL : n->Parent;
    }
    /* two children: the in-order predecessor takes n's place */
    SPLAY *p = subtree_pred(n), *to_splay;
    if (p->Parent != n) {
        to_splay = p->Parent;
        splay_replace(p, p->LeftChild, root);
        p->LeftChild = n->LeftChild; n->LeftChild->Parent = p;
    } else to_splay = p;
    splay_replace(n, p, root);
    p->RightChild = n->RightChild; n->RightChild->Parent = p;
    return to_splay;
}

/* the node equal to key, or NULL; *last: the last node visited, *res: how key relates to it */
WINAPI SPLAY *generic_find(GENERIC_TABLE *t, void *key, SPLAY **last, int *res)
{
    SPLAY *n = t->TableRoot;
    *last = NULL; *res = TableEmptyTree;
    while (n) {
        *last = n;
        int r = t->CompareRoutine(t, key, gdata(n));
        if (r == GenericLessThan) { *res = TableInsertAsLeft; n = n->LeftChild; }
        else if (r == GenericGreaterThan) { *res = TableInsertAsRight; n = n->RightChild; }
        else { *res = TableFoundNode; return n; }
    }
    return NULL;
}

} // namespace

/* ================================================================== splay links */

static WINAPI SPLAY *tt_RtlSplay(SPLAY *n) { return splay(n); }
static WINAPI SPLAY *tt_RtlSubtreePredecessor(SPLAY *n) { return subtree_pred(n); }
static WINAPI SPLAY *tt_RtlSubtreeSuccessor(SPLAY *n) { return subtree_succ(n); }
static WINAPI SPLAY *tt_RtlRealPredecessor(SPLAY *n) { return real_pred(n); }
static WINAPI SPLAY *tt_RtlRealSuccessor(SPLAY *n) { return real_succ(n); }
/* removes n and splays the parent of the node that really left its position; the new root */
static WINAPI TT_NOSP SPLAY *tt_RtlDelete(SPLAY *n)
{
    SPLAY *root = NULL, *s = splay_unlink(n, &root);
    return s ? splay(s) : root;
}
static WINAPI void tt_RtlDeleteNoSplay(SPLAY *n, SPLAY **root) { splay_unlink(n, root); }

/* ================================================================== generic tables (splay) */

static WINAPI void tt_RtlInitializeGenericTable(GENERIC_TABLE *t, gcompare_t cmp, galloc_t alloc, gfree_t fr, void *ctx)
{
    if (!t) return;
    t->TableRoot = NULL;
    t->InsertOrderList.Flink = t->InsertOrderList.Blink = &t->InsertOrderList;
    t->OrderedPointer = &t->InsertOrderList;
    t->WhichOrderedElement = t->NumberGenericTableElements = 0;
    t->CompareRoutine = cmp; t->AllocateRoutine = alloc; t->FreeRoutine = fr; t->TableContext = ctx;
}
static WINAPI BOOLEAN tt_RtlIsGenericTableEmpty(GENERIC_TABLE *t) { return !t || !t->TableRoot; }
static WINAPI ULONG tt_RtlNumberGenericTableElements(GENERIC_TABLE *t) { return t ? t->NumberGenericTableElements : 0; }
static WINAPI void *tt_RtlInsertElementGenericTableFull(GENERIC_TABLE *t, void *buf, ULONG size, BOOLEAN *isnew, SPLAY *parent, int res)
{
    if (!t) { if (isnew) *isnew = FALSE; return NULL; }
    if (res == TableFoundNode) { if (isnew) *isnew = FALSE; return parent ? gdata(parent) : NULL; }
    if (size && !buf) { if (isnew) *isnew = FALSE; return NULL; }
    if ((res != TableEmptyTree && res != TableInsertAsLeft && res != TableInsertAsRight) ||
        (res == TableEmptyTree && t->TableRoot) ||
        (res != TableEmptyTree && !parent)) { if (isnew) *isnew = FALSE; return NULL; }
    if (size > 0xFFFFFFFFu - GENERIC_HEADER || !t->AllocateRoutine) { if (isnew) *isnew = FALSE; return NULL; }
    SPLAY *n = (SPLAY *)t->AllocateRoutine(t, GENERIC_HEADER + size);
    if (!n) { if (isnew) *isnew = FALSE; return NULL; }
    init_links(n);
    LIST_ENTRY_ *l = glist(n);
    l->Blink = t->InsertOrderList.Blink; l->Flink = &t->InsertOrderList;
    t->InsertOrderList.Blink->Flink = l; t->InsertOrderList.Blink = l;
    if (size) rtl_copy(gdata(n), buf, size);
    if (res == TableInsertAsLeft) { parent->LeftChild = n; n->Parent = parent; }
    else if (res == TableInsertAsRight) { parent->RightChild = n; n->Parent = parent; }
    t->NumberGenericTableElements++;
    t->TableRoot = splay(n);
    if (isnew) *isnew = TRUE;
    return gdata(n);
}
static WINAPI TT_NOSP void *tt_RtlInsertElementGenericTable(GENERIC_TABLE *t, void *buf, ULONG size, BOOLEAN *isnew)
{
    if (!t) { if (isnew) *isnew = FALSE; return NULL; }
    SPLAY *last; int res;
    SPLAY *n = generic_find(t, buf, &last, &res);
    return tt_RtlInsertElementGenericTableFull(t, buf, size, isnew, n ? n : last, res);
}
static WINAPI TT_NOSP void *tt_RtlLookupElementGenericTableFull(GENERIC_TABLE *t, void *buf, SPLAY **node_or_parent, int *res)
{
    if (!t || !node_or_parent || !res) return NULL;
    SPLAY *last; int r;
    SPLAY *n = generic_find(t, buf, &last, &r);
    *node_or_parent = n ? n : last; *res = r;
    return n ? gdata(n) : NULL;
}
static WINAPI TT_NOSP void *tt_RtlLookupElementGenericTable(GENERIC_TABLE *t, void *buf)
{
    if (!t) return NULL;
    SPLAY *last; int res;
    SPLAY *n = generic_find(t, buf, &last, &res);
    if (!n) return NULL;
    t->TableRoot = splay(n);
    return gdata(n);
}
static WINAPI TT_NOSP BOOLEAN tt_RtlDeleteElementGenericTable(GENERIC_TABLE *t, void *buf)
{
    if (!t) return FALSE;
    SPLAY *last; int res;
    SPLAY *n = generic_find(t, buf, &last, &res);
    if (!n) return FALSE;
    t->TableRoot = tt_RtlDelete(n);
    LIST_ENTRY_ *l = glist(n);
    l->Blink->Flink = l->Flink; l->Flink->Blink = l->Blink;
    t->NumberGenericTableElements--;
    t->OrderedPointer = &t->InsertOrderList;
    t->WhichOrderedElement = 0;
    if (t->FreeRoutine) t->FreeRoutine(t, n);
    return TRUE;
}
static WINAPI void *tt_RtlEnumerateGenericTableWithoutSplaying(GENERIC_TABLE *t, void **restart)
{
    if (!t || !restart || !t->TableRoot) return NULL;
    SPLAY *n;
    if (!*restart) { n = t->TableRoot; while (n->LeftChild) n = n->LeftChild; }
    else if (!(n = real_succ((SPLAY *)*restart))) return NULL;
    *restart = n;
    return gdata(n);
}
/* the enumeration position is the root: the next element is the root's successor */
static WINAPI void *tt_RtlEnumerateGenericTable(GENERIC_TABLE *t, BOOLEAN restart)
{
    if (!t || !t->TableRoot) return NULL;
    SPLAY *n;
    if (restart) { n = t->TableRoot; while (n->LeftChild) n = n->LeftChild; }
    else if (!(n = real_succ(t->TableRoot))) return NULL;
    t->TableRoot = splay(n);
    return gdata(n);
}
/* the index-th element in insertion order; the last position found is kept to walk from */
static WINAPI void *tt_RtlGetElementGenericTable(GENERIC_TABLE *t, ULONG index)
{
    if (!t) return NULL;
    ULONG n = t->NumberGenericTableElements;
    if (index >= n) return NULL;
    LIST_ENTRY_ *l; ULONG steps; bool fwd;
    /* candidates: from the head forwards, from the tail backwards, from the cached position either way */
    l = t->InsertOrderList.Flink; steps = index; fwd = true;
    if (n - 1 - index < steps) { l = t->InsertOrderList.Blink; steps = n - 1 - index; fwd = false; }
    if (t->WhichOrderedElement) {
        ULONG cur = t->WhichOrderedElement - 1;
        ULONG d = index > cur ? index - cur : cur - index;
        if (d < steps) { l = t->OrderedPointer; steps = d; fwd = index > cur; }
    }
    while (steps--) l = fwd ? l->Flink : l->Blink;
    t->OrderedPointer = l;
    t->WhichOrderedElement = index + 1;
    return gdata_of_list(l);
}

/* ================================================================== AVL tables */

namespace {
struct BLINKS { BLINKS *Parent, *LeftChild, *RightChild; signed char Balance; unsigned char Reserved[3]; };
struct AVL_TABLE;
typedef int (WINAPI *acompare_t)(AVL_TABLE *, void *, void *);
typedef void *(WINAPI *aalloc_t)(AVL_TABLE *, ULONG);
typedef void (WINAPI *afree_t)(AVL_TABLE *, void *);
struct AVL_TABLE {
    BLINKS BalancedRoot;
    void *OrderedPointer;
    ULONG WhichOrderedElement, NumberGenericTableElements, DepthOfTree;
    BLINKS *RestartKey;
    ULONG DeleteCount;
    acompare_t CompareRoutine;
    aalloc_t AllocateRoutine;
    afree_t FreeRoutine;
    void *TableContext;
};
struct avl_entry { BLINKS links; LONGLONG data; };
constexpr ULONG AVL_HEADER = offsetof(avl_entry, data);   /* 32 (x64) / 16 (x86) */
inline void *adata(BLINKS *n) { return (char *)n + AVL_HEADER; }
inline BLINKS *aroot(AVL_TABLE *t) { return t->BalancedRoot.RightChild; }
inline bool is_sentinel(AVL_TABLE *t, BLINKS *n) { return n == &t->BalancedRoot; }

WINAPI void avl_replace_child(BLINKS *parent, BLINKS *old, BLINKS *nw)
{
    if (parent->LeftChild == old) parent->LeftChild = nw; else parent->RightChild = nw;
    if (nw) nw->Parent = parent;
}
WINAPI void avl_rotate_left(BLINKS *x)
{
    BLINKS *y = x->RightChild, *p = x->Parent;
    x->RightChild = y->LeftChild;
    if (y->LeftChild) y->LeftChild->Parent = x;
    avl_replace_child(p, x, y);
    y->LeftChild = x; x->Parent = y;
}
WINAPI void avl_rotate_right(BLINKS *x)
{
    BLINKS *y = x->LeftChild, *p = x->Parent;
    x->LeftChild = y->RightChild;
    if (y->RightChild) y->RightChild->Parent = x;
    avl_replace_child(p, x, y);
    y->RightChild = x; x->Parent = y;
}
/* x has balance +-2 (right minus left height); returns the subtree's new root, *same: its height
 * did not change (only possible after a delete) */
WINAPI BLINKS *avl_fix(BLINKS *x, bool *same)
{
    *same = false;
    if (x->Balance == 2) {
        BLINKS *y = x->RightChild;
        if (y->Balance >= 0) {
            avl_rotate_left(x);
            if (y->Balance == 0) { x->Balance = 1; y->Balance = -1; *same = true; }
            else x->Balance = y->Balance = 0;
            return y;
        }
        BLINKS *z = y->LeftChild;
        avl_rotate_right(y); avl_rotate_left(x);
        x->Balance = z->Balance == 1 ? -1 : 0;
        y->Balance = z->Balance == -1 ? 1 : 0;
        z->Balance = 0;
        return z;
    }
    BLINKS *y = x->LeftChild;
    if (y->Balance <= 0) {
        avl_rotate_right(x);
        if (y->Balance == 0) { x->Balance = -1; y->Balance = 1; *same = true; }
        else x->Balance = y->Balance = 0;
        return y;
    }
    BLINKS *z = y->RightChild;
    avl_rotate_left(y); avl_rotate_right(x);
    x->Balance = z->Balance == -1 ? 1 : 0;
    y->Balance = z->Balance == 1 ? -1 : 0;
    z->Balance = 0;
    return z;
}
WINAPI TT_NOSP void avl_insert_fixup(AVL_TABLE *t, BLINKS *n)
{
    for (BLINKS *p = n->Parent; !is_sentinel(t, p); n = p, p = p->Parent) {
        p->Balance = (signed char)(p->Balance + (p->LeftChild == n ? -1 : 1));
        if (p->Balance == 0) return;
        if (p->Balance == 2 || p->Balance == -2) { bool same; avl_fix(p, &same); return; }
    }
}
WINAPI TT_NOSP void avl_unlink(AVL_TABLE *t, BLINKS *d)
{
    BLINKS *start; bool left;
    if (d->LeftChild && d->RightChild) {
        BLINKS *s = d->RightChild;
        while (s->LeftChild) s = s->LeftChild;   /* in-order successor: no left child */
        if (s->Parent == d) { start = s; left = false; }
        else {
            start = s->Parent; left = true;
            start->LeftChild = s->RightChild;
            if (s->RightChild) s->RightChild->Parent = start;
            s->RightChild = d->RightChild; s->RightChild->Parent = s;
        }
        s->LeftChild = d->LeftChild; s->LeftChild->Parent = s;
        avl_replace_child(d->Parent, d, s);
        s->Balance = d->Balance;
    } else {
        BLINKS *c = d->LeftChild ? d->LeftChild : d->RightChild;
        start = d->Parent; left = start->LeftChild == d;
        avl_replace_child(start, d, c);
    }
    while (!is_sentinel(t, start)) {
        start->Balance = (signed char)(start->Balance + (left ? 1 : -1));
        if (start->Balance == 1 || start->Balance == -1) return;   /* height unchanged */
        BLINKS *sub = start;
        if (start->Balance != 0) {
            bool same;
            sub = avl_fix(start, &same);
            if (same) return;
        }
        BLINKS *p = sub->Parent;
        left = p->LeftChild == sub;
        start = p;
    }
}
WINAPI BLINKS *avl_first(AVL_TABLE *t) { BLINKS *n = aroot(t); if (n) while (n->LeftChild) n = n->LeftChild; return n; }
WINAPI BLINKS *avl_next(AVL_TABLE *t, BLINKS *n)
{
    if (n->RightChild) { n = n->RightChild; while (n->LeftChild) n = n->LeftChild; return n; }
    while (!is_sentinel(t, n->Parent) && n->Parent->RightChild == n) n = n->Parent;
    return is_sentinel(t, n->Parent) ? NULL : n->Parent;
}
WINAPI BLINKS *avl_prev(AVL_TABLE *t, BLINKS *n)
{
    if (n->LeftChild) { n = n->LeftChild; while (n->RightChild) n = n->RightChild; return n; }
    while (!is_sentinel(t, n->Parent) && n->Parent->LeftChild == n) n = n->Parent;
    return is_sentinel(t, n->Parent) ? NULL : n->Parent;
}
WINAPI BLINKS *avl_find(AVL_TABLE *t, void *key, BLINKS **last, int *res)
{
    BLINKS *n = aroot(t);
    *last = NULL; *res = TableEmptyTree;
    while (n) {
        *last = n;
        int r = t->CompareRoutine(t, key, adata(n));
        if (r == GenericLessThan) { *res = TableInsertAsLeft; n = n->LeftChild; }
        else if (r == GenericGreaterThan) { *res = TableInsertAsRight; n = n->RightChild; }
        else { *res = TableFoundNode; return n; }
    }
    return NULL;
}
WINAPI ULONG avl_depth(BLINKS *n) { ULONG d = 0; while (n) { d++; n = n->Balance > 0 ? n->RightChild : n->LeftChild; } return d; }
} // namespace

static WINAPI void tt_RtlInitializeGenericTableAvl(AVL_TABLE *t, acompare_t cmp, aalloc_t alloc, afree_t fr, void *ctx)
{
    if (!t) return;
    memset(t, 0, sizeof *t);
    t->BalancedRoot.Parent = &t->BalancedRoot;
    t->CompareRoutine = cmp; t->AllocateRoutine = alloc; t->FreeRoutine = fr; t->TableContext = ctx;
}
static WINAPI BOOLEAN tt_RtlIsGenericTableEmptyAvl(AVL_TABLE *t) { return !t || !aroot(t); }
static WINAPI ULONG tt_RtlNumberGenericTableElementsAvl(AVL_TABLE *t) { return t ? t->NumberGenericTableElements : 0; }
static WINAPI TT_NOSP void *tt_RtlInsertElementGenericTableFullAvl(AVL_TABLE *t, void *buf, ULONG size, BOOLEAN *isnew, BLINKS *parent, int res)
{
    if (!t) { if (isnew) *isnew = FALSE; return NULL; }
    if (res == TableFoundNode) { if (isnew) *isnew = FALSE; return parent ? adata(parent) : NULL; }
    if (size && !buf) { if (isnew) *isnew = FALSE; return NULL; }
    if ((res != TableEmptyTree && res != TableInsertAsLeft && res != TableInsertAsRight) ||
        (res == TableEmptyTree && aroot(t)) ||
        (res != TableEmptyTree && !parent)) { if (isnew) *isnew = FALSE; return NULL; }
    if (size > 0xFFFFFFFFu - AVL_HEADER || !t->AllocateRoutine) { if (isnew) *isnew = FALSE; return NULL; }
    BLINKS *n = (BLINKS *)t->AllocateRoutine(t, AVL_HEADER + size);
    if (!n) { if (isnew) *isnew = FALSE; return NULL; }
    *n = {};
    if (size) rtl_copy(adata(n), buf, size);
    if (res == TableEmptyTree) { t->BalancedRoot.RightChild = n; n->Parent = &t->BalancedRoot; }
    else if (res == TableInsertAsLeft) { parent->LeftChild = n; n->Parent = parent; }
    else { parent->RightChild = n; n->Parent = parent; }
    avl_insert_fixup(t, n);
    t->NumberGenericTableElements++;
    t->DepthOfTree = avl_depth(aroot(t));
    t->OrderedPointer = NULL; t->WhichOrderedElement = 0;
    if (isnew) *isnew = TRUE;
    return adata(n);
}
static WINAPI TT_NOSP void *tt_RtlInsertElementGenericTableAvl(AVL_TABLE *t, void *buf, ULONG size, BOOLEAN *isnew)
{
    if (!t) { if (isnew) *isnew = FALSE; return NULL; }
    BLINKS *last; int res;
    BLINKS *n = avl_find(t, buf, &last, &res);
    return tt_RtlInsertElementGenericTableFullAvl(t, buf, size, isnew, n ? n : last, res);
}
static WINAPI TT_NOSP void *tt_RtlLookupElementGenericTableFullAvl(AVL_TABLE *t, void *buf, BLINKS **node_or_parent, int *res)
{
    if (!t || !node_or_parent || !res) return NULL;
    BLINKS *last; int r;
    BLINKS *n = avl_find(t, buf, &last, &r);
    *node_or_parent = n ? n : last; *res = r;
    return n ? adata(n) : NULL;
}
static WINAPI TT_NOSP void *tt_RtlLookupElementGenericTableAvl(AVL_TABLE *t, void *buf)
{
    if (!t) return NULL;
    BLINKS *last; int res;
    BLINKS *n = avl_find(t, buf, &last, &res);
    return n ? adata(n) : NULL;
}
/* the first element (in sort order) equal to buf; *restart is set to enumerate on from it */
static WINAPI TT_NOSP void *tt_RtlLookupFirstMatchingElementGenericTableAvl(AVL_TABLE *t, void *buf, void **restart)
{
    if (!t) return NULL;
    BLINKS *last; int res;
    BLINKS *n = avl_find(t, buf, &last, &res);
    if (!n) return NULL;
    for (BLINKS *p; (p = avl_prev(t, n)) && t->CompareRoutine(t, buf, adata(p)) == GenericEqual;) n = p;
    if (restart) *restart = n;
    return adata(n);
}
static WINAPI TT_NOSP BOOLEAN tt_RtlDeleteElementGenericTableAvl(AVL_TABLE *t, void *buf)
{
    if (!t) return FALSE;
    BLINKS *last; int res;
    BLINKS *n = avl_find(t, buf, &last, &res);
    if (!n) return FALSE;
    if (t->RestartKey == n) t->RestartKey = avl_prev(t, n);   /* an enumeration in progress goes on after it */
    avl_unlink(t, n);
    t->NumberGenericTableElements--;
    t->DeleteCount++;
    t->DepthOfTree = avl_depth(aroot(t));
    t->OrderedPointer = NULL; t->WhichOrderedElement = 0;
    if (t->FreeRoutine) t->FreeRoutine(t, n);
    return TRUE;
}
static WINAPI void tt_RtlDeleteElementGenericTableAvlEx(AVL_TABLE *t, BLINKS *n)
{
    if (!t || !n) return;
    if (t->RestartKey == n) t->RestartKey = avl_prev(t, n);
    avl_unlink(t, n);
    t->NumberGenericTableElements--;
    t->DeleteCount++;
    t->DepthOfTree = avl_depth(aroot(t));
    t->OrderedPointer = NULL; t->WhichOrderedElement = 0;
    if (t->FreeRoutine) t->FreeRoutine(t, n);
}
static WINAPI void *tt_RtlEnumerateGenericTableWithoutSplayingAvl(AVL_TABLE *t, void **restart)
{
    if (!t || !restart) return NULL;
    BLINKS *n = *restart ? avl_next(t, (BLINKS *)*restart) : avl_first(t);
    if (!n) return NULL;
    *restart = n;
    return adata(n);
}
static WINAPI void *tt_RtlEnumerateGenericTableAvl(AVL_TABLE *t, BOOLEAN restart)
{
    if (!t) return NULL;
    if (restart) t->RestartKey = NULL;
    return tt_RtlEnumerateGenericTableWithoutSplayingAvl(t, (void **)&t->RestartKey);
}
typedef NTSTATUS (WINAPI *avl_match_t)(AVL_TABLE *, void *, void *);
static WINAPI TT_NOSP void *tt_RtlEnumerateGenericTableLikeADirectory(AVL_TABLE *t, avl_match_t match_fn,
    void *match_data, ULONG next_flag, void **restart_key, ULONG *delete_count, void *buffer)
{
    NTSTATUS st = 0;
    if (!t || !restart_key || !delete_count) return NULL;
    if (!tt_probe_read_range(t, sizeof(*t), &st) ||
        !tt_probe_write_range(restart_key, sizeof(*restart_key), &st) ||
        !tt_probe_write_range(delete_count, sizeof(*delete_count), &st)) return NULL;
    if (t->NumberGenericTableElements == 0) {
        *restart_key = NULL;
        *delete_count = t->DeleteCount;
        return NULL;
    }

    auto locate_from_buffer = [&]() __attribute__((always_inline)) -> BLINKS * {
        if (!buffer) return avl_first(t);
        BLINKS *last = NULL;
        int res = TableEmptyTree;
        BLINKS *n = avl_find(t, buffer, &last, &res);
        if (n) return next_flag ? avl_next(t, n) : n;
        if (!last) return NULL;
        return (res == TableInsertAsLeft) ? last : avl_next(t, last);
    };

    BLINKS *node = NULL;
    if (*restart_key == NULL) {
        node = locate_from_buffer();
    } else if (*delete_count == t->DeleteCount) {
        BLINKS *rk = (BLINKS *)*restart_key;
        node = next_flag ? avl_next(t, rk) : rk;
    } else {
        /* Table had deletions since last call: re-sync from Buffer (last key) */
        node = locate_from_buffer();
    }
    *delete_count = t->DeleteCount;

    while (node) {
        if (!match_fn) {
            *restart_key = node;
            return adata(node);
        }
        NTSTATUS ms = match_fn(t, adata(node), match_data);
        if (ms == 0 /* STATUS_SUCCESS */) {
            *restart_key = node;
            return adata(node);
        }
        if (ms == (NTSTATUS)0xC0000273 /* STATUS_NO_MORE_MATCHES */) {
            *restart_key = NULL;
            return NULL;
        }
        node = avl_next(t, node);
    }
    *restart_key = NULL;
    return NULL;
}
/* the index-th element in sort order; the last position found is kept to walk from */
static WINAPI void *tt_RtlGetElementGenericTableAvl(AVL_TABLE *t, ULONG index)
{
    if (!t) return NULL;
    ULONG n = t->NumberGenericTableElements;
    if (index >= n) return NULL;
    BLINKS *cur; ULONG at;
    if (t->WhichOrderedElement && t->OrderedPointer) { cur = (BLINKS *)t->OrderedPointer; at = t->WhichOrderedElement - 1; }
    else { cur = avl_first(t); at = 0; }
    if (index < at && index < at - index) { cur = avl_first(t); at = 0; }   /* closer to the start */
    while (at < index) { cur = avl_next(t, cur); at++; }
    while (at > index) { cur = avl_prev(t, cur); at--; }
    t->OrderedPointer = cur;
    t->WhichOrderedElement = index + 1;
    return adata(cur);
}

/* ================================================================== red-black trees */

namespace {
struct BNODE { BNODE *Children[2]; ULONG_PTR ParentValue; };   /* ParentValue bit 0: Red */
struct RB_TREE { BNODE *Root, *Min; };
inline BNODE *rb_parent(BNODE *n) { return (BNODE *)(n->ParentValue & ~(ULONG_PTR)3); }
inline void rb_set_parent(BNODE *n, BNODE *p) { n->ParentValue = (ULONG_PTR)p | (n->ParentValue & 3); }
inline bool rb_red(BNODE *n) { return n && (n->ParentValue & 1); }
inline void rb_set_red(BNODE *n, bool r) { n->ParentValue = (n->ParentValue & ~(ULONG_PTR)1) | (r ? 1 : 0); }
WINAPI void rb_rotate(RB_TREE *t, BNODE *n, int dir)   /* dir 0: left rotation (right child rises), 1: right */
{
    BNODE *c = n->Children[!dir], *p = rb_parent(n);
    n->Children[!dir] = c->Children[dir];
    if (c->Children[dir]) rb_set_parent(c->Children[dir], n);
    c->Children[dir] = n;
    rb_set_parent(c, p);
    if (!p) t->Root = c; else p->Children[p->Children[1] == n] = c;
    rb_set_parent(n, c);
}
} // namespace

/* inserts node as parent's left or right child, which must be free (parent NULL: as the root of
 * an empty tree), and rebalances */
static WINAPI void tt_RtlRbInsertNodeEx(RB_TREE *t, BNODE *parent, BOOLEAN right, BNODE *n)
{
    if (!t || !n) return;
    n->Children[0] = n->Children[1] = NULL;
    n->ParentValue = (ULONG_PTR)parent | 1;
    if (!parent) { t->Root = t->Min = n; }
    else {
        parent->Children[right ? 1 : 0] = n;
        if (!right && parent == t->Min) t->Min = n;
    }
    while (rb_red(rb_parent(n))) {
        BNODE *p = rb_parent(n), *g = rb_parent(p);
        int side = g->Children[1] == p;          /* p is g's left (0) or right (1) child */
        BNODE *u = g->Children[!side];
        if (rb_red(u)) { rb_set_red(p, false); rb_set_red(u, false); rb_set_red(g, true); n = g; continue; }
        if (p->Children[!side] == n) { rb_rotate(t, p, side); n = p; p = rb_parent(n); }
        rb_set_red(p, false); rb_set_red(g, true);
        rb_rotate(t, g, !side);
    }
    rb_set_red(t->Root, false);
}
static WINAPI void tt_RtlRbRemoveNode(RB_TREE *t, BNODE *z)
{
    if (!t || !z) return;
    if (t->Min == z) {   /* the next smallest: z has no left child */
        BNODE *m = z->Children[1];
        if (m) while (m->Children[0]) m = m->Children[0];
        else m = rb_parent(z);
        t->Min = m;
    }
    BNODE *x, *xp;   /* x: the child that moves up (may be NULL), xp: its new parent */
    bool removed_red;
    if (z->Children[0] && z->Children[1]) {
        BNODE *y = z->Children[1];
        while (y->Children[0]) y = y->Children[0];
        removed_red = rb_red(y);
        x = y->Children[1];
        if (rb_parent(y) == z) xp = y;
        else {
            xp = rb_parent(y);
            xp->Children[0] = x;
            if (x) rb_set_parent(x, xp);
            y->Children[1] = z->Children[1]; rb_set_parent(y->Children[1], y);
        }
        BNODE *zp = rb_parent(z);
        if (!zp) t->Root = y; else zp->Children[zp->Children[1] == z] = y;
        rb_set_parent(y, zp);
        y->Children[0] = z->Children[0]; rb_set_parent(y->Children[0], y);
        rb_set_red(y, rb_red(z));
    } else {
        removed_red = rb_red(z);
        x = z->Children[0] ? z->Children[0] : z->Children[1];
        xp = rb_parent(z);
        if (!xp) t->Root = x; else xp->Children[xp->Children[1] == z] = x;
        if (x) rb_set_parent(x, xp);
    }
    if (removed_red) return;
    while (x != t->Root && !rb_red(x)) {
        int side = xp->Children[1] == x;         /* x is xp's left (0) or right (1) child */
        BNODE *w = xp->Children[!side];
        if (rb_red(w)) { rb_set_red(w, false); rb_set_red(xp, true); rb_rotate(t, xp, side); w = xp->Children[!side]; }
        if (!rb_red(w->Children[0]) && !rb_red(w->Children[1])) { rb_set_red(w, true); x = xp; xp = rb_parent(x); continue; }
        if (!rb_red(w->Children[!side])) { rb_set_red(w->Children[side], false); rb_set_red(w, true); rb_rotate(t, w, !side); w = xp->Children[!side]; }
        rb_set_red(w, rb_red(xp)); rb_set_red(xp, false); rb_set_red(w->Children[!side], false);
        rb_rotate(t, xp, side);
        x = t->Root;
        break;
    }
    if (x) rb_set_red(x, false);
}

/* ================================================================== ANSI prefix tables (Pfx*) */

namespace {

constexpr SHORT PFX_NTC_TABLE_ = 0x0200;
constexpr SHORT PFX_NTC_ROOT_  = 0x0201;
constexpr SHORT PFX_NTC_CHILD_ = 0x0202;

struct PFX_STRING_ {
    USHORT Length;
    USHORT MaximumLength;
    char *Buffer;
};
static_assert(sizeof(PFX_STRING_) == (TT_64 ? 16 : 8), "ANSI STRING layout");

struct PREFIX_TABLE_ENTRY_ {
    SHORT NodeTypeCode;
    SHORT NameLength;
    PREFIX_TABLE_ENTRY_ *NextPrefixTree;
    SPLAY Links;
    PFX_STRING_ *Prefix;
};
static_assert(sizeof(PREFIX_TABLE_ENTRY_) == (TT_64 ? 48 : 24), "PREFIX_TABLE_ENTRY layout");
static_assert(offsetof(PREFIX_TABLE_ENTRY_, NextPrefixTree) == (TT_64 ? 8 : 4) &&
              offsetof(PREFIX_TABLE_ENTRY_, Links) == (TT_64 ? 16 : 8) &&
              offsetof(PREFIX_TABLE_ENTRY_, Prefix) == (TT_64 ? 40 : 20), "PREFIX_TABLE_ENTRY offsets");

struct PREFIX_TABLE_ {
    SHORT NodeTypeCode;
    SHORT NameLength;
    PREFIX_TABLE_ENTRY_ *NextPrefixTree;
};
static_assert(sizeof(PREFIX_TABLE_) == (TT_64 ? 16 : 8), "PREFIX_TABLE layout");
static_assert(offsetof(PREFIX_TABLE_, NextPrefixTree) == (TT_64 ? 8 : 4), "PREFIX_TABLE NextPrefixTree offset");

inline PREFIX_TABLE_ENTRY_ *pfx_from_links(SPLAY *l)
{
    return (PREFIX_TABLE_ENTRY_ *)((char *)l - offsetof(PREFIX_TABLE_ENTRY_, Links));
}

/* Number of backslash-separated name elements (matching NT ComputeNameLength) */
static WINAPI SHORT pfx_name_length(const char *buf, USHORT len)
{
    if (len == 0) return 0;
    SHORT count = 1;
    for (USHORT i = 0; i + 1 < len; i++) {
        if (buf[i] == '\\') count++;
    }
    return count;
}

/* Length in bytes of the k-th component prefix of buf[0..len), or (USHORT)-1 if fewer than k components */
static WINAPI int pfx_component_slice(const char *buf, USHORT len, SHORT k)
{
    if (k <= 0) return 0;
    if (len == 0) return -1;
    SHORT cur = 1;
    if (buf[0] == '\\') {
        if (k == 1) return 1; /* "\" */
        for (USHORT i = 1; i < len; i++) {
            if (buf[i] == '\\') {
                cur++;
                if (cur == k) return (int)i;
            }
        }
        return (cur + 1 == k) ? (int)len : -1;
    }
    for (USHORT i = 0; i < len; i++) {
        if (buf[i] == '\\') {
            if (cur == k) return (int)i;
            cur++;
        }
    }
    return (cur == k) ? (int)len : -1;
}

static WINAPI int pfx_cmp_bytes(const char *a, USHORT alen, const char *b, USHORT blen)
{
    USHORT m = alen < blen ? alen : blen;
    for (USHORT i = 0; i < m; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca < cb) return -1;
        if (ca > cb) return 1;
    }
    if (alen < blen) return -1;
    if (alen > blen) return 1;
    return 0;
}

/* Promote splayed node `new_root` to replace `old_root` in table's NextPrefixTree chain */
static WINAPI void pfx_replace_root(PREFIX_TABLE_ *table, PREFIX_TABLE_ENTRY_ *old_root, PREFIX_TABLE_ENTRY_ *new_root)
{
    if (old_root == new_root) return;
    PREFIX_TABLE_ENTRY_ **link = &table->NextPrefixTree;
    while (*link && *link != old_root) link = &(*link)->NextPrefixTree;
    if (*link == old_root) {
        new_root->NextPrefixTree = old_root->NextPrefixTree;
        old_root->NextPrefixTree = NULL;
        old_root->NodeTypeCode = PFX_NTC_CHILD_;
        new_root->NodeTypeCode = PFX_NTC_ROOT_;
        *link = new_root;
    }
}

static WINAPI PREFIX_TABLE_ENTRY_ *pfx_find_exact_in_bucket(PREFIX_TABLE_ *table, PREFIX_TABLE_ENTRY_ *root,
    const char *key, USHORT klen)
{
    SPLAY *cur = &root->Links;
    while (cur) {
        PREFIX_TABLE_ENTRY_ *e = pfx_from_links(cur);
        const char *eb = e->Prefix ? e->Prefix->Buffer : NULL;
        USHORT el = e->Prefix ? e->Prefix->Length : 0;
        int c = pfx_cmp_bytes(key, klen, eb, el);
        if (c == 0) {
            SPLAY *nr = splay(cur);
            PREFIX_TABLE_ENTRY_ *nre = pfx_from_links(nr);
            pfx_replace_root(table, root, nre);
            return nre;
        }
        cur = (c < 0) ? cur->LeftChild : cur->RightChild;
    }
    return NULL;
}

} // namespace

static WINAPI TT_NOSP void tt_PfxInitialize(PREFIX_TABLE_ *table)
{
    NTSTATUS st = 0;
    if (!table || !tt_probe_write_range(table, sizeof(*table), &st)) return;
    table->NodeTypeCode = PFX_NTC_TABLE_;
    table->NameLength = 0;
    table->NextPrefixTree = NULL;
}

static WINAPI TT_NOSP BOOLEAN tt_PfxInsertPrefix(PREFIX_TABLE_ *table, PFX_STRING_ *prefix, PREFIX_TABLE_ENTRY_ *entry)
{
    NTSTATUS st = 0;
    if (!table || !prefix || !entry) return FALSE;
    if (!tt_probe_write_range(table, sizeof(*table), &st) ||
        !tt_probe_read_range(prefix, sizeof(*prefix), &st) ||
        !tt_probe_write_range(entry, sizeof(*entry), &st)) return FALSE;
    PFX_STRING_ pfx = *prefix;
    if (pfx.Length > 0 && (!pfx.Buffer || !tt_probe_read_range(pfx.Buffer, pfx.Length, &st)))
        return FALSE;

    SHORT nlen = pfx_name_length(pfx.Buffer, pfx.Length);
    PREFIX_TABLE_ENTRY_ **prev = &table->NextPrefixTree;
    PREFIX_TABLE_ENTRY_ *bucket = table->NextPrefixTree;
    while (bucket && bucket->NameLength > nlen) {
        prev = &bucket->NextPrefixTree;
        bucket = bucket->NextPrefixTree;
    }

    if (!bucket || bucket->NameLength < nlen) {
        entry->NameLength = nlen;
        entry->Prefix = prefix;
        entry->NodeTypeCode = PFX_NTC_ROOT_;
        entry->NextPrefixTree = bucket;
        init_links(&entry->Links);
        *prev = entry;
        return TRUE;
    }

    /* Bucket for nlen exists: search BEFORE mutating entry so duplicates/re-inserts stay intact */
    SPLAY *cur = &bucket->Links;
    bool go_left = false;
    for (;;) {
        PREFIX_TABLE_ENTRY_ *ce = pfx_from_links(cur);
        if (ce == entry) return FALSE;
        const char *cb = ce->Prefix ? ce->Prefix->Buffer : NULL;
        USHORT cl = ce->Prefix ? ce->Prefix->Length : 0;
        int cmp = pfx_cmp_bytes(pfx.Buffer, pfx.Length, cb, cl);
        if (cmp == 0) return FALSE; /* Duplicate prefix */
        if (cmp < 0) {
            if (!cur->LeftChild) { go_left = true; break; }
            cur = cur->LeftChild;
        } else {
            if (!cur->RightChild) { go_left = false; break; }
            cur = cur->RightChild;
        }
    }
    entry->NameLength = nlen;
    entry->Prefix = prefix;
    entry->NextPrefixTree = NULL;
    entry->NodeTypeCode = PFX_NTC_CHILD_;
    init_links(&entry->Links);
    if (go_left) cur->LeftChild = &entry->Links;
    else cur->RightChild = &entry->Links;
    entry->Links.Parent = cur;
    SPLAY *nr = splay(&entry->Links);
    pfx_replace_root(table, bucket, pfx_from_links(nr));
    return TRUE;
}

static WINAPI TT_NOSP void tt_PfxRemovePrefix(PREFIX_TABLE_ *table, PREFIX_TABLE_ENTRY_ *entry)
{
    NTSTATUS st = 0;
    if (!table || !entry) return;
    if (!tt_probe_write_range(table, sizeof(*table), &st) ||
        !tt_probe_write_range(entry, sizeof(*entry), &st)) return;
    if (entry->NodeTypeCode != PFX_NTC_ROOT_ && entry->NodeTypeCode != PFX_NTC_CHILD_) return;

    SPLAY *root_links = &entry->Links;
    while (!is_root(root_links)) root_links = root_links->Parent;
    PREFIX_TABLE_ENTRY_ *old_root = pfx_from_links(root_links);

    PREFIX_TABLE_ENTRY_ **link = &table->NextPrefixTree;
    while (*link && *link != old_root) link = &(*link)->NextPrefixTree;
    if (*link != old_root) return;

    PREFIX_TABLE_ENTRY_ *next_bucket = old_root->NextPrefixTree;
    SPLAY *new_root_links = root_links;
    SPLAY *to_splay = splay_unlink(&entry->Links, &new_root_links);
    if (to_splay) new_root_links = splay(to_splay);

    entry->NodeTypeCode = 0;
    entry->NextPrefixTree = NULL;
    init_links(&entry->Links);

    if (!new_root_links) {
        *link = next_bucket;
    } else {
        PREFIX_TABLE_ENTRY_ *nr = pfx_from_links(new_root_links);
        if (old_root != entry) {
            old_root->NodeTypeCode = PFX_NTC_CHILD_;
            old_root->NextPrefixTree = NULL;
        }
        nr->NodeTypeCode = PFX_NTC_ROOT_;
        nr->NextPrefixTree = next_bucket;
        *link = nr;
    }
}

static WINAPI TT_NOSP PREFIX_TABLE_ENTRY_ *tt_PfxFindPrefix(PREFIX_TABLE_ *table, PFX_STRING_ *full_name)
{
    NTSTATUS st = 0;
    if (!table || !full_name) return NULL;
    if (!tt_probe_write_range(table, sizeof(*table), &st) ||
        !tt_probe_read_range(full_name, sizeof(*full_name), &st)) return NULL;
    PFX_STRING_ fn = *full_name;
    if (fn.Length > 0 && (!fn.Buffer || !tt_probe_read_range(fn.Buffer, fn.Length, &st)))
        return NULL;

    SHORT full_nlen = pfx_name_length(fn.Buffer, fn.Length);
    PREFIX_TABLE_ENTRY_ *bucket = table->NextPrefixTree;
    while (bucket) {
        PREFIX_TABLE_ENTRY_ *next_bucket = bucket->NextPrefixTree;
        if (bucket->NameLength <= full_nlen) {
            if (bucket->NameLength == 0) {
                /* Empty prefix "" matches everything */
                if (PREFIX_TABLE_ENTRY_ *hit = pfx_find_exact_in_bucket(table, bucket, "", 0))
                    return hit;
            } else {
                int slen = pfx_component_slice(fn.Buffer, fn.Length, bucket->NameLength);
                if (slen >= 0) {
                    /* Try trailing-backslash form first (e.g. "\a\" is more specific than "\a") */
                    if ((USHORT)slen < fn.Length && fn.Buffer[slen] == '\\' && slen > 0) {
                        if (PREFIX_TABLE_ENTRY_ *hit = pfx_find_exact_in_bucket(table, bucket, fn.Buffer, (USHORT)(slen + 1)))
                            return hit;
                    }
                    if (PREFIX_TABLE_ENTRY_ *hit = pfx_find_exact_in_bucket(table, bucket, fn.Buffer, (USHORT)slen))
                        return hit;
                }
            }
        }
        bucket = next_bucket;
    }
    return NULL;
}

TT_EXPORTS("ntdll", rtl_tree,
    TT_X(RtlSplay), TT_X(RtlSubtreePredecessor), TT_X(RtlSubtreeSuccessor), TT_X(RtlRealPredecessor), TT_X(RtlRealSuccessor),
    TT_X(RtlDelete), TT_X(RtlDeleteNoSplay),
    TT_X(RtlInitializeGenericTable), TT_X(RtlIsGenericTableEmpty), TT_X(RtlNumberGenericTableElements), TT_X(RtlInsertElementGenericTable),
    TT_X(RtlInsertElementGenericTableFull), TT_X(RtlLookupElementGenericTable), TT_X(RtlLookupElementGenericTableFull),
    TT_X(RtlDeleteElementGenericTable), TT_X(RtlEnumerateGenericTable), TT_X(RtlEnumerateGenericTableWithoutSplaying),
    TT_X(RtlGetElementGenericTable),
    TT_X(RtlInitializeGenericTableAvl), TT_X(RtlIsGenericTableEmptyAvl), TT_X(RtlNumberGenericTableElementsAvl),
    TT_X(RtlInsertElementGenericTableAvl), TT_X(RtlInsertElementGenericTableFullAvl), TT_X(RtlLookupElementGenericTableAvl),
    TT_X(RtlLookupElementGenericTableFullAvl), TT_X(RtlLookupFirstMatchingElementGenericTableAvl), TT_X(RtlDeleteElementGenericTableAvl),
    TT_X(RtlDeleteElementGenericTableAvlEx), TT_X(RtlEnumerateGenericTableAvl), TT_X(RtlEnumerateGenericTableWithoutSplayingAvl),
    TT_X(RtlEnumerateGenericTableLikeADirectory), TT_X(RtlGetElementGenericTableAvl),
    TT_X(RtlRbInsertNodeEx), TT_X(RtlRbRemoveNode),
    TT_X(PfxInitialize), TT_X(PfxInsertPrefix), TT_X(PfxRemovePrefix), TT_X(PfxFindPrefix))
