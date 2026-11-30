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

namespace {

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
void splay_replace(SPLAY *x, SPLAY *y, SPLAY **root)
{
    if (is_root(x)) *root = y;
    else if (x->Parent->LeftChild == x) x->Parent->LeftChild = y;
    else x->Parent->RightChild = y;
    if (y) y->Parent = is_root(x) ? y : x->Parent;
}
void rotate_left(SPLAY *x)
{
    SPLAY *y = x->RightChild;
    x->RightChild = y->LeftChild;
    if (y->LeftChild) y->LeftChild->Parent = x;
    if (is_root(x)) y->Parent = y;
    else { y->Parent = x->Parent; if (x->Parent->LeftChild == x) x->Parent->LeftChild = y; else x->Parent->RightChild = y; }
    y->LeftChild = x; x->Parent = y;
}
void rotate_right(SPLAY *x)
{
    SPLAY *y = x->LeftChild;
    x->LeftChild = y->RightChild;
    if (y->RightChild) y->RightChild->Parent = x;
    if (is_root(x)) y->Parent = y;
    else { y->Parent = x->Parent; if (x->Parent->LeftChild == x) x->Parent->LeftChild = y; else x->Parent->RightChild = y; }
    y->RightChild = x; x->Parent = y;
}
SPLAY *splay(SPLAY *n)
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
SPLAY *subtree_pred(SPLAY *n) { SPLAY *c = n->LeftChild; if (!c) return NULL; while (c->RightChild) c = c->RightChild; return c; }
SPLAY *subtree_succ(SPLAY *n) { SPLAY *c = n->RightChild; if (!c) return NULL; while (c->LeftChild) c = c->LeftChild; return c; }
SPLAY *real_pred(SPLAY *n)
{
    if (SPLAY *c = subtree_pred(n)) return c;
    while (is_left(n)) n = n->Parent;
    return is_right(n) ? n->Parent : NULL;
}
SPLAY *real_succ(SPLAY *n)
{
    if (SPLAY *c = subtree_succ(n)) return c;
    while (is_right(n)) n = n->Parent;
    return is_left(n) ? n->Parent : NULL;
}
/* unlinks n (*root changes when n was the root); returns the node to splay, NULL when n was the
 * root with at most one child */
SPLAY *splay_unlink(SPLAY *n, SPLAY **root)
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
SPLAY *generic_find(GENERIC_TABLE *t, void *key, SPLAY **last, int *res)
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
static WINAPI SPLAY *tt_RtlDelete(SPLAY *n)
{
    SPLAY *root = NULL, *s = splay_unlink(n, &root);
    return s ? splay(s) : root;
}
static WINAPI void tt_RtlDeleteNoSplay(SPLAY *n, SPLAY **root) { splay_unlink(n, root); }

/* ================================================================== generic tables (splay) */

static WINAPI void tt_RtlInitializeGenericTable(GENERIC_TABLE *t, gcompare_t cmp, galloc_t alloc, gfree_t fr, void *ctx)
{
    t->TableRoot = NULL;
    t->InsertOrderList.Flink = t->InsertOrderList.Blink = &t->InsertOrderList;
    t->OrderedPointer = &t->InsertOrderList;
    t->WhichOrderedElement = t->NumberGenericTableElements = 0;
    t->CompareRoutine = cmp; t->AllocateRoutine = alloc; t->FreeRoutine = fr; t->TableContext = ctx;
}
static WINAPI BOOLEAN tt_RtlIsGenericTableEmpty(GENERIC_TABLE *t) { return !t->TableRoot; }
static WINAPI ULONG tt_RtlNumberGenericTableElements(GENERIC_TABLE *t) { return t->NumberGenericTableElements; }
static WINAPI void *tt_RtlInsertElementGenericTableFull(GENERIC_TABLE *t, void *buf, ULONG size, BOOLEAN *isnew, SPLAY *parent, int res)
{
    if (res == TableFoundNode) { if (isnew) *isnew = FALSE; return gdata(parent); }
    if (size > 0xFFFFFFFFu - GENERIC_HEADER) { if (isnew) *isnew = FALSE; return NULL; }
    SPLAY *n = (SPLAY *)t->AllocateRoutine(t, GENERIC_HEADER + size);
    if (!n) { if (isnew) *isnew = FALSE; return NULL; }
    init_links(n);
    LIST_ENTRY_ *l = glist(n);
    l->Blink = t->InsertOrderList.Blink; l->Flink = &t->InsertOrderList;
    t->InsertOrderList.Blink->Flink = l; t->InsertOrderList.Blink = l;
    memcpy(gdata(n), buf, size);
    if (res == TableInsertAsLeft) { parent->LeftChild = n; n->Parent = parent; }
    else if (res == TableInsertAsRight) { parent->RightChild = n; n->Parent = parent; }
    t->NumberGenericTableElements++;
    t->TableRoot = splay(n);
    if (isnew) *isnew = TRUE;
    return gdata(n);
}
static WINAPI void *tt_RtlInsertElementGenericTable(GENERIC_TABLE *t, void *buf, ULONG size, BOOLEAN *isnew)
{
    SPLAY *last; int res;
    SPLAY *n = generic_find(t, buf, &last, &res);
    return tt_RtlInsertElementGenericTableFull(t, buf, size, isnew, n ? n : last, res);
}
static WINAPI void *tt_RtlLookupElementGenericTableFull(GENERIC_TABLE *t, void *buf, SPLAY **node_or_parent, int *res)
{
    SPLAY *last; int r;
    SPLAY *n = generic_find(t, buf, &last, &r);
    *node_or_parent = n ? n : last; *res = r;
    return n ? gdata(n) : NULL;
}
static WINAPI void *tt_RtlLookupElementGenericTable(GENERIC_TABLE *t, void *buf)
{
    SPLAY *last; int res;
    SPLAY *n = generic_find(t, buf, &last, &res);
    if (!n) return NULL;
    t->TableRoot = splay(n);
    return gdata(n);
}
static WINAPI BOOLEAN tt_RtlDeleteElementGenericTable(GENERIC_TABLE *t, void *buf)
{
    SPLAY *last; int res;
    SPLAY *n = generic_find(t, buf, &last, &res);
    if (!n) return FALSE;
    t->TableRoot = tt_RtlDelete(n);
    LIST_ENTRY_ *l = glist(n);
    l->Blink->Flink = l->Flink; l->Flink->Blink = l->Blink;
    t->NumberGenericTableElements--;
    t->OrderedPointer = &t->InsertOrderList;
    t->WhichOrderedElement = 0;
    t->FreeRoutine(t, n);
    return TRUE;
}
static WINAPI void *tt_RtlEnumerateGenericTableWithoutSplaying(GENERIC_TABLE *t, void **restart)
{
    if (!t->TableRoot) return NULL;
    SPLAY *n;
    if (!*restart) { n = t->TableRoot; while (n->LeftChild) n = n->LeftChild; }
    else if (!(n = real_succ((SPLAY *)*restart))) return NULL;
    *restart = n;
    return gdata(n);
}
/* the enumeration position is the root: the next element is the root's successor */
static WINAPI void *tt_RtlEnumerateGenericTable(GENERIC_TABLE *t, BOOLEAN restart)
{
    if (!t->TableRoot) return NULL;
    SPLAY *n;
    if (restart) { n = t->TableRoot; while (n->LeftChild) n = n->LeftChild; }
    else if (!(n = real_succ(t->TableRoot))) return NULL;
    t->TableRoot = splay(n);
    return gdata(n);
}
/* the index-th element in insertion order; the last position found is kept to walk from */
static WINAPI void *tt_RtlGetElementGenericTable(GENERIC_TABLE *t, ULONG index)
{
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

void avl_replace_child(BLINKS *parent, BLINKS *old, BLINKS *nw)
{
    if (parent->LeftChild == old) parent->LeftChild = nw; else parent->RightChild = nw;
    if (nw) nw->Parent = parent;
}
void avl_rotate_left(BLINKS *x)
{
    BLINKS *y = x->RightChild, *p = x->Parent;
    x->RightChild = y->LeftChild;
    if (y->LeftChild) y->LeftChild->Parent = x;
    avl_replace_child(p, x, y);
    y->LeftChild = x; x->Parent = y;
}
void avl_rotate_right(BLINKS *x)
{
    BLINKS *y = x->LeftChild, *p = x->Parent;
    x->LeftChild = y->RightChild;
    if (y->RightChild) y->RightChild->Parent = x;
    avl_replace_child(p, x, y);
    y->RightChild = x; x->Parent = y;
}
/* x has balance +-2 (right minus left height); returns the subtree's new root, *same: its height
 * did not change (only possible after a delete) */
BLINKS *avl_fix(BLINKS *x, bool *same)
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
void avl_insert_fixup(AVL_TABLE *t, BLINKS *n)
{
    for (BLINKS *p = n->Parent; !is_sentinel(t, p); n = p, p = p->Parent) {
        p->Balance = (signed char)(p->Balance + (p->LeftChild == n ? -1 : 1));
        if (p->Balance == 0) return;
        if (p->Balance == 2 || p->Balance == -2) { bool same; avl_fix(p, &same); return; }
    }
}
void avl_unlink(AVL_TABLE *t, BLINKS *d)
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
BLINKS *avl_first(AVL_TABLE *t) { BLINKS *n = aroot(t); if (n) while (n->LeftChild) n = n->LeftChild; return n; }
BLINKS *avl_next(AVL_TABLE *t, BLINKS *n)
{
    if (n->RightChild) { n = n->RightChild; while (n->LeftChild) n = n->LeftChild; return n; }
    while (!is_sentinel(t, n->Parent) && n->Parent->RightChild == n) n = n->Parent;
    return is_sentinel(t, n->Parent) ? NULL : n->Parent;
}
BLINKS *avl_prev(AVL_TABLE *t, BLINKS *n)
{
    if (n->LeftChild) { n = n->LeftChild; while (n->RightChild) n = n->RightChild; return n; }
    while (!is_sentinel(t, n->Parent) && n->Parent->LeftChild == n) n = n->Parent;
    return is_sentinel(t, n->Parent) ? NULL : n->Parent;
}
BLINKS *avl_find(AVL_TABLE *t, void *key, BLINKS **last, int *res)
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
ULONG avl_depth(BLINKS *n) { ULONG d = 0; while (n) { d++; n = n->Balance > 0 ? n->RightChild : n->LeftChild; } return d; }
} // namespace

static WINAPI void tt_RtlInitializeGenericTableAvl(AVL_TABLE *t, acompare_t cmp, aalloc_t alloc, afree_t fr, void *ctx)
{
    memset(t, 0, sizeof *t);
    t->BalancedRoot.Parent = &t->BalancedRoot;
    t->CompareRoutine = cmp; t->AllocateRoutine = alloc; t->FreeRoutine = fr; t->TableContext = ctx;
}
static WINAPI BOOLEAN tt_RtlIsGenericTableEmptyAvl(AVL_TABLE *t) { return !aroot(t); }
static WINAPI ULONG tt_RtlNumberGenericTableElementsAvl(AVL_TABLE *t) { return t->NumberGenericTableElements; }
static WINAPI void *tt_RtlInsertElementGenericTableFullAvl(AVL_TABLE *t, void *buf, ULONG size, BOOLEAN *isnew, BLINKS *parent, int res)
{
    if (res == TableFoundNode) { if (isnew) *isnew = FALSE; return adata(parent); }
    if (size > 0xFFFFFFFFu - AVL_HEADER) { if (isnew) *isnew = FALSE; return NULL; }
    BLINKS *n = (BLINKS *)t->AllocateRoutine(t, AVL_HEADER + size);
    if (!n) { if (isnew) *isnew = FALSE; return NULL; }
    memset(n, 0, sizeof *n);
    memcpy(adata(n), buf, size);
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
static WINAPI void *tt_RtlInsertElementGenericTableAvl(AVL_TABLE *t, void *buf, ULONG size, BOOLEAN *isnew)
{
    BLINKS *last; int res;
    BLINKS *n = avl_find(t, buf, &last, &res);
    return tt_RtlInsertElementGenericTableFullAvl(t, buf, size, isnew, n ? n : last, res);
}
static WINAPI void *tt_RtlLookupElementGenericTableFullAvl(AVL_TABLE *t, void *buf, BLINKS **node_or_parent, int *res)
{
    BLINKS *last; int r;
    BLINKS *n = avl_find(t, buf, &last, &r);
    *node_or_parent = n ? n : last; *res = r;
    return n ? adata(n) : NULL;
}
static WINAPI void *tt_RtlLookupElementGenericTableAvl(AVL_TABLE *t, void *buf)
{
    BLINKS *last; int res;
    BLINKS *n = avl_find(t, buf, &last, &res);
    return n ? adata(n) : NULL;
}
/* the first element (in sort order) equal to buf; *restart is set to enumerate on from it */
static WINAPI void *tt_RtlLookupFirstMatchingElementGenericTableAvl(AVL_TABLE *t, void *buf, void **restart)
{
    BLINKS *last; int res;
    BLINKS *n = avl_find(t, buf, &last, &res);
    if (!n) return NULL;
    for (BLINKS *p; (p = avl_prev(t, n)) && t->CompareRoutine(t, buf, adata(p)) == GenericEqual;) n = p;
    if (restart) *restart = n;
    return adata(n);
}
static WINAPI BOOLEAN tt_RtlDeleteElementGenericTableAvl(AVL_TABLE *t, void *buf)
{
    BLINKS *last; int res;
    BLINKS *n = avl_find(t, buf, &last, &res);
    if (!n) return FALSE;
    if (t->RestartKey == n) t->RestartKey = avl_prev(t, n);   /* an enumeration in progress goes on after it */
    avl_unlink(t, n);
    t->NumberGenericTableElements--;
    t->DeleteCount++;
    t->DepthOfTree = avl_depth(aroot(t));
    t->OrderedPointer = NULL; t->WhichOrderedElement = 0;
    t->FreeRoutine(t, n);
    return TRUE;
}
static WINAPI void tt_RtlDeleteElementGenericTableAvlEx(AVL_TABLE *t, BLINKS *n)
{
    if (t->RestartKey == n) t->RestartKey = avl_prev(t, n);
    avl_unlink(t, n);
    t->NumberGenericTableElements--;
    t->DeleteCount++;
    t->DepthOfTree = avl_depth(aroot(t));
    t->OrderedPointer = NULL; t->WhichOrderedElement = 0;
    t->FreeRoutine(t, n);
}
static WINAPI void *tt_RtlEnumerateGenericTableWithoutSplayingAvl(AVL_TABLE *t, void **restart)
{
    BLINKS *n = *restart ? avl_next(t, (BLINKS *)*restart) : avl_first(t);
    if (!n) return NULL;
    *restart = n;
    return adata(n);
}
static WINAPI void *tt_RtlEnumerateGenericTableAvl(AVL_TABLE *t, BOOLEAN restart)
{
    if (restart) t->RestartKey = NULL;
    return tt_RtlEnumerateGenericTableWithoutSplayingAvl(t, (void **)&t->RestartKey);
}
/* the index-th element in sort order; the last position found is kept to walk from */
static WINAPI void *tt_RtlGetElementGenericTableAvl(AVL_TABLE *t, ULONG index)
{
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
void rb_rotate(RB_TREE *t, BNODE *n, int dir)   /* dir 0: left rotation (right child rises), 1: right */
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
    TT_X(RtlGetElementGenericTableAvl),
    TT_X(RtlRbInsertNodeEx), TT_X(RtlRbRemoveNode))
