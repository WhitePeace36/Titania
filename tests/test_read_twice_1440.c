/* Values of the program that change while a call works on them (scan-read-twice: T2, T3, T5, T8). A callback of the program
 * changes them where the call has one, else a second thread does all the time. The result must belong to one of the states, or be
 * an error; nothing may be written behind a block, and the program must not end.
 *   safearray, cells, variant, byref: a record's or an object's methods change the array or the VARIANT they are called for
 *   env, rtlenv, convert, expand: SetEnvironmentStringsW, RtlSetCurrentEnvironment, string conversion, ExpandEnvironmentStringsA
 *   script: DISPPARAMS.cArgs    setup: INFCONTEXT.Section    patch: PATCH_IGNORE_RANGE    mapi: SPropValue
 *   trust: the counts in CRYPT_PROVIDER_DATA    stretch, decode: biBitCount of a DIB header
 * and what the same calls do when the method does not come back, or gets at the array half way:
 *   raise, jump, threadend: an exception, a longjmp or ExitThread in it leaves no array locked
 *   release: Release sees the array as it is after the call    key: a result that is the argument
 *   order: what each Release sees in the cells, for every kind of descriptor    replaced: a cell that is filled again meanwhile
 *   invoke: DispInvoke with a result that is an argument
 *   conversion: a string that never stops changing    image: biClrUsed    codec, codecrace: the headers and pages of a picture */
#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <oleauto.h>
#include <activscp.h>
#include <dispex.h>
#include <setupapi.h>
#include <mmsystem.h>
#include <wintrust.h>
#include <softpub.h>
#include <stdio.h>
#include <stdlib.h>
#include <setjmp.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

/* ------------------------------------------------------------------ the other thread */
static volatile LONG racing; static int hold_state = 40;   /* how long each state lasts */
static void (*flip)(int);
static DWORD WINAPI racer(void *u) { (void)u; for (int k = 0; racing; k ^= 1) { flip(k); for (volatile int i = 0; i < hold_state; i++) { } } return 0; }
static HANDLE race_start(void (*f)(int)) { flip = f; f(0); racing = 1; return CreateThread(NULL, 0, racer, NULL, 0, NULL); }
static void race_end(HANDLE h) { racing = 0; CHECK(WaitForSingleObject(h, 20000) == WAIT_OBJECT_0); CloseHandle(h); flip(0); }
/* (a scheduler can stop the other thread in one state for the whole race: that a call succeeds is checked after it, in state 0) */
#define RACE(f, ms) for (HANDLE race_ = race_start(f), one_ = race_; one_; race_end(race_), one_ = NULL) for (ULONGLONG t_ = GetTickCount64() + (ms); GetTickCount64() < t_;)
/* size bytes that end where an inaccessible page begins */
static BYTE *guarded(SIZE_T size)
{
    SIZE_T pages = (size + 0xFFF) & ~(SIZE_T)0xFFF; DWORD old;
    BYTE *p = VirtualAlloc(NULL, pages + 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p && VirtualProtect(p + pages, 0x1000, PAGE_NOACCESS, &old));
    return p + pages - size;
}

/* the expression, left by an exception (the program's own, or an access violation) or by longjmp: true */
static jmp_buf back; static volatile LONG armed; static DWORD armed_thread;
static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    DWORD c = e->ExceptionRecord->ExceptionCode;
    if (!armed || GetCurrentThreadId() != armed_thread || (c != 0xE0001440 && c != EXCEPTION_ACCESS_VIOLATION)) return EXCEPTION_CONTINUE_SEARCH;
    armed = 0; longjmp(back, 1);
}
#define LEFT(call) __extension__({ int left_ = 0; armed_thread = GetCurrentThreadId(); if (!setjmp(back)) { armed = 1; (void)(call); } else left_ = 1; armed = 0; left_; })

/* ------------------------------------------------------------------ a record of the program: 16 bytes */
static void (*on_call)(const char *what);   /* called once, in the middle of the runtime's call */
static void call(const char *what) { void (*f)(const char *) = on_call; if (f) { on_call = NULL; f(what); on_call = f; } }
static LONG ri_refs = 1; static int ri_clears; static void *ri_cleared;
static HRESULT WINAPI ri_qi(IRecordInfo *t, REFIID r, void **o) { (void)r; *o = t; ri_refs++; return S_OK; }
static ULONG WINAPI ri_addref(IRecordInfo *t) { (void)t; ri_refs++; call("AddRef"); return ri_refs; }
static ULONG WINAPI ri_release(IRecordInfo *t) { (void)t; ri_refs--; call("Release"); return ri_refs; }
static HRESULT WINAPI ri_init(IRecordInfo *t, void *p) { (void)t; memset(p, 0, 16); return S_OK; }
static HRESULT WINAPI ri_clear(IRecordInfo *t, void *p) { (void)t; ri_clears++; ri_cleared = p; call("RecordClear"); return S_OK; }
static HRESULT WINAPI ri_copy(IRecordInfo *t, void *s, void *d) { (void)t; call("RecordCopy"); memcpy(d, s, 16); return S_OK; }
static HRESULT WINAPI ri_guid(IRecordInfo *t, GUID *g) { (void)t; memset(g, 7, sizeof *g); return S_OK; }
static HRESULT WINAPI ri_name(IRecordInfo *t, BSTR *b) { (void)t; *b = NULL; return S_OK; }
static HRESULT WINAPI ri_size(IRecordInfo *t, ULONG *s) { (void)t; *s = 16; call("GetSize"); return S_OK; }
static HRESULT WINAPI ri_info(IRecordInfo *t, ITypeInfo **i) { (void)t; *i = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ri_no(void) { return E_NOTIMPL; }
static IRecordInfoVtbl ri_vtbl = { ri_qi, ri_addref, ri_release, ri_init, ri_clear, ri_copy, ri_guid, ri_name, ri_size, ri_info,
    (void *)ri_no, (void *)ri_no, (void *)ri_no, (void *)ri_no, (void *)ri_no, (void *)ri_no, (void *)ri_no, (void *)ri_no, (void *)ri_no };
static IRecordInfo rinfo = { &ri_vtbl }, rinfo2 = { &ri_vtbl };

/* an object */
typedef struct { IUnknownVtbl *v; LONG refs; } Obj;
static HRESULT WINAPI ob_qi(IUnknown *t, REFIID r, void **o) { (void)r; ((Obj *)t)->refs++; *o = t; return S_OK; }
static ULONG WINAPI ob_addref(IUnknown *t) { ULONG n = ++((Obj *)t)->refs; call("AddRef"); return n; }
static ULONG WINAPI ob_release(IUnknown *t) { ULONG n = --((Obj *)t)->refs; call("Release"); return n; }
static IUnknownVtbl ob_vtbl = { ob_qi, ob_addref, ob_release };
static Obj extra = { &ob_vtbl, 1 };
static Obj ob[4] = { { &ob_vtbl, 1 }, { &ob_vtbl, 1 }, { &ob_vtbl, 1 }, { &ob_vtbl, 1 } };

/* ------------------------------------------------------------------ SAFEARRAY */
static SAFEARRAY *arr; static int asked; static SAFEARRAYBOUND nb; static SAFEARRAY saved;
static void more_dims(const char *w) { if (!strcmp(w, "AddRef")) { arr->cDims = 0xFFFF; asked++; } }
static void other_cells(const char *w) { if (!strcmp(w, "AddRef")) { arr->cbElements = 4000; arr->fFeatures = FADF_BSTR; arr->rgsabound[0].cElements = 100000; asked++; } }
static void take_away(const char *w)   /* what frees the cells must fail while the runtime uses them */
{
    (void)w;
    SAFEARRAYBOUND one = { 1, 0 };
    CHECK(SafeArrayRedim(arr, &one) == DISP_E_ARRAYISLOCKED);
    CHECK(SafeArrayDestroyData(arr) == DISP_E_ARRAYISLOCKED);
    CHECK(SafeArrayDestroy(arr) == DISP_E_ARRAYISLOCKED);
    asked++;
}
/* Win11 26100 (sweep166): Redim, DestroyData, Destroy and SetRecordInfo hold no lock, and what is called for the array there succeeds */
static int inside;   /* what the first of them calls: nothing, Redim, DestroyData, Destroy, DestroyDescriptor, Redim and DestroyData */
static void let_go(const char *w)
{
    (void)w;
    SAFEARRAYBOUND one = { 1, 0 };
    if (asked++) return;   /* (the array can be gone) */
    CHECK(arr->cLocks == 0 && SafeArrayLock(arr) == S_OK && SafeArrayUnlock(arr) == S_OK);
    if (inside == 1 || inside == 5) CHECK(SafeArrayRedim(arr, &one) == S_OK);
    if (inside == 2 || inside == 5) CHECK(SafeArrayDestroyData(arr) == S_OK);
    if (inside == 3) CHECK(SafeArrayDestroy(arr) == S_OK);
    if (inside == 4) CHECK(SafeArrayDestroyDescriptor(arr) == S_OK);
}
/* a record info's own AddRef in SafeArrayCopy comes before the lock */
static void take_away_after_addref(const char *w) { if (strcmp(w, "AddRef")) take_away(w); else { CHECK(arr->cLocks == 0); asked++; } }
static char order[200];
static void in_order(const char *w) { strcat(strcat(order, w), arr->cLocks == 1 ? "1 " : "0 "); }
static void other_bound(const char *w) { (void)w; nb.cElements = 1000000; asked++; }
static void records(void)   /* arr: 4 records in a descriptor of the program, with memory for 65535 bounds behind it */
{
    static BYTE cells[4 * 16];
    static BYTE *block;
    if (!block) block = VirtualAlloc(NULL, 1 << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    memset(block, 0, 64);
    for (int i = 0; i < 64; i++) cells[i] = (BYTE)(i + 1);
    arr = (SAFEARRAY *)(block + 64);
    ((IRecordInfo **)arr)[-1] = &rinfo;
    arr->cDims = 1; arr->fFeatures = FADF_RECORD | FADF_STATIC; arr->cbElements = 16; arr->cLocks = 0; arr->pvData = cells;
    for (int i = 0; i < 65535; i++) { arr->rgsabound[i].cElements = 1; arr->rgsabound[i].lLbound = 0; }
    arr->rgsabound[0].cElements = 4; arr->rgsabound[0].lLbound = 3;
    saved = *arr;
}
static void safearray(void)
{
    void (*change[])(const char *) = { more_dims, other_cells };
    for (int i = 0; i < 2; i++) {
        records();
        SAFEARRAY *copy = NULL; asked = 0; on_call = change[i];
        HRESULT hr = SafeArrayCopy(arr, &copy);
        on_call = NULL;
        CHECK(asked == 1 && hr == S_OK && copy);
        *arr = saved;
        if (copy) {   /* the array as it was when the call began */
            LONG lo = 0;
            CHECK(copy->cDims == 1 && copy->cbElements == 16 && copy->rgsabound[0].cElements == 4 && copy->cLocks == 0);
            CHECK(SafeArrayGetLBound(copy, 1, &lo) == S_OK && lo == 3 && !memcmp(copy->pvData, arr->pvData, 64));
            CHECK(SafeArrayDestroy(copy) == S_OK);
        }
        CHECK(ri_refs == 1);
    }
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}
static void cells(void)
{
    /* records: copy, get, clear */
    SAFEARRAYBOUND b = { 4, 0 }; BYTE rec[16]; LONG ix = 2;
    arr = SafeArrayCreateEx(VT_RECORD, 1, &b, &rinfo);
    CHECK(arr); if (!arr) return;
    for (int i = 0; i < 64; i++) ((BYTE *)arr->pvData)[i] = (BYTE)(i + 1);
    SAFEARRAY *copy = NULL; asked = 0; on_call = take_away_after_addref;
    CHECK(SafeArrayCopy(arr, &copy) == S_OK && copy && asked == 5 && arr->cLocks == 0);   /* AddRef, 4 RecordCopy */
    on_call = take_away;
    if (copy) {
        CHECK(!memcmp(copy->pvData, arr->pvData, 64));
        asked = 0;
        CHECK(SafeArrayCopyData(arr, copy) == S_OK && asked == 4 && arr->cLocks == 0 && copy->cLocks == 0);
        CHECK(!memcmp(copy->pvData, arr->pvData, 64));
    }
    asked = 0;
    CHECK(SafeArrayGetElement(arr, &ix, rec) == S_OK && asked == 3 && arr->cLocks == 0 && rec[0] == 33);   /* AddRef, RecordCopy, Release */
    asked = 0;
    CHECK(SafeArrayPutElement(arr, &ix, rec) == S_OK && asked == 3 && arr->cLocks == 0);
    on_call = NULL;
    if (copy) CHECK(SafeArrayDestroy(copy) == S_OK);
    asked = 0; ri_clears = 0; on_call = let_go; inside = 0;
    CHECK(SafeArrayDestroyData(arr) == S_OK && asked == 4 && ri_clears == 4);
    on_call = NULL;
    CHECK(SafeArrayDestroy(arr) == S_OK && ri_refs == 1);

    /* objects in VARIANTs and alone */
    for (int vt = 0; vt < 2; vt++) {
        arr = SafeArrayCreateVector(vt ? VT_VARIANT : VT_UNKNOWN, 0, 4);
        CHECK(arr); if (!arr) return;
        for (LONG i = 0; i < 4; i++) {
            VARIANT v; V_VT(&v) = VT_UNKNOWN; V_UNKNOWN(&v) = (IUnknown *)&ob[i];
            CHECK(SafeArrayPutElement(arr, &i, vt ? (void *)&v : (void *)&ob[i]) == S_OK);
        }
        asked = 0; on_call = take_away; ix = 1;
        VARIANT v; V_VT(&v) = VT_UNKNOWN; V_UNKNOWN(&v) = (IUnknown *)&ob[2];
        CHECK(SafeArrayPutElement(arr, &ix, vt ? (void *)&v : (void *)&ob[2]) == S_OK && asked == 2 && arr->cLocks == 0);   /* AddRef, Release */
        CHECK(ob[1].refs == 1 && ob[2].refs == 3);
        asked = 0; nb.cElements = 3; nb.lLbound = 0; on_call = let_go; inside = 0;
        CHECK(SafeArrayRedim(arr, &nb) == S_OK && asked == 1 && arr->cLocks == 0 && ob[3].refs == 1);
        asked = 0; nb.cElements = 2; on_call = other_bound;   /* the new bound changes in Release */
        CHECK(SafeArrayRedim(arr, &nb) == S_OK && asked == 1);
        on_call = NULL;
        CHECK(arr->rgsabound[0].cElements == 2 && ob[2].refs == 2);
        arr->rgsabound[0].cElements = 2;
        CHECK(SafeArrayDestroy(arr) == S_OK);
        for (int i = 0; i < 4; i++) CHECK(ob[i].refs == 1);
    }
    /* onto itself, and between two descriptors on one block: the cells stay */
    for (int kind = 0; kind < 3; kind++) {
        SAFEARRAY *other = NULL; arr = SafeArrayCreateVector(kind == 0 ? VT_I4 : kind == 1 ? VT_BSTR : VT_VARIANT, 0, 4);
        CHECK(arr && SafeArrayAllocDescriptor(1, &other) == S_OK); if (!arr || !other) return;
        for (LONG i = 0; i < 4; i++) {
            LONG n = i + 1; BSTR t = SysAllocString(L"1234" + i); VARIANT v; V_VT(&v) = VT_BSTR; V_BSTR(&v) = t;
            CHECK(SafeArrayPutElement(arr, &i, kind == 0 ? (void *)&n : kind == 1 ? (void *)t : (void *)&v) == S_OK); SysFreeString(t);
        }
        other->fFeatures = arr->fFeatures & (FADF_BSTR | FADF_VARIANT); other->cbElements = arr->cbElements; other->rgsabound[0] = arr->rgsabound[0]; other->pvData = arr->pvData;
        for (int n = 0; n < 3; n++) {
            if (n < 2) CHECK(SafeArrayCopyData(arr, n ? other : arr) == S_OK);
            else if (kind == 2) for (LONG i = 0; i < 4; i++) CHECK(SafeArrayGetElement(arr, &i, (VARIANT *)arr->pvData + i) == S_OK);
            for (int i = 0; i < 4; i++) {
                VARIANT *v = (VARIANT *)arr->pvData + i;
                BSTR t = kind == 0 ? NULL : kind == 1 ? ((BSTR *)arr->pvData)[i] : V_VT(v) == VT_BSTR ? V_BSTR(v) : NULL;
                CHECK(kind == 0 ? ((LONG *)arr->pvData)[i] == i + 1 : t && !wcscmp(t, L"1234" + i));
            }
        }
        /* the last three cells over the first three: each moves down by one */
        SAFEARRAY *low = NULL; CHECK(SafeArrayAllocDescriptor(1, &low) == S_OK); if (!low) return;
        *low = *other; low->rgsabound[0].cElements = other->rgsabound[0].cElements = 3; other->pvData = (BYTE *)arr->pvData + arr->cbElements;
        CHECK(SafeArrayCopyData(other, low) == S_OK);
        for (int i = 0; i < 4; i++) {
            int n = i < 3 ? i + 1 : 3; VARIANT *v = (VARIANT *)arr->pvData + i;
            BSTR t = kind == 0 ? NULL : kind == 1 ? ((BSTR *)arr->pvData)[i] : V_VT(v) == VT_BSTR ? V_BSTR(v) : NULL;
            CHECK(kind == 0 ? ((LONG *)arr->pvData)[i] == n + 1 : t && !wcscmp(t, L"1234" + n));
        }
        /* and back over the last three: cell by cell from the first (Win11 26100, sweep191: VARIANT; strings inferred, question 229), numbers move */
        CHECK(SafeArrayCopyData(low, other) == S_OK);
        for (int i = 0; i < 4; i++) {
            int n = kind || i < 2 ? 1 : i; VARIANT *v = (VARIANT *)arr->pvData + i;
            BSTR t = kind == 0 ? NULL : kind == 1 ? ((BSTR *)arr->pvData)[i] : V_VT(v) == VT_BSTR ? V_BSTR(v) : NULL;
            CHECK(kind == 0 ? ((LONG *)arr->pvData)[i] == n + 1 : t && !wcscmp(t, L"1234" + n));
        }
        low->pvData = NULL; CHECK(SafeArrayDestroyDescriptor(low) == S_OK);
        other->pvData = NULL;
        CHECK(SafeArrayDestroyDescriptor(other) == S_OK && SafeArrayDestroy(arr) == S_OK);
    }
    /* a result that begins in the middle of the cell */
    arr = SafeArrayCreateVector(VT_VARIANT, 0, 4); CHECK(arr); if (!arr) return;
    VARIANT num, *part = (VARIANT *)((BYTE *)arr->pvData + sizeof(VARIANT) + 8); V_VT(&num) = VT_I4; V_I4(&num) = 1440; ix = 1;
    CHECK(SafeArrayPutElement(arr, &ix, &num) == S_OK && SafeArrayGetElement(arr, &ix, part) == S_OK && V_VT(part) == VT_I4 && V_I4(part) == 1440);
    memset(arr->pvData, 0, 4 * sizeof(VARIANT));
    CHECK(SafeArrayDestroy(arr) == S_OK);
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}

/* the calls that call the program for cells, and the method that is left in each */
enum { OPS = 17 };
static HRESULT op_hr;
static const char *op(int i, int make)   /* make: the array for op i, and the method's name; else the call */
{
    static SAFEARRAY *second; static BYTE rec[16];
    SAFEARRAYBOUND b = { 4, 0 }, fewer = { 3, 0 }; LONG ix = 1;
    static const char *const name[OPS] = { "AddRef", "RecordCopy", "RecordCopy", "RecordCopy", "RecordCopy", "RecordClear", "RecordClear", "AddRef", "Release",
        "AddRef", "Release", "Release", "AddRef", "Release", "Release", "GetSize", "Release" };
    VARIANT v; V_VT(&v) = VT_UNKNOWN; V_UNKNOWN(&v) = (IUnknown *)&ob[2];
    if (make) {
        ri_refs = 1; for (int k = 0; k < 4; k++) ob[k].refs = 1;
        arr = i < 9 || i == 16 ? SafeArrayCreateEx(VT_RECORD, 1, &b, &rinfo) : SafeArrayCreateVector(i < 12 ? VT_UNKNOWN : VT_VARIANT, 0, 4);
        second = i == 2 ? SafeArrayCreateEx(VT_RECORD, 1, &b, &rinfo) : NULL;
        for (LONG k = 0; k < 4 && i >= 9 && i < 15; k++) { V_UNKNOWN(&v) = (IUnknown *)&ob[k]; CHECK(SafeArrayPutElement(arr, &k, i < 12 ? (void *)&ob[k] : (void *)&v) == S_OK); }
        if (i == 15) { VARIANT *c = (VARIANT *)arr->pvData + ix; V_VT(c) = VT_RECORD; V_RECORDINFO(c) = &rinfo; V_RECORD(c) = CoTaskMemAlloc(16); ri_refs++; }
        CHECK(arr && (i != 2 || second));
        return name[i];
    }
    SAFEARRAY *copy = NULL; VARIANT out; VariantInit(&out);
    switch (i) {
    case 0: case 1: op_hr = SafeArrayCopy(arr, &copy); if (op_hr == S_OK) SafeArrayDestroy(copy); break;
    case 2: { SAFEARRAY *t = arr; arr = second; second = t; op_hr = SafeArrayCopyData(arr, t); break; }   /* (arr: the source; both must be free) */
    case 3: op_hr = SafeArrayGetElement(arr, &ix, rec); break;
    case 4: op_hr = SafeArrayPutElement(arr, &ix, rec); break;
    case 5: case 11: case 14: op_hr = SafeArrayRedim(arr, &fewer); break;
    case 6: op_hr = SafeArrayDestroyData(arr); break;
    case 7: case 8: op_hr = SafeArraySetRecordInfo(arr, &rinfo2); break;
    case 9: case 10: op_hr = SafeArrayPutElement(arr, &ix, &ob[2]); break;
    case 12: case 13: op_hr = SafeArrayPutElement(arr, &ix, &v); break;
    case 15: op_hr = SafeArrayGetElement(arr, &ix, &out); break;
    case 16: op_hr = SafeArrayDestroyDescriptor(arr); break;
    }
    return NULL;
}
static int leave_how; static const char *leave_at;   /* 0: exception, 1: longjmp, 2: the thread ends */
static void leave(const char *w)
{
    if (strcmp(w, leave_at)) return;
    asked++;
    if (leave_how == 0) RaiseException(0xE0001440, 0, 0, NULL);
    if (leave_how == 1) { armed = 0; longjmp(back, 1); }
    ExitThread(7);
}
static DWORD WINAPI ends(void *i) { op((int)(INT_PTR)i, 0); return 1; }
static void left_locked(int how)
{
    void *h = AddVectoredExceptionHandler(1, veh);
    for (int i = 0; i < OPS; i++) {
        int before = fails;
        leave_how = how; leave_at = op(i, 1); asked = 0;
        SAFEARRAY *a = arr; if (!a) return;
        on_call = leave;
        if (how < 2) CHECK(LEFT(op(i, 0)));
        else {
            HANDLE t = CreateThread(NULL, 0, ends, (void *)(INT_PTR)i, 0, NULL); DWORD code = 0;
            CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 7); CloseHandle(t);
        }
        on_call = NULL;
        /* Win11 26100 (sweep166, SafeArrayCopy.records.DestroyData_inside): the lock of a call that is left stays; calls without one leave none */
        static const ULONG locks[OPS] = { 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 0, 1, 1, 0, 1, 0 };
        CHECK(asked == 1 && a->cLocks == locks[i] && arr->cLocks == locks[i]);
        if (locks[i]) CHECK(SafeArrayDestroy(arr) == DISP_E_ARRAYISLOCKED && SafeArrayUnlock(arr) == S_OK && (a == arr || SafeArrayUnlock(a) == S_OK));
        if (i == 10) { CHECK(((IUnknown **)arr->pvData)[1] == (IUnknown *)&ob[1] && ob[1].refs == 1); ((IUnknown **)arr->pvData)[1] = NULL; }   /* (the element is the old one during its Release) */
        if (i == 13) { CHECK(ob[1].refs == 1); V_VT((VARIANT *)arr->pvData + 1) = VT_EMPTY; }
        if (i == 8) { CHECK(((IRecordInfo **)arr)[-1] == &rinfo && ri_refs == 1); ((IRecordInfo **)arr)[-1] = NULL; }   /* (as PutElement) */
        if (a != arr) CHECK(SafeArrayDestroy(a) == S_OK);
        CHECK(SafeArrayDestroy(arr) == S_OK);
        if (i == 5 || i == 6) CHECK(ri_refs == 1);   /* nothing keeps the descriptor */
        if (i == 11 || i == 14) CHECK(ob[3].refs == 1);
        if (i == 16) CHECK(ri_refs == 1);
        if (fails != before) printf("  in call %d, %s\n", i, leave_at);
    }
    RemoveVectoredExceptionHandler(h);
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}
static void raise_(void) { left_locked(0); }
static void jump(void) { left_locked(1); }
static void threadend(void) { left_locked(2); }
/* 65535 locks: the calls that take one fail and do nothing (Win11 26100, sweep166) */
static void full(void)
{
    LONG ix = 1; BYTE rec[16] = { 0 }; SAFEARRAYBOUND one = { 1, 0 }; IUnknown *got = NULL;
    for (int records = 0; records < 2; records++) {
        op(records ? 2 : 10, 1); if (!arr) return;
        SAFEARRAY *to = SafeArrayCreateVector(VT_UNKNOWN, 0, 4), *copy = NULL;
        if (records) { SafeArrayDestroy(to); to = NULL; CHECK(SafeArrayCopy(arr, &to) == S_OK); }
        arr->cLocks = 0xFFFF; asked = 0; order[0] = 0; on_call = in_order; ri_clears = 0;
        CHECK(SafeArrayCopy(arr, &copy) == E_UNEXPECTED && !copy && arr->cLocks == 0xFFFF);
        CHECK(!strcmp(order, records ? "AddRef0 RecordClear0 RecordClear0 RecordClear0 RecordClear0 Release0 " : ""));
        order[0] = 0;
        CHECK(SafeArrayCopyData(arr, to) == E_UNEXPECTED && arr->cLocks == 0xFFFF && to->cLocks == 0);
        CHECK(SafeArrayPutElement(arr, &ix, records ? (void *)rec : (void *)&ob[2]) == E_UNEXPECTED && arr->cLocks == 0xFFFF);
        CHECK(SafeArrayGetElement(arr, &ix, records ? (void *)rec : (void *)&got) == E_UNEXPECTED && !got && arr->cLocks == 0xFFFE);   /* one too few, as on Windows */
        arr->cLocks = 0xFFFF;
        CHECK(SafeArrayRedim(arr, &one) == DISP_E_ARRAYISLOCKED && SafeArrayDestroyData(arr) == DISP_E_ARRAYISLOCKED && SafeArrayDestroy(arr) == DISP_E_ARRAYISLOCKED);
        CHECK(!order[0]);
        if (records) CHECK(SafeArraySetRecordInfo(arr, &rinfo) == S_OK && !strcmp(order, "Release0 AddRef0 ") && arr->cLocks == 0xFFFF);
        on_call = NULL; arr->cLocks = 0;
        CHECK(SafeArrayDestroy(to) == S_OK && SafeArrayDestroy(arr) == S_OK);
        for (int i = 0; i < 4; i++) CHECK(ob[i].refs == 1);
    }
}
/* what the methods find: PutElement's old object is in the cell in its Release, the new one in its AddRef (Win11 26100, sweep166) */
static void seen(const char *w) { CHECK(arr->cLocks == 1 && ((IUnknown **)arr->pvData)[1] == (IUnknown *)&ob[strcmp(w, "Release") ? 2 : 1]); asked++; }
/* CopyData over VARIANTs (Win11 26100, sweep191 cell.SafeArrayCopyData_over_it.VT_VARIANT): one by one, each is VT_EMPTY in its Release */
static void seen_variants(const char *w)
{
    if (strcmp(w, "Release")) return;
    VARIANT *v = arr->pvData; int k = asked++;
    for (int i = 0; i < 4; i++) CHECK(i == k ? V_VT(v + i) == VT_EMPTY : V_VT(v + i) == VT_UNKNOWN && V_UNKNOWN(v + i) == (IUnknown *)&ob[i < k ? 3 - i : i]);
    CHECK(arr->cLocks == 1);
}
static void put_fifth(const char *w)   /* the second new object's AddRef puts another one into its cell */
{
    static Obj *const fifth = &extra; LONG ix = 1;
    if (!strcmp(w, "AddRef") && asked++ == 1) CHECK(SafeArrayPutElement(arr, &ix, fifth) == S_OK && fifth->refs == 2);
}
static void release(void)
{
    LONG ix = 1; SAFEARRAYBOUND one = { 1, 0 };
    op(10, 1); if (!arr) return;
    asked = 0; on_call = seen; order[0] = 0;
    CHECK(SafeArrayPutElement(arr, &ix, &ob[2]) == S_OK && asked == 2);
    on_call = in_order;
    CHECK(SafeArrayPutElement(arr, &ix, &ob[2]) == S_OK && !strcmp(order, "Release1 AddRef1 "));
    /* CopyData: element by element, the new one's AddRef first */
    SAFEARRAY *to = SafeArrayCreateVector(VT_UNKNOWN, 0, 4);
    order[0] = 0;
    CHECK(SafeArrayCopyData(arr, to) == S_OK && !strcmp(order, "AddRef1 AddRef1 AddRef1 AddRef1 "));
    order[0] = 0;
    CHECK(SafeArrayCopyData(arr, to) == S_OK && !strcmp(order, "AddRef1 Release1 AddRef1 Release1 AddRef1 Release1 AddRef1 Release1 "));
    on_call = NULL;
    CHECK(SafeArrayDestroy(to) == S_OK && SafeArrayDestroy(arr) == S_OK);
    for (int i = 0; i < 4; i++) CHECK(ob[i].refs == 1);
    op(12, 1); if (!arr || !(to = SafeArrayCreateVector(VT_VARIANT, 0, 4))) return;
    for (LONG i = 0; i < 4; i++) { VARIANT v; V_VT(&v) = VT_UNKNOWN; V_UNKNOWN(&v) = (IUnknown *)&ob[3 - i]; CHECK(SafeArrayPutElement(to, &i, &v) == S_OK); }
    asked = 0; on_call = seen_variants;
    CHECK(SafeArrayCopyData(to, arr) == S_OK && asked == 4);
    on_call = NULL;
    CHECK(SafeArrayDestroy(to) == S_OK && SafeArrayDestroy(arr) == S_OK);
    for (int i = 0; i < 4; i++) CHECK(ob[i].refs == 1);
    op(9, 1); if (!arr || !(to = SafeArrayCreateVector(VT_UNKNOWN, 0, 4))) return;
    for (LONG i = 0; i < 4; i++) CHECK(SafeArrayPutElement(to, &i, &ob[3 - i]) == S_OK);
    extra.refs = 1; asked = 0; on_call = put_fifth;
    CHECK(SafeArrayCopyData(to, arr) == S_OK && asked == 4);
    on_call = NULL;
    for (int i = 0; i < 4; i++) CHECK(((IUnknown **)arr->pvData)[i] == (IUnknown *)&ob[3 - i]);
    CHECK(SafeArrayDestroy(to) == S_OK && SafeArrayDestroy(arr) == S_OK && extra.refs == 1);
    for (int i = 0; i < 4; i++) CHECK(ob[i].refs == 1);
    /* objects in blocks that overlap: down by one, then up by one */
    SAFEARRAY *low = NULL, *high = NULL; op(9, 1);
    CHECK(SafeArrayAllocDescriptor(1, &low) == S_OK && SafeArrayAllocDescriptor(1, &high) == S_OK); if (!arr || !low || !high) return;
    low->fFeatures = high->fFeatures = FADF_UNKNOWN; low->cbElements = high->cbElements = sizeof(IUnknown *); low->rgsabound[0].cElements = high->rgsabound[0].cElements = 3;
    low->pvData = arr->pvData; high->pvData = (IUnknown **)arr->pvData + 1;
    CHECK(SafeArrayCopyData(high, low) == S_OK);
    for (int i = 0; i < 4; i++) CHECK(((IUnknown **)arr->pvData)[i] == (IUnknown *)&ob[i < 3 ? i + 1 : 3] && ob[i].refs == (i == 3 ? 3 : i ? 2 : 1));
    CHECK(SafeArrayCopyData(low, high) == S_OK);
    for (int i = 0; i < 4; i++) CHECK(((IUnknown **)arr->pvData)[i] == (IUnknown *)&ob[1] && ob[i].refs == (i == 1 ? 5 : 1));
    low->pvData = high->pvData = NULL;
    CHECK(SafeArrayDestroyDescriptor(low) == S_OK && SafeArrayDestroyDescriptor(high) == S_OK && SafeArrayDestroy(arr) == S_OK);
    for (int i = 0; i < 4; i++) CHECK(ob[i].refs == 1);
    /* a bad pointer half way: PutElement keeps the old object, CopyData keeps no reference, onto itself it changes nothing */
    IUnknown *wrong = (IUnknown *)(ULONG_PTR)0x12340, **raw;
    op(9, 1); if (!arr || !(to = SafeArrayCreateVector(VT_UNKNOWN, 0, 4))) return;
    CHECK(SafeArrayPutElement(arr, &ix, wrong) == E_INVALIDARG && ((IUnknown **)arr->pvData)[1] == (IUnknown *)&ob[1] && ob[1].refs == 2);
    raw = to->pvData; raw[0] = (IUnknown *)&ob[3]; raw[1] = (IUnknown *)&ob[2]; raw[2] = wrong; ob[2].refs++; ob[3].refs++;
    for (int n = 0; n < 2; n++) {
        CHECK(SafeArrayCopyData(to, n ? to : arr) == E_INVALIDARG);
        for (int i = 0; i < 4; i++) CHECK(!((IUnknown **)arr->pvData)[i] && ob[i].refs == (i < 2 ? 1 : 2));
        CHECK(raw[0] == (IUnknown *)&ob[3] && raw[1] == (IUnknown *)&ob[2] && raw[2] == wrong);
    }
    raw[2] = NULL;
    CHECK(SafeArrayDestroy(to) == S_OK && SafeArrayDestroy(arr) == S_OK);
    for (int i = 0; i < 4; i++) CHECK(ob[i].refs == 1);
    /* the calls without a lock, and what the program can call for the array in them: each object is released once, the array is
     * freed once (an inner Destroy or DestroyDescriptor: not recorded, inferred from the inner DestroyData) */
    static const int without[] = { 5, 6, 8, 11, 14, 16, -1 };   /* -1: Destroy */
    for (int n = 0; n < 7; n++) for (inside = 0; inside < 6; inside++) {
        const int i = without[n], before = fails;
        op(i < 0 ? 11 : i, 1); if (!arr) return;
        if (i < 0) { for (int k = 0; k < 4; k++) CHECK(ob[k].refs == 2); }
        asked = 0; on_call = let_go;
        if (i < 0) op_hr = SafeArrayDestroy(arr); else op(i, 0);
        on_call = NULL;
        CHECK(op_hr == S_OK && asked >= 1);
        const BOOL gone = i < 0 || i == 16 || inside == 3 || inside == 4;
        if (!gone) {
            CHECK(arr->cLocks == 0 && !arr->pvData == (i == 6 || inside == 2 || inside == 5));
            CHECK(arr->rgsabound[0].cElements == (inside == 1 || inside == 5 ? 1 : i == 6 || i == 8 ? 4 : 3));
            if (i == 8) CHECK(((IRecordInfo **)arr)[-1] == &rinfo2);
            CHECK(SafeArrayDestroy(arr) == S_OK);
        }
        if (inside != 4) for (int k = 0; k < 4; k++) CHECK(ob[k].refs == 1);   /* (4: the program gives the cells up) */
        CHECK(ri_refs == 1);
        if (fails != before) printf("  in call %d, inside %d\n", i, inside);
    }
    /* a record in a VARIANT: GetSize cannot free the cell that is read next */
    op(15, 1);
    VARIANT out; asked = 0; on_call = take_away;
    CHECK(SafeArrayGetElement(arr, &ix, &out) == S_OK && asked == 3 && arr->cLocks == 0 && V_VT(&out) == VT_RECORD);   /* GetSize, RecordCopy, AddRef */
    on_call = NULL;
    CHECK(VariantClear(&out) == S_OK && SafeArrayDestroy(arr) == S_OK && ri_refs == 1);
    /* a locked array in a cell: PutElement leaves it there; DestroyData empties the cell and leaves the array alone */
    op(13, 1);
    SAFEARRAY *inner = SafeArrayCreateVector(VT_I4, 0, 1); VARIANT *cell = (VARIANT *)arr->pvData, v;
    V_VT(cell) = VT_ARRAY | VT_I4; V_ARRAY(cell) = inner; ob[0].refs--; SafeArrayLock(inner);
    ix = 0; V_VT(&v) = VT_UNKNOWN; V_UNKNOWN(&v) = (IUnknown *)&ob[2];
    CHECK(SafeArrayPutElement(arr, &ix, &v) == DISP_E_ARRAYISLOCKED && V_VT(cell) == (VT_ARRAY | VT_I4) && V_ARRAY(cell) == inner && ob[2].refs == 2);
    arr->fFeatures |= FADF_STATIC;   /* (the cells are not freed) */
    CHECK(SafeArrayDestroyData(arr) == S_OK && V_VT(cell) == VT_EMPTY && !V_ARRAY(cell) && inner->cLocks == 1 && ob[1].refs == 1);
    arr->fFeatures &= ~FADF_STATIC;
    CHECK(SafeArrayUnlock(inner) == S_OK && SafeArrayDestroy(inner) == S_OK && SafeArrayDestroy(arr) == S_OK);
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}

/* a child that looks itself up in its last Release: the array is there, with the objects that are not released yet */
static int in_variants;
static IUnknown *cell_object(void *data, LONG k)
{
    if (!in_variants) return ((IUnknown **)data)[k];
    return V_VT((VARIANT *)data + k) == VT_UNKNOWN ? V_UNKNOWN((VARIANT *)data + k) : NULL;
}
static void look_up(const char *w)
{
    if (strcmp(w, "Release")) return;
    void *data = NULL; LONG k = asked++;
    CHECK(SafeArrayAccessData(arr, &data) == S_OK && data);
    if (!data) return;
    /* Win11 26100 (sweep191 cell.*): no VT_UNKNOWN cell is emptied meanwhile, a VARIANT is before its Release */
    for (LONG i = 0; i < 4; i++) CHECK(cell_object(data, i) == (in_variants && i <= k ? NULL : (IUnknown *)&ob[i]));
    CHECK(SafeArrayUnaccessData(arr) == S_OK && arr->rgsabound[0].cElements == 4);
    for (LONG i = 0; i < 4; i++) {
        VARIANT v; VariantInit(&v);
        CHECK(SafeArrayGetElement(arr, &i, in_variants ? (void *)&v : (void *)&V_UNKNOWN(&v)) == S_OK);
        if (in_variants && i <= k) { CHECK(V_VT(&v) == VT_EMPTY); continue; }
        CHECK((!in_variants || V_VT(&v) == VT_UNKNOWN) && V_UNKNOWN(&v) == (IUnknown *)&ob[i]);
        ob[i].refs--;
    }
}
static void leave_second(const char *w) { if (asked == 1) leave(w); else asked++; }
static void leave_third(const char *w) { if (asked == 2) leave(w); else asked++; }
static DWORD WINAPI destroys(void *all) { if (all) SafeArrayDestroy(arr); else SafeArrayDestroyData(arr); return 1; }
static void lookup(void)
{
    void *h = AddVectoredExceptionHandler(1, veh);
    for (in_variants = 0; in_variants < 2; in_variants++) for (int all = 0; all < 2; all++) {
        op(in_variants ? 12 : 9, 1); if (!arr) return;
        asked = 0; on_call = look_up;
        CHECK((all ? SafeArrayDestroy(arr) : SafeArrayDestroyData(arr)) == S_OK && asked == 4);
        on_call = NULL;
        if (!all) CHECK(!arr->pvData && SafeArrayDestroy(arr) == S_OK);
        for (int i = 0; i < 4; i++) CHECK(ob[i].refs == 1);
        /* the first Release does not come back: a second Destroy releases the others */
        for (leave_how = 0; leave_how < 3; leave_how++) {
            int before = fails;
            op(in_variants ? 12 : 9, 1); if (!arr) return;
            leave_at = "Release"; asked = 0; on_call = leave;
            if (leave_how < 2) CHECK(LEFT(destroys((void *)(INT_PTR)all)));
            else {
                HANDLE t = CreateThread(NULL, 0, destroys, (void *)(INT_PTR)all, 0, NULL); DWORD code = 0;
                CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 7); CloseHandle(t);
            }
            on_call = NULL;
            CHECK(asked == 1 && ob[0].refs == 1 && ob[1].refs == 2 && arr->cLocks == 0 && arr->pvData);
            CHECK(SafeArrayDestroy(arr) == S_OK);
            for (int i = 0; i < 4; i++) CHECK(ob[i].refs == 1);
            if (fails != before) printf("  variants %d, Destroy %d, left by %d\n", in_variants, all, leave_how);
        }
    }
    /* CopyData of cells without an interface flag releases the old objects first; the third Release does not come back */
    for (leave_how = 0; leave_how < 2; leave_how++) {
        static void *plain[4]; SAFEARRAY *from = NULL;
        op(9, 1); CHECK(SafeArrayAllocDescriptor(1, &from) == S_OK); if (!arr || !from) return;
        from->fFeatures = FADF_STATIC; from->cbElements = sizeof *plain; from->pvData = plain; from->rgsabound[0] = arr->rgsabound[0];
        leave_at = "Release"; asked = 0; on_call = leave_third;
        CHECK(LEFT(SafeArrayCopyData(from, arr)) && asked == 3);
        on_call = NULL;
        CHECK(SafeArrayUnlock(from) == S_OK && SafeArrayDestroyDescriptor(from) == S_OK && SafeArrayUnlock(arr) == S_OK && SafeArrayDestroy(arr) == S_OK);
        for (int i = 0; i < 4; i++) { if (ob[i].refs != 1) printf("  object %d: %ld references\n", i, ob[i].refs); CHECK(ob[i].refs == 1); }
    }
    /* a descriptor of the program's own memory: the second Release does not come back, the next DestroyData releases the others */
    for (leave_how = 0; leave_how < 2; leave_how++) {
        static SAFEARRAY own; own.cDims = 1; own.fFeatures = FADF_UNKNOWN; own.cbElements = sizeof(IUnknown *); own.cLocks = 0; own.pvData = NULL; own.rgsabound[0].cElements = 4;
        CHECK(SafeArrayAllocData(&own) == S_OK); if (!own.pvData) return;
        for (int i = 0; i < 4; i++) { ((IUnknown **)own.pvData)[i] = (IUnknown *)&ob[i]; ob[i].refs = 2; }
        leave_at = "Release"; asked = 0; on_call = leave_second;
        CHECK(LEFT(SafeArrayDestroyData(&own)) && asked == 2);
        on_call = NULL;
        CHECK(own.pvData && SafeArrayDestroyData(&own) == S_OK && !own.pvData);
        for (int i = 0; i < 4; i++) { if (ob[i].refs != 1) printf("  own descriptor, object %d: %ld references\n", i, ob[i].refs); CHECK(ob[i].refs == 1); }
    }
    RemoveVectoredExceptionHandler(h);
    /* an array that cannot be resized keeps its cells */
    static const USHORT fixed[] = { FADF_STATIC, FADF_EMBEDDED, FADF_AUTO };
    for (int i = 0; i < 3; i++) {
        static IUnknown *cells[4]; SAFEARRAYBOUND one = { 1, 0 };
        CHECK(SafeArrayAllocDescriptor(1, &arr) == S_OK);
        for (int k = 0; k < 4; k++) { cells[k] = (IUnknown *)&ob[k]; ob[k].refs = 2; }
        arr->fFeatures = FADF_UNKNOWN | fixed[i]; arr->cbElements = sizeof *cells; arr->pvData = cells; arr->rgsabound[0].cElements = 4; arr->rgsabound[0].lLbound = 0;
        CHECK(SafeArrayRedim(arr, &one) == E_OUTOFMEMORY && arr->pvData == cells && arr->rgsabound[0].cElements == 4);
        for (int k = 0; k < 4; k++) CHECK(cells[k] == (IUnknown *)&ob[k] && ob[k].refs == 2);
        CHECK(SafeArrayDestroyData(arr) == S_OK && SafeArrayDestroyDescriptor(arr) == S_OK);
        for (int k = 0; k < 4; k++) CHECK(!cells[k] && ob[k].refs == 1);
    }
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}

/* whose block it is: two threads and two fibers on one array, a jump nobody reports, arrays in arrays */
static BOOL freed(void *p) { return HeapSize(GetProcessHeap(), 0, p) == (SIZE_T)-1; }
static void all_released(int line) { for (int i = 0; i < 4; i++) if (ob[i].refs != 1) { printf("FAIL %d: object %d has %ld references\n", line, i, ob[i].refs); fails++; } }
static void *mine[64]; static SIZE_T mine_size;
static void take_blocks(void) { for (int i = 0; i < 64; i++) memset(mine[i] = HeapAlloc(GetProcessHeap(), 0, mine_size), 0x5A, mine_size); }
static void check_blocks(int line)   /* what the program allocated meanwhile is still its own and unchanged */
{
    int bad = 0;
    for (int i = 0; i < 64; i++) {
        if (freed(mine[i])) { bad++; continue; }
        for (SIZE_T k = 0; k < mine_size; k++) if (((BYTE *)mine[i])[k] != 0x5A) { bad++; break; }
        HeapFree(GetProcessHeap(), 0, mine[i]);
    }
    if (bad) { printf("FAIL %d: %d of the program's blocks freed or changed\n", line, bad); fails++; }
}
static HANDLE t1_in, t2_in, t2_go; static DWORD first_id, second_id; static int first_n, second_n, second_op;
static void two(const char *w)
{
    if (strcmp(w, "Release")) return;
    const DWORD id = GetCurrentThreadId();
    if (id == first_id && !first_n++) { on_call = two; SetEvent(t1_in); CHECK(WaitForSingleObject(t2_in, 10000) == WAIT_OBJECT_0); }
    if (id == second_id && !second_n++) { on_call = two; SetEvent(t2_in); CHECK(WaitForSingleObject(t2_go, 10000) == WAIT_OBJECT_0); }
}
static DWORD WINAPI second_thread(void *u)
{
    (void)u; SAFEARRAYBOUND b = { 2, 0 };
    CHECK(WaitForSingleObject(t1_in, 10000) == WAIT_OBJECT_0);
    CHECK((second_op ? SafeArrayRedim(arr, &b) : SafeArrayDestroyData(arr)) == S_OK);
    return 0;
}
static void *silent_buf[5];
static void silent_leave(const char *w) { if (!strcmp(w, "Release") && !asked++) __builtin_longjmp(silent_buf, 1); }
static __attribute__((noinline)) void silent(int all) { if (!__builtin_setjmp(silent_buf)) { destroys((void *)(INT_PTR)all); CHECK(!"came back"); } }
/* from a function whose large frame covers the one that was left */
static __attribute__((noinline)) HRESULT deep_descriptor(void) { char room[65536]; __asm__ volatile("" :: "r"(room) : "memory"); HRESULT hr = SafeArrayDestroyDescriptor(arr); __asm__ volatile("" :: "r"(room) : "memory"); return hr; }
static void *main_fiber; static SAFEARRAY *fiber_arr[2]; static int parked;
static void park(const char *w) { if (!strcmp(w, "Release") && parked) SwitchToFiber(main_fiber); }
static void WINAPI fiber_destroys(void *k) { SafeArrayDestroy(fiber_arr[(INT_PTR)k]); fiber_arr[(INT_PTR)k] = NULL; SwitchToFiber(main_fiber); }
static SAFEARRAY *in_arrays(SAFEARRAY *a, int depth)   /* a in a VARIANT in an array, and so on */
{
    for (int i = 1; i < depth; i++) {
        SAFEARRAY *o = SafeArrayCreateVector(VT_VARIANT, 0, 1); VARIANT *e = o->pvData;
        V_VT(e) = VT_ARRAY | (i == 1 ? VT_UNKNOWN : VT_VARIANT); V_ARRAY(e) = a; a = o;
    }
    return a;
}
static int leaf_op;
static void leaf_call(const char *w)
{
    SAFEARRAYBOUND one = { 1, 0 };
    if (strcmp(w, "Release") || asked++) return;
    if (leaf_op) CHECK(SafeArrayDestroyData(arr) == S_OK); else CHECK(SafeArrayRedim(arr, &one) == S_OK);
    take_blocks();
}
static void redim_put(const char *w)
{
    SAFEARRAYBOUND b = { 4, 0 }; LONG ix = 3;
    if (!strcmp(w, "Release") && !asked++) CHECK(SafeArrayRedim(arr, &b) == S_OK && SafeArrayPutElement(arr, &ix, &extra) == S_OK && extra.refs == 2);
}
static void *old_block;
static void new_array(const char *w)
{
    if (strcmp(w, "Release")) return;
    LONG three = 3; void *p; IUnknown **c = arr->pvData; asked++;
    CHECK(arr->pvData != old_block && arr->rgsabound[0].cElements == 2 && c[0] == (IUnknown *)&ob[0] && c[1] == (IUnknown *)&ob[1]);
    CHECK(SafeArrayGetElement(arr, &three, &p) == DISP_E_BADINDEX && ((IUnknown **)old_block)[3] == (IUnknown *)&ob[3]);
}
static void owner(void)
{
    void *h = AddVectoredExceptionHandler(1, veh), *pv, *desc;
    SAFEARRAYBOUND five = { 5, 0 }, one = { 1, 0 };
    op(9, 1); if (!arr) return;
    mine_size = HeapSize(GetProcessHeap(), 0, arr->pvData); SafeArrayDestroy(arr);
    /* the second thread's DestroyData or Redim, while the first is in a Release of DestroyData: the block is freed once */
    first_id = GetCurrentThreadId();
    for (second_op = 0; second_op < 2; second_op++) {
        op(9, 1); first_n = second_n = 0;
        t1_in = CreateEventW(NULL, FALSE, FALSE, NULL); t2_in = CreateEventW(NULL, FALSE, FALSE, NULL); t2_go = CreateEventW(NULL, FALSE, FALSE, NULL);
        HANDLE t = CreateThread(NULL, 0, second_thread, NULL, CREATE_SUSPENDED, &second_id);
        on_call = two; ResumeThread(t);
        CHECK(SafeArrayDestroyData(arr) == S_OK);
        take_blocks(); SetEvent(t2_go);
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0); on_call = NULL;
        CloseHandle(t); CloseHandle(t1_in); CloseHandle(t2_in); CloseHandle(t2_go);
        CHECK(SafeArrayDestroy(arr) == S_OK);
        all_released(__LINE__); check_blocks(__LINE__);
    }
    /* a jump nobody reports: the array is an ordinary one afterwards */
    for (int all = 0; all < 2; all++) {
        op(9, 1); pv = arr->pvData; desc = (BYTE *)arr - 16; asked = 0; on_call = silent_leave; silent(all); on_call = NULL;
        CHECK(SafeArrayRedim(arr, &five) == S_OK && ((IUnknown **)arr->pvData)[3] == (IUnknown *)&ob[3]);
        if (all) CHECK(SafeArrayRedim(arr, &one) == S_OK);
        CHECK(SafeArrayDestroy(arr) == S_OK && freed(desc)); all_released(__LINE__);
    }
    /* the same with a block of the program, which frees it: the next exception that is reported writes nothing there */
    CHECK(SafeArrayAllocDescriptor(1, &arr) == S_OK && (pv = HeapAlloc(GetProcessHeap(), 0, mine_size))); if (!arr || !pv) return;
    arr->fFeatures = FADF_UNKNOWN | FADF_STATIC; arr->cbElements = sizeof(IUnknown *); arr->rgsabound[0].cElements = 4; arr->pvData = pv;
    for (int i = 0; i < 4; i++) { ((IUnknown **)pv)[i] = (IUnknown *)&ob[i]; ob[i].refs = 2; }
    asked = 0; on_call = silent_leave; silent(0); on_call = NULL;
    CHECK(asked == 1 && HeapFree(GetProcessHeap(), 0, pv) && deep_descriptor() == S_OK);
    take_blocks();
    CHECK(LEFT(RaiseException(0xE0001440, 0, 0, NULL)));
    check_blocks(__LINE__);
    for (int i = 0; i < 4; i++) ob[i].refs = 1;
    /* two fibers whose Releases interleave */
    main_fiber = ConvertThreadToFiber(NULL);
    void *f[2];
    for (INT_PTR k = 0; k < 2; k++) { op(9, 1); fiber_arr[k] = arr; f[k] = CreateFiber(0, fiber_destroys, (void *)k); for (int i = 0; i < 4 && k; i++) ob[i].refs = 3; }
    on_call = park; parked = 1; SwitchToFiber(f[0]); on_call = park; SwitchToFiber(f[1]); parked = 0; on_call = NULL;
    SwitchToFiber(f[0]); SwitchToFiber(f[1]);
    CHECK(!fiber_arr[0] && !fiber_arr[1]); all_released(__LINE__);
    int lost = 0;
    for (int n = 0; n < 5; n++) {   /* later arrays, some where those two were */
        SAFEARRAY *a[64];
        for (int i = 0; i < 64; i++) { a[i] = SafeArrayCreateVector(VT_UNKNOWN, 0, 4); *(IUnknown **)a[i]->pvData = (IUnknown *)&extra; }
        for (int i = 0; i < 64; i++) {
            void *d = (BYTE *)a[i] - 16; extra.refs = 2;
            if (SafeArrayRedim(a[i], &five) != S_OK || *(IUnknown **)a[i]->pvData != (IUnknown *)&extra) lost++;
            SafeArrayDestroy(a[i]); if (!freed(d) || extra.refs != 1) lost++;
        }
    }
    CHECK(!lost);
    DeleteFiber(f[0]); DeleteFiber(f[1]); ConvertFiberToThread();
    /* arrays in arrays: what the innermost Release calls, and a Release that does not come back */
    static const int depth[] = { 1, 2, 8, 9, 31, 32, 33, 40 };
    for (int n = 0; n < 8; n++) for (leaf_op = 0; leaf_op < 4; leaf_op++) {
        op(9, 1); pv = arr->pvData; desc = (BYTE *)arr - 16; asked = 0;
        SAFEARRAY *o = in_arrays(arr, depth[n]); void *odesc = (BYTE *)o - 16;
        if (leaf_op < 2) { on_call = leaf_call; CHECK(SafeArrayDestroy(o) == S_OK); on_call = NULL; check_blocks(__LINE__); }
        else {
            leave_how = leaf_op - 2; leave_at = "Release"; on_call = leave;
            CHECK(LEFT(SafeArrayDestroy(o)) && asked == 1); on_call = NULL;
            CHECK(!freed(desc) && SafeArrayDestroy(o) == S_OK && freed(desc) && freed(pv) && freed(odesc));
        }
        const int before = fails; all_released(__LINE__);
        if (fails != before) printf("  depth %d, %d\n", depth[n], leaf_op);
    }
    /* an object that Release puts into a new block goes with the array */
    for (int all = 0; all < 2; all++) {
        op(9, 1); extra.refs = 1; asked = 0; on_call = redim_put;
        CHECK((all ? SafeArrayDestroy(arr) : SafeArrayDestroyData(arr)) == S_OK && asked >= 4); on_call = NULL;
        CHECK(extra.refs == 1); if (!all) CHECK(!arr->pvData && SafeArrayDestroy(arr) == S_OK);
        all_released(__LINE__);
    }
    /* Win11 26100 (sweep183, sweep191): the array has its new block and bounds when Redim releases the cells that go; when the
     * Release does not come back, those behind it are nobody's */
    SAFEARRAYBOUND half = { 2, 0 };
    for (leave_how = 0; leave_how < 3; leave_how++) {
        op(9, 1); old_block = arr->pvData; asked = 0; leave_at = "Release"; on_call = leave_how < 2 ? leave : new_array;
        if (leave_how < 2) CHECK(LEFT(SafeArrayRedim(arr, &half)) && asked == 1); else CHECK(SafeArrayRedim(arr, &half) == S_OK && asked == 2);
        on_call = NULL;
        CHECK(arr->rgsabound[0].cElements == 2 && ob[2].refs == 1 && ob[3].refs == (leave_how < 2 ? 2 : 1));
        CHECK(SafeArrayDestroy(arr) == S_OK && ob[0].refs == 1 && ob[1].refs == 1);
    }
    RemoveVectoredExceptionHandler(h);
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}

/* what a Release sees while its cell gets another value, for every kind of descriptor (Win11 26100: sweep191 cell.*, sweep223 own.*) */
static Obj fresh[4]; static int cell_kind, copying; static SAFEARRAY *from_arr;
static void put_cell(void *data, int i, Obj *o)
{
    if (cell_kind < 2) { ((Obj **)data)[i] = o; return; }
    V_VT((VARIANT *)data + i) = cell_kind == 2 ? VT_UNKNOWN : VT_DISPATCH; V_UNKNOWN((VARIANT *)data + i) = (IUnknown *)o;
}
static int has_cell(void *data, int i, Obj *o, int released)   /* released: a VARIANT is empty by then, its pointer still behind */
{
    if (cell_kind < 2) return ((Obj **)data)[i] == o;
    return V_VT((VARIANT *)data + i) == (released ? VT_EMPTY : cell_kind == 2 ? VT_UNKNOWN : VT_DISPATCH) && V_UNKNOWN((VARIANT *)data + i) == (IUnknown *)o;
}
static void sees_old(const char *w)
{
    if (strcmp(w, "Release")) return;
    const int k = copying ? asked : 1; asked++;
    for (int i = 0; i < 4; i++) CHECK(has_cell(arr->pvData, i, copying && i < k ? &fresh[i] : &ob[i], i == k));
    CHECK(arr->cLocks == 1 && arr->rgsabound[0].cElements == 4);
}
static void sees_old_block(const char *w)   /* Redim: the array has the new block, the old one is as it was */
{
    if (strcmp(w, "Release")) return;
    asked++;
    for (int i = 0; i < 4; i++) CHECK(has_cell(old_block, i, &ob[i], 0));
    CHECK(arr->pvData != old_block && arr->rgsabound[0].cElements == 2 && has_cell(arr->pvData, 0, &ob[0], 0) && has_cell(arr->pvData, 1, &ob[1], 0));
}
static void put_extra(const char *w)   /* the old object's Release puts another one into the same cell */
{
    LONG ix = 1; VARIANT v; V_VT(&v) = VT_UNKNOWN; V_UNKNOWN(&v) = (IUnknown *)&extra;
    if (strcmp(w, "Release") || asked++) return;
    CHECK(SafeArrayPutElement(arr, &ix, cell_kind < 2 ? (void *)&extra : (void *)&v) == S_OK && extra.refs == 2);
}
static void filled(void)   /* from_arr: the four fresh ones; ob and fresh have one reference each, the cell's */
{
    SAFEARRAYBOUND b = { 4, 0 };
    from_arr = SafeArrayCreate(cell_kind == 0 ? VT_UNKNOWN : cell_kind == 1 ? VT_DISPATCH : VT_VARIANT, 1, &b);
    for (int i = 0; i < 4; i++) { fresh[i].v = &ob_vtbl; fresh[i].refs = ob[i].refs = 1; put_cell(from_arr->pvData, i, &fresh[i]); }
}
static void order_seen(void)
{
    static const USHORT type[] = { FADF_UNKNOWN, FADF_DISPATCH, FADF_VARIANT, FADF_VARIANT }, more[] = { 0, FADF_AUTO, FADF_STATIC, FADF_EMBEDDED };
    for (int m = 0; m < 7; m++) for (cell_kind = 0; cell_kind < 4; cell_kind++) for (copying = 0; copying < 2; copying++) {
        static BYTE mem[256] __attribute__((aligned(16))); const int before = fails; LONG ix = 1;
        const VARTYPE vt = cell_kind == 0 ? VT_UNKNOWN : cell_kind == 1 ? VT_DISPATCH : VT_VARIANT;
        filled(); memset(mem, 0, sizeof mem); arr = (SAFEARRAY *)(mem + 16);
        if (m == 5) CHECK(SafeArrayAllocDescriptor(1, &arr) == S_OK);
        if (m == 6) CHECK(SafeArrayAllocDescriptorEx(vt, 1, &arr) == S_OK && arr->fFeatures == (cell_kind < 2 ? FADF_HAVEIID : FADF_HAVEVARTYPE));
        arr->cDims = 1; if (m < 4) arr->fFeatures = type[cell_kind] | more[m]; if (m == 5) arr->fFeatures |= type[cell_kind];   /* 4: no flag at all */
        arr->cbElements = cell_kind < 2 ? sizeof(void *) : sizeof(VARIANT); arr->rgsabound[0].cElements = 4; arr->rgsabound[0].lLbound = 0;
        CHECK(SafeArrayAllocData(arr) == S_OK); if (!arr->pvData) return;
        for (int i = 0; i < 4; i++) put_cell(arr->pvData, i, &ob[i]);
        asked = 0; on_call = sees_old;
        if (copying) CHECK(SafeArrayCopyData(from_arr, arr) == S_OK);
        else CHECK(SafeArrayPutElement(arr, &ix, cell_kind < 2 ? (void *)&fresh[0] : from_arr->pvData) == S_OK);
        on_call = NULL;
        const int counted = copying || (m != 4 && m != 6);   /* PutElement without a type flag copies bytes */
        CHECK(asked == (copying ? 4 : counted) && arr->cLocks == 0 && from_arr->cLocks == 0);
        for (int i = 0; i < 4; i++) {
            CHECK(ob[i].refs == (copying || (counted && i == 1) ? 0 : 1) && fresh[i].refs == (copying || (counted && i == 0) ? 2 : 1));
            if (copying || i != 1 || (counted || cell_kind > 1)) CHECK(has_cell(arr->pvData, i, copying ? &fresh[i] : i == 1 ? &fresh[0] : &ob[i], 0));
        }
        memset(arr->pvData, 0, 4 * arr->cbElements); arr->fFeatures = 0;   /* the block is freed without its cells */
        CHECK(SafeArrayDestroyData(arr) == S_OK && (m < 5 || SafeArrayDestroyDescriptor(arr) == S_OK) && SafeArrayDestroy(from_arr) == S_OK);
        if (fails != before) printf("  descriptor %d, cells %d, %s\n", m, cell_kind, copying ? "CopyData" : "PutElement");
    }
    for (cell_kind = 0; cell_kind < 4; cell_kind++) {   /* Redim 4 to 2 */
        SAFEARRAYBOUND half = { 2, 0 }; const int before = fails;
        filled(); arr = from_arr; for (int i = 0; i < 4; i++) put_cell(arr->pvData, i, &ob[i]);
        old_block = arr->pvData; asked = 0; on_call = sees_old_block;
        CHECK(SafeArrayRedim(arr, &half) == S_OK && asked == 2);
        on_call = NULL;
        CHECK(SafeArrayDestroy(arr) == S_OK); for (int i = 0; i < 4; i++) CHECK(ob[i].refs == 0);
        if (fails != before) printf("  Redim, cells %d\n", cell_kind);
    }
    for (int i = 0; i < 4; i++) ob[i].refs = 1;
}
/* what a Release puts into the cell meanwhile is released, not forgotten; a VARIANT that cannot be cleared is overwritten */
static void replaced(void)
{
    for (cell_kind = 0; cell_kind < 3; cell_kind += 2) for (copying = 0; copying < 2; copying++) {
        LONG ix = 1; const int before = fails;
        filled(); SAFEARRAY *to = arr = SafeArrayCreateVector(cell_kind ? VT_VARIANT : VT_UNKNOWN, 0, 4); if (!arr) return;
        put_cell(arr->pvData, 1, &ob[1]); extra.refs = 1; asked = 0; on_call = put_extra;
        if (copying) CHECK(SafeArrayCopyData(from_arr, arr) == S_OK);
        else CHECK(SafeArrayPutElement(arr, &ix, cell_kind ? from_arr->pvData : (void *)&fresh[0]) == S_OK);
        on_call = NULL;
        CHECK(asked >= 1 && extra.refs == 1 && has_cell(arr->pvData, 1, copying ? &fresh[1] : &fresh[0], 0));
        CHECK(SafeArrayDestroy(to) == S_OK && SafeArrayDestroy(from_arr) == S_OK && fresh[0].refs == 0 && fresh[1].refs == 0);
        if (fails != before) printf("  cells %d, %s: %ld references left\n", cell_kind, copying ? "CopyData" : "PutElement", extra.refs - 1);
    }
    extra.refs = 1; ob[1].refs = 1;
    cell_kind = 2; filled(); arr = SafeArrayCreateVector(VT_VARIANT, 0, 4); SAFEARRAY *inner = SafeArrayCreateVector(VT_I4, 0, 1); if (!arr || !inner) return;
    VARIANT *cell = arr->pvData; V_VT(cell) = VT_ARRAY | VT_I4; V_ARRAY(cell) = inner; SafeArrayLock(inner);
    /* the locked array is overwritten and stays the program's (the answer of Windows is not recorded: RTA-8) */
    CHECK(SafeArrayCopyData(from_arr, arr) == S_OK && inner->cLocks == 1 && fresh[0].refs == 2);
    for (int i = 0; i < 4; i++) CHECK(has_cell(arr->pvData, i, &fresh[i], 0));
    CHECK(SafeArrayUnlock(inner) == S_OK && SafeArrayDestroy(inner) == S_OK && SafeArrayDestroy(arr) == S_OK);
    /* a target in memory that was never set */
    arr = SafeArrayCreateVector(VT_VARIANT, 0, 4); if (!arr) return;
    memset(arr->pvData, 0x5A, 4 * sizeof(VARIANT));
    CHECK(SafeArrayCopyData(from_arr, arr) == S_OK);
    for (int i = 0; i < 4; i++) CHECK(has_cell(arr->pvData, i, &fresh[i], 0) && fresh[i].refs == 2);
    CHECK(SafeArrayDestroy(arr) == S_OK && SafeArrayDestroy(from_arr) == S_OK);
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}
/* HRESULT Next([in] VARIANT *a, [out, retval] VARIANT *r) through DispInvoke, with one VARIANT for both */
static HRESULT WINAPI next_number(void *t, VARIANT *a, VARIANT *r)
{
    (void)t; if (V_VT(a) != VT_I4) return E_INVALIDARG;
    const LONG n = V_I4(a); V_VT(r) = VT_I4; V_I4(r) = n + 1; return S_OK;
}
static void invoke(void)
{
    static void *vtbl[] = { next_number }; static struct { void **v; } obj = { vtbl };
    WCHAR path[MAX_PATH]; ICreateTypeLib2 *lib = NULL; ICreateTypeInfo *make = NULL; ITypeLib *tl = NULL; ITypeInfo *ti = NULL;
    CHECK(GetTempPathW(MAX_PATH, path)); wcscat(path, L"rt1440.tlb");
    CHECK(CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, path, &lib) == S_OK && lib); if (!lib) return;
    CHECK(ICreateTypeLib2_CreateTypeInfo(lib, L"INext", TKIND_INTERFACE, &make) == S_OK && make); if (!make) return;
    TYPEDESC variant_type = { 0 }; variant_type.vt = VT_VARIANT;
    ELEMDESC p[2]; memset(p, 0, sizeof p); FUNCDESC f; memset(&f, 0, sizeof f);
    for (int i = 0; i < 2; i++) { p[i].tdesc.vt = VT_PTR; p[i].tdesc.lptdesc = &variant_type; p[i].paramdesc.wParamFlags = i ? PARAMFLAG_FOUT | PARAMFLAG_FRETVAL : PARAMFLAG_FIN; }
    f.memid = 1; f.funckind = FUNC_PUREVIRTUAL; f.invkind = INVOKE_FUNC; f.callconv = CC_STDCALL; f.cParams = 2; f.lprgelemdescParam = p; f.elemdescFunc.tdesc.vt = VT_HRESULT;
    LPOLESTR names[] = { L"Next", L"a", L"r" };
    CHECK(ICreateTypeInfo_AddFuncDesc(make, 0, &f) == S_OK && ICreateTypeInfo_SetFuncAndParamNames(make, 0, names, 3) == S_OK && ICreateTypeInfo_LayOut(make) == S_OK);
    ICreateTypeInfo_Release(make); CHECK(ICreateTypeLib2_SaveAllChanges(lib) == S_OK); ICreateTypeLib2_Release(lib);
    CHECK(LoadTypeLibEx(path, REGKIND_NONE, &tl) == S_OK && tl && ITypeLib_GetTypeInfo(tl, 0, &ti) == S_OK && ti); if (!ti) return;
    VARIANT v, w; DISPPARAMS d = { &v, NULL, 1, 0 };
    V_VT(&v) = VT_I4; V_I4(&v) = 1440; V_VT(&w) = VT_NULL;
    CHECK(DispInvoke(&obj, ti, 1, DISPATCH_METHOD, &d, &w, NULL, NULL) == S_OK && V_VT(&w) == VT_I4 && V_I4(&w) == 1441 && V_I4(&v) == 1440);
    CHECK(DispInvoke(&obj, ti, 1, DISPATCH_METHOD, &d, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == 1441);
    V_VT(&v) = VT_BOOL;   /* the method fails: the result is empty */
    CHECK(DispInvoke(&obj, ti, 1, DISPATCH_METHOD, &d, &w, NULL, NULL) == DISP_E_EXCEPTION && V_VT(&w) == VT_EMPTY);
    CHECK(DispInvoke(&obj, ti, 1, DISPATCH_METHOD, &d, NULL, NULL, NULL) == DISP_E_EXCEPTION);
    ITypeInfo_Release(ti); ITypeLib_Release(tl); DeleteFileW(path);
}

/* ------------------------------------------------------------------ VARIANT */
static VARIANT var; static BYTE rec_b[16];
static void other_record(const char *w) { if (!strcmp(w, "GetSize") || !strcmp(w, "RecordClear")) { V_RECORD(&var) = rec_b; asked++; } }
static VARIANT ind; static LONG ind_val = 0x12345678; static BYTE *ind_bad;
static void other_ref(int k) { *(void *volatile *)&V_BYREF(&ind) = k ? (void *)ind_bad : (void *)&ind_val; }
static void variant(void)
{
    VARIANT out; VariantInit(&out);
    BYTE *rec_a = CoTaskMemAlloc(16);
    memset(rec_a, 0xA1, 16); memset(rec_b, 0xB2, 16);
    V_VT(&var) = VT_RECORD; V_RECORD(&var) = rec_a; V_RECORDINFO(&var) = &rinfo; ri_refs = 2;
    asked = 0; on_call = other_record;
    CHECK(VariantCopy(&out, &var) == S_OK && asked == 1);   /* the record that was there when the call began */
    CHECK(V_VT(&out) == VT_RECORD && V_RECORD(&out) && ((BYTE *)V_RECORD(&out))[0] == 0xA1);
    V_RECORD(&var) = rec_a; asked = 0; ri_cleared = NULL;
    CHECK(VariantClear(&var) == S_OK && asked == 1 && ri_cleared == rec_a);   /* frees rec_a, not rec_b */
    on_call = NULL;
    CHECK(VariantClear(&out) == S_OK && ri_refs == 1);
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}
static void byref(void)
{
    VARIANT out; VariantInit(&out);
    /* a by-reference VARIANT whose pointer changes between a value and an inaccessible page: the value or an error */
    ind_bad = guarded(0x1000) + 0x1000; V_VT(&ind) = VT_BYREF | VT_I4;
    RACE(other_ref, 400) {
        HRESULT hr = VariantCopyInd(&out, &ind);
        if (hr == S_OK) { if (V_VT(&out) != VT_I4 || V_I4(&out) != ind_val) { CHECK(!"the value"); break; } }
        else if (hr != E_INVALIDARG) { CHECK(!"E_INVALIDARG"); break; }
        VariantClear(&out);
    }
    CHECK(VariantCopyInd(&out, &ind) == S_OK && V_VT(&out) == VT_I4 && V_I4(&out) == ind_val);
}

/* ------------------------------------------------------------------ environment */
static WCHAR *block, *middle;
static void longer(int k) { *(volatile WCHAR *)middle = k ? 'Z' : 0; }
static WCHAR val[1001];
static void letters(int k) { for (int i = 0; i < 1000; i++) ((volatile WCHAR *)val)[i] = k ? 0x4E00 : 'a'; }
static WCHAR longv[3001];
static void variable(int k) { SetEnvironmentVariableW(L"TT_RT", k ? longv : L"short"); }
static WCHAR *make_block(WCHAR *p)   /* 2 entries, and 3000 more unless middle is 0 */
{
    p += wsprintfW(p, L"A=1") + 1; p += wsprintfW(p, L"TT_RT=2") + 1;
    middle = p;
    for (int i = 0; i < 3000; i++) p += wsprintfW(p, L"Z%d=x", i) + 1;
    *p = 0;
    return p;
}
static int env_sane(void)
{
    WCHAR b[16]; DWORD a = GetEnvironmentVariableW(L"A", b, 16), z = GetEnvironmentVariableW(L"Z2999", b, 16);
    return a == 1 && (z == 1 || (z == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND));
}
static void env(void)
{
    WCHAR *keep = GetEnvironmentStringsW();
    block = calloc(1 << 16, sizeof(WCHAR));
    make_block(block);
    RACE(longer, 300) {
        CHECK(SetEnvironmentStringsW(block));
        if (!env_sane()) { CHECK(!"the environment is one of both"); break; }
    }
    CHECK(SetEnvironmentStringsW(keep));
    FreeEnvironmentStringsW(keep);
}
/* the same through ntdll: the block becomes the environment, the old one comes back */
static void rtlenv(void)
{
    NTSTATUS (WINAPI *create)(BOOLEAN, WCHAR **) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "RtlCreateEnvironment");
    NTSTATUS (WINAPI *set)(WCHAR *, WCHAR **) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "RtlSetCurrentEnvironment");
    WCHAR *mine = NULL, *old = NULL;
    CHECK(create && set && create(TRUE, &mine) == 0 && mine);
    if (mine) {
        SIZE_T room = HeapSize(GetProcessHeap(), 0, mine);
        WCHAR *big = room != (SIZE_T)-1 && room < 60000 * sizeof(WCHAR) ? HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, mine, 60000 * sizeof(WCHAR)) : NULL;
        CHECK(big);
        if (big) {
            make_block(big);
            RACE(longer, 300) {
                CHECK(set(big, &old) == 0);
                WCHAR *b = NULL; CHECK(set(old, &b) == 0); CHECK(b == big);
                if (b != big) break;
            }
        }
    }
}
/* converted by the runtime: always 1000 characters, only these two; no byte of the runtime's memory */
static void convert(void)
{
    static WCHAR got[4096];
    RACE(letters, 300) {
        CHECK(SetEnvironmentVariableW(L"TT_RT", val));
        DWORD n = GetEnvironmentVariableW(L"TT_RT", got, 4096);
        int bad = n != 1000;
        for (DWORD i = 0; i < n && !bad; i++) bad = got[i] != 'a' && got[i] != 0x4E00;
        if (bad) { printf("length %lu\n", n); CHECK(!"one of both characters everywhere"); break; }
    }
}
/* a variable that gets longer while it is expanded: one of both values, never the beginning of one */
static void expand(void)
{
    for (int i = 0; i < 3000; i++) longv[i] = 'L';
    static char ea[8192];
    RACE(variable, 300) {
        DWORD n = ExpandEnvironmentStringsA("%TT_RT%", ea, sizeof ea); size_t l = strlen(ea);
        if (!n || !(l == 5 ? !strcmp(ea, "short") : l == 3000 && ea[0] == 'L')) { printf("n %lu length %lu\n", n, (unsigned long)l); CHECK(!"one of both values"); break; }
    }
    /* a buffer that only the short value fits: that value or the full required length */
    static WCHAR ew[1000];
    RACE(variable, 300) {
        DWORD n = ExpandEnvironmentStringsW(L"%TT_RT%", ew, 1000);
        if (!n) { CHECK(!"ExpandEnvironmentStringsW failed"); break; }
        if (n <= 1000 ? (n != 6 || wcscmp(ew, L"short")) : n != 3001) { printf("n %lu\n", n); CHECK(!"the short value or long length"); break; }
    }
    CHECK(ExpandEnvironmentStringsW(L"%TT_RT%", ew, 1000) == 6 && !wcscmp(ew, L"short"));
    /* ExpandEnvironmentStringsForUserW expands against CreateEnvironmentBlock(token, FALSE) (Win11 26100 S125-RP-05):
     * process-only vars stay literal with ERROR_ENVVAR_NOT_FOUND; undersized buffer fails with ERROR_INSUFFICIENT_BUFFER */
    BOOL (WINAPI *user)(HANDLE, const WCHAR *, WCHAR *, DWORD) = (void *)GetProcAddress(LoadLibraryA("userenv.dll"), "ExpandEnvironmentStringsForUserW");
    CHECK(user); if (!user) return;
    SetLastError(0);
    CHECK(user(NULL, L"%TT_RT%", ew, 1000) && !wcscmp(ew, L"%TT_RT%") && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    SetLastError(0);
    CHECK(!user(NULL, L"%SystemRoot%", ew, 4) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
}

/* a string that never has the same length twice: the call ends all the same */
static WCHAR *noise; static DWORD noise_end;
static void other_letters(int k)
{
    static UINT r = 2463534242u; (void)k;
    if (GetTickCount() - noise_end < 0x80000000u) return;   /* (so that a call that waits for a quiet moment gets one, late) */
    for (int i = 0; i < 100000; i++) { r ^= r << 13; r ^= r >> 17; r ^= r << 5; noise[r % 2000000] ^= 'a' ^ 0x4E00; }
}
static void conversion(void)
{
    noise = malloc(2000001 * sizeof(WCHAR));
    for (int i = 0; i < 2000000; i++) noise[i] = 'a';
    noise[2000000] = 0; noise_end = GetTickCount() + 8000;
    HANDLE h = race_start(other_letters);
    Sleep(20);
    DWORD t = GetTickCount();
    CHECK(LoadLibraryW(noise) == NULL);
    t = GetTickCount() - t;
    race_end(h);
    if (t >= 5000) { printf("%lu ms\n", t); CHECK(!"no end while the string changes"); }
    free(noise);
}

/* ------------------------------------------------------------------ script */
static HRESULT WINAPI ms_qi(IActiveScriptSite *s, REFIID r, void **o) { if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IActiveScriptSite)) { *o = s; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ms_ref(IActiveScriptSite *s) { (void)s; return 2; }
static HRESULT WINAPI ms_lcid(IActiveScriptSite *s, LCID *l) { (void)s; *l = LOCALE_USER_DEFAULT; return S_OK; }
static HRESULT WINAPI ms_item(IActiveScriptSite *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t) { (void)s; (void)n; (void)m; (void)u; (void)t; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI ms_doc(IActiveScriptSite *s, BSTR *p) { (void)s; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ms_term(IActiveScriptSite *s, const VARIANT *v, const EXCEPINFO *e) { (void)s; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI ms_state(IActiveScriptSite *s, SCRIPTSTATE st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI ms_err(IActiveScriptSite *s, IActiveScriptError *e) { (void)s; (void)e; return S_OK; }
static HRESULT WINAPI ms_ok(IActiveScriptSite *s) { (void)s; return S_OK; }
static IActiveScriptSiteVtbl ms_vtbl = { ms_qi, ms_ref, ms_ref, ms_lcid, ms_item, ms_doc, ms_term, ms_state, ms_err, ms_ok, ms_ok };
static IActiveScriptSite site = { &ms_vtbl };
static DISPPARAMS dp; static VARIANT args[4001];
static void more_args(int k) { *(volatile UINT *)&dp.cArgs = k ? 4001 : 2; }
static void script(void)
{
    static const GUID vbs = { 0xb54f3741, 0x5b07, 0x11cf, { 0xa4, 0xb0, 0x00, 0xaa, 0x00, 0x4a, 0x55, 0xe8 } };
    IActiveScript *as = NULL; IActiveScriptParse *parse = NULL; IDispatch *d = NULL;
    CoInitialize(NULL);
    CHECK(CoCreateInstance(&vbs, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as) == S_OK && as);
    if (!as) return;
    CHECK(IActiveScript_QueryInterface(as, &IID_IActiveScriptParse, (void **)&parse) == S_OK && parse);
    if (!parse) return;
    CHECK(IActiveScript_SetScriptSite(as, &site) == S_OK && parse->lpVtbl->InitNew(parse) == S_OK);
    CHECK(parse->lpVtbl->ParseScriptText(parse, L"Class C\nPublic a(5)\nPublic Function f(x)\nf = 7\nEnd Function\nEnd Class\n", NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == S_OK);
    CHECK(IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED) == S_OK);
    VARIANT inst; VariantInit(&inst);
    CHECK(parse->lpVtbl->ParseScriptText(parse, L"New C", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &inst, NULL) == S_OK && V_VT(&inst) == VT_DISPATCH);
    if (V_VT(&inst) == VT_DISPATCH) d = V_DISPATCH(&inst);
    if (d) {
        DISPID a = 0, f = 0, put = DISPID_PROPERTYPUT; WCHAR *na = L"a", *nf = L"f";
        CHECK(IDispatch_GetIDsOfNames(d, &IID_NULL, &na, 1, 0, &a) == S_OK && IDispatch_GetIDsOfNames(d, &IID_NULL, &nf, 1, 0, &f) == S_OK);
        for (int i = 0; i < 4001; i++) { V_VT(&args[i]) = VT_I4; V_I4(&args[i]) = 1; }
        dp.rgvarg = args; dp.rgdispidNamedArgs = &put; dp.cNamedArgs = 1; dp.cArgs = 2;
        CHECK(IDispatch_Invoke(d, a, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL) == S_OK);   /* a(1) = 1 */
        hold_state = 400;
        RACE(more_args, 500) IDispatch_Invoke(d, a, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
        CHECK(IDispatch_Invoke(d, a, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL) == S_OK);
        dp.cNamedArgs = 0; dp.rgdispidNamedArgs = NULL;
        RACE(more_args, 300) {
            VARIANT r; VariantInit(&r);
            if (IDispatch_Invoke(d, a, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &r, NULL, NULL) == S_OK) VariantClear(&r);
            IDispatch_Invoke(d, f, &IID_NULL, 0, DISPATCH_METHOD, &dp, &r, NULL, NULL);
            VariantClear(&r);
        }
        hold_state = 40;
        IDispatch_Release(d);
    }
    parse->lpVtbl->Release(parse);
    CHECK(IActiveScript_Close(as) == S_OK);
    IActiveScript_Release(as);
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}

/* the result is the argument: the argument counts first */
static HRESULT invoke1(IDispatch *d, const WCHAR *name, VARIANT *arg, VARIANT *res)
{
    DISPID id = 0; WCHAR *n = (WCHAR *)name; DISPPARAMS p = { arg, NULL, 1, 0 };
    HRESULT hr = IDispatch_GetIDsOfNames(d, &IID_NULL, &n, 1, 0, &id);
    return hr == S_OK ? IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_METHOD | DISPATCH_PROPERTYGET, &p, res, NULL, NULL) : hr;
}
static IDispatch *create(const WCHAR *progid)
{
    CLSID c; IDispatch *d = NULL;
    CHECK(CLSIDFromProgID(progid, &c) == S_OK && CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&d) == S_OK && d);
    return d;
}
static IStream *to_other; static int proxied;
static DWORD WINAPI other_apartment(void *f)   /* the same through the proxy of another apartment */
{
    IDispatchEx *d = NULL; VARIANT v; DISPPARAMS p = { &v, NULL, 1, 0 };
    (void)f; CoInitialize(NULL);
    CHECK(CoGetInterfaceAndReleaseStream(to_other, &IID_IDispatchEx, (void **)&d) == S_OK && d && (void *)d != f);
    V_VT(&v) = VT_I4; V_I4(&v) = 5;
    if (d) { CHECK(IDispatchEx_InvokeEx(d, DISPID_VALUE, 0, DISPATCH_METHOD, &p, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == 6); IDispatchEx_Release(d); proxied = 1; }
    CoUninitialize();
    return 0;
}
static void jscript(void)
{
    static const GUID js = { 0xf414c260, 0x6ac0, 0x11cf, { 0xb6, 0xd1, 0x00, 0xaa, 0x00, 0xbb, 0xbb, 0x58 } };
    IActiveScript *as = NULL; IActiveScriptParse *parse = NULL; VARIANT f, v; VariantInit(&f);
    CHECK(CoCreateInstance(&js, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as) == S_OK && as);
    if (!as) return;
    CHECK(IActiveScript_QueryInterface(as, &IID_IActiveScriptParse, (void **)&parse) == S_OK && parse);
    if (!parse) return;
    CHECK(IActiveScript_SetScriptSite(as, &site) == S_OK && parse->lpVtbl->InitNew(parse) == S_OK);
    CHECK(parse->lpVtbl->ParseScriptText(parse, L"function f(x) { return x + 1; }", NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == S_OK);
    CHECK(IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED) == S_OK);
    CHECK(parse->lpVtbl->ParseScriptText(parse, L"f", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &f, NULL) == S_OK && V_VT(&f) == VT_DISPATCH);
    if (V_VT(&f) == VT_DISPATCH) {
        CHECK(CoMarshalInterThreadInterfaceInStream(&IID_IDispatchEx, (IUnknown *)V_DISPATCH(&f), &to_other) == S_OK);
        HANDLE t = CreateThread(NULL, 0, other_apartment, V_DISPATCH(&f), 0, NULL);
        while (MsgWaitForMultipleObjects(1, &t, FALSE, 20000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }
        CloseHandle(t); CHECK(proxied == 1);
        DISPPARAMS p = { &v, NULL, 1, 0 };
        V_VT(&v) = VT_I4; V_I4(&v) = 5;
        CHECK(IDispatch_Invoke(V_DISPATCH(&f), DISPID_VALUE, &IID_NULL, 0, DISPATCH_METHOD, &p, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == 6);
    }
    VariantClear(&f);
    parse->lpVtbl->Release(parse);
    CHECK(IActiveScript_Close(as) == S_OK);
    IActiveScript_Release(as);
}
static void key(void)
{
    VARIANT a[2], v, w; DISPID id; WCHAR *n = L"Add"; DISPPARAMS p = { a, NULL, 2, 0 };
    CoInitialize(NULL);
    jscript();
    IDispatch *d = create(L"Scripting.Dictionary");
    if (d) {
        V_VT(&a[1]) = VT_I4; V_I4(&a[1]) = 77; V_VT(&a[0]) = VT_I4; V_I4(&a[0]) = 1234;
        CHECK(IDispatch_GetIDsOfNames(d, &IID_NULL, &n, 1, 0, &id) == S_OK && IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_METHOD, &p, NULL, NULL, NULL) == S_OK);
        V_VT(&v) = VT_I4; V_I4(&v) = 77;
        CHECK(invoke1(d, L"Item", &v, &v) == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == 1234);
        V_VT(&v) = VT_I4; V_I4(&v) = 77; VariantInit(&w);
        CHECK(invoke1(d, L"HashVal", &v, &w) == S_OK && invoke1(d, L"HashVal", &v, &v) == S_OK && V_VT(&v) == V_VT(&w) && V_I4(&v) == V_I4(&w));
        IDispatch_Release(d);
    }
    if ((d = create(L"VBScript.RegExp"))) {
        DISPID put = DISPID_PROPERTYPUT; DISPPARAMS pp = { &v, &put, 1, 1 };
        n = L"Pattern"; V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"(a)(b)");
        CHECK(IDispatch_GetIDsOfNames(d, &IID_NULL, &n, 1, 0, &id) == S_OK && IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &pp, NULL, NULL, NULL) == S_OK);
        VariantClear(&v); V_VT(&v) = VT_BOOL; V_BOOL(&v) = VARIANT_TRUE; n = L"Global";
        CHECK(IDispatch_GetIDsOfNames(d, &IID_NULL, &n, 1, 0, &id) == S_OK && IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &pp, NULL, NULL, NULL) == S_OK);
        V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"ab ab"); VariantInit(&w);
        CHECK(invoke1(d, L"Execute", &v, &w) == S_OK && V_VT(&w) == VT_DISPATCH);
        VariantClear(&v);
        if (V_VT(&w) == VT_DISPATCH) {
            V_VT(&v) = VT_I4; V_I4(&v) = 1;
            CHECK(invoke1(V_DISPATCH(&w), L"Item", &v, &v) == S_OK && V_VT(&v) == VT_DISPATCH);   /* the second match */
            if (V_VT(&v) == VT_DISPATCH) {
                VARIANT f, s; VariantInit(&f); VariantInit(&s); DISPPARAMS none = { NULL, NULL, 0, 0 };
                IDispatch *m = V_DISPATCH(&v);
                n = L"FirstIndex"; CHECK(IDispatch_GetIDsOfNames(m, &IID_NULL, &n, 1, 0, &id) == S_OK && IDispatch_Invoke(m, id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &none, &f, NULL, NULL) == S_OK && V_I4(&f) == 3);
                V_VT(&f) = VT_I4; V_I4(&f) = 1;
                CHECK(invoke1(m, L"SubMatches", &f, &f) == S_OK && V_VT(&f) == VT_BSTR && !wcscmp(V_BSTR(&f), L"b"));
                VariantClear(&f);
                n = L"SubMatches"; CHECK(IDispatch_GetIDsOfNames(m, &IID_NULL, &n, 1, 0, &id) == S_OK && IDispatch_Invoke(m, id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &none, &s, NULL, NULL) == S_OK && V_VT(&s) == VT_DISPATCH);
                V_VT(&f) = VT_I4; V_I4(&f) = 1;
                if (V_VT(&s) == VT_DISPATCH) CHECK(invoke1(V_DISPATCH(&s), L"Item", &f, &f) == S_OK && V_VT(&f) == VT_BSTR && !wcscmp(V_BSTR(&f), L"b"));
                VariantClear(&f); VariantClear(&s);
            }
            VariantClear(&v);
        }
        VariantClear(&w); IDispatch_Release(d);
    }
    /* VBScript's Err */
    static const GUID vbs = { 0xb54f3741, 0x5b07, 0x11cf, { 0xa4, 0xb0, 0x00, 0xaa, 0x00, 0x4a, 0x55, 0xe8 } };
    IActiveScript *as = NULL; IActiveScriptParse *parse = NULL;
    CHECK(CoCreateInstance(&vbs, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as) == S_OK && as && IActiveScript_QueryInterface(as, &IID_IActiveScriptParse, (void **)&parse) == S_OK);
    if (!parse) return;
    CHECK(IActiveScript_SetScriptSite(as, &site) == S_OK && parse->lpVtbl->InitNew(parse) == S_OK && IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED) == S_OK);
    VariantInit(&w);
    CHECK(parse->lpVtbl->ParseScriptText(parse, L"Err", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &w, NULL) == S_OK && V_VT(&w) == VT_DISPATCH);
    if (V_VT(&w) == VT_DISPATCH) {
        VARIANT none; VariantInit(&none);
        V_VT(&v) = VT_I4; V_I4(&v) = 507;
        HRESULT hr = invoke1(V_DISPATCH(&w), L"Raise", &v, &none);
        HRESULT same = invoke1(V_DISPATCH(&w), L"Raise", &v, &v);
        CHECK(hr != S_OK && same == hr);
        VariantClear(&w);
    }
    parse->lpVtbl->Release(parse); IActiveScript_Close(as); IActiveScript_Release(as);
}

/* ------------------------------------------------------------------ setupapi */
static INFCONTEXT ctx, first;
static void other_section(int k) { *(volatile UINT *)&ctx.Section = k ? 0x7FFFFFF0u : first.Section; }
static void setup(void)
{
    char dir[MAX_PATH], path[MAX_PATH + 32]; DWORD n;
    GetTempPathA(MAX_PATH, dir); snprintf(path, sizeof path, "%s\\tt_read_twice.inf", dir);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    static const char text[] = "[Version]\r\nSignature=\"$Chicago$\"\r\n[s]\r\nk=1,2,3\r\nl=4\r\nk=5\r\n";
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, text, sizeof text - 1, &n, NULL)); CloseHandle(f);
    HINF inf = SetupOpenInfFileA(path, NULL, INF_STYLE_WIN4, NULL);
    CHECK(inf != INVALID_HANDLE_VALUE && SetupFindFirstLineA(inf, "s", "k", &first));
    if (inf == INVALID_HANDLE_VALUE) return;
    ctx = first;
    int bad = 0; INFCONTEXT next;
    RACE(other_section, 400) {
        INFCONTEXT out; INT v = 0; char b[32]; BYTE bin[8];
        if (SetupFindNextLine(&ctx, &out)) bad += out.Section != first.Section || out.Line != first.Line + 1;
        if (SetupFindNextMatchLineA(&ctx, "k", &out)) bad += out.Section != first.Section || out.Line != first.Line + 2;
        if (SetupGetIntField(&ctx, 2, &v)) bad += v != 2;
        if (SetupGetStringFieldA(&ctx, 1, b, sizeof b, NULL)) bad += strcmp(b, "1") != 0;
        if (SetupGetMultiSzFieldA(&ctx, 1, b, sizeof b, &n)) bad += memcmp(b, "1\0002\0003\0", 7) != 0;
        if (SetupGetBinaryField(&ctx, 1, bin, sizeof bin, &n)) bad += n != 3 || bin[2] != 3;
        n = SetupGetFieldCount(&ctx); bad += n != 0 && n != 3;
    }
    CHECK(!bad && SetupFindNextLine(&ctx, &next) && next.Line == first.Line + 1);
    SetupCloseInfFile(inf); DeleteFileA(path);
}

/* ------------------------------------------------------------------ mspatcha */
static struct { ULONG OffsetInOldFile, LengthInBytes; } ignore = { 0, 4096 };
static void other_offset(int k) { *(volatile ULONG *)&ignore.OffsetInOldFile = k ? 4096 : 0; }
static void patch(void)
{
    INT (WINAPI *norm)(void *, ULONG, ULONG, void *, ULONG, ULONG, ULONG, void *, ULONG, void *) = (void *)GetProcAddress(LoadLibraryA("mspatcha.dll"), "NormalizeFileForPatchSignature");
    static BYTE buf[8192];
    CHECK(norm); if (!norm) return;
    RACE(other_offset, 300) {
        memset(buf, 0xEE, sizeof buf);
        norm(buf, 4096, 0, NULL, 0, 0, 1, &ignore, 0, NULL);
        int over = 0;
        for (int i = 4096; i < 8192; i++) over += buf[i] != 0xEE;
        if (over) { printf("%d bytes behind the buffer\n", over); CHECK(!"nothing is written behind the buffer"); break; }
    }
}

/* ------------------------------------------------------------------ mapi32 */
typedef struct { ULONG tag, pad; union { char *a; struct { ULONG cb; BYTE *lpb; } bin; LONGLONG ll; } v; } Prop;
static char text[8192]; static Prop prop; static BYTE *dup_mem; static ULONG dup_size;
static LONG WINAPI grow_alloc(ULONG cb, void **out)   /* the string gets longer after it was counted */
{
    dup_size = cb; dup_mem = guarded(cb);
    memset(text, 'x', 6000); text[6000] = 0;
    *out = dup_mem;
    return S_OK;
}
static void other_cb(int k) { *(volatile ULONG *)&prop.v.bin.cb = k ? 4096 : 8; }
static void mapi(void)
{
    HMODULE m = LoadLibraryA("mapi32.dll");
    LONG (WINAPI *dup)(INT, Prop *, void *, Prop **) = (void *)GetProcAddress(m, "ScDupPropset@16");
    LONG (WINAPI *copy)(INT, Prop *, void *, ULONG *) = (void *)GetProcAddress(m, "ScCopyProps@16");
    LONG (WINAPI *count)(INT, Prop *, ULONG *) = (void *)GetProcAddress(m, "ScCountProps@12");
    CHECK(dup && copy && count); if (!dup || !copy || !count) return;
    Prop *out = NULL; ULONG cb = 0;
    strcpy(text, "short"); prop.tag = 0x3001001E; prop.v.a = text;
    CHECK(count(1, &prop, &cb) == S_OK);
    CHECK(dup(1, &prop, grow_alloc, &out) != S_OK && dup_size == cb);
    prop.tag = 0x30010102; prop.v.bin.cb = 8; prop.v.bin.lpb = (BYTE *)text;
    CHECK(count(1, &prop, &cb) == S_OK);
    BYTE *dst = guarded(cb);
    RACE(other_cb, 300) if (copy(1, &prop, dst, NULL) == S_OK && ((Prop *)dst)->v.bin.cb != 8) { CHECK(!"8 bytes were copied"); break; }
    CHECK(copy(1, &prop, dst, NULL) == S_OK && ((Prop *)dst)->v.bin.cb == 8);
}

/* ------------------------------------------------------------------ wintrust */
typedef struct { DWORD cbStruct; void *f[22]; } Funcs;
static BYTE pd[1024]; static DWORD *privs;
static void other_count(int k) { *(volatile DWORD *)privs = k ? 0xFFFF0 : 1; }
static void trust(void)
{
    BOOL (WINAPI *load)(GUID *, Funcs *) = (void *)GetProcAddress(LoadLibraryA("wintrust.dll"), "WintrustLoadFunctionPointers");
    static GUID g = { 0xaac56b, 0xcd44, 0x11d0, { 0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
    static Funcs fn = { sizeof fn };
    CHECK(load && load(&g, &fn) && fn.f[5]); if (fails) return;
    BOOL (WINAPI *add)(void *, void *) = fn.f[5];   /* pfnAddPrivData2Chain */
    static struct { DWORD cb; GUID provider; DWORD cbData; void *data; } priv = { sizeof priv };
    CHECK(add(pd, &priv));
    for (int i = 0; i + 8 <= (int)sizeof pd && !privs; i += 4) if (*(DWORD *)(pd + i) == 1) privs = (DWORD *)(pd + i);   /* the count */
    CHECK(privs); if (!privs) return;
    RACE(other_count, 300) add(pd, &priv);
    CHECK(add(pd, &priv) && *privs == 2 && HeapValidate(GetProcessHeap(), 0, NULL));
    /* an array that the program made with pfnAlloc grows, and pfnFree frees it */
    void *(WINAPI *mem)(DWORD) = fn.f[0]; void (WINAPI *mem_free)(void *) = fn.f[1];
    BYTE **list = (BYTE **)(((UINT_PTR)(privs + 1) + sizeof(void *) - 1) & ~(UINT_PTR)(sizeof(void *) - 1));
    CHECK(*list && ((DWORD *)*list)[0] == sizeof priv); mem_free(*list);
    *list = mem(2 * sizeof priv); CHECK(*list); if (!*list) return;
    memset(*list, 0x5A, 2 * sizeof priv); *privs = 2;
    CHECK(add(pd, &priv) && *privs == 3 && (*list)[0] == 0x5A && (*list)[2 * sizeof priv - 1] == 0x5A && !memcmp(*list + 2 * sizeof priv, &priv, sizeof priv));
    mem_free(*list); *list = NULL; *privs = 0;
    CHECK(add(pd, &priv) && *privs == 1 && HeapValidate(GetProcessHeap(), 0, NULL)); mem_free(*list);
    /* the arrays of WinVerifyTrust's own state grow too, and closing the state frees them */
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2; WCHAR path[MAX_PATH]; GetModuleFileNameW(NULL, path, MAX_PATH);
    WINTRUST_FILE_INFO file = { sizeof file, path, NULL, NULL }; WINTRUST_DATA wd = { sizeof wd };
    wd.dwUIChoice = WTD_UI_NONE; wd.dwUnionChoice = WTD_CHOICE_FILE; wd.pFile = &file; wd.dwStateAction = WTD_STATEACTION_VERIFY;
    WinVerifyTrust(INVALID_HANDLE_VALUE, &action, &wd);
    CRYPT_PROVIDER_DATA *own = wd.hWVTStateData ? WTHelperProvDataFromStateData(wd.hWVTStateData) : NULL;
    CHECK(own); if (!own) return;
    BOOL (WINAPI *add_store)(void *, HCERTSTORE) = fn.f[2], (WINAPI *add_sgnr)(void *, BOOL, DWORD, CRYPT_PROVIDER_SGNR *) = fn.f[3];
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    CRYPT_PROVIDER_SGNR signer = { sizeof signer }; DWORD stores = own->chStores, signers = own->csSigners;
    for (int i = 0; i < 40; i++) CHECK(add(own, &priv) && add_store(own, store) && add_sgnr(own, FALSE, 0, &signer));
    CHECK(own->chStores == stores + 40 && own->csSigners == signers + 40 && HeapSize(GetProcessHeap(), 0, own->pasSigners) != (SIZE_T)-1);
    CertCloseStore(store, 0);
    wd.dwStateAction = WTD_STATEACTION_CLOSE; WinVerifyTrust(INVALID_HANDLE_VALUE, &action, &wd);
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}

/* ------------------------------------------------------------------ video for windows */
static BITMAPINFOHEADER out8; static HMODULE vfw; static BYTE pic_in[64 * 64 * 4];
static void other_depth(int k) { *(volatile WORD *)&out8.biBitCount = k ? 32 : 8; }
static BITMAPINFOHEADER depth8(void)
{
    BITMAPINFOHEADER h = { sizeof h, 64, 64, 1, 8, BI_RGB, 64 * 64 };
    out8 = h; vfw = LoadLibraryA("msvfw32.dll"); memset(pic_in, 0x40, sizeof pic_in);
    return h;
}
static void stretch(void)
{
    depth8();
    void (WINAPI *str)(BITMAPINFOHEADER *, void *, int, int, int, int, BITMAPINFOHEADER *, void *, int, int, int, int) = (void *)GetProcAddress(vfw, "StretchDIB");
    BYTE *dst = guarded(64 * 64);
    CHECK(str); if (!str) return;
    RACE(other_depth, 300) {   /* (32 bits do not fit: nothing) */
        memset(dst, 0, 64 * 64); str(&out8, dst, 0, 0, 64, 64, &out8, pic_in, 0, 0, 64, 64);
        int set = 0, other = 0;
        for (int i = 0; i < 64 * 64; i++) { set += dst[i] == 0x40; other += dst[i] && dst[i] != 0x40; }
        if (other || (set && set != 64 * 64)) { printf("%d bytes of the picture, %d others\n", set, other); CHECK(!"the whole picture or nothing"); break; }
    }
    memset(dst, 0, 64 * 64); str(&out8, dst, 0, 0, 64, 64, &out8, pic_in, 0, 0, 64, 64);
    CHECK(dst[0] == 0x40 && dst[64 * 64 - 1] == 0x40);
}
static void decode(void)
{
    static struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } from; from.h = depth8();
    HANDLE (WINAPI *open)(DWORD, DWORD, UINT) = (void *)GetProcAddress(vfw, "ICOpen");
    DWORD (WINAPIV *dec)(HANDLE, DWORD, BITMAPINFOHEADER *, void *, BITMAPINFOHEADER *, void *) = (void *)GetProcAddress(vfw, "ICDecompress");
    LRESULT (WINAPI *closeic)(HANDLE) = (void *)GetProcAddress(vfw, "ICClose");
    CHECK(open && dec && closeic); if (fails) return;
    HANDLE ic = open(mmioFOURCC('v', 'i', 'd', 'c'), mmioFOURCC('D', 'I', 'B', ' '), 2 /* ICMODE_DECOMPRESS */);
    CHECK(ic);
    /* the source has 8 bits, the destination 8 or 32: one of both pictures, never 32-bit pixels in 8-bit rows */
    static BYTE pic[64 * 64 * 4];
    RACE(other_depth, 400) {
        memset(pic, 0xEE, sizeof pic);
        dec(ic, 0, &from.h, pic_in, &out8, pic);
        int more = 0;
        for (int i = 64 * 64; i < (int)sizeof pic; i++) more += pic[i] != 0xEE;
        if (more && more != 64 * 64 * 3) { printf("%d bytes behind an 8-bit picture\n", more); CHECK(!"one of both pictures"); break; }
    }
    CHECK(dec(ic, 0, &from.h, pic_in, &out8, pic) == 0 && closeic(ic) == 0);
}
/* ICImageDecompress and ICImageCompress without an output header: the size of the codec's is asked first, then the header */
static struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } colors;
static void other_colors(int k) { *(volatile DWORD *)&colors.h.biClrUsed = k ? 256 : 1; }
static void image(void)
{
    colors.h = depth8(); colors.h.biClrUsed = 1; for (int i = 0; i < 256; i++) colors.pal[i].rgbRed = (BYTE)i;
    HANDLE (WINAPI *open)(DWORD, DWORD, UINT) = (void *)GetProcAddress(vfw, "ICOpen");
    HANDLE (WINAPI *dec)(HANDLE, UINT, void *, void *, void *) = (void *)GetProcAddress(vfw, "ICImageDecompress");
    HANDLE (WINAPI *enc)(HANDLE, UINT, void *, void *, void *, LONG, LONG *) = (void *)GetProcAddress(vfw, "ICImageCompress");
    LRESULT (WINAPI *closeic)(HANDLE) = (void *)GetProcAddress(vfw, "ICClose");
    CHECK(open && dec && enc && closeic); if (fails) return;
    for (int c = 0; c < 2; c++) {
        HANDLE ic = open(mmioFOURCC('v', 'i', 'd', 'c'), mmioFOURCC('M', 'R', 'L', 'E'), c ? 1 /* ICMODE_COMPRESS */ : 2), g; LONG n = 0;
        CHECK(ic); if (!ic) return;
        #define PICTURE() (c ? enc(ic, 0, &colors, pic_in, NULL, -1, &n) : dec(ic, 0, &colors, pic_in, NULL))
        RACE(other_colors, 400) if ((g = PICTURE())) {
            BITMAPINFOHEADER *h = GlobalLock(g);
            int ok = h->biSize == sizeof *h && h->biWidth == 64 && (h->biClrUsed == 1 || h->biClrUsed == 256) && GlobalSize(g) >= sizeof *h + h->biClrUsed * 4 + (c ? h->biSizeImage : 64 * 64);
            GlobalUnlock(g); GlobalFree(g);
            if (!ok) { CHECK(!"a block for the header that is in it"); break; }
        }
        CHECK((g = PICTURE()) != NULL); GlobalFree(g);
        CHECK(closeic(ic) == 0);
    }
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}
/* the codec that decodes under a lock of its own: Microsoft Video 1, 64 x 64, 16 bits, each block of 4 x 4 one colour */
static BYTE *vid; static BITMAPINFOHEADER *vin, *vout; static DWORD prot;
static HANDLE (WINAPI *ic_open)(DWORD, DWORD, UINT); static DWORD (WINAPIV *ic_dec)(HANDLE, DWORD, BITMAPINFOHEADER *, void *, BITMAPINFOHEADER *, void *);
static LRESULT (WINAPI *ic_send)(HANDLE, UINT, DWORD_PTR, DWORD_PTR), (WINAPI *ic_close)(HANDLE);
static int no_codec;
static HANDLE codec_open(BYTE **out)
{
    depth8();
    ic_open = (void *)GetProcAddress(vfw, "ICOpen"); ic_dec = (void *)GetProcAddress(vfw, "ICDecompress");
    ic_send = (void *)GetProcAddress(vfw, "ICSendMessage"); ic_close = (void *)GetProcAddress(vfw, "ICClose");
    HANDLE ic = ic_open(mmioFOURCC('v', 'i', 'd', 'c'), mmioFOURCC('C', 'R', 'A', 'M'), 2);
    if (!ic) { no_codec = 1; return NULL; }
    vid = guarded(4096); vin = (BITMAPINFOHEADER *)guarded(sizeof *vin); vout = (BITMAPINFOHEADER *)guarded(sizeof *vout); *out = guarded(64 * 64 * 4);
    for (int i = 0; i < 4096; i += 2) { vid[i] = 0x1F; vid[i + 1] = 0x80; }   /* blue */
    BITMAPINFOHEADER i = { sizeof i, 64, 64, 1, 16, mmioFOURCC('C', 'R', 'A', 'M'), 512 }, o = { sizeof o, 64, 64, 1, 32, BI_RGB, 1 };
    *vin = i; *vout = o;
    return ic;
}
static int is_blue(const BYTE *p) { int n = 0; for (int i = 0; i < 64 * 64; i++) n += p[i * 4] > 0xF0 && p[i * 4 + 1] < 16 && p[i * 4 + 2] < 16; return n == 64 * 64; }
static void codec(void)
{
    BYTE *pic; HANDLE ic = codec_open(&pic); if (!ic) return;
    CHECK(ic_dec(ic, 0, vin, vid, vout, pic) == 0 && is_blue(pic) && vout->biSizeImage == 64 * 64 * 4);
    /* one byte more than the buffer has */
    vin->biSizeImage = 4097; CHECK(ic_dec(ic, 0, vin, vid, vout, pic) == (DWORD)-6 /* ICERR_BADPARAM */);
    vin->biSizeImage = 4096; CHECK(ic_dec(ic, 0, vin, vid, vout, pic) == 0);
    /* a header that cannot be written */
    vout->biSizeImage = 1; CHECK(VirtualProtect(vout, sizeof *vout, PAGE_READONLY, &prot));
    memset(pic, 0, 64 * 64 * 4);
    CHECK(ic_dec(ic, 0, vin, vid, vout, pic) == 0 && is_blue(pic) && vout->biSizeImage == 1);
    /* the pictures of one decoder in two sizes and depths, top down too */
    CHECK(VirtualProtect(vout, sizeof *vout, PAGE_READWRITE, &prot));
    vout->biHeight = -64; vout->biBitCount = 24;
    CHECK(ic_dec(ic, 0, vin, vid, vout, pic) == 0 && vout->biSizeImage == 64 * 64 * 3 && pic[0] > 0xF0 && pic[64 * 64 * 3 - 3] > 0xF0 && pic[64 * 64 * 3 - 1] < 16);
    CHECK(ic_close(ic) == 0);
}
static void other_size(int k) { *(volatile DWORD *)&vin->biSize = k ? 65536 : sizeof *vin; }
static void *gone; static DWORD gone_size;
static void other_page(int k) { DWORD old; VirtualProtect(gone, gone_size, k ? PAGE_NOACCESS : PAGE_READWRITE, &old); }
static void codecrace(void)
{
    BYTE *pic; HANDLE ic = codec_open(&pic); if (!ic) return;
    void *h = AddVectoredExceptionHandler(1, veh);
    RACE(other_size, 300) {
        LRESULT b = ic_send(ic, 0x400C /* ICM_DECOMPRESS_BEGIN */, (DWORD_PTR)vin, (DWORD_PTR)vout);
        DWORD d = ic_dec(ic, 0, vin, vid, vout, pic);
        if ((b && b != -2 /* ICERR_BADFORMAT */) || (d && d != (DWORD)-2)) { printf("%ld %ld\n", (long)b, (long)d); CHECK(!"done, or a bad format"); break; }
    }
    CHECK(ic_dec(ic, 0, vin, vid, vout, pic) == 0);
    /* the input, then the picture and a header go away in the middle: an error or the program's access violation, which leaves the decoder usable */
    void *what[] = { vid, pic, vin, vout };
    for (int i = 0; i < 4; i++) {
        volatile DWORD r = 0;
        gone = what[i]; gone_size = i == 1 ? 64 * 64 * 4 : i ? sizeof *vin : 512;
        RACE(other_page, 200) if (!LEFT(r = ic_dec(ic, 0, vin, vid, vout, pic)) && r && r != (DWORD)-6 && r != (DWORD)-2) { printf("%ld\n", (long)r); CHECK(!"done, a bad parameter or a bad format"); break; }
        memset(pic, 0, 64 * 64 * 4);
        CHECK(ic_dec(ic, 0, vin, vid, vout, pic) == 0 && is_blue(pic));
    }
    RemoveVectoredExceptionHandler(h);
    CHECK(ic_close(ic) == 0 && HeapValidate(GetProcessHeap(), 0, NULL));
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } parts[] = {
        { "safearray", safearray }, { "cells", cells }, { "variant", variant }, { "byref", byref },
        { "env", env }, { "rtlenv", rtlenv }, { "convert", convert }, { "expand", expand }, { "script", script }, { "setup", setup },
        { "patch", patch }, { "mapi", mapi }, { "trust", trust }, { "stretch", stretch }, { "decode", decode },
        { "raise", raise_ }, { "jump", jump }, { "threadend", threadend }, { "release", release }, { "full", full }, { "lookup", lookup }, { "owner", owner }, { "order", order_seen }, { "replaced", replaced }, { "invoke", invoke }, { "conversion", conversion }, { "key", key },
        { "image", image }, { "codec", codec }, { "codecrace", codecrace } };
    setvbuf(stdout, NULL, _IONBF, 0);
    int ran = 0;
    for (int a = argc < 2 ? 0 : 1; a < argc; a++)   /* no name: all */
        for (size_t i = 0; i < sizeof parts / sizeof *parts; i++) if (!a || !strcmp(argv[a], parts[i].name)) { parts[i].f(); ran++; }
    if (ran < argc - 1 || !ran) { printf("unknown part\n"); return 2; }
    if (fails) { printf("%d failures\n", fails); return 1; }
    if (no_codec) { printf("no codec for CRAM: FFmpeg's libraries are not there\n"); return 0; }   /* (not OK: run_tests.sh skips it, or fails when there is one) */
    printf("TEST_READ_TWICE_1440 OK\n");
    return 0;
}
