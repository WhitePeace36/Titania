/* tests/ntdll_conf_583.c lines 137-192, unchanged; which commit: lines17.h */
#line 137 "ntdll_conf_583.c"
static void test_env(void)
{
    NTFN(NTSTATUS_, RtlCreateEnvironment, BOOLEAN, WCHAR **);
    NTFN(NTSTATUS_, RtlDestroyEnvironment, WCHAR *);
    NTFN(NTSTATUS_, RtlSetCurrentEnvironment, WCHAR *, WCHAR **);
    WCHAR *env = NULL, *old = NULL, *back = NULL;
    CHECK(pRtlCreateEnvironment(TRUE, &env) == 0 && env);
    if (!env) return;
    SIZE_T size = HeapSize(GetProcessHeap(), 0, env);
    CHECK(size != (SIZE_T)-1 && size >= 4, "an environment block is a process-heap block");
    WCHAR first = env[0];
    CHECK(pRtlSetCurrentEnvironment(env, &old) == 0 && old);
    CHECK(HeapSize(GetProcessHeap(), 0, env) == size && env[0] == first);   /* the process's now: still there (bug: freed) */
    if (old) {
        CHECK(pRtlSetCurrentEnvironment(old, &back) == 0);
        if (back) CHECK(pRtlDestroyEnvironment(back) == 0);
    }
    CHECK(pRtlCreateEnvironment(FALSE, &env) == 0 && env && !env[0] && pRtlDestroyEnvironment(env) == 0);

    /* a set with `old` frees nothing: the block set before comes back, with the variables as they are now (bug: a copy
     * came back and the block was freed, so the caller's own RtlDestroyEnvironment freed it a second time) */
    /* the block the process starts with is one of the process heap */
#ifdef _WIN64
    WCHAR *start = *(WCHAR **)(*(BYTE **)((BYTE *)__readgsqword(0x60) + 0x20) + 0x80);   /* PEB->ProcessParameters->Environment */
#else
    WCHAR *start = *(WCHAR **)(*(BYTE **)((BYTE *)__readfsdword(0x30) + 0x10) + 0x48);
#endif
    CHECK(HeapSize(GetProcessHeap(), 0, start) != (SIZE_T)-1);
    SetEnvironmentVariableW(L"TT583", L"one");
    WCHAR *a = NULL, *orig = NULL, *x = NULL;
    CHECK(pRtlCreateEnvironment(TRUE, &a) == 0 && a);
    if (!a) return;
    CHECK(pRtlSetCurrentEnvironment(a, &orig) == 0 && orig && orig != a);
    SetEnvironmentVariableW(L"TT583", L"two");
    CHECK(pRtlSetCurrentEnvironment(orig, &x) == 0 && x == a, "%p, not %p", x, a);
    const WCHAR *v = x ? x : L"";
    while (*v && wcsncmp(v, L"TT583=", 6)) v += wcslen(v) + 1;
    CHECK(!wcscmp(v, L"TT583=two"), "%ls", v);
    CHECK(pRtlSetCurrentEnvironment(a, &x) == 0 && x == orig && pRtlDestroyEnvironment(orig) == 0);   /* ours to free */
    /* the block moved while it was the process's (as Wine's env.c does): the set leaves the old address alone */
    const ULONG_PTR was = (ULONG_PTR)a;
    WCHAR *moved = HeapReAlloc(GetProcessHeap(), 0, a, HeapSize(GetProcessHeap(), 0, a) + (1 << 20));
    CHECK(moved && moved != a);
    x = NULL;
    if (moved) {
        CHECK(pRtlSetCurrentEnvironment(moved, &x) == 0 && x && x != moved && HeapSize(GetProcessHeap(), 0, x) != (SIZE_T)-1);
        /* the address it had comes back (Windows 10.0.26100, sweep130 x86 q1440.env2.conf583.moved:
         * old_is_a_the_freed_address=1; nothing is recorded for x64) */
        CHECK(sizeof(void *) == 8 || (ULONG_PTR)x == was);
        CHECK(pRtlDestroyEnvironment(x) == 0 && HeapSize(GetProcessHeap(), 0, moved) != (SIZE_T)-1);
        CHECK(pRtlSetCurrentEnvironment(moved, &x) == 0 && x == moved);   /* the one it already is */
        CHECK(pRtlSetCurrentEnvironment(moved, NULL) == 0 && HeapSize(GetProcessHeap(), 0, moved) != (SIZE_T)-1);
    }
    CHECK(GetEnvironmentVariableW(L"TT583", NULL, 0) == 4 && HeapValidate(GetProcessHeap(), 0, NULL));
    SetEnvironmentVariableW(L"TT583", NULL);
}
