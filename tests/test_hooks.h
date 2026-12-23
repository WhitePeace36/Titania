#pragma once
/* The runner asked for Titania's test hooks (TITANIA_TEST_HOOKS=1): a hook that is missing then is a failure, not a skip. */
static inline BOOL test_hooks_on(void)
{
    char v[4];
    return GetEnvironmentVariableA("TITANIA_TEST_HOOKS", v, sizeof v) == 1 && v[0] == '1';
}
