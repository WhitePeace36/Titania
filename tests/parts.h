/* Cases of a program that have entries of their own in run_tests.sh: "X.exe part=a,b" runs the cases a and b, "part=rest" what main
 * does after parts(), and without " part=" (always the last argument) everything runs, one after the other. Each name in a
 * PART list needs a run line (tests/par_runner_test.sh, script_cases). */
#include <windows.h>
#include <stdio.h>
#include <string.h>
struct part { const char *name; void (*run)(void); };
#define PART(f) { #f, f }
static int parts(const struct part *p, int n, int *fails)   /* 1: main goes on with the rest */
{
    const char *want = strstr(GetCommandLineA(), " part=");
    if (!want) { for (int i = 0; i < n; i++) p[i].run(); return 1; }
    if (!strcmp(want += 6, "rest")) return 1;
    while (*want) {
        size_t len = strcspn(want, ",");
        int i = 0;
        while (i < n && (strlen(p[i].name) != len || strncmp(p[i].name, want, len))) i++;
        if (i < n) p[i].run();
        else { printf("FAIL: no part %.*s\n", (int)len, want); ++*fails; }
        want += len + (want[len] == ',');
    }
    return 0;
}
