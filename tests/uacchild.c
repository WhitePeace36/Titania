/* tests/security.c (test_uac_run_levels): exits 2 when this process runs elevated, 1 when not. Built
 * with several manifests (Makefile: uacchild_admin/_high with requestedExecutionLevel, uacchild and
 * uacchild_setup without one). */
#include <windows.h>
int main(void)
{
    HANDLE tok; TOKEN_ELEVATION el = { 0 }; DWORD len;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return 10;
    BOOL ok = GetTokenInformation(tok, TokenElevation, &el, sizeof el, &len);
    CloseHandle(tok);
    return ok ? (el.TokenIsElevated ? 2 : 1) : 11;
}
