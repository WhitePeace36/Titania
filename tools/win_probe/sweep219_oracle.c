/*
 * sweep219_oracle.c - suite "q1440keys3": questions 246, 247, 248, 273 and two lines of our tests.
 *   fixed    246  the ATL registrar and the key names it knows (Software, SYSTEM, AppID ...). HKEY_CURRENT_USER and HKEY_CLASSES_ROOT
 *                 are redirected to a key of our own for the registrar, so nothing of the machine can be deleted
 *   script   247  scripts with missing keys, backslashes, empty names, values, an unquoted {GUID}, a NUL; Register and Unregister
 *   cert     248  CertUnregisterPhysicalStore, stores of other users and of services
 *   zone     273  urlmon with a token of level SecurityAnonymous, and with Zones as a registry link to itself
 *   decode        wave_1061_wine_conf_crypt32.c:33 to 45, CryptDecodeObject with NULL and a length by encoding and type
 *   year          kernelext.c:1769 to 1786, GetTimeZoneInformationForYear for old years
 * Frame and output: see q1440.h.
 */
#define COBJMACROS
#include "q1440.h"
#include <ole2.h>
#include <wincrypt.h>
#include <urlmon.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "urlmon.lib")
#pragma comment(lib, "uuid.lib")
#endif
#define SAY(...) snprintf(o + strlen(o), sizeof o - strlen(o), __VA_ARGS__)
static int throwaway(void) { char v[8] = ""; if (GetEnvironmentVariableA("GITHUB_ACTIONS", v, 8) && !strcmp(v, "true")) return 1; return GetEnvironmentVariableA("Q1440_THROWAWAY", v, 8) && !strcmp(v, "1"); }

/* name{value=text (default)=text; subkeys} */
static void dump(HKEY r, const WCHAR *p, char *o, size_t size, int depth)
{
    HKEY k; DWORD i, n, l, t; WCHAR nm[100], d[60]; size_t z; int any = 0; LONG e = RegOpenKeyExW(r, p, 0, KEY_READ, &k);
#define ADD(...) (z = strlen(o), snprintf(o + z, size - z, __VA_ARGS__))
    if (e) { if (e == 2) ADD("GONE"); else ADD("error_%ld", e); return; }
    ADD("{");
    for (i = 0; i < 9; i++) { n = 100; l = sizeof d - 2; t = 0; memset(d, 0, sizeof d); if (RegEnumValueW(k, i, nm, &n, NULL, &t, (BYTE *)d, &l)) break; ADD("%s%ls=%.20ls", any++ ? " " : "", nm[0] ? nm : L"(default)", t == REG_SZ ? d : L"?"); }
    for (i = 0; depth < 6 && i < 20; i++) { n = 100; if (RegEnumKeyExW(k, i, nm, &n, NULL, NULL, NULL, NULL)) break; ADD("%s%.40ls", any++ ? " " : "", nm); dump(k, nm, o, size, depth + 1); }
    ADD("}"); RegCloseKey(k);
}
static void mkkey(HKEY r, const WCHAR *p, const WCHAR *value, const WCHAR *text) { HKEY k; if (!RegCreateKeyExW(r, p, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) { if (text) RegSetValueExW(k, value, 0, REG_SZ, (const BYTE *)text, (DWORD)(wcslen(text) + 1) * 2); RegCloseKey(k); } }

/* ==== 246, 247 ==== */
#define BASE L"Software\\q1440ovr"
static HKEY b_own;      /* the key that stands for both roots */
static int redirect(void)
{
    HKEY k; RegDeleteTreeW(HKEY_CURRENT_USER, BASE); RegDeleteKeyW(HKEY_CURRENT_USER, BASE); if (RegCreateKeyExW(HKEY_CURRENT_USER, BASE, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &b_own, NULL)) return 0;
    if (RegOverridePredefKey(HKEY_CURRENT_USER, b_own) || RegOverridePredefKey(HKEY_CLASSES_ROOT, b_own)) return 0;
    mkkey(HKEY_CURRENT_USER, L"probe_u", NULL, NULL); mkkey(HKEY_CLASSES_ROOT, L"probe_c", NULL, NULL);
    if (RegOpenKeyExW(b_own, L"probe_u", 0, KEY_READ, &k)) return 0;
    RegCloseKey(k); if (RegOpenKeyExW(b_own, L"probe_c", 0, KEY_READ, &k)) return 0;
    RegCloseKey(k); RegDeleteKeyW(b_own, L"probe_u"); RegDeleteKeyW(b_own, L"probe_c"); return 1;
}
static void redirect_end(void) { RegOverridePredefKey(HKEY_CURRENT_USER, NULL); RegOverridePredefKey(HKEY_CLASSES_ROOT, NULL); RegCloseKey(b_own); RegDeleteTreeW(HKEY_CURRENT_USER, BASE); RegDeleteKeyW(HKEY_CURRENT_USER, BASE); }
static void *registrar(void)
{
    static const GUID cl = { 0x44EC053A, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } }, ii = { 0x44EC053B, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };
    HMODULE a = LoadLibraryW(L"atl.dll"); PF(HRESULT, (WINAPI *dgc))(const GUID *, const GUID *, void **) = a ? GET(a, "DllGetClassObject") : NULL; IClassFactory *cf = NULL; void *r = NULL;
    if (dgc && !dgc(&cl, &IID_IClassFactory, (void **)&cf)) IClassFactory_CreateInstance(cf, NULL, &ii, &r);
    return r;
}
#define M1(r, n, a) ((HRESULT (WINAPI *)(void *, const WCHAR *))(*(void ***)(r))[n])(r, a)     /* 7 FileRegister, 8 FileUnregister, 9 StringRegister, 10 StringUnregister */
static void grp_fixed(int arg)
{
    static const WCHAR *const nm[] = { L"Software", L"SYSTEM", L"SECURITY", L"SAM", L"Hardware", L"AppID", L"CLSID", L"TypeLib", L"Interface", L"FileType", L"Mime", L"Component Categories", L"software", L"q1440other" }; static const struct { const char *n; const WCHAR *f; int un; } op[] = { { "StringRegister.ForceRemove", L"%ls { ForceRemove '%ls' { } }", 0 }, { "StringRegister.Delete", L"%ls { Delete '%ls' }", 0 }, { "StringUnregister.ForceRemove", L"%ls { ForceRemove '%ls' { } }", 1 }, { "StringUnregister.Delete", L"%ls { Delete '%ls' }", 1 }, { "StringUnregister.no_word", L"%ls { '%ls' { } }", 1 }, { "StringUnregister.no_word.the_marker_too", L"%ls { '%ls' { m { } } }", 1 } }; int r_, i, k; (void)arg; CoInitialize(NULL);
    for (r_ = 0; r_ < 2; r_++) for (k = 0; k < 6; k++) for (i = 0; i < 14; i++) if (CASE("%s.%s.%ls", r_ ? "HKCR" : "HKCU", op[k].n, nm[i])) {
        WCHAR s[300], p[100]; char o[600] = ""; LONGLONG ret; DWORD x; void *r = registrar(); if (!r) { SKIPROW("no_registrar"); continue; } if (!redirect()) { redirect_end(); SKIPROW("the_roots_cannot_be_redirected"); continue; }
        _snwprintf(p, 100, L"%ls\\m", nm[i]); mkkey(b_own, p, NULL, NULL); mkkey(b_own, nm[i], L"v", L"old"); { HKEY k_; SAY("marker_made=%d ", !RegOpenKeyExW(b_own, p, 0, KEY_READ, &k_)); RegCloseKey(k_); } _snwprintf(s, 300, op[k].f, r_ ? L"HKCR" : L"HKCU", nm[i]); CALL(M1(r, op[k].un ? 10 : 9, s)); ret = g_ret; x = g_exc; dump(b_own, NULL, o, sizeof o, 0); redirect_end(); g_ret = ret; g_exc = x; ROWST("%s", o);
    }
}
static void prepare(const WCHAR *p)      /* path, path=text of the default value, path!text of the value V; separated by ; */
{
    WCHAR b[200], *q, *n; wcsncpy(b, p, 199); b[199] = 0;
    for (q = b; q && *q; q = n) { WCHAR *v; n = wcschr(q, L';'); if (n) *n++ = 0; if ((v = wcschr(q, L'=')) != NULL) { *v++ = 0; mkkey(b_own, q, NULL, v); } else if ((v = wcschr(q, L'!')) != NULL) { *v++ = 0; mkkey(b_own, q, L"V", v); } else mkkey(b_own, q, NULL, NULL); }
}
static void grp_script(int arg)
{
#define G L"{01234567-1440-1440-1440-0123456789AB}"
    static const struct { const char *n; const WCHAR *prep, *s; } c[] = {
        { "missing_then_there", L"Software\\q1440there", L"HKCU { NoRemove Software { q1440miss { InprocServer32 = s 'x' } q1440there { } } }" }, { "missing_then_there.no_child", L"Software\\q1440there", L"HKCU { NoRemove Software { q1440miss { } q1440there { } } }" }, { "missing_then_there.no_block", L"Software\\q1440there", L"HKCU { NoRemove Software { q1440miss q1440there { } } }" },
        { "there_then_missing", L"Software\\q1440there", L"HKCU { NoRemove Software { q1440there { } q1440miss { InprocServer32 = s 'x' } } }" }, { "missing_NoRemove_then_there", L"Software\\q1440there", L"HKCU { NoRemove Software { NoRemove q1440miss { a { } } q1440there { } } }" }, { "missing_ForceRemove_then_there", L"Software\\q1440there", L"HKCU { NoRemove Software { ForceRemove q1440miss { a { } } q1440there { } } }" },
        { "both_there", L"Software\\q1440miss\\InprocServer32;Software\\q1440there", L"HKCU { NoRemove Software { q1440miss { InprocServer32 = s 'x' } q1440there { } } }" }, { "there_with_a_foreign_subkey", L"Software\\q1440there\\foreign", L"HKCU { NoRemove Software { q1440there { } } }" }, { "there_with_a_foreign_value", L"Software\\q1440there!x", L"HKCU { NoRemove Software { q1440there { } } }" }, { "the_block_around_is_missing", L"other", L"HKCU { NoRemove Software { q1440there { } } }" },
        { "backslash_in_a_name", L"Software\\q1440x\\c", L"HKCU { 'Software\\q1440x' { } }" }, { "backslash_in_a_name.no_subkey", L"Software\\q1440x", L"HKCU { 'Software\\q1440x' { } }" }, { "backslash_in_a_name.missing", L"Software", L"HKCU { 'Software\\q1440x' { } }" }, { "backslash_in_a_name.NoRemove", L"Software\\q1440x\\c", L"HKCU { NoRemove 'Software\\q1440x' { c { } } }" }, { "backslash_alone", L"Software\\q1440x", L"HKCU { '\\' { } }" }, { "backslash_alone.NoRemove", L"Software\\q1440x", L"HKCU { NoRemove '\\' { Software { } } }" }, { "backslash_at_the_end", L"q1440x\\c", L"HKCU { 'q1440x\\' { } }" },
        { "empty_name", L"Software\\q1440x", L"HKCU { '' { } }" }, { "empty_name.with_a_value", L"Software\\q1440x", L"HKCU { '' = s 'v' }" }, { "empty_name.with_a_child", L"Software\\q1440x;q1440c", L"HKCU { '' { q1440c { } } }" }, { "empty_name.inside_Software", L"Software\\q1440x", L"HKCU { NoRemove Software { '' { } } }" }, { "empty_name.NoRemove", L"Software\\q1440x", L"HKCU { NoRemove '' { Software { } } }" },
        { "NoRemove_with_a_default_value", L"Software\\q1440x=old", L"HKCU { NoRemove Software { NoRemove q1440x = s 'v' } }" }, { "NoRemove_with_a_default_value.and_a_block", L"Software\\q1440x=old", L"HKCU { NoRemove Software { NoRemove q1440x = s 'v' { } } }" }, { "NoRemove_with_val", L"Software\\q1440x!old;Software\\q1440x=old", L"HKCU { NoRemove Software { NoRemove q1440x { val V = s 'x' } } }" }, { "NoRemove_with_val.missing_value", L"Software\\q1440x=old", L"HKCU { NoRemove Software { NoRemove q1440x { val V = s 'x' } q1440y { } } }" }, { "NoRemove_with_val.NoRemove", L"Software\\q1440x!old", L"HKCU { NoRemove Software { NoRemove q1440x { NoRemove val V = s 'x' } } }" }, { "plain_with_val.foreign_subkey", L"Software\\q1440x\\foreign;Software\\q1440x!old;Software\\q1440x=old", L"HKCU { NoRemove Software { q1440x = s 'v' { val V = s 'x' } } }" }, { "plain_with_val", L"Software\\q1440x!old;Software\\q1440x=old", L"HKCU { NoRemove Software { q1440x = s 'v' { val V = s 'x' } } }" },
        { "Delete.missing", L"Software", L"HKCU { Delete MissingKeyQ1440 }" }, { "Delete.missing.in_Software", L"Software", L"HKCU { NoRemove Software { Delete MissingKeyQ1440 } }" }, { "Delete.missing.then_another", L"Software;q1440y", L"HKCU { Delete MissingKeyQ1440 q1440y { } }" }, { "Delete.there", L"Software;q1440x", L"HKCU { Delete q1440x }" }, { "Delete.there.in_Software", L"Software\\q1440x", L"HKCU { NoRemove Software { Delete q1440x } }" }, { "Delete.there_with_a_subkey", L"Software;q1440x\\c", L"HKCU { Delete q1440x }" }, { "Delete.there_with_a_subkey.in_Software", L"Software\\q1440x\\c", L"HKCU { NoRemove Software { Delete q1440x } }" }, { "Delete.there_with_a_subkey.then_another", L"q1440x\\c;q1440y", L"HKCU { Delete q1440x q1440y { } }" }, { "Delete.with_a_block", L"q1440x\\c", L"HKCU { Delete q1440x { } }" }, { "Delete.with_a_block.no_subkey", L"q1440x", L"HKCU { Delete q1440x { } }" }, { "Delete.with_a_block.missing", L"Software", L"HKCU { Delete q1440x { } }" },
        { "wizard.HKCR.unquoted_GUID", L"CLSID\\other", L"HKCR { NoRemove CLSID { ForceRemove " G L" = s 'x' { InprocServer32 = s 'a.dll' { val ThreadingModel = s 'Both' } ProgID = s 'q.1' } } }" }, { "wizard.HKCR.quoted_GUID", L"CLSID\\other", L"HKCR { NoRemove CLSID { ForceRemove '" G L"' = s 'x' { InprocServer32 = s 'a.dll' { val ThreadingModel = s 'Both' } ProgID = s 'q.1' } } }" }, { "wizard.HKCR.unquoted_GUID.there", L"CLSID\\other;CLSID\\" G L"\\foreign;CLSID\\" G L"=old", L"HKCR { NoRemove CLSID { ForceRemove " G L" = s 'x' { InprocServer32 = s 'a.dll' { val ThreadingModel = s 'Both' } ProgID = s 'q.1' } } }" }, { "wizard.HKCR.unquoted_GUID.no_word", L"CLSID\\other;CLSID\\" G L"=old", L"HKCR { NoRemove CLSID { " G L" = s 'x' { InprocServer32 = s 'a.dll' } } }" }, { "wizard.HKCU.unquoted_GUID", L"Software\\Classes\\CLSID\\other", L"HKCU { NoRemove Software { NoRemove Classes { NoRemove CLSID { ForceRemove " G L" = s 'x' { InprocServer32 = s 'a.dll' } } } } }" }, { "wizard.HKCR.Delete_unquoted_GUID", L"CLSID\\other;CLSID\\" G L"\\c", L"HKCR { NoRemove CLSID { Delete " G L" } }" }, { "wizard.HKCR.unquoted_GUID.brace_at_once", L"CLSID\\other", L"HKCR { NoRemove CLSID { ForceRemove " G L" { InprocServer32 = s 'a.dll' } } }" },
        /* 246 (b): where a brace begins a block */ { "brace.root_brace_name", L"Software;q1440a;{q1440a}", L"HKCU {q1440a { } }" }, { "brace.name_brace_name", L"Software;q1440a;{q1440a}", L"HKCU { q1440a{ q1440b } }" }, { "brace.root_without_blank", L"Software;q1440a;{q1440a}", L"HKCU{ q1440a }" }, { "brace.braces_name_and_value", L"Software;q1440a;{q1440a}", L"HKCU { {q1440a} = s {b} }" }, { "brace.no_blanks_around_the_equals_sign", L"Software;q1440a;{q1440a}", L"HKCU { q1440a=s 'x' }" }, { "brace.no_blank_behind_the_type", L"Software;q1440a;{q1440a}", L"HKCU { q1440a = s'x' }" }, { "brace.braces_together", L"Software;q1440a;{q1440a}", L"HKCU { q1440a {} }" }, { "brace.closing_braces_together", L"Software;q1440a;{q1440a}", L"HKCU { q1440a { q1440b }}" }, { "brace.everything_together", L"Software;q1440a;{q1440a}", L"HKCU{q1440a{q1440b}}" }, { "brace.root_brace_name_together", L"Software;q1440a;{q1440a}", L"HKCU{q1440a { } }" }, { "brace.name_and_closing_brace", L"Software;q1440a;{q1440a}", L"HKCU { q1440a { q1440b} }" }, { "brace.name_brace_blank", L"Software;q1440a;{q1440a}", L"HKCU { q1440a{ } }" }, { "brace.brace_name_brace", L"Software;q1440a;{q1440a}", L"HKCU { {q1440a} { } }" }, { "brace.brace_name_brace_together", L"Software;q1440a;{q1440a}", L"HKCU { {q1440a}{ } }" }, { "brace.brace_name_no_closing_one", L"Software;q1440a;{q1440a}", L"HKCU { {q1440a { } }" }, { "brace.brace_name_with_a_blank_inside", L"Software;q1440a;{q1440a}", L"HKCU { {q1440a b} { } }" }, { "brace.quoted_then_brace", L"Software;q1440a;{q1440a}", L"HKCU { 'q1440a'{ } }" }, { "brace.quoted_then_brace_name", L"Software;q1440a;{q1440a}", L"HKCU { 'q1440a' {q1440b} }" }, { "brace.two_opening_braces", L"Software;q1440a;{q1440a}", L"HKCU { q1440a { { } } }" }, { "brace.val_then_brace_together", L"Software;q1440a;{q1440a}", L"HKCU { q1440a { val x = s 'y'} }" }, { "brace.line_ends", L"Software;q1440a;{q1440a}", L"HKCU\r\n{\r\n\tq1440a\r\n\t{\r\n\t}\r\n}\r\n" }, { "brace.tab_behind_a_guid", L"Software;q1440a;{q1440a}", L"HKCU { {01234567-1440-1440-1440-0123456789AB}\t{ q1440b } }" }, { "brace.line_end_behind_a_guid", L"Software;q1440a;{q1440a}", L"HKCU { {01234567-1440-1440-1440-0123456789AB}\r\n{ q1440b } }" }, { "brace.ForceRemove_brace_name", L"Software;q1440a;{q1440a}", L"HKCU { ForceRemove {q1440a} { } }" }, { "brace.Delete_brace_name", L"Software;q1440a;{q1440a}", L"HKCU { Delete {q1440a} }" }, 
        /* 246, fourth addition: words that touch */ { "guid.GUID_and_brace.ForceRemove", L"CLSID\\other;CLSID\\" G L"\\InprocServer32", L"HKCR { NoRemove CLSID { ForceRemove " G L"{ InprocServer32 = s 'a.dll' } } }" }, { "guid.GUID_and_brace.plain", L"CLSID\\other;CLSID\\" G L"\\InprocServer32", L"HKCR { NoRemove CLSID { " G L"{ InprocServer32 = s 'a.dll' } } }" }, { "guid.GUID_and_closing_brace", L"Software;q1440a\\" G L"", L"HKCU { q1440a { " G L"} }" }, { "guid.GUID_and_closing_brace.Delete", L"Software;q1440a\\" G L"", L"HKCU { NoRemove q1440a { Delete " G L"} }" }, { "guid.GUID_and_equals_sign", L"Software;q1440a\\" G L"", L"HKCU { q1440a { " G L"=s 'x' } }" }, { "guid.GUID_and_letters", L"Software;q1440a\\" G L"", L"HKCU { q1440a { " G L"abc } }" }, { "guid.GUID_of_37_characters_and_brace", L"Software;q1440a", L"HKCU { q1440a { {01234567-1440-1440-1440-0123456789A}{ b } } }" }, { "guid.GUID_of_39_characters_and_brace", L"Software;q1440a", L"HKCU { q1440a { {01234567-1440-1440-1440-0123456789ABC}{ b } } }" }, { "guid.38_characters_that_are_no_GUID_and_brace", L"Software;q1440a", L"HKCU { q1440a { {012345678144081440814408012345678901AB}{ b } } }" }, { "guid.equals_sign_and_type_together", L"Software;q1440a;{q1440a}", L"HKCU { q1440a =s 'x' }" }, { "guid.equals_sign_and_type_together.then_a_key", L"Software;q1440a;{q1440a};q1440b", L"HKCU { q1440a =s 'x' q1440b }" }, { "guid.unknown_type_q", L"Software;q1440a;{q1440a}", L"HKCU { q1440a = q 'x' }" }, { "guid.unknown_type_q.then_a_key", L"Software;q1440a;{q1440a};q1440b", L"HKCU { q1440a = q 'x' q1440b }" }, { "guid.unknown_type_q.val", L"Software;q1440a;{q1440a}", L"HKCU { q1440a { val V = q 'x' } }" }, { "guid.letters_behind_the_closing_brace", L"Software;q1440a\\b", L"HKCU { q1440a { b }x }" }, { "guid.letters_behind_the_closing_brace.then_a_key", L"Software;q1440a\\b;q1440c", L"HKCU { q1440a { b }x q1440c }" }, { "guid.letters_behind_the_last_closing_brace", L"Software;q1440a\\b", L"HKCU { q1440a { b } }x" }, { "guid.letters_behind_the_opening_brace", L"Software;q1440a\\b", L"HKCU { q1440a {b } }" },
        /* 246, third addition: a script that ends too early or stumbles, with keys that were there before */ { "early.no_closing_brace.key_with_a_subkey", L"Software\\q1440x\\c", L"HKCU { NoRemove Software { q1440x { new { a } }" }, { "early.no_closing_brace.value.key_with_a_subkey", L"Software\\q1440x\\c", L"HKCU { NoRemove Software { q1440x = s 'n' { val V = s 'new' new { a } }" }, { "early.backslash_in_a_later_name.key_with_a_subkey", L"q1440a\\c", L"HKCU { q1440a { } 'b\\c' { } }" }, { "early.backslash_in_a_later_name.with_a_child.key_with_a_subkey", L"q1440a\\c", L"HKCU { q1440a { new { a } } 'b\\c' { } }" }, { "early.wrong_type_later.key_with_a_subkey", L"Software\\q1440x\\c", L"HKCU { NoRemove Software { q1440x = s 'n' { val V = s 'new' new { a } bad = q 'x' } } }" }, { "early.no_closing_brace.NoRemove.key_with_a_subkey", L"Software\\q1440x\\c", L"HKCU { NoRemove Software { NoRemove q1440x { new { a } }" }, { "early.no_closing_brace.ForceRemove.key_with_a_subkey", L"Software\\q1440x\\c", L"HKCU { NoRemove Software { ForceRemove q1440x { new { a } }" }, { "early.no_closing_brace.key_with_a_subkey_and_values", L"Software\\q1440x\\c;Software\\q1440x!V;Software\\q1440x=old", L"HKCU { NoRemove Software { q1440x { new { a } }" }, { "early.no_closing_brace.value.key_with_a_subkey_and_values", L"Software\\q1440x\\c;Software\\q1440x!V;Software\\q1440x=old", L"HKCU { NoRemove Software { q1440x = s 'n' { val V = s 'new' new { a } }" }, { "early.backslash_in_a_later_name.key_with_a_subkey_and_values", L"q1440a\\c;q1440a!V;q1440a=old", L"HKCU { q1440a { } 'b\\c' { } }" }, { "early.backslash_in_a_later_name.with_a_child.key_with_a_subkey_and_values", L"q1440a\\c;q1440a!V;q1440a=old", L"HKCU { q1440a { new { a } } 'b\\c' { } }" }, { "early.wrong_type_later.key_with_a_subkey_and_values", L"Software\\q1440x\\c;Software\\q1440x!V;Software\\q1440x=old", L"HKCU { NoRemove Software { q1440x = s 'n' { val V = s 'new' new { a } bad = q 'x' } } }" }, { "early.no_closing_brace.NoRemove.key_with_a_subkey_and_values", L"Software\\q1440x\\c;Software\\q1440x!V;Software\\q1440x=old", L"HKCU { NoRemove Software { NoRemove q1440x { new { a } }" }, { "early.no_closing_brace.ForceRemove.key_with_a_subkey_and_values", L"Software\\q1440x\\c;Software\\q1440x!V;Software\\q1440x=old", L"HKCU { NoRemove Software { ForceRemove q1440x { new { a } }" }, { "early.no_closing_brace.key_was_missing", L"Software", L"HKCU { NoRemove Software { q1440x { new { a } }" }, { "early.no_closing_brace.value.key_was_missing", L"Software", L"HKCU { NoRemove Software { q1440x = s 'n' { val V = s 'new' new { a } }" }, { "early.backslash_in_a_later_name.key_was_missing", L"Software", L"HKCU { q1440a { } 'b\\c' { } }" }, { "early.backslash_in_a_later_name.with_a_child.key_was_missing", L"Software", L"HKCU { q1440a { new { a } } 'b\\c' { } }" }, { "early.wrong_type_later.key_was_missing", L"Software", L"HKCU { NoRemove Software { q1440x = s 'n' { val V = s 'new' new { a } bad = q 'x' } } }" }, { "early.no_closing_brace.NoRemove.key_was_missing", L"Software", L"HKCU { NoRemove Software { NoRemove q1440x { new { a } }" }, { "early.no_closing_brace.ForceRemove.key_was_missing", L"Software", L"HKCU { NoRemove Software { ForceRemove q1440x { new { a } }" },
        { "HKLM_and_HKCU_names.unknown_root", L"Software", L"HKXX { NoRemove Software { q1440x { } } }" }, { "no_closing_brace", L"Software", L"HKCU { NoRemove Software { q1440x { }" } };
    int i, u, f; CoInitialize(NULL);
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) for (u = 0; u < 2; u++) if (arg == (!strncmp(c[i].n, "early.", 6) ? 1 : !strncmp(c[i].n, "guid.", 5) ? 2 : 0) && CASE("%s.%s", u ? "StringUnregister" : "StringRegister", c[i].n)) {
        char o[1200] = "", b[600] = ""; LONGLONG ret; DWORD x; void *r = registrar(); if (!r) { SKIPROW("no_registrar"); continue; } if (!redirect()) { redirect_end(); SKIPROW("the_roots_cannot_be_redirected"); continue; }
        prepare(!u && (!strncmp(c[i].n, "brace.", 6) || !strncmp(c[i].n, "guid.", 5)) ? L"Software" : c[i].prep); dump(b_own, NULL, b, sizeof b, 0); CALL(M1(r, u ? 10 : 9, c[i].s)); ret = g_ret; x = g_exc; dump(b_own, NULL, o, sizeof o, 0); redirect_end(); g_ret = ret; g_exc = x; ROWST("%s before %s", !strcmp(o, b) ? "the_same_as" : o, b);
    }
    if (arg) return;
    for (f = 0; f < 4; f++) for (u = 0; u < 2; u++) if (CASE("%s.%s", u ? "FileUnregister" : "FileRegister", f == 0 ? "ordinary" : f == 1 ? "NUL_inside_a_quoted_name" : f == 2 ? "NUL_inside_a_quoted_name.UTF-16" : "NUL_between_two_blocks")) {
        static const char t0[] = "HKCU { NoRemove Software { 'q1440\0x' { } q1440y { } } }", t1[] = "HKCU { NoRemove Software { 'q1440x' { } q1440y { } } }", t3[] = "HKCU { NoRemove Software { 'q1440x' { } \0 q1440y { } } }"; WCHAR p[MAX_PATH]; BSTR bs; char o[600] = "", b[400] = ""; LONGLONG ret; DWORD x, n; HANDLE h; void *r = registrar(); if (!r) { SKIPROW("no_registrar"); continue; } if (!redirect()) { redirect_end(); SKIPROW("the_roots_cannot_be_redirected"); continue; }
        path_in(p, L"s.rgs"); h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); if (f == 2) { WCHAR w[100]; int j; for (j = 0; j < (int)sizeof t0 - 1; j++) w[j] = (BYTE)t0[j]; WriteFile(h, "\xFF\xFE", 2, &n, NULL); WriteFile(h, w, (sizeof t0 - 1) * 2, &n, NULL); } else if (f == 1) WriteFile(h, t0, sizeof t0 - 1, &n, NULL); else if (f == 0) WriteFile(h, t1, sizeof t1 - 1, &n, NULL); else WriteFile(h, t3, sizeof t3 - 1, &n, NULL); CloseHandle(h);
        prepare(L"Software\\q1440;Software\\q1440x;Software\\q1440y"); if (!u) { RegDeleteTreeW(b_own, L"Software"); mkkey(b_own, L"Software", NULL, NULL); } dump(b_own, NULL, b, sizeof b, 0); bs = SysAllocString(p); CALL(M1(r, u ? 8 : 7, bs)); ret = g_ret; x = g_exc; dump(b_own, NULL, o, sizeof o, 0); redirect_end(); g_ret = ret; g_exc = x; ROWST("%s before %s", !strcmp(o, b) ? "the_same_as" : o, b);
    }
}

/* 246, fourth addition (c): what AddReplacement puts in, and when */
static void grp_replace(int arg)
{
    static const struct { const char *n; const WCHAR *v; } v[] = { { "plain", L"plain" }, { "it''s", L"it''s" }, { "it's", L"it's" }, { "two_words", L"two words" }, { "GUID", G }, { "{_c_}", L"{ c }" }, { "nothing", L"" }, { "x'_y_=_s_'z", L"x' y = s 'z" }, { "percent_inside", L"a%b" }, { "another_name", L"%L%" }, { "backslash", L"a\\b" } }; static const struct { const char *n; const WCHAR *s; } f[] = { { "quoted_value", L"HKCU { NoRemove Software { q1440x = s '%K%' } }" }, { "quoted_value.text_around", L"HKCU { NoRemove Software { q1440x = s 'a%K%b' } }" }, { "unquoted_value", L"HKCU { NoRemove Software { q1440x = s %K% } }" }, { "unquoted_name", L"HKCU { NoRemove Software { %K% { q } } }" }, { "unquoted_name_and_brace", L"HKCU { NoRemove Software { %K%{ q } } }" }, { "quoted_name", L"HKCU { NoRemove Software { '%K%' { q } } }" } }; int i, k; (void)arg; CoInitialize(NULL);
    for (k = 0; k < 6; k++) for (i = 0; i < 11 + 5 * !k; i++) if (CASE("AddReplacement.%s.%s", f[k].n, i < 11 ? v[i].n : i == 11 ? "never_added" : i == 12 ? "two_percent_signs" : i == 13 ? "name_in_small_letters" : i == 14 ? "added_twice" : "added_and_cleared")) {
        char o[600] = ""; LONGLONG ret; DWORD x; HRESULT a1; void *r = registrar(); HRESULT (WINAPI *add)(void *, const WCHAR *, const WCHAR *); if (!r) { SKIPROW("no_registrar"); continue; } if (!redirect()) { redirect_end(); SKIPROW("the_roots_cannot_be_redirected"); continue; } prepare(L"Software"); *(void **)&add = (*(void ***)r)[3];
        a1 = add(r, L"K", i < 11 ? v[i].v : L"plain"); add(r, L"L", L"other"); if (i == 14) SAY("the_second=%08lX ", (DWORD)add(r, L"K", L"later")); if (i == 15) SAY("Clear=%08lX ", (DWORD)((HRESULT (WINAPI *)(void *))(*(void ***)r)[4])(r)); CALL(M1(r, 9, i == 11 ? L"HKCU { NoRemove Software { q1440x = s '%UNKNOWN%' } }" : i == 12 ? L"HKCU { NoRemove Software { q1440x = s '%%' } }" : i == 13 ? L"HKCU { NoRemove Software { q1440x = s '%k%' } }" : f[k].s)); ret = g_ret; x = g_exc; dump(b_own, NULL, o, sizeof o, 0); redirect_end(); g_ret = ret; g_exc = x; ROWST("Add=%08lX %s", (DWORD)a1, o);
    }
}

/* ==== 248 ==== */
#define SC L"Software\\Microsoft\\SystemCertificates"
#define SV L"SOFTWARE\\Microsoft\\Cryptography\\Services\\q1440u\\SystemCertificates"
static void privilege(const WCHAR *n) { HANDLE t; TOKEN_PRIVILEGES p; OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t); p.PrivilegeCount = 1; LookupPrivilegeValueW(NULL, n, &p.Privileges[0].Luid); p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED; AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL); CloseHandle(t); }
static void c_make(void)
{
    static const WCHAR *const mk[] = { L"\\My\\Certificates", L"\\q1440a\\Certificates", L"\\q1440a\\PhysicalStores\\p\\sub", L"\\q1440a\\PhysicalStores\\r", L"\\q1440b\\PhysicalStores\\p" }; WCHAR p[200]; int i;
    for (i = 0; i < 5; i++) { _snwprintf(p, 200, SC L"%ls", mk[i]); mkkey(HKEY_CURRENT_USER, p, NULL, NULL); }
}
static void c_look(char *o, size_t size) { size_t z; ADD("My"); { HKEY k; ADD("=%s", RegOpenKeyExW(HKEY_CURRENT_USER, SC L"\\My", 0, KEY_READ, &k) ? "GONE" : "there"); } ADD(" q1440a"); dump(HKEY_CURRENT_USER, SC L"\\q1440a", o, size, 0); ADD(" q1440b"); dump(HKEY_CURRENT_USER, SC L"\\q1440b", o, size, 0); }
static void c_clean(void) { RegDeleteTreeW(HKEY_CURRENT_USER, SC L"\\q1440a"); RegDeleteKeyW(HKEY_CURRENT_USER, SC L"\\q1440a"); RegDeleteTreeW(HKEY_CURRENT_USER, SC L"\\q1440b"); RegDeleteKeyW(HKEY_CURRENT_USER, SC L"\\q1440b"); }
static const char *shown(const WCHAR *w) { static char t[4][80]; static int k; char *r = t[k++ & 3]; int i; if (!w) return "NULL"; if (!*w) return "empty"; for (i = 0; w[i] && i < 79; i++) r[i] = w[i] == L'\\' ? '-' : (char)w[i]; r[i] = 0; return r; }
static void grp_cert(int arg)
{
    static const struct { const WCHAR *sys, *name; } ph[] = { { L"q1440a", L"p" }, { L"q1440a", L"\\" }, { L"q1440a", L"p\\" }, { L"q1440a", L"\\p" }, { L"q1440a", L"p\\sub" }, { L"q1440a", L"a\\b" }, { L"q1440a", L"" }, { L"q1440a", NULL }, { L"q1440a", L".." }, { L"q1440a", L"missing" }, { L"\\", L"p" }, { L"q1440a\\", L"p" }, { L"\\q1440a", L"p" }, { L"", L"p" }, { NULL, L"p" }, { L"q1440a\\PhysicalStores", L"p" }, { L"missing", L"p" } };
    static const WCHAR *const op[] = { L"q1440a\\p", L"q1440a\\", L"q1440a\\p\\", L"q1440a\\p\\sub", L"\\p", L"q1440a", L"q1440a\\missing", L"\\" }, *const us[] = { L"q1440u\\My", L"q1440u", L"q1440u\\", L"\\My", L"q1440u\\My\\x", L"q1440u\\My\\", L"q1440u\\missing", L"\\", L"My" }; int i, f, s; (void)arg;
    if (!throwaway()) { INFO("cert", "not_on_a_throw_away_machine"); return; }
    for (i = 0; i < 17; i++) if (CASE("CertUnregisterPhysicalStore.%s.name_%s", shown(ph[i].sys), shown(ph[i].name))) { char o[900] = "", b[900] = ""; LONGLONG r; DWORD e, x; c_clean(); c_make(); c_look(b, sizeof b); CALL(CertUnregisterPhysicalStore(ph[i].sys, CERT_SYSTEM_STORE_CURRENT_USER, ph[i].name)); r = g_ret; e = g_err; x = g_exc; c_look(o, sizeof o); c_clean(); g_ret = r; g_err = e; g_exc = x; ROW("%s", !strcmp(o, b) ? "nothing_deleted" : o); }
    for (i = 0; i < 8; i++) if (CASE("CertOpenStore.PHYSICAL_W.DELETE.%s", shown(op[i]))) { char o[900] = "", b[900] = ""; LONGLONG r; DWORD e, x; c_clean(); c_make(); c_look(b, sizeof b); PCALL(CertOpenStore(CERT_STORE_PROV_PHYSICAL_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_DELETE_FLAG, op[i])); r = g_ret != 0; e = g_err; x = g_exc; c_look(o, sizeof o); c_clean(); g_ret = r; g_err = e; g_exc = x; ROW("%s", !strcmp(o, b) ? "nothing_deleted" : o); }
    privilege(L"SeBackupPrivilege"); privilege(L"SeRestorePrivilege");
    for (s = 0; s < 2; s++) for (f = 0; f < 2; f++) for (i = 0; i < 9; i++) if (CASE("%s.%s.%s", f ? "CertOpenStore.SYSTEM_W.DELETE" : "CertUnregisterSystemStore", s ? "SERVICES" : "USERS", shown(us[i]))) {
        char o[900] = "", b[900] = ""; LONGLONG r; DWORD e, x, fl = (s ? CERT_SYSTEM_STORE_SERVICES : CERT_SYSTEM_STORE_USERS) | CERT_STORE_DELETE_FLAG; LONG le = 0; WCHAR hv[MAX_PATH]; HKEY k, root = s ? HKEY_LOCAL_MACHINE : HKEY_USERS; const WCHAR *at = s ? SV : L"q1440u\\" SC; static int n; WCHAR nm[30], p[200];
        if (!s) { mkkey(HKEY_CURRENT_USER, L"Software\\q1440h", NULL, NULL); _snwprintf(nm, 30, L"hive%d_%lu", ++n, GetTickCount()); path_in(hv, nm); RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\q1440h", 0, KEY_READ, &k); le = RegSaveKeyW(k, hv, NULL); RegCloseKey(k); if (!le) le = RegLoadKeyW(HKEY_USERS, L"q1440u", hv); if (le) { SAY("hive_error_%ld", le); SKIPROW(o); continue; } }
        _snwprintf(p, 200, L"%ls\\My\\Certificates", at); mkkey(root, p, NULL, NULL); _snwprintf(p, 200, L"%ls\\My\\x", at); mkkey(root, p, NULL, NULL); _snwprintf(p, 200, L"%ls\\q1440s", at); mkkey(root, p, NULL, NULL); dump(root, s ? L"SOFTWARE\\Microsoft\\Cryptography\\Services\\q1440u" : L"q1440u", b, sizeof b, 0);
        if (f) PCALL(CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, fl, us[i])); else CALL(CertUnregisterSystemStore(us[i], fl)); r = g_ret != 0; e = g_err; x = g_exc; dump(root, s ? L"SOFTWARE\\Microsoft\\Cryptography\\Services\\q1440u" : L"q1440u", o, sizeof o, 0);
        if (s) { RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography\\Services\\q1440u"); RegDeleteKeyW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography\\Services\\q1440u"); } else RegUnLoadKeyW(HKEY_USERS, L"q1440u");
        g_ret = r; g_err = e; g_exc = x; ROW("%s", !strcmp(o, b) ? "nothing_deleted" : o); if (f && r) NEXT_PROCESS();
    }
}

/* ==== 273 ==== */
#define ZIS L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
#define ZDOM ZIS L"\\ZoneMap\\Domains\\zone1440c.example"
static const GUID x_ex2 = { 0xF1E50292, 0xA795, 0x4117, { 0x8E, 0x09, 0x2B, 0x56, 0x0A, 0x72, 0xAC, 0x60 } };
static LONG link_to_itself(void)        /* HKCU ... Internet Settings\Zones; the real key waits as Zones_q1440 */
{
    PF(LONG, (WINAPI *rn))(HKEY, const WCHAR *, const WCHAR *) = GET(GetModuleHandleW(L"advapi32.dll"), "RegRenameKey"); PF(NTS, (WINAPI *qk))(HANDLE, int, void *, ULONG, ULONG *) = GET(g_nt, "NtQueryKey"); struct { ULONG n; WCHAR s[400]; } q; HKEY k; ULONG n; LONG e; WCHAR t[500];
    if (!rn || !qk || RegOpenKeyExW(HKEY_CURRENT_USER, ZIS, 0, KEY_ALL_ACCESS, &k)) return -1;
    memset(&q, 0, sizeof q); qk(k, 3, &q, sizeof q - 4, &n); q.s[q.n / 2] = 0; e = rn(k, L"Zones", L"Zones_q1440"); RegCloseKey(k); if (e) return e;
    _snwprintf(t, 500, L"%ls\\Zones", q.s); e = RegCreateKeyExW(HKEY_CURRENT_USER, ZIS L"\\Zones", 0, NULL, REG_OPTION_CREATE_LINK, KEY_WRITE | KEY_CREATE_LINK, NULL, &k, NULL); if (e) return e;
    e = RegSetValueExW(k, L"SymbolicLinkValue", 0, REG_LINK, (const BYTE *)t, (DWORD)wcslen(t) * 2); RegCloseKey(k); return e;
}
static void link_away(void)
{
    PF(LONG, (WINAPI *rn))(HKEY, const WCHAR *, const WCHAR *) = GET(GetModuleHandleW(L"advapi32.dll"), "RegRenameKey"); PF(NTS, (WINAPI *dk))(HANDLE) = GET(g_nt, "NtDeleteKey"); HKEY k;
    if (!RegOpenKeyExW(HKEY_CURRENT_USER, ZIS L"\\Zones", REG_OPTION_OPEN_LINK, DELETE | KEY_READ, &k)) { DWORD t = 0; if (!RegQueryValueExW(k, L"SymbolicLinkValue", NULL, &t, NULL, NULL) && t == REG_LINK) dk(k); RegCloseKey(k); }
    if (!RegOpenKeyExW(HKEY_CURRENT_USER, ZIS, 0, KEY_ALL_ACCESS, &k)) { HKEY z; if (!RegOpenKeyExW(k, L"Zones_q1440", 0, KEY_READ, &z)) { RegCloseKey(z); rn(k, L"Zones_q1440", L"Zones"); } RegCloseKey(k); }
}
static void grp_zone(int arg)
{
    static const char *const n[] = { "normal", "identification_level", "anonymous_level", "Zones_is_a_link_to_itself" }, *const fn[] = { "MapUrlToZone", "ProcessUrlAction_1400", "GetSecurityId", "MapUrlToZoneEx2" }, *const un[] = { "in_the_map", "not_in_the_map", "localhost", "file" };
    static const WCHAR *const u[] = { L"http://zone1440c.example/", L"http://other1440.example/", L"http://localhost/", L"file:///C:/x.htm" }; int i, f, j, late; (void)arg; if (!throwaway()) { INFO("zone", "not_on_a_throw_away_machine"); return; } link_away();
    for (i = 1; i < 4; i++) for (j = 0; j < 7; j++) if (CASE("RegOpenKeyEx.%s.%s", n[i], j == 0 ? "HKCU" : j == 1 ? "HKCU_Software" : j == 2 ? "HKCU_Internet_Settings" : j == 3 ? "HKCU_Zones" : j == 4 ? "HKLM_Internet_Settings" : j == 5 ? "HKCR_CLSID" : "RegOpenCurrentUser")) {
        static const WCHAR *const p[] = { L"", L"Software", ZIS, ZIS L"\\Zones", ZIS, L"CLSID", NULL }; HKEY k = NULL; BOOL im = TRUE; LONG le = 0; if (i == 3 && j != 3) { SKIPROW("only_Zones"); continue; } if (i == 3) le = link_to_itself(); else im = ImpersonateSelf(i == 1 ? SecurityIdentification : SecurityAnonymous);
        if (j == 6) CALL(RegOpenCurrentUser(KEY_READ, &k)); else CALL(RegOpenKeyExW(j == 4 ? HKEY_LOCAL_MACHINE : j == 5 ? HKEY_CLASSES_ROOT : HKEY_CURRENT_USER, p[j], 0, KEY_READ, &k)); RevertToSelf(); if (i == 3) link_away(); ROW("state=%d link=%ld key=%s", im, le, k ? "set" : "NULL"); NEXT_PROCESS();
    }
    for (late = 0; late < 2; late++) for (f = 0; f < 4; f++) for (i = 0; i < 4; i++) if (CASE("%s.%s%s", fn[f], n[i], late ? ".after_the_same_calls_as_the_user" : "")) {
        IInternetSecurityManager *m = NULL; HRESULT hc = 0; BOOL im = 1; LONG le = 0; char o[900] = ""; HKEY k; DWORD zone = 2; int pass; if (late && (i == 0 || i == 3)) { SKIPROW("only_the_tokens"); continue; }
        RegCreateKeyExW(HKEY_CURRENT_USER, ZDOM, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL); RegSetValueExW(k, L"http", 0, REG_DWORD, (BYTE *)&zone, 4); RegCloseKey(k); CoInitialize(NULL);
        for (pass = !late; pass < 2; pass++) {
            if (pass) { if (i == 1) im = ImpersonateSelf(SecurityIdentification); if (i == 2) im = ImpersonateSelf(SecurityAnonymous); if (i == 3) le = link_to_itself(); } o[0] = 0; if (!m) hc = CoInternetCreateSecurityManager(NULL, &m, 0);
            for (j = 0; j < 4 && m; j++) {
                DWORD z = 0x1440, pol = 0x55555555, cb = 200, fl = 0x1440, q; BYTE id[200]; HRESULT h;
                if (f == 0) { h = m->lpVtbl->MapUrlToZone(m, u[j], &z, 0); SAY(" %s=%08lX/%lX", un[j], (unsigned long)h, z); }
                if (f == 1) { h = m->lpVtbl->ProcessUrlAction(m, u[j], 0x1400, (BYTE *)&pol, 4, NULL, 0, PUAF_NOUI, 0); SAY(" %s=%08lX/%lX", un[j], (unsigned long)h, pol); }
                if (f == 2) { memset(id, 0, sizeof id); h = m->lpVtbl->GetSecurityId(m, u[j], id, (void *)&cb, 0); memcpy(&q, id + (cb >= 4 && cb <= 200 ? cb - 4 : 0), 4); SAY(" %s=%08lX/size_%lu_zone_%lX", un[j], (unsigned long)h, cb, FAILED(h) ? 0 : q); }
                if (f == 3) { IInternetSecurityManagerEx2 *m2 = NULL; IUri *iu = NULL; LPWSTR map = NULL; m->lpVtbl->QueryInterface(m, &x_ex2, (void **)&m2); CreateUri(u[j], Uri_CREATE_CANONICALIZE, 0, &iu); if (!m2) { SAY(" no_interface"); break; } h = m2->lpVtbl->MapUrlToZoneEx2(m2, iu, &z, 0, &map, &fl); SAY(" %s=%08lX/%lX_mapped_%s_flags_%lX", un[j], (unsigned long)h, z, map ? "set" : "NULL", fl); m2->lpVtbl->Release(m2); }
            }
            if (pass) RevertToSelf();
        }
        if (i == 3) link_away(); RegDeleteTreeW(HKEY_CURRENT_USER, ZDOM); RegDeleteKeyW(HKEY_CURRENT_USER, ZDOM); g_ret = hc; g_exc = 0; ROWST("(create) state=%d link=%ld%s", im, le, o); NEXT_PROCESS();
    }
}

/* ==== the lines of our tests ==== */
static void grp_decode(int arg)
{
    static const DWORD enc[] = { X509_ASN_ENCODING, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, PKCS_7_ASN_ENCODING, 0 }, len[] = { 8, 1, 0 }; static const char *const en[] = { "X509", "X509_PKCS7", "PKCS7", "0" }, *const fn[] = { "CryptDecodeObject", "CryptDecodeObjectEx.ALLOC", "CryptDecodeObjectEx" }; int e, t, l, f; (void)arg;
    for (f = 0; f < 3; f++) for (e = 0; e < 4; e++) for (l = 0; l < 3; l++) for (t = 1; t < 9; t++) if (CASE("%s.%s.type_%d.NULL.length_%lu", fn[f], en[e], t, len[l])) { DWORD size = 0; BYTE *buf = NULL; if (e == 3 && t > 2) { SKIPROW("only_two_types"); continue; } if (f == 0) CALL(CryptDecodeObject(enc[e], (LPCSTR)(ULONG_PTR)t, NULL, len[l], 0, NULL, &size)); else CALL(CryptDecodeObjectEx(enc[e], (LPCSTR)(ULONG_PTR)t, NULL, len[l], f == 1 ? CRYPT_DECODE_ALLOC_FLAG : 0, NULL, f == 1 ? (void *)&buf : NULL, &size)); g_ret = g_ret != 0; ROW("last_error=%08lX size=%lu", g_exc ? 0 : g_err, size); }
}
static BOOL zone_info(const WCHAR *key, DYNAMIC_TIME_ZONE_INFORMATION *d) { DWORD i; for (i = 0; !EnumDynamicTimeZoneInformation(i, d); i++) if (!wcscmp(d->TimeZoneKeyName, key)) return TRUE; return FALSE; }
static void grp_year(int arg)
{
    static const WCHAR *const zn[] = { L"W. Europe Standard Time", L"Eastern Standard Time", L"Tokyo Standard Time" }; static const char *const zt[] = { "W_Europe", "Eastern", "Tokyo" }, *const hn[] = { "NULL_with_the_zone_set", "zone_given", "zone_given.DynamicDaylightTimeDisabled" }; static const int yr[] = { 1601, 1900, 1975, 1980, 1995, 1996, 2005, 2006, 2007, 2024, 2026, 2045, 0 }; int z, y, h; DYNAMIC_TIME_ZONE_INFORMATION old, now, d; (void)arg;
    GetDynamicTimeZoneInformation(&old); privilege(L"SeTimeZonePrivilege");
    for (z = 0; z < 3; z++) for (h = 0; h < 3; h++) for (y = 0; y < 13; y++) if (CASE("GetTimeZoneInformationForYear.%s.%s.%d", zt[z], hn[h], yr[y])) {
        TIME_ZONE_INFORMATION t; int set = 0; memset(&t, 0, sizeof t); if (!zone_info(zn[z], &d)) { SKIPROW("zone_not_found"); continue; } if (h == 2) d.DynamicDaylightTimeDisabled = TRUE; if (h == 0) { if (!throwaway()) { SKIPROW("not_on_a_throw_away_machine"); continue; } SetDynamicTimeZoneInformation(&d); GetDynamicTimeZoneInformation(&now); set = !wcscmp(now.TimeZoneKeyName, zn[z]); }
        CALL(GetTimeZoneInformationForYear((USHORT)yr[y], h ? &d : NULL, &t)); ROW("%sBias=%ld StandardBias=%ld DaylightBias=%ld DaylightDate=%u.%u.%u_%02u:%02u StandardDate=%u.%u.%u_%02u:%02u years=%u,%u name=%d", h ? "" : set ? "zone_is_set " : "ZONE_NOT_SET ", t.Bias, t.StandardBias, t.DaylightBias, t.DaylightDate.wMonth, t.DaylightDate.wDay, t.DaylightDate.wDayOfWeek, t.DaylightDate.wHour, t.DaylightDate.wMinute, t.StandardDate.wMonth, t.StandardDate.wDay, t.StandardDate.wDayOfWeek, t.StandardDate.wHour, t.StandardDate.wMinute, t.DaylightDate.wYear, t.StandardDate.wYear, !wcscmp(t.StandardName, zn[z]));
        if (h == 0) SetDynamicTimeZoneInformation(&old);
    }
}
static const Group groups[] = { { "script4", grp_script, 2, 0, 15000 }, { "replace", grp_replace, 0, 0, 25000 } };
static const Group groups_run20[] = { { "script3", grp_script, 1, 0, 15000 } };
static const Group groups_run18[] = { { "keys3_env", grp_env, 0, 0, 5000 }, { "fixed", grp_fixed, 0, 0, 12000 }, { "script", grp_script, 0, 0, 10000 }, { "cert", grp_cert, 0, 0, 15000 }, { "zone", grp_zone, 0, 0, 22000 }, { "decode", grp_decode, 0, 0, 5000 }, { "year", grp_year, 0, 0, 10000 } };
int main(int argc, char **argv) { (void)groups_run18; (void)groups_run20; (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440keys3"); }
