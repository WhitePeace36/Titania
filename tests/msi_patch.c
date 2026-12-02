/* Windows Installer transforms and patches, with fixtures from tests/make_msp.py (an independent writer of
 * compound files, tables, transforms and summary information):
 *   MsiDatabaseApplyTransform (rows updated, added and deleted, a new table with a binary stream, error
 *   conditions), MsiOpenDatabase(MSIDBOPEN_PATCHFILE), TRANSFORMS at install (validation, registration),
 *   PATCH= at install, MsiApplyPatch / MsiApplyMultiplePatches / MsiRemovePatches on an installed product,
 *   registered patches applied again in maintenance and by MsiOpenPackage, MsiGetPatchInfo(Ex),
 *   MsiEnumPatches(Ex), MsiDetermineApplicablePatches, MsiDeterminePatchSequence, msiexec /p /update /uninstall. */
#define _WIN32_WINNT 0x0A00
#define _WIN32_MSI 500
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <msi.h>
#include <msiquery.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKR(e, v) do { UINT r_ = (UINT)(e); if (r_ != (UINT)(v)) { printf("FAIL line %d: %s = %u, expected %u\n", __LINE__, #e, r_, (UINT)(v)); fails++; } } while (0)

#define PRODUCT "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9F0101}"
#define PATCH1  "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9FA001}"
#define PATCH2  "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9FA002}"

static char dir[MAX_PATH], base[MAX_PATH], xform[MAX_PATH], wrongxf[MAX_PATH], patch1[MAX_PATH], patch2[MAX_PATH], other[MAX_PATH];

static void fixture(char *out, const char *name) { snprintf(out, MAX_PATH, "%s\\%s", dir, name); }

/* the installed file (an Intel package: Program Files (x86) on 64-bit Windows) */
static BOOL installed_text(const char *name, char *buf, int n)
{
    static const char *const roots[] = { "C:\\Program Files (x86)\\Titania Patch Test\\", "C:\\Program Files\\Titania Patch Test\\" };
    buf[0] = 0;
    for (int i = 0; i < 2; i++) {
        char p[MAX_PATH];
        snprintf(p, sizeof p, "%s%s", roots[i], name);
        FILE *f = fopen(p, "rb");
        if (!f) continue;
        int got = (int)fread(buf, 1, n - 1, f);
        buf[got < 0 ? 0 : got] = 0;
        fclose(f);
        return TRUE;
    }
    return FALSE;
}
static BOOL text_is(const char *name, const char *want)
{
    char b[256];
    if (!installed_text(name, b, sizeof b)) return want == NULL;
    return want && !strcmp(b, want);
}
static int fetch_str(MSIHANDLE db, const char *q, char *out, DWORD n)
{
    MSIHANDLE v, r;
    out[0] = 0;
    if (MsiDatabaseOpenViewA(db, q, &v)) return -1;
    int got = 0;
    if (!MsiViewExecute(v, 0) && !MsiViewFetch(v, &r)) { DWORD k = n; MsiRecordGetStringA(r, 1, out, &k); MsiCloseHandle(r); got = 1; }
    MsiViewClose(v);
    MsiCloseHandle(v);
    return got;
}
static void remove_product(void)
{
    if (MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_DEFAULT) MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT);
}

/* ------------------------------------------------------------------ MsiDatabaseApplyTransform */

static void test_apply_transform(void)
{
    MSIHANDLE db;
    char b[256];
    CHECKR(MsiOpenDatabaseA(base, MSIDBOPEN_READONLY, &db), 0);
    CHECKR(MsiDatabaseApplyTransformA(db, xform, 0), 0);
    CHECK(fetch_str(db, "SELECT `Value` FROM `Property` WHERE `Property` = 'PROPA'", b, sizeof b) == 1 && !strcmp(b, "transformed"));   /* masked update */
    CHECK(fetch_str(db, "SELECT `Value` FROM `Property` WHERE `Property` = 'NEWPROP'", b, sizeof b) == 1 && !strcmp(b, "1"));            /* added row */
    CHECK(fetch_str(db, "SELECT `Value` FROM `Property` WHERE `Property` = 'DELME'", b, sizeof b) == 0);                                 /* deleted row */
    CHECK(fetch_str(db, "SELECT `Value` FROM `Property` WHERE `Property` = 'ProductCode'", b, sizeof b) == 1 && !strcmp(b, PRODUCT));    /* untouched */
    /* a new table: _Tables and _Columns, its row's binary data from a stream of the transform */
    CHECK(MsiDatabaseIsTablePersistentA(db, "TtExtra") == MSICONDITION_TRUE);
    {
        MSIHANDLE v, r;
        char data[64] = { 0 };
        DWORD n = sizeof data;
        CHECKR(MsiDatabaseOpenViewA(db, "SELECT `Key`, `Data` FROM `TtExtra`", &v), 0);
        CHECKR(MsiViewExecute(v, 0), 0);
        CHECKR(MsiViewFetch(v, &r), 0);
        CHECKR(MsiRecordReadStream(r, 2, data, &n), 0);
        CHECK(n == 11 && !memcmp(data, "binary data", 11));
        MsiCloseHandle(r);
        CHECKR(MsiViewFetch(v, &r), ERROR_NO_MORE_ITEMS);
        MsiViewClose(v);
        MsiCloseHandle(v);
    }
    /* the same transform again: rows and the table it adds exist, the row it deletes is gone */
    CHECKR(MsiDatabaseApplyTransformA(db, xform, 0), ERROR_INSTALL_TRANSFORM_FAILURE);
    CHECKR(MsiDatabaseApplyTransformA(db, xform, MSITRANSFORM_ERROR_ADDEXISTINGROW | MSITRANSFORM_ERROR_DELMISSINGROW | MSITRANSFORM_ERROR_ADDEXISTINGTABLE), 0);
    CHECKR(MsiDatabaseApplyTransformA(db, xform, MSITRANSFORM_ERROR_ADDEXISTINGROW | MSITRANSFORM_ERROR_DELMISSINGROW), ERROR_INSTALL_TRANSFORM_FAILURE);
    /* a transform for another product: the API does not validate */
    CHECKR(MsiDatabaseApplyTransformA(db, wrongxf, 0x3F), 0);
    /* misuse */
    CHECKR(MsiDatabaseApplyTransformA(db, base, 0), ERROR_INSTALL_TRANSFORM_FAILURE);     /* a package, not a transform */
    CHECKR(MsiDatabaseApplyTransformA(db, patch1, 0), ERROR_INSTALL_TRANSFORM_FAILURE);   /* a patch */
    snprintf(b, sizeof b, "%s\\nosuch.mst", dir);
    CHECKR(MsiDatabaseApplyTransformA(db, b, 0), ERROR_OPEN_FAILED);
    CHECKR(MsiDatabaseApplyTransformA(db, NULL, 0), ERROR_INVALID_PARAMETER);
    CHECKR(MsiDatabaseApplyTransformA(db, "", 0), ERROR_INVALID_PARAMETER);
    CHECKR(MsiDatabaseApplyTransformA(0, xform, 0), ERROR_INVALID_HANDLE);
    CHECKR(MsiDatabaseApplyTransformA(0xdead, xform, 0), ERROR_INVALID_HANDLE);
    {
        WCHAR w[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, xform, -1, w, MAX_PATH);
        MSIHANDLE db2;
        CHECKR(MsiOpenDatabaseA(base, MSIDBOPEN_READONLY, &db2), 0);
        CHECKR(MsiDatabaseApplyTransformW(db2, w, 0), 0);
        CHECK(fetch_str(db2, "SELECT `Value` FROM `Property` WHERE `Property` = 'PROPA'", b, sizeof b) == 1 && !strcmp(b, "transformed"));
        MsiCloseHandle(db2);
    }
    MsiCloseHandle(db);
    /* the package file is unchanged (read-only database) */
    CHECKR(MsiOpenDatabaseA(base, MSIDBOPEN_READONLY, &db), 0);
    CHECK(fetch_str(db, "SELECT `Value` FROM `Property` WHERE `Property` = 'PROPA'", b, sizeof b) == 1 && !strcmp(b, "base"));
    MsiCloseHandle(db);
    /* MSIDBOPEN_PATCHFILE opens patches only */
    CHECKR(MsiOpenDatabaseA(patch1, MSIDBOPEN_READONLY + MSIDBOPEN_PATCHFILE, &db), 0);
    CHECK(fetch_str(db, "SELECT `Value` FROM `MsiPatchMetadata` WHERE `Property` = 'AllowRemoval'", b, sizeof b) == 1 && !strcmp(b, "1"));
    MsiCloseHandle(db);
    CHECKR(MsiOpenDatabaseA(base, MSIDBOPEN_READONLY + MSIDBOPEN_PATCHFILE, &db), ERROR_OPEN_FAILED);
}

/* ------------------------------------------------------------------ TRANSFORMS */

static void test_transforms_install(void)
{
    char b[256];
    DWORD n;
    remove_product();
    snprintf(b, sizeof b, "TRANSFORMS=\"%s\"", wrongxf);   /* validated against another product code */
    CHECKR(MsiInstallProductA(base, b), ERROR_INSTALL_TRANSFORM_FAILURE);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN);
    CHECKR(MsiInstallProductA(base, "TRANSFORMS=nosuch.mst"), ERROR_INSTALL_TRANSFORM_FAILURE);
    /* a transform relative to the package's folder */
    CHECKR(MsiInstallProductA(base, "TRANSFORMS=msp_xform.mst"), 0);
    n = sizeof b;
    CHECKR(MsiGetProductInfoA(PRODUCT, INSTALLPROPERTY_PRODUCTNAME, b, &n), 0);
    CHECK(!strcmp(b, "Titania Patch Test (transformed)"));
    n = sizeof b;
    CHECKR(MsiGetProductInfoA(PRODUCT, INSTALLPROPERTY_TRANSFORMS, b, &n), 0);
    CHECK(!_strnicmp(b, "C:\\windows\\Installer\\" PRODUCT "\\msp_xform.mst", 200));   /* cached with the product */
    CHECK(text_is("a.txt", "version 1\r\n"));
    /* maintenance applies the registered transform again: the product keeps its name */
    CHECKR(MsiReinstallProductA(PRODUCT, REINSTALLMODE_FILEOLDERVERSION | REINSTALLMODE_MACHINEDATA | REINSTALLMODE_USERDATA), 0);
    n = sizeof b;
    CHECKR(MsiGetProductInfoA(PRODUCT, INSTALLPROPERTY_PRODUCTNAME, b, &n), 0);
    CHECK(!strcmp(b, "Titania Patch Test (transformed)"));
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN && text_is("a.txt", NULL));
}

/* ------------------------------------------------------------------ patch queries */

static void check_patch_registered(const char *code, const char *uninstallable)
{
    char b[MAX_PATH];
    DWORD n = sizeof b;
    CHECKR(MsiGetPatchInfoExA(code, PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, "LocalPackage", b, &n), 0);
    CHECK(n == strlen(b) && !_strnicmp(b, "C:\\windows\\Installer\\", 21) && GetFileAttributesA(b) != INVALID_FILE_ATTRIBUTES);
    n = sizeof b;
    CHECKR(MsiGetPatchInfoExA(code, PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, "State", b, &n), 0);
    CHECK(!strcmp(b, "1"));
    n = sizeof b;
    CHECKR(MsiGetPatchInfoExA(code, PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, "Uninstallable", b, &n), 0);
    CHECK(!strcmp(b, uninstallable));
    n = sizeof b;
    CHECKR(MsiGetPatchInfoExA(code, PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, "Transforms", b, &n), 0);
    CHECK(!strcmp(b, ":T1;:#T1"));
    n = sizeof b;
    CHECKR(MsiGetPatchInfoExA(code, PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, "DisplayName", b, &n), 0);
    CHECK(!strncmp(b, "Titania test patch 1.0.", 23));
    n = sizeof b;
    CHECKR(MsiGetPatchInfoExA(code, PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, "InstallDate", b, &n), 0);
    CHECK(strlen(b) == 8);
    /* misuse */
    n = 2;
    CHECKR(MsiGetPatchInfoExA(code, PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, "LocalPackage", b, &n), ERROR_MORE_DATA);
    CHECK(n > 21);
    n = sizeof b;
    CHECKR(MsiGetPatchInfoExA(code, PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, "Bogus", b, &n), ERROR_UNKNOWN_PROPERTY);
    CHECKR(MsiGetPatchInfoExA(code, PRODUCT, NULL, MSIINSTALLCONTEXT_USERUNMANAGED, "LocalPackage", b, &n), ERROR_UNKNOWN_PRODUCT);
    CHECKR(MsiGetPatchInfoExA(code, PRODUCT, "S-1-5-18", MSIINSTALLCONTEXT_USERUNMANAGED, "LocalPackage", b, &n), ERROR_INVALID_PARAMETER);
    CHECKR(MsiGetPatchInfoExA(code, PRODUCT, "S-1-1-0", MSIINSTALLCONTEXT_MACHINE, "LocalPackage", b, &n), ERROR_INVALID_PARAMETER);
    CHECKR(MsiGetPatchInfoExA(code, PRODUCT, NULL, 3, "LocalPackage", b, &n), ERROR_INVALID_PARAMETER);
    CHECKR(MsiGetPatchInfoExA("{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9FA0FF}", PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, "LocalPackage", b, &n), ERROR_UNKNOWN_PATCH);
    CHECKR(MsiGetPatchInfoExA("nopatch", PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, "LocalPackage", b, &n), ERROR_INVALID_PARAMETER);
    CHECKR(MsiGetPatchInfoExA(code, PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, NULL, b, &n), ERROR_INVALID_PARAMETER);
    CHECKR(MsiGetPatchInfoExA(code, PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, "LocalPackage", b, NULL), ERROR_INVALID_PARAMETER);
    /* MsiGetPatchInfo: LocalPackage from whichever product has it */
    n = sizeof b;
    CHECKR(MsiGetPatchInfoA(code, "LocalPackage", b, &n), 0);
    CHECK(!_strnicmp(b, "C:\\windows\\Installer\\", 21));
    CHECKR(MsiGetPatchInfoA(code, "DisplayName", b, &n), ERROR_UNKNOWN_PROPERTY);
    CHECKR(MsiGetPatchInfoA(NULL, "LocalPackage", b, &n), ERROR_INVALID_PARAMETER);
    CHECKR(MsiGetPatchInfoA(code, "LocalPackage", b, NULL), ERROR_INVALID_PARAMETER);
    {
        WCHAR w[MAX_PATH], wc[64];
        DWORD k = MAX_PATH;
        MultiByteToWideChar(CP_ACP, 0, code, -1, wc, 64);
        CHECKR(MsiGetPatchInfoW(wc, L"LocalPackage", w, &k), 0);
        CHECK(k == wcslen(w) && !_wcsnicmp(w, L"C:\\windows\\Installer\\", 21));
    }
}

static void check_patch_gone(const char *code)
{
    char b[MAX_PATH];
    DWORD n = sizeof b;
    UINT r = MsiGetPatchInfoExA(code, PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, "LocalPackage", b, &n);
    CHECK(r == ERROR_UNKNOWN_PATCH || r == ERROR_UNKNOWN_PRODUCT);
    n = sizeof b;
    CHECKR(MsiGetPatchInfoA(code, "LocalPackage", b, &n), ERROR_UNKNOWN_PRODUCT);
}

/* ------------------------------------------------------------------ PATCH= */

static void test_patch_at_install(void)
{
    char b[512], local[MAX_PATH], tr[64], code[40];
    DWORD n;
    remove_product();
    snprintf(b, sizeof b, "PATCH=\"%s\"", other);   /* for another product */
    CHECKR(MsiInstallProductA(base, b), ERROR_PATCH_TARGET_NOT_FOUND);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN);
    snprintf(b, sizeof b, "PATCH=\"%s\"", base);    /* not a patch */
    CHECKR(MsiInstallProductA(base, b), ERROR_PATCH_PACKAGE_INVALID);
    CHECKR(MsiInstallProductA(base, "PATCH=nosuch.msp"), ERROR_PATCH_PACKAGE_OPEN_FAILED);
    snprintf(b, sizeof b, "PATCH=\"%s\"", patch1);
    CHECKR(MsiInstallProductA(base, b), 0);
    CHECK(text_is("a.txt", "version 2\r\n") && text_is("b.txt", "added by the patch\r\n"));
    check_patch_registered(PATCH1, "1");
    /* MsiEnumPatches */
    n = sizeof tr;
    CHECKR(MsiEnumPatchesA(PRODUCT, 0, code, tr, &n), 0);
    CHECK(!strcmp(code, PATCH1) && !strcmp(tr, ":T1;:#T1") && n == 8);
    n = sizeof tr;
    CHECKR(MsiEnumPatchesA(PRODUCT, 1, code, tr, &n), ERROR_NO_MORE_ITEMS);
    n = 3;
    CHECKR(MsiEnumPatchesA(PRODUCT, 0, code, tr, &n), ERROR_MORE_DATA);
    CHECK(n == 8);
    CHECKR(MsiEnumPatchesA(PRODUCT, 0, NULL, tr, &n), ERROR_INVALID_PARAMETER);
    CHECKR(MsiEnumPatchesA(PRODUCT, 0, code, NULL, &n), ERROR_INVALID_PARAMETER);
    CHECKR(MsiEnumPatchesA(PRODUCT, 0, code, tr, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(MsiEnumPatchesA("{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9F0199}", 0, code, tr, &n), ERROR_UNKNOWN_PRODUCT);
    CHECKR(MsiEnumPatchesA("bogus", 0, code, tr, &n), ERROR_INVALID_PARAMETER);
    /* MsiEnumPatchesEx */
    {
        char target[40], sid[128];
        MSIINSTALLCONTEXT ctx = 0;
        DWORD sl = sizeof sid;
        CHECKR(MsiEnumPatchesExA(PRODUCT, NULL, MSIINSTALLCONTEXT_ALL, MSIPATCHSTATE_APPLIED, 0, code, target, &ctx, sid, &sl), 0);
        CHECK(!strcmp(code, PATCH1) && !strcmp(target, PRODUCT) && ctx == MSIINSTALLCONTEXT_MACHINE && sl == 0 && !sid[0]);
        CHECKR(MsiEnumPatchesExA(NULL, NULL, MSIINSTALLCONTEXT_MACHINE, MSIPATCHSTATE_ALL, 0, code, target, &ctx, NULL, NULL), 0);
        CHECK(!strcmp(code, PATCH1));
        CHECKR(MsiEnumPatchesExA(PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, MSIPATCHSTATE_APPLIED, 1, code, target, &ctx, NULL, NULL), ERROR_NO_MORE_ITEMS);
        CHECKR(MsiEnumPatchesExA(PRODUCT, NULL, MSIINSTALLCONTEXT_USERUNMANAGED, MSIPATCHSTATE_APPLIED, 0, code, target, &ctx, NULL, NULL), ERROR_NO_MORE_ITEMS);
        CHECKR(MsiEnumPatchesExA(PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, MSIPATCHSTATE_SUPERSEDED, 0, code, target, &ctx, NULL, NULL), ERROR_NO_MORE_ITEMS);
        CHECKR(MsiEnumPatchesExA(PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, 0, 0, code, target, &ctx, NULL, NULL), ERROR_INVALID_PARAMETER);
        CHECKR(MsiEnumPatchesExA(PRODUCT, NULL, 0, MSIPATCHSTATE_APPLIED, 0, code, target, &ctx, NULL, NULL), ERROR_INVALID_PARAMETER);
        CHECKR(MsiEnumPatchesExA(PRODUCT, "S-1-1-0", MSIINSTALLCONTEXT_MACHINE, MSIPATCHSTATE_APPLIED, 0, code, target, &ctx, NULL, NULL), ERROR_INVALID_PARAMETER);
        CHECKR(MsiEnumPatchesExA(PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, MSIPATCHSTATE_APPLIED, 0, code, target, &ctx, sid, NULL), ERROR_INVALID_PARAMETER);
        CHECKR(MsiEnumPatchesExA("bogus", NULL, MSIINSTALLCONTEXT_MACHINE, MSIPATCHSTATE_APPLIED, 0, code, target, &ctx, NULL, NULL), ERROR_INVALID_PARAMETER);
    }
    n = sizeof local;
    CHECKR(MsiGetPatchInfoA(PATCH1, "LocalPackage", local, &n), 0);
    /* removing the product removes the patch's registration and its cached package */
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    CHECK(text_is("a.txt", NULL) && text_is("b.txt", NULL));
    check_patch_gone(PATCH1);
    CHECK(GetFileAttributesA(local) == INVALID_FILE_ATTRIBUTES);
}

/* ------------------------------------------------------------------ MsiApplyPatch / MsiRemovePatches */

static void test_apply_patch(void)
{
    char b[512];
    DWORD n;
    MSIHANDLE pkg, db;
    remove_product();
    CHECKR(MsiApplyPatchA(patch1, NULL, INSTALLTYPE_DEFAULT, NULL), ERROR_PATCH_TARGET_NOT_FOUND);   /* not installed */
    CHECKR(MsiInstallProductA(base, NULL), 0);
    CHECK(text_is("a.txt", "version 1\r\n") && text_is("b.txt", NULL));
    /* misuse */
    CHECKR(MsiApplyPatchA(NULL, NULL, INSTALLTYPE_DEFAULT, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(MsiApplyPatchA("", NULL, INSTALLTYPE_DEFAULT, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(MsiApplyPatchA(other, NULL, INSTALLTYPE_DEFAULT, NULL), ERROR_PATCH_TARGET_NOT_FOUND);
    CHECKR(MsiApplyPatchA(base, NULL, INSTALLTYPE_DEFAULT, NULL), ERROR_PATCH_PACKAGE_INVALID);
    snprintf(b, sizeof b, "%s\\nosuch.msp", dir);
    CHECKR(MsiApplyPatchA(b, NULL, INSTALLTYPE_DEFAULT, NULL), ERROR_PATCH_PACKAGE_OPEN_FAILED);
    CHECKR(MsiApplyPatchA(patch1, "bogus", INSTALLTYPE_SINGLE_INSTANCE, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(MsiApplyPatchA(patch1, NULL, 7, NULL), ERROR_INVALID_PARAMETER);
    CHECK(text_is("a.txt", "version 1\r\n"));
    /* MsiDeterminePatchSequence before: the patch applies, the other one does not */
    {
        MSIPATCHSEQUENCEINFOA s[2] = { { patch1, MSIPATCH_DATATYPE_PATCHFILE, 99, 99 }, { other, MSIPATCH_DATATYPE_PATCHFILE, 99, 99 } };
        CHECKR(MsiDeterminePatchSequenceA(PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, 2, s), 0);
        CHECK(s[0].dwOrder == 0 && s[0].uStatus == 0 && s[1].dwOrder == (DWORD)-1 && s[1].uStatus == ERROR_PATCH_TARGET_NOT_FOUND);
        CHECKR(MsiDeterminePatchSequenceA(PRODUCT, NULL, MSIINSTALLCONTEXT_USERUNMANAGED, 2, s), ERROR_UNKNOWN_PRODUCT);
        CHECKR(MsiDeterminePatchSequenceA(PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, 0, s), ERROR_INVALID_PARAMETER);
        CHECKR(MsiDeterminePatchSequenceA(PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, 2, NULL), ERROR_INVALID_PARAMETER);
        CHECKR(MsiDeterminePatchSequenceA("bogus", NULL, MSIINSTALLCONTEXT_MACHINE, 2, s), ERROR_INVALID_PARAMETER);
    }
    CHECKR(MsiApplyPatchA(patch1, PRODUCT, INSTALLTYPE_SINGLE_INSTANCE, NULL), 0);
    CHECK(text_is("a.txt", "version 2\r\n") && text_is("b.txt", "added by the patch\r\n"));
    check_patch_registered(PATCH1, "1");
    /* MsiOpenPackage applies the registered patch; the cached package itself stays as installed */
    {
        char local[MAX_PATH];
        n = sizeof local;
        CHECKR(MsiGetProductInfoA(PRODUCT, "LocalPackage", local, &n), 0);
        MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
        CHECKR(MsiOpenPackageA(local, &pkg), 0);
        n = sizeof b;
        CHECKR(MsiGetPropertyA(pkg, "PROPA", b, &n), 0);
        CHECK(!strcmp(b, "patched"));
        n = sizeof b;
        CHECKR(MsiGetPropertyA(pkg, "PATCHNEWPACKAGECODE", b, &n), 0);
        CHECK(!strcmp(b, PATCH1));
        MsiCloseHandle(pkg);
        CHECKR(MsiOpenDatabaseA(local, MSIDBOPEN_READONLY, &db), 0);
        CHECK(fetch_str(db, "SELECT `Value` FROM `Property` WHERE `Property` = 'PROPA'", b, sizeof b) == 1 && !strcmp(b, "base"));
        CHECK(fetch_str(db, "SELECT `File` FROM `File` WHERE `File` = 'b.txt'", b, sizeof b) == 0);
        MsiCloseHandle(db);
    }
    /* Regression: a repair must apply the registered patch again (else it puts back version 1, or cannot find
     * the patch's files) */
    CHECKR(MsiReinstallProductA(PRODUCT, REINSTALLMODE_FILEREPLACE | REINSTALLMODE_MACHINEDATA | REINSTALLMODE_USERDATA), 0);
    CHECK(text_is("a.txt", "version 2\r\n") && text_is("b.txt", "added by the patch\r\n"));
    check_patch_registered(PATCH1, "1");
    /* MsiRemovePatches */
    CHECKR(MsiRemovePatchesA(PATCH1, PRODUCT, INSTALLTYPE_DEFAULT, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(MsiRemovePatchesA(NULL, PRODUCT, INSTALLTYPE_SINGLE_INSTANCE, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(MsiRemovePatchesA(PATCH1, NULL, INSTALLTYPE_SINGLE_INSTANCE, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(MsiRemovePatchesA(PATCH1, "{6A1C3B52-77E1-4F3B-9C1D-2B5E8A9F0199}", INSTALLTYPE_SINGLE_INSTANCE, NULL), ERROR_UNKNOWN_PRODUCT);
    CHECKR(MsiRemovePatchesA(PATCH2, PRODUCT, INSTALLTYPE_SINGLE_INSTANCE, NULL), ERROR_UNKNOWN_PATCH);
    CHECKR(MsiRemovePatchesA(patch1, PRODUCT, INSTALLTYPE_SINGLE_INSTANCE, NULL), 0);   /* by its file */
    CHECK(text_is("a.txt", "version 1\r\n"));
    check_patch_gone(PATCH1);
    CHECKR(MsiRemovePatchesA(PATCH1, PRODUCT, INSTALLTYPE_SINGLE_INSTANCE, NULL), ERROR_UNKNOWN_PATCH);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_DEFAULT);

    /* ---- MsiApplyMultiplePatches: two patches of one family, given out of order; their cabinets have one name ---- */
    CHECKR(MsiApplyMultiplePatchesA(NULL, NULL, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(MsiApplyMultiplePatchesA("", NULL, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(MsiApplyMultiplePatchesA(";", NULL, NULL), ERROR_PATH_NOT_FOUND);
    CHECKR(MsiApplyMultiplePatchesA("  ;", NULL, NULL), ERROR_PATCH_PACKAGE_OPEN_FAILED);
    CHECKR(MsiApplyMultiplePatchesA("nosuchpatchpackage;", NULL, NULL), ERROR_FILE_NOT_FOUND);
    CHECKR(MsiApplyMultiplePatchesA("  nosuchpatchpackage  ;  nosuchpatchpackage  ", NULL, NULL), ERROR_FILE_NOT_FOUND);
    CHECKR(MsiApplyMultiplePatchesA(patch1, "bogus", NULL), ERROR_INVALID_PARAMETER);
    {
        MSIPATCHSEQUENCEINFOA s[3] = { { patch2, MSIPATCH_DATATYPE_PATCHFILE, 99, 99 }, { patch1, MSIPATCH_DATATYPE_PATCHFILE, 99, 99 },
                                       { other, MSIPATCH_DATATYPE_PATCHFILE, 99, 99 } };
        CHECKR(MsiDetermineApplicablePatchesA(base, 3, s), 0);
        CHECK(s[0].dwOrder == 1 && s[0].uStatus == 0 && s[1].dwOrder == 0 && s[1].uStatus == 0);
        CHECK(s[2].dwOrder == (DWORD)-1 && s[2].uStatus == ERROR_PATCH_TARGET_NOT_FOUND);
        CHECKR(MsiDetermineApplicablePatchesA(NULL, 3, s), ERROR_INVALID_PARAMETER);
        CHECKR(MsiDetermineApplicablePatchesA(base, 0, s), ERROR_INVALID_PARAMETER);
        CHECKR(MsiDetermineApplicablePatchesA(patch1 /* not a package */, 3, s), ERROR_INSTALL_PACKAGE_OPEN_FAILED);
    }
    snprintf(b, sizeof b, "%s;%s", patch2, patch1);
    CHECKR(MsiApplyMultiplePatchesA(b, NULL, NULL), 0);
    CHECK(text_is("a.txt", "version 3\r\n") && text_is("b.txt", "added by the patch\r\n"));
    check_patch_registered(PATCH1, "1");
    check_patch_registered(PATCH2, "0");
    {
        char code[40], tr[64];
        n = sizeof tr;
        CHECKR(MsiEnumPatchesA(PRODUCT, 0, code, tr, &n), 0);
        CHECK(!strcmp(code, PATCH1));
        n = sizeof tr;
        CHECKR(MsiEnumPatchesA(PRODUCT, 1, code, tr, &n), 0);
        CHECK(!strcmp(code, PATCH2));
    }
    CHECKR(MsiRemovePatchesA(PATCH2, PRODUCT, INSTALLTYPE_SINGLE_INSTANCE, NULL), ERROR_PATCH_REMOVAL_DISALLOWED);
    /* a repair keeps both, in order */
    CHECKR(MsiReinstallProductA(PRODUCT, REINSTALLMODE_FILEREPLACE | REINSTALLMODE_MACHINEDATA | REINSTALLMODE_USERDATA), 0);
    CHECK(text_is("a.txt", "version 3\r\n") && text_is("b.txt", "added by the patch\r\n"));
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    check_patch_gone(PATCH1);
    check_patch_gone(PATCH2);
    CHECK(text_is("a.txt", NULL) && text_is("b.txt", NULL));
}

/* ------------------------------------------------------------------ msiexec */

static DWORD run(const char *cmd)
{
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    char c[1024];
    snprintf(c, sizeof c, "%s", cmd);
    if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return (DWORD)-1;
    DWORD code = (DWORD)-1;
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return code;
}

static void test_msiexec(void)
{
    char c[1024];
    remove_product();
    CHECKR(MsiInstallProductA(base, NULL), 0);
    snprintf(c, sizeof c, "msiexec /p \"%s\" /qn", patch1);
    CHECKR(run(c), 0);
    CHECK(text_is("a.txt", "version 2\r\n") && text_is("b.txt", "added by the patch\r\n"));
    snprintf(c, sizeof c, "msiexec /uninstall %s /package %s /qn", PATCH1, PRODUCT);
    CHECKR(run(c), 0);
    CHECK(text_is("a.txt", "version 1\r\n"));
    check_patch_gone(PATCH1);
    snprintf(c, sizeof c, "msiexec /update \"%s;%s\" /qn", patch1, patch2);
    CHECKR(run(c), 0);
    CHECK(text_is("a.txt", "version 3\r\n"));
    snprintf(c, sizeof c, "msiexec /p \"%s\" /qn", other);
    CHECKR(run(c), ERROR_PATCH_TARGET_NOT_FOUND);
    snprintf(c, sizeof c, "msiexec /x %s /qn", PRODUCT);
    CHECKR(run(c), 0);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN);
    check_patch_gone(PATCH1);
    check_patch_gone(PATCH2);
}

int main(void)
{
    GetModuleFileNameA(NULL, dir, MAX_PATH);
    *strrchr(dir, '\\') = 0;
    fixture(base, "msp_base.msi"); fixture(xform, "msp_xform.mst"); fixture(wrongxf, "msp_wrongxf.mst");
    fixture(patch1, "msp_patch1.msp"); fixture(patch2, "msp_patch2.msp"); fixture(other, "msp_other.msp");
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    test_apply_transform();
    test_transforms_install();
    test_patch_at_install();
    test_apply_patch();
    test_msiexec();
    remove_product();
    printf(fails ? "MSI PATCH FAILED (%d)\n" : "MSI PATCH OK\n", fails);
    return fails != 0;
}
