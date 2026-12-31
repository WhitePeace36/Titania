/*
 * Builtin programs: Windows system programs Titania implements itself (msiexec.exe, netsh.exe, hostopen.exe and OpenWith.exe (the file in the desktop's handler), regsvr32.exe, belauncher.exe, explorer.exe, svchost.exe, services.exe, schtasks.exe, regedit.exe, reg.exe, cmd.exe, attrib.exe), and titaniasetup.exe (the window of runtime installs). Each
 * prefix gets a small stub PE file under its system name (system32: PE32+, SysWOW64: PE32) so that
 * CreateProcess, ShellExecute and file-existence checks find it; the stub has no code and no marker (stub_of
 * recognises it by its bytes), and the loader runs the builtin entry point in its place.
 *
 * Builtin DLLs that are OS files programs look at on disk get a stub DLL file the same way: today
 * mscoree.dll (the CLR shim; the .NET Framework installer's NGEN step checks the version of
 * system32\mscoree.dll) and taskschd.dll (its TYPELIB resource is the Task Scheduler type library, which
 * scripts reach through LoadRegTypeLib). The stub carries the builtin's version resource (and that type library)
 * and nothing else; the loader never maps it as code (tt_builtin_stub_file) but serves the builtin, or treats the DLL
 * as missing while the builtin is not available.
 *
 * Every other builtin that Windows 10 has as a system32 DLL gets its image as a file (tt_builtin_images_install;
 * system32 from the 64-bit runtime, SysWOW64 from the 32-bit one): the module's image as memory has it
 * (tt_builtin_image_file in loader.cpp: headers, and for ntdll, kernel32 and kernelbase the export directory, the
 * thunks, ntdll's system call stubs). Bug: C:\windows\system32\ntdll.dll did not exist; protectors that find no
 * Wine read the system call numbers from that file (AION 2 quit at start). Recognised by its headers (image_nt_off:
 * no linker writes them so); the loader never maps it as code.
 *
 * OS data files: stdole2.tlb, the OLE Automation type library ({00020430-0000-0000-C000-000000000046} 2.0:
 * OLE_COLOR, IFontDisp, IPictureDisp, StdFont, ...) that type libraries import, as Windows has it in system32
 * (SYS_WIN64) and SysWOW64 (SYS_WIN32); src/registry.cpp registers it. Made at build time by widl from Titania's
 * src/typelib/stdole2.idl and built into the runtime. Written only where no file of that name is.
 */
#include "titania.h"
#include "builtin_image.h"
#include "fingerprint.h"
#include "util/boot_id.h"
#include "util/code_ptr.h"
#include "util/ctime_proof.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/host_io.h"
#include "util/flock_ns.h"
#include "util/open_eintr.h"
#include "util/pe_view.h"
#include "util/runtime_exe.h"
#include "util/stale_temp.h"
#include "util/unwind_undo.h"
#include <errno.h>
#include <stdio.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
#include <string>
#include <vector>
#include "timezones.h"
#include <algorithm>
#include <ctype.h>

std::vector<uint8_t> tt_version_synth(const char *file);   /* version.cpp */

asm(".pushsection .rodata\n.balign 16\n"
    ".type tt_stdole2_w32, @object\ntt_stdole2_w32:\n.incbin \"" TT_TYPELIB_DIR "/stdole2_win32.tlb\"\ntt_stdole2_w32_end:\n.balign 16\n"
    ".type tt_stdole2_w64, @object\ntt_stdole2_w64:\n.incbin \"" TT_TYPELIB_DIR "/stdole2_win64.tlb\"\ntt_stdole2_w64_end:\n.balign 16\n"
    ".type tt_taskschd_w32, @object\ntt_taskschd_w32:\n.incbin \"" TT_TYPELIB_DIR "/taskschd_win32.tlb\"\ntt_taskschd_w32_end:\n.balign 16\n"
    ".type tt_taskschd_w64, @object\ntt_taskschd_w64:\n.incbin \"" TT_TYPELIB_DIR "/taskschd_win64.tlb\"\ntt_taskschd_w64_end:\n"
    ".popsection");
extern "C" const uint8_t tt_stdole2_w32[], tt_stdole2_w32_end[], tt_stdole2_w64[], tt_stdole2_w64_end[];
extern "C" const uint8_t tt_taskschd_w32[], tt_taskschd_w32_end[], tt_taskschd_w64[], tt_taskschd_w64_end[];
const uint8_t *tt_builtin_taskschd_tlb(size_t *len)
{
    const uint8_t *p = TT_64 ? tt_taskschd_w64 : tt_taskschd_w32;
    const uint8_t *e = TT_64 ? tt_taskschd_w64_end : tt_taskschd_w32_end;
    if (len) *len = (size_t)(e - p);
    return p;
}

extern int tt_msiexec_main(void);   /* msi_product.cpp */
extern int tt_netsh_main(void);     /* netsh.cpp */
extern int tt_regsvr32_main(void);  /* regsvr32.cpp */
extern int tt_hostopen_main(void);  /* shell_ext.cpp: opens documents and URLs in the Linux desktop's handler */
extern int tt_belauncher_main(void);   /* anticheat.cpp: stands in for a game's BattlEye launcher (BattlEye on, the default) */
extern int tt_redist_ui_main(void);   /* redist_ui.cpp: titaniasetup.exe, the window of runtime installs (titania --redist-ui) */
extern int tt_svchost_main(void);    /* taskschd_engine.cpp: the host of the services Titania runs as processes (Schedule) */
extern int tt_services_main(void);   /* services.cpp: services.exe, the service hosts' session-0 parent */
extern int tt_schtasks_main(void);   /* taskschd_engine.cpp */
extern int tt_explorer_main(void);    /* explorer.cpp: Explorer's COM classes (ShellWindows) */
extern int tt_regedit_main(void);     /* regedit.cpp: .reg import and export */
extern int tt_reg_main(void);         /* reg_exe.cpp */
extern int tt_cmd_main(void);         /* cmd_exe.cpp */
extern int tt_attrib_main(void);      /* attrib_exe.cpp */
extern int tt_xcopy_main(void);       /* cli_text_exe.cpp */
extern int tt_find_main(void);        /* cli_text_exe.cpp */
extern int tt_findstr_main(void);     /* cli_text_exe.cpp */
extern int tt_fc_main(void);          /* cli_text_exe.cpp */
extern int tt_net_main(void);         /* cli_sys_exe.cpp */
extern int tt_sc_main(void);          /* cli_sys_exe.cpp */
extern int tt_tasklist_main(void);    /* cli_sys_exe.cpp */
extern int tt_timeout_main(void);     /* cli_sys_exe.cpp */
extern int tt_conhost_main(void);     /* cli_sys_exe.cpp */
extern int tt_wscript_main(void);     /* cli_wscript_exe.cpp */
extern int tt_cscript_main(void);     /* cli_wscript_exe.cpp */

/* rundll32 and regsvr32 of 64 bits for a 32-bit DLL (LoadLibrary: 193): as on Windows the program of that name in SysWOW64 does
 * it, with these arguments, in this one's window and folder; its exit code. false: it did not start */
bool tt_run_in_syswow64(const char16_t *exe, const WCHAR *args, DWORD *code)
{
    auto dir = (UINT (WINAPI *)(WCHAR *, UINT))tt_builtin_lookup("kernel32", "GetSystemWow64DirectoryW");
    auto startup = (void (WINAPI *)(void *))tt_builtin_lookup("kernel32", "GetStartupInfoW");
    auto create = (BOOL (WINAPI *)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *))tt_builtin_lookup("kernel32", "CreateProcessW");
    auto wait = (DWORD (WINAPI *)(HANDLE, DWORD))tt_builtin_lookup("kernel32", "WaitForSingleObject");
    auto exit_code = (BOOL (WINAPI *)(HANDLE, DWORD *))tt_builtin_lookup("kernel32", "GetExitCodeProcess");
    auto close = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "CloseHandle");
    WCHAR d[260];
    if (!TT_64 || !dir(d, 260)) return false;
    const std::u16string app = std::u16string((const char16_t *)d) + u"\\" + exe;
    std::u16string cl = u"\"" + app + u"\" " + (const char16_t *)args;
    alignas(16) uint8_t si[128] = {};   /* STARTUPINFOW: 104 bytes */
    struct { HANDLE process, thread; DWORD pid, tid; } pi = {};
    startup(si);
    if (!create((const WCHAR *)app.c_str(), (WCHAR *)cl.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, si, &pi)) return false;
    close(pi.thread);
    wait(pi.process, 0xFFFFFFFFu);
    const bool ok = exit_code(pi.process, code);
    close(pi.process);
    return ok;
}

static int tt_rundll32_main(void)
{
    auto gcl = (const WCHAR *(WINAPI *)(void))tt_builtin_lookup("kernel32", "GetCommandLineW");
    auto llw = (HMODULE (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "LoadLibraryW");
    auto gpa = (void *(WINAPI *)(HMODULE, const char *))tt_builtin_lookup("kernel32", "GetProcAddress");
    auto fl  = (BOOL (WINAPI *)(HMODULE))tt_builtin_lookup("kernel32", "FreeLibrary");
    if (!gcl || !llw || !gpa) return 0;
    const WCHAR *p = gcl();
    if (!p) return 0;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '"') { p++; while (*p && *p != '"') p++; if (*p == '"') p++; }
    else { while (*p && *p != ' ' && *p != '\t') p++; }
    while (*p == ' ' || *p == '\t') p++;
    if (!*p) return 0;
    const WCHAR *const args = p;
    std::u16string dll;
    if (*p == '"') {
        p++;
        while (*p && *p != '"') dll.push_back(*p++);
        if (*p == '"') p++;
    } else {
        while (*p && *p != ',' && *p != ' ' && *p != '\t') dll.push_back(*p++);
    }
    while (*p == ' ' || *p == '\t') p++;
    if (*p == ',') { p++; while (*p == ' ' || *p == '\t') p++; }
    std::string ep;
    while (*p && *p != ' ' && *p != '\t') { ep.push_back(*p < 0x80 ? (char)*p : '?'); p++; }
    while (*p == ' ' || *p == '\t') p++;
    if (dll.empty() || ep.empty()) return 0;
    HMODULE mod = llw((const WCHAR *)dll.c_str());
    if (!mod) {
        DWORD code = 1;
        return tt_get_last_error() == 193 /* ERROR_BAD_EXE_FORMAT */ && tt_run_in_syswow64(u"rundll32.exe", args, &code) ? (int)code : 1;
    }
    std::string epW = ep + "W";
    if (void *fw = gpa(mod, epW.c_str())) {
        if (tt_code_callable(fw)) {
            tt::AppCall app;
            ((void (WINAPI *)(HWND, HINSTANCE, const WCHAR *, int))fw)(nullptr, (HINSTANCE)mod, p, 1 /* SW_SHOWNORMAL */);
        }
    } else {
        std::string epA = ep + "A";
        void *f = gpa(mod, epA.c_str());
        if (!f) f = gpa(mod, ep.c_str());
        if (f && tt_code_callable(f)) {
            char *args_a = tt_w2u(p, -1);
            size_t alen = args_a ? strlen(args_a) : 0;
            char *g_args = (char *)tt_heap_alloc(alen + 1, true);
            if (g_args) {
                if (alen) memcpy(g_args, args_a, alen);
                free(args_a);
                tt::UnwindUndo args_undo(g_args, [](void *ptr) { tt_heap_free(ptr); });
                {
                    tt::AppCall app;
                    ((void (WINAPI *)(HWND, HINSTANCE, const char *, int))f)(nullptr, (HINSTANCE)mod, g_args, 1);
                }
                args_undo.end();
                tt_heap_free(g_args);
            } else {
                free(args_a);
            }
        }
    }
    if (fl) fl(mod);
    return 0;
}
static int tt_notepad_main(void) { return 0; }

namespace {
/* A stub carries no marker: it is recognised by its bytes (stub_of), which nothing but Titania writes: the headers
 * stub_pe makes, a minimal .text section and a .rsrc section with the three-level version resource tree (older
 * 1-section .rsrc-only stubs are still recognised and upgraded on runtime update). The name
 * comes from the file name. Stubs written before carried a marker: the tag C7 5B 1E A0/A1 and the name in the DOS
 * header's e_res2 (0x28), before that the text "Titania builtin program: <name>" at 0x40 (bug: both are a signature a
 * program can scan system32 for); still recognised, and rewritten (write_file). */
const uint8_t OLD_TAG[4] = { 0xC7, 0x5B, 0x1E, 0xA0 }, OLD_DLL_TAG[4] = { 0xC7, 0x5B, 0x1E, 0xA1 };
const char OLD_MARKER[] = "Titania builtin program: ";
const char OLD_DLL_MARKER[] = "Titania builtin DLL: ";
const uint8_t DOS_STUB[] = { 0x0E, 0x1F, 0xBA, 0x0E, 0x00, 0xB4, 0x09, 0xCD, 0x21, 0xB8, 0x01, 0x4C, 0xCD, 0x21,
                             'T', 'h', 'i', 's', ' ', 'p', 'r', 'o', 'g', 'r', 'a', 'm', ' ', 'c', 'a', 'n', 'n', 'o', 't', ' ',
                             'b', 'e', ' ', 'r', 'u', 'n', ' ', 'i', 'n', ' ', 'D', 'O', 'S', ' ', 'm', 'o', 'd', 'e', '.',
                             '\r', '\r', '\n', '$' };
const uint32_t STUB_NT_OFF_OLD = 0x80;   /* e_lfanew of the stubs written before Topic 578 */
const size_t HDR = 0x400;   /* the headers' size in the file; .text (0x200) and .rsrc follow */
const uint32_t STUB_TEXT_RVA = 0x1000;
const uint32_t STUB_TEXT_RAW = 0x200;
const char *const stub_dlls[] = { "kernel32", "mscoree", "taskschd", "version" };
/* DLLs that are nothing but resources: files as the stubs, loaded as any native DLL */
const char *const resource_dlls[] = { "tzres" };
bool is_dll_file(const char *file)
{
    const char *dot = strrchr(file, '.');
    return dot && !strcasecmp(dot, ".dll");
}
/* Native kernel OS images and non-executed system32 stubs (never in SysWOW64; never mapped as user DLLs) */
struct KernelStub { const char *file; bool native; };
const KernelStub kernel_stubs[] = {
    { "ntoskrnl.exe", true }, { "hal.dll", true }, { "kd.dll", true }, { "ci.dll", true },
    { "CLFS.SYS", true }, { "win32k.sys", true }, { "win32kbase.sys", true }, { "win32kfull.sys", true },
    { "spoolsv.exe", false }, { "userinit.exe", false }, { "SearchIndexer.exe", false }, { "lsass.exe", false },
};
/* Standard kernel drivers advertised by WMI Win32_SystemDriver, SCM, SystemModuleInformation, and DxDiag */
const char *const driver_stubs[] = {
    "ACPI.sys", "afd.sys", "BasicDisplay.sys", "cdfs.sys", "CLASSPNP.SYS", "CLFS.SYS", "cng.sys", "condrv.sys",
    "disk.sys", "dxgkrnl.sys", "fltmgr.sys", "hdaudio.sys", "kbdhid.sys", "ksecdd.sys", "mountmgr.sys",
    "mouhid.sys", "msfs.sys", "mup.sys", "ndis.sys", "npfs.sys", "nsiproxy.sys", "ntfs.sys",
    "null.sys", "partmgr.sys", "pci.sys", "serial.sys", "tcpip.sys", "volmgr.sys", "Wdf01000.sys",
};
/* the builtin programs Windows links as console (CUI) programs: CreateProcess hands a CUI child the parent's console
 * std handles (spawn.cpp is_cui), so "cmd /c ... 1>&2" with STARTF_USESTDHANDLES keeps its stderr */
bool is_console_program(const char *file)
{
    for (const char *c : { "cmd.exe", "attrib.exe", "reg.exe", "netsh.exe", "schtasks.exe", "fsutil.exe", "hostname.exe", "mountvol.exe",
                           "xcopy.exe", "find.exe", "findstr.exe", "fc.exe", "net.exe", "sc.exe", "tasklist.exe", "timeout.exe",
                           "conhost.exe", "cscript.exe" })
        if (!strcasecmp(file, c)) return true;
    return false;
}
bool is_kernel_stub_file(const char *file)
{
    for (const KernelStub &ks : kernel_stubs)
        if (ks.native && !strcasecmp(file, ks.file)) return true;
    for (const char *ds : driver_stubs)
        if (!strcasecmp(file, ds)) return true;
    return false;
}
/* the builtins (src/loader_builtin.cpp's builtins[], always served by Titania) Windows 10 has in system32, other than
 * the stub DLLs: their images. Not the DirectX redistributable's xinput1_1-1_3 (an installer looks for them), not
 * winevulkan or the "winspool" alias: those, and every other builtin, get theirs once loaded (tt_builtin_image_ensure). */
const char *const image_dlls[] = {
    "ntdll", "kernel32", "kernelbase", "advapi32", "sechost", "powrprof", "version", "psapi", "devobj", "userenv", "profapi", "pdh", "loadperf", "cfgmgr32", "netapi32", "dsrole", "netutils", "wkscli", "srvcli", "logoncli", "samcli",
    "winsta", "vssapi", "tbs", "virtdisk", "cldapi", "vdmdbg", "srclient", "wofutil", "resutils", "utildll", "atl", "atlthunk",
    "wdscore", "regapi", "feclient", "drmclien", "odbcbcp",
    "mpr", "dnsapi", "wldap32", "wtsapi32", "ntmarta", "bcrypt", "bcryptprimitives", "ncrypt", "crypt32", "cryptsp", "cryptbase", "secur32", "credui", "cryptui", "cryptnet", "softpub", "cryptdlg", "cryptxml", "msasn1", "mssign32", "mssip32",
    "dhcpcsvc", "dhcpcsvc6", "dxva2", "esent", "wevtapi", "wmi", "tdh", "fltlib", "sspicli", "security", "schannel", "ktmw32", "mscms", "wintrust", "winscard",
    "authz", "ntdsapi", "davclnt", "scardsvr", "scarddlg", "dhcpsapi", "kerberos", "msv1_0", "samlib", "winbio",
    "slc", "sppc", "amsi", "wldp", "wscapi", "apphelp", "rsaenh", "rsabase", "dssenh",
    "msvcrt", "crtdll", "msvcirt", "msvcrt40", "msvcrt20", "ucrtbase", "user32", "gdi32", "gdi32full", "gdiplus", "win32u", "imm32", "msctf", "dwmapi", "uxtheme", "shcore", "shell32", "shfolder", "windows.storage", "combase", "shlwapi", "ole32",
    "oleaut32", "olecli32", "coml2", "olesvr32", "wintypes",
#ifndef __x86_64__
    "olepro32",
#endif
    "iprop", "xolehlp", "actxprxy", "dispex", "mtxdm", "rometadata",
    "comctl32", "comdlg32", "oledlg", "msimg32", "usp10", "propsys", "mfplat", "mfreadwrite", "wmvcore", "wmasf", "mf", "evr",
    "mfmediaengine", "mfplay", "mfsrcsnk", "mfasfsrcsnk", "mfmp4srcsnk", "mfh264enc", "msmpeg2vdec", "msvproc", "mp3dmod", "msauddecmft", "mfksproxy", "mfsensorgroup", "rtworkq", "winspool.drv", "spoolss", "localspl", "winprint", "localui", "printui", "prntvpt", "xpsprint", "xpssvcs", "t2embed", "fontsub", "fntcache", "msls31", "wing32", "dciman32", "compstui", "magnification", "icmui", "dwrite", "d2d1", "dcomp", "windowscodecs", "windowscodecsext", "shdocvw", "uiautomationcore", "ninput", "oleacc", "coremessaging", "twinapi.appcore", "setupapi", "updspapi",
    "advpack", "sfc", "sfc_os", "difxapi", "newdev", "dbghelp", "dbgeng", "imagehlp", "wer", "faultrep", "msi", "msisip", "mspatcha", "mstask",
#ifdef __x86_64__
    "qmgr",
#endif
    "sxs", "wimgapi", "cabinet", "rstrtmgr", "riched20", "riched32", "msftedit", "opengl32", "glu32", "d3d10",
    "d3d10_1", "d3drm", "d3dcompiler_47", "ddraw", "dinput8", "dxcore", "winmm", "mmdevapi", "audioses", "avrt", "ksuser", "httpapi", "msacm32", "dsound", "xaudio2_8", "xaudio2_9", "hrtfapo", "quartz", "qedit", "msdmo", "msvfw32", "avifil32", "avicap32", "hid", "winusb",
    "dmusic32", "dmusic", "dmloader", "dmsynth", "dswave", "dsdmo",
#if !TT_64
    "dmime", "dmstyle", "dmband", "dmcompos", "dmscript",
#endif
    "midimap", "msacm32.drv", "wdmaud.drv", "imaadp32.acm", "msadp32.acm", "msg711.acm", "msgsm32.acm", "l3codeca.acm",
    "amstream", "devenum", "qcap", "qasf", "qdvd", "l3codecx.ax", "vidreszr", "wmp", "ksproxy.ax", "strmdll",
    "mcicda", "mciseq", "mciwave", "iccvid", "ir50_32", "iyuv_32", "msrle32", "msvidc32", "mciavi32", "mciqtz32",
    "dplay", "dplayx", "dpnet", "dpnaddr", "dpnlobby", "dpnhpast", "dpnhupnp", "dpvoice", "dpwsockx",
    "xinput1_4", "xinput9_1_0", "xinputuap", "gamingtcui", "ws2_32", "wsock32", "mswsock", "wshtcpip", "iphlpapi", "nsi", "winnsi", "icmp", "sensapi", "qwave", "rasapi32", "tapi32", "wlanapi", "fwpuclnt", "hnetcfg", "upnp", "webservices", "windows.networking", "windows.networking.connectivity", "windows.networking.hostname", "netprofm",
    "winhttp", "wininet", "urlmon", "url", "hlink", "iertutil", "ieframe", "mshtml", "npmshtml", "scrrun", "bcp47langs", "websocket", "jsproxy", "hhctrl.ocx",
    "wshom.ocx", "vbscript", "jscript", "jscript9",
#if !TT_64
    "msscript.ocx",
#endif
    "itss", "scrobj", "infosoft",
    "rpcrt4", "xmllite", "msxml3", "msxml6", "activeds", "lz32", "icu", "icuuc", "icuin", "normaliz", "vulkan-1", "opencl",
    "winsqlite3", "odbc32", "odbccp32", "odbccu32",
    "mapi32", "mapistub", "wpcap", "wintab32", "nddeapi", "ctl3d32", "wminet_utils", "inetcomm",
    "capi2032", "serialui", "wnaspi32", "inetcpl.cpl", "cards", "cryptext", "sti", "ntprint",
    "cryptdll", "winnls32", "rtutils", "mscat32", "pidgen", "atmlib", "winbrand",
#ifdef __x86_64__
    "wiaservc",
#endif
    "locationapi", "portabledeviceapi",
    "twaindsm", "twain_32", "srvsvc", "pstorec", "joy.cpl", "desk.cpl", "connect", "appwiz.cpl",
    "aclui", "acledit",
    "bluetoothapis", "bthprops.cpl", "irprops.cpl",
    "snmpapi", "wsnmp32", "inetmib1", "mgmtapi", "wsdapi",
    "clusapi", "ndfapi", "query", "mprapi", "msports", "traffic",
    "uianimation", "directmanipulation", "msimtf", "browseui", "explorerframe", "thumbcache",
    "msctfp", "tiptsf",
    "ddrawex", "msxml", "adsldp", "comsvcs", "packager",
    "dxdiagn", "gameux", "wuapi", "msado15", "oledb32", "msdasql", "dhtmled.ocx",
    "msvdsp", "mfwmaaec", "msttsengine", "objsel", "rtscom", "msident", "dsuiext",
    "mmcndmgr", "sapi", "dx8vb",
    "appxdeploymentclient", "capabilityaccessmanagerclient", "cryptowinrt", "geolocation", "graphicscapture",
    "threadpoolwinrt", "windows.applicationmodel", "windows.devices.bluetooth", "windows.devices.enumeration",
    "windows.devices.radios", "windows.devices.usb", "windows.gaming.input", "windows.globalization", "windows.graphics", "windows.media",
    "windows.media.devices", "windows.media.mediacontrol", "windows.media.playback.backgroundmediaplayer", "windows.media.playback.mediaplayer",
    "windows.media.speech", "windows.perception.stub", "windows.security.authentication.onlineid",
    "windows.security.credentials.ui.userconsentverifier", "windows.storage.applicationdata",
    "windows.system.profile.systemid", "windows.system.profile.systemmanufacturers", "windows.ui",
    "windows.ui.core.textinput", "windows.ui.xaml", "windows.web",
    "wpnapps", "dataexchange", "hvsimanagementapi",
    "msdrm", "rasdlg", "msctfmonitor",
    "slbcsp", "sccbase", "gpkcsp", "netcfgx", "pwrshplugin", "wuaueng",
    "dxtrans", "wlanui", "dsquery", "sas", "wpc",
    "chakra", "npptools", "mscoree", "taskschd",
    "adsldpc", "d3d8thk", "ieproxy", "inseng", "msdelta",
    "olethk32", "qmgrprxy", "schedsvc", "svrapi", "wevtsvc",
    "comcat", "mlang", "opcservices", "windows.gaming.ui.gamebar",
    "dbgcore", "clbcatq", "lpk", "dpapi", "twinui",
    "kernel.appcore", "winmmbase", "firewallapi", "gamemode", "ism", "clipc",
    "mdmregistration", "drvstore", "mfperfhelper", "msmpeg2adec", "msmpeg2enc",
    "mfaacenc", "wmvdecod", "colorcnv", "resampledmo", "mfsvr",
    "webauthn", "kbdus", "d3dim", "d3dim700",
};
/* WMI COM DLLs installed under system32\wbem\ and SysWOW64\wbem\ on Windows 10 */
const char *const wbem_image_dlls[] = { "wbemprox", "wbemsvc", "fastprox", "wbemdisp", "wmiutils" };
/* 64-bit-only DLLs that exist in system32/ (not SysWOW64/): written as PE32+ stubs by i386-only prefixes
 * and recognized by tt_builtin_stub_file so SfcIsFileProtected / loader checks match x64. */
const char *const x64_only_image_dlls[] = { "qmgr", "wiaservc" };
static int tt_winver_main(void) { return 0; }
static int tt_unsecapp_main(void) { return 0; }
static WINAPI LONG_PTR msinfo32_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 2 /* WM_DESTROY */) {
        auto pqm = (void (WINAPI *)(int))tt_builtin_lookup("user32", "PostQuitMessage");
        if (pqm) pqm(0);
        return 0;
    }
    auto dwp = (LONG_PTR (WINAPI *)(HWND, UINT, WPARAM, LPARAM))tt_builtin_lookup("user32", "DefWindowProcW");
    return dwp ? dwp(hwnd, msg, wp, lp) : 0;
}
static int run_stub_window(const WCHAR *cls, const WCHAR *title, DWORD style, const WCHAR *extra_dll = nullptr)
{
    auto llw = (HMODULE (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "LoadLibraryW");
    auto gpa = (void *(WINAPI *)(HMODULE, const char *))tt_builtin_lookup("kernel32", "GetProcAddress");
    auto gmh = (HMODULE (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "GetModuleHandleW");
    HMODULE u32 = llw ? llw((const WCHAR *)u"user32.dll") : nullptr;
    if (!u32 || !gpa) return 0;
    if (extra_dll) llw(extra_dll);
    auto rcw = (WORD (WINAPI *)(const void *))gpa(u32, "RegisterClassW");
    auto cw = (HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HMODULE, void *))gpa(u32, "CreateWindowExW");
    auto gm = (int (WINAPI *)(void *, HWND, UINT, UINT))gpa(u32, "GetMessageW");
    auto tm = (BOOL (WINAPI *)(const void *))gpa(u32, "TranslateMessage");
    auto dm = (LONG_PTR (WINAPI *)(const void *))gpa(u32, "DispatchMessageW");
    if (!cw || !gm) return 0;
    HMODULE inst = gmh ? gmh(nullptr) : nullptr;
    struct { UINT style; void *proc; int cbCls, cbWnd; HMODULE inst; HANDLE icon, cursor, brush; const WCHAR *menu, *cls; } wc = {};
    wc.proc = (void *)msinfo32_wndproc;
    wc.inst = inst;
    wc.cls = cls;
    if (rcw) rcw(&wc);
    HWND hwnd = cw(0, cls, title, style, 0, 0, 320, 200, nullptr, nullptr, inst, nullptr);
    if (!hwnd) return 0;
    struct MsgBuf { uint64_t raw[8]; };
    tt::GuestScratch<MsgBuf> msg;
    if (!msg) return 0;
    tt::UnwindUndo msg_undo(msg.heap ? (void *)msg.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    while (gm(msg.get(), nullptr, 0, 0) > 0) {
        if (tm) tm(msg.get());
        if (dm) dm(msg.get());
    }
    msg_undo.end();
    return 0;
}
static int tt_msinfo32_main(void)
{
    auto gcl = (const WCHAR *(WINAPI *)(void))tt_builtin_lookup("kernel32", "GetCommandLineW");
    const WCHAR *p = gcl ? gcl() : nullptr;
    if (p) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '"') { p++; while (*p && *p != '"') p++; if (*p == '"') p++; }
        else { while (*p && *p != ' ' && *p != '\t') p++; }
        while (*p == ' ' || *p == '\t') p++;
        if (*p) return 0;   /* batch /report, /nfo, /? flags exit cleanly */
    }
    /* real msinfo32.exe imports shell32.dll (kernel32:toolhelp) */
    return run_stub_window((const WCHAR *)u"MSInfo32Wnd", (const WCHAR *)u"System Information",
                           0x10CF0000u /* WS_OVERLAPPEDWINDOW | WS_VISIBLE */, (const WCHAR *)u"shell32.dll");
}
static int tt_iexplore_main(void)
{
    return run_stub_window((const WCHAR *)u"IEFrame", (const WCHAR *)u"Internet Explorer",
                           0x00CF0000u /* WS_OVERLAPPEDWINDOW */);
}
static int tt_fsutil_main(void)
{
    auto gcl = (const WCHAR *(WINAPI *)(void))tt_builtin_lookup("kernel32", "GetCommandLineW");
    auto gsh = (HANDLE (WINAPI *)(DWORD))tt_builtin_lookup("kernel32", "GetStdHandle");
    auto ffv = (HANDLE (WINAPI *)(WCHAR *, DWORD))tt_builtin_lookup("kernel32", "FindFirstVolumeW");
    auto fnv = (BOOL (WINAPI *)(HANDLE, WCHAR *, DWORD))tt_builtin_lookup("kernel32", "FindNextVolumeW");
    auto fvc = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "FindVolumeClose");
    auto gvp = (BOOL (WINAPI *)(const WCHAR *, WCHAR *, DWORD, DWORD *))tt_builtin_lookup("kernel32", "GetVolumePathNamesForVolumeNameW");
    auto gld = (DWORD (WINAPI *)(DWORD, WCHAR *))tt_builtin_lookup("kernel32", "GetLogicalDriveStringsW");
    HANDLE out = gsh ? gsh((DWORD)-11 /* STD_OUTPUT_HANDLE */) : INVALID_HANDLE_VALUE;
    auto write_str = [&](const std::string &s) {
        if (out && out != INVALID_HANDLE_VALUE && !s.empty()) {
            DWORD nw = 0; tt_file_write_host(out, s.data(), (DWORD)s.size(), &nw, nullptr);
        }
    };
    std::vector<std::string> args;
    std::vector<std::basic_string<WCHAR>> wargs;
    const WCHAR *p = gcl ? gcl() : nullptr;
    while (p && *p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        std::string a;
        std::basic_string<WCHAR> wa;
        if (*p == '"') {
            p++;
            while (*p && *p != '"') { wa.push_back(*p); a.push_back((char)(*p++ & 0xFF)); }
            if (*p == '"') p++;
        } else {
            while (*p && *p != ' ' && *p != '\t') { wa.push_back(*p); a.push_back((char)(*p++ & 0xFF)); }
        }
        args.push_back(std::move(a));
        wargs.push_back(std::move(wa));
    }
    if (args.size() >= 2 && !strcasecmp(args[1].c_str(), "hardlink")) {
        if (args.size() == 2 || !strcmp(args[2].c_str(), "/?")) {
            write_str("---- HARDLINK Commands Supported ----\r\ncreate          Create a hardlink\r\n");
            return 0;
        }
        if (!strcasecmp(args[2].c_str(), "create") && args.size() == 5) {
            auto chl = (BOOL (WINAPI *)(const WCHAR *, const WCHAR *, void *))tt_builtin_lookup("kernel32", "CreateHardLinkW");
            if (chl && chl(wargs[3].c_str(), wargs[4].c_str(), nullptr)) {
                write_str("Hardlink created for " + args[3] + " <<===>> " + args[4] + "\r\n");
                return 0;
            }
            write_str("Error: failed to create hardlink.\r\n");
            return 1;
        }
        write_str("The parameter is incorrect.\r\n");
        return 1;
    }
    if (args.size() >= 3 && !strcasecmp(args[1].c_str(), "volume") && !strcasecmp(args[2].c_str(), "list")) {
        std::string buf = "Possible values for VolumeName include:\r\n\r\n";
        std::vector<std::string> seen_drives;
        auto wlen = [](const WCHAR *s) -> size_t { size_t n = 0; while (s[n]) n++; return n; };
        if (ffv && fnv && fvc) {
            WCHAR vname[128] = {};
            HANDLE h = ffv(vname, 128);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    tt::U8 vu(vname);
                    if (vu.c_str() && *vu.c_str()) { buf += vu.c_str(); buf += "\r\n"; }
                    if (gvp) {
                        WCHAR paths[512] = {}; DWORD ret = 0;
                        if (gvp(vname, paths, 512, &ret)) {
                            for (const WCHAR *q = paths; *q; q += wlen(q) + 1) {
                                tt::U8 pu(q);
                                if (pu.c_str() && *pu.c_str()) { buf += pu.c_str(); buf += "\r\n"; seen_drives.push_back(pu.c_str()); }
                            }
                        }
                    }
                } while (fnv(h, vname, 128));
                fvc(h);
            }
        }
        if (gld) {
            WCHAR dr[26 * 4 + 2] = {};
            DWORD n = gld(26 * 4 + 2, dr);
            if (n && n < 26 * 4 + 2) {
                for (const WCHAR *q = dr; *q; q += wlen(q) + 1) {
                    tt::U8 du(q);
                    if (!du.c_str() || !*du.c_str()) continue;
                    bool found = false;
                    for (const auto &s : seen_drives) if (!strcasecmp(s.c_str(), du.c_str())) { found = true; break; }
                    if (!found) { buf += du.c_str(); buf += "\r\n"; }
                }
            }
        }
        write_str(buf);
        return 0;
    }
    if (args.size() < 2 || !strcmp(args[1].c_str(), "/?")) {
        write_str("---- Commands Supported ----\r\nvolume          Volume management\r\n");
        return 0;
    }
    write_str("The parameter is incorrect.\r\n");
    return 1;
}
static int tt_hostname_main(void)
{
    auto gsh = (HANDLE (WINAPI *)(DWORD))tt_builtin_lookup("kernel32", "GetStdHandle");
    auto gcn = (BOOL (WINAPI *)(int, WCHAR *, DWORD *))tt_builtin_lookup("kernel32", "GetComputerNameExW");
    HANDLE out = gsh ? gsh((DWORD)-11 /* STD_OUTPUT_HANDLE */) : INVALID_HANDLE_VALUE;
    WCHAR wbuf[260] = {}; DWORD n = 259;
    std::string host;
    if (gcn && gcn(1 /* ComputerNameDnsHostname */, wbuf, &n) && n) {
        tt::U8 u(wbuf);
        if (u.c_str()) host = u.c_str();
    }
    if (host.empty())
        host = tt_fp::dns_host_name();
    host += "\r\n";
    if (out && out != INVALID_HANDLE_VALUE) { DWORD nw = 0; tt_file_write_host(out, host.data(), (DWORD)host.size(), &nw, nullptr); }
    return 0;
}
static int tt_mountvol_main(void)
{
    auto gcl = (const WCHAR *(WINAPI *)(void))tt_builtin_lookup("kernel32", "GetCommandLineW");
    auto gsh = (HANDLE (WINAPI *)(DWORD))tt_builtin_lookup("kernel32", "GetStdHandle");
    auto gvn = (BOOL (WINAPI *)(const WCHAR *, WCHAR *, DWORD))tt_builtin_lookup("kernel32", "GetVolumeNameForVolumeMountPointW");
    HANDLE out = gsh ? gsh((DWORD)-11 /* STD_OUTPUT_HANDLE */) : INVALID_HANDLE_VALUE;
    auto write_str = [&](const std::string &s) {
        if (out && out != INVALID_HANDLE_VALUE && !s.empty()) {
            DWORD nw = 0; tt_file_write_host(out, s.data(), (DWORD)s.size(), &nw, nullptr);
        }
    };
    std::vector<std::u16string> args;
    const WCHAR *p = gcl ? gcl() : nullptr;
    while (p && *p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        std::u16string a;
        if (*p == '"') { p++; while (*p && *p != '"') a.push_back((char16_t)*p++); if (*p == '"') p++; }
        else { while (*p && *p != ' ' && *p != '\t') a.push_back((char16_t)*p++); }
        args.push_back(std::move(a));
    }
    auto eq_ci = [](const std::u16string &s, const char *lit) {
        size_t i = 0;
        for (; lit[i]; i++) {
            if (i >= s.size() || s[i] > 0x7Fu || tolower((unsigned char)s[i]) != tolower((unsigned char)lit[i])) return false;
        }
        return i == s.size();
    };
    if (args.size() >= 3 && eq_ci(args[2], "/L")) {
        std::u16string mp = args[1];
        if (!mp.empty() && mp.back() != u'\\' && mp.back() != u'/') mp.push_back(u'\\');
        WCHAR vbuf[128] = {};
        BOOL ok = gvn && gvn((const WCHAR *)mp.c_str(), vbuf, 128);
        if (!ok) { write_str("The system cannot find the file specified.\r\n"); return 1; }
        tt::U8 vu(vbuf);
        write_str(std::string("    ") + (vu.c_str() ? vu.c_str() : "") + "\r\n");
        return 0;
    }
    write_str("Creates, deletes, or lists a volume mount point.\r\n\r\nMOUNTVOL [drive:]path VolumeName\r\nMOUNTVOL [drive:]path /L\r\n");
    return args.size() <= 1 || (args.size() >= 2 && eq_ci(args[1], "/?")) ? 0 : 1;
}
struct Program { const char *name; int (*entry)(void); };
const Program programs[] = { { "msiexec", tt_msiexec_main }, { "netsh", tt_netsh_main }, { "hostopen", tt_hostopen_main }, { "OpenWith", tt_hostopen_main }, { "regsvr32", tt_regsvr32_main },
                             { "belauncher", tt_belauncher_main }, { "explorer", tt_explorer_main }, { "titaniasetup", tt_redist_ui_main },
                             { "svchost", tt_svchost_main }, { "services", tt_services_main }, { "schtasks", tt_schtasks_main }, { "regedit", tt_regedit_main },
                             { "reg", tt_reg_main }, { "cmd", tt_cmd_main }, { "attrib", tt_attrib_main }, { "winver", tt_winver_main }, { "rundll32", tt_rundll32_main }, { "notepad", tt_notepad_main }, { "msinfo32", tt_msinfo32_main }, { "fsutil", tt_fsutil_main },
                             { "hostname", tt_hostname_main }, { "mountvol", tt_mountvol_main },
                             { "xcopy", tt_xcopy_main }, { "find", tt_find_main }, { "findstr", tt_findstr_main }, { "fc", tt_fc_main },
                             { "net", tt_net_main }, { "sc", tt_sc_main }, { "tasklist", tt_tasklist_main }, { "timeout", tt_timeout_main },
                             { "conhost", tt_conhost_main }, { "wscript", tt_wscript_main }, { "cscript", tt_cscript_main },
                             { "iexplore", tt_iexplore_main }, { "unsecapp", tt_unsecapp_main } };

/* a resource of a stub: a named type ("TYPELIB") or an id one (16, RT_VERSION), name id, language 0x409 */
struct Res { const char *type; uint16_t type_id; const uint8_t *data; size_t size; uint16_t id = 1; };

/* the .rsrc section at rva of the resources res: root -> type -> id -> language 0x409 -> data entry for each, then
 * the type names, then the data (16-aligned). entries gets the offset of each data entry, tree the size of everything
 * before the data (what stub_of compares) */
std::vector<uint8_t> rsrc_section(std::vector<Res> res, uint32_t rva, std::vector<uint32_t> *entries, uint32_t *tree)
{
    auto upper = [](const char *t) { std::string u(t); for (char &c : u) c = (char)toupper((unsigned char)c); return u; };
    std::sort(res.begin(), res.end(), [&](const Res &x, const Res &y) {   /* named types first, by name, then by id */
        if (!x.type != !y.type) return x.type != nullptr;
        if (x.type ? upper(x.type) != upper(y.type) : x.type_id != y.type_id) return x.type ? upper(x.type) < upper(y.type) : x.type_id < y.type_id;
        return x.id < y.id;
    });
    const uint32_t nt = (uint32_t)res.size();
    auto first = [&](uint32_t i) { return !i || res[i].type_id != res[i - 1].type_id || !res[i].type != !res[i - 1].type || (res[i].type && strcmp(res[i].type, res[i - 1].type)); };
    uint32_t types = 0;
    for (uint32_t i = 0; i < nt; i++) types += first(i);
    uint32_t at = 16 + 8 * types;   /* past the root */
    std::vector<uint32_t> type_dir(nt), name_dir(nt), entry(nt), str(nt), data(nt);   /* type_dir, str: of each type's first */
    for (uint32_t i = 0; i < nt; i++) {
        if (first(i)) {
            uint32_t n = 1;
            while (i + n < nt && !first(i + n)) n++;
            type_dir[i] = at; at += 16 + 8 * n;
        }
        name_dir[i] = at; at += 24;
    }
    for (uint32_t i = 0; i < nt; i++) { entry[i] = at; at += 16; }
    for (uint32_t i = 0; i < nt; i++) if (res[i].type && first(i)) { str[i] = at; at += 2 + 2 * (uint32_t)strlen(res[i].type); }
    *tree = at;
    for (uint32_t i = 0; i < nt; i++) { at = (at + 15) & ~15u; data[i] = at; at += (uint32_t)res[i].size; }
    std::vector<uint8_t> rs(at);
    auto dir = [&](uint32_t d, uint32_t id, uint32_t next, bool leaf) {
        uint8_t *e = &rs[d + 16 + 8 * rs[d + 14]++];              /* NumberOfIdEntries */
        *(uint32_t *)e = id;
        *(uint32_t *)(e + 4) = leaf ? next : (next | 0x80000000u);
    };
    uint8_t *e = &rs[16];
    for (uint32_t i = 0, t = 0; i < nt; i++) {
        if (first(i)) {
            t = i;
            if (res[i].type) {
                rs[12]++;                                         /* NumberOfNamedEntries */
                *(uint32_t *)e = str[i] | 0x80000000u;
                *(uint16_t *)&rs[str[i]] = (uint16_t)strlen(res[i].type);
                for (size_t c = 0; res[i].type[c]; c++) *(uint16_t *)&rs[str[i] + 2 + 2 * c] = (uint8_t)res[i].type[c];
            } else {
                rs[14]++;                                         /* NumberOfIdEntries */
                *(uint32_t *)e = res[i].type_id;
            }
            *(uint32_t *)(e + 4) = type_dir[i] | 0x80000000u;
            e += 8;
        }
        dir(type_dir[t], res[i].id, name_dir[i], false);
        dir(name_dir[i], 0x409, entry[i], true);
        *(uint32_t *)&rs[entry[i]] = rva + data[i];               /* OffsetToData (an RVA) */
        *(uint32_t *)&rs[entry[i] + 4] = (uint32_t)res[i].size;
        if (res[i].size) memcpy(rs.data() + data[i], res[i].data, res[i].size);
    }
    if (entries) *entries = entry;
    return rs;
}

/* tzres.dll: the time zones' names as string tables of 16 (a length, then the characters). Always as many tables, so that
 * stub_of knows the file of a build with another number of zones */
std::vector<std::u16string> tzres_strings()
{
    const size_t TABLES = 48;
    size_t n; uint64_t hash;
    const tt_tz_zone *z = tt_tz_zones(&n, &hash);
    std::vector<const char16_t *> s(TABLES * 16, u"");
    for (size_t i = 0; i < n && tt_tzres_id(i, TT_TZRES_STD) < s.size(); i++) {
        s[tt_tzres_id(i, TT_TZRES_DISPLAY)] = z[i].display;
        s[tt_tzres_id(i, TT_TZRES_DLT)] = z[i].dlt;
        s[tt_tzres_id(i, TT_TZRES_STD)] = z[i].std;
    }
    std::vector<std::u16string> t(TABLES);
    for (size_t i = 0; i < s.size(); i++) (t[i / 16] += (char16_t)std::char_traits<char16_t>::length(s[i])) += s[i];
    return t;
}

/* the stub of a program (msiexec.exe) or DLL (mscoree.dll): headers as MSVC's link writes them, a minimal .text
 * section (entry point at RVA 0x1000) and a .rsrc section with the version resource of the system32 file (review 170 L3:
 * programs had none) and the file's other resources: taskschd.dll's TYPELIB 1 (the Task Scheduler type library,
 * src/typelib/taskschd.idl), so that LoadTypeLib and LoadRegTypeLib find it where Windows has it; tzres.dll's strings.
 * entries/tree: as rsrc_section (for stub_of). with_text=false reproduces the pre-Wave-1281 1-section stub for stub_of. */
std::vector<uint8_t> stub_pe(bool pe64, const char *file, bool dll, std::vector<uint32_t> *entries = nullptr, uint32_t *tree = nullptr,
                             uint32_t nt_off = TT_BUILTIN_NT_OFF, bool with_text = true)
{
    std::vector<uint8_t> ver = tt_version_synth(file);
    std::vector<Res> res;
    res.reserve(2);
    res.push_back({ nullptr, 16, ver.data(), ver.size() });   /* RT_VERSION */
    if (dll && !strcasecmp(file, "taskschd.dll"))
        res.push_back({ "TYPELIB", 0, pe64 ? tt_taskschd_w64 : tt_taskschd_w32,
                        (size_t)(pe64 ? tt_taskschd_w64_end - tt_taskschd_w64 : tt_taskschd_w32_end - tt_taskschd_w32) });
    std::vector<std::u16string> strings;
    if (dll && !strcasecmp(file, "tzres.dll")) {
        strings = tzres_strings();
        for (size_t i = 0; i < strings.size(); i++)
            res.push_back({ nullptr, 6 /* RT_STRING */, (const uint8_t *)strings[i].data(), strings[i].size() * 2, (uint16_t)(i + 1) });
    }
    const uint32_t text_raw = with_text ? STUB_TEXT_RAW : 0u;
    const uint32_t rsrc_rva = with_text ? 0x2000u : 0x1000u;
    const uint32_t rsrc_off = (uint32_t)HDR + text_raw;
    uint32_t tree_size;
    std::vector<uint8_t> rs = rsrc_section(res, rsrc_rva, entries, &tree_size);
    if (tree) *tree = tree_size;
    uint32_t raw = ((uint32_t)rs.size() + 0x1FF) & ~0x1FFu;

    std::vector<uint8_t> v(rsrc_off + raw);
    uint8_t *b = v.data();
    tt_builtin_dos_header(b);
    *(uint32_t *)(b + 0x3C) = nt_off;   /* STUB_NT_OFF_OLD: what a stub of before had, for stub_of */
    uint8_t *pe = b + nt_off;
    memcpy(pe, "PE\0\0", 4);
    uint8_t *fh = pe + 4;
    *(uint16_t *)fh = pe64 ? 0x8664 : 0x14C;                       /* Machine */
    *(uint16_t *)(fh + 2) = with_text ? 2 : 1;                     /* NumberOfSections */
    *(uint32_t *)(fh + 4) = TT_BUILTIN_TIMESTAMP;                  /* TimeDateStamp */
    *(uint16_t *)(fh + 16) = pe64 ? 0xF0 : 0xE0;                   /* SizeOfOptionalHeader */
    /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE / 32BIT_MACHINE (+ DLL) */
    *(uint16_t *)(fh + 18) = (uint16_t)((pe64 ? 0x22 : 0x102) | (dll ? 0x2000 : 0));
    uint8_t *oh = fh + 20;
    *(uint16_t *)oh = pe64 ? 0x20B : 0x10B;
    if (with_text) {
        oh[2] = 14; oh[3] = 20;                                    /* Major/MinorLinkerVersion */
        *(uint32_t *)(oh + 4) = text_raw;                          /* SizeOfCode */
        *(uint32_t *)(oh + 16) = STUB_TEXT_RVA;                    /* AddressOfEntryPoint */
        *(uint32_t *)(oh + 20) = STUB_TEXT_RVA;                    /* BaseOfCode */
    }
    *(uint32_t *)(oh + 8) = raw;                                   /* SizeOfInitializedData */
    if (pe64) tt_wr64_le(oh + 24, dll ? 0x180000000ull : 0x140000000ull);   /* ImageBase */
    else {
        if (with_text) tt_wr32_le(oh + 24, rsrc_rva);          /* BaseOfData */
        tt_wr32_le(oh + 28, dll ? 0x10000000u : 0x400000u);
    }
    *(uint32_t *)(oh + 32) = 0x1000;                               /* SectionAlignment */
    *(uint32_t *)(oh + 36) = 0x200;                                /* FileAlignment */
    *(uint16_t *)(oh + 40) = 10;                                   /* OS version */
    *(uint16_t *)(oh + 44) = 10;                                   /* Image version */
    *(uint16_t *)(oh + 48) = 10;                                   /* subsystem version */
    bool native_sys = is_kernel_stub_file(file);
    *(uint32_t *)(oh + 56) = native_sys && with_text ? TT_KERNEL_STUB_IMAGE_SIZE : rsrc_rva + ((raw + 0xFFF) & ~0xFFFu);   /* SizeOfImage */
    *(uint32_t *)(oh + 60) = HDR;                                  /* SizeOfHeaders */
    /* Subsystem: native (kernel) / console (DLLs, console programs) / GUI */
    *(uint16_t *)(oh + 68) = native_sys ? 1 : (dll || is_console_program(file) ? 3 : 2);
    *(uint16_t *)(oh + 70) = 0x8140;                               /* DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE */
    const uint32_t stack_res = dll ? 0x40000u : 0x100000u;         /* Win11 defaults: 256 KiB DLL (loader.cpp), 1 MiB EXE (CLR needs non-zero) */
    if (pe64) {
        tt_wr64_le(oh + 72, stack_res);                            /* SizeOfStackReserve */
        tt_wr64_le(oh + 80, 0x1000u);                              /* SizeOfStackCommit */
        tt_wr64_le(oh + 88, 0x100000u);                            /* SizeOfHeapReserve */
        tt_wr64_le(oh + 96, 0x1000u);                              /* SizeOfHeapCommit */
    } else {
        tt_wr32_le(oh + 72, stack_res);                            /* SizeOfStackReserve */
        tt_wr32_le(oh + 76, 0x1000u);                              /* SizeOfStackCommit */
        tt_wr32_le(oh + 80, 0x100000u);                            /* SizeOfHeapReserve */
        tt_wr32_le(oh + 84, 0x1000u);                              /* SizeOfHeapCommit */
    }
    *(uint32_t *)(oh + (pe64 ? 108 : 92)) = 16;                    /* NumberOfRvaAndSizes */
    uint8_t *dd = oh + (pe64 ? 112 : 96);
    *(uint32_t *)(dd + 2 * 8) = rsrc_rva;                          /* DataDirectory[RESOURCE] */
    *(uint32_t *)(dd + 2 * 8 + 4) = (uint32_t)rs.size();
    uint8_t *sh = oh + (pe64 ? 0xF0 : 0xE0);
    if (with_text) {
        memcpy(sh, ".text", 5);
        *(uint32_t *)(sh + 8) = text_raw;                          /* VirtualSize */
        *(uint32_t *)(sh + 12) = STUB_TEXT_RVA;                    /* VirtualAddress */
        *(uint32_t *)(sh + 16) = text_raw;                         /* SizeOfRawData */
        *(uint32_t *)(sh + 20) = HDR;                              /* PointerToRawData */
        *(uint32_t *)(sh + 36) = 0x60000020;                       /* CNT_CODE | MEM_EXECUTE | MEM_READ */
        memset(b + HDR, 0xCC, text_raw);
        if (dll) {
            /* Minimal DllMain returning TRUE (i386 stdcall cleans 3 args; tzres.dll is loaded via LoadLibrary) */
            static const uint8_t dm64[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
            static const uint8_t dm32[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x0C, 0x00 };
            memcpy(b + HDR, pe64 ? dm64 : dm32, pe64 ? sizeof dm64 : sizeof dm32);
        } else {
            static const uint8_t ep[] = { 0x31, 0xC0, 0xC3 };      /* xor eax, eax; ret */
            memcpy(b + HDR, ep, sizeof ep);
        }
        sh += 40;
    }
    memcpy(sh, ".rsrc", 5);
    *(uint32_t *)(sh + 8) = (uint32_t)rs.size();                   /* VirtualSize */
    *(uint32_t *)(sh + 12) = rsrc_rva;
    *(uint32_t *)(sh + 16) = raw;                                  /* SizeOfRawData */
    *(uint32_t *)(sh + 20) = rsrc_off;                             /* PointerToRawData */
    *(uint32_t *)(sh + 36) = 0x40000040;                           /* INITIALIZED_DATA | MEM_READ */
    memcpy(b + rsrc_off, rs.data(), rs.size());
    /* Standard Windows PE CheckSum (CheckSumMappedFile: 16-bit one's complement sum + file length; CheckSum field is 0 here) */
    *(uint32_t *)(oh + 64) = tt_pe_checksum(v.data(), v.size());
    return v;
}
/* the stub file name of a builtin: "msiexec.exe", "mscoree.dll" */
std::string stub_file(const char *name, bool dll) { return std::string(name) + (dll ? ".dll" : ".exe"); }

/* whether b (the first n bytes of the file named file, the whole file when it is a stub) is our stub: what stub_pe
 * makes for that name, apart from the resources' sizes (a runtime of another build reports another version, or has
 * another type library) and so the RVAs of all data but the first; or a stub with a marker from before. The headers and
 * the whole resource tree (types, type names, ids, languages) are compared: a file a program installed under that name
 * never matches. */
bool stub_of(const uint8_t *b, size_t n, const char *file, bool dll)
{
    if (n < 0x80 || b[0] != 'M' || b[1] != 'Z') return false;
    const char *old = dll ? OLD_DLL_MARKER : OLD_MARKER;
    if (!memcmp(b + 0x40, old, strlen(old))) return true;
    if (!memcmp(b + 0x28, dll ? OLD_DLL_TAG : OLD_TAG, 4) && !memcmp(b + 0x40, DOS_STUB, sizeof DOS_STUB)) return true;
    auto u16 = [b](size_t o) { uint16_t v; memcpy(&v, b + o, 2); return v; };
    auto u32 = [b](size_t o) { uint32_t v; memcpy(&v, b + o, 4); return v; };
    const uint32_t lf = u32(0x3C);   /* a stub of before (rewritten by write_file) or one of now */
    if (n < HDR + 0x50 || (lf != STUB_NT_OFF_OLD && lf != TT_BUILTIN_NT_OFF)) return false;
    const uint16_t nsec = u16(lf + 6);
    if (nsec != 1 && nsec != 2) return false;
    const bool with_text = (nsec == 2);
    const uint32_t rsrc_off = (uint32_t)HDR + (with_text ? STUB_TEXT_RAW : 0u);
    const uint32_t rsrc_rva = with_text ? 0x2000u : 0x1000u;
    if (n < (size_t)rsrc_off + 0x50) return false;
    bool pe64 = b[lf + 4] == 0x64 && b[lf + 5] == 0x86;
    std::vector<uint32_t> entries;
    uint32_t tree;
    std::vector<uint8_t> want = stub_pe(pe64, file, dll, &entries, &tree, lf, with_text);
    const size_t oh = lf + 24, dd = oh + (pe64 ? 112 : 96), sh = oh + (pe64 ? 0xF0 : 0xE0) + (with_text ? 40u : 0u);
    if (!dll && want[oh + 68] == 3 && b[oh + 68] == 2) want[oh + 68] = 2;   /* a console program's GUI stub of before */
    const size_t sh_len = pe64 ? 32u : 16u;
    static const uint8_t zero32[32] = {};
    if (!memcmp(b + oh + 72, zero32, sh_len)) memset(want.data() + oh + 72, 0, sh_len);   /* pre-fix stub with zero stack/heap */
    uint32_t raw = u32(sh + 16);
    bool old_hdr = !with_text && (u32(lf + 8) == 0 && u32(oh + 8) == 0 && u16(oh + 40) == 6 && u16(oh + 44) == 0 && u16(oh + 48) == 6);
    if (old_hdr) {
        /* A stub written before OSVersion 10.0 / TimeDateStamp / SizeOfInitializedData / CheckSum were populated. */
        memset(want.data() + lf + 8, 0, 4);
        memset(want.data() + oh + 8, 0, 4);
        uint16_t v6 = 6, v0 = 0;
        memcpy(want.data() + oh + 40, &v6, 2);
        memcpy(want.data() + oh + 44, &v0, 2);
        memcpy(want.data() + oh + 48, &v6, 2);
    } else if (u32(oh + 8) != raw) {
        return false;
    }
    std::vector<size_t> vary = { oh + 8, oh + 56, oh + 64, dd + 2 * 8 + 4, sh + 8, sh + 16 };   /* sizes & CheckSum that follow the resources' */
    for (size_t i = 0; i < entries.size(); i++) {
        if (i) vary.push_back(rsrc_off + entries[i]);         /* OffsetToData: after data of another size */
        vary.push_back(rsrc_off + entries[i] + 4);            /* Size */
    }
    std::sort(vary.begin(), vary.end());
    if ((uint64_t)rsrc_off + raw != n || n < (uint64_t)rsrc_off + tree) return false;
    for (size_t i = 0, k = 0; i < (size_t)rsrc_off + tree; i++) {   /* headers, .text (if any), and the resource tree */
        if (k < vary.size() && i == vary[k]) { i += 3; k++; continue; }
        if (b[i] != want[i]) return false;
    }
    for (size_t i = 0; i < entries.size(); i++) {      /* every data within the section */
        uint32_t rva = u32(rsrc_off + entries[i]), size = u32(rsrc_off + entries[i] + 4);
        if (rva < rsrc_rva + tree || (uint64_t)rva - rsrc_rva + size > raw) return false;
    }
    return true;
}

/* whether the file at path is our stub of file */
bool file_is_stub(const char *path, const char *file, bool dll)
{
    int fd = tt_open_regular_ro(path);
    if (fd < 0) return false;
    std::vector<uint8_t> b(0x10000);
    ssize_t r = tt_pread_some(fd, b.data(), b.size(), 0);
    close(fd);
    return r > 0 && stub_of(b.data(), (size_t)r, file, dll);
}

bool place_new(const char *tmp, const char *path);
/* write want to path unless it is there already or a real file (installed by something else) has that name. As
 * write_image (review 578 F5): regular files only and nothing through a symbolic link (Z: is the host's root), a
 * temporary file of our own making, no rename over a file that is not a stub of ours. */
std::string make_temp_path(const char *path)
{
    static uint64_t seq;
    char tail[48];
    snprintf(tail, sizeof tail, ".tt-%d-%llu", (int)getpid(), (unsigned long long)__atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED));
    return std::string(path) + tail;
}
std::string prefix_path_str(const char *base, const char *rel)
{
    tt::Malloc<char> b((char *)malloc(4096));
    if (!b) return "";
    return *tt_prefix_path(b.get(), 4096, base, rel) ? std::string(b.get()) : "";
}
bool write_file(const char *path, const std::vector<uint8_t> &want, const char *file, bool dll)
{
    bool ours = false;   /* a file of that name to replace: one of ours */
    struct stat st;
    if (!lstat(path, &st)) {
        if (!S_ISREG(st.st_mode)) return true;   /* a symbolic link or anything else: not ours */
        int fd = tt_open_regular_ro(path, nullptr, true);
        if (fd < 0) return true;
        std::vector<uint8_t> have(want.size() + 0x10000);
        size_t got = 0;
        bool ok_r = tt_read_all_fd(fd, have.data(), have.size(), &got);
        close(fd);
        if (ok_r && got == want.size() && !memcmp(have.data(), want.data(), want.size())) return true;
        if (!ok_r || !stub_of(have.data(), got, file, dll)) return true;
        ours = true;
    }
    std::string tmp = make_temp_path(path);
    unlink(tmp.c_str());
    int fd = tt_open_eintr(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0755);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < want.size()) {
        ssize_t w = write(fd, want.data() + off, want.size() - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) break;
        off += (size_t)w;
    }
    bool ok = off == want.size();
    if (close(fd)) ok = false;
    if (!ok) { unlink(tmp.c_str()); return false; }
    if (!ours) return place_new(tmp.c_str(), path);
    if (rename(tmp.c_str(), path)) { unlink(tmp.c_str()); return false; }
    return true;
}

/* the written temporary file tmp becomes path when there is no file of that name; tmp is gone afterwards. Never over a
 * file another process made meanwhile (true: that one stays); a filesystem without hard links (vfat, exFAT, some
 * FUSE): renameat2(RENAME_NOREPLACE), else a plain rename (review 110 R7: the file was never written there, and the
 * stub installation reran at every start) */
bool place_new(const char *tmp, const char *path)
{
    bool ok = true;
    if (link(tmp, path) && errno != EEXIST) {
        ok = !renameat2(AT_FDCWD, tmp, AT_FDCWD, path, RENAME_NOREPLACE) || errno == EEXIST;
        if (!ok && (errno == EINVAL || errno == ENOSYS)) ok = !rename(tmp, path);
    }
    unlink(tmp);
    return ok;
}

/* a data file of the OS, written when there is no file of that name (an installed one, or one the user replaced, stays) */
bool write_missing(const char *path, const uint8_t *b, size_t n)
{
    struct stat st;
    if (!lstat(path, &st)) return true;
    std::string tmp = make_temp_path(path);
    unlink(tmp.c_str());
    int fd = tt_open_eintr(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, b + off, n - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) break;
        off += (size_t)w;
    }
    bool ok = off == n;
    if (close(fd)) ok = false;
    return ok ? place_new(tmp.c_str(), path) : (unlink(tmp.c_str()), false);
}

/* true when d already ends in a known Windows binary/data file extension (never mistake dotted WinRT DLL names
 * like "windows.storage" or "twinapi.appcore" for having an extension) */
bool has_file_ext(const char *d)
{
    const char *dot = strrchr(d, '.');
    if (!dot || dot == d) return false;
    static const char *const exts[] = { ".dll", ".exe", ".drv", ".ocx", ".cpl", ".acm", ".ax", ".sys", ".tlb" };
    for (const char *ext : exts) if (!strcasecmp(dot, ext)) return true;
    return false;
}
/* the file name of an image DLL ("user32.dll", "windows.storage.dll", "winspool.drv") and its builtin's name */
std::string image_file(const char *d) { return has_file_ext(d) ? std::string(d) : std::string(d) + ".dll"; }

/* the offset of the NT headers when b (the first n bytes of a file) is a builtin's image, else 0. One of now: exactly
 * the DOS part of tt_builtin_dos_header (no Rich header: link writes one) and builtin_headers' TimeDateStamp. One of
 * before Topic 578: a DOS header of "MZ" and e_lfanew 0x40 only (no TimeDateStamp test: images older than Topic 512
 * have none). Both: SizeOfHeaders 0x1000 with a FileAlignment of 0x200 (a linker rounds the headers' size up to
 * FileAlignment only: 0x400; every runtime that wrote image files wrote these two), "PE" for x86-64 or x86. Neither is
 * what a linker writes, so a DLL a program or the user put under a builtin's name never matches (write_image leaves
 * it alone, the loader maps it).
 * The recognised forms are append-only: a form a released runtime wrote stays recognised for good, or its files turn
 * into foreign DLLs in every prefix. The reverse cannot be helped: a runtime older than a form does not know it. */
uint32_t image_nt_off(const uint8_t *b, size_t n)
{
    if (n < 0x40 || b[0] != 'M' || b[1] != 'Z') return 0;
    auto u32 = [b](size_t o) { uint32_t v; memcpy(&v, b + o, 4); return v; };
    const uint32_t lf = u32(0x3C);
    const size_t oh = (size_t)lf + 24;   /* the optional header; FileAlignment +36, SizeOfHeaders +60 in PE32 and PE32+ */
    if ((lf != TT_BUILTIN_NT_OFF && lf != TT_BUILTIN_NT_OFF_WINE && lf != TT_BUILTIN_NT_OFF_OLD) || n < oh + 64) return 0;
    if (lf == TT_BUILTIN_NT_OFF) {
        uint8_t want[TT_BUILTIN_NT_OFF] = {};
        tt_builtin_dos_header(want);
        bool dos_ok = !memcmp(b, want, sizeof want);
        if (!dos_ok) {
            /* Legacy P10 Wine-signed header (e_lfanew = 0xF8 with "Wine builtin DLL" at +0x40 and zeros to 0xF8). */
            static const char wine_sig[32] = "Wine builtin DLL";
            memcpy(want + 0x40, wine_sig, sizeof wine_sig);
            memset(want + 0x60, 0, TT_BUILTIN_NT_OFF - 0x60);
            dos_ok = !memcmp(b, want, sizeof want);
        }
        if (!dos_ok || u32(lf + 8) != TT_BUILTIN_TIMESTAMP) return 0;
    } else if (lf == TT_BUILTIN_NT_OFF_WINE) {
        uint8_t want[TT_BUILTIN_NT_OFF_WINE] = {};
        tt_builtin_dos_header_wine(want);
        bool dos_ok = !memcmp(b, want, sizeof want);
        if (!dos_ok) {
            /* Legacy P11-P24 Wine-signed header (e_lfanew = 0x80 with zeroed +0x60..0x7F). */
            memset(want + 0x60, 0, TT_BUILTIN_NT_OFF_WINE - 0x60);
            dos_ok = !memcmp(b, want, sizeof want);
        }
        if (!dos_ok || u32(lf + 8) != TT_BUILTIN_TIMESTAMP) return 0;
    } else {
        for (size_t i = 2; i < 0x3C; i++) if (b[i]) return 0;
    }
    const uint32_t fa = u32(oh + 36);
    const bool fa_ok = fa == TT_BUILTIN_FILE_ALIGN || (lf == TT_BUILTIN_NT_OFF_WINE && fa == TT_BUILTIN_FILE_ALIGN_WINE);
    if (!fa_ok || u32(oh + 60) != TT_BUILTIN_HEADERS_SIZE) return 0;
    if (memcmp(b + lf, "PE\0\0", 4)) return 0;
    uint16_t mach;
    memcpy(&mach, b + lf + 4, 2);
    return mach == 0x8664 || mach == 0x14C ? lf : 0;
}
bool file_is_image(const char *path)
{
    int fd = tt_open_regular_ro(path);
    if (fd < 0) return false;
    uint8_t b[0x200];
    ssize_t r = tt_pread_some(fd, b, sizeof b, 0);
    close(fd);
    return r > 0 && image_nt_off(b, (size_t)r);
}

/* write the image want to path unless it is there already or another file (one installed by something else) has
 * that name. Sparse: most of a base DLL's 2 MB are the zeros after its directory and thunks. Review 216 L1: a file
 * another program puts there meanwhile stays (no rename over it unless the file there was one of ours); the data
 * reaches the disk before the rename (a crash right after it left a 0-byte file); one of ours left empty, all zeros
 * or partial is written again. */
bool write_image(const char *path, const std::vector<uint8_t> &want)
{
    bool ours = false;   /* a file of that name to replace: one of ours */
    struct stat st;
    if (!lstat(path, &st)) {
        if (!S_ISREG(st.st_mode)) return true;   /* a symbolic link or anything else: not ours */
        int fd = tt_open_regular_ro(path, nullptr, true);
        if (fd < 0) return true;
        std::vector<uint8_t> have(want.size() + 1);
        size_t got = 0;
        bool ok_r = tt_read_all_fd(fd, have.data(), have.size(), &got);
        close(fd);
        if (!ok_r) return true;
        if (got == want.size() && !memcmp(have.data(), want.data(), want.size())) return true;
        static const uint8_t zero[0x1000] = {};
        bool empty = !memcmp(have.data(), zero, std::min<size_t>(got, sizeof zero));   /* no header written: never a DLL */
        /* the start of this image, NT headers included: up to them a DLL link wrote (one another program is
         * writing right now) has the same bytes */
        uint32_t want_lf = TT_BUILTIN_NT_OFF;
        if (want.size() >= 0x40) memcpy(&want_lf, want.data() + 0x3C, 4);
        bool cut = got >= (size_t)want_lf + 8 && got < want.size() && !memcmp(have.data(), want.data(), got);
        bool old_stub = false;
        if (!empty && !cut && !image_nt_off(have.data(), got)) {
            const char *base = strrchr(path, '/');
            base = base ? base + 1 : path;
            old_stub = stub_of(have.data(), got, base, true);
        }
        if (!empty && !cut && !image_nt_off(have.data(), got) && !old_stub) return true;
        ours = true;
    }
    std::string tmp = make_temp_path(path);
    unlink(tmp.c_str());
    int fd = tt_open_eintr(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    bool ok = !tt_ftruncate_eintr(fd, (off_t)want.size());
    static const uint8_t zero[0x1000] = {};
    for (size_t at = 0; ok && at < want.size(); at += 0x1000) {
        size_t n = std::min<size_t>(0x1000, want.size() - at);
        if (memcmp(want.data() + at, zero, n)) {
            if (!tt_pwrite_all(fd, want.data() + at, n, at)) ok = false;
        }
    }
    /* Avoid sequential per-file fsync() across ~125 generated prefix stubs: atomic temp+rename
     * keeps readers consistent, and any power-loss empty/partial file is regenerated above. */
    if (close(fd)) ok = false;
    if (!ok) { unlink(tmp.c_str()); return false; }
    if (!ours) return place_new(tmp.c_str(), path);
    if (rename(tmp.c_str(), path)) { unlink(tmp.c_str()); return false; }
    return true;
}

bool safe_prefix_dir(const char *path, bool *skipped)
{
    struct stat st;
    if (!lstat(path, &st)) {
        if (S_ISDIR(st.st_mode)) return true;
        if (skipped) *skipped = true;
        return false;   /* symlink or non-directory: never traverse out of prefix */
    }
    return !mkdir(path, 0755) || (!lstat(path, &st) && S_ISDIR(st.st_mode));
}

bool write_stub(const char *path, bool pe64, const char *name, bool dll)
{
    std::string f = stub_file(name, dll);
    return write_file(path, stub_pe(pe64, f.c_str(), dll), f.c_str(), dll);
}

/* Match actctx.cpp (tt_sxs_prefix_init) and loader.cpp (comctl32_v6_win_path) WinSxS assembly directory key. */
void comctl32_v6_sxs_key(char *out, size_t outsz, bool arch64)
{
    char key[160];
    snprintf(key, sizeof key, "%s_microsoft.windows.common-controls_6595b64144ccf1df_6.0.%d.%d_none_",
             arch64 ? "amd64" : "x86", TT_WIN_BUILD, TT_WIN_UBR);
    uint64_t h = tt_fnv1a_64(key, strlen(key));
    snprintf(out, outsz, "%s%016llx", key, (unsigned long long)h);
}

/* what a killed start left in the folders these files are in (under PrefixInstallLock, before the first is written) */
void remove_stale_temps(const char *prefix)
{
    auto clean_dir = [](const char *dir) {
        int fd = tt_open_eintr(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return;
        tt_stale_temps_remove(fd, ".tt-");
        close(fd);
    };
    for (const char *rel : { "drive_c/windows", "drive_c/windows/system32", "drive_c/windows/SysWOW64", "drive_c/windows/system32/wbem", "drive_c/windows/SysWOW64/wbem",
                             "drive_c/windows/system32/drivers", "drive_c/windows/SysWOW64/drivers", "drive_c/windows/servicing", "x86_64-windows" }) {
        std::string dir = prefix_path_str(prefix, rel);
        if (!dir.empty()) clean_dir(dir.c_str());
    }
    std::string sxs = prefix_path_str(prefix, "drive_c/windows/winsxs");
    struct stat sst;
    if (!sxs.empty() && !lstat(sxs.c_str(), &sst) && S_ISDIR(sst.st_mode)) {
        for (int arch64 = 0; arch64 < 2; arch64++) {
            char key[192];
            comctl32_v6_sxs_key(key, sizeof key, arch64 != 0);
            std::string dir = prefix_path_str(sxs.c_str(), key);
            if (!dir.empty()) clean_dir(dir.c_str());
        }
    }
}

bool stamp_matches(const char *stamp, const char *key)
{
    if (!key[0]) return false;
    char have[160] = "";
    int fd = tt_open_regular_ro(stamp);
    if (fd < 0) return false;
    size_t got = 0;
    bool ok_r = tt_read_all_fd(fd, have, sizeof have - 1, &got);
    close(fd);
    if (!ok_r || got == 0) return false;
    have[got] = 0;
    return !strcmp(have, key);
}

/* Serializes concurrent 32-bit and 64-bit prefix stub/image installs on the same prefix so
 * neither process can race place_new/rename over system32/. */
struct PrefixInstallLock {
    tt::ScopedFlockFd lk;
    explicit PrefixInstallLock(const char *prefix)
    {
        std::string lp = std::string(prefix) + "/.titania-images.lock";
        int fd;
        do { fd = open(lp.c_str(), O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0644); } while (fd < 0 && errno == EINTR);
        if (fd >= 0) {
            lk.reset(fd);
            lk.lock(LOCK_EX);
        }
    }
};
} // namespace

bool tt_write_missing(const char *path, const uint8_t *b, size_t n) { return write_missing(path, b, n); }

/* the stubs of every builtin program in a prefix. Review 75 F6: a stamp in the prefix (this runtime's binary and
 * options) makes this one small read per process start; the stubs are built and compared only when the runtime
 * changed (an update brings new stubs) or the stamp is missing. A stub deleted meanwhile stays deleted until then. */
void tt_builtin_programs_install(const char *prefix)
{
    char key[160] = "";
    struct stat st;
    if (!stat(tt_runtime_binary_path(), &st))
        snprintf(key, sizeof key, "%llx:%llx:%llx:%lld.%09ld", (unsigned long long)st.st_dev, (unsigned long long)st.st_ino,
                 (unsigned long long)st.st_size, (long long)st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
    std::string stamp = std::string(prefix) + (TT_64 ? "/.titania-stubs-64" : "/.titania-stubs-32");
    if (stamp_matches(stamp.c_str(), key)) return;
    PrefixInstallLock lk(prefix);
    if (stamp_matches(stamp.c_str(), key)) return;
    remove_stale_temps(prefix);
    bool all = true;
    std::string win = prefix_path_str(prefix, "drive_c/windows");   /* in the prefix's case: a Wine-made one has windows/syswow64 (audit 6.6) */
    std::string sys64 = prefix_path_str(prefix, "drive_c/windows/system32");
    std::string sys32 = prefix_path_str(prefix, "drive_c/windows/SysWOW64");
    if (win.empty() || sys64.empty() || sys32.empty()) return;
    std::string p;
    for (const Program &pr : programs) {
        if (pr.entry == tt_belauncher_main) continue;   /* tt_belauncher_install: only for a BattlEye launcher */
        if (pr.entry == tt_iexplore_main) {
            for (int arch64 = 0; arch64 < 2; arch64++) {
                const char *pf_rel = arch64 ? "drive_c/Program Files" : "drive_c/Program Files (x86)";
                const char *ie_rel = arch64 ? "drive_c/Program Files/Internet Explorer" : "drive_c/Program Files (x86)/Internet Explorer";
                bool skipped = false;
                std::string pf = prefix_path_str(prefix, pf_rel);
                if (pf.empty() || !safe_prefix_dir(pf.c_str(), &skipped)) {
                    if (!skipped) all = false;
                    continue;
                }
                std::string ie = prefix_path_str(prefix, ie_rel);
                if (ie.empty() || !safe_prefix_dir(ie.c_str(), &skipped)) {
                    if (!skipped) all = false;
                    continue;
                }
                p = ie + "/" + pr.name + ".exe";
                all &= write_stub(p.c_str(), arch64 != 0, pr.name, false);
            }
            continue;
        }
        if (pr.entry == tt_unsecapp_main) {   /* C:\windows\system32\wbem\unsecapp.exe and SysWOW64\wbem\unsecapp.exe */
            for (int arch64 = 0; arch64 < 2; arch64++) {
                bool skipped = false;
                const char *wb_rel = arch64 ? "drive_c/windows/system32/wbem" : "drive_c/windows/SysWOW64/wbem";
                std::string wb = prefix_path_str(prefix, wb_rel);
                if (wb.empty() || !safe_prefix_dir(wb.c_str(), &skipped)) {
                    if (!skipped) all = false;
                    continue;
                }
                p = wb + "/" + pr.name + ".exe";
                all &= write_stub(p.c_str(), arch64 != 0, pr.name, false);
            }
            continue;
        }
        if (pr.entry == tt_explorer_main || pr.entry == tt_regedit_main) {   /* C:\windows\explorer.exe, regedit.exe, and the 32-bit ones in SysWOW64 */
            p = win + "/" + pr.name + ".exe";
            all &= write_stub(p.c_str(), true, pr.name, false);
        } else {
            p = sys64 + "/" + pr.name + ".exe";
            all &= write_stub(p.c_str(), true, pr.name, false);
        }
        p = sys32 + "/" + pr.name + ".exe";
        all &= write_stub(p.c_str(), false, pr.name, false);
    }
    /* mscoree/taskschd for this architecture are installed as full builtin PE images by tt_builtin_images_install;
     * write the cross-arch stub only for the other directory (upgraded to a full image when that arch runs). */
    for (const char *d : stub_dlls) {
        if (TT_64) {
            p = sys32 + "/" + d + ".dll";
            all &= write_stub(p.c_str(), false, d, true);
        } else {
            p = sys64 + "/" + d + ".dll";
            all &= write_stub(p.c_str(), true, d, true);
        }
    }
    for (const char *d : resource_dlls) {
        p = sys64 + "/" + d + ".dll";
        all &= write_stub(p.c_str(), true, d, true);
        p = sys32 + "/" + d + ".dll";
        all &= write_stub(p.c_str(), false, d, true);
    }
    for (const KernelStub &ks : kernel_stubs) {
        p = sys64 + "/" + ks.file;
        bool dll = is_dll_file(ks.file);
        all &= write_file(p.c_str(), stub_pe(true, ks.file, dll), ks.file, dll);
    }
    {
        bool skipped = false;
        std::string srv = prefix_path_str(prefix, "drive_c/windows/servicing");
        if (srv.empty() || !safe_prefix_dir(srv.c_str(), &skipped)) {
            if (!skipped) all = false;
        } else {
            p = srv + "/TrustedInstaller.exe";
            all &= write_file(p.c_str(), stub_pe(true, "TrustedInstaller.exe", false), "TrustedInstaller.exe", false);
        }
    }
    for (const char *rel : { "drive_c/windows/system32/drivers", "drive_c/windows/SysWOW64/drivers" }) {
        std::string drv = prefix_path_str(prefix, rel);
        if (drv.empty()) continue;
        mkdir(drv.c_str(), 0755);
        struct stat dst;
        if (lstat(drv.c_str(), &dst) || !S_ISDIR(dst.st_mode)) { all = false; continue; }
        for (const char *ds : driver_stubs) {
            p = drv + "/" + ds;
            all &= write_file(p.c_str(), stub_pe(true, ds, false), ds, false);
        }
    }
    p = sys64 + "/stdole2.tlb";
    all &= write_missing(p.c_str(), tt_stdole2_w64, (size_t)(tt_stdole2_w64_end - tt_stdole2_w64));
    p = sys32 + "/stdole2.tlb";
    all &= write_missing(p.c_str(), tt_stdole2_w32, (size_t)(tt_stdole2_w32_end - tt_stdole2_w32));
    if (!key[0] || !all) return;   /* a stub that could not be written: tried again at the next start */
    (void)tt_write_file_atomic(stamp.c_str(), key, strlen(key), 0644, true);
}

/* what the images depend on: this runtime's binary and whether ntdll's stubs are the native ones ("": not known) */
static void images_key(char (&key)[160])
{
    extern bool tt_syscall_stubs_native(void);
    struct stat st;
    key[0] = 0;
    if (!stat(tt_runtime_binary_path(), &st))
        snprintf(key, sizeof key, "%llx:%llx:%llx:%lld.%09ld:%lld.%09ld:n%d", (unsigned long long)st.st_dev, (unsigned long long)st.st_ino,
                 (unsigned long long)st.st_size, (long long)st.st_mtim.tv_sec, st.st_mtim.tv_nsec,
                 (long long)st.st_ctim.tv_sec, st.st_ctim.tv_nsec,
                 TT_64 && tt_syscall_stubs_native() ? 1 : 0);
}

#ifdef __x86_64__
/* The proof that the image file of a builtin (open as fd, st its fstat from before the comparison) was compared with the
 * module in memory and has not changed since, so that not every program start reads megabytes again (loader.cpp,
 * tt_builtin_file_back_base_dlls). store false, before the comparison: 1 there is one, 0 there is none, -1 none, and none
 * may be stored; store true, after it: the file was the same, remember it.
 * <prefix>/.titania-images-same has a line of text per DLL, at its place in image_dlls: the runtime, the boot, and the file's
 * identity, size, mtime and ctime. A program can set mtime back, never ctime; the text is compared whole, so a torn,
 * damaged or old one is no proof. Only for this boot: after a power loss a file can have its times and not its data. */
int tt_builtin_image_proof(const char *lname, int fd, const struct stat &st, bool store)
{
    extern bool tt_syscall_stubs_active(void);
    enum : size_t { LINE = 512 };
    size_t at = 0;
    while (at < std::size(image_dlls) && strcmp(image_dlls[at], lname)) at++;
    static const std::string now_id = [] {   /* "<runtime> <boot>", empty: no proof possible */
        char key[160], boot[37];
        images_key(key);
        return key[0] && tt_syscall_stubs_active() && tt_boot_id(boot) ? std::string(key) + " " + boot : std::string();
    }();
    if (at == std::size(image_dlls) || now_id.empty() || !tt_prefix || !*tt_prefix) return -1;
    char want[LINE] = {}, have[LINE];
    snprintf(want, sizeof want, "%s %s %llx:%llx:%llx:%lld.%09ld:%lld.%09ld\n", lname, now_id.c_str(), (unsigned long long)st.st_dev,
             (unsigned long long)st.st_ino, (unsigned long long)st.st_size, (long long)st.st_mtim.tv_sec, st.st_mtim.tv_nsec,
             (long long)st.st_ctim.tv_sec, st.st_ctim.tv_nsec);
    std::string p = std::string(tt_prefix) + "/.titania-images-same";
    int pf = tt_open_eintr(p.c_str(), (store ? O_WRONLY | O_CREAT : O_RDONLY) | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
    bool ok = pf >= 0 && (store ? tt_pwrite_all(pf, want, LINE, at * LINE) :
                                  tt_pread_all(pf, have, LINE, at * LINE) && !memcmp(have, want, LINE));
    if (pf >= 0) close(pf);
    if (ok || store) return ok;
    return tt_ctime_proof(fd, st) ? 0 : -1;
}
#endif

/* The images of the builtins in image_dlls, in system32 (x86: SysWOW64), once per runtime as the stubs (the stamp
 * .titania-images-64/32). After tt_syscall_init: ntdll's file has the system call stubs and every Nt name memory
 * has; without them (0x7FFE1000 taken) nothing is written, a later process does it. */
void tt_builtin_images_install(const char *prefix)
{
    extern bool tt_builtin_image_file(const char *lname, std::vector<uint8_t> &out);   /* loader.cpp */
#if TT_64
    extern bool tt_builtin_image_file_wine(const char *lname, std::vector<uint8_t> &out);   /* loader.cpp */
#endif
    extern bool tt_syscall_stubs_active(void);
    if (TT_64 && !tt_syscall_stubs_active()) return;
    char key[160];
    images_key(key);
    std::string stamp = std::string(prefix) + (TT_64 ? "/.titania-images-64" : "/.titania-images-32");
    if (stamp_matches(stamp.c_str(), key)) return;
    PrefixInstallLock lk(prefix);
    if (stamp_matches(stamp.c_str(), key)) return;
    remove_stale_temps(prefix);
    bool all = true;
    std::vector<uint8_t> img;
    std::string sys = prefix_path_str(prefix, TT_64 ? "drive_c/windows/system32" : "drive_c/windows/SysWOW64");   /* in the prefix's case: a Wine-made one has windows/syswow64 (audit 6.6) */
    if (sys.empty()) return;
#if TT_64
    /* Fallback x86_64-windows/ staging when the runtime tree lacks sibling x86_64-windows/ (un-updated installs). */
    extern std::string tt_runtime_dir();
    std::string pfx_x64w;
    {
        std::string rtd = tt_runtime_dir();
        struct stat wst;
        bool has_rt_x64w = !rtd.empty() && !stat((rtd + "/x86_64-windows").c_str(), &wst) && S_ISDIR(wst.st_mode);
        std::string cand = std::string(prefix) + "/x86_64-windows";
        if (!has_rt_x64w) {
            if (safe_prefix_dir(cand.c_str(), nullptr)) pfx_x64w = std::move(cand);
        } else {
            /* Clean up stale Titania-owned prefix fallback DLLs after upgrading to a runtime with x86_64-windows/ */
            for (const char *n : { "ntdll.dll", "kernel32.dll", "kernelbase.dll" }) {
                std::string stale = cand + "/" + n;
                struct stat sst;
                if (!lstat(stale.c_str(), &sst) && S_ISREG(sst.st_mode) && file_is_image(stale.c_str()))
                    unlink(stale.c_str());
            }
        }
    }
#endif
    std::string p;
    for (const char *d : image_dlls) {
        p = sys + "/" + image_file(d);
        bool ok_img = tt_builtin_image_file(d, img) && write_image(p.c_str(), img);
#if TT_64
        if (ok_img && !pfx_x64w.empty() && (!strcmp(d, "ntdll") || !strcmp(d, "kernel32") || !strcmp(d, "kernelbase"))) {
            std::vector<uint8_t> wimg;
            ok_img = tt_builtin_image_file_wine(d, wimg) && write_image((pfx_x64w + "/" + image_file(d)).c_str(), wimg);
        }
#endif
        all &= ok_img;
        /* Remove stale extensionless dotted Titania images left by earlier prefixes before has_file_ext() */
        if (strchr(d, '.') && !has_file_ext(d)) {
            std::string stale = sys + "/" + d;
            struct stat sst;
            if (!lstat(stale.c_str(), &sst) && S_ISREG(sst.st_mode) && file_is_image(stale.c_str())) unlink(stale.c_str());
        }
    }
    /* Remove retired/arch-specific Titania synthetic images left on upgraded prefixes. */
    static const char *const retired_image_dlls[] = {
        "synchronization.dll",
#if TT_64
        "msscript.ocx", "dmime.dll", "dmstyle.dll", "dmband.dll", "dmcompos.dll", "dmscript.dll",
        "olepro32.dll",
#else
        "qmgr.dll",
        "wiaservc.dll",
#endif
    };
    for (const char *r : retired_image_dlls) {
        std::string stale = sys + "/" + r;
        struct stat sst;
        if (!lstat(stale.c_str(), &sst) && S_ISREG(sst.st_mode) && file_is_image(stale.c_str())) unlink(stale.c_str());
    }
    std::string wbem = sys + "/wbem";
    mkdir(wbem.c_str(), 0755);
    for (const char *d : wbem_image_dlls) {
        p = wbem + "/" + image_file(d);
        all &= tt_builtin_image_file(d, img) && write_image(p.c_str(), img);
    }
    /* WinSxS Common-Controls v6 (amd64 & x86): current arch gets the full synthetic comctl32_v6 PE image
     * (matching loader.cpp's FullDllName for CreateFile/CryptQueryObject/integrity scans); the other arch
     * gets a PE32/PE32+ stub with v6 version info (upgraded cleanly by write_image when that arch runs). */
    std::string sxs = prefix_path_str(prefix, "drive_c/windows/winsxs");
    bool sxs_skipped = false;
    if (!sxs.empty() && safe_prefix_dir(sxs.c_str(), &sxs_skipped)) {
        for (int arch64 = 0; arch64 < 2; arch64++) {
            char skey[192];
            comctl32_v6_sxs_key(skey, sizeof skey, arch64 != 0);
            bool dir_skipped = false;
            std::string sxs_dir = prefix_path_str(sxs.c_str(), skey);
            if (sxs_dir.empty() || !safe_prefix_dir(sxs_dir.c_str(), &dir_skipped)) {
                if (!dir_skipped) all = false;
                continue;
            }
            p = sxs_dir + "/comctl32.dll";
            if ((arch64 != 0) == (TT_64 != 0))
                all &= tt_builtin_image_file("comctl32_v6", img) && write_image(p.c_str(), img);
            else
                all &= write_file(p.c_str(), stub_pe(arch64 != 0, "comctl32_v6.dll", true), "comctl32_v6.dll", true);
        }
    } else if (!sxs_skipped) {
        all = false;
    }
#if !TT_64
    /* A 32-bit-only prefix (before any 64-bit process runs) still needs authentic PE32+ DLL stubs in
     * system32/ for WoW64 callers that disable FS redirection (version:info, msi:install). write_file()
     * never overwrites existing full 64-bit images or native DLLs, and write_image() upgrades these
     * stubs cleanly once a 64-bit process runs. */
    std::string sys64 = prefix_path_str(prefix, "drive_c/windows/system32");
    bool sys64_skipped = false;
    if (!sys64.empty() && safe_prefix_dir(sys64.c_str(), &sys64_skipped)) {
        static const char *const x86_only[] = {
            "olepro32", "dmime", "dmstyle", "dmband", "dmcompos", "dmscript", "msscript.ocx",
        };
        auto is_x86_only = [](const char *name) {
            for (const char *x : x86_only) if (!strcmp(name, x)) return true;
            return false;
        };
        auto install_sys64_stub = [&](const std::string &dir, const char *d) {
            std::string fn = image_file(d);
            p = dir + "/" + fn;
            all &= write_file(p.c_str(), stub_pe(true, fn.c_str(), true), fn.c_str(), true);
        };
        for (const char *d : image_dlls) if (!is_x86_only(d)) install_sys64_stub(sys64, d);
        for (const char *d : x64_only_image_dlls) install_sys64_stub(sys64, d);
        std::string wbem64 = sys64 + "/wbem";
        bool wbem_skipped = false;
        if (safe_prefix_dir(wbem64.c_str(), &wbem_skipped)) {
            for (const char *d : wbem_image_dlls) install_sys64_stub(wbem64, d);
        } else if (!wbem_skipped) {
            all = false;
        }
    } else if (!sys64_skipped) {
        all = false;
    }
#endif
    if (!key[0] || !all) return;
    (void)tt_write_file_atomic(stamp.c_str(), key, strlen(key), 0644, true);
}

/* WMI's builtins live in system32\wbem, as on Windows: their FullDllName (loader.cpp builtin_module) and image files */
bool tt_builtin_in_wbem(const char *lname)
{
    for (const char *d : wbem_image_dlls) if (!strcmp(lname, d)) return true;
    return false;
}

/* this process's system32 (x86: SysWOW64), the mtime of tt_builtin_images_install's stamp (an update rewrites it) and
 * whether files can be written there: once per process (rev-837: ~500 system calls per start otherwise) */
struct ImageDir { std::string sys; timespec stamp; bool writable; };
static const ImageDir &image_dir()
{
    static const ImageDir d = [] {
        ImageDir r{};
        if (!tt_prefix) return r;
        r.sys = prefix_path_str(nullptr, TT_64 ? "drive_c/windows/system32" : "drive_c/windows/SysWOW64");
        if (r.sys.empty()) return r;
        std::string stamp = std::string(tt_prefix) + (TT_64 ? "/.titania-images-64" : "/.titania-images-32");
        struct stat st;
        if (!stat(stamp.c_str(), &st)) r.stamp = st.st_mtim;
        r.writable = !access(r.sys.c_str(), W_OK);
        return r;
    }();
    return d;
}

/* The image file of the builtin lname (lowercase, no .dll) just loaded, where its FullDllName names it, when no file of
 * that name is there: programs open every loaded module's file (bug: XignCode's integrity scan failed on xinput1_3,
 * winevulkan and atiadlxx, error E019100B in Black Desert). Only once loaded: a fresh prefix still has no xinput1_1-1_3
 * for the DirectX installer, no atiadlxx without an AMD GPU. A file there (a native DLL) stays; an unwritable prefix:
 * nothing, the load goes on. One of ours older than the images' stamp (written by a runtime before an update) or empty
 * (a crash while writing) is written again (rev-837). */
void tt_builtin_image_ensure(const char *lname)
{
    extern bool tt_builtin_image_file(const char *lname, std::vector<uint8_t> &out);   /* loader.cpp */
    for (const char *d : image_dlls) if (!strcmp(lname, d)) return;   /* tt_builtin_images_install keeps those current */
    for (const char *d : wbem_image_dlls) if (!strcmp(lname, d)) return;
    for (const char *d : stub_dlls) if (!strcmp(lname, d)) return;   /* their stub file, never an image */
    for (const char *d : resource_dlls) if (!strcmp(lname, d)) return;
    const ImageDir &dir = image_dir();
    if (!dir.writable) return;   /* a read-only prefix: no image built for nothing */
    struct stat st;
    std::string p = prefix_path_str(dir.sys.c_str(), image_file(lname).c_str());
    if (p.empty()) return;   /* in any case: a native DLL is found */
    bool had = !lstat(p.c_str(), &st);
    if (had) {
        if (!S_ISREG(st.st_mode)) return;   /* a symbolic link or anything else: not ours */
        bool older = st.st_mtim.tv_sec < dir.stamp.tv_sec ||
                     (st.st_mtim.tv_sec == dir.stamp.tv_sec && st.st_mtim.tv_nsec < dir.stamp.tv_nsec);
        if (st.st_size > 0 && (!older || !file_is_image(p.c_str()))) return;   /* current, or a native DLL */
    }
    std::vector<uint8_t> img;
    /* an unchanged image keeps its old mtime in write_image: touched, so the next start takes the fast path */
    if (tt_builtin_image_file(lname, img) && write_image(p.c_str(), img) && had) utimensat(AT_FDCWD, p.c_str(), nullptr, AT_SYMLINK_NOFOLLOW);
}

/* titania --builtin NAME (Wine's command line, the Steam tool's files/bin/wine): the stub of the builtin program NAME
 * ("msiexec", "MSIEXEC.EXE") under prefix, for this runtime's architecture, in buf; false for any other name. The
 * launcher, setup and service programs are started by Titania itself and are not named here ("" in buf when the
 * prefix's path is too long). restore: write the stub
 * when it is missing (deleted while the stamp of tt_builtin_programs_install stayed current). */
bool tt_builtin_program_stub(const char *prefix, const char *name, char *buf, size_t n, bool restore)
{
    size_t l = strlen(name);
    if (l > 4 && !strcasecmp(name + l - 4, ".exe")) l -= 4;
    for (const Program &pr : programs) {
        if (pr.entry == tt_belauncher_main || pr.entry == tt_redist_ui_main || pr.entry == tt_svchost_main || pr.entry == tt_services_main || pr.entry == tt_unsecapp_main) continue;
        if (strlen(pr.name) != l || strncasecmp(name, pr.name, l)) continue;
        const char *rel = pr.entry == tt_iexplore_main
            ? (TT_64 ? "drive_c/Program Files/Internet Explorer" : "drive_c/Program Files (x86)/Internet Explorer")
            : ((pr.entry == tt_explorer_main || pr.entry == tt_regedit_main) && TT_64) ? "drive_c/windows"
            : TT_64 ? "drive_c/windows/system32" : "drive_c/windows/SysWOW64";
        /* too long: buf "", never a path from the host's root (review 220 R-L2) */
        std::string dir = prefix_path_str(prefix, rel);   /* in the prefix's case (audit 6.6) */
        if (dir.empty()) {
            if (n) buf[0] = 0;
            return true;
        }
        bool can_write = restore;
        if (restore && pr.entry == tt_iexplore_main) {
            std::string pf = prefix_path_str(prefix, TT_64 ? "drive_c/Program Files" : "drive_c/Program Files (x86)");
            can_write = !pf.empty() && safe_prefix_dir(pf.c_str(), nullptr) && safe_prefix_dir(dir.c_str(), nullptr);
        }
        snprintf(buf, n, "%s/%s.exe", dir.c_str(), pr.name);
        if (can_write && access(buf, F_OK)) write_stub(buf, TT_64, pr.name, false);
        return true;
    }
    return false;
}

/* belauncher.exe (system32 and SysWOW64) only in a prefix where a game's BattlEye launcher is about to be replaced
 * (tt_anticheat_launcher 3: BattlEye on, a runtime installed): other prefixes never get it. True when it is there. */
bool tt_belauncher_install(const char *prefix)
{
    std::string p = prefix_path_str(prefix, "drive_c/windows/SysWOW64/belauncher.exe");   /* in the prefix's case (audit 6.6) */
    if (!p.empty()) write_stub(p.c_str(), false, "belauncher", false);
    p = prefix_path_str(prefix, "drive_c/windows/system32/belauncher.exe");
    return !p.empty() && write_stub(p.c_str(), true, "belauncher", false);
}

bool tt_builtin_image_at(const char *unix_path);
/* rel ("ddraw.dll", "wbem/wbemprox.dll") is a file the 32-bit runtime puts into SysWOW64, whether it has run in this prefix or not */
bool tt_builtin_in_syswow64(const char *rel)
{
    auto is = [&](const char *d) {
        const size_t n = strlen(d);
        return !strncasecmp(rel, d, n) && (has_file_ext(d) ? !rel[n] : !strcasecmp(rel + n, ".dll"));
    };
    if (!strncasecmp(rel, "wbem/", 5)) { rel += 5; return std::any_of(std::begin(wbem_image_dlls), std::end(wbem_image_dlls), is); }
    return std::any_of(std::begin(image_dlls), std::end(image_dlls), is) && std::none_of(std::begin(x64_only_image_dlls), std::end(x64_only_image_dlls), is);
}
/* a stub DLL file or an image file of a builtin (never mapped as code: the loader serves the builtin) */
bool tt_builtin_stub_file(const char *unix_path)
{
    /* review 75 F6: only a file named as one of the stub/image DLLs is read (no open per native DLL load) */
    const char *base = strrchr(unix_path, '/');
    base = base ? base + 1 : unix_path;
    bool known_dll = false;
    for (const char *d : stub_dlls) {
        size_t n = strlen(d);
        if (!strncasecmp(base, d, n) && !strcasecmp(base + n, ".dll")) { known_dll = true; break; }
    }
    if (!known_dll) {
        for (const char *d : image_dlls) {
            size_t n = strlen(d);
            if (!strncasecmp(base, d, n) && (has_file_ext(d) ? !base[n] : !strcasecmp(base + n, ".dll"))) { known_dll = true; break; }
        }
    }
    if (!known_dll) {
        for (const char *d : wbem_image_dlls) {
            size_t n = strlen(d);
            if (!strncasecmp(base, d, n) && (has_file_ext(d) ? !base[n] : !strcasecmp(base + n, ".dll"))) { known_dll = true; break; }
        }
    }
#if !TT_64
    if (!known_dll) {
        for (const char *d : x64_only_image_dlls) {
            size_t n = strlen(d);
            if (!strncasecmp(base, d, n) && (has_file_ext(d) ? !base[n] : !strcasecmp(base + n, ".dll"))) { known_dll = true; break; }
        }
    }
#endif
    if (known_dll && file_is_stub(unix_path, base, true)) return true;
    for (const KernelStub &ks : kernel_stubs)
        if (!strcasecmp(base, ks.file)) return file_is_stub(unix_path, ks.file, is_dll_file(ks.file));
    for (const char *ds : driver_stubs)
        if (!strcasecmp(base, ds)) return file_is_stub(unix_path, ds, false);
    return tt_builtin_image_at(unix_path);
}
/* an image file of a builtin (tt_builtin_image_file wrote it): only a file of one of their names is read */
bool tt_builtin_image_at(const char *unix_path)
{
    const char *base = strrchr(unix_path, '/');
    base = base ? base + 1 : unix_path;
    for (const char *d : image_dlls) {   /* review 216 L3: image_file(d) without a string per name */
        size_t n = strlen(d);
        if (!strncasecmp(base, d, n) && (has_file_ext(d) ? !base[n] : !strcasecmp(base + n, ".dll"))) return file_is_image(unix_path);
    }
    for (const char *d : wbem_image_dlls) {
        size_t n = strlen(d);
        if (!strncasecmp(base, d, n) && (has_file_ext(d) ? !base[n] : !strcasecmp(base + n, ".dll"))) return file_is_image(unix_path);
    }
#if !TT_64
    for (const char *d : x64_only_image_dlls) {
        size_t n = strlen(d);
        if (!strncasecmp(base, d, n) && (has_file_ext(d) ? !base[n] : !strcasecmp(base + n, ".dll"))) return file_is_image(unix_path);
    }
#endif
    /* any other builtin's (tt_builtin_image_ensure), also one served only while something is installed (atiadlxx) */
    extern bool tt_is_builtin_name(const char *lname);   /* loader_builtin.cpp */
    char stem[128];
    size_t n = strlen(base);
    if (n >= sizeof stem) return false;
    for (size_t i = 0; i <= n; i++) stem[i] = (char)tolower((unsigned char)base[i]);
    if (n > 4 && !strcmp(stem + n - 4, ".dll")) stem[n - 4] = 0;
    return tt_is_builtin_name(stem) && file_is_image(unix_path);
}

/* a file Titania writes itself whatever its name: a builtin's stub (program or DLL, for the file name it has) or image
 * (src/process_env.cpp: a SysWOW64 twin's own files never replace Wine's, review 220 H1) */
bool tt_builtin_own_file(const char *unix_path)
{
    const char *base = strrchr(unix_path, '/');
    base = base ? base + 1 : unix_path;
    return file_is_image(unix_path) || file_is_stub(unix_path, base, is_dll_file(base));
}
/* the same under the name Titania gave it: a copy with another name is the program's */
bool tt_builtin_named_file(const char *unix_path)
{
    const char *base = strrchr(unix_path, '/');
    base = base ? base + 1 : unix_path;
    return tt_builtin_image_at(unix_path) || file_is_stub(unix_path, base, is_dll_file(base));
}
uint32_t tt_builtin_image_nt_off(const uint8_t *b, size_t n) { return image_nt_off(b, n); }
void tt_builtin_dos_header(uint8_t *b)
{
    static const uint16_t dos_hdr[] = { 0x5A4D, 0x90, 3, 0, 4, 0, 0xFFFF, 0, 0xB8, 0, 0, 0, 0x40 };   /* as MSVC's link writes it */
    static_assert(0x40 + sizeof DOS_STUB <= 0x80 && TT_BUILTIN_NT_OFF >= 0x80 && TT_BUILTIN_NT_OFF % 8 == 0, "DOS part");
    memcpy(b, dos_hdr, sizeof dos_hdr);
    *(uint32_t *)(b + 0x3C) = TT_BUILTIN_NT_OFF;
    memcpy(b + 0x40, DOS_STUB, sizeof DOS_STUB);
}
void tt_builtin_dos_header_wine(uint8_t *b)
{
    static const char wine_sig[32] = "Wine builtin DLL";
    tt_builtin_dos_header(b);
    *(uint32_t *)(b + 0x3C) = TT_BUILTIN_NT_OFF_WINE;
    memcpy(b + 0x40, wine_sig, sizeof wine_sig);
    /* Wine 11.23 leaves DOS_STUB[0x20..] ("t be run in DOS mode.\r\r\n$") intact at +0x60..+0x78 and zeros +0x79..+0x7F. */
    memset(b + 0x40 + sizeof DOS_STUB, 0, TT_BUILTIN_NT_OFF_WINE - (0x40 + sizeof DOS_STUB));
}

/* test hook (TITANIA_TEST_HOOKS=1, syscall.exe): the image of the builtin lname written to win_path as start-up writes
 * the system32 files; 1: written or an existing file left alone, 0: failed */
static WINAPI DWORD tt_TitaniaImageWriteTest(const char *win_path, const char *lname)
{
    extern bool tt_builtin_image_file(const char *lname, std::vector<uint8_t> &out);   /* loader.cpp */
    if (!win_path || !lname) return 0;
    char *u = tt_win_to_unix(win_path);
    std::vector<uint8_t> img;
    bool ok = u && tt_builtin_image_file(lname, img) && write_image(u, img);
    free(u);
    return ok;
}
TT_EXPORTS("kernel32", builtin_images_test, TT_X(TitaniaImageWriteTest))

/* the builtin entry point of a mapped program image (its file: unix_exe), or null when it is a real program */
int (*tt_builtin_program_entry(const void *base, const char *unix_exe))(void)
{
    /* a stub has our layout (2 sections .text+.rsrc with entry 0x1000, or an older 1/0-section stub with entry 0):
     * a real program is told apart without reading its file */
    const uint8_t *b = (const uint8_t *)base;
    if (b[0] != 'M' || b[1] != 'Z') return nullptr;
    uint32_t lf, entry;
    memcpy(&lf, b + 0x3C, 4);
    if (lf != STUB_NT_OFF_OLD && lf != TT_BUILTIN_NT_OFF) return nullptr;
    uint16_t nsec;
    memcpy(&nsec, b + lf + 6, 2);
    memcpy(&entry, b + lf + 24 + 16, 4);   /* AddressOfEntryPoint */
    bool ok_hdr = !nsec || (nsec == 1 && !entry) || (nsec == 2 && entry == STUB_TEXT_RVA);
    if (!ok_hdr) return nullptr;
    const char *base_name = unix_exe ? strrchr(unix_exe, '/') : nullptr;
    base_name = base_name ? base_name + 1 : unix_exe;
    if (!base_name) return nullptr;
    size_t l = strlen(base_name);
    if (l >= 5 && !strcasecmp(base_name + l - 4, ".exe")) {
        for (const Program &pr : programs)
            if (strlen(pr.name) == l - 4 && !strncasecmp(base_name, pr.name, l - 4)) {
                if (file_is_stub(unix_exe, stub_file(pr.name, false).c_str(), false)) return pr.entry;
                break;
            }
    }
    /* Copied/renamed builtin stub (e.g. copy of cmd.exe): identify by RT_VERSION OriginalFilename and verify stub_of. */
    if (nsec != 1 && nsec != 2) return nullptr;
    int fd = tt_open_regular_ro(unix_exe);
    if (fd < 0) return nullptr;
    std::vector<uint8_t> buf(0x10000);
    ssize_t r = tt_pread_some(fd, buf.data(), buf.size(), 0);
    close(fd);
    const size_t rsrc_off = HDR + (nsec == 2 ? STUB_TEXT_RAW : 0u);
    if (r <= (ssize_t)rsrc_off) return nullptr;
    static const char16_t key[] = u"OriginalFilename";
    const size_t kbytes = sizeof key;
    for (size_t i = rsrc_off + 6; i + kbytes <= (size_t)r; i += 2) {
        if (memcmp(buf.data() + i, key, kbytes)) continue;
        uint16_t vlen = 0, vtype = 0;
        memcpy(&vlen, buf.data() + i - 4, 2);
        memcpy(&vtype, buf.data() + i - 2, 2);
        const size_t voff = i + kbytes;
        if (vtype != 1 || vlen < 5 || vlen > 64 || voff + (size_t)vlen * 2 > (size_t)r) continue;
        char orig[65];
        size_t on = 0;
        bool ascii = true;
        for (size_t j = 0; j < vlen; j++) {
            uint16_t ch = 0;
            memcpy(&ch, buf.data() + voff + j * 2, 2);
            if (!ch) break;
            if (ch >= 0x80) { ascii = false; break; }
            orig[on++] = (char)ch;
        }
        orig[on] = 0;
        if (!ascii || on < 5 || strcasecmp(orig + on - 4, ".exe")) continue;
        for (const Program &pr : programs)
            if (strlen(pr.name) == on - 4 && !strncasecmp(orig, pr.name, on - 4))
                return stub_of(buf.data(), (size_t)r, stub_file(pr.name, false).c_str(), false) ? pr.entry : nullptr;
    }
    return nullptr;
}
