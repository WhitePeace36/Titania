/*
 * sweep300_oracle.c - suite "q1440wmi": names and CIM types of the properties of the WMI classes Titania has (SW-8). Reads class definitions, no values.
 * One row per class: name:type(a = array, k = key) ... in the order of IWbemClassObject::Next. Frame and output: q1440.h.
 */
#include "q1440.h"
#include <oleauto.h>
#include <wbemcli.h>
#ifdef _MSC_VER
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "wbemuuid.lib")
#endif
static const GUID c_loc = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0, 0xaa, 0, 0x4b, 0x2e, 0x24 } }, i_loc = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0, 0xaa, 0, 0x4b, 0x2e, 0x24 } };
static void grp_classes(int arg)
{
    static const char *const cl[] = { "CIM_ComputerSystem", "CIM_LogicalDevice", "CIM_LogicalDisk", "CIM_LogicalElement", "CIM_ManagedSystemElement", "CIM_OperatingSystem", "CIM_Process", "CIM_Processor", "CIM_StorageExtent", "CIM_System", "CIM_UnitaryComputerSystem", "Win32_BaseBoard", "Win32_Battery", "Win32_BIOS", "Win32_CacheMemory", "Win32_ComputerSystem", "Win32_ComputerSystemProduct", "Win32_DesktopMonitor", "Win32_DiskDrive", "Win32_DiskDriveToDiskPartition", "Win32_DiskPartition", "Win32_DisplayConfiguration", "Win32_DisplayControllerConfiguration", "Win32_IP4RouteTable", "Win32_Keyboard", "Win32_LocalTime", "Win32_LogicalDisk", "Win32_LogicalDiskToPartition", "Win32_MotherboardDevice", "Win32_NetworkAdapter", "Win32_NetworkAdapterConfiguration", "Win32_NetworkAdapterSetting", "Win32_OperatingSystem", "Win32_PageFileUsage", "Win32_PerfFormattedData_PerfOS_Memory", "Win32_PerfFormattedData_PerfOS_Processor", "Win32_PhysicalMedia", "Win32_PhysicalMemory", "Win32_PhysicalMemoryArray", "Win32_PnPEntity", "Win32_PnPSignedDriver", "Win32_PointingDevice", "Win32_Printer", "Win32_Process", "Win32_Processor", "Win32_QuickFixEngineering", "Win32_Service", "Win32_SoundDevice", "Win32_StartupCommand", "Win32_SystemDriver", "Win32_SystemEnclosure", "Win32_TimeZone", "Win32_USBController", "Win32_USBHub", "Win32_UserAccount", "Win32_VideoController", "Win32_Volume", "Win32_WinSAT", "ROOT\\Microsoft\\Windows\\DeviceGuard:Win32_DeviceGuard", "ROOT\\CIMV2\\Security\\MicrosoftTpm:Win32_Tpm", "ROOT\\Microsoft\\Windows\\Storage:MSFT_PhysicalDisk", "ROOT\\Microsoft\\Windows\\Storage:MSFT_Disk", "ROOT\\SecurityCenter2:AntiVirusProduct" };
    IWbemLocator *l = NULL; IWbemServices *s = NULL; char last[80] = ""; HRESULT h = 1; int i; (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED); CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL); CoCreateInstance(&c_loc, NULL, CLSCTX_INPROC_SERVER, &i_loc, (void **)&l);
    for (i = 0; i < (int)(sizeof cl / sizeof *cl); i++) { static char o[5600]; char ns[80] = "ROOT\\CIMV2"; const char *n = strchr(cl[i], ':'); WCHAR w[100]; BSTR b; IWbemClassObject *c = NULL; int k = 0; if (!CASE("%s", n ? n + 1 : cl[i])) continue; if (n) { memcpy(ns, cl[i], (size_t)(n - cl[i])); ns[n - cl[i]] = 0; n++; } else n = cl[i];
        if (!l) { SKIPROW("no_locator"); continue; } if (strcmp(ns, last)) { if (s) s->lpVtbl->Release(s); s = NULL; MultiByteToWideChar(CP_ACP, 0, ns, -1, w, 100); b = SysAllocString(w); h = l->lpVtbl->ConnectServer(l, b, NULL, NULL, NULL, 0, NULL, NULL, &s); SysFreeString(b); if (!h) CoSetProxyBlanket((IUnknown *)s, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE); strcpy(last, ns); }
        if (!s) { g_ret = h; g_exc = 0; ROWST("ConnectServer"); continue; } MultiByteToWideChar(CP_ACP, 0, n, -1, w, 100); b = SysAllocString(w); CALL(s->lpVtbl->GetObject(s, b, 0, NULL, &c, NULL)); SysFreeString(b); o[0] = 0;
        if (c) { LONGLONG r = g_ret; BSTR nm; CIMTYPE t; LONG fl; c->lpVtbl->BeginEnumeration(c, WBEM_FLAG_NONSYSTEM_ONLY); while (nm = NULL, c->lpVtbl->Next(c, 0, &nm, NULL, &t, &fl) == S_OK) { IWbemQualifierSet *q = NULL; VARIANT v; int key = 0; memset(&v, 0, sizeof v); if (!c->lpVtbl->GetPropertyQualifierSet(c, nm, &q)) { key = !q->lpVtbl->Get(q, L"key", 0, &v, NULL); q->lpVtbl->Release(q); } if (strlen(o) < 5500) sprintf(o + strlen(o), "%s%ls:%ld%s%s", k++ ? " " : "", nm, t & 0xFFF, t & CIM_FLAG_ARRAY ? "a" : "", key ? "k" : ""); SysFreeString(nm); } c->lpVtbl->Release(c); g_ret = r; }
        ROWST("%d: %s", k, o); }
}
static const Group groups[] = { { "classes", grp_classes, 0, 0, 70000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440wmi"); }
