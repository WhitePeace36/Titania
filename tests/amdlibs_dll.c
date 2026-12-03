/* tests/amdlibs.c: a game's amd_ags DLL (with FFX: AMD's amdxcffx64.dll). Titania's builtin stands in for it; its version resource (amdlibs_dll.rc)
 * or its exports tell the builtin which AGS interface the game uses. Calling one of these means the
 * builtin was not used. AGS_BOTH: Proton's own amd_ags_x64.dll, which exports the 5.x and the 6.x entry points. */
#include <windows.h>
#ifdef FFX
/* AMD's amdxcffx64.dll (FSR 4 provider): a marker result */
__declspec(dllexport) HRESULT UpdateFfxApiProvider(void *data, UINT size) { (void)data; (void)size; return 0x123; }
#elif !defined AGS_V6 || defined AGS_BOTH
__declspec(dllexport) int agsInit(void *a, void *b, void *c) { (void)a; (void)b; (void)c; return 999; }
__declspec(dllexport) int agsDeInit(void *a) { (void)a; return 999; }
#endif
#ifdef AGS_V6
__declspec(dllexport) int agsInitialize(int v, void *a, void *b, void *c) { (void)v; (void)a; (void)b; (void)c; return 999; }
#endif
#ifdef AGS_V4
__declspec(dllexport) int agsGetEyefinityConfigInfo(void *a, int b, void *c, void *d, void *e) { (void)a; (void)b; (void)c; (void)d; (void)e; return 999; }
#endif
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, void *p) { (void)h; (void)r; (void)p; return TRUE; }
