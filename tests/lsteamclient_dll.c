/* A stand-in for Proton's lsteamclient.dll (tests/steamclient.c) */
#include <windows.h>
__declspec(dllexport) int CreateInterface(void) { return 2; }
__declspec(dllexport) int Steam_BGetCallback(void) { return 2; }
