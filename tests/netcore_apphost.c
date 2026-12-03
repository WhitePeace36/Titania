/* A stand-in for .NET's apphost (tests/redist_netcore.sh): it carries the apphost's single-file placeholder (the 8-byte
 * bundle header offset, 0 here, and the bundle signature of dotnet/runtime src/native/corehost/apphost/bundle_marker.cpp),
 * which src/redist_dotnet.cpp recognises an apphost by. It prints what the runtime install left in the prefix for its
 * architecture before it ran. */
#include <windows.h>
#include <stdio.h>

volatile unsigned char placeholder[40] = {
    0, 0, 0, 0, 0, 0, 0, 0,
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae
};

int main(void)
{
    char pf[MAX_PATH], p[MAX_PATH];
    if (!GetEnvironmentVariableA("ProgramFiles", pf, sizeof pf)) return 2;
    snprintf(p, sizeof p, "%s\\dotnet\\dotnet.exe", pf);
    printf("APPHOST RAN %u dotnet=%d\n", placeholder[0], GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES);
    return 0;
}
