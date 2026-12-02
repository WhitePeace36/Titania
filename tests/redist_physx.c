/* tests/vcredist.sh: a program importing PhysXLoader.dll (as PhysX 2.x games do), which only the PhysX System
 * Software brings: the entry physx of src/redist.cpp installs it into Program Files and the system Path, where the
 * loader finds it. Prints "PHYSX IMPORT OK <path of the loaded PhysXLoader.dll>". */
#include <windows.h>
#include <stdio.h>

__declspec(dllimport) int redist_r(void);

int main(void)
{
    char path[MAX_PATH] = "";
    int r = redist_r();
    GetModuleFileNameA(GetModuleHandleA("physxloader.dll"), path, MAX_PATH);
    if (r == 100) printf("PHYSX IMPORT OK %s\n", path);
    return 0;
}
