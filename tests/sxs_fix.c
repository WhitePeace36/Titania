/* tests/sxs.sh: the DLL of the test assemblies (as sxsfix.dll in WinSxS, as sxspriv.dll and sxsmod.dll in private
 * assemblies); tests/sxs.c imports it as sxsfix.dll. */
__declspec(dllexport) int sxs_answer(void) { return 7; }
