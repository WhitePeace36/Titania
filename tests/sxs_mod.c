/* tests/sxs.sh: a DLL with a manifest of its own (resource 2) naming a private assembly next to it; it imports
 * sxsmod.dll, which only that assembly has. tests/sxs.c loads it by path. */
__declspec(dllimport) int sxs_answer(void);
__declspec(dllexport) int sxs_mod_answer(void) { return sxs_answer() + 1; }
