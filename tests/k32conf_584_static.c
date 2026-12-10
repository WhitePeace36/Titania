/* imports the DLL whose DllMain faults (tests/k32conf_584_dll.c): Windows does not start such a program, the
 * process ends with STATUS_DLL_INIT_FAILED before main (tests/k32conf_584.c checks the exit code) */
__declspec(dllimport) int k32conf_fault_marker(void);
int main(void) { return k32conf_fault_marker(); }
