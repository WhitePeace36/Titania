/* rvdep.dll of tests/redist_vc140.c: imports d3dx9_43.dll (the DirectX runtime's); rvvc.dll (tests/redist_ui.sh): the same
 * importing vcruntime140.dll */
__declspec(dllimport) int redist_r(void);
__declspec(dllexport) int rvdep_x(void) { return redist_r(); }
