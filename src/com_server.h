/* Class objects and instances for the runtime's own code (com_runtime.cpp): as CoGetClassObject/CoCreateInstance, which
 * programs call, but without their demand that the thread has initialised COM */
#pragma once
#include "com.h"
HRESULT tt_dll_get_class_object(const GUID *clsid, const GUID *iid, void **out);   /* a builtin DLL's DllGetClassObject */
HRESULT tt_co_create_inproc(const GUID &clsid, const GUID &iid, void **out);   /* also where Windows loads the server itself (MFT activation) */
