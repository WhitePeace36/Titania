/*
 * The identity of a COM object: its IUnknown, the same address for all of its interfaces.
 */
#ifndef TT_COM_IDENTITY_H
#define TT_COM_IDENTITY_H

#include "com.h"
#include "com_slots.h"
#include "com_box.h"

namespace tt {

/* Only to compare: the reference is given back. NULL when the object has none. Runs the object's code: no lock may be held. */
inline IUnknown *com_identity(IUnknown *p)
{
    if (!p || !tt_probe_com_slots(p, { 0 }, false)) return nullptr;
    IUnknown *id = nullptr;
    GUID giid = IID_IUnknown;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = p->QueryInterface(giid, (void **)&id); }
    if (hr < 0 || !id) return nullptr;
    tt::com_release_safe(id);
    return id;
}

} // namespace tt

#endif
