/*
 * The identity of a COM object: its IUnknown, the same address for all of its interfaces.
 */
#ifndef TT_COM_IDENTITY_H
#define TT_COM_IDENTITY_H

#include "com.h"

namespace tt {

/* Only to compare: the reference is given back. NULL when the object has none. Runs the object's code: no lock may be held. */
inline IUnknown *com_identity(IUnknown *p)
{
    IUnknown *id = nullptr;
    if (!p || p->QueryInterface(IID_IUnknown, (void **)&id) < 0 || !id) return nullptr;
    id->Release();
    return id;
}

} // namespace tt

#endif
