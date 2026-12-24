/*
 * A named object and the handle its maker or opener is about to get. The handle is counted before others can find the name:
 * otherwise a thread that opens and closes the name in between closes the last handle, the name goes, and the next creator makes
 * a second object of that name (bug: two threads owned "the" mutex).
 *
 * tt_shobj_named, tt_named_publish, tt_named_insert (both for the new object and for the one it finds) and tt_named_open leave
 * that one handle counted. It ends in tt_handle_alloc_counted or, on every way out without a handle, in tt_object_handle_unpin,
 * which gives up the reference too.
 */
#ifndef TT_NAMED_OBJECT_H
#define TT_NAMED_OBJECT_H

#include "titania.h"

/* tt_named_lookup for a caller that wants a handle */
tt_object *tt_named_open(const char *name);
/* o becomes this process's object of its name, or another thread was first: then o is given up and theirs returned (bug: both kept
 * their own, which CompareObjectHandles told apart). NULL: theirs is of another type. Everything of o, its security descriptor
 * too, is in place before; no lock held. What the caller says of the name, "new" or "exists", comes from the shared file */
tt_object *tt_named_publish(tt_object *o);
/* the handle; no slot is free: NULL and the count is given up, the reference stays the caller's. counted: false for an object
 * without a name, which has no count yet */
HANDLE tt_handle_alloc_counted(tt_object *o, DWORD access, bool inherit, bool counted = true);

#endif
