#!/usr/bin/env python3
"""Checks the xdg-shell requests a client really sent, from its WAYLAND_DEBUG=1 log on stdin.

The test program (wlhints.exe proto) prints lines "WLPROTO CHECK <title> key=value ..." between its
steps; each one is checked against the state the requests so far gave the newest live toplevel with
that title (titles identify the windows, so a toplevel made again without its title fails too):
  mapped=0|1    acked configure and a buffer committed, not unmapped since
  parent=<title>|none   the parent the compositor uses: set_parent to a mapped toplevel (one that is
                not mapped is a null parent, xdg-shell), handed on to the grandparent when the parent
                is unmapped or destroyed (and not restored when it maps again)
  max=0|1 fs=0|1 app=<app id>   set_maximized/set_fullscreen/set_app_id on this toplevel object
  fixed=0|1     set_min_size equal to set_max_size and not 0x0 (a fixed-size toplevel)
  style_delta=N style/size-limit/decoration requests on this toplevel since the previous check (resets counter)
  content_src=0|1  any non-unset wp_viewport.set_source sent on a content subsurface of this toplevel
  dialog=0|1 modal=0|1   xdg_dialog_v1 on it, set_modal (only checked when xdg_wm_dialog_v1 is bound)
A set_parent that would make a toplevel its own ancestor (invalid_parent) fails at once.
The program's own "FAIL ..." lines count as failures, and its "WLHINTS OK" must come.
Prints "WLPROTO OK" when every check held and at least one ran.
"""
import re
import sys

REQ = re.compile(r'->\s+(\w+)#(\d+)\.(\w+)\((.*)\)\s*$')
EVT = re.compile(r'\]\s+(?:\{[^}]*\}\s+)?(\w+)#(\d+)\.(\w+)\((.*)\)\s*$')
OBJ = re.compile(r'(?:new id )?(\w+)#(\d+)|\bnil\b')
failures = []
checks = 0
program_ok = False


class Top:
    def __init__(self, oid, xdg):
        self.oid, self.xdg = oid, xdg
        self.title = self.app = None
        self.parent = None
        self.mapped = self.max = self.fs = False
        self.min_size = self.max_size = (0, 0)
        self.style_reqs = 0
        self.content_src = False
        self.dialog = None
        self.modal = False
        self.alive = True


tops = {}         # xdg_toplevel id -> Top (live ones)
order = []        # every Top, oldest first
xdg_surf = {}     # xdg_surface id -> wl_surface id
acked = set()     # xdg_surface ids with an acked configure
surf_buf = {}     # wl_surface id -> pending attach: True buffer, False nil, None nothing
surf_has = {}     # wl_surface id -> a buffer is committed
dialogs = {}      # xdg_dialog_v1 id -> Top
decos = {}        # zxdg_toplevel_decoration_v1 id -> Top
sub_parent = {}   # wl_surface id (subsurface) -> parent wl_surface id
vp_surf = {}      # wp_viewport id -> wl_surface id
popups = {}       # xdg_popup id -> {'xdg', 'surf', 'parent_xdg', 'parent_layer', 'grab'}
popup_grab_stack = []   # live grabbing xdg_popup ids, bottom to top
layer_surfs = {}  # zwlr_layer_surface_v1 id -> wl_surface id
surf_roles = {}   # wl_surface id -> 'toplevel' | 'popup' | 'layer'
dialog_mgr = False

# cursor / pointer protocol state
cur_mode = 'none'              # 'none', 'shape', 'hidden', 'custom'
cur_surf = None                # active cursor wl_surface id (or None)
cur_hx = cur_hy = 0
cur_shape_dev = None           # live wp_cursor_shape_device_v1 id (or None)
cur_role_surfaces = set()      # wl_surfaces that currently hold the cursor role
ever_cur_surfaces = set()      # wl_surfaces ever used as cursor surfaces
surf_pending_bid = {}          # wl_surface id -> pending wl_buffer id (or None)
surf_last_bid = {}             # wl_surface id -> last committed wl_buffer id
surf_had_pre_role_commit = set()  # wl_surfaces that committed a buffer before wl_pointer.set_cursor
buf_busy = {}                  # wl_buffer id -> True while compositor has not sent release
buf_is_cur = set()             # wl_buffer ids committed to a cursor surface
cur_bad_order = 0              # cursor surface received buffer commit before wl_pointer.set_cursor
cur_premature_destroy = 0      # cursor wl_buffer destroyed before wl_buffer.release
cur_committed_after_role = False
cur_buf_commits = 0
cur_set_after_unlock = False
cur_after_unlock = False
locked_ptrs = set()            # live zwp_locked_pointer_v1 ids


def args_of(s):
    out = []
    for m in OBJ.finditer(s):
        out.append(None if m.group(0) == 'nil' else (m.group(1), int(m.group(2))))
    return out


def top_of_surface(sid):
    for t in tops.values():
        if xdg_surf.get(t.xdg) == sid:
            return t
    return None


def unmap(t):
    if not t.mapped:
        return
    t.mapped = False
    for c in tops.values():
        if c.parent is t:
            c.parent = t.parent


def ancestors(t):
    seen = []
    while t is not None and t not in seen:
        seen.append(t)
        t = t.parent
    return seen


def newest(title):
    for t in reversed(order):
        if t.alive and t.title == title:
            return t
    return None


def check_cursor(kv):
    global checks, cur_buf_commits
    checks += 1
    for item in kv:
        k, v = item.split('=', 1)
        if k == 'mode':
            got = cur_mode
        elif k == 'shape_dev':
            got = '1' if cur_shape_dev is not None else '0'
        elif k == 'surf':
            got = '1' if cur_surf is not None else '0'
        elif k == 'committed_after_role':
            got = '1' if cur_committed_after_role else '0'
        elif k == 'bad_order':
            got = str(cur_bad_order)
        elif k == 'premature_destroy':
            got = str(cur_premature_destroy)
        elif k == 'hx':
            got = str(cur_hx)
        elif k == 'hy':
            got = str(cur_hy)
        elif k == 'after_unlock':
            got = '1' if cur_after_unlock else '0'
        elif k == 'commits_mark':
            cur_buf_commits = 0
            continue
        elif k == 'commits_gt0':
            got = '1' if cur_buf_commits > 0 else '0'
        else:
            failures.append(f'@cursor: unknown key {k}')
            continue
        if got != v:
            failures.append(f'@cursor: {k}={got}, want {v}')


def check(line):
    global checks
    parts = line.split()
    title, kv = parts[0], parts[1:]
    if title == '@cursor':
        check_cursor(kv)
        return
    t = newest(title)
    checks += 1
    if not t:
        failures.append(f'no live toplevel titled "{title}" ({line})')
        return
    for item in kv:
        k, v = item.split('=', 1)
        if k == 'mapped':
            got = '1' if t.mapped else '0'
        elif k == 'parent':
            got = t.parent.title if t.parent else 'none'
        elif k == 'max':
            got = '1' if t.max else '0'
        elif k == 'fs':
            got = '1' if t.fs else '0'
        elif k == 'app':
            got = t.app
        elif k == 'fixed':
            got = '1' if t.min_size == t.max_size != (0, 0) else '0'
        elif k == 'style_mark':
            t.style_reqs = 0
            continue
        elif k == 'style_delta':
            got = str(t.style_reqs)
            t.style_reqs = 0
        elif k == 'content_src':
            got = '1' if t.content_src else '0'
        elif k in ('dialog', 'modal'):
            if not dialog_mgr:
                continue
            got = ('1' if t.dialog else '0') if k == 'dialog' else ('1' if t.dialog and t.modal else '0')
        else:
            failures.append(f'unknown key {k}')
            continue
        if got != v:
            failures.append(f'{title}: {k}={got}, want {v} (xdg_toplevel#{t.oid})')


for raw in sys.stdin:
    line = raw.rstrip('\n')
    i = line.find('WLPROTO CHECK ')
    if i >= 0:
        check(line[i + len('WLPROTO CHECK '):])
        continue
    if line.startswith('FAIL'):
        failures.append('program: ' + line)
        continue
    if 'WLHINTS OK' in line:
        program_ok = True
        continue
    m = REQ.search(line)
    if not m:
        em = EVT.search(line)
        if em:
            eiface, eoid, eevt = em.group(1), int(em.group(2)), em.group(3)
            if eiface == 'wl_buffer' and eevt == 'release':
                buf_busy[eoid] = False
        continue
    iface, oid, req, rest = m.group(1), int(m.group(2)), m.group(3), m.group(4)
    a = args_of(rest)
    if iface == 'wl_registry' and req == 'bind' and '"xdg_wm_dialog_v1"' in rest:
        dialog_mgr = True
    elif iface == 'wl_pointer' and req == 'set_cursor':
        # set_cursor(serial, surface|nil, hotspot_x, hotspot_y)
        nums = [int(x) for x in re.findall(r'(?<![#\w])-?\d+', rest)]
        if a and a[0] is not None:
            sid = a[0][1]
            cur_mode = 'custom'
            cur_surf = sid
            cur_role_surfaces.add(sid)
            ever_cur_surfaces.add(sid)
            if sid in surf_last_bid:
                buf_is_cur.add(surf_last_bid[sid])
            if sid in surf_had_pre_role_commit:
                cur_bad_order += 1
            cur_committed_after_role = False
            cur_set_after_unlock = True
            if len(nums) >= 3:
                cur_hx, cur_hy = nums[-2], nums[-1]
        else:
            cur_mode = 'hidden'
            cur_role_surfaces.clear()
            cur_committed_after_role = False
            cur_set_after_unlock = True
            cur_after_unlock = True
            cur_hx = cur_hy = 0
    elif iface == 'wp_cursor_shape_manager_v1' and req == 'get_pointer':
        if a and a[0] is not None:
            cur_shape_dev = a[0][1]
    elif iface == 'wp_cursor_shape_device_v1' and req == 'set_shape':
        cur_mode = 'shape'
        cur_role_surfaces.clear()
        cur_committed_after_role = False
        cur_set_after_unlock = True
        cur_after_unlock = True
    elif iface == 'wp_cursor_shape_device_v1' and req == 'destroy':
        if cur_shape_dev == oid:
            cur_shape_dev = None
    elif iface == 'zwp_pointer_constraints_v1' and req == 'lock_pointer':
        if a and a[0] is not None:
            locked_ptrs.add(a[0][1])
    elif iface == 'zwp_locked_pointer_v1' and req == 'destroy':
        locked_ptrs.discard(oid)
        cur_set_after_unlock = False
        cur_after_unlock = False
    elif iface == 'wl_buffer' and req == 'destroy':
        if buf_busy.get(oid) and oid in buf_is_cur:
            cur_premature_destroy += 1
        buf_busy.pop(oid, None)
        buf_is_cur.discard(oid)
    elif iface == 'xdg_wm_base' and req == 'get_xdg_surface':
        xdg_surf[a[0][1]] = a[1][1]
        acked.discard(a[0][1])
    elif iface == 'xdg_surface' and req == 'get_toplevel':
        sid = xdg_surf.get(oid)
        if sid is not None and surf_roles.get(sid) not in (None, 'toplevel'):
            failures.append(f'wl_surface#{sid} got xdg_toplevel after role {surf_roles[sid]}')
        if sid is not None:
            surf_roles[sid] = 'toplevel'
        t = Top(a[0][1], oid)
        tops[t.oid] = t
        order.append(t)
    elif iface == 'xdg_surface' and req == 'get_popup':
        pid = a[0][1]
        px = a[1][1] if len(a) > 1 and a[1] is not None else None
        sid = xdg_surf.get(oid)
        if sid is not None and surf_roles.get(sid) not in (None, 'popup'):
            failures.append(f'wl_surface#{sid} got xdg_popup after role {surf_roles[sid]}')
        if sid is not None:
            surf_roles[sid] = 'popup'
        if px is not None and px not in xdg_surf:
            failures.append(f'xdg_popup#{pid} created on dead/unknown parent xdg_surface#{px}')
        popups[pid] = {'xdg': oid, 'surf': sid, 'parent_xdg': px, 'parent_layer': None, 'grab': False}
    elif iface == 'zwlr_layer_shell_v1' and req == 'get_layer_surface':
        ls = a[0][1]
        sid = a[1][1]
        if surf_roles.get(sid) not in (None, 'layer'):
            failures.append(f'wl_surface#{sid} got layer_surface after role {surf_roles[sid]}')
        surf_roles[sid] = 'layer'
        layer_surfs[ls] = sid
    elif iface == 'zwlr_layer_surface_v1' and req == 'get_popup':
        pid = a[0][1]
        if pid in popups:
            popups[pid]['parent_layer'] = oid
    elif iface == 'zwlr_layer_surface_v1' and req == 'destroy':
        for cid, cp in list(popups.items()):
            if cp['parent_layer'] == oid:
                failures.append(f'zwlr_layer_surface_v1#{oid} destroyed with live child xdg_popup#{cid}')
        layer_surfs.pop(oid, None)
    elif iface == 'xdg_popup' and oid in popups:
        if req == 'grab':
            popups[oid]['grab'] = True
            if oid not in popup_grab_stack:
                popup_grab_stack.append(oid)
        elif req == 'destroy':
            if oid in popup_grab_stack and popup_grab_stack[-1] != oid:
                failures.append(f'xdg_wm_base::not_the_topmost_popup: destroyed xdg_popup#{oid} while xdg_popup#{popup_grab_stack[-1]} is topmost')
            px = popups[oid]['xdg']
            for cid, cp in list(popups.items()):
                if cid != oid and cp['parent_xdg'] == px:
                    failures.append(f'xdg_popup#{oid} destroyed with live child xdg_popup#{cid}')
            if oid in popup_grab_stack:
                popup_grab_stack.remove(oid)
            del popups[oid]
    elif iface == 'xdg_surface' and req == 'ack_configure':
        acked.add(oid)
    elif iface == 'xdg_surface' and req == 'destroy':
        for cid, cp in list(popups.items()):
            if cp['parent_xdg'] == oid:
                failures.append(f'xdg_surface#{oid} destroyed with live child xdg_popup#{cid}')
        xdg_surf.pop(oid, None)
        acked.discard(oid)
    elif iface == 'wl_surface' and req == 'attach':
        surf_buf[oid] = a[0] is not None if a else False
        surf_pending_bid[oid] = a[0][1] if (a and a[0] is not None) else None
    elif iface == 'wl_surface' and req == 'commit':
        b = surf_buf.pop(oid, None)
        bid = surf_pending_bid.pop(oid, None)
        if b is not None:
            surf_has[oid] = b
        if bid is not None:
            buf_busy[bid] = True
            surf_last_bid[oid] = bid
            if oid in cur_role_surfaces:
                buf_is_cur.add(bid)
            elif oid not in xdg_surf.values() and oid not in sub_parent:
                surf_had_pre_role_commit.add(oid)
        if oid == cur_surf and oid in cur_role_surfaces:
            cur_committed_after_role = True
            if cur_set_after_unlock:
                cur_after_unlock = True
            if bid is not None:
                cur_buf_commits += 1
        t = top_of_surface(oid)
        if t:
            if not surf_has.get(oid):
                unmap(t)
            elif t.xdg in acked:
                t.mapped = True
    elif iface == 'wl_surface' and req == 'destroy':
        if cur_surf == oid:
            cur_surf = None
        cur_role_surfaces.discard(oid)
        surf_had_pre_role_commit.discard(oid)
        surf_last_bid.pop(oid, None)
        surf_roles.pop(oid, None)
    elif iface == 'wl_subcompositor' and req == 'get_subsurface':
        sub_parent[a[1][1]] = a[2][1]
    elif iface == 'wp_viewporter' and req == 'get_viewport':
        vp_surf[a[0][1]] = a[1][1]
    elif iface == 'wp_viewport' and req == 'set_source':
        sid = vp_surf.get(oid)
        psid = sub_parent.get(sid) if sid is not None else None
        vals = [float(x) for x in re.findall(r'-?\d+(?:\.\d+)?', rest)[:4]]
        if psid is not None and vals != [-1.0, -1.0, -1.0, -1.0]:
            t = top_of_surface(psid)
            if t:
                t.content_src = True
    elif iface == 'zxdg_decoration_manager_v1' and req == 'get_toplevel_decoration':
        t = tops.get(a[1][1])
        if t:
            decos[a[0][1]] = t
    elif iface == 'zxdg_toplevel_decoration_v1' and oid in decos:
        if req == 'set_mode':
            decos[oid].style_reqs += 1
        elif req == 'destroy':
            decos.pop(oid, None)
    elif iface == 'xdg_toplevel' and oid in tops:
        t = tops[oid]
        if req == 'set_title':
            t.title = rest.strip().strip('"')
        elif req == 'set_app_id':
            t.app = rest.strip().strip('"')
        elif req == 'set_maximized':
            t.max = True
            t.style_reqs += 1
        elif req == 'unset_maximized':
            t.max = False
            t.style_reqs += 1
        elif req == 'set_fullscreen':
            t.fs = True
            t.style_reqs += 1
        elif req == 'unset_fullscreen':
            t.fs = False
            t.style_reqs += 1
        elif req in ('set_min_size', 'set_max_size'):
            v = tuple(int(x) for x in re.findall(r'-?\d+', rest)[:2])
            if req == 'set_min_size':
                t.min_size = v
            else:
                t.max_size = v
            t.style_reqs += 1
        elif req == 'set_parent':
            p = tops.get(a[0][1]) if a and a[0] else None
            if p is not None and t in ancestors(p):
                failures.append(f'set_parent cycle: xdg_toplevel#{t.oid} ("{t.title}") under its descendant xdg_toplevel#{p.oid} ("{p.title}")')
            t.parent = p if p is not None and p.mapped else None
        elif req == 'destroy':
            unmap(t)
            t.alive = False
            for c in tops.values():
                if c.parent is t:
                    c.parent = None
            del tops[oid]
    elif iface == 'xdg_wm_dialog_v1' and req == 'get_xdg_dialog':
        t = tops.get(a[1][1])
        if t:
            t.dialog = a[0][1]
            t.modal = False
            dialogs[a[0][1]] = t
    elif iface == 'xdg_dialog_v1' and oid in dialogs:
        t = dialogs[oid]
        if req == 'set_modal':
            t.modal = True
        elif req == 'unset_modal':
            t.modal = False
        elif req == 'destroy':
            t.dialog = None
            t.modal = False
            del dialogs[oid]

if not program_ok:
    failures.append('the program did not end with WLHINTS OK')
for f in failures:
    print('FAIL', f)
if not failures and checks:
    print(f'WLPROTO OK ({checks} checks)')
elif not checks:
    print('FAIL no checks ran (no "WLPROTO CHECK" lines)')
sys.exit(1 if failures or not checks else 0)
