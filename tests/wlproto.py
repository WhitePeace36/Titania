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
dialog_mgr = False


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


def check(line):
    global checks
    parts = line.split()
    title, kv = parts[0], parts[1:]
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
        continue
    iface, oid, req, rest = m.group(1), int(m.group(2)), m.group(3), m.group(4)
    a = args_of(rest)
    if iface == 'wl_registry' and req == 'bind' and '"xdg_wm_dialog_v1"' in rest:
        dialog_mgr = True
    elif iface == 'xdg_wm_base' and req == 'get_xdg_surface':
        xdg_surf[a[0][1]] = a[1][1]
        acked.discard(a[0][1])
    elif iface == 'xdg_surface' and req == 'get_toplevel':
        t = Top(a[0][1], oid)
        tops[t.oid] = t
        order.append(t)
    elif iface == 'xdg_surface' and req == 'ack_configure':
        acked.add(oid)
    elif iface == 'xdg_surface' and req == 'destroy':
        xdg_surf.pop(oid, None)
        acked.discard(oid)
    elif iface == 'wl_surface' and req == 'attach':
        surf_buf[oid] = a[0] is not None if a else False
    elif iface == 'wl_surface' and req == 'commit':
        b = surf_buf.pop(oid, None)
        if b is not None:
            surf_has[oid] = b
        t = top_of_surface(oid)
        if t:
            if not surf_has.get(oid):
                unmap(t)
            elif t.xdg in acked:
                t.mapped = True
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
