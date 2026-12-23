"""A fake StatusNotifierWatcher + host and notification server for tests/trayicon.c (inside dbus-run-session).

Watcher: org.kde.StatusNotifierWatcher at /StatusNotifierWatcher; RegisterStatusNotifierItem(service) prints
"REGISTER <service>". For every NewTitle of a registered item it reads the item's properties and prints
  "PROPS id=<Id> title=<Title> status=<Status> tip=<ToolTip text> icon=<w>x<h> px=<first pixel ARGB hex>"
and then acts as the host would on the title:
  "go"   Activate(10, 20), ContextMenu(30, 40), SecondaryActivate(1, 2)
  "goA"  Activate(5, 6) twice (a double click)
NewStatus prints "STATUS <status>"; an item whose name leaves the bus prints "GONE <service>".
Notifications: Notify prints "NOTIFY icon=<app_icon> summary=<s> body=<b> image=<w>x<h|none> replaces=<id>" and
answers with a new id; body "click" is followed by ActionInvoked(id, "default"), body "timeout" by
NotificationClosed(id, 1). CloseNotification prints "CLOSE" and emits NotificationClosed(id, 3).
Arguments "late FILE": the watcher name is taken only once FILE exists (Explorer starting after the program).
Prints "FAKE SNI READY" once the bus names are in place (for "late": once the notification server is).
"""
import os, sys
import dbus, dbus.service, dbus.mainloop.glib
from gi.repository import GLib

dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
loop = GLib.MainLoop()
late = "late" in sys.argv[1:]
items = {}

def out(*a):
    print(*a, flush=True)

def item_props(service):
    o = bus.get_object(service, "/StatusNotifierItem")
    return o.GetAll("org.kde.StatusNotifierItem", dbus_interface="org.freedesktop.DBus.Properties")

def on_title(service):
    try:
        p = item_props(service)
    except dbus.DBusException as e:
        out("PROPSFAIL", e.get_dbus_name())
        return
    pix = p.get("IconPixmap", [])
    if pix:
        w, h, data = pix[0]
        icon = "%dx%d" % (w, h)
        px = "".join("%02x" % int(b) for b in data[:4])
    else:
        icon, px = "none", "-"
    tip = p.get("ToolTip", ("", [], "", ""))
    out("PROPS id=%s title=%s status=%s tip=%s icon=%s px=%s" % (p.get("Id"), p.get("Title"), p.get("Status"), tip[2], icon, px))
    it = dbus.Interface(bus.get_object(service, "/StatusNotifierItem"), "org.kde.StatusNotifierItem")
    t = str(p.get("Title"))
    if t == "go":
        it.Activate(10, 20); it.ContextMenu(30, 40); it.SecondaryActivate(1, 2)
        out("CLICKED", service)
    elif t == "goA":
        it.Activate(5, 6); it.Activate(5, 6)
        out("CLICKED", service)
    elif t == "tok_empty":
        it.ProvideXdgActivationToken("")
        it.SecondaryActivate(0, 0)
        out("TOK_EMPTY", service)
    elif t == "tok_ctx":
        it.ProvideXdgActivationToken("tray-ctx-token-517")
        it.ContextMenu(800, 600)
        out("TOK_CTX", service)
    elif t == "tok_replace":
        it.ProvideXdgActivationToken("tok-first")
        it.ProvideXdgActivationToken("tok-second")
        it.Activate(512, 384)
        out("TOK_REPLACE", service)
    elif t == "tok_act":
        it.ProvideXdgActivationToken("tray-act-token-517")
        it.Activate(640, 480)
        out("TOK_ACT", service)
    elif t == "tok_zero":
        it.SecondaryActivate(0, 0)
        out("TOK_ZERO", service)

class Watcher(dbus.service.Object):
    @dbus.service.method("org.kde.StatusNotifierWatcher", in_signature="s", out_signature="", sender_keyword="sender")
    def RegisterStatusNotifierItem(self, service, sender=None):
        out("REGISTER", service)
        items[sender] = service
        def gone(name, old, new, s=service):
            if name == s and not new:
                out("GONE", s)
        bus.add_signal_receiver(gone, signal_name="NameOwnerChanged", dbus_interface="org.freedesktop.DBus", arg0=service)

# (subscribed once, before any item registers, as hosts do: an item's signals right after its registration
# reach us; the bus delivers one sender's messages in order, so the registration is known by then)
def new_title(sender=None):
    if sender in items:
        on_title(items[sender])
def new_status(st, sender=None):
    if sender in items:
        out("STATUS", st)
bus.add_signal_receiver(new_title, signal_name="NewTitle", dbus_interface="org.kde.StatusNotifierItem", sender_keyword="sender")
bus.add_signal_receiver(new_status, signal_name="NewStatus", dbus_interface="org.kde.StatusNotifierItem", sender_keyword="sender")

class Notifications(dbus.service.Object):
    next_id = 0
    @dbus.service.method("org.freedesktop.Notifications", in_signature="susssasa{sv}i", out_signature="u")
    def Notify(self, app, replaces, icon, summary, body, actions, hints, timeout):
        Notifications.next_id += 1
        nid = Notifications.next_id
        img = hints.get("image-data")
        out("NOTIFY icon=%s summary=%s body=%s image=%s replaces=%d app=%s" % (icon, summary, body, "%dx%d" % (img[0], img[1]) if img else "none", replaces, app))
        if body == "click":
            GLib.timeout_add(50, lambda: (self.ActionInvoked(dbus.UInt32(nid), "default"), False)[1])
        elif body == "tok_click":
            GLib.timeout_add(50, lambda: (self.ActivationToken(dbus.UInt32(nid), "balloon-token-517"), self.ActionInvoked(dbus.UInt32(nid), "default"), False)[2])
        elif body == "timeout":
            GLib.timeout_add(50, lambda: (self.NotificationClosed(dbus.UInt32(nid), dbus.UInt32(1)), False)[1])
        return dbus.UInt32(nid)
    @dbus.service.method("org.freedesktop.Notifications", in_signature="u", out_signature="")
    def CloseNotification(self, nid):
        out("CLOSE")
        self.NotificationClosed(dbus.UInt32(nid), dbus.UInt32(3))
    @dbus.service.signal("org.freedesktop.Notifications", signature="us")
    def ActivationToken(self, nid, token):
        pass
    @dbus.service.signal("org.freedesktop.Notifications", signature="us")
    def ActionInvoked(self, nid, key):
        pass
    @dbus.service.signal("org.freedesktop.Notifications", signature="uu")
    def NotificationClosed(self, nid, reason):
        pass

names = [dbus.service.BusName("org.freedesktop.Notifications", bus)]
Notifications(bus, "/org/freedesktop/Notifications")
watcher = Watcher(bus, "/StatusNotifierWatcher")
def take_watcher():
    names.append(dbus.service.BusName("org.kde.StatusNotifierWatcher", bus))
    out("WATCHER UP")
def poll_go(path):
    if not os.path.exists(path): return True
    take_watcher()
    return False
if late:
    GLib.timeout_add(20, poll_go, sys.argv[sys.argv.index("late") + 1])
else:
    take_watcher()
out("FAKE SNI READY")
GLib.timeout_add_seconds(int(next((a for a in sys.argv[1:] if a.isdigit()), "60")), loop.quit)
loop.run()
