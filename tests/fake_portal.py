"""A fake org.freedesktop.portal.FileChooser for tests/filedlg.c (run inside dbus-run-session).

It answers at once and reports what it was asked through the names it returns, so the test can
check the request from the Windows side:

  OpenFile  title "cancel": response 1 (cancelled); title "fail": response 2.
            directory=true: the current folder itself.
            multiple=true: <folder>/one.txt and <folder>/two.txt.
            otherwise: <folder>/open-f<number of filters>-c<current filter name>.txt
  SaveFile  <folder>/<current_name>, or <folder>/unnamed; "cancel" as for OpenFile.
  A title "then cancel" answers every second request with 1 (cancelled).
  A title "lastfilter" answers with the last filter as the chosen one, otherwise the current filter.
  <folder> is current_folder, or /tmp. Every request is also printed ("REQUEST ...").

Usage: dbus-run-session -- sh -c 'python3 -I tests/fake_portal.py & ...'
"""
import sys
import dbus, dbus.service, dbus.mainloop.glib
from gi.repository import GLib

dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
loop = GLib.MainLoop()

class Request(dbus.service.Object):
    @dbus.service.signal("org.freedesktop.portal.Request", signature="ua{sv}")
    def Response(self, code, results):
        pass

requests = []
asked_again = False

def answer(sender, options, title, uris_for):
    token = str(options.get("handle_token", "t"))
    path = "/org/freedesktop/portal/desktop/request/%s/%s" % (sender[1:].replace(".", "_"), token)
    req = Request(bus, path)
    requests.append(req)
    folder = bytes(options["current_folder"]).rstrip(b"\0").decode() if "current_folder" in options else "/tmp"
    filters = list(options.get("filters", []))
    current = options.get("current_filter")
    print("REQUEST title=%s folder=%s filters=%d current=%s multiple=%s directory=%s name=%s label=%s" % (
        title, folder, len(filters), current[0] if current else "-", bool(options.get("multiple", False)),
        bool(options.get("directory", False)), options.get("current_name", "-"), options.get("accept_label", "-")), flush=True)
    global asked_again
    asked_again = title == "then cancel" and not asked_again
    if title == "cancel" or title == "then cancel" and not asked_again: code, results = 1, {}
    elif title == "fail": code, results = 2, {}
    else:
        uris = ["file://" + p.replace(" ", "%20") for p in uris_for(folder, filters, current)]
        results = {"uris": dbus.Array(uris, signature="s")}
        chosen = filters[-1] if title == "lastfilter" and filters else current
        if chosen is not None: results["current_filter"] = dbus.Struct((chosen[0], chosen[1]), signature="sa(us)")
        code = 0
    GLib.timeout_add(30, lambda: (req.Response(dbus.UInt32(code), dbus.Dictionary(results, signature="sv")), False)[1])
    return dbus.ObjectPath(path)

class FileChooser(dbus.service.Object):
    @dbus.service.method("org.freedesktop.portal.FileChooser", in_signature="ssa{sv}", out_signature="o", sender_keyword="sender")
    def OpenFile(self, parent, title, options, sender=None):
        def uris(folder, filters, current):
            if options.get("directory", False): return [folder]
            if options.get("multiple", False): return [folder + "/one.txt", folder + "/two.txt"]
            return ["%s/open-f%d-c%s.txt" % (folder, len(filters), current[0] if current else "none")]
        return answer(sender, options, str(title), uris)

    @dbus.service.method("org.freedesktop.portal.FileChooser", in_signature="ssa{sv}", out_signature="o", sender_keyword="sender")
    def SaveFile(self, parent, title, options, sender=None):
        return answer(sender, options, str(title), lambda folder, f, c: [folder + "/" + str(options.get("current_name", "unnamed"))])

name = dbus.service.BusName("org.freedesktop.portal.Desktop", bus)
FileChooser(bus, "/org/freedesktop/portal/desktop")
print("FAKE PORTAL READY", flush=True)
GLib.timeout_add_seconds(int(sys.argv[1]) if len(sys.argv) > 1 else 60, loop.quit)
loop.run()
