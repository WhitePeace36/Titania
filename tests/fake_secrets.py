"""A minimal in-memory org.freedesktop.secrets (Secret Service API) for tests/credman.c, run inside
dbus-run-session. Plain-text sessions only (libsecret falls back to them), one always-unlocked
collection that is also the "default" alias. Every call that changes or reads secrets is printed
("CreateItem <label>", "Delete <label>", "GetSecrets <n>"), so the test runner can check that the
credentials really went through the Secret Service.

Usage: dbus-run-session -- sh -c 'python3 -I tests/fake_secrets.py 60 & ...'
"""
import sys, time
import dbus, dbus.service, dbus.mainloop.glib
from gi.repository import GLib

dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
loop = GLib.MainLoop()
S = "org.freedesktop.Secret."
PROPS = "org.freedesktop.DBus.Properties"
ROOT = "/org/freedesktop/secrets"
COLL = ROOT + "/collection/login"


def log(*a):
    print(*a, flush=True)


class Props(dbus.service.Object):
    iface = ""

    def props(self):
        return {}

    @dbus.service.method(PROPS, in_signature="ss", out_signature="v")
    def Get(self, iface, name):
        return self.props()[name]

    @dbus.service.method(PROPS, in_signature="s", out_signature="a{sv}")
    def GetAll(self, iface):
        return self.props() if iface in ("", self.iface) else {}

    @dbus.service.method(PROPS, in_signature="ssv")
    def Set(self, iface, name, value):
        if name == "Label":
            self.label = str(value)


class Session(dbus.service.Object):
    @dbus.service.method(S + "Session")
    def Close(self):
        self.remove_from_connection()


class Item(Props):
    iface = S + "Item"

    def __init__(self, path, label, attrs, secret, ctype):
        super().__init__(bus, path)
        self.path, self.label, self.attrs, self.secret, self.ctype = path, label, attrs, secret, ctype
        self.created = int(time.time())

    def props(self):
        return {"Locked": dbus.Boolean(False), "Attributes": dbus.Dictionary(self.attrs, signature="ss"),
                "Label": dbus.String(self.label), "Created": dbus.UInt64(self.created), "Modified": dbus.UInt64(self.created)}

    def secret_struct(self, session):
        return (dbus.ObjectPath(session), dbus.ByteArray(b""), dbus.ByteArray(self.secret), dbus.String(self.ctype))

    @dbus.service.method(S + "Item", in_signature="", out_signature="o")
    def Delete(self):
        log("Delete", self.label)
        coll.items.remove(self)
        self.remove_from_connection()
        return dbus.ObjectPath("/")

    @dbus.service.method(S + "Item", in_signature="o", out_signature="(oayays)")
    def GetSecret(self, session):
        log("GetSecrets 1")
        return self.secret_struct(session)

    @dbus.service.method(S + "Item", in_signature="(oayays)", out_signature="")
    def SetSecret(self, secret):
        self.secret, self.ctype = bytes(secret[2]), str(secret[3])


class Collection(Props):
    iface = S + "Collection"
    SUPPORTS_MULTIPLE_OBJECT_PATHS = True

    def __init__(self):
        super().__init__(bus, COLL)
        self.add_to_connection(bus, ROOT + "/aliases/default")   # libsecret stores through the alias path
        self.items, self.n, self.label = [], 0, "Login"

    def props(self):
        return {"Items": dbus.Array([dbus.ObjectPath(i.path) for i in self.items], signature="o"),
                "Label": dbus.String(self.label), "Locked": dbus.Boolean(False),
                "Created": dbus.UInt64(0), "Modified": dbus.UInt64(0)}

    @dbus.service.method(S + "Collection", in_signature="a{sv}(oayays)b", out_signature="oo")
    def CreateItem(self, props, secret, replace):
        label = str(props.get(S + "Item.Label", ""))
        attrs = {str(k): str(v) for k, v in props.get(S + "Item.Attributes", {}).items()}
        log("CreateItem", label)
        if replace:
            for i in self.items:
                if i.attrs == attrs:
                    i.label, i.secret, i.ctype = label, bytes(secret[2]), str(secret[3])
                    return (dbus.ObjectPath(i.path), dbus.ObjectPath("/"))
        self.n += 1
        it = Item("%s/%d" % (COLL, self.n), label, attrs, bytes(secret[2]), str(secret[3]))
        self.items.append(it)
        return (dbus.ObjectPath(it.path), dbus.ObjectPath("/"))

    @dbus.service.method(S + "Collection", in_signature="a{ss}", out_signature="ao")
    def SearchItems(self, attrs):
        return dbus.Array([i.path for i in match(attrs)], signature="o")

    @dbus.service.method(S + "Collection", in_signature="", out_signature="o")
    def Delete(self):
        return dbus.ObjectPath("/")


def match(attrs):
    attrs = {str(k): str(v) for k, v in attrs.items()}
    return [i for i in coll.items if all(i.attrs.get(k) == v for k, v in attrs.items())]


class Service(Props):
    iface = S + "Service"

    def __init__(self):
        super().__init__(bus, ROOT)
        self.sessions = 0

    def props(self):
        return {"Collections": dbus.Array([dbus.ObjectPath(COLL)], signature="o")}

    @dbus.service.method(S + "Service", in_signature="sv", out_signature="vo")
    def OpenSession(self, algorithm, value):
        if algorithm != "plain":
            raise dbus.exceptions.DBusException("only plain", name="org.freedesktop.DBus.Error.NotSupported")
        self.sessions += 1
        path = "%s/session/s%d" % (ROOT, self.sessions)
        Session(bus, path)
        return (dbus.String("", variant_level=1), dbus.ObjectPath(path))

    @dbus.service.method(S + "Service", in_signature="a{ss}", out_signature="aoao")
    def SearchItems(self, attrs):
        return (dbus.Array([i.path for i in match(attrs)], signature="o"), dbus.Array([], signature="o"))

    @dbus.service.method(S + "Service", in_signature="ao", out_signature="aoo")
    def Unlock(self, objects):
        return (objects, dbus.ObjectPath("/"))

    @dbus.service.method(S + "Service", in_signature="ao", out_signature="aoo")
    def Lock(self, objects):
        return (dbus.Array([], signature="o"), dbus.ObjectPath("/"))

    @dbus.service.method(S + "Service", in_signature="aoo", out_signature="a{o(oayays)}")
    def GetSecrets(self, items, session):
        log("GetSecrets", len(items))
        out = {}
        for i in coll.items:
            if i.path in [str(x) for x in items]:
                out[dbus.ObjectPath(i.path)] = i.secret_struct(session)
        return dbus.Dictionary(out, signature="o(oayays)")

    @dbus.service.method(S + "Service", in_signature="s", out_signature="o")
    def ReadAlias(self, name):
        return dbus.ObjectPath(COLL if name in ("default", "login") else "/")

    @dbus.service.method(S + "Service", in_signature="so", out_signature="")
    def SetAlias(self, name, path):
        pass

    @dbus.service.method(S + "Service", in_signature="a{sv}s", out_signature="oo")
    def CreateCollection(self, props, alias):
        return (dbus.ObjectPath(COLL), dbus.ObjectPath("/"))


coll = Collection()
svc = Service()
name = dbus.service.BusName("org.freedesktop.secrets", bus)
log("READY")
GLib.timeout_add_seconds(int(sys.argv[1]) if len(sys.argv) > 1 else 60, loop.quit)
loop.run()
log("ITEMS", len(coll.items))
