"""The installed fprintd on a private bus, driving the emulated reader.

Everything from the D-Bus API down to libgusb is the product; only libusb is
replaced (emulated-reader.c). polkit and logind are answered here, so nothing
reaches the system bus, a real reader or the machine's power state.
"""
import json
import os
from collections import deque
from pathlib import Path
import pwd
import signal
import socket
import subprocess
import sys
import time

from gi.repository import Gio, GLib

FPRINTD = "/usr/libexec/fprintd"
NAME = "net.reactivated.Fprint"
MANAGER = "/net/reactivated/Fprint/Manager"
DEVICE = NAME + ".Device"

SERVICES = Gio.DBusNodeInfo.new_for_xml("""<node>
<interface name="org.freedesktop.PolicyKit1.Authority">
 <method name="CheckAuthorization">
  <arg type="(sa{sv})" direction="in"/><arg type="s" direction="in"/><arg type="a{ss}" direction="in"/>
  <arg type="u" direction="in"/><arg type="s" direction="in"/><arg type="(bba{ss})" direction="out"/>
 </method>
 <property name="BackendName" type="s" access="read"/>
 <property name="BackendVersion" type="s" access="read"/>
 <property name="BackendFeatures" type="u" access="read"/>
</interface>
<interface name="org.freedesktop.login1.Manager">
 <method name="Inhibit">
  <arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="in"/>
  <arg type="s" direction="in"/><arg type="h" direction="out"/>
 </method>
 <signal name="PrepareForSleep"><arg type="b"/></signal>
</interface></node>""")


class Session:
    """One fprintd run. `home` keeps the pairing and the prints between runs."""

    def __init__(self, home, library, preload):
        self.home, self.library, self.preload = Path(home), Path(library), Path(preload)
        self.events, self.properties, self.results = deque(), {}, []
        self.inhibitor = None
        self.path = None
        self.lifts_at = 0  # when the last touch ends

    # --- life cycle ---

    def __enter__(self):
        (self.home / "prints").mkdir(parents=True, exist_ok=True)
        bus_path = self.home / "bus"
        bus_path.unlink(missing_ok=True)
        (self.home / "bus.conf").write_text(f"""<busconfig><type>session</type>
<listen>unix:path={bus_path}</listen><auth>EXTERNAL</auth><policy context="default">
<allow user="{os.getuid()}"/><allow own="*"/><allow send_destination="*"/><allow receive_sender="*"/>
</policy></busconfig>""")
        address = f"unix:path={bus_path}"
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "DBUS_SYSTEM_BUS_ADDRESS": address}
        self.bus = subprocess.Popen(["dbus-daemon", "--nofork", "--config-file", str(self.home / "bus.conf")], env=env)
        self.daemon = None
        try:
            self.conn = self.until(lambda: self.connect(address), "private bus")
            for interface, path in (("org.freedesktop.PolicyKit1.Authority", "/org/freedesktop/PolicyKit1/Authority"),
                                    ("org.freedesktop.login1.Manager", "/org/freedesktop/login1")):
                self.conn.register_object(path, SERVICES.lookup_interface(interface), self.serve,
                                          lambda *a: GLib.Variant("u", 0) if a[4] == "BackendFeatures"
                                          else GLib.Variant("s", "emulated"), None)
                self.call("RequestName", GLib.Variant("(su)", (interface.rsplit(".", 1)[0], 0)),
                          to=("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus"))
            self.conn.signal_subscribe(NAME, None, None, None, None, Gio.DBusSignalFlags.NONE, self.observe)
            self.start(env)
        except BaseException:
            self.__exit__()
            raise
        return self

    @staticmethod
    def connect(address):
        """A connection to the bus, or None while it is not listening yet."""
        try:
            return Gio.DBusConnection.new_for_address_sync(
                address, Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION |
                Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT, None, None)
        except GLib.Error as error:
            if error.matches(Gio.io_error_quark(), Gio.IOErrorEnum.NOT_FOUND) or \
               error.matches(Gio.io_error_quark(), Gio.IOErrorEnum.CONNECTION_REFUSED):
                return None
            raise

    def start(self, env):
        self.stderr = (self.home / "fprintd.log").open("wb")
        self.daemon = subprocess.Popen(
            [FPRINTD, "-t"], stdout=self.stderr, stderr=subprocess.STDOUT,
            env={**env, "LD_PRELOAD": str(self.preload), "LD_LIBRARY_PATH": str(self.library.parent),
                 "EMULATED_READER_DIR": str(self.home), "VALIDITY0088_STORAGE_DIR": str(self.home / "store"),
                 "VALIDITY0088_CAPTURE_TEMPLATE_FILE": str(self.home / "capture-template"),
                 "VALIDITY0088_ISOLATED_BETA": "1", "STATE_DIRECTORY": str(self.home / "prints"),
                 "G_MESSAGES_DEBUG": "all"})
        self.until(self.find_default, "the reader on fprintd")

    def __exit__(self, *_):
        for process in (self.daemon, self.bus):
            if process and process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        if self.inhibitor is not None:
            os.close(self.inhibitor)

    # --- waiting ---

    def pump(self):
        while GLib.MainContext.default().iteration(False):
            pass

    def until(self, condition, what, seconds=10):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.pump()
            if value := condition():
                return value
            if self.daemon and self.daemon.poll() is not None:
                raise AssertionError(f"fprintd exited {self.daemon.returncode} while waiting for {what}")
            time.sleep(0.005)
        raise AssertionError(f"timed out waiting for {what}")

    def quiet(self, seconds):
        """Let everything run for a while."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.pump()
            time.sleep(0.005)

    # --- D-Bus ---

    def serve(self, _conn, _sender, _path, _interface, method, _params, invocation):
        if method == "CheckAuthorization":
            invocation.return_value(GLib.Variant("((bba{ss}))", ((True, False, {}),)))
            return
        # Inhibit: the pipe's read end stays here and hangs up when fprintd lets go.
        read, write = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        if self.inhibitor is not None:
            os.close(self.inhibitor)
        self.inhibitor = read
        fds = Gio.UnixFDList.new()
        fds.append(write)
        os.close(write)
        invocation.return_value_with_unix_fd_list(GLib.Variant("(h)", (0,)), fds)

    def inhibiting(self):
        """fprintd holds its delay lock, so the machine may not sleep yet."""
        if self.inhibitor is None:
            return False
        try:
            return os.read(self.inhibitor, 1) != b""
        except BlockingIOError:
            return True

    def observe(self, _conn, _sender, path, interface, name, params):
        if interface == DEVICE and name in ("EnrollStatus", "VerifyStatus"):
            self.events.append(params.unpack())
            self.results.append(params.unpack())
        elif name == "PropertiesChanged" and path == self.path:
            self.properties.update(params.unpack()[1])

    def post(self, method, params=None, to=None):
        """Send a call; returns a function giving its (value, error) once answered."""
        dest, path, interface = to or (NAME, self.path, DEVICE)
        answer = []

        def done(conn, result):
            try:
                answer.append((conn.call_finish(result).unpack(), None))
            except GLib.Error as error:
                answer.append((None, error))
        self.conn.call(dest, path, interface, method, params, None, Gio.DBusCallFlags.NO_AUTO_START, 30000, None, done)
        return lambda: answer[0] if answer else None

    def call(self, method, params=None, to=None, seconds=20):
        if isinstance(params, str):
            params = GLib.Variant("(s)", (params,))
        value, error = self.until(self.post(method, params, to), method, seconds)
        if error:
            raise error
        return value

    def readers(self):
        value, _error = self.until(self.post("GetDevices", to=(NAME, MANAGER, NAME + ".Manager")), "a reply")
        return value[0] if value else []

    def find_default(self):
        """The reader an ordinary client would use."""
        value, _error = self.until(self.post("GetDefaultDevice", to=(NAME, MANAGER, NAME + ".Manager")), "a reply")
        self.path = value[0] if value else None
        return self.path

    # --- the emulated reader ---

    def reader(self, line):
        if line.startswith("touch"):
            self.lifts_at = time.monotonic() + int(line.split()[2]) / 1000
        with socket.socket(socket.AF_UNIX) as control:
            control.connect(str(self.home / "control"))
            control.sendall(line.encode())
            answer = control.recv(4096).decode()
        if line == "state":
            return json.loads(answer)
        assert answer == "ok", answer
        return None

    def waiting(self):
        """The reader is waiting for a finger (not for its lift)."""
        s = self.reader("state")
        return s["capture"] == "armed" and not s["contact"] and s["control"] != 0x13

    def armed(self, seconds=10):
        self.until(self.waiting, "an armed capture", seconds)

    def log(self):
        return [json.loads(line) for line in (self.home / "log.jsonl").read_text().splitlines()]

    # --- a person's actions ---

    def touch(self, finger=1, hold=700, x=0, y=0):
        self.armed()
        self.reader(f"touch {finger} {hold} {x} {y}")

    def status(self, seconds=15):
        return self.until(lambda: self.events.popleft() if self.events else None, "a status", seconds)

    def verify(self, finger=1, name="any", x=0, y=0):
        """One verification with one touch: its final status."""
        self.events.clear()
        self.call("VerifyStart", name)
        self.touch(finger, 300, x, y)
        status = self.status()
        self.call("VerifyStop")
        return status

    def enroll(self, finger=1, name="right-index-finger", limit=30):
        """Enroll with touches spread over the finger; its last status."""
        self.events.clear()
        self.call("EnrollStart", name)
        spots = [(x, y) for y in (0, -14, 14) for x in (0, -20, 20, -40, 40)]
        statuses, touches = [], 0

        def touched_or_done():
            waiting = self.waiting()
            while self.events:
                statuses.append(self.events.popleft())
            return (statuses and statuses[-1][1]) or waiting
        while touches < limit:
            self.until(touched_or_done, "the next enrollment touch")
            if statuses and statuses[-1][1]:
                break
            x, y = spots[touches % len(spots)]
            self.reader(f"touch {finger} 650 {x} {y}")
            touches += 1
        self.call("EnrollStop")
        return [token for token, _done in statuses]

    def login(self):
        """Start a login through the real pam_fprintd; see pam_login.py."""
        confdir = self.home / "pam.d"
        confdir.mkdir(exist_ok=True)
        (confdir / "emulated-reader").write_text("auth required pam_fprintd.so max-tries=3 timeout=30\n")
        return subprocess.Popen(
            [sys.executable, "-I", str(Path(__file__).with_name("pam_login.py")), str(confdir),
             pwd.getpwuid(os.getuid()).pw_name],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "DBUS_SYSTEM_BUS_ADDRESS": f"unix:path={self.home / 'bus'}"},
            stdout=subprocess.PIPE, text=True)

    # --- the machine's sleep ---

    def prepare_for_sleep(self, going_down):
        self.conn.emit_signal(None, "/org/freedesktop/login1", "org.freedesktop.login1.Manager",
                              "PrepareForSleep", GLib.Variant("(b)", (going_down,)))

    def sleep(self, mode, ms=60000):
        """Announce sleep, wait for fprintd to let go, sleep, wake."""
        self.until(self.inhibiting, "fprintd's sleep lock")
        self.prepare_for_sleep(True)
        self.until(lambda: not self.inhibiting(), "fprintd to allow sleep")
        self.asleep = self.reader("state")
        self.reader(f"sleep {mode} {ms}")
        self.prepare_for_sleep(False)
        self.until(self.inhibiting, "fprintd to take its sleep lock again")
