#!/usr/bin/env python3
"""Exercise the installed reminder entry points on a private bus and real PTYs.

No Secret Service daemon, credentials, user's shell config or session bus is used.
Run with system Python (PyGObject), after cargo build --locked --release --bins.
"""
import errno
import os
from pathlib import Path
import pty
import select
import signal
import shlex
import subprocess
import sys
import tempfile
import time

from gi.repository import Gio, GLib

SERVICE = "org.freedesktop.secrets"
LOGIN = "/org/freedesktop/secrets/collection/login"
ROOT = "/org/freedesktop/secrets"
PROMPT = ROOT + "/prompt/u1"
STARTUP = "密钥环已锁定，运行 unlock 解锁。"
ACCESS = "需要访问已锁定的密钥环。请运行 unlock 解锁后重试。"
UNKNOWN = "无法读取密钥环状态"
HERE = Path(__file__).resolve()
REPO = HERE.parent.parent


def bus():
    address = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    home = Path(os.environ["HOME"])
    expected = f"unix:path={home}/bus.sock"
    if address.split(",", 1)[0] != expected or not home.name.startswith("keyring-e2e-"):
        raise RuntimeError("refusing any bus other than this test's private bus")
    return Gio.bus_get_sync(Gio.BusType.SESSION, None)


def call(connection, path, iface, method, args=None, dest=SERVICE):
    return connection.call_sync(dest, path, iface, method, args, None,
                                Gio.DBusCallFlags.NO_AUTO_START, 3000, None)


def fake_service():
    """Only expose the attributes and calls the reminder needs."""
    conn = bus()
    locked = True
    lock_mode = "normal"
    lock_calls = 0
    prompt_calls = 0
    xml = """<node>
      <interface name="org.freedesktop.Secret.Collection">
        <property name="Locked" type="b" access="read"/>
      </interface>
      <interface name="org.freedesktop.Secret.Service">
        <method name="Lock"><arg type="ao" direction="in"/>
          <arg type="ao" direction="out"/><arg type="o" direction="out"/>
        </method>
        <method name="Unlock"><arg type="ao" direction="in"/>
          <arg type="ao" direction="out"/><arg type="o" direction="out"/>
        </method>
      </interface>
      <interface name="org.freedesktop.Secret.Prompt">
        <method name="Prompt"><arg type="s" direction="in"/></method>
      </interface>
      <interface name="test.Keyring">
        <method name="SetLocked"><arg type="b" direction="in"/></method>
        <method name="SetLockMode"><arg type="s" direction="in"/></method>
        <method name="LockCalls"><arg type="u" direction="out"/><arg type="u" direction="out"/></method>
      </interface>
    </node>"""
    interfaces = Gio.DBusNodeInfo.new_for_xml(xml).interfaces

    def method(_conn, _sender, _path, _iface, name, params, invocation):
        nonlocal locked, lock_mode, lock_calls, prompt_calls
        if name == "SetLocked":
            locked = params.unpack()[0]
            invocation.return_value(None)
        elif name == "SetLockMode":
            lock_mode = params.unpack()[0]
            invocation.return_value(None)
        elif name == "LockCalls":
            invocation.return_value(GLib.Variant("(uu)", (lock_calls, prompt_calls)))
        elif name == "Lock":
            lock_calls += 1
            if params.unpack()[0] != [LOGIN]:
                invocation.return_dbus_error("test.InvalidTarget", "only login is allowed")
            elif lock_mode == "prompt":
                invocation.return_value(GLib.Variant("(aoo)", ([], PROMPT)))
            elif lock_mode == "no-change":
                invocation.return_value(GLib.Variant("(aoo)", ([], "/")))
            elif lock_mode == "error":
                invocation.return_dbus_error("test.LockFailed", "synthetic failure")
            else:
                locked = True
                invocation.return_value(GLib.Variant("(aoo)", ([LOGIN], "/")))
        elif name == "Unlock":
            invocation.return_value(GLib.Variant("(aoo)", ([], PROMPT)))
        elif name == "Prompt":
            prompt_calls += 1
            invocation.return_value(None)

    def get_prop(_conn, _sender, _path, _iface, name):
        assert name == "Locked"
        return GLib.Variant("b", locked)

    for path, iface in zip((LOGIN, ROOT, PROMPT, ROOT), interfaces):
        conn.register_object(path, iface, method, get_prop, None)
    call(conn, "/org/freedesktop/DBus", "org.freedesktop.DBus",
         "RequestName", GLib.Variant("(su)", (SERVICE, 0)),
         dest="org.freedesktop.DBus")
    print("READY", flush=True)
    GLib.MainLoop().run()


def invoke_client(kind):
    # Keep the originating bus connection and PID alive while the monitor
    # resolves the sender. No real credentials or prompt interaction.
    conn = bus()
    for _ in range(2):
        if kind in ("both", "unlock"):
            call(conn, ROOT, "org.freedesktop.Secret.Service", "Unlock",
                 GLib.Variant("(ao)", ([LOGIN],)))
        if kind in ("both", "prompt"):
            call(conn, PROMPT, "org.freedesktop.Secret.Prompt", "Prompt",
                 GLib.Variant("(s)", ("",)))
    print("CLIENT_SENT", flush=True)
    time.sleep(2)


def wait_line(proc, marker):
    if not select.select([proc.stdout], [], [], 8)[0]:
        raise AssertionError(f"timeout waiting for {marker}")
    line = proc.stdout.readline()
    if marker not in line:
        raise AssertionError(f"expected {marker!r}, got {line!r}; exit={proc.poll()}")


def run_pty(script, env):
    """Separate session/controlling terminal; bounded read and cleanup."""
    pid, master = pty.fork()
    if pid == 0:
        os.execve("/bin/bash", ["bash", "--noprofile", "--norc", "-ic", script], env)
    data = bytearray()
    end = time.monotonic() + 15
    try:
        while time.monotonic() < end:
            if not select.select([master], [], [], 0.1)[0]:
                continue
            try:
                chunk = os.read(master, 65536)
            except OSError as exc:
                if exc.errno == errno.EIO:  # Linux PTY EOF after slave closes.
                    break
                raise
            if not chunk:
                break
            data.extend(chunk)
        else:
            raise AssertionError("PTY command timed out")
        _, status = os.waitpid(pid, 0)
        pid = None
        output = data.decode("utf-8", errors="replace").replace("\r\n", "\n")
        assert os.waitstatus_to_exitcode(status) == 0, output
        return output
    finally:
        if pid is not None:
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
        os.close(master)


def check_status_and_lock(env):
    def invoke(flag, text, success=True):
        result = subprocess.run([str(REPO / "target/release/unlock"), flag],
                                env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=15)
        assert result.returncode == (0 if success else 1), result
        assert text in (result.stdout if success else result.stderr), result
        assert (not result.stderr if success else not result.stdout), result

    conn = bus()

    def control(method, params=None):
        return call(conn, ROOT, "test.Keyring", method, params)

    def calls():
        locks, prompts = control("LockCalls").unpack()
        assert prompts == 0, "status and lock must never display a prompt"
        return locks

    def set_locked(value):
        control("SetLocked", GLib.Variant("(b)", (value,)))

    invoke("--status", "已锁定")
    invoke("--lock", "已锁定")
    assert calls() == 0, "already locked must not request Lock"
    set_locked(False)
    invoke("--status", "已解锁")
    assert calls() == 0, "status must not request Lock"
    invoke("--lock", "已锁定")
    invoke("--status", "已锁定")
    invoke("--lock", "已锁定")
    assert calls() == 1
    print("PASS status reads both states; lock targets login and is idempotent")

    for mode, error in (("prompt", "需要交互提示"),
                        ("no-change", "未能确认"),
                        ("error", "锁定请求失败")):
        set_locked(False)
        control("SetLockMode", GLib.Variant("(s)", (mode,)))
        invoke("--lock", error, success=False)
        invoke("--status", "已解锁")
    assert calls() == 4
    control("SetLockMode", GLib.Variant("(s)", ("normal",)))
    set_locked(True)
    print("PASS lock refuses prompts, unchanged state and service errors")


def main():
    with tempfile.TemporaryDirectory(prefix="keyring-e2e-") as directory:
        home = Path(directory)
        runtime = home / "runtime"
        runtime.mkdir(mode=0o700)
        share = home / ".local/share/keyring-terminal"
        share.mkdir(parents=True)
        (share / "keyring-reminder").symlink_to(REPO / "target/release/keyring-reminder")
        (share / "remind.sh").symlink_to(REPO / "remind.sh")
        env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "XDG_RUNTIME_DIR": str(runtime),
               "LC_ALL": "C.UTF-8", "PS1": "", "TERM": "dumb"}
        # No service directories or systemd activation: the missing-service
        # case must not launch a real keyring even if installed on the host.
        config = home / "bus.conf"
        config.write_text(f"""<busconfig>
          <type>session</type>
          <listen>unix:path={home}/bus.sock</listen>
          <auth>EXTERNAL</auth>
          <policy context="default">
            <allow send_destination="*" eavesdrop="true"/>
            <allow receive_sender="*" eavesdrop="true"/>
            <allow eavesdrop="true"/>
            <allow own="*"/>
          </policy>
        </busconfig>""", encoding="utf-8")
        daemon = subprocess.Popen(["/usr/bin/dbus-daemon", f"--config-file={config}",
                                   "--nofork", "--print-address=1"], env=env,
                                  stdout=subprocess.PIPE, text=True)
        service = listener = None
        try:
            if not select.select([daemon.stdout], [], [], 8)[0]:
                raise AssertionError("private bus failed to start")
            address = daemon.stdout.readline().strip()
            assert address.startswith("unix:"), address
            env["DBUS_SESSION_BUS_ADDRESS"] = address
            os.environ.update(env)
            service = subprocess.Popen([sys.executable, str(HERE), "--fake-service"],
                                       env=env, stdout=subprocess.PIPE, text=True)
            wait_line(service, "READY")
            check_status_and_lock(env)
            listener = subprocess.Popen([str(share / "keyring-reminder"), "--listen"],
                                        env=env, stdout=subprocess.PIPE, text=True)
            wait_line(listener, "Ready for Secret Service unlock requests")
            hook = '. "$HOME/.local/share/keyring-terminal/remind.sh"'
            client = shlex.join([sys.executable, str(HERE), "--client"])
            output = run_pty(f"{hook}; {client} both", env)
            assert output.count(STARTUP) == 1 and ACCESS not in output, output
            assert "CLIENT_SENT" in output, output
            print("PASS startup and access share a cooldown")
            stamps = list((runtime / "keyring-reminder").glob("pts-*"))
            assert stamps, "startup must use the shared cooldown, not its shell fallback"
            for kind in ("unlock", "prompt"):
                output = run_pty(f"{client} {kind}; {hook}", env)
                assert output.count(ACCESS) == 1 and STARTUP not in output, output
                print(f"PASS {kind}: access-first cooldown suppresses startup on the same PTY")
            call(bus(), ROOT, "test.Keyring", "SetLocked", GLib.Variant("(b)", (False,)))
            output = run_pty(f"{hook}; {client} both", env)
            assert STARTUP not in output and ACCESS not in output and UNKNOWN not in output, output
            print("PASS unlocked collection stays silent")
            # No controlling terminal: cannot route a reminder to somebody else's PTY.
            call(bus(), ROOT, "test.Keyring", "SetLocked", GLib.Variant("(b)", (True,)))
            stamp_state = {p: p.read_bytes() for p in
                           (runtime / "keyring-reminder").glob("pts-*")}
            result = subprocess.run([sys.executable, str(HERE), "--client", "both"],
                                    env=env, start_new_session=True,
                                    capture_output=True, text=True, timeout=8, check=True)
            assert ACCESS not in result.stdout + result.stderr
            assert {p: p.read_bytes() for p in
                    (runtime / "keyring-reminder").glob("pts-*")} == stamp_state
            assert listener.poll() is None
            print("PASS non-PTY client is ignored")
            service.terminate()
            service.wait(timeout=5)
            for flag in ("--status", "--lock"):
                result = subprocess.run([str(REPO / "target/release/unlock"), flag],
                                        env=env, stdin=subprocess.DEVNULL,
                                        capture_output=True, text=True, timeout=15)
                assert result.returncode == 1 and not result.stdout, result
                assert "密钥环服务不可用" in result.stderr, result
            print("PASS status and lock fail safely without an existing service")
            output = run_pty(hook, env)
            assert output.count(UNKNOWN) == 1 and STARTUP not in output, output
            print("PASS unavailable service reports unknown, not locked")
        finally:
            for proc in (listener, service, daemon):
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


if __name__ == "__main__":
    if sys.argv[1:] == ["--fake-service"]:
        fake_service()
    elif len(sys.argv) == 3 and sys.argv[1] == "--client":
        invoke_client(sys.argv[2])
    else:
        main()
