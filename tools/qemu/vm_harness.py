#!/usr/bin/env python3
"""Host harness running pinned ESP32-S2 QEMU + disposable Linux KVM USB/IP VM.

Uses QEMU's bundled pc-bios/esp32s2_rev0_rom.bin (no external ROM override
needed) and depends only on the pqcard checkout + Nix VM environment.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import resource
import shutil
import socket
import subprocess
import threading
import time


class QmpClient:
    def __init__(self, sock_path: Path, timeout: float = 15.0):
        deadline = time.monotonic() + timeout
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        while True:
            try:
                self.sock.connect(str(sock_path))
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"QMP socket not ready: {sock_path}")
                time.sleep(0.05)
        self.f = self.sock.makefile("rwb", buffering=0)
        greeting = self._recv()
        if "QMP" not in greeting:
            raise RuntimeError(f"Unexpected QMP greeting: {greeting}")
        self.cmd("qmp_capabilities")

    def _recv(self):
        line = self.f.readline()
        if not line:
            raise EOFError("QMP connection closed")
        return json.loads(line.decode("utf-8"))

    def cmd(self, execute: str, arguments: dict | None = None):
        req = {"execute": execute}
        if arguments is not None:
            req["arguments"] = arguments
        self.f.write((json.dumps(req) + "\n").encode("utf-8"))
        while True:
            msg = self._recv()
            if "return" in msg:
                return msg["return"]
            if "error" in msg:
                raise RuntimeError(f"QMP error for {execute}: {msg['error']}")

    def set_boot_button(self, pressed: bool):
        self.cmd("qom-set", {
            "path": "/machine",
            "property": "boot-button",
            "value": pressed,
        })

    def system_reset(self):
        self.cmd("system_reset")

    def close(self):
        try:
            self.f.close()
        finally:
            self.sock.close()


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def find_qemu_rom_dir(qemu_build: Path) -> Path:
    """Resolve the pc-bios directory for a QEMU build tree."""
    for cand in (
        qemu_build / "pc-bios",
        qemu_build / "qemu-bundle/usr/local/share/qemu",
    ):
        if (cand / "esp32s2_rev0_rom.bin").is_file():
            return cand.resolve()
    raise FileNotFoundError(
        f"esp32s2_rev0_rom.bin not found in {qemu_build}/pc-bios"
    )


class S2TestSession:
    def __init__(
        self,
        out: Path,
        flash: Path,
        qemu_build: Path,
        *,
        snapshot: bool = True,
        boot_button_initial: bool = False,
        efuse_path: Path | None = None,
    ):
        self.out = out.resolve()
        self.out.mkdir(parents=True, exist_ok=False)
        (self.out / "qb").mkdir()

        self.qemu_build = qemu_build.resolve()
        self.rom_dir = find_qemu_rom_dir(self.qemu_build)

        self.binary = self.out / "qb/qemu-system-xtensa"
        shutil.copy2(self.qemu_build / "qemu-system-xtensa", self.binary)

        self.flash = flash.resolve()
        self.snapshot = snapshot
        self.boot_button_initial = boot_button_initial
        self.efuse_path = efuse_path.resolve() if efuse_path else None
        self.usbip_port = pick_free_port()
        self.ctl_port = pick_free_port()

        self.uart_log = self.out / "uart0.log"
        self.uart_log.write_bytes(b"")
        self.stderr_log = self.out / "s2-qemu.stderr"
        self.qmp_sock = self.out / "qmp.sock"
        self.launch_count = 0

        self._s2_proc: subprocess.Popen | None = None
        self._s2_err = None
        self._qmp: QmpClient | None = None
        self._ctl_sock: socket.socket | None = None
        self._ctl_stop = threading.Event()
        self._ctl_thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def start_s2(self, boot_button: bool | None = None):
        with self._lock:
            self._stop_s2_locked()
            if self.qmp_sock.exists():
                self.qmp_sock.unlink()
            self.launch_count += 1
            btn = self.boot_button_initial if boot_button is None else boot_button
            machine = f"esp32s2,boot-button={'on' if btn else 'off'}"
            cmd = [
                str(self.binary),
                "-M", machine,
                "-L", str(self.rom_dir),
                "-drive", f"file={self.flash},if=mtd,format=raw",
                "-global", f"driver=esp32s2.usb-otg,property=usbip-port,value={self.usbip_port}",
                "-serial", f"file:{self.uart_log}",
                "-qmp", f"unix:{self.qmp_sock},server=on,wait=off",
                "-display", "none", "-monitor", "none",
            ]
            if self.snapshot:
                cmd.append("-snapshot")
            if self.efuse_path is not None:
                cmd += [
                    "-drive", f"file={self.efuse_path},if=none,format=raw,id=efuse",
                    "-global", "driver=nvram.esp32s2.efuse,property=drive,value=efuse",
                ]

            self._s2_err = self.stderr_log.open("ab")
            self._s2_proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=self._s2_err)
            self._qmp = QmpClient(self.qmp_sock, timeout=15.0)

    def _stop_s2_locked(self):
        if self._qmp is not None:
            try:
                self._qmp.close()
            except Exception:
                pass
            self._qmp = None
        if self._s2_proc is not None:
            if self._s2_proc.poll() is None:
                self._s2_proc.terminate()
                try:
                    self._s2_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self._s2_proc.kill()
                    self._s2_proc.wait()
            self._s2_proc = None
        if self._s2_err is not None:
            try:
                self._s2_err.close()
            except Exception:
                pass
            self._s2_err = None

    def _handle_ctl_cmd(self, line: str) -> str:
        cmd = line.strip()
        if cmd == "BOOT_PRESS":
            with self._lock:
                self._qmp.set_boot_button(True)
            return "OK\n"
        if cmd == "BOOT_RELEASE":
            with self._lock:
                self._qmp.set_boot_button(False)
            return "OK\n"
        if cmd == "RESET":
            with self._lock:
                self._qmp.system_reset()
            return "OK\n"
        if cmd == "RELAUNCH":
            self.start_s2(boot_button=False)
            return "OK\n"
        if cmd == "RELAUNCH_BOOT":
            self.start_s2(boot_button=True)
            return "OK\n"
        if cmd == "UART_SIZE":
            return f"{self.uart_log.stat().st_size}\n"
        return f"ERR unknown command: {cmd}\n"

    def _ctl_loop(self):
        while not self._ctl_stop.is_set():
            try:
                conn, _ = self._ctl_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(5.0)
                data = b""
                while b"\n" not in data:
                    chunk = conn.recv(1024)
                    if not chunk:
                        break
                    data += chunk
                if data:
                    try:
                        reply = self._handle_ctl_cmd(data.decode("utf-8", "replace"))
                    except Exception as exc:
                        reply = f"ERR {exc}\n"
                    conn.sendall(reply.encode("utf-8"))

    def start_ctl(self):
        self._ctl_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._ctl_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._ctl_sock.bind(("127.0.0.1", self.ctl_port))
        self._ctl_sock.listen(8)
        self._ctl_sock.settimeout(0.2)
        self._ctl_thread = threading.Thread(target=self._ctl_loop, daemon=True)
        self._ctl_thread.start()

    def run_vm(self, guest_script: str, timeout: float = 120.0) -> int:
        kernel = os.environ["VM_KERNEL"]
        initrd = os.environ["VM_INITRD"]
        qemu_x86 = os.environ["VM_QEMU_X86"]
        path_extra = os.environ["VM_PATH_EXTRA"]
        ccid_drivers = os.environ["VM_CCID_DRIVERS"]

        header = f"""#!/bin/sh
set -eu
export PATH="{path_extra}:/bin:/sbin"
export PCSCLITE_HP_DROPDIR="{ccid_drivers}"
export USBIP_PORT="{self.usbip_port}"
export CTL_PORT="{self.ctl_port}"
ctl() {{
  printf '%s\\n' "$1" | nc 10.0.2.2 "$CTL_PORT"
}}
"""
        script_path = self.out / "guest-test.sh"
        script_path.write_text(header + "\n" + guest_script + "\n")
        script_path.chmod(0o755)

        vm_console = self.out / "vm-console.log"
        accel_args = (
            ["-enable-kvm", "-cpu", "host"]
            if os.access("/dev/kvm", os.R_OK | os.W_OK)
            else ["-cpu", "max"]
        )
        vm_cmd = [
            qemu_x86,
            *accel_args,
            "-m", "512M",
            "-smp", "2",
            "-nographic",
            "-no-reboot",
            "-kernel", kernel,
            "-initrd", initrd,
            "-append", "console=ttyS0 quiet panic=1",
            "-netdev", "user,id=n0",
            "-device", "virtio-net-pci,netdev=n0",
            "-virtfs", "local,path=/nix/store,mount_tag=nix-store,security_model=none,readonly=on",
            "-virtfs", f"local,path={self.out},mount_tag=work,security_model=none",
        ]

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        with vm_console.open("wb") as log_f:
            vm = subprocess.Popen(vm_cmd, stdout=log_f, stderr=subprocess.STDOUT)
            try:
                vm.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                vm.kill()
                vm.wait()
                raise TimeoutError(f"Disposable Linux VM timed out after {timeout}s; logs: {self.out}")

        rc_file = self.out / "guest-exit-code"
        if not rc_file.is_file():
            raise RuntimeError(f"VM exited without guest-exit-code; inspect {vm_console}")
        return int(rc_file.read_text().strip())

    def close(self):
        self._ctl_stop.set()
        if self._ctl_sock is not None:
            try:
                self._ctl_sock.close()
            except Exception:
                pass
            self._ctl_sock = None
        if self._ctl_thread is not None:
            self._ctl_thread.join(timeout=2.0)
            self._ctl_thread = None
        with self._lock:
            self._stop_s2_locked()
