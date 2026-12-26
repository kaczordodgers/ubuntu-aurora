"""Unit tests for aurora-initrd-check (kernel/initrd module match check)."""

from __future__ import annotations

import gzip
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "packages/aurora-boot/debian/aurora-initrd-check"


def _make_cpio_newc(entries: list[tuple[str, bytes]]) -> bytes:
    out = bytearray()
    ino = 1
    for name, data in entries:
        nb = name.encode("utf-8") + b"\x00"
        hdr = (
            b"070701"
            + f"{ino:08x}".encode()
            + f"{0o100644:08x}".encode()
            + b"00000000" * 2
            + f"{1:08x}".encode()
            + b"00000000"
            + f"{len(data):08x}".encode()
            + b"00000000" * 4
            + f"{len(nb):08x}".encode()
            + b"00000000"
        )
        ino += 1
        out.extend(hdr)
        out.extend(nb)
        while len(out) % 4:
            out.append(0)
        out.extend(data)
        while len(out) % 4:
            out.append(0)
    trailer = b"TRAILER!!!\x00"
    hdr = (
        b"070701"
        + b"00000000" * 11
        + f"{len(trailer):08x}".encode()
        + b"00000000"
    )
    out.extend(hdr)
    out.extend(trailer)
    while len(out) % 4:
        out.append(0)
    return bytes(out)


class AuroraInitrdCheckTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.base = Path(self.td.name)
        self.kver = "7.3.0-11-aurora"
        self.mods = self.base / "modules" / self.kver / "kernel/drivers"
        self.mods.mkdir(parents=True)
        self.nvme_good = b"FAKE_NVME_KO_BUILD_41"
        self.kbd_good = b"FAKE_KBD_KO_BUILD_41"
        self.nvme_old = b"FAKE_NVME_KO_BUILD_35"
        (self.mods / "nvme-apple.ko").write_bytes(self.nvme_good)
        (self.mods / "dockchannel-hid.ko").write_bytes(self.kbd_good)
        self.vmlinuz = self.base / "vmlinuz"
        self.vmlinuz.write_bytes(b"FAKE_VMLINUZ_PREFIX" + bytes.fromhex("aabbccddeeff00112233445566778899aabbccdd") + b"END")
        self.initrd = self.base / "initrd.img"

    def tearDown(self):
        self.td.cleanup()

    def _write_initrd(self, nvme: bytes | None, kbd: bytes | None):
        entries = []
        if nvme is not None:
            entries.append((f"usr/lib/modules/{self.kver}/kernel/drivers/nvme-apple.ko", nvme))
        if kbd is not None:
            entries.append((f"usr/lib/modules/{self.kver}/kernel/drivers/dockchannel-hid.ko", kbd))
        self.initrd.write_bytes(gzip.compress(_make_cpio_newc(entries)))

    def _run(self, *extra: str, env_override: dict[str, str] | None = None):
        env = os.environ.copy()
        if env_override:
            env.update(env_override)
        return subprocess.run(
            [sys.executable, str(SCRIPT), self.kver, str(self.vmlinuz), str(self.initrd),
             "--modules-dir", str(self.base / "modules" / self.kver), *extra],
            capture_output=True,
            text=True,
            env=env,
        )

    def test_matching_modules_pass(self):
        self._write_initrd(self.nvme_good, self.kbd_good)
        res = self._run()
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_stale_module_detected_and_rebuilt_once(self):
        self._write_initrd(self.nvme_old, self.kbd_good)
        # Rebuild helper fixes the initrd to match on-disk modules.
        rebuilder = self.base / "rebuild.py"
        good_blob = gzip.compress(_make_cpio_newc([
            (f"usr/lib/modules/{self.kver}/kernel/drivers/nvme-apple.ko", self.nvme_good),
            (f"usr/lib/modules/{self.kver}/kernel/drivers/dockchannel-hid.ko", self.kbd_good),
        ]))
        good_path = self.base / "good.img"
        good_path.write_bytes(good_blob)
        rebuilder.write_text(
            f"#!/usr/bin/env python3\nimport shutil\nshutil.copyfile({str(good_path)!r}, {str(self.initrd)!r})\n"
        )
        rebuilder.chmod(0o755)
        res = self._run("--rebuild", sys.executable, str(rebuilder))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("does not match", res.stderr)
        self.assertIn("rebuilt", res.stderr)

    def test_missing_keyboard_module_fails(self):
        self._write_initrd(self.nvme_good, None)
        res = self._run()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("missing dockchannel-hid", res.stderr)

    def _signed_env(self):
        """A fake modinfo that returns a sig_key."""
        fake_bin = self.base / "bin"
        fake_bin.mkdir()
        modinfo = fake_bin / "modinfo"
        modinfo.write_text(
            "#!/bin/sh\n"
            "if [ \"$2\" = sig_key ]; then echo '11:22:33:44:55:66:77:88:99:00:11:22:33:44:55:66:77:88:99:00'; fi\n"
            "if [ \"$2\" = vermagic ]; then echo '7.3.0-11-aurora SMP preempt mod_unload aarch64'; fi\n"
        )
        modinfo.chmod(0o755)
        return {"PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}

    def test_sig_key_mismatch_against_vmlinuz_fails(self):
        self._write_initrd(self.nvme_good, self.kbd_good)
        res = self._run(env_override=self._signed_env())  # the key is absent from vmlinuz
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("sig_key", res.stderr)

    def _add_dkms_keyboard(self) -> bytes:
        dkms = self.base / "modules" / self.kver / "updates/dkms/dockchannel-hid.ko"
        dkms.parent.mkdir(parents=True)
        dkms.write_bytes(b"FAKE_KBD_KO_DKMS")
        return dkms.read_bytes()

    def _write_modules_dep(self, *paths: str):
        (self.base / "modules" / self.kver / "modules.dep").write_text("".join(f"{p}:\n" for p in paths))

    def test_of_two_builds_the_one_depmod_lists_must_be_in_the_initrd(self):
        dkms = self._add_dkms_keyboard()
        # Both ways round: the order of the files in the folder must not decide.
        for listed, right, wrong in (("updates/dkms", dkms, self.kbd_good), ("kernel/drivers", self.kbd_good, dkms)):
            with self.subTest(listed):
                self._write_modules_dep("kernel/drivers/nvme-apple.ko", f"{listed}/dockchannel-hid.ko")
                self._write_initrd(self.nvme_good, right)
                res = self._run()
                self.assertEqual((res.returncode, res.stderr), (0, ""))
                self._write_initrd(self.nvme_good, wrong)
                res = self._run()
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn(f"differs from {self.base}/modules/{self.kver}/{listed}/dockchannel-hid.ko", res.stderr)

    def test_module_missing_from_modules_dep_is_still_checked(self):
        self._write_modules_dep("kernel/drivers/nvme-apple.ko", "updates/dkms/dockchannel-hid.ko")  # that file is gone
        self._write_initrd(self.nvme_good, None)
        res = self._run()
        self.assertEqual(res.returncode, 1, res.stderr)
        self.assertIn("missing dockchannel-hid", res.stderr)

    def _check_dkms_keyboard(self, env: dict[str, str], lockdown: str | None, sig_enforce: str | None) -> list[str]:
        """Check an initrd whose keyboard driver is a DKMS build, on a system in the given state."""
        dkms = self._add_dkms_keyboard()
        (self.mods / "nvme-apple.ko").unlink()
        self._write_modules_dep("updates/dkms/dockchannel-hid.ko")
        self._write_initrd(None, dkms)
        checker = types.ModuleType("aurora_initrd_check")
        exec(compile(SCRIPT.read_text(), str(SCRIPT), "exec"), checker.__dict__)
        for name, state in (("LOCKDOWN", lockdown), ("SIG_ENFORCE", sig_enforce)):
            path = self.base / name
            if state is not None:
                path.write_text(state + "\n")
            setattr(checker, name, path)
        with mock.patch.dict(os.environ, env):
            return checker.check_pair(self.kver, self.vmlinuz, self.initrd, self.base / "modules" / self.kver,
                                      checker.CRITICAL_MODULES)

    def test_dkms_build_may_have_its_own_signing_key(self):
        env = self._signed_env()  # the key is absent from vmlinuz
        self.assertEqual(self._check_dkms_keyboard(env, "[none] integrity confidentiality", "N"), [])

    def test_dkms_build_passes_on_a_kernel_without_lockdown(self):
        self.assertEqual(self._check_dkms_keyboard(self._signed_env(), None, None), [])

    def test_dkms_key_is_refused_under_lockdown(self):
        errors = self._check_dkms_keyboard(self._signed_env(), "none [integrity] confidentiality", "N")
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("sig_key", errors[0])

    def test_dkms_key_is_refused_when_signatures_are_enforced(self):
        errors = self._check_dkms_keyboard(self._signed_env(), "[none] integrity confidentiality", "Y")
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("sig_key", errors[0])

    def test_unsigned_dkms_build_is_refused_under_lockdown(self):
        errors = self._check_dkms_keyboard({}, "none [integrity] confidentiality", "N")
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("is not signed", errors[0])


if __name__ == "__main__":
    unittest.main()
