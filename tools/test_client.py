import struct
import unittest

from check_client import check_elf, check_paths


class ClientChecks(unittest.TestCase):
    def test_build_directory(self):
        check_paths(b"/tmp/multipassport-bind.stub/android/mobile", "test")
        for root in (b"/Users/", b"/home/"):
            with self.assertRaises(ValueError):
                check_paths(root + b"example/work/app", "test")

    def test_every_load_segment(self):
        data = bytearray(176)
        data[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", data, 18, 183)
        struct.pack_into("<Q", data, 32, 64)
        struct.pack_into("<HH", data, 54, 56, 2)
        for pos in (64, 120):
            struct.pack_into("<II6Q", data, pos, 1, 0, 0, 16384, 0, 0, 0, 16384)
        check_elf(data, "test")
        struct.pack_into("<Q", data, 168, 4096)
        with self.assertRaises(ValueError):
            check_elf(data, "test")
