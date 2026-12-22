"""Loopback checks for the fixed-length matrix TCP client."""
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest


class BulkTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        build = tempfile.TemporaryDirectory()
        cls.addClassCleanup(build.cleanup)
        cls.tool = Path(build.name) / "tcp-bulk"
        source = Path(__file__).with_name("tcp_bulk.c")
        subprocess.run(["cc", "-O3", "-Wall", "-Wextra", "-Werror",
                        "-std=c11", source, "-o", cls.tool], check=True)

    def run_case(self, direction, failure=None):
        amount = 2 * 65536 + 7
        flows = 1 if failure else 4
        with socket.create_server(("127.0.0.1", 0)) as server:
            server.settimeout(3)
            port = server.getsockname()[1]
            errors = []

            def serve():
                try:
                    for _ in range(flows):
                        with server.accept()[0] as conn:
                            conn.settimeout(3)
                            if failure == "timeout":
                                time.sleep(.25)
                                return
                            reader = conn.makefile("rb")
                            header = reader.read(9)
                            self.assertEqual(header, direction.encode() + amount.to_bytes(8, "big"))
                            if direction == "U":
                                data = reader.read(amount)
                                self.assertEqual(data, b"M" * amount)
                                conn.sendall(b"-" if failure else b"+")
                            elif failure == "invalid":
                                conn.sendall(b"X")
                            else:
                                conn.sendall(b"M" * 13)
                                if failure != "eof":
                                    conn.sendall(b"M" * (amount - 13))
                            reader.close()
                except Exception as exc:
                    errors.append(exc)

            thread = threading.Thread(target=serve)
            thread.start()
            result = subprocess.run(
                [self.tool, "127.0.0.1", str(port), direction, str(flows), str(amount),
                 "100" if failure == "timeout" else "3000"],
                timeout=5, capture_output=True, text=True)
            thread.join(4)
            self.assertFalse(thread.is_alive())
            self.assertFalse(errors, errors)
            if failure:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)
                self.assertIn(failure, result.stderr.lower())
                return
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(result.stdout)
            self.assertEqual(data["direction"], direction)
            self.assertEqual(data["bytes"], flows * amount)
            self.assertEqual(len(data["flowMs"]), flows)
            self.assertGreater(data["gbps"], 0)

    def test_multistream_transfer(self):
        for direction in "UD":
            with self.subTest(direction=direction):
                self.run_case(direction)

    def test_failures_do_not_report_partial_throughput(self):
        for direction, failure in [("U", "invalid"), ("D", "invalid"),
                                   ("D", "eof"), ("D", "timeout")]:
            with self.subTest(direction=direction, failure=failure):
                self.run_case(direction, failure)

    def test_invalid_arguments(self):
        for count in ("0", "-1", "1025", "2x"):
            result = subprocess.run([self.tool, "127.0.0.1", "1", "U", count, "12", "20"],
                                    capture_output=True, timeout=1)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)


if __name__ == "__main__":
    unittest.main()
