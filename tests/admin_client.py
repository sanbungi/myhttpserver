"""管理ソケット (改行区切りの JSON) のテスト用クライアント。"""

import json
import socket
import time


class AdminError(Exception):
    def __init__(self, reply):
        super().__init__(reply.get("error"))
        self.errors = reply.get("errors", [])


def call(path, cmd, timeout=10.0, **params):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(timeout)
        client.connect(path)
        client.sendall(json.dumps({"cmd": cmd, **params}).encode() + b"\n")
        with client.makefile("rb") as reader:
            reply = json.loads(reader.readline())
    if not reply["ok"]:
        raise AdminError(reply)
    return reply["result"]


def wait_until(predicate, timeout=15.0, message="condition"):
    deadline = time.monotonic() + timeout
    while True:
        result = predicate()
        if result:
            return result
        assert time.monotonic() < deadline, f"timed out waiting for {message}"
        time.sleep(0.02)
