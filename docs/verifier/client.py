"""Trusted settings come from the application, never from request parameters."""
import http.client
import json
import socket
import subprocess


def verify(token: bytes, *, path=None, identity=False, binary="/usr/local/bin/abalone-verifier"):
    if not 0 < len(token) <= 16384 or any(c in token for c in b"\r\n ") or (b"," in token and not token.startswith(b"{")):
        raise ValueError("invalid assertion")
    if path is None:
        if identity:
            raise ValueError("identity requires a socket")
        result = subprocess.run([binary, "verify"], input=token, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=7, check=True)
        raw = result.stdout
    else:
        conn = http.client.HTTPConnection("localhost", timeout=7)
        try:
            conn.sock = socket.socket(socket.AF_UNIX)
            conn.sock.settimeout(7)
            conn.sock.connect(path)
            conn.request("POST", "/v1/identity" if identity else "/v1/verify", body=token)
            response = conn.getresponse()
            if response.status != 200:
                raise PermissionError("verification failed")
            raw = response.read(524289)
        finally:
            conn.close()
    if len(raw) > 524288:
        raise ValueError("oversize result")
    value = json.loads(raw)
    if value["ver"] != 1 or not value["sub"] or not value["sid"] or (identity and not value["identity"]):
        raise ValueError("invalid verifier response")
    return value
