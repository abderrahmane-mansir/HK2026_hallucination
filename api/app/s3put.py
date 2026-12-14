"""Envoi S3 minimal (signature AWS V4), 5 à 10 fois moins coûteux en CPU que la bibliothèque minio.

Utilisé seulement pour les copies en masse du worker : à 15 000 événements/s il y a 180 envois par seconde.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import threading
import time


def _sign(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


class Putter:
    def __init__(self, host: str, user: str, password: str, bucket: str):
        self.host, self.user, self.password, self.bucket = host, user, password, bucket
        self._local = threading.local()         # une connexion persistante par fil
        self._day, self._key = "", b""

    def _signing_key(self, day: str) -> bytes:
        if day != self._day:
            key = _sign(_sign(_sign(_sign(b"AWS4" + self.password.encode(), day), "us-east-1"), "s3"), "aws4_request")
            self._key, self._day = key, day
        return self._key

    def put(self, key: str, data: bytes) -> tuple[str | None, str]:
        """Écrit l'objet et renvoie (version, etag), après avoir vérifié l'empreinte calculée par MinIO."""
        md5 = hashlib.md5(data, usedforsecurity=False)
        now = time.gmtime()
        stamp, day = time.strftime("%Y%m%dT%H%M%SZ", now), time.strftime("%Y%m%d", now)
        path, content_md5 = f"/{self.bucket}/{key}", base64.b64encode(md5.digest()).decode()
        names = "content-md5;host;x-amz-content-sha256;x-amz-date"
        canonical = (f"PUT\n{path}\n\ncontent-md5:{content_md5}\nhost:{self.host}\n"
                     f"x-amz-content-sha256:UNSIGNED-PAYLOAD\nx-amz-date:{stamp}\n\n{names}\nUNSIGNED-PAYLOAD")
        scope = f"{day}/us-east-1/s3/aws4_request"
        to_sign = f"AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
        signature = hmac.new(self._signing_key(day), to_sign.encode(), hashlib.sha256).hexdigest()
        headers = {
            "Host": self.host, "Content-MD5": content_md5, "Content-Type": "application/json", "x-amz-date": stamp,
            "x-amz-content-sha256": "UNSIGNED-PAYLOAD",
            "Authorization": f"AWS4-HMAC-SHA256 Credential={self.user}/{scope}, SignedHeaders={names}, Signature={signature}"}
        response = self._send(path, data, headers)
        etag = (response.headers.get("ETag") or "").strip('"')
        if response.status != 200 or etag != md5.hexdigest():
            raise OSError(f"écriture refusée ou altérée (HTTP {response.status})")
        return response.headers.get("x-amz-version-id"), etag

    def _send(self, path: str, data: bytes, headers: dict) -> http.client.HTTPResponse:
        """MinIO ferme les connexions inactives : si une connexion réutilisée est morte, on en ouvre une autre aussitôt."""
        while True:
            conn = getattr(self._local, "conn", None)
            reused = conn is not None
            if conn is None:
                conn = self._local.conn = http.client.HTTPConnection(self.host, timeout=10)
            try:
                conn.request("PUT", path, data, headers)
                response = conn.getresponse()
                response.read()
                return response
            except (OSError, http.client.HTTPException) as exc:
                conn.close()
                self._local.conn = None
                if not reused or isinstance(exc, TimeoutError):
                    raise OSError(type(exc).__name__) from exc
