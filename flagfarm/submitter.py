#!/usr/bin/env python3
"""
Envío de flags al jurado — dos protocolos listos (HTTP y TCP de líneas).

No sabemos todavía (nov. 2026) cuál usará el jurado en Dubái; el reglamento final sale el
11 de diciembre. Por eso todo se elige por config.yaml, sin tocar código.

Uso típico (desde attack_runner.py):

    from submitter import Submitter
    sub = Submitter(config["submit"])
    results = sub.submit_batch(["flag1", "flag2", ...])
"""
from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass


@dataclass
class SubmitResult:
    flag: str
    ok: bool
    detail: str


class Submitter:
    def __init__(self, submit_config: dict):
        self.cfg = submit_config
        self.protocol = submit_config.get("protocol", "http")

    def submit_batch(self, flags: list[str]) -> list[SubmitResult]:
        if not flags:
            return []
        if self.protocol == "http":
            return [self._submit_http(f) for f in flags]
        if self.protocol == "tcp_line":
            return self._submit_tcp_line(flags)
        raise ValueError(f"Protocolo de envío desconocido: {self.protocol}")

    # --- HTTP ---
    def _submit_http(self, flag: str) -> SubmitResult:
        http_cfg = self.cfg["http"]
        field = http_cfg.get("json_field", "flag")
        body = json.dumps({field: flag}).encode("utf-8")
        req = urllib.request.Request(
            http_cfg["url"],
            data=body,
            method=http_cfg.get("method", "POST"),
            headers={"Content-Type": "application/json", **http_cfg.get("headers", {})},
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                detail = resp.read().decode("utf-8", errors="replace")
                return SubmitResult(flag, resp.status < 400, detail)
        except urllib.error.HTTPError as e:
            return SubmitResult(flag, False, f"HTTP {e.code}: {e.read()[:200]}")
        except Exception as e:  # noqa: BLE001 - queremos seguir aunque falle una flag
            return SubmitResult(flag, False, str(e))

    # --- TCP línea por línea (una conexión, muchas flags, como muchos jurados A/D) ---
    def _submit_tcp_line(self, flags: list[str]) -> list[SubmitResult]:
        tcp_cfg = self.cfg["tcp_line"]
        encoding = tcp_cfg.get("encoding", "utf-8")
        results: list[SubmitResult] = []
        try:
            with socket.create_connection(
                (tcp_cfg["host"], tcp_cfg["port"]), timeout=5
            ) as sock:
                sock_file = sock.makefile("rwb", buffering=0)
                for flag in flags:
                    sock_file.write((flag + "\n").encode(encoding))
                    line = sock_file.readline()
                    detail = line.decode(encoding, errors="replace").strip()
                    ok = "err" not in detail.lower() and "fail" not in detail.lower()
                    results.append(SubmitResult(flag, ok, detail))
        except Exception as e:  # noqa: BLE001
            # si la conexión se cae a mitad de lote, marcamos el resto como no enviado
            sent = {r.flag for r in results}
            for flag in flags:
                if flag not in sent:
                    results.append(SubmitResult(flag, False, f"conexión perdida: {e}"))
        return results


def _demo():
    cfg = {
        "protocol": "http",
        "http": {
            "url": "http://example.invalid/flags",
            "json_field": "flag",
            "headers": {},
        },
    }
    sub = Submitter(cfg)
    print("Demo (fallará porque la URL no existe, es solo para probar la forma):")
    for r in sub.submit_batch(["FLAG_DEMO_1", "FLAG_DEMO_2"]):
        print(r)


if __name__ == "__main__":
    _demo()
