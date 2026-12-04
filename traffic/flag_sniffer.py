#!/usr/bin/env python3
"""
Busca strings con forma de flag dentro de uno o varios .pcap, y muestra entre qué IP y
puerto viajaron. Sirve para ver (a) qué exploit está usando un rival contra uno de
nuestros servicios (copiarlo contra los demás) y (b) si alguno de nuestros exploits está
funcionando (confirmar la flag capturada en nuestro propio tráfico de prueba).

Requiere: scapy (pip install scapy)

Uso:
    python flag_sniffer.py captures/*.pcap --regex "[A-Za-z0-9+/=_-]{20,64}={0,2}"
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path


def iter_payloads(pcap_path: Path):
    from scapy.all import rdpcap  # type: ignore
    from scapy.layers.inet import IP, TCP, UDP  # type: ignore

    packets = rdpcap(str(pcap_path))
    for pkt in packets:
        if IP not in pkt:
            continue
        payload = bytes(pkt[IP].payload.payload) if (TCP in pkt or UDP in pkt) else b""
        if not payload:
            continue
        src = pkt[IP].src
        dst = pkt[IP].dst
        sport = pkt[TCP].sport if TCP in pkt else (pkt[UDP].sport if UDP in pkt else None)
        dport = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else None)
        yield src, sport, dst, dport, payload


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcaps", nargs="+", help="archivos .pcap a analizar")
    parser.add_argument(
        "--regex",
        default="[A-Za-z0-9+/=_-]{20,64}={0,2}",
        help="regex de formato de flag (ajustar cuando el reglamento lo confirme)",
    )
    args = parser.parse_args()
    flag_re = re.compile(args.regex.encode())

    seen = set()
    for pcap_str in args.pcaps:
        pcap_path = Path(pcap_str)
        if not pcap_path.exists():
            print(f"(no existe: {pcap_path})")
            continue
        for src, sport, dst, dport, payload in iter_payloads(pcap_path):
            for match in flag_re.findall(payload):
                flag = match.decode(errors="replace")
                key = (flag, src, dst)
                if key in seen:
                    continue
                seen.add(key)
                print(f"[{pcap_path.name}] {src}:{sport} -> {dst}:{dport}  FLAG? {flag}")

    if not seen:
        print("No se encontraron strings con forma de flag. Revisa --regex.")


if __name__ == "__main__":
    main()
