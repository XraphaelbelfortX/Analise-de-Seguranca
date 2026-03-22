#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Analisa ASN em Route Views via Telnet e verifica ASNs de segurança nos AS-PATHs de prefixos IPv4 /24.
"""

from __future__ import annotations

import argparse
import re
import socket
import sys
import time
from typing import Iterable

HOST = "route-views.routeviews.org"
PORT = 23
USER = "rviews"
CONNECT_TIMEOUT = 60
IO_TIMEOUT = 120
MORE_MARK = b"--More--"


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Verifica ASNs de segurança nos AS-PATHs (prefixos /24) para uma ASN na Route Views."
    )
    p.add_argument("--asn", type=str, help="ASN da operadora (apenas dígitos)")
    p.add_argument(
        "--seguranca",
        type=str,
        help="Lista de ASNs de segurança separadas por vírgula",
    )
    return p.parse_args()


def prompt_seguranca() -> list[int]:
    raw = input(
        "Informe as ASNs de segurança (separadas por vírgula): "
    ).strip()
    return parse_seguranca_list(raw)


def parse_seguranca_list(raw: str) -> list[int]:
    out: list[int] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        digits = re.sub(r"\D", "", part)
        if not digits:
            continue
        n = int(digits)
        if not (1 <= n <= 4294967295):
            print(f"ASN fora do intervalo válido: {part}", file=sys.stderr)
            sys.exit(1)
        out.append(n)
    if not out:
        print("Nenhuma ASN de segurança válida.", file=sys.stderr)
        sys.exit(1)
    return out


def is_valid_asn_token(s: str) -> bool:
    if not s.isdigit():
        return False
    n = int(s)
    return 1 <= n <= 4294967295


PREFIX_RE = re.compile(r"((?:\d{1,3}\.){3}\d{1,3}/\d{1,2})")


def extract_as_path_numbers(line: str) -> list[int]:
    """Extrai números do AS-PATH a partir de uma linha de saída show ip bgp."""
    m = PREFIX_RE.search(line)
    if not m:
        return []
    if not m.group(1).endswith("/24"):
        return []
    rest = line[m.end() :].strip()
    if not rest:
        return []
    tokens = rest.split()
    i = 0
    if i < len(tokens) and "." in tokens[i] and "/" not in tokens[i]:
        i += 1
    skipped = 0
    while i < len(tokens) and skipped < 3:
        t = tokens[i]
        if t.isdigit():
            i += 1
            skipped += 1
        elif t in (">",):
            i += 1
        else:
            break
    asns: list[int] = []
    while i < len(tokens):
        t = tokens[i]
        if t in ("i", "e", "?"):
            break
        if t.startswith("{") or "}" in t:
            i += 1
            continue
        if is_valid_asn_token(t):
            asns.append(int(t))
        i += 1
    return asns


def strip_telnet_iac(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    while i < len(data):
        b = data[i]
        if b == 255 and i + 1 < len(data):
            cmd = data[i + 1]
            if cmd in (251, 252, 253, 254) and i + 2 < len(data):
                i += 3
                continue
            if cmd == 255:
                out.append(255)
                i += 2
                continue
            i += 2
            continue
        out.append(b)
        i += 1
    return bytes(out)


PROMPT_LINE_RE = re.compile(r"^[A-Za-z0-9.\-]+[>#]\s*$")


def _last_line_stripped(text: str) -> str:
    lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    return lines[-1].strip() if lines else ""


def shell_prompt_at_end(text: str) -> bool:
    last = _last_line_stripped(text)
    return bool(PROMPT_LINE_RE.match(last))


class RouteViewsTelnet:
    def __init__(self, host: str, port: int) -> None:
        self._sock: socket.socket | None = None
        self._host = host
        self._port = port

    def connect(self) -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(CONNECT_TIMEOUT)
        try:
            s.connect((self._host, self._port))
        except OSError as e:
            s.close()
            raise ConnectionError(f"Falha ao conectar {self._host}:{self._port}: {e}") from e
        s.settimeout(IO_TIMEOUT)
        self._sock = s

    def close(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _recv_chunk(self) -> bytes:
        assert self._sock is not None
        try:
            return self._sock.recv(16384)
        except socket.timeout as e:
            raise TimeoutError("Timeout aguardando dados do servidor.") from e

    def _send(self, data: bytes) -> None:
        assert self._sock is not None
        self._sock.sendall(data)

    def _read_some(self, buf: bytearray, overall_deadline: float) -> bool:
        assert self._sock is not None
        if time.monotonic() >= overall_deadline:
            return False
        try:
            chunk = self._recv_chunk()
        except TimeoutError:
            return time.monotonic() < overall_deadline
        if not chunk:
            return False
        buf.extend(chunk)
        return True

    def login_and_run(self, command: str) -> str:
        assert self._sock is not None
        overall_deadline = time.monotonic() + IO_TIMEOUT * 20
        buf = bytearray()

        def has_username_prompt(r: bytes) -> bool:
            t = r.lower()
            return (
                b"username:" in t
                or b"user name:" in t
                or b"login:" in t
            )

        while time.monotonic() < overall_deadline:
            if not self._read_some(buf, overall_deadline):
                break
            raw = strip_telnet_iac(bytes(buf))
            if has_username_prompt(raw):
                self._send(USER.encode("ascii") + b"\r\n")
                buf.clear()
                break
        else:
            raise TimeoutError("Prompt de usuário não recebido.")

        have_shell = False
        while time.monotonic() < overall_deadline:
            if not self._read_some(buf, overall_deadline):
                break
            raw = strip_telnet_iac(bytes(buf))
            txt = raw.decode("utf-8", errors="replace")
            if b"password:" in raw.lower():
                self._send(b"\r\n")
                buf.clear()
                break
            if shell_prompt_at_end(txt):
                have_shell = True
                buf.clear()
                break
        else:
            raise TimeoutError("Prompt de senha / shell não recebido.")

        if not have_shell:
            while time.monotonic() < overall_deadline:
                if not self._read_some(buf, overall_deadline):
                    break
                raw = strip_telnet_iac(bytes(buf))
                txt = raw.decode("utf-8", errors="replace")
                if shell_prompt_at_end(txt):
                    buf.clear()
                    break
            else:
                raise TimeoutError("Shell da Route Views não ficou pronto.")

        self._send(command.encode("ascii", errors="replace") + b"\r\n")
        buf.clear()
        out = bytearray()
        more_deadline = time.monotonic() + IO_TIMEOUT * 30

        while time.monotonic() < more_deadline:
            if not self._read_some(buf, more_deadline):
                break
            raw = strip_telnet_iac(bytes(buf))
            if MORE_MARK in raw:
                idx = raw.rfind(MORE_MARK)
                out.extend(raw[:idx])
                self._send(b" ")
                time.sleep(0.05)
                buf.clear()
                continue
            txt = raw.decode("utf-8", errors="replace")
            if shell_prompt_at_end(txt) and len(raw) > 20:
                out.extend(raw)
                break
        else:
            out.extend(strip_telnet_iac(bytes(buf)))

        full = out.decode("utf-8", errors="replace")
        lines = [ln for ln in full.splitlines() if "--More--" not in ln]
        text = "\n".join(lines)
        text = re.sub(
            r"^.*show ip bgp regexp[^\n]*\n",
            "",
            text,
            count=1,
            flags=re.MULTILINE | re.IGNORECASE,
        )
        lines2 = text.splitlines()
        while lines2 and PROMPT_LINE_RE.match(lines2[-1].strip()):
            lines2.pop()
        return "\n".join(lines2)


def run_show_bgp_regexp(asn: str) -> str:
    cmd = f"show ip bgp regexp _{asn}_"
    tn = RouteViewsTelnet(HOST, PORT)
    try:
        tn.connect()
        return tn.login_and_run(cmd)
    finally:
        tn.close()


def collect_asns_from_output(text: str) -> tuple[set[int], int]:
    """Retorna (ASNs presentes em algum /24, total de linhas /24 com prefixo)."""
    lines = text.splitlines()
    seen_asns: set[int] = set()
    count_24 = 0
    for line in lines:
        if PREFIX_RE.search(line) and "/24" in line:
            m = PREFIX_RE.search(line)
            if m and m.group(1).endswith("/24"):
                count_24 += 1
                for a in extract_as_path_numbers(line):
                    seen_asns.add(a)
    return seen_asns, count_24


def analyze(
    operator_asn: str,
    security_asns: Iterable[int],
    bgp_text: str,
) -> tuple[set[int], set[int], int, int]:
    sec = set(security_asns)
    path_asns, total_24 = collect_asns_from_output(bgp_text)
    found = sec & path_asns
    not_found = sec - found
    return found, not_found, len(found), total_24


def main() -> None:
    args = parse_args()
    if args.asn:
        operator_asn = re.sub(r"\D", "", args.asn)
        if not operator_asn:
            print("ASN da operadora inválido.", file=sys.stderr)
            sys.exit(1)
    else:
        operator_asn = re.sub(r"\D", "", input("Informe o ASN da operadora: ").strip())
        if not operator_asn:
            print("ASN vazio.", file=sys.stderr)
            sys.exit(1)

    if args.seguranca:
        security_list = parse_seguranca_list(args.seguranca)
    else:
        security_list = prompt_seguranca()

    print("Conectando à Route Views (telnet)...", file=sys.stderr)
    try:
        bgp_text = run_show_bgp_regexp(operator_asn)
    except (ConnectionError, TimeoutError, OSError) as e:
        print(f"Erro de rede: {e}", file=sys.stderr)
        sys.exit(1)

    found, not_found, qty_found, total_24 = analyze(
        operator_asn, security_list, bgp_text
    )

    print()
    print(f"ASN analisado: AS{operator_asn}")
    print()
    print(f"Total de prefixos /24: {total_24}")
    print()
    print("ASNs de segurança encontradas:")
    for a in sorted(found):
        print(f"- AS{a}")
    print()
    print(f"Quantidade: {qty_found}")
    print()
    print("ASNs de segurança NÃO encontradas:")
    for a in sorted(not_found):
        print(f"- AS{a}")


if __name__ == "__main__":
    main()