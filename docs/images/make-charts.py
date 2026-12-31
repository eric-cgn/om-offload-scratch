#!/usr/bin/env python3
"""Draws the charts in docs/measurements.md from the benchmark results in mac/."""
import csv
import math
import os

HERE = os.path.dirname(os.path.abspath(__file__))
MAC = os.path.join(HERE, "..", "..", "mac")
INK, SUB, GRID = "#191919", "#5e5e5e", "#e4e4e4"
CPU, BLIND, POLLED = "#6b6b6b", "#257de0", "#f47230"


NOTE = "Emulated Macintosh Plus, simulated RP2350 at 150 MHz unless stated"


def rows(*path):
    with open(os.path.join(MAC, *path)) as f:
        return list(csv.reader(f))


def text(x, y, s, size=14, fill=INK, anchor="start", weight="400"):
    return (f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{fill}" '
            f'text-anchor="{anchor}" font-weight="{weight}">{s}</text>')


def save(name, w, h, label, parts):
    with open(os.path.join(HERE, name), "w") as f:
        f.write(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
                f'font-family="Helvetica, Arial, sans-serif" role="img" aria-label="{label}">'
                f'<rect width="{w}" height="{h}" fill="#fff"/>' + "".join(parts) + "</svg>\n")


def whole(file, item):
    return next(int(r[3]) for r in rows("OmTls", "results", file) if r[0] == item) / 1e6


def alone(name):
    return next(int(r[5]) for r in rows("TlsBench", "results", "TlsBench.csv")
                if r[0] == "total" and r[1] == name) / 1e6


def handshakes():
    parts, y = [text(24, 32, "Handshake cryptography, seconds (logarithmic scale)", 16, weight="600"),
                text(24, 384, NOTE, 13, SUB)], 64
    x0, x1, lo, hi = 270, 790, 0.1, 200.0
    pos = lambda v: x0 + (x1 - x0) * math.log(v / lo) / math.log(hi / lo)
    for t in (0.1, 1, 10, 100):
        parts.append(f'<line x1="{pos(t):.1f}" x2="{pos(t):.1f}" y1="52" y2="330" stroke="{GRID}"/>')
        parts.append(text(pos(t), 350, f"{t:g}", 13, SUB, "middle"))
    for title, key in (("TLS 1.3, X25519MLKEM768", "tls13"), ("TLS 1.0, RSA-1024 and RC4", "tls10")):
        parts.append(text(24, y + 12, title, 14, weight="600"))
        y += 24
        for name, v, c in (("68000, C code", alone(key), CPU),
                           ("33 MHz RP2350 via SCSI, blind", whole("33mhz-blind.csv", key + " whole handshake"), BLIND),
                           ("RP2350 via SCSI, polled", whole("150mhz-polled.csv", key + " whole handshake"), POLLED),
                           ("RP2350 via SCSI, blind", whole("150mhz-blind.csv", key + " whole handshake"), BLIND)):
            parts.append(text(x0 - 12, y + 14, name, 14, SUB, "end"))
            parts.append(f'<circle cx="{pos(v):.1f}" cy="{y + 9}" r="6" fill="{c}"/>')
            parts.append(text(pos(v) + 13, y + 14, f"{v:.1f}" if v >= 10 else f"{v:.2f}", 14))
            y += 26
        y += 8
    save("handshakes.svg", 860, 402, "Time for the cryptography of two TLS handshakes", parts)


def hashing(file, series):
    data = {}
    for f, key in (("150mhz-blind.csv", "blind"), ("150mhz-polled.csv", "polled")):
        for r in rows("OmBench", "results", f)[1:]:
            if len(r) > 4 and r[0] == "om-hash":
                data.setdefault(key, []).append((int(r[1]), int(r[4]) / 1000))
            if len(r) > 4 and r[0] == "c-68000" and key == "blind":
                data.setdefault("cpu", []).append((int(r[1]), int(r[4]) / 1000))
    x0, x1, y0, y1 = 80, 660, 400, 60
    px = lambda b: x0 + (x1 - x0) * math.log(b / 64) / math.log(1024)
    py = lambda ms: y0 - (y0 - y1) * math.log10(ms) / 4
    parts = [text(24, 32, "SHA-256 time by input size, milliseconds (logarithmic scales)", 16, weight="600"),
             text(24, 482, NOTE.replace(" unless stated", ""), 13, SUB)]
    for t in (1, 10, 100, 1000, 10000):
        parts.append(f'<line x1="{x0}" x2="{x1}" y1="{py(t):.1f}" y2="{py(t):.1f}" stroke="{GRID}"/>')
        parts.append(text(x0 - 10, py(t) + 5, f"{t:,}", 13, SUB, "end"))
    for b, n in ((64, "64"), (256, "256"), (1024, "1K"), (4096, "4K"), (16384, "16K"), (65536, "64K")):
        parts.append(text(px(b), y0 + 24, n, 13, SUB, "middle"))
    parts.append(text((x0 + x1) / 2, y0 + 48, "bytes hashed", 13, SUB, "middle"))
    for key, name, c in series:
        pts = " ".join(f"{px(b):.1f},{py(v):.1f}" for b, v in data[key])
        parts.append(f'<polyline points="{pts}" fill="none" stroke="{c}" stroke-width="2"/>')
        parts += [f'<circle cx="{px(b):.1f}" cy="{py(v):.1f}" r="4" fill="{c}" stroke="#fff" stroke-width="1.5"/>'
                  for b, v in data[key]]
        parts.append(text(x1 + 12, py(data[key][-1][1]) + (0 if key == "polled" else 12 if key == "blind" else 5), name, 14))
    save(file, 860, 500, "Time to compute SHA-256 by input size, on a 68000 and on an RP2350 via SCSI", parts)


def handshake_summary():
    x0, x1 = 24, 836
    cpu, device = alone("tls13"), whole("150mhz-polled.csv", "tls13 whole handshake")
    parts = [text(24, 32, "Cryptography of one post-quantum TLS 1.3 handshake", 16, weight="600")]
    for y, name, v, label, c in ((56, "68000", cpu, f"{cpu:.0f} seconds", CPU),
                                 (128, "RP2350 via SCSI", device, f"{device:.2f} seconds", BLIND)):
        parts.append(text(x0, y + 14, name, 15, weight="600") + text(x1, y + 14, label, 15, anchor="end"))
        parts.append(f'<rect x="{x0}" y="{y + 24}" width="{(x1 - x0) * v / cpu:.1f}" height="28" fill="{c}"/>')
    parts.append(text(24, 208, NOTE.replace(" unless stated", ""), 13, SUB))
    save("handshake-summary.svg", 860, 226, "68000 154 seconds, RP2350 via SCSI 0.48 seconds", parts)


handshake_summary()
handshakes()
hashing("hashing.svg", (("cpu", "68000, C code", CPU), ("polled", "RP2350 via SCSI, polled", POLLED),
                        ("blind", "RP2350 via SCSI, blind", BLIND)))
hashing("hashing-summary.svg", (("cpu", "68000: 6.9 s", CPU), ("polled", "RP2350 via SCSI: 0.44 s", BLIND)))
