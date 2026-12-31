#!/usr/bin/env python3
"""Draws login-time.svg, the time one MacShell login takes with and without offloading."""
import os

INK, SUB, GRID = "#191919", "#5e5e5e", "#e4e4e4"
PARTS = (("P-256 key exchange and signature check (offloaded)", "#257de0"),
         ("Hashing and encryption (could be offloaded)", "#f47230"),
         ("Drawing the screen", "#8a8a8a"),
         ("Network", "#b4b4b4"),
         ("Everything else in the program", "#d6d6d6"))
# Milliseconds, counted by the Mac: p256; point check + hash + cipher; drawing;
# network calls + waiting; program + start-up and random numbers + disk
RUNS = (("68030 alone", (29856, 15 + 241 + 209, 20274, 1771 + 1313, 1149 + 286 + 159)),
        ("With RP2350 offload", (236, 15 + 278 + 216, 6239, 215 + 1397, 1167 + 307 + 163)))


def text(x, y, s, size=14, fill=INK, anchor="start", weight="400"):
    return (f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{fill}" '
            f'text-anchor="{anchor}" font-weight="{weight}">{s}</text>')


x0, scale = 24, 812 / 60000
out = [text(x0, 32, "Where the time goes in one SSH login, seconds", 16, weight="600")]
for t in range(0, 61, 10):
    out.append(f'<line x1="{x0 + t * 1000 * scale:.1f}" x2="{x0 + t * 1000 * scale:.1f}" y1="52" y2="216" stroke="{GRID}"/>')
    out.append(text(x0 + t * 1000 * scale, 234, t, 13, SUB, "middle"))
for y, (name, times) in zip((56, 138), RUNS):
    out.append(f'<rect x="{x0}" y="{y - 2}" width="250" height="22" fill="#fff"/>')
    out.append(text(x0, y + 14, name, 15, weight="600"))
    x = x0
    for (part, color), ms in zip(PARTS, times):
        w = ms * scale
        out.append(f'<rect x="{x:.1f}" y="{y + 26}" width="{max(w - 2, 1.5):.1f}" height="34" fill="{color}"/>')
        if w > 60:
            out.append(text(x + w / 2, y + 48, f"{ms / 1000:.1f}", 14, "#fff" if color == "#257de0" else INK, "middle", "600"))
        x += w
    out.append(f'<rect x="{x + 4:.1f}" y="{y + 32}" width="44" height="22" fill="#fff"/>')
    out.append(text(x + 6, y + 49, f"{sum(times) / 1000:.1f} s", 15, weight="600"))
for i, (part, color) in enumerate(PARTS):
    y = 288 + 24 * i
    out.append(f'<rect x="{x0}" y="{y - 12}" width="14" height="14" fill="{color}"/>' + text(x0 + 24, y, part))
    out.append(text(640, y, f"{RUNS[0][1][i] / 1000:.1f}", anchor="end") + text(836, y, f"{RUNS[1][1][i] / 1000:.1f}", anchor="end"))
out.append(text(640, 264, "68030 alone", 12, SUB, "end") + text(836, 264, "With RP2350 offload", 12, SUB, "end"))
out.append(text(x0, 420, "Emulated Macintosh LC II with a 16 MHz 68030, simulated RP2350 at 150 MHz. One login each.", 13, SUB))
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "login-time.svg"), "w") as f:
    f.write('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 860 438" font-family="Helvetica, Arial, sans-serif" role="img" '
            'aria-label="One SSH login takes 55.3 seconds on the 68030 alone and 10.2 seconds with RP2350 offload">'
            '<rect width="860" height="438" fill="#fff"/>' + "".join(out) + "</svg>\n")
