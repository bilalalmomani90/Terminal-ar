#!/usr/bin/env python3
"""يتأكد أن icon.png بصيغة RGBA (مطلوب من Tauri وإلا ينهار الماكرو: proc macro panicked)."""
import struct, sys, os
p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src-tauri", "icons", "icon.png")
b = open(p, "rb").read(33)
if b[:8] != b"\x89PNG\r\n\x1a\n":
    sys.exit("::error::icon.png ليس PNG صالحاً")
w, h = struct.unpack(">II", b[16:24]); ctype = b[25]
if ctype != 6:
    sys.exit(f"::error::icon.png يجب أن تكون RGBA (نوع اللون الحالي {ctype}). هذا يسبب: proc macro panicked")
if w != h or w < 512:
    sys.exit(f"::error::icon.png يجب أن تكون مربعة وبحجم 512 أو أكبر (الحالي {w}x{h})")
print(f"icon.png OK: {w}x{h} RGBA")
