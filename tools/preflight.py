#!/usr/bin/env python3
"""فحص مسبق سريع (ثوانٍ) قبل ترجمة Rust: يلتقط أخطاء الإعدادات الشائعة برسالة واضحة."""
import json, re, struct, sys, glob, os
for _s in (sys.stdout, sys.stderr):
    try: _s.reconfigure(encoding="utf-8", errors="replace")  # ويندوز: الترميز الافتراضي cp1252 لا يطبع العربية
    except Exception: pass
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
errs = []
def err(m): errs.append(m)

# 1) تطابق الإصدارات
pkg = json.load(open("package.json", encoding="utf-8"))
conf = json.load(open("src-tauri/tauri.conf.json", encoding="utf-8"))
cargo = open("src-tauri/Cargo.toml", encoding="utf-8").read()
cv = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.M).group(1)
vs = {"package.json": pkg.get("version"), "tauri.conf.json": conf.get("version"), "Cargo.toml": cv}
if len(set(vs.values())) != 1: err(f"الإصدارات غير متطابقة: {vs}")

# 2) الأيقونة RGBA ومربعة
b = open("src-tauri/icons/icon.png", "rb").read(33)
if b[:8] != b"\x89PNG\r\n\x1a\n": err("icon.png ليس PNG")
else:
    w, h = struct.unpack(">II", b[16:24])
    if b[25] != 6: err("icon.png ليست RGBA (تسبب: proc macro panicked)")
    if w != h or w < 512: err(f"icon.png يجب أن تكون مربعة ≥512 (الحالي {w}x{h})")
for ic in conf.get("bundle", {}).get("icon", []):
    if not os.path.exists(os.path.join("src-tauri", ic)): err(f"أيقونة مذكورة في tauri.conf غير موجودة: {ic}")

# 3) ملفات JSON صالحة + صلاحيات الإضافات
plugins = set(re.findall(r'^tauri-plugin-([\w-]+)\s*=', cargo, re.M))
for f in glob.glob("src-tauri/capabilities/*.json"):
    try: cap = json.load(open(f, encoding="utf-8"))
    except Exception as e: err(f"{f}: JSON غير صالح ({e})"); continue
    for p in cap.get("permissions", []):
        pid = p if isinstance(p, str) else p.get("identifier", "")
        ns = pid.split(":")[0]
        if not ns.startswith("core") and ns not in plugins and ns.replace("-", "_") not in {x.replace("-", "_") for x in plugins}:
            err(f"{f}: الصلاحية «{pid}» تخص إضافة غير موجودة في Cargo.toml (تسبب: proc macro panicked)")

# 4) إضافات npm مقابل Cargo
for dep in pkg.get("dependencies", {}):
    m = re.match(r"@tauri-apps/plugin-([\w-]+)", dep)
    if m and m.group(1) not in plugins: err(f"{dep} في package.json بلا tauri-plugin-{m.group(1)} في Cargo.toml")

# 5) مصدر الواجهة
if "frontendDist" not in conf.get("build", {}): err("build.frontendDist غير معرّف في tauri.conf.json")
if not re.search(r"mobile_entry_point", open("src-tauri/src/lib.rs", encoding="utf-8").read()): err("mobile_entry_point مفقود في lib.rs")

if errs:
    for e in errs: print("::error::" + e)
    sys.exit(1)
print("preflight OK — الإصدار", cv)
