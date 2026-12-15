import importlib
import os
import platform
import sys

print("Python:", platform.python_version())
print("Dang dung:", sys.executable)

packages = [
    ("scapy", "Thu vien: scapy"),
    ("requests", "requests"),
    ("psutil", "psutil"),
    ("telegram", "telegram"),
]

for mod_name, label in packages:
    try:
        mod = importlib.import_module(mod_name)
        ver = getattr(mod, "__version__", "OK")
        print(f"[OK] {label}: {ver}")
    except ImportError:
        print(f"[LOI] Thieu thu vien: {mod_name}. Xem Muc 1.3, Buoc 2.")

npcap_dir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap")
if os.path.isdir(npcap_dir):
    print("[OK] Da cai Npcap")
else:
    print("[LOI] Chua thay Npcap. Xem Muc 1.2, Buoc 4.")

from scapy.all import conf

loopback = None
for card in conf.ifaces.values():
    if "npf_loopback" in card.network_name.lower():
        loopback = card
        break
    if card.name == "lo":
        loopback = card
        break

if loopback is not None:
    print("[OK] Card Loopback:", loopback.name)
else:
    print("[LOI] Khong thay Loopback. Xem Muc 1.2.")

try:
    iface, my_ip, gateway = conf.route.route("0.0.0.0")
    card = conf.ifaces.dev_from_networkname(iface)
    print("[i] Card dang vao mang:", card.name)
    print("[i] IP may nay:", my_ip, "| Gateway:", gateway)
except (ValueError, OSError, KeyError):
    print("[i] Chua xac dinh card mang. Kiem tra ket noi.")
