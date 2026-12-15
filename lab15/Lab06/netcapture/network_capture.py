from os import getenv
from scapy.all import IP, TCP, conf, sniff

PORT = int(getenv("LAB6_PORT", "8080"))


def find_loopback():
    for card in conf.ifaces.values():
        if "npf_loopback" in card.network_name.lower() or card.name == "lo":
            return card
    return None


def show_packet(pkt):
    if IP in pkt and TCP in pkt:
        ip = pkt[IP]
        tcp = pkt[TCP]
        print(
            f"{ip.src}:{tcp.sport} -> {ip.dst}:{tcp.dport} | "
            f"Flags={tcp.flags} | Len={len(pkt)}",
            flush=True,
        )


if __name__ == "__main__":
    lo = find_loopback()
    if lo is None:
        print("[LOI] Khong tim thay card loopback (kiem tra Npcap).")
    else:
        print(f"Listening for local TCP {PORT} (30 seconds)...", flush=True)
        sniff(iface=lo, filter=f"tcp port {PORT}", prn=show_packet, count=20, timeout=30)
