from pathlib import Path
from scapy.all import ICMP, IP, conf, sniff, wrpcap

OUTPUT = Path(__file__).resolve().parent / "icmp_original.pcap"


def find_loopback():
    for card in conf.ifaces.values():
        if "npf_loopback" in card.network_name.lower() or card.name == "lo":
            return card
    return None


def main():
    if OUTPUT.exists():
        OUTPUT.unlink()

    lo = find_loopback()
    if lo is None:
        print("[LOI] Khong tim thay card loopback (kiem tra Npcap).")
        return

    print("Waiting for local ping (127.0.0.1, 30 seconds)...", flush=True)
    packets = sniff(iface=lo, filter="icmp", count=6, timeout=30)
    req = None
    for pkt in packets:
        if IP in pkt and ICMP in pkt:
            icmp = pkt[ICMP]
            kind = "Echo Request" if icmp.type == 8 else "Echo Reply" if icmp.type == 0 else f"Type {icmp.type}"
            print(f"{pkt[IP].src} -> {pkt[IP].dst} | Type={icmp.type} ({kind}) | ID={icmp.id} | Seq={icmp.seq}")
            if icmp.type == 8 and req is None:
                req = pkt

    if req is None:
        print("No echo request captured")
        return

    wrpcap(str(OUTPUT), [req])
    print("Saved:", OUTPUT.name)


if __name__ == "__main__":
    main()
