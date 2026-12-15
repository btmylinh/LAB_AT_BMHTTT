import requests
from scapy.all import ARP, Ether, conf, srp


def get_vendor(mac):
    try:
        res = requests.get(f"https://api.macvendors.com/{mac}", timeout=3)
        if res.status_code == 200:
            return res.text.strip()
    except requests.RequestException:
        pass
    return "Khong tra cuu duoc"


def main():
    iface, my_ip, gateway = conf.route.route("0.0.0.0")
    card = conf.ifaces.dev_from_networkname(iface)
    print(f"Card: {card.name}")
    print(f"IP may: {my_ip} | Gateway: {gateway}")
    confirm = input("Xac nhan dung mang rieng duoc phep (y/n): ").strip().lower()
    if confirm != "y":
        print("Da huy thao tac ARP.")
        return

    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=gateway)
    answered, _ = srp(packet, iface=iface, timeout=3, verbose=False)
    if not answered:
        print("No ARP reply")
        return

    _, reply = answered[0]
    print(f"ARP Reply -> IP: {reply.psrc} | MAC: {reply.hwsrc}")
    lookup = input("Tra hang san xuat MAC? (y/Enter bo qua): ").strip().lower()
    if lookup == "y":
        print("Vendor:", get_vendor(reply.hwsrc))


if __name__ == "__main__":
    main()
