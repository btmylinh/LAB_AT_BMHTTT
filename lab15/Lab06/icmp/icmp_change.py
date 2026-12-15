from pathlib import Path
from scapy.all import ICMP, IP, Raw, rdpcap, wrpcap

BASE = Path(__file__).resolve().parent
ORIGINAL = BASE / "icmp_original.pcap"
MODIFIED = BASE / "icmp_modified.pcap"

if ORIGINAL.exists():
    pkt = rdpcap(str(ORIGINAL))[0]
    source = "icmp_original.pcap"
else:
    pkt = IP(src="127.0.0.1", dst="127.0.0.1") / ICMP(type=8, id=1, seq=1) / Raw(load=b"LAB6")
    source = "offline_ram"

old_payload = bytes(pkt[Raw].load) if Raw in pkt else b""
modified = pkt.copy()
if Raw in modified:
    modified[Raw].load = b"LAB6_MODIFIED"
else:
    modified = modified / Raw(load=b"LAB6_MODIFIED")

if IP in modified:
    del modified[IP].len
    del modified[IP].chksum
if ICMP in modified:
    del modified[ICMP].chksum

rebuilt = IP(bytes(modified[IP]))
wrpcap(str(MODIFIED), [rebuilt])

print("Source:", source)
print(f"Payload truoc: {old_payload!r} ({len(old_payload)} byte)")
new_payload = bytes(rebuilt[Raw].load)
print(f"Payload sau:   {new_payload!r} ({len(new_payload)} byte)")
print(f"IP len sau sua: {rebuilt[IP].len} | IP chksum: {hex(rebuilt[IP].chksum)} | ICMP chksum: {hex(rebuilt[ICMP].chksum)}")
rebuilt.show()
print("Saved:", MODIFIED.name)
