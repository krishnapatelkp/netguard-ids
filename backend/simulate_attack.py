import time
from scapy.all import IP, TCP, ARP, Ether, sendp

def simulate_port_scan(target_ip="127.0.0.1"):
    print(f"[*] Simulating TCP SYN Port Scan against {target_ip}...")
    for port in range(20, 45):
        pkt = Ether(dst="00:00:00:00:00:00") / IP(src="10.0.0.99", dst=target_ip) / TCP(dport=port, flags="S")
        sendp(pkt, iface="lo", verbose=False)
    print("[+] 25 SYN packets sent!")

def simulate_arp_spoof(fake_ip="192.168.1.50"):
    print(f"[*] Simulating ARP Spoofing for {fake_ip}...")
    pkt1 = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=fake_ip, hwsrc="aa:bb:cc:11:22:33")
    sendp(pkt1, iface="lo", verbose=False)
    time.sleep(0.5)
    pkt2 = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=fake_ip, hwsrc="de:ad:be:ef:00:01")
    sendp(pkt2, iface="lo", verbose=False)
    print("[+] ARP Spoof packets sent!")

if __name__ == "__main__":
    simulate_port_scan()
    time.sleep(1)
    simulate_arp_spoof()
