import time
from collections import defaultdict
from scapy.all import sniff, IP, TCP, UDP, ARP

class NetworkIDS:
    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self.port_scan_tracker = defaultdict(list)
        self.arp_table = {}
        self.stats = {"TCP": 0, "UDP": 0, "ARP": 0, "OTHER": 0}

    def analyze_packet(self, packet):
        now = time.time()

        # 1. ARP Spoofing Detection
        if packet.haslayer(ARP) and packet[ARP].op == 2:
            self.stats["ARP"] += 1
            src_ip = packet[ARP].psrc
            src_mac = packet[ARP].hwsrc

            if src_ip in self.arp_table and self.arp_table[src_ip] != src_mac:
                self._trigger_alert(
                    alert_type="ARP_SPOOFING",
                    severity="CRITICAL",
                    src_ip=src_ip,
                    details=f"MAC changed from {self.arp_table[src_ip]} to {src_mac}"
                )
            self.arp_table[src_ip] = src_mac

        # 2. IP / TCP / UDP Inspection
        elif packet.haslayer(IP):
            src_ip = packet[IP].src

            if packet.haslayer(TCP):
                self.stats["TCP"] += 1
                if packet[TCP].flags == "S":
                    dst_port = packet[TCP].dport
                    self.port_scan_tracker[src_ip].append((now, dst_port))

                    recent = [
                        (t, p) for t, p in self.port_scan_tracker[src_ip]
                        if now - t <= 10
                    ]
                    self.port_scan_tracker[src_ip] = recent

                    unique_ports = {p for _, p in recent}
                    if len(unique_ports) >= 15:
                        self._trigger_alert(
                            alert_type="PORT_SCAN",
                            severity="HIGH",
                            src_ip=src_ip,
                            details=f"Scanned {len(unique_ports)} ports in 10s"
                        )
                        self.port_scan_tracker[src_ip].clear()

            elif packet.haslayer(UDP):
                self.stats["UDP"] += 1
            else:
                self.stats["OTHER"] += 1

    def _trigger_alert(self, alert_type, severity, src_ip, details):
        alert_payload = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "type": alert_type,
            "severity": severity,
            "src_ip": src_ip,
            "details": details,
        }
        self.alert_callback(alert_payload)

    def start(self, interface=None):
        sniff(iface=interface, prn=self.analyze_packet, store=False)
