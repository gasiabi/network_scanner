import scapy.all as scapy
import socket as s
from tabulate import tabulate
import requests

request = scapy.ARP()
request.pdst = '192.168.1.0/24' # network

broadcast = scapy.Ether()
broadcast.dst = 'ff:ff:ff:ff:ff:ff'

request_broadcast = broadcast / request

clients = scapy.srp(request_broadcast, timeout=1, verbose=0)[0]

rows = []

def get_vendor(mac):
    try:
        response = requests.get(f"https://api.macvendors.com/{mac}", timeout=2)
        if response.status_code == 200:
            return response.text
        else:
            return "Unknown"
    except:
        return "Unknown"
    
def scan_ports(ip, ports=[21, 20, 22, 80, 443, 3389, 445]):
    open_ports = []

    for port in ports:
        sckt = s.socket(s.AF_INET, s.SOCK_STREAM)
        sckt.settimeout(0.5)

        result = sckt.connect_ex((ip, port))
        if result == 0:
            open_ports.append(port)

        sckt.close()

    return open_ports

for element in clients:
    ip = element[1].psrc
    mac = element[1].hwsrc
    open_ports = scan_ports(ip)

    try:
        hostname = s.gethostbyaddr(ip)[0]
    except s.herror:
        hostname = "Unknown"

    if hostname == ip:
        hostname = "Unknown"

    rows.append([hostname, ip, mac, get_vendor(mac), ", ".join(map(str, open_ports)) if open_ports else "None"])



print(tabulate(rows, headers=["Hostname", "IP Address", "MAC Address", "MAC Vendor", "Open Ports"],tablefmt="grid"))
