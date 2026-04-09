import json
import socket
import subprocess
import sys
import re
from datetime import datetime
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

WINDOWS = sys.platform == "win32"

MANUFACTURERS = {
    "e8:91:0f": "CData", "34:60:f9": "Liteon", "a2:dc:85": "Hon Hai",
    "28:07:08": "Intel", "94:be:46": "Samsung", "00:1a:2b": "Cisco",
    "00:50:56": "VMware", "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi", "00:0c:29": "VMware", "08:00:27": "VirtualBox",
    "f0:18:98": "Apple", "3c:06:30": "Apple", "a4:83:e7": "Apple",
    "00:1e:c2": "Apple", "60:f8:1d": "Apple", "ac:87:a3": "Apple",
    "00:25:00": "Apple", "a8:8f:d9": "Apple", "78:4f:43": "Apple",
    "00:26:08": "Apple", "68:a8:6d": "Google", "94:eb:2c": "Google/Nest",
    "f4:f5:d8": "Google", "48:d6:d5": "Google", "94:65:2d": "OnePlus",
    "88:d7:f6": "OnePlus", "ac:5a:14": "OnePlus", "00:1f:3f": "Xiaomi",
    "34:80:b3": "Xiaomi", "64:09:80": "Xiaomi", "74:23:44": "Xiaomi",
    "c4:0b:cb": "Xiaomi", "d8:5d:e2": "Xiaomi", "64:b4:73": "Samsung",
    "8c:f5:a3": "Samsung", "9c:5c:8e": "Samsung", "00:24:54": "Netgear",
    "c4:04:15": "Netgear", "20:4e:7f": "Netgear", "9c:3d:cf": "TP-Link",
    "50:c7:bf": "TP-Link", "54:48:e6": "TP-Link", "64:66:b3": "TP-Link",
    "c0:25:e9": "TP-Link", "00:1d:0f": "TP-Link", "18:a6:f7": "Amazon",
    "68:37:e9": "Amazon", "68:54:fd": "Amazon", "0c:47:c9": "Amazon",
    "34:d2:70": "Amazon", "44:65:0d": "Amazon", "50:dc:e7": "Amazon",
    "f0:27:2d": "Amazon", "a0:02:98": "Amazon", "00:fc:8b": "Amazon",
    "fc:a1:83": "Amazon", "34:2d:0d": "Amazon", "38:f7:3d": "Amazon",
    "50:01:bb": "Amazon", "b4:7c:9c": "Amazon", "d0:73:d5": "Amazon",
    "00:bb:3e": "Amazon", "04:4e:af": "Amazon", "00:17:88": "Philips",
    "ec:b5:fa": "Philips", "68:9e:19": "Philips", "84:16:f9": "Google/Nest",
    "64:16:66": "Google/Nest", "94:94:26": "Google/Nest", "00:1c:2e": "Google/Nest",
    "f4:f5:e8": "Google/Nest", "64:b7:08": "Google/Nest", "20:df:b9": "Google/Nest",
    "3c:5a:37": "Google/Nest", "58:fd:20": "Google/Nest", "08:9e:08": "Google/Nest",
    "f8:d1:11": "Google/Nest",
}


class NetworkScanner:
    def __init__(self, known_devices_file="known_devices.json"):
        self.known_devices_file = Path(known_devices_file)
        self.known_devices = self._load_known_devices()

    def _load_known_devices(self):
        if self.known_devices_file.exists():
            with open(self.known_devices_file, "r") as f:
                return json.load(f)
        return {}

    def _save_known_devices(self):
        with open(self.known_devices_file, "w") as f:
            json.dump(self.known_devices, f, indent=2)

    def _get_manufacturer(self, mac):
        if not mac or mac == "unknown":
            return "Unknown"
        prefix = mac[:8].lower()
        return MANUFACTURERS.get(prefix, "Unknown")

    def get_local_ip_and_subnet(self):
        """Returns (local_ip, subnet) using a dummy UDP connect — works on all platforms."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            parts = ip.split(".")
            subnet = ".".join(parts[:3]) + ".0/24"
            return ip, subnet
        except Exception:
            return None, None

    def _ping_host(self, ip):
        if WINDOWS:
            cmd = ["ping", "-n", "1", "-w", "50", ip]
        else:
            cmd = ["ping", "-c", "1", "-W", "1", ip]
        result = subprocess.run(cmd, capture_output=True, shell=WINDOWS)
        return ip if result.returncode == 0 else None

    def _check_ports(self, ip):
        common_ports = [21, 22, 23, 53, 80, 139, 443, 445, 3389, 8080, 8443]

        def check_port(port):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.3)
            try:
                result = sock.connect_ex((ip, port))
                sock.close()
                return port if result == 0 else None
            except Exception:
                return None

        with ThreadPoolExecutor(max_workers=20) as executor:
            results = list(executor.map(check_port, common_ports))

        return [p for p in results if p]

    def _get_arp_table(self):
        """Returns {ip: mac} dict. Works on Windows, Linux, and macOS."""
        arp_dict = {}
        try:
            if WINDOWS:
                cmd = ["arp", "-a"]
            else:
                cmd = ["arp", "-n"]
            result = subprocess.run(
                cmd, capture_output=True, text=True, shell=WINDOWS, timeout=5
            )
            mac_re = re.compile(
                r"([0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}"
                r"[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2})"
            )
            ip_re = re.compile(r"(\d+\.\d+\.\d+\.\d+)")
            for line in result.stdout.split("\n"):
                mac_match = mac_re.search(line)
                ip_match = ip_re.search(line)
                if mac_match and ip_match:
                    mac = mac_match.group(1).replace("-", ":").lower()
                    ip = ip_match.group(1)
                    arp_dict[ip] = mac
        except Exception:
            pass
        return arp_dict

    def scan_network(self):
        local_ip, subnet = self.get_local_ip_and_subnet()
        if not local_ip:
            print("Could not determine local IP address.")
            return []

        print(f"Scanning {subnet} from {local_ip}...")

        base_ip = ".".join(local_ip.split(".")[:3])

        print("Discovering active hosts...")
        active_ips = []
        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = [executor.submit(self._ping_host, f"{base_ip}.{i}") for i in range(1, 255)]
            for future in as_completed(futures):
                result = future.result()
                if result:
                    active_ips.append(result)

        print(f"Found {len(active_ips)} active hosts.")

        arp_dict = self._get_arp_table()

        print("Gathering device details...")

        def get_device_info(ip):
            mac = arp_dict.get(ip, "unknown")
            return {
                "ip": ip,
                "mac": mac,
                "manufacturer": self._get_manufacturer(mac),
                "hostname": self._get_hostname(ip),
                "ports": self._check_ports(ip) if ip != local_ip else [],
                "is_local": ip == local_ip,
            }

        with ThreadPoolExecutor(max_workers=10) as executor:
            devices = list(executor.map(get_device_info, active_ips))

        return devices

    def _get_hostname(self, ip):
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            pass

        # Fallback: ping -a (Windows NetBIOS name resolution)
        if WINDOWS:
            try:
                result = subprocess.run(
                    ["ping", "-a", "-n", "1", "-w", "500", ip],
                    capture_output=True, text=True, shell=True, timeout=2
                )
                match = re.search(r"Pinging\s+(\S+)", result.stdout)
                if match:
                    return match.group(1)
            except Exception:
                pass

        return None

    def check_for_new_devices(self):
        current_devices = self.scan_network()
        unknown = []

        for device in current_devices:
            mac = device["mac"]
            if mac == "unknown" or mac not in self.known_devices:
                unknown.append(device)
            else:
                self.update_last_seen(mac)

        return unknown, current_devices

    def add_known_device(self, mac, name, device_type="unknown"):
        self.known_devices[mac.lower()] = {
            "name": name,
            "type": device_type,
            "added_at": datetime.now().isoformat(),
            "last_seen": datetime.now().isoformat(),
        }
        self._save_known_devices()
        print(f"Device '{name}' ({mac}) added.")

    def remove_known_device(self, mac):
        if mac.lower() in self.known_devices:
            del self.known_devices[mac.lower()]
            self._save_known_devices()
            print(f"Device {mac} removed.")
        else:
            print(f"Device {mac} not found.")

    def list_known_devices(self):
        print("\n=== Known Devices ===")
        if not self.known_devices:
            print("No devices registered.")
            return

        for mac, info in self.known_devices.items():
            manufacturer = self._get_manufacturer(mac)
            print(f"{mac} - {info['name']}")
            print(f"  Manufacturer : {manufacturer}")
            print(f"  Type         : {info['type']}")
            print(f"  Added        : {info['added_at']}")
            print(f"  Last seen    : {info['last_seen']}")
            print()

    def update_last_seen(self, mac):
        if mac.lower() in self.known_devices:
            self.known_devices[mac.lower()]["last_seen"] = datetime.now().isoformat()
            self._save_known_devices()

    def get_device_status(self):
        unknown, current = self.check_for_new_devices()

        print("\n=== Network Status ===")
        print(f"Connected devices  : {len(current)}")
        print(f"Known devices      : {len(self.known_devices)}")
        print(f"Unknown devices    : {len(unknown)}")

        if unknown:
            print("\n=== UNKNOWN DEVICES DETECTED ===")
            for device in unknown:
                print(f"  IP           : {device['ip']}")
                print(f"  MAC          : {device['mac']}")
                print(f"  Manufacturer : {device['manufacturer']}")
                print(f"  Hostname     : {device['hostname'] or 'N/A'}")
                if device["ports"]:
                    print(f"  Open ports   : {device['ports']}")
                print()
        else:
            print("\nNo unknown devices found.")


def main():
    scanner = NetworkScanner()

    if len(sys.argv) < 2:
        print("Usage: python main.py <command>")
        print("Commands:")
        print("  scan                        Scan the network")
        print("  status                      Show current status")
        print("  list                        List known devices")
        print("  add <mac> <name> [type]     Add a known device")
        print("  remove <mac>                Remove a known device")
        return

    command = sys.argv[1]

    if command == "scan":
        unknown, current = scanner.check_for_new_devices()
        print(f"\nFound {len(current)} devices\n")

        for d in current:
            status = "✓" if d["mac"] in scanner.known_devices else "?"
            known_name = scanner.known_devices.get(d["mac"], {}).get("name", "")
            print(f"[{status}] {d['ip']}")
            print(f"    MAC          : {d['mac']}")
            print(f"    Manufacturer : {d['manufacturer']}")
            print(f"    Hostname     : {d['hostname'] or 'N/A'}")
            if d["ports"]:
                print(f"    Open ports   : {d['ports']}")
            if known_name:
                print(f"    Name         : {known_name}")
            print()

    elif command == "status":
        scanner.get_device_status()

    elif command == "list":
        scanner.list_known_devices()

    elif command == "add":
        if len(sys.argv) < 4:
            print("Usage: python main.py add <mac> <name> [type]")
            return
        mac = sys.argv[2]
        name = sys.argv[3]
        device_type = sys.argv[4] if len(sys.argv) > 4 else "unknown"
        scanner.add_known_device(mac, name, device_type)

    elif command == "remove":
        if len(sys.argv) < 3:
            print("Usage: python main.py remove <mac>")
            return
        scanner.remove_known_device(sys.argv[2])

    else:
        print(f"Unknown command: {command}")
        print("Run 'python main.py' for usage.")


if __name__ == "__main__":
    main()
