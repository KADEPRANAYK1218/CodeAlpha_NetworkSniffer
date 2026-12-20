<p align="center">
  <img src="codealpha_logo.png" alt="CodeAlpha logo" width="300">
</p>

# 🕵️ Basic Network Sniffer

**🚀 CodeAlpha Internship · Task 1**

A simple Python program that captures network packets and displays useful information such as source/destination IPs, protocols, ports and payloads. 🌐

## ✨ Features

- 📡 Captures live network traffic using `scapy`
- 🖥️ Shows source and destination IP addresses
- 🔍 Identifies the protocol (TCP, UDP, ICMP)
- 🔌 Shows source and destination ports for TCP/UDP
- 📦 Displays the first 50 bytes of the payload

## 🛠️ Requirements

- 🐍 Python 3.8+
- 📚 scapy
- 🪟 Windows only: [Npcap](https://npcap.com/)

## 📥 Installation

```bash
pip install scapy
```

## ▶️ Usage

🐧 Linux / 🍎 macOS:

```bash
sudo python3 sniffer.py
```

🪟 Windows: open the terminal as **Administrator**, then run:

```bash
python sniffer.py
```

By default it captures 20 packets and stops. Change the `count` value in `sniffer.py` to capture more. Use `Ctrl+C` to stop early. 🛑

## 📋 Sample Output

```
Sniffing started... Press Ctrl+C to stop.
--------------------------------------------------
Source IP      : 192.168.1.5
Destination IP : 142.250.183.14
Protocol       : TCP
Ports          : 52344 -> 443
Payload        : b'\x17\x03\x03\x00...'
```

## ⚙️ How It Works

1. 👂 `sniff()` listens on the network interface and captures packets.
2. 🔄 Each packet is passed to `process_packet()`.
3. 🏷️ The function reads the IP layer for source, destination and protocol number.
4. 🔌 It checks for TCP/UDP layers to get ports.
5. 📦 It checks for the `Raw` layer to get the payload data.

## 🎓 Concepts Learned

- 🌍 How data flows through a network as packets
- 🧱 Structure of a packet: Ethernet, IP, TCP/UDP, payload
- 📶 Basics of protocols (TCP, UDP, ICMP)
- 🧰 Packet capturing with `scapy`

## ⚠️ Disclaimer

For educational purposes only. Capture traffic only on networks you own or have permission to monitor. 🔒
