# Simple Firewall — Linux Kernel Module Project

A Linux kernel module that implements a basic, user-controllable firewall using the **Netfilter** framework — the same underlying mechanism used by real tools like `iptables` and `ufw`.

## What This Project Does

This kernel module intercepts every incoming network packet on the machine **before** it reaches the rest of the system, and decides whether to **ACCEPT** or **DROP** it based on rules supplied by the user — all without rebooting or recompiling.

In short: we built a tiny, working model of a real firewall, operating directly inside the Linux kernel.

## Why This Matters (Real-World Relevance)

Every firewall you've ever used — home routers, `ufw`, `iptables`, enterprise network security appliances — is built on this exact concept: intercepting packets at the OS/kernel level and applying accept/deny rules. This project demonstrates:

- **Intrusion prevention**: blocking traffic from malicious or unwanted IP addresses
- **Access control enforcement**: the basis for network security policies
- **Kernel/userspace communication**: how privileged kernel code can be safely controlled from normal user commands
- **The foundation of network security infrastructure** that protects servers and networks worldwide

## How It Works

1. **Netfilter Hook** — The module registers a hook at `NF_INET_PRE_ROUTING`, meaning our function runs on every packet arriving at the machine, before routing decisions are made.
2. **Rule Storage** — Blocked IP addresses are kept in a kernel-side linked list.
3. **Decision Logic** — For each incoming packet, the module checks the source IP against the rule list:
   - If blocked → `NF_DROP` (packet silently discarded)
   - Otherwise → `NF_ACCEPT` (packet proceeds normally)
4. **Userspace Control via `/proc`** — A virtual file at `/proc/myfirewall` lets the user add/remove rules live:
   ```bash
   echo "BLOCK 192.168.0.40" | sudo tee /proc/myfirewall   # block an IP
   echo "ALLOW 192.168.0.40" | sudo tee /proc/myfirewall   # unblock it
   cat /proc/myfirewall                                     # view current rules
   ```
5. **Logging** — Every accept/drop decision is logged to the kernel log (`dmesg`), giving real-time visibility into the firewall's behavior.

## Project Structure

```
firewall_project/
├── firewall.c     # Kernel module source (Netfilter hook + /proc interface)
└── Makefile       # Build instructions
```

## How to Build & Run

```bash
# Install build dependencies (if not already present)
sudo apt install build-essential linux-headers-$(uname -r)

# Build the module
make

# Load it into the kernel
sudo insmod firewall.ko

# Watch live logs
sudo dmesg -w
```

## Demo Steps (For Presentation)

1. Find the test machine's local IP: `ip a` (Linux) or `ifconfig`/Wi-Fi settings (Mac/phone)
2. From another device on the same network, ping the machine:
   ```bash
   ping <target_IP>
   ```
   → replies work normally
3. Block that device's IP on the firewall machine:
   ```bash
   echo "BLOCK <other_device_IP>" | sudo tee /proc/myfirewall
   ```
4. Ping again → replies stop (timeouts)
5. Show `dmesg -w` logging live `ACCEPT`/`DROP` decisions per packet
6. Unblock to restore connectivity:
   ```bash
   echo "ALLOW <other_device_IP>" | sudo tee /proc/myfirewall
   ```
7. Unload the module when done:
   ```bash
   sudo rmmod firewall
   ```

## Key Concepts to Highlight in the Presentation

- **Netfilter** — the kernel framework that powers Linux firewalls
- **Kernel module** — code that runs with full privilege inside the OS kernel, loaded/unloaded dynamically
- **`/proc` filesystem** — a standard way for the kernel to expose control interfaces to userspace
- **Packet filtering** — the fundamental mechanism behind network security and intrusion prevention

## Notes

- Tested on a **dedicated test laptop**, not a critical machine — kernel modules can cause instability if buggy, so isolated test hardware (or a VM) is recommended.
- All demo IPs used (`192.168.x.x`) are private, local-network addresses — safe to display publicly, as they are not reachable from the internet and reveal no personal information.