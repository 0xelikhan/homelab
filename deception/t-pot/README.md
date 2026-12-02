# T-Pot

Multi-honeypot Docker stack from Deutsche Telekom. Runs 20+ honeypots in parallel (Cowrie, Dionaea, Conpot, Glutton, Heralding, etc.) alongside Suricata, an ELK stack for log aggregation, and a Kibana dashboard. Broader coverage than OpenCanary alone.

| Item | Value |
|---|---|
| Planned VM | Dedicated LXC or VM, isolated VLAN, no route to lab internals |
| RAM | 8 GB minimum recommended |
| Disk | 128 GB minimum |
| Source | https://github.com/telekom-security/tpotce |
| Ports | 64295 (SSH admin), 64297 (Kibana/NGINX), 64294 (ELK API) |

## Network placement

T-Pot needs its own VLAN with no route to the lab's SOC or malware VLANs. Inbound traffic from the internet (or the homelab's exposed range) hits T-Pot; it never routes back out except for log shipping.

```
Planned: VLAN 25 (deception), 10.x.x.x/24
No gateway to VLAN 10 (SOC) or VLAN 20 (malware)
```

## Install

```bash
# on a fresh Ubuntu/Debian VM
git clone https://github.com/telekom-security/tpotce
cd tpotce
sudo ./install.sh   # choose Standard install
# reboots into T-Pot after install
```

## Coexistence with OpenCanary

T-Pot and OpenCanary cover different things:

| | OpenCanary (VM 118) | T-Pot (planned) |
|---|---|---|
| Honeypots | SSH (Cowrie), FTP, Telnet, HTTP, MySQL, RDP, VNC, Redis | 20+ including ICS (Conpot), SMB, SIP, Kubernetes |
| NSM | No | Suricata with ET Open rules |
| Dashboard | Wazuh | Built-in ELK + Kibana |
| Resource cost | Low (1 core, 1 GB) | High (4+ cores, 8 GB) |

## Log forwarding to Wazuh

T-Pot's ELK stack stores logs locally. To also ship to the lab's Wazuh:

```bash
# install Wazuh agent inside T-Pot's host OS
# configure to forward /data/elk/logstash/... or use Filebeat → Wazuh
```
