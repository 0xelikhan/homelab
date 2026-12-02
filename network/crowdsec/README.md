# CrowdSec

Behavior-based detection engine with a community IP reputation feed. Install the agent on each host, attach bouncers to block at the firewall or nginx. Free, crowdsourced blocklists updated continuously.

| Item | Value |
|---|---|
| Install on | Every LXC container and VM in the lab |
| Source | https://github.com/crowdsecurity/crowdsec |
| License | MIT |
| Feed | Community blocklist (free, no account required for basic use) |

## Install

```bash
curl -s https://install.crowdsec.net | sudo sh
sudo apt-get install -y crowdsec
```

## Bouncers

| Bouncer | Use case | Install |
|---|---|---|
| `cs-firewall-bouncer` | iptables/nftables block | `apt install crowdsec-firewall-bouncer-nftables` |
| `cs-nginx-bouncer` | Nginx 403 on bad IPs | `apt install crowdsec-nginx-bouncer` |

```bash
# install the firewall bouncer on a host
sudo apt install crowdsec-firewall-bouncer-nftables
sudo systemctl enable --now crowdsec-firewall-bouncer
```

## Key commands

```bash
# check what CrowdSec has banned
sudo cscli decisions list

# check running scenarios (what it detects)
sudo cscli scenarios list

# check agent status
sudo cscli metrics

# add a collection (e.g. SSH brute force)
sudo cscli collections install crowdsecurity/sshd

# pull latest community blocklist
sudo cscli hub update
```

## Gotchas

| Issue | Fix |
|---|---|
| Hermes Telegram API calls may trigger rate-limit scenarios | Add an exemption or whitelist Telegram IP ranges |
| pfSense doesn't have a CrowdSec package yet | Use the firewall bouncer on the host behind pfSense instead |
