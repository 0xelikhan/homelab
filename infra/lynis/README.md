# Lynis

Linux/Unix security auditing tool. Run against each LXC container and VM to surface misconfigurations. No agent, no daemon — one scan per host, produces a hardening checklist.

| Item | Value |
|---|---|
| Install | `apt install lynis` or download from cisofy.com |
| Source | https://cisofy.com/lynis/ |
| Cadence | On demand, or after major config changes |

## Use

```bash
# full system audit
sudo lynis audit system

# audit with a report file
sudo lynis audit system --report-file /tmp/lynis-report.dat

# check the hardening index (0–100)
grep hardening_index /tmp/lynis-report.dat
```

Lynis writes results to `/var/log/lynis-report.dat` and prints a summary at the end. Warnings and suggestions are the actionable output.

## Priority hosts

| Host | Priority | Notes |
|---|---|---|
| VM 128 (Whonix) | High | Runs live malware samples |
| CT 120 (Hermes) | Medium | External network exposure |
| `wazuh` | Medium | Processes all agent logs |
| `cape` | Medium | Nested KVM, runs analysis guests |
| `proxmox` host | High | Hypervisor |
