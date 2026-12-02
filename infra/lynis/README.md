# Lynis

Linux/Unix security auditing tool. Run against each LXC container and VM to surface misconfigurations. No agent, no daemon — one scan per host, produces a hardening checklist.

| Item | Value |
|---|---|
| Install | `apt install lynis` or download from cisofy.com |
| Source | https://cisofy.com/lynis/ |
| Cadence | On demand, or after major config changes |
| Installed | PVE host (3.1.4), CT 120 Hermes (3.0.9), VM 128 (3.1.4 at `~/tools/lynis/lynis/`) |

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

| Host | Priority | Status |
|---|---|---|
| VM 128 (Whonix) | High | Installed — `lynis` wrapper in `~/.local/bin/` |
| CT 120 (Hermes) | Medium | Installed via apt |
| `wazuh` (VM 101) | Medium | Pending — `apt install lynis` when booted |
| `cape` (VM 117) | Medium | Pending — `apt install lynis` when booted |
| Proxmox host | High | Installed via apt |
