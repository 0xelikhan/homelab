# Falco

CNCF runtime threat detection for containers and Linux hosts. eBPF-based, watches syscalls and generates alerts when behavior matches a rule. Covers what Wazuh's FIM and log analysis misses — runtime syscall-level visibility inside LXC containers.

| Item | Value |
|---|---|
| Install on | Proxmox host (covers all LXCs) or inside individual containers |
| Source | https://falco.org / https://github.com/falcosecurity/falco |
| License | Apache 2.0 |
| Wazuh integration | Falco alert rules already exist in `siem/wazuh/` (rules 100380–100383) |

## Install

```bash
# on Proxmox host or Ubuntu VM
curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | sudo gpg --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main" | sudo tee /etc/apt/sources.list.d/falcosecurity.list
sudo apt update && sudo apt install -y falco
```

During install, choose the eBPF driver (not the kernel module) for better compatibility with Proxmox kernels.

## Config

Default rules cover the most common cases. Custom rules go in `/etc/falco/rules.d/`.

```bash
sudo systemctl enable --now falco
sudo journalctl -u falco -f   # watch alerts
```

## Wazuh integration

Falco already has Wazuh rules (100380–100383, severity-mapped). To wire them up:

```bash
# on the Falco host, configure output to syslog
# /etc/falco/falco.yaml
syslog_output:
  enabled: true
# Wazuh agent picks up /var/log/syslog and applies the existing local rules
```

## Key commands

```bash
# test with a known-bad command
cat /etc/shadow   # should trigger a rule

# list active rules
falco --list

# validate a custom rule file
falco --validate /etc/falco/rules.d/custom.yaml
```

## Gotchas

| Issue | Fix |
|---|---|
| Proxmox kernel may not have eBPF BTF | Use `falco-driver-loader bpf` and check `/boot/vmlinuz` for BTF support |
| Falco on the host sees all LXC syscalls under the host's PID namespace | Use `container.id` in rules to scope to specific containers |
