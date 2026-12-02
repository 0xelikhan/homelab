# Trivy

Container and filesystem vulnerability scanner from Aqua Security. Scan LXC images for known CVEs before deploying to Proxmox. No daemon, single binary.

| Item | Value |
|---|---|
| Install | `apt install trivy` or download binary from GitHub releases |
| Source | https://github.com/aquasecurity/trivy |
| License | Apache 2.0 |

## Use

```bash
# scan a container image
trivy image ubuntu:22.04

# scan the local filesystem
trivy filesystem /

# scan for critical and high only
trivy image --severity CRITICAL,HIGH ubuntu:22.04

# output JSON for parsing
trivy image --format json --output /tmp/trivy-report.json ubuntu:22.04

# scan a Proxmox LXC rootfs (run on the Proxmox host)
trivy filesystem /var/lib/lxc/<vmid>/rootfs
```

## Cadence

Run against LXC base images before provisioning a new container, and against running containers after major updates.

| Container | Last scanned | Notes |
|---|---|---|
| CT 120 Hermes | — | add after first scan |
| CT 130 Robin | — | add after first scan |
| `cape` base | — | add after first scan |
