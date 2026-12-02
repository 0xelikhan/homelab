# gixy

Nginx configuration static analyzer from Yandex. Catches misconfigurations before deploy — SSRF via proxy_pass, path traversal, insecure headers, add_header inheritance issues.

| Item | Value |
|---|---|
| Install | `pip install --break-system-packages gixy` |
| Installed on | PVE host (v0.1.21) |
| Source | https://github.com/yandex/gixy |
| Run against | Any nginx reverse proxy in the lab |

## Use

```bash
# audit a config file
gixy /etc/nginx/nginx.conf

# audit a directory (includes all .conf files)
gixy /etc/nginx/conf.d/

# machine-readable output
gixy --format json /etc/nginx/nginx.conf
```

## Lab nginx instances

| Host | Serves | Config location |
|---|---|---|
| OpenCTI | OpenCTI web UI | check `opencti` VM |
| TheHive | TheHive + Cortex | check `thehive` VM |
| DFIR-IRIS | DFIR-IRIS | check `dfir-iris` VM |
| `web-01` | Wazuh proxies, misc | check `web-01` |

Run gixy before any nginx config change is applied.

## Gotchas

| Issue | Fix |
|---|---|
| `NameError: SRE_FLAG_TEMPLATE` on Python 3.12+ | Comment out the `"t": SRE_FLAG_TEMPLATE` line in `/usr/local/lib/pythonX.Y/dist-packages/gixy/core/sre_parse/sre_parse.py` — already patched on PVE host |
