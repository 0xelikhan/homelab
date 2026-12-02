# gixy

Nginx configuration static analyzer from Yandex. Catches misconfigurations before deploy — SSRF via proxy_pass, path traversal, insecure headers, add_header inheritance issues.

| Item | Value |
|---|---|
| Install | `pip install gixy` |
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
