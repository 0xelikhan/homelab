# Sysmon for Linux

Microsoft Sysmon port for Linux. Logs process creation (EID 1), network connections (EID 3), and file creates (EID 11) via eBPF. Install on VM 128 for deeper visibility into malware behavior during analysis.

| Item | Value |
|---|---|
| Host | VM 128 (Whonix), user namespace |
| Source | https://github.com/Sysinternals/SysmonForLinux |
| Log destination | `/var/log/syslog`, or forward to Wazuh agent if installed |

## Install

```bash
# Debian/Ubuntu
wget -q https://packages.microsoft.com/config/ubuntu/$(lsb_release -rs)/packages-microsoft-prod.deb
dpkg -i packages-microsoft-prod.deb
apt-get update && apt-get install -y sysinternalsuite
```

## Config

Minimal config for malware analysis — log everything during a sample run:

```xml
<Sysmon schemaversion="4.82">
  <EventFiltering>
    <ProcessCreate onmatch="exclude"/>
    <NetworkConnect onmatch="exclude"/>
    <FileCreate onmatch="exclude"/>
  </EventFiltering>
</Sysmon>
```

```bash
sudo sysmon -accepteula -i sysmon-config.xml
sudo sysmon -c sysmon-config.xml   # reload config
sudo systemctl enable --now sysmon
```

## Use during sample analysis

```bash
# start logging, run the sample, then dump events
sudo journalctl -u sysmon -f &
# ... run sample ...
sudo journalctl -u sysmon --since "5 minutes ago" -o json | jq .
```

Sysmon events land in `/var/log/syslog` tagged `sysmon`. Filter with:

```bash
grep sysmon /var/log/syslog | jq -r 'select(.EventID==1) | [.UtcTime, .Image, .CommandLine] | @tsv'
```
