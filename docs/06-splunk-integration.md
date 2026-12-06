# Splunk Integration: Shipping OT Detections into a Real SIEM

After I had Suricata catching unauthorized Modbus writes and Wazuh running the SOAR response, I wanted to get the same detections into Splunk. Wazuh is great and it is what I built the lab on, but Splunk is what I keep seeing in the job descriptions I actually want, so I needed hands on it. This doc covers standing up a Splunk indexer, forwarding my Suricata logs into it, and rebuilding the Modbus-write detection as a Splunk search and alert.

The whole thing runs on the same lab. I built it remotely over Tailscale while I was away from the physical gear, which was a good test on its own.

## The pipeline

```
Suricata (eve.json on otlab)
      |
      v
Universal Forwarder (otlab)  --->  Splunk indexer (:9997)  --->  SPL search + scheduled alert
```

Four moving parts: Suricata writes alerts to `eve.json`, a Universal Forwarder on the same host tails that file and ships it, a dedicated Splunk VM receives and indexes it, and then I search and alert on it.

![Receiving port 9997 enabled on the indexer](images/splunk_receiving.jpg)

## 1. Splunk Enterprise VM

I had room for one more VM on my ESXi host, so I built a dedicated Ubuntu Server box for Splunk instead of co-locating it with anything else.

- Ubuntu Server, 4 vCPU, 8 GB RAM, 100 GB thin disk
- Splunk Enterprise 10.6.2.5 (free trial license, 500 MB/day)
- Running as a dedicated `splunk` service account, not root

One thing I ran into: newer Splunk refuses to start as root, which is actually the correct behavior. So I created a `splunk` user, handed it ownership of `/opt/splunk`, and started it as that user. I also seeded the admin password through `user-seed.conf` because my first login attempt failed and I wanted a clean reset rather than guessing.

I put Tailscale on the VM so I can reach both the web UI and SSH directly over the tailnet, no port forwarding or jump hosts.

## 2. Universal Forwarder on otlab

Suricata runs on otlab and writes to `/var/log/suricata/eve.json`. I installed the Splunk Universal Forwarder on that same host to tail the file and forward it.

```bash
# dedicated service account
sudo groupadd splunkfwd
sudo useradd -r -g splunkfwd -d /opt/splunkforwarder -s /bin/bash splunkfwd
sudo chown -R splunkfwd:splunkfwd /opt/splunkforwarder

# let the forwarder read Suricata's logs without running as root
sudo setfacl -R -m u:splunkfwd:rX /var/log/suricata
sudo setfacl -d -m u:splunkfwd:rX /var/log/suricata

# point it at the indexer and monitor the file
sudo -u splunkfwd /opt/splunkforwarder/bin/splunk add forward-server <indexer-ip>:9997
sudo -u splunkfwd /opt/splunkforwarder/bin/splunk add monitor /var/log/suricata/eve.json \
    -index ot -sourcetype suricata:json
```

I used a `splunkfwd` service account here too. The catch is that `eve.json` is owned by root, so a non-root forwarder cannot read it by default. Instead of loosening file permissions or running as root, I used a filesystem ACL to grant just the forwarder read access, including a default ACL so new rotated logs stay readable.

![Forwarder config: active forward-server and monitored file](images/active_forwards.jpg)

## 3. Index and JSON parsing

On the indexer I created a dedicated `ot` index so the OT data stays separate from anything else, and I told Splunk how to parse Suricata's JSON.

```ini
# /opt/splunk/etc/system/local/props.conf
[suricata:json]
KV_MODE = json
```

![The ot index](images/ot_indexes.jpg)

## 4. Confirming ingestion

Once the forwarder was running, events started landing almost immediately. Suricata emits flow and stats records constantly, so even with no attack running there was plenty of traffic to prove the pipeline end to end.

```
index=ot sourcetype=suricata:json
```

![Suricata events flowing into Splunk](images/search_reporting.jpg)

## 5. The Modbus-write detection

This is the part I actually cared about. My Suricata behavioral rules fire when a host that is not the HMI or the engineering workstation writes Modbus to the PLC. I rebuilt that detection in SPL.

My first attempt filtered on two signature IDs and the fields came back blank. The reason is that Suricata nests the signature details inside an `alert` object, and Splunk's automatic JSON extraction only flattened the top-level fields. `src_ip` and `dest_ip` populated fine but `alert.signature` did not. The fix was to pull the nested fields out explicitly with `spath`.

```
index=ot sourcetype=suricata:json event_type=alert dest_port=502
| spath path=alert.signature output=signature
| spath path=alert.signature_id output=signature_id
| table _time src_ip dest_ip dest_port signature signature_id proto
| sort -_time
```

I also learned to filter on `event_type=alert dest_port=502` rather than on specific signature IDs. When I fired the attack, it lit up four separate rules at once:

- 1000001: Unauthorized Modbus write single register to PLC
- 1000003: Critical Modbus write from DMZ to PLC, possible attack
- 1000010: Modbus to PLC from unrecognized host
- 1000011: Modbus write to PLC from non-engineering host

If I had filtered on only two signature IDs I would have missed half of them. The broader filter catches the whole behavior.

To generate the detection, I fired a Modbus write from the Kali container (192.168.90.6) at the OpenPLC (192.168.95.2:502), which is the same unauthorized-source scenario my Wazuh rule 100200 catches.

![The detection catching a live attack](images/alert_unsaved.jpg)

## 6. Scheduled alert

Last step was turning the search into a scheduled alert so I am not manually running it. It runs every 5 minutes over the last 5 minutes, triggers when there is at least one result, and adds to Triggered Alerts at High severity.

![Save As Alert configuration](images/alert_context.jpg)

![The saved and enabled alert](images/triggered_alerts.jpg)

## What this demonstrates

- Standing up a Splunk indexer and forwarder from scratch, the way it actually gets deployed
- Running Splunk services under dedicated non-root accounts and solving the log-read problem with ACLs instead of shortcuts
- Getting nested JSON parsed correctly and knowing when to reach for `spath`
- Writing detection logic in SPL that keys on behavior rather than brittle signature IDs
- The same OT detection now lives in two SIEMs, Wazuh and Splunk, from one Suricata sensor

The point was not to replace Wazuh. It was to prove I can take a detection I understand and implement it in whatever platform the job runs on.
