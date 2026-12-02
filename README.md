# Network Threat Mapper

A Python tool that analyses packet captures (`.pcap` / `.pcapng`) for signs of malicious network activity. It groups packets into connections, runs blue team detections, maps each alert to MITRE ATT&CK, scores the overall risk and presents the findings in a command line report, JSON and text exports, a network graph and a web dashboard.

Part of my cyber security portfolio, alongside [ThreatHunter SIEM](https://github.com/Maliyka-L/ThreatHunter_SIEM).

## Features

- **Traffic analysis:** protocol statistics, internal vs external hosts, top talkers and top ports
- **Threat detection:** port scans, brute force attempts, beaconing, suspicious DNS, cleartext protocols and suspicious ports
- **MITRE ATT&CK mapping:** every alert is tagged with its technique ID
- **Risk scoring:** a 0–100 score with an overall LOW / MEDIUM / HIGH rating
- **Reporting:** JSON findings, a text executive summary and network graph data and image
- **Dashboard:** a Flask web page with summary cards, an alert table and a protocol chart
- **SIEM integration:** alerts are exported in [ThreatHunter SIEM](https://github.com/Maliyka-L/ThreatHunter_SIEM)'s alert format, so they appear alongside its other modules with threat intelligence and case management
- **Privacy:** exported alerts are always anonymised, and `--anonymise` hides real IP addresses in the console output too

## Detections

| Detection | Logic | Severity | MITRE ATT&CK |
|---|---|---|---|
| Port Scan | One source sends connection attempts (TCP SYN) to 10 or more ports on the same host | HIGH | [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) |
| Brute Force | 10 or more separate connection attempts to FTP, SSH or RDP | HIGH | [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) |
| Cleartext Protocol | A host uses FTP, Telnet or HTTP (one alert per host and protocol) | MEDIUM | [T1040 Network Sniffing](https://attack.mitre.org/techniques/T1040/) |
| Beaconing | 5 or more connections to the same host and port at a steady interval (10 seconds or more apart, under 20% variation) | MEDIUM | [T1071 Application Layer Protocol](https://attack.mitre.org/techniques/T1071/) |
| Suspicious DNS | DNS lookups with very long or random-looking subdomains, or 30 or more different subdomains of one domain from the same host (signs of DNS tunnelling or generated domains) | MEDIUM | [T1071.004 Application Layer Protocol: DNS](https://attack.mitre.org/techniques/T1071/004/) |
| Unusual Port | Traffic to ports commonly used by malware and reverse shells (1337, 4444, 5555, 31337) | LOW | [T1571 Non-Standard Port](https://attack.mitre.org/techniques/T1571/) |

Only TCP SYN packets without ACK count as connection attempts, so normal replies from DNS servers and websites to random ephemeral ports are not mistaken for scans.

## Architecture

```mermaid
flowchart LR
    A[PCAP file] --> B[pcap_loader]
    B --> C[connection_extractor]
    C --> D[Traffic analysis<br>statistics, hosts,<br>top talkers, ports]
    C --> E[Detections<br>port scan, brute force,<br>beaconing, cleartext,<br>unusual ports]
    B --> K[dns_extractor] --> L[Suspicious DNS<br>detection]
    L --> F
    E --> F[MITRE mapping]
    F --> G[Risk score]
    G --> H[Reports<br>JSON, text summary]
    C --> I[Network graph<br>JSON, PNG]
    H --> J[Flask dashboard]
    G --> S[SIEM export] --> T[ThreatHunter SIEM]
    U[Anonymiser] -.-> H
    U -.-> I
```

```
Network-Threat-Mapper/
├── main.py              Entry point and command line output
├── config.py            Suspicious port list
├── parser/              Loading the capture and traffic analysis
├── detections/          Detection rules, MITRE mapping and risk scoring
├── reports/             JSON, text and anonymised exports
├── network/             Network graph building, export and image
├── dashboard/           Flask app and HTML template
├── utils/               IP address anonymiser
└── tests/               pytest unit tests
```

## Installation

Requires Python 3.10 or later.

```bash
git clone https://github.com/Maliyka-L/Network-Threat-Mapper.git
cd Network-Threat-Mapper
python -m venv venv
```

Activate the virtual environment:

```bash
# Windows
venv\Scripts\activate

# macOS / Linux
source venv/bin/activate
```

Install the dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Capture some traffic with [Wireshark](https://www.wireshark.org/) and save it as a `.pcapng` file, then run:

```bash
python main.py path/to/capture.pcapng --anonymise
```

| Option | Description |
|---|---|
| `--anonymise` | Replace real IP addresses with labels such as `HOST-1` and `EXT-1` |
| `--top N` | Number of connections to show in the table (default 10) |

Output files are saved to the `reports/` folder:

- `findings.json`: alerts, summary and risk score (anonymised)
- `siem_alerts.json`: alerts in ThreatHunter SIEM's format (real addresses, for threat intelligence)
- `executive_summary.txt`: text summary
- `network_graph.json` and `network_graph.png`: network graph

To view the dashboard, run the analysis first, then:

```bash
python dashboard/app.py
```

Then open http://127.0.0.1:5002 in your browser.

Run the tests with:

```bash
pytest
```

## ThreatHunter SIEM Integration

Each run also saves `reports/siem_alerts.json`, with every alert converted to the SIEM's standard format:

| Field | Value |
|---|---|
| `source` | `network_threat_mapper` |
| `time` | Start of the capture |
| `ip` | The address to investigate: the destination for beaconing and unusual ports, otherwise the source |
| `type` | The detection, such as `port_scan` or `beaconing` |
| `severity` | `low`, `medium` or `high` |
| `reason` | What was detected |
| `mitre` | MITRE ATT&CK technique ID |

To show the alerts in ThreatHunter SIEM, point it at this file before starting it:

```bash
$env:SIEM_NETWORK_ALERTS="C:\path\to\Network-Threat-Mapper\reports\siem_alerts.json"   # Windows PowerShell
python app.py
```

The SIEM then enriches the IP addresses with threat intelligence and can open cases in Investigation Manager for high severity alerts. This file keeps real IP addresses so threat intelligence lookups work, so it is excluded from the repository by `.gitignore`.

## Screenshots

**Dashboard**

![Dashboard](screenshots/commit-31-dashboard-live-data.png)

**Dashboard protocol chart**

![Protocol chart](screenshots/commit-32-dashboard-chart.png)

**Threat alerts and risk score on a normal home network**

![Detection results](screenshots/commit-30-detection-tuning.png)

**Connection table (anonymised)**

![Connection table](screenshots/commit-03-connections.png)

**Traffic summary and top talkers**

![Top talkers](screenshots/commit-06-top-talkers.png)

**Network graph**

![Network graph](screenshots/commit-21-network-visualisation.png)

## Project Walkthrough

I built the project in small commits, with a screenshot of the output at each stage in the [screenshots](screenshots/) folder.

1. **Parsing (commits 1–7):** set up the project structure, loaded captures with Scapy, grouped packets into connections and added protocol statistics, host classification, top talkers and port analysis.
2. **Detections (commits 8–13):** added unusual port detection, a risk score engine, port scan detection, cleartext protocol detection and brute force detection.
3. **Enrichment and reporting (commits 14–18):** added an alert summary, MITRE ATT&CK mapping, JSON export, an executive summary and a text report.
4. **Network graph (commits 19–21):** built graph data from the connections, exported it as JSON and drew it as an image with NetworkX and Matplotlib.
5. **Dashboard (commits 22–28):** built a Flask dashboard with summary cards, an alert table, live data from the findings file and a protocol chart with Chart.js.
6. **Privacy (commit 29):** anonymised the exported findings so real IP addresses from my home network are never shared.
7. **Detection tuning:** I tested the tool on a capture of my own home network and found it flagged 8.8.8.8 and 1.1.1.1 as port scanners. The cause was DNS and web replies going to random ephemeral ports. I changed the detections to count only TCP SYN connection attempts, which removed the false positives and brought the risk score from 80 (HIGH) down to 0 (LOW), and added unit tests for each detection.

| Before | After |
|---|---|
| ![Before](screenshots/commit-15-mitre-mapping.png) | ![After](screenshots/commit-30-detection-tuning.png) |

## Privacy

Packet captures can contain sensitive information about a network. Capture files and generated reports are excluded from the repository by `.gitignore`, and only captures of my own network were used for testing.

## Roadmap

- [x] Beaconing detection (regular connections to the same host, a sign of command and control)
- [x] Suspicious DNS detection (long or random-looking domains, possible DNS tunnelling)
- [x] Send alerts to [ThreatHunter SIEM](https://github.com/Maliyka-L/ThreatHunter_SIEM)
- [ ] UDP scan detection

## Licence

MIT Licence. See [LICENSE](LICENSE).
