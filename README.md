# SSH honeypot and threat intelligence dashboard

**Advanced SSH Honeypot for Cyber Threat Intelligence and Attacker Behaviour Analysis**  
B.Tech cybersecurity project at Glocal University · Bilal Azeem

I built a dashboard to investigate SSH activity in a controlled Cowrie lab. It groups events by source, explains the score for each profile and lets a reviewer trace a technique match back to a command.

**Public edition** · This repository includes the lab findings, dashboard screenshots and a standalone scoring example. The full Streamlit application, private database and raw session logs are outside this release.

![Streamlit dashboard showing 93 stored events, three sources and three failed logins](docs/dashboard.webp)

## Why five records outranked 83

My local test machine produced most of the records. A smaller sample ranked higher because the model caps login points and counts several different signals.

| Source | Stored rows | Login points | Download event points | Behaviour points | Score |
|---|---:|---:|---:|---:|---:|
| 198.51.100.23 | 5 | 10 | 12 | 12 | **34** |
| 127.0.0.1 | 83 | 16 | 0 | 16 | **32** |
| 192.0.2.10 | 5 | 4 | 0 | 16 | **20** |

Five local login successes reached the 16-point cap. The local commands also triggered download activity (12) and reconnaissance (4). The first sample earned points for both a download-related event and a download command. Those signals can overlap, so the score is a review priority, not a probability.

### Reproduce the scores

Download [score_demo.py](score_demo.py) and run it with Python 3.9 or later. It uses only aggregate test data and requires no packages or network connection.

```bash
python score_demo.py
```

The script checks each result against the dashboard and stops if a score differs. It implements the two behaviour categories present in this snapshot.

## How the lab works

1. **Capture.** Cowrie records SSH sessions inside a Kali Linux virtual machine.
2. **Import.** Python reads JSON Lines and skips previously stored raw events before inserting new rows into SQLite.
3. **Analyse.** Separate modules score source profiles, extract indicators and map command patterns to MITRE ATT&CK.
4. **Review.** Streamlit and Plotly display timelines, source rankings, indicators and technique frequencies.

## What I tested

During an earlier import test, replaying the same log added **zero rows**. A fresh SSH session added **14**, increasing the stored count from 55 to 69 and distinct raw records from 40 to 54. The importer preserved 15 historical repeats. These can inflate frequencies in the later 93-row snapshot.

The indicator view showed nine informational records. Each source had a URL under the same reserved domain, `example.invalid`. All addresses represent loopback or documentation examples.

## MITRE ATT&CK mapping

![Source-level technique mapping and charts showing 12 Discovery and four Command and Control matches](docs/attack.webp)

| Potential technique | Matches | Evidence |
|---|---:|---|
| [T1033 · System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/) | 6 | User identity commands |
| [T1082 · System Information Discovery](https://attack.mitre.org/techniques/T1082/) | 6 | System information queries |
| [T1105 · Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) | 4 | Transfer-related command patterns |

**One limitation I found:** the transfer rule can match a bare `wget` command. That tells me what someone typed, but it cannot show whether a file arrived. My next test would compare command inputs with transfer outcomes in the same session.
