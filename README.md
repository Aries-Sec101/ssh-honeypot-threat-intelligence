# SSH honeypot and threat intelligence dashboard

**Advanced SSH Honeypot for Cyber Threat Intelligence and Attacker Behaviour Analysis**  
B.Tech cybersecurity project at Glocal University · Bilal Azeem

I built a dashboard to investigate SSH activity in a controlled Cowrie lab. It groups events by source, explains the score for each profile and lets a reviewer trace a technique match back to a command.

**[Open the interactive SSH dashboard ↗](https://aries-ssh-lab.mossyitem17.chatgpt.site)** · 19 synthetic events · No installation required

**Run the demo on Windows, Linux or macOS** with Python 3.12. The included synthetic events let you explore the dashboard without installing Kali, VMware or Cowrie.

![Streamlit dashboard showing 93 stored events, three sources and three failed logins](docs/dashboard.webp)

## Quick start

Download the [source ZIP](https://github.com/Aries-Sec101/ssh-honeypot-threat-intelligence/archive/refs/heads/main.zip), extract it and open a terminal in the folder containing `dashboard.py`. The first installation needs internet access.

**Windows (PowerShell or Command Prompt)**

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe main.py demo
.venv\Scripts\python.exe -m streamlit run dashboard.py --server.address 127.0.0.1
```

**Linux or macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python main.py demo
python -m streamlit run dashboard.py --server.address 127.0.0.1
```

Open the Local URL printed in the terminal. Stop the dashboard with Ctrl+C.

The [demo fixture](examples/demo.jsonl) contains **19 synthetic events, 3 sources, 9 indicator rows and 6 ATT&CK matches**. It reproduces the three scores below with fewer events. The screenshots show the original 93-row laboratory snapshot. The demo leaves a populated database unchanged.

## Using your own Cowrie lab

Use a separate clean copy for authorised lab data so the synthetic rows stay separate. After installing the dependencies, run these commands with the virtual environment active from the project root.

```bash
python main.py ingest ~/cowrie-lab/var/log/cowrie/cowrie.json
python main.py report
python -m streamlit run dashboard.py --server.address 127.0.0.1
```

Adjust the input path for your installation. To update the dashboard, run ingestion again in a second terminal and refresh the browser. Cowrie runs separately. The app reads command text without executing it.

**Privacy:** SQLite retains original events including any submitted credentials. Event exports omit the password and raw JSON columns. Command text, usernames and URLs may still contain secrets. Keep your database, exports and raw logs private. Only the synthetic fixture is included here.

## Tests

With the virtual environment active, run `python -m pip install pytest` followed by `python -m pytest -q`. Tests cover scoring, replay, indicators, ATT&CK, PDF generation and event exports.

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
