# ReconX — Automated Reconnaissance Framework

ReconX is a desktop-based reconnaissance framework designed to support security assessments, bug bounty workflows, and attack surface analysis.
It consolidates multiple discovery techniques into a single interface, enabling efficient and structured data collection.

---

<img width="1909" height="947" alt="image" src="https://github.com/user-attachments/assets/37571c2e-93c6-4dd4-b744-48c164cef1d1" />


## Overview

ReconX streamlines the reconnaissance phase by integrating commonly used tools and presenting results in a unified format.
It is built to improve visibility, reduce manual effort, and provide actionable insights during security testing.

---

## Key Capabilities

### Network & Service Discovery

* Port scanning and service identification
* OS fingerprinting (where available)

### Asset Discovery

* Subdomain enumeration
* Identification of live hosts

### Content Discovery

* Directory and endpoint enumeration

### Web Analysis

* HTTP probing (status, titles)
* Security header analysis
* JavaScript file extraction

### Optional Enhancements

* Visual capture of web assets (screenshots)

---

## Interface

* Centralized dashboard for all scan results
* Real-time execution logs
* Structured output across multiple tabs
* Progress tracking per module

---

## Installation

### Recommended Environment

* Python 3.11

### Setup

```bash
# Install system dependencies
sudo apt update
sudo apt install python3.11 python3.11-venv python3.11-dev -y

# Clone repository
git clone https://github.com/yourusername/reconx.git
cd reconx

# Create virtual environment
python3.11 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

---

## Usage

```bash
python main.py
```

1. Enter target (domain or IP address)
2. Select required modules
3. Execute scan
4. Review results in categorized tabs

---

## Output

All scan results are stored in:

```
output/<target>/<timestamp>/
```

Includes:

* Structured data (JSON)
* Logs
* Additional artifacts (if enabled)

---

## Architecture

```
reconx/
│
├── main.py
├── ui/
├── modules/
│   ├── nmap_scan.py
│   ├── dir_scan.py
│   ├── subdomain_scan.py
│   ├── http_probe.py
│   ├── headers.py
│
├── utils/
├── output/
└── wordlists/
```

---

## Dependencies

Ensure the following tools are installed:

```bash
sudo apt install nmap gobuster
```

Optional:

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
```

---

## Use Cases

* Bug bounty reconnaissance
* Penetration testing (initial enumeration phase)
* Attack surface mapping
* Security research and analysis

---

## Disclaimer

This tool is intended for authorized security testing and educational purposes only.
Users are responsible for ensuring compliance with applicable laws and permissions.

---

## Author

Drash (OffSecKalki)
Offensive Security | Cybersecurity Research

---

## Roadmap

* Automated reporting (HTML/PDF)
* Integration with vulnerability scanning tools
* Enhanced data correlation and prioritization
* API support for automation workflows

---

## Contribution

Contributions, suggestions, and improvements are welcome.
