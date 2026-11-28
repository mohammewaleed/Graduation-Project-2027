<div align="center">

# 🛡️ OWASP-Lite Scanner (`v1.0.0`)

**Fast, zero-config OWASP Top 10 (2021) vulnerability scanner with VS Code Dark+ Before/After code fixes.**  
*Graduation Project · Department of Cyber Security (2026–2027) · Supervised by **Dr. Samar***

[![CI](https://github.com/mohammewaleed/Graduation-Project-2027/actions/workflows/ci.yml/badge.svg)](https://github.com/mohammewaleed/Graduation-Project-2027/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![OWASP](https://img.shields.io/badge/OWASP%20Top%2010-17%20Checks-0F172A)
![Tests](https://img.shields.io/badge/Tests-89%20Passing-16A34A)
![F1](https://img.shields.io/badge/VulnBench%20F1-100.0%25-0D9488)

[Demo](#-live-demo) · [Quick Start](#-quick-start) · [Scan Any App](#-scan-any-local-app) · [Benchmarks](#-benchmarks) · [Docs](#-documentation) · [Team](#-team)

</div>

---

## 🎬 Live Demo

<div align="center">
  <img src="docs/media/gif/demo_walkthrough.gif" alt="OWASP-Lite Scanner Live Walkthrough" width="880" />
  <br />
  <sub>Dashboard (Edit/Delete &amp; Click-to-Scan) · Scan Launcher · Live SSE Stream · Findings Explorer · VS Code Dark+ Fix (5 Stacks) · Compare Scans Diff · Offline HTML5 Report</sub>
</div>

---

## ✨ Key Features

- **17 OWASP Top 10 (2021) Checks:** 8 Passive · 6 Safe Active · 3 Discovery (`Quick` / `Standard` / `Deep`)
- **VS Code Dark+ Code Fixes:** Side-by-side Before/After diffs across **FastAPI, Flask, Express, PHP, and HTML**
- **Real-Time Workbench:** Live SSE progress, clickable Dashboard shortcuts, and in-place **Edit / Delete** for projects & scans
- **Regression Diff & Offline Reports:** SHA-1 **Compare Scans** (`New` / `Fixed` / `Unchanged`) + zero-JS **HTML5 / JSON** reports
- **Local-Only Guardrail:** Allows localhost, RFC 1918 LAN, and Docker labs; blocks public internet & cloud metadata (`403`)

---

## 🚀 Quick Start

### Option 1 · Docker Compose *(Recommended — Includes Optional Labs)*

> **Requires:** [Docker Desktop](https://www.docker.com/products/docker-desktop/) running (WSL 2 enabled on Windows).

```bash
# 1. Clone repo
git clone https://github.com/mohammewaleed/Graduation-Project-2027.git
cd Graduation-Project-2027

# 2A. Start scanner only -> http://localhost:8000
docker compose up --build

# 2B. OR start scanner + all 3 vulnerable labs (VulnBench, DVWA, Juice Shop)
docker compose -f docker-compose.yml -f docker-compose.testbench.yml up --build -d

# 3. Stop containers
docker compose -f docker-compose.yml -f docker-compose.testbench.yml down
```

**Target URLs to enter inside the Scanner when using Docker:**

| Target | Browser URL | URL Inside Scanner | Stack |
| :--- | :--- | :--- | :---: |
| **VulnBench** | `http://localhost:5050` | `http://vulnbench:5050` | `FastAPI` |
| **DVWA** | `http://localhost:8080` | `http://dvwa:80` | `PHP` |
| **OWASP Juice Shop** | `http://localhost:3000` | `http://juice-shop:3000` | `Express` |
| **Your App on Host PC** | `http://localhost:<port>` | `http://host.docker.internal:<port>` | Your stack |

<details>
<summary>Optional: Run with PostgreSQL 16 instead of SQLite</summary>

```bash
DATABASE_URL=postgresql+psycopg://scanner:scanner@postgres:5432/scanner docker compose --profile postgres up --build
```
</details>

---

### Option 2 · Native Python *(No Docker Required)*

> **Requires:** Git · Python `3.12+` · `pip`

```powershell
# 1. Clone & install
git clone https://github.com/mohammewaleed/Graduation-Project-2027.git
cd Graduation-Project-2027
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1        # macOS/Linux/Git Bash: source .venv/bin/activate
pip install -r backend/requirements.txt

# 2. Start scanner -> http://127.0.0.1:8000
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --no-server-header
```

*(Optional)* Start bundled `VulnBench` (`http://127.0.0.1:5050`) in a second terminal inside the project folder:

```powershell
py -3.12 testbench/vulnbench/app.py --host 127.0.0.1 --port 5050
```

---

## 🎯 Scan Any Local App

Works with **any local web app** (Express, Next.js, Flask, Django, FastAPI, PHP/XAMPP, Spring, ASP.NET, DVWA, Juice Shop):

1. **Start your app** locally (e.g. `http://127.0.0.1:3000`, `http://127.0.0.1:5000`, or `http://127.0.0.1/my-php-app`).
2. **Register it:** Open **`http://127.0.0.1:8000`** → **`+ New Project`** → enter URL *(use `http://host.docker.internal:<port>` if scanner runs in Docker)* → pick your stack → confirm authorization.
3. **Launch scan:** Click your project card → choose **`Quick`**, **`Standard`**, or **`Deep`** → *(if login is required, expand **Optional Authentication** for Cookie, Bearer JWT, Custom Header, or **DVWA Auto-Login**)* → **`Start Security Scan`**.
4. **Fix & verify:** Click any scan row → **`View Fix`** → patch your code → click **`Edit`** → **`Edit in Scan Launcher →`** to re-scan → open **`Compare Scans`** to confirm findings moved to **`Fixed`**.

> Custom local domains (e.g. `myapp.local`) can be added via `SCAN_ALLOWLIST` in [`.env.example`](.env.example). Public internet targets are always blocked (`403`).

---

## 📊 Benchmarks

```bash
pytest backend/tests -v
python scripts/evaluate.py --auto-start-vulnbench --benchmark-all-profiles --write-report docs/reports/TESTBENCH_RESULTS.md
```

| Profile | Checks | Precision | Recall | F1-Score | Clean FPs | Time |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Quick** | `8 / 17` | `100.0%` | `47.4%` | `64.3%` | `0` | `1.92 s` |
| **Standard** | `14 / 17` | `100.0%` | `84.2%` | `91.4%` | `0` | `20.22 s` |
| **Deep** | **`17 / 17`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`0`** | **`21.42 s`** |

`89 / 89` automated pytest cases passing · `93.3%` crawler coverage · Self-scan hardened (`Risk 6 → 3 / 100`, `0` Crit/High).

---

## 📚 Documentation

| Resource | Links |
| :--- | :--- |
| **Full Defense Presentation** *(30 Slides · 19 SVGs)* | [Interactive HTML5](docs/presentations/html/Full_Graduation_Defense.html) · [PPTX](docs/presentations/pptx/Full_Graduation_Defense.pptx) · [PDF](docs/presentations/pdf/Full_Graduation_Defense.pdf) |
| **Architecture Book (SAD)** | [SAD.md](docs/SAD.md) · [Full PDF](docs/books/pdf/SAD_Book.pdf) · [Sem 1 PDF](docs/books/pdf/SAD_Semester1_Book.pdf) · [Sem 2 PDF](docs/books/pdf/SAD_Semester2_Book.pdf) · [DOCX](docs/books/docx/) |
| **Architecture Diagrams (19)** | [PNG](docs/diagrams/png/) · [SVG](docs/diagrams/svg/) · [Mermaid](docs/diagrams/mmd/) |
| **Validation Reports** | [VulnBench Accuracy](docs/reports/TESTBENCH_RESULTS.md) · [Self-Scan Audit](docs/reports/SELF_SCAN_REPORT.md) |
| **Codebase** | [`backend/app/`](backend/app/) · [`backend/scanner/`](backend/scanner/) · [`frontend/`](frontend/) · [`testbench/`](testbench/) |

<details>
<summary>🗺️ View Master Scanner Pipeline Diagram</summary>
<br />
<div align="center">
  <img src="docs/diagrams/png/02_master_scanner_pipeline.png" alt="Master Scanner Execution Pipeline" width="860" />
</div>
</details>

---

## 👥 Team

**Supervisor:** Dr. Samar

| Name | ID | Name | ID |
| :--- | :---: | :--- | :---: |
| Ahmed Ashraf Ammar | `235204` | Mohamed Waleed Mokthar | `235051` |
| Islam Mohammed | `235164` | Mohamed Ibrahim Elsayed | `235401` |
| Abdelrhman Mohamed AbdEl-latif | `235216` | Ali Ibrahim Elsayed | `235332` |
| Ahmed Waleed Mokthar | `235052` | | |

---

> [!CAUTION]
> **Authorized Local & Lab Use Only.** Strictly for local development and authorized cybersecurity testbenches (`127.0.0.1`, RFC 1918, Docker labs). Never scan external systems without written permission.
