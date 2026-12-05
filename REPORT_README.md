# WebGuard Security Assessment & Technical Documentation Report — Regeneration Guide (Bengali & English Editions)

This workspace contains the complete technical documentation (Part A) and security assessment deliverables (Part B) for the **WebGuard** project in both **Bengali (বাংলা)** and **English**:

## Deliverables Included

1. **`security_report_bn.pdf`** — The complete 16-chapter technical documentation (Part A) and security assessment report (Part B) written in Bengali (বাংলা), rendered with embedded Bengali (`Noto Sans Bengali` / `Kalpurush`) and monospace (`Consolas`) fonts and 15 live UI screenshots.
2. **`security_report_en.pdf`** — The complete 16-chapter technical documentation (Part A) and security assessment report (Part B) written in English, with all 15 embedded live UI screenshots, architecture/engine SVG diagrams, and Part B charts.
3. **`findings.json` / `findings.csv` & `findings_en.json`** — Structured JSON and CSV exports of all 10 Part B security findings (`VULN-001` through `VULN-010`) discovered in WebGuard's own codebase and dependencies.
4. **`feature_inventory.csv`** — Complete 104-row inventory of all vulnerability categories (13 implemented + 4 unimplemented/informational), 10 analysis engines, 59 UI elements across 12 pages/modals, and 18 REST API endpoints from Part A.
5. **`REPORT_README.md`** — This guide explaining how to run tests, capture screenshots, and regenerate both PDF reports.

## How to Regenerate Both Reports

### Prerequisites

- Node.js 20+ and npm 10+
- PostgreSQL 16+ (`localhost:5432`, user `webguard`, password `webguard`, databases `webguard` and `webguard_test`)
- Redis 7+ (`localhost:6379`)
- Python 3.10+
- Google Chrome or Playwright Chromium (`C:\Program Files\Google\Chrome\Application\chrome.exe`)

### Steps

1. **Install dependencies and build packages:**
   ```bash
   cd "c:\Security testing\WebGuard"
   npm ci
   npm run db:migrate
   npm run seed:demo
   ```
2. **Regenerate `findings.json`, `findings.csv`, `findings_en.json`, and `feature_inventory.csv`:**
   ```bash
   python "C:\Users\munta\.gemini\antigravity\brain\71b7582d-5b6b-4aa0-8fb1-957bbc5e70bc\scratch\generate_deliverables.py"
   python "C:\Users\munta\.gemini\antigravity\brain\71b7582d-5b6b-4aa0-8fb1-957bbc5e70bc\scratch\generate_feature_inventory.py"
   python "C:\Users\munta\.gemini\antigravity\brain\71b7582d-5b6b-4aa0-8fb1-957bbc5e70bc\scratch\translate_and_polish.py"
   ```
3. **Run live evaluation and capture UI screenshots (optional if screenshots already exist in `scratch/screenshots/`):**
   ```bash
   npx tsx "C:\Users\munta\.gemini\antigravity\brain\71b7582d-5b6b-4aa0-8fb1-957bbc5e70bc\scratch\run_eval.mjs"
   npx tsx "C:\Users\munta\.gemini\antigravity\brain\71b7582d-5b6b-4aa0-8fb1-957bbc5e70bc\scratch\capture_screenshots.mjs"
   ```
4. **Build and render the Bengali PDF report (`security_report_bn.pdf`):**
   ```bash
   python "C:\Users\munta\.gemini\antigravity\brain\71b7582d-5b6b-4aa0-8fb1-957bbc5e70bc\scratch\build_bengali_report.py"
   npx tsx "C:\Users\munta\.gemini\antigravity\brain\71b7582d-5b6b-4aa0-8fb1-957bbc5e70bc\scratch\render_pdf.mjs"
   ```
5. **Build and render the English PDF report (`security_report_en.pdf`):**
   ```bash
   python "C:\Users\munta\.gemini\antigravity\brain\71b7582d-5b6b-4aa0-8fb1-957bbc5e70bc\scratch\build_english_report.py"
   npx tsx "C:\Users\munta\.gemini\antigravity\brain\71b7582d-5b6b-4aa0-8fb1-957bbc5e70bc\scratch\render_pdf_en.mjs"
   ```
