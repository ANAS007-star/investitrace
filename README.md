# InvestiTrace — Digital-Forensics Evidence-Correlation Prototype

InvestiTrace brings separate digital-forensics artifacts—**message records, Wi-Fi logs, receipts, and photo metadata (EXIF)**—into one offline workstation, normalizes timestamps onto a single chronological timeline, and generates a transparent, rule-based **preliminary assessment** (plus a grounded AI Investigator brief) comparing the evidence against an investigator's claim.

![InvestiTrace AI Investigator Preview](docs/preview.png)

## Key Capabilities

- **Multi-Format Evidence Extraction (Zero External Dependencies)**
  - **Messages**: CSV/TSV, JSON exports, and plain-text chat transcripts.
  - **Wi-Fi / Network Logs**: Key-value router authentication logs (`.log`/`.txt`), CSV, and JSON.
  - **Receipts / Transactions**: Unstructured POS receipt text (merchant, address, timestamp, total, payment method, line items), CSV, and JSON.
  - **Photo Records / Binary EXIF**: Built-in **pure-Python JPEG EXIF (APP1 TIFF) parser** extracting `DateTimeOriginal`, camera make/model, description/comment, and GPS coordinates, plus JSON sidecar records.
- **Timestamp & Timezone Normalization**
  - Parses ISO-8601, UTC `Z`, Unix epoch, EXIF (`YYYY:MM:DD HH:MM:SS`), 12h/24h dates, and syslog timestamps.
  - Converts mixed timezones to a single investigator display offset while **preserving raw source timestamps**.
- **Chain-of-Custody Integrity**
  - Computes and stores SHA-256 digests on ingestion with one-click re-verification against original bytes.
- **Explainable Claim Correlation Engine**
  - Parses free-text claim statements (`"I was at ... from 09:00 to 10:30 on 2026-11-14 and never connected to ..."`) into structured parameters.
  - Evaluates location matches (including alias normalization & GPS Haversine distance), negated-assertion violations, rapid/implausible travel switches, multi-source convergence, and unobserved timeline gaps.
  - Always includes explicit source reliability weights, scoring formula, evidence ID citations, and a preliminary-triage disclaimer.
- **Grounded AI Investigator Layer (Live LLM + Offline Fallback)**
  - Works out of the box in **Local Grounded AI Mode** (zero API key required), and upgrades automatically to **Google Gemini** (`GEMINI_API_KEY`), **OpenAI / Groq / OpenRouter** (`OPENAI_API_KEY`), or local **Ollama** (`http://localhost:11434/v1`) via the in-app **AI Settings** modal.
  - **AI Executive Case Brief**: Executive summary, corroborations, contradictions, objective alternative hypotheses, and recommended next steps — embedded automatically in the printable report.
  - **Ask the Evidence (Q&A Chat)**: Grounded chat over the active timeline, conflicts, timezone conversions, gaps, and SHA-256 digests.
  - **Smart Claim & Messy-Text Extraction**: Upgrades natural-language claim parsing and converts pasted unstructured prose into provenance-tagged `.ai.json` artifacts.
  - **Citation Audit**: Automatically checks every `EV-xxx` / `EV-xxx-Eyy` reference in AI responses against the Evidence Vault to flag hallucinated IDs.
- **Interactive Workstation & Exports**
  - Visual SVG **Evidence Swimlane** with shaded claim window and clickable event nodes.
  - Filterable **Unified Timeline** with time deltas, inline gap alerts, and expandable raw evidence snippets.
  - **Evidence Vault** with drag-and-drop multi-file upload, raw snippet paste, and live source-type override (instant re-parse).
  - Print/PDF-ready **Preliminary Forensic Report**, plus downloadable JSON and CSV exports.

## Quick Start

Requires **Python 3.10+** (no `pip install` needed).

```bash
git clone https://github.com/<your-username>/investitrace.git
cd investitrace
python app.py
```

Open `http://127.0.0.1:8080` in your browser.

## Included Sample Cases

1. **IT-2026-041 — Harbor Coffee vs. HQ Office Access Claim (`CONTRADICTED`)**
   - Combines SMS messages, a UTC Wi-Fi controller log, a Harbor Coffee POS receipt, and a binary JPEG photo with embedded EXIF GPS near North Tower Office.
2. **IT-2026-052 — Central Library Study Alibi (`CORROBORATED`)**
   - Combines a JSON group chat export, campus Wi-Fi roaming logs, a library kiosk receipt, and a binary JPEG photo with embedded EXIF GPS at Central Library.

To regenerate sample files (including binary EXIF JPEGs):

```powershell
python scripts/generate_samples.py
```

## Running Tests

```powershell
python -m unittest discover -s tests -v
```

## Project Structure

```text
investitrace/
├── app.py                     # Zero-dependency Python HTTP server & REST API
├── engine/
│   ├── models.py              # Dataclasses & reliability weights
│   ├── hashing.py             # SHA-256 chain-of-custody integrity checks
│   ├── normalizer.py          # Timestamp/timezone normalization & Haversine GPS
│   ├── parsers.py             # Message, Wi-Fi, receipt & pure-Python JPEG EXIF parsers
│   ├── correlator.py          # Deterministic claim-vs-evidence correlation engine
│   └── ai_assistant.py        # Grounded AI brief, Q&A, citation audit (Gemini/OpenAI/Ollama/local)
├── sample_cases/              # Synthetic cases incl. real binary EXIF JPEGs
├── scripts/generate_samples.py
├── static/                    # Vanilla HTML5/CSS3/ES6+ workstation UI
├── tests/test_investitrace.py # Stdlib unittest suite (17 tests)
├── docs/preview.png
├── .github/workflows/ci.yml   # GitHub Actions test workflow
├── .env.example
├── requirements.txt
├── CONTRIBUTING.md
└── LICENSE                    # MIT License
```

## Forensic Notice

InvestiTrace is a **preliminary analytical triage prototype**. It does not authenticate file origins, detect clock tampering/device sharing, or replace accredited forensic examination.

## License

Released under the [MIT License](LICENSE).
