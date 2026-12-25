# SECURE ST4CK

**AI-assisted website security analysis and OSINT toolkit**

SECURE ST4CK is a local-first security research toolkit that brings website intelligence, image-origin analysis, and defensive search-query generation into a browser-based workflow. The project combines a Python/Flask API with a Chrome Manifest V3 extension.

> **Authorized use only.** Use the scanner, image analysis, and search-query features only on websites, images, and assets you own or are explicitly authorized to assess. Results are indicators for investigation—not proof that a site or image is safe, malicious, authentic, or AI-generated.

## Features

### Website scanner

- Detects the active browser tab and lets the user edit the target before scanning.
- Collects available DNS, VirusTotal, and RDAP/domain-registration signals.
- Produces a heuristic indicator score, verdict, summary, observations, and suggested next steps.
- Identifies incomplete assessments when external data is unavailable.
- Saves a report in the extension's local browser storage.

The current score combines VirusTotal (50%), DNS (25%), and registration age (25%). It is a heuristic presentation of available signals—not a calibrated probability or a guarantee of safety. Missing provider data is handled as a neutral placeholder and disclosed as incomplete; it must not be interpreted as a clean result.

### AI Vision

- Accepts a local image upload, an image URL, or an image sent from a webpage context menu.
- Runs a locally downloaded image-classification model.
- Displays AI/Human estimates, a verdict, and a saveable report.
- Supports exporting the report as a PNG image.

Model predictions can be wrong, especially on unfamiliar image-generation methods, edited images, or compressed images. Treat the output as one signal, not forensic proof.

### Audit Dorks

- Generates defensive Google audit queries from a keyword, technology, or asset.
- Supports an optional target domain.
- Lets the user copy a query or open it in Google.
- Applies input filtering intended to keep the generator focused on defensive auditing.

Search-engine results are controlled by the search provider and may expose sensitive information. Only investigate assets within your authorization.

### Saved reports

- Stores website and image reports in browser `localStorage`.
- Keeps report details, verdicts, timestamps, and image previews where available.
- Does not require a server-side report database.

Clearing extension/browser storage can permanently remove locally saved reports. Export or otherwise preserve important results before clearing browser data.

## Architecture

```mermaid
flowchart TD
    U[User / Chrome browser] --> E[SECURE ST4CK MV3 extension]
    E -->|HTTP to loopback| API[Flask API<br/>127.0.0.1:5000]
    API --> SC[Website scan<br/>DNS / VirusTotal / RDAP]
    API --> IV[Image analysis<br/>local model inference]
    API --> AD[Audit query generation<br/>optional text API]
    E --> LS[Browser localStorage<br/>saved reports]
    SC --> API
    IV --> API
    AD --> API
    API --> E
```

### Technology

- **Backend:** Python, Flask, Requests, python-dotenv
- **AI inference:** PyTorch, Transformers, Accelerate, Hugging Face Hub
- **Browser extension:** Chrome Manifest V3, JavaScript, HTML, CSS
- **External intelligence:** DNS/RDAP lookups and optional VirusTotal/Gemini API access

## Repository layout

```text
SECUREST4CK/
├── backend/
│   ├── app.py
│   ├── config.py
│   ├── download_model.py
│   ├── requirements.txt
│   ├── .env.example
│   ├── templates/
│   └── static/
├── extension/
│   ├── manifest.json
│   ├── background.js
│   ├── popup.html
│   ├── popup.js
│   ├── popup.css
│   └── icons/
├── Sample Images/
├── docs/
│   └── screenshots/
├── .gitignore
└── README.md
```

## Setup (Kali Linux / Debian / Ubuntu)

### 1. Clone the repository

```bash
git clone https://github.com/tej0505/SECUREST4CK.git
cd SECUREST4CK
```

### 2. Create and activate a virtual environment

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install backend dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Configure optional API integrations

```bash
cp .env.example .env
nano .env
```

Set only the keys for services you intend to use:

```dotenv
TEXT_API_KEY=
VT_API_KEY=
```

`TEXT_API_KEY` enables the Gemini-backed written summary/query-generation features. `VT_API_KEY` enables VirusTotal reputation lookups. Keep real values in `backend/.env`; never commit this file or paste keys into issues, screenshots, or terminal transcripts.

### 5. Download the image model

From the `backend/` directory, with internet access:

```bash
python download_model.py
```

The downloader retrieves the model's inference files (approximately 343 MB) into `backend/models/` by default. Model weights and training artifacts are excluded from Git. Allow sufficient disk space and memory for model loading and inference.

### 6. Start the local API

```bash
python app.py
```

By default, the API listens on `http://127.0.0.1:5000`. Check its health endpoint:

```bash
curl http://127.0.0.1:5000/health
```

Keep the backend running while using the extension.

### 7. Load the Chrome extension

1. Open `chrome://extensions` in Chrome or a compatible Chromium browser.
2. Enable **Developer mode**.
3. Select **Load unpacked**.
4. Choose the repository's `extension/` directory.
5. Pin SECURE ST4CK to the browser toolbar.

The extension communicates with the local Flask API. Its manifest currently requests broad HTTP/HTTPS host permissions to support webpage/image workflows; review `extension/manifest.json` and grant only the permissions you are comfortable with.

## Network and offline behavior

- Local image upload and inference can work without an internet connection after dependencies and model files have been installed.
- Image URLs and webpage context-menu image analysis require network access to retrieve the image.
- Website scanning uses external DNS/registration/threat-intelligence sources as available.
- Gemini and VirusTotal features require their respective API keys and network access.
- The Flask API defaults to loopback (`127.0.0.1`), not a public network interface.

## Security notes and limitations

- The website score is heuristic and must not be treated as a probability, certification, or safety guarantee.
- DNS, RDAP, and threat-intelligence results can be incomplete, delayed, or unavailable.
- External image URL validation attempts to reject local/private destinations and re-checks redirects, but DNS rebinding/time-of-check-to-time-of-use risks are not fully eliminated. Do not expose this API as a public service or use it as a hardened SSRF boundary.
- The extension requests broad site permissions for its intended browser workflows. Review the manifest before installation.
- Saved reports are kept in browser local storage and are not encrypted by this application.
- AI image-origin classification can produce false positives and false negatives.
- This project is an educational/defensive analysis aid, not a substitute for a professional security assessment.

## Screenshots

The images below are genuine interface captures extracted from the team's earlier project report. They document the **earlier web-popup interface**, not necessarily the exact appearance of the current repository revision. Current-version screenshots should be added after capturing the present Chrome extension and local API in operation.

### Earlier interface captures

| Dashboard | Audit Dorks |
|---|---|
| ![Earlier dashboard interface](docs/screenshots/dashboard-legacy-extension.png) | ![Earlier Audit Dorks interface](docs/screenshots/audit-dorks-legacy-extension.png) |

| Generated audit results | AI Vision |
|---|---|
| ![Earlier generated audit results](docs/screenshots/audit-dorks-results-legacy-extension.png) | ![Earlier AI Vision interface](docs/screenshots/ai-vision-legacy-extension.png) |

| AI image result | Website scan result |
|---|---|
| ![Earlier AI image result](docs/screenshots/ai-vision-result-legacy-extension.png) | ![Earlier website scan result](docs/screenshots/website-scan-result-legacy-extension.png) |

Additional website scan details: ![Earlier website scan details](docs/screenshots/website-scan-result-details-legacy-extension.png)

## Validation status

The repository's initial preparation included Python syntax compilation, extension JavaScript syntax checks, manifest JSON validation, Git whitespace checks, and checks that environment files/model weights are ignored. These checks do not replace end-to-end testing of every feature on a clean machine. No claim of a complete automated test suite is made here.

## Contributing

Bug reports and focused improvements are welcome. Before submitting a change:

1. Do not include API keys, `.env` files, model weights, personal data, or private reports.
2. Explain the security impact of changes to URL fetching, host permissions, or backend exposure.
3. Include reproducible steps and sanitized logs for bugs.
4. Run the relevant syntax/configuration checks before opening a pull request.

## License

No open-source license has been added yet. Until a license is selected and committed, do not assume that the repository grants permission to reuse, modify, or redistribute its code.
