# SECURE ST4CK — Flask + HTML/CSS/JS Browser Extension

AI-Powered Website Security & OSINT Toolkit

SECURE ST4CK is a Flask-based defensive security and OSINT toolkit designed to help security researchers, developers, students, and authorized security teams quickly investigate websites, analyze suspicious images, and generate defensive Google search queries.

The project combines traditional security intelligence sources with AI-assisted analysis in a single web interface.

For authorized defensive security research only.

The extension has four tabs:
1. Scanner
2. AI Vision
3. Audit Dorks
4. Saved Reports

## Stack

- Flask
- HTML
- CSS
- JavaScript
- Chrome Manifest V3
- Browser `localStorage`

### Scanner
- Automatically detects the active website when the extension opens.
- User can edit, clear, or replace the detected target.
- Website/DNS/threat-intelligence/RDAP checks.
- Heuristic domain indicator score and verdict (not a guarantee of safety).
- Website summary, observations, and next steps.
- Save Report.

The domain indicator score weights VirusTotal 50%, DNS 25%, and registration
age 25%. Scores from 80–100 indicate favorable available signals, 50–79 are
mixed, and 0–49 indicate elevated concern. It is a heuristic, not a probability
or a safety guarantee. Unavailable provider data gets a neutral placeholder
score and is called out as a limitation; high scores with missing checks are
labelled incomplete. The displayed scam/phishing composite is derived from the
same evidence and is not counted again in the total.

### AI Vision
- Right-click an image on a webpage and choose **Analyze image**.
- Upload an image manually.
- Paste an image URL.
- Shows AI percentage and Human percentage.
- Shows a classification verdict.
- Save the report locally.
- Download an image report as PNG.

**Important:** image-origin detection is an estimate and may produce false positives or false negatives. The percentage should not be treated as definitive proof.

### Audit Dorks
- Keyword/technology/asset input.
- Optional target domain.
- Generates defensive Google audit queries.
- Copy queries.
- Open queries directly in Google.

### Saved Reports
The fourth tab stores:
- Website reports
- Image reports
- Image previews
- Detection percentages
- Verdicts
- Timestamps

Reports are stored locally in browser `localStorage`; no report database is required.

## Project Structure

```text
secure_st4ck_extension/
├── backend/
│   ├── app.py
│   ├── config.py
│   ├── .env.example
│   ├── requirements.txt
│   ├── templates/
│   │   └── index.html
│   └── static/
│       ├── app.js
│       └── style.css
│
├── extension/
│   ├── manifest.json
│   ├── background.js
│   ├── popup.html
│   ├── popup.js
│   ├── popup.css
│   └── icons/
│       ├── icon16.png
│       ├── icon32.png
│       ├── icon48.png
│       └── icon128.png
│
└── README.md
```

## Backend Setup

Open a terminal in `backend/`:

```bash
cd backend
```

Create a virtual environment.

### Windows

```bash
python -m venv venv
venv\Scripts\activate
```

### macOS/Linux

```bash
python3 -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Optional: configure the cloud-backed features by copying `backend/.env.example`
to `backend/.env` and entering your own `TEXT_API_KEY` and/or `VT_API_KEY`.
Gemini powers the written scan summary and audit-query generator; VirusTotal
provides domain reputation data. Without those credentials, local image
classification still works, and the domain report still returns its available
DNS/RDAP evidence. Keep `.env` private and do not commit API keys.

Download the image-classification model once while you have internet access. The model is public, so a Hugging Face API token is not required:

```bash
python download_model.py
```

This downloads only the model weights and inference configuration (about 343 MB), not the repository's training checkpoints and optimizer files. The files are saved under `backend/models/ai_vs_human_generated_image_detection` by default. Image classification then loads only those local files and does not call Hugging Face or need an HF token. You can configure a different model folder with `IMAGE_MODEL_DIR` in `backend/.env`.

## Start Flask

From `backend/`:

```bash
python app.py
```

The local API runs at:

```text
http://127.0.0.1:5000
```

For offline image classification, start Flask after the model download and upload an image from your computer. Pasting an image URL or using **Analyze image** on a webpage still needs internet access to retrieve that image. The website scanner and Gemini-powered features also continue to use their configured external services.

Test it at:

```text
http://127.0.0.1:5000/health
```

## Install the Extension

1. Open `chrome://extensions`.
2. Enable **Developer mode**.
3. Select **Load unpacked**.
4. Choose the project's `extension/` directory.
5. Pin SECURE ST4CK to the browser toolbar.


## Right-Click Image Workflow

```text
Webpage image
    ↓
Right click
    ↓
Analyze image
    ↓
Extension background service
    ↓
Local Flask API
    ↓
    Local image model inference
    ↓
AI Vision report
```

    The download step is the only Hugging Face network access. To prepare an offline computer, install the backend dependencies and run `python download_model.py` before disconnecting it.

The user can then save the report or download its PNG card.

### Image detection is inaccurate

Image detection is probabilistic. It can produce false positives and false negatives. Treat the result as an indicator, not definitive evidence.

### Saved reports disappeared

Reports use browser local storage. Clearing extension/browser storage can remove saved reports.

## Authorized Use

Use SECURE ST4CK for authorized security testing, OSINT research, defensive website analysis, and image-origin analysis. Only inspect websites, images, and assets you are authorized to analyze.
