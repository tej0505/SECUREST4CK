# SECURE ST4CK Browser Extension

## Project layout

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
├── extension/
│   ├── manifest.json
│   ├── background.js
│   ├── popup.html
│   ├── popup.js
│   ├── popup.css
│   └── icons/
└── README.md
```

## Backend

1. Open a terminal in `backend/`.
2. Create a virtual environment.
3. Install `requirements.txt`.
4. Copy `.env.example` to `.env`.
5. Download the image model with `python download_model.py` while online.
6. Add `TEXT_API_KEY` (Gemini) and `VT_API_KEY` (VirusTotal) to `.env` only if you use those optional integrations. Image classification does not need a Hugging Face token.
7. Start Flask:

```bash
python app.py
```

The extension expects the local API at:

```text
http://127.0.0.1:5000
```

Image uploads use the local model and continue working offline after setup. Image URLs and webpage images require internet access to retrieve the image; the scanner and Gemini features also use external services.

## Extension

Chrome:

1. Open `chrome://extensions`.
2. Enable Developer mode.
3. Select **Load unpacked**.
4. Choose the `extension/` directory.
5. Pin SECURE ST4CK.

## Behavior

### Scanner
The Scanner tab keeps its existing name and is pre-filled from the active browser tab. The extension uses the active tab's hostname when available and shows the page title below it. The user can edit or clear the target before scanning.

### AI Vision
The AI Vision tab keeps its existing name.

Right-click any normal web-page image and choose **Analyze image**. The background service worker sends the image URL to the local Flask backend. Opening the extension displays the resulting report card.

The same tab supports:
- local image upload
- image URL input
- saved report
- PNG report download

The PNG report contains a small image preview when available, the verdict, AI percentage and Human percentage.

### Audit Dorks
The Audit Dorks tab and its existing workflow remain in place.

### Saved Reports
The fourth tab is **Saved Reports**. Website and image reports are stored with `localStorage` in the browser. No report database is required.

## Important implementation note

The browser extension contains no provider credentials. Image inference runs locally in the Flask backend. Gemini and VirusTotal features still use their configured providers, and the extension talks only to the local Flask API.
