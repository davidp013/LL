# LegalLens – Extension (MVP)

## What it does
- Scans the current site for a Privacy Policy link (EN/SK/CZ heuristics)
- Fetches the policy HTML via the background service worker
- Sends HTML to your Python backend at `http://localhost:8000/summarize`
- Displays a concise summary + risk badge in an in-page panel

## Install (Chrome/Edge)
1. Go to `chrome://extensions`
2. Enable **Developer mode**
3. Click **Load unpacked** and select the `extension/` folder
4. Make sure your backend is running

## Backend (run from project root)
```bash
uvicorn legallens.main:app --reload --app-dir src --port 8000
