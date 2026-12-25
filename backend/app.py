from __future__ import annotations

import base64
import ipaddress
import io
import json
import re
import socket
import threading
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse
from pathlib import Path

import requests
from flask import Flask, jsonify, render_template, request, send_from_directory
from PIL import Image, UnidentifiedImageError

import config

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 15 * 1024 * 1024


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({"error": "Request is larger than 15 MB."}), 413

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "SECURE-ST4CK/3.0 Flask"})

EXTENSION_DIR = (Path(__file__).resolve().parent.parent / "extension")
IMAGE_MODEL_LOCK = threading.Lock()
IMAGE_PROCESSOR = None
IMAGE_MODEL = None
IMAGE_DEVICE = None


def local_image_model_ready() -> bool:
    required_files = (
        "config.json",
        "preprocessor_config.json",
        "model.safetensors",
    )
    return all((config.IMAGE_MODEL_DIR / name).is_file() for name in required_files)


def clean_domain(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    if not re.match(r"^https?://", value, re.I):
        value = "https://" + value
    parsed = urlparse(value)
    host = (parsed.hostname or "").lower().strip(".")
    if not host or " " in host:
        raise ValueError("Enter a valid domain or URL.")
    return host


def fetch_dns(domain: str):
    try:
        r = SESSION.get(
            "https://dns.google/resolve",
            params={"name": domain, "type": "A"},
            timeout=config.REQUEST_TIMEOUT,
        )
        r.raise_for_status()
        return r.json()
    except Exception as exc:
        return {"_error": "DNS lookup timed out." if isinstance(exc, requests.Timeout) else "DNS lookup unavailable."}


def fetch_vt(domain: str):
    if not config.VT_API_KEY:
        return {"_error": "Threat intelligence provider is not configured."}
    try:
        r = SESSION.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}",
            headers={"x-apikey": config.VT_API_KEY},
            timeout=config.REQUEST_TIMEOUT,
        )
        if r.status_code == 404:
            return {"_error": "Domain is not indexed."}
        if r.status_code == 429:
            return {"_error": "Rate limit reached."}
        r.raise_for_status()
        return r.json()
    except Exception as exc:
        return {"_error": "VirusTotal request timed out." if isinstance(exc, requests.Timeout) else "VirusTotal request failed."}


def fetch_rdap(domain: str):
    try:
        r = SESSION.get(
            f"https://rdap.org/domain/{domain}",
            timeout=config.REQUEST_TIMEOUT,
        )
        if not r.ok:
            return {"_error": f"RDAP HTTP {r.status_code}"}
        return r.json()
    except Exception as exc:
        return {"_error": "RDAP lookup timed out." if isinstance(exc, requests.Timeout) else "RDAP lookup unavailable."}


def calculate_report(domain, dns, vt, rdap):
    vt_score = 60
    vt_summary = "Analysis statistics unavailable"

    stats = (vt or {}).get("data", {}).get("attributes", {}).get("last_analysis_stats")
    if isinstance(stats, dict) and stats:
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        analyzed = sum(
            int(stats.get(key, 0) or 0)
            for key in ("harmless", "malicious", "suspicious", "undetected")
        )
        if analyzed == 0:
            vt_score, vt_summary = 60, "No completed vendor analysis"
        elif malicious:
            vt_score = max(0, 100 - (malicious * 25 + suspicious * 10))
            vt_summary = f"Flagged by {malicious} vendor(s)"
        elif suspicious:
            vt_score = max(40, 100 - suspicious * 15)
            vt_summary = f"Suspected by {suspicious} vendor(s)"
        else:
            vt_score, vt_summary = 100, "No malicious or suspicious vendor flags"
    elif vt and vt.get("_error"):
        vt_score = 60
        vt_summary = vt["_error"]

    dns_score = 60
    dns_summary = "DNS result unavailable"
    answers = (dns or {}).get("Answer", []) if isinstance(dns, dict) else []
    if isinstance(dns, dict) and dns.get("_error"):
        dns_summary = f"DNS lookup failed: {dns['_error']}"
    elif answers:
        a_records = [a.get("data") for a in answers if a.get("type") == 1]
        dns_score = 100 if a_records else 70
        dns_summary = f"Resolved IP: {a_records[0] if a_records else 'Active'} ({len(answers)} records)"
    elif isinstance(dns, dict) and dns.get("Status") == 3:
        dns_score = 45
        dns_summary = "Domain returned NXDOMAIN (no DNS records)"
    elif isinstance(dns, dict):
        dns_summary = "DNS returned no A records"

    whois_score = 60
    age_summary = "Registration date unavailable"
    age_days = None
    events = (rdap or {}).get("events", []) if isinstance(rdap, dict) else []
    if isinstance(rdap, dict) and rdap.get("_error"):
        age_summary = f"Registration lookup failed: {rdap['_error']}"
    reg = next((e for e in events if e.get("eventAction") == "registration"), None)
    if reg and reg.get("eventDate"):
        try:
            registered = datetime.fromisoformat(reg["eventDate"].replace("Z", "+00:00"))
            age_days = max(0, (datetime.now(timezone.utc) - registered).days)
            years = age_days / 365
            if age_days >= 730:
                whois_score, age_summary = 100, f"Established domain ({years:.1f} yrs)"
            elif age_days >= 180:
                whois_score, age_summary = 80, f"Moderate age ({years:.1f} yrs)"
            else:
                whois_score, age_summary = 35, f"New domain ({age_days} days)"
        except ValueError:
            pass

    scam_score = round(vt_score * 0.5 + whois_score * 0.3 + dns_score * 0.2)
    # Weight independent evidence sources once; scam_score remains a separate
    # derived indicator and is not counted a second time in the overall score.
    total = round(vt_score * 0.5 + dns_score * 0.25 + whois_score * 0.25)
    limitations = []
    if any(word in vt_summary.lower() for word in ("unavailable", "not configured", "failed", "no completed")):
        limitations.append(f"VirusTotal data is incomplete: {vt_summary}")
    if any(word in dns_summary.lower() for word in ("unavailable", "lookup failed")):
        limitations.append(f"DNS data is incomplete: {dns_summary}")
    elif dns_summary == "DNS returned no A records":
        limitations.append("DNS returned no A records; the scan does not establish whether the domain is intentionally non-resolving or has only other record types.")
    if any(word in age_summary.lower() for word in ("unavailable", "lookup failed")):
        limitations.append(f"Registration data is incomplete: {age_summary}")

    if total >= 80 and limitations:
        verdict = "Favorable Available Signals / Incomplete Evidence"
        interpretation = "The completed checks are favorable under this scoring rule, but some evidence is missing. Treat the result as incomplete, not reassurance."
    elif total >= 80:
        verdict = "Favorable Signals / Lower Indicated Risk"
        interpretation = "Favorable indicators were observed in the available evidence. This does not establish that the domain is safe."
    elif total >= 50:
        verdict = "Mixed Signals / Use Caution"
        interpretation = "The available indicators are mixed or incomplete. Review the individual findings before deciding how much to trust the domain."
    else:
        verdict = "Elevated Risk Signals / Review Carefully"
        interpretation = "Several indicators are unfavorable. Treat the domain cautiously and investigate the supporting evidence."

    score_breakdown = (
        f"Calculation: VirusTotal {vt_score}×50% + DNS {dns_score}×25% + "
        f"registration age {whois_score}×25% = {total}/100."
    )
    if limitations:
        interpretation += " Missing checks use neutral placeholder scores and lower confidence in the result."

    return {
        "domain": domain,
        "totalScore": total,
        "verdict": verdict,
        "scoreExplanation": (
            f"{total}/100 is a heuristic indicator score, not a probability of maliciousness. "
            f"{interpretation} Scores 80–100 are favorable indicators, 50–79 are mixed or incomplete, and 0–49 are elevated concern. "
            f"{score_breakdown} The separate scam/phishing composite reuses these signals but is not added "
            "into the total again. Missing provider data is shown "
            "as unavailable and uses a neutral score rather than being treated as a clean result."
        ),
        "metrics": {
            "virustotal": {"score": vt_score, "summary": vt_summary},
            "dns": {"score": dns_score, "summary": dns_summary},
            "domainAge": {"score": whois_score, "summary": age_summary},
            "scamRisk": {
                "score": scam_score,
                "summary": (
                    "Derived composite includes unavailable evidence; not counted again"
                    if limitations
                    else (
                        "Derived composite, not counted again: lower indicator"
                        if scam_score >= 75
                        else "Derived composite, not counted again: elevated indicator"
                    )
                ),
            },
        },
        "limitations": limitations,
        "raw": {"dns": dns, "virustotal": vt, "rdap": rdap},
    }


def local_scan_summary(report):
    """Explain the calculated report without requiring a text-generation API."""
    metrics = report["metrics"]
    observations = [
        f"DNS: {metrics['dns']['summary']}",
        f"VirusTotal: {metrics['virustotal']['summary']}",
        f"Domain age: {metrics['domainAge']['summary']}",
    ]
    risk_factors = []
    limitations = list(report.get("limitations", []))
    for name, metric in (
        ("DNS", metrics["dns"]),
        ("VirusTotal", metrics["virustotal"]),
        ("Domain age", metrics["domainAge"]),
    ):
        summary = metric["summary"]
        vendor_flag = name == "VirusTotal" and any(
            marker in summary.lower() for marker in ("flagged by", "suspected by")
        )
        if (metric["score"] < 60 or vendor_flag) and not any(name.lower() in item.lower() for item in limitations):
            risk_factors.append(f"{name}: {summary}")

    if limitations:
        next_steps = [
            "Repeat the unavailable checks after configuring or restoring the relevant provider.",
            "Use the completed DNS and registration findings only as limited signals; verify the domain independently.",
        ]
    elif risk_factors:
        next_steps = [
            "Review each low-scoring signal and confirm it with the relevant provider or registry.",
            "Avoid entering credentials or sensitive information until you independently verify the domain and its owner.",
        ]
    else:
        next_steps = [
            "Review the component findings and verify the domain through a trusted, independent source.",
            "Do not treat favorable indicators as a guarantee that the domain is safe.",
        ]

    favorable = [
        f"{name} contributes a favorable signal ({metric['summary']})."
        for name, metric in (
            ("DNS", metrics["dns"]),
            ("VirusTotal", metrics["virustotal"]),
            ("Registration age", metrics["domainAge"]),
        )
        if metric["score"] >= 80
    ]
    if limitations:
        interpretation = (
            f"The score is {report['totalScore']}/100. "
            + (" ".join(favorable) + " " if favorable else "")
            + "However, " + " ".join(limitations)
            + " The verdict is therefore incomplete, not confirmation that the domain is safe."
        )
    elif risk_factors:
        interpretation = (
            f"The score is {report['totalScore']}/100. Unfavorable indicators include "
            + "; ".join(risk_factors)
            + ". Review these findings before interacting with the domain."
        )
    else:
        interpretation = (
            f"The score is {report['totalScore']}/100. The available indicators are favorable under the project’s "
            "scoring rules, but they do not prove that the domain is safe."
        )

    return {
        "source": "local evidence rules",
        "summary": interpretation,
        "score_explanation": report["scoreExplanation"],
        "observations": observations,
        "risk_factors": risk_factors,
        "limitations": limitations,
        "next_steps": next_steps,
    }


def provider_text(prompt: str, temperature=0.2, max_tokens=1200) -> str:
    """Provider calls stay server-side; the extension never receives credentials."""
    if not config.TEXT_API_KEY:
        raise RuntimeError("Gemini API key is not configured.")

    url = (
        "https://generativelanguage.googleapis.com/"
        f"v1beta/models/{config.TEXT_MODEL}:generateContent"
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": temperature,
            "maxOutputTokens": max_tokens,
        },
    }

    session = requests.Session()
    session.headers.update({"User-Agent": "SECURE-ST4CK/3.0 Flask"})
    try:
        r = session.post(
            url,
            headers={
                "x-goog-api-key": config.TEXT_API_KEY,
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=(10, 120),
        )
    except requests.exceptions.Timeout as exc:
        raise RuntimeError("Text analysis request timed out.") from exc
    except requests.exceptions.RequestException as exc:
        raise RuntimeError(f"Text analysis network error: {exc}") from exc

    try:
        data = r.json()
    except ValueError:
        data = {}

    if not r.ok:
        detail = data.get("error", {}).get("message", f"HTTP {r.status_code}")
        raise RuntimeError(f"Text analysis provider error: {detail}")

    candidates = data.get("candidates") or []
    if not candidates:
        raise RuntimeError("Text analysis provider returned no result.")

    parts = candidates[0].get("content", {}).get("parts", [])
    text = "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
    if not text.strip():
        raise RuntimeError("Text analysis provider returned an empty response.")
    return text.strip()


def parse_json_response(text):
    text = re.sub(r"^```(?:json)?\s*", "", text.strip(), flags=re.I)
    text = re.sub(r"\s*```$", "", text.strip())
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start >= 0 and end > start:
            return json.loads(text[start : end + 1])
        raise


def load_image_model():
    global IMAGE_PROCESSOR, IMAGE_MODEL, IMAGE_DEVICE

    if IMAGE_PROCESSOR is not None and IMAGE_MODEL is not None:
        return IMAGE_PROCESSOR, IMAGE_MODEL, IMAGE_DEVICE

    with IMAGE_MODEL_LOCK:
        if IMAGE_PROCESSOR is not None and IMAGE_MODEL is not None:
            return IMAGE_PROCESSOR, IMAGE_MODEL, IMAGE_DEVICE
        if not local_image_model_ready():
            raise FileNotFoundError(
                "The local image model is missing required files. "
                "Run `python download_model.py` from the backend directory."
            )

        try:
            import torch
            from transformers import AutoImageProcessor, AutoModelForImageClassification
        except ImportError as exc:
            raise RuntimeError(
                "Image-model dependencies are missing. Install backend/requirements.txt first."
            ) from exc

        try:
            processor = AutoImageProcessor.from_pretrained(
                str(config.IMAGE_MODEL_DIR),
                local_files_only=True,
                use_fast=False,
            )
            model = AutoModelForImageClassification.from_pretrained(
                str(config.IMAGE_MODEL_DIR),
                local_files_only=True,
                device_map="auto",
            )
            model.eval()
        except (OSError, ValueError) as exc:
            raise RuntimeError(
                f"Could not load the local image model from {config.IMAGE_MODEL_DIR}: {exc}"
            ) from exc

        IMAGE_PROCESSOR = processor
        IMAGE_MODEL = model
        IMAGE_DEVICE = model.device
        return processor, model, IMAGE_DEVICE


def classify_image(content: bytes):
    try:
        with Image.open(io.BytesIO(content)) as source:
            image = source.convert("RGB")
    except (UnidentifiedImageError, OSError) as exc:
        return jsonify({"error": f"Could not read the image: {exc}"}), 400

    try:
        import torch

        processor, model, device = load_image_model()
        inputs = processor(images=image, return_tensors="pt")
        inputs = {name: tensor.to(device) for name, tensor in inputs.items()}
        with torch.inference_mode():
            probabilities = torch.softmax(model(**inputs).logits, dim=-1)[0]

        labels = model.config.id2label
        items = [
            {
                "label": str(labels.get(index, labels.get(str(index), f"label_{index}"))),
                "score": float(probabilities[index].item()),
            }
            for index in range(len(probabilities))
        ]
        ai = next(
            (item for item in items if any(
                key in item["label"].lower()
                for key in ("ai", "fake", "artificial", "synthetic", "generated")
            )),
            None,
        )
        human = next(
            (item for item in items if any(
                key in item["label"].lower()
                for key in ("human", "real", "authentic", "natural")
            )),
            None,
        )
        if ai is None or human is None:
            return jsonify({
                "error": "Local image model returned unrecognized labels.",
                "items": items,
            }), 502

        ai_pct = ai["score"] * 100
        human_pct = human["score"] * 100
        synthetic = ai["score"] >= human["score"]
        return jsonify({
            "items": items,
            "aiPercent": round(ai_pct, 1),
            "humanPercent": round(human_pct, 1),
            "synthetic": synthetic,
            "verdict": "AI-Generated Image" if synthetic else "Human-Created / Real",
        })
    except FileNotFoundError as exc:
        return jsonify({"error": str(exc)}), 503
    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 500
    except Exception:
        app.logger.exception("Unexpected local image-classification failure")
        return jsonify({"error": "Image classification failed. Check the backend log for details."}), 500


def validate_public_image_url(url: str) -> str:
    """Reject local/private destinations before the backend fetches an image URL."""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid public http(s) image URL.")
    if parsed.username or parsed.password:
        raise ValueError("Image URLs cannot include login credentials.")
    try:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError as exc:
        raise ValueError("Image URL has an invalid port.") from exc
    if port not in (80, 443):
        raise ValueError("Image URLs may use only ports 80 or 443.")

    hostname = parsed.hostname.rstrip(".").lower()
    if hostname in ("localhost",) or hostname.endswith((".localhost", ".local", ".internal")):
        raise ValueError("Local and private network image URLs are not allowed.")
    try:
        addresses = {
            ipaddress.ip_address(result[4][0].split("%", 1)[0])
            for result in socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        }
    except (OSError, ValueError) as exc:
        raise ValueError("Could not resolve the image host.") from exc
    if not addresses or any(not address.is_global for address in addresses):
        raise ValueError("Local and private network image URLs are not allowed.")
    return url


def fetch_public_image(url: str) -> bytes:
    max_bytes = 15 * 1024 * 1024
    current_url = url
    for _ in range(6):
        current_url = validate_public_image_url(current_url)
        with SESSION.get(
            current_url,
            timeout=config.REQUEST_TIMEOUT,
            stream=True,
            allow_redirects=False,
        ) as response:
            if response.is_redirect:
                location = response.headers.get("Location")
                if not location:
                    raise ValueError("Image URL returned an invalid redirect.")
                current_url = urljoin(current_url, location)
                continue
            response.raise_for_status()
            content_type = response.headers.get("Content-Type", "application/octet-stream")
            content_type = content_type.split(";", 1)[0].strip().lower()
            if not content_type.startswith("image/"):
                raise ValueError("The URL did not return an image.")
            content_length = response.headers.get("Content-Length")
            if content_length:
                try:
                    declared_size = int(content_length)
                except ValueError as exc:
                    raise ValueError("Image response had an invalid content length.") from exc
                if declared_size > max_bytes:
                    raise ValueError("Image is larger than 15 MB.")
            content = bytearray()
            for chunk in response.iter_content(chunk_size=64 * 1024):
                if not chunk:
                    continue
                content.extend(chunk)
                if len(content) > max_bytes:
                    raise ValueError("Image is larger than 15 MB.")
            return bytes(content)
    raise ValueError("Image URL redirected too many times.")

@app.get("/")
def index():
    return render_template("index.html")


@app.get("/extension/<path:filename>")
def extension_file(filename):
    return send_from_directory(EXTENSION_DIR, filename)


@app.post("/api/scan")
def api_scan():
    try:
        body = request.get_json(silent=True) or {}
        domain = clean_domain(body.get("target", ""))
        if not domain:
            raise ValueError("Target is required.")
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400

    dns, vt, rdap = fetch_dns(domain), fetch_vt(domain), fetch_rdap(domain)
    report = calculate_report(domain, dns, vt, rdap)
    report["summary"] = local_scan_summary(report)

    try:
        evidence = {
            "domain": domain,
            "score": report["totalScore"],
            "verdict": report["verdict"],
            "score_explanation": report["scoreExplanation"],
            "metrics": report["metrics"],
            "virustotal_stats": (vt or {}).get("data", {}).get("attributes", {}).get("last_analysis_stats", {}),
            "dns_answers": (dns or {}).get("Answer", [])[:12],
            "rdap_events": (rdap or {}).get("events", [])[:12],
        }
        prompt = f"""You are a defensive website-security analyst.
Analyze ONLY the evidence below for {domain}; do not invent facts or imply that the score is a probability.
Explain in plain language what the score means, its severity band, and which available signals raised or lowered it.
Explicitly distinguish negative findings from missing or unavailable evidence. Mention the score weights and that
the separate scam/phishing composite is derived from those signals and is not counted again. Be concrete about what the user
should verify or do next. Do not call the domain safe based only on a high score or clean vendor results.
Return concise JSON with exactly these keys:
{{"summary":"overall interpretation tied to this score and evidence","score_explanation":"what this exact score means and how concerning it is","observations":["observed evidence"],"risk_factors":["supported concerns only"],"limitations":["missing or uncertain evidence"],"next_steps":["specific actions"]}}

Evidence:
{json.dumps(evidence, default=str)}"""
        generated = parse_json_response(provider_text(prompt, 0.15, 1200))
        if not isinstance(generated, dict) or not isinstance(generated.get("summary"), str):
            raise ValueError("Gemini returned an invalid summary format.")
        local_summary = report["summary"]
        for key in ("observations", "risk_factors", "limitations", "next_steps"):
            if not isinstance(generated.get(key), list):
                generated[key] = local_summary[key]
        if not isinstance(generated.get("score_explanation"), str) or not generated["score_explanation"].strip():
            generated["score_explanation"] = report["scoreExplanation"]
        generated["source"] = "Gemini interpretation"
        report["summary"] = generated
    except Exception:
        # Preserve a score-specific, local explanation when Gemini is unavailable.
        report["summary"]["provider_note"] = (
            "Gemini API key is not configured; showing the local evidence summary."
            if not config.TEXT_API_KEY
            else "Gemini could not generate a summary; showing the local evidence summary."
        )

    return jsonify(report)


@app.post("/api/dorks")
def api_dorks():
    body = request.get_json(silent=True) or {}
    keyword = str(body.get("keyword", "")).strip()
    domain_raw = str(body.get("domain", "")).strip()
    if not keyword:
        return jsonify({"error": "Keyword is required."}), 400

    try:
        domain = clean_domain(domain_raw) if domain_raw else ""
        prompt = f"""Generate defensive Google search queries for authorized OSINT/security auditing.

Keyword/asset/technology: {keyword}
Target domain: {domain or 'none'}

Create 5 practical queries for accidental public exposure, documentation,
test artifacts, directories, metadata, or configuration mistakes.
Never search for passwords, private personal data, authentication tokens, or exploit instructions.
If a domain is supplied, scope every query with site:{domain}.
Return ONLY JSON:
{{"queries":[{{"title":"short title","description":"one sentence","query":"complete Google query"}}]}}"""
        parsed = parse_json_response(provider_text(prompt, 0.15, 1000))
        if not isinstance(parsed, dict) or not isinstance(parsed.get("queries"), list):
            raise ValueError("Gemini returned an invalid query format.")

        queries = []
        seen = set()
        for item in parsed["queries"]:
            if not isinstance(item, dict):
                continue
            query = str(item.get("query", "")).strip()
            if not query or len(query) > 500:
                continue
            if re.search(
                r"\b(password|passwd|credentials?|secret|api[_-]?key|token|exploit|payload|id_rsa|private[_-]?key|access[_-]?key)\b|\.env\b",
                query,
                re.I,
            ):
                continue
            if domain:
                query = re.sub(r"(?i)(?<![a-z0-9_])site:\s*\S+", "", query).strip()
                query = f"site:{domain} {query}".strip()
            dedupe_key = query.casefold()
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            queries.append({
                "title": str(item.get("title", "Audit query"))[:100],
                "description": str(item.get("description", "Defensive search suggestion."))[:300],
                "query": query,
            })
            if len(queries) == 8:
                break
        if not queries:
            raise ValueError("Gemini did not return any safe, usable audit queries.")
        return jsonify({"queries": queries, "source": "Gemini"})
    except RuntimeError as exc:
        status_code = 503 if "API key is not configured" in str(exc) else 502
        return jsonify({"error": str(exc)}), status_code
    except Exception as exc:
        return jsonify({"error": str(exc)}), 502


@app.post("/api/image")
def api_image():
    if "image" not in request.files:
        return jsonify({"error": "Upload an image."}), 400
    image = request.files["image"]
    content = image.read()
    return classify_image(content)


@app.post("/api/image-url")
def api_image_url():
    url = str((request.get_json(silent=True) or {}).get("url", "")).strip()
    if not re.match(r"^https?://", url, re.I):
        return jsonify({"error": "Enter a valid http(s) image URL."}), 400
    try:
        return classify_image(fetch_public_image(url))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Image request failed: {exc}"}), 502


@app.post("/api/image-base64")
def api_image_base64():
    body = request.get_json(silent=True) or {}
    data_url = str(body.get("dataUrl", ""))
    match = re.match(r"^data:(image/[^;]+);base64,(.+)$", data_url, re.I | re.S)
    if not match:
        return jsonify({"error": "Invalid image data."}), 400
    try:
        content = base64.b64decode(match.group(2), validate=True)
    except Exception:
        return jsonify({"error": "Invalid image encoding."}), 400
    if len(content) > 15 * 1024 * 1024:
        return jsonify({"error": "Image is larger than 15 MB."}), 400
    return classify_image(content)


@app.get("/health")
def health():
    return jsonify({
        "ok": True,
        "text_model": config.TEXT_MODEL,
        "image_model": config.IMAGE_MODEL_REPO,
        "image_model_local": local_image_model_ready(),
    })


if __name__ == "__main__":
    app.run(host=config.HOST, port=config.PORT, debug=False)
