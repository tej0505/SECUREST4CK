import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def env_int(name, default):
    try:
        return int(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


TEXT_API_KEY = os.getenv("TEXT_API_KEY", "").strip()
VT_API_KEY = os.getenv("VT_API_KEY", "").strip()

TEXT_MODEL = os.getenv("TEXT_MODEL", "gemini-2.0-flash")

IMAGE_MODEL_REPO = os.getenv(
    "IMAGE_MODEL_REPO",
    "dima806/ai_vs_human_generated_image_detection",
)

IMAGE_MODEL_DIR = Path(
    os.getenv(
        "IMAGE_MODEL_DIR",
        str(BASE_DIR / "models" / "ai_vs_human_generated_image_detection"),
    )
).expanduser()

if not IMAGE_MODEL_DIR.is_absolute():
    IMAGE_MODEL_DIR = (BASE_DIR / IMAGE_MODEL_DIR).resolve()

REQUEST_TIMEOUT = env_int("REQUEST_TIMEOUT", 15)
HOST = os.getenv("HOST", "127.0.0.1")
PORT = env_int("PORT", 5000)
