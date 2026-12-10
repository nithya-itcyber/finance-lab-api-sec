import os
from pathlib import Path


def _charger_dotenv(chemin: Path) -> None:
    if not chemin.is_file():
        return
    for ligne in chemin.read_text(encoding="utf-8").splitlines():
        ligne = ligne.strip()
        if not ligne or ligne.startswith("#") or "=" not in ligne:
            continue
        cle, valeur = ligne.split("=", 1)
        cle = cle.strip()
        valeur = valeur.strip().strip('"').strip("'")
        if cle and cle not in os.environ:
            os.environ[cle] = valeur


_charger_dotenv(Path(__file__).resolve().parent / ".env")


def _parse_bool(valeur: str | None, defaut: bool = False) -> bool:
    if valeur is None:
        return defaut
    return valeur.strip().lower() in {"1", "true", "yes", "on"}


def _parse_origins(valeur: str | None) -> list[str]:
    if not valeur:
        return ["http://127.0.0.1:8000", "http://localhost:8000"]
    return [o.strip() for o in valeur.split(",") if o.strip()]


DB_HOST = os.getenv("DB_HOST", "192.168.11.143")
DB_PORT = int(os.getenv("DB_PORT", "3306"))
DB_NAME = os.getenv("DB_NAME", "finance_lab")

# Fallback / default credentials + per-role credentials
DB_USER = os.getenv("DB_USER", "fl_lecteur")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")

DB_ROLE_CREDENTIALS = {
    "lecteur": (
        os.getenv("DB_USER_LECTEUR", "fl_lecteur"),
        os.getenv("DB_PASS_LECTEUR", DB_PASSWORD),
    ),
    "gestionnaire": (
        os.getenv("DB_USER_GESTIONNAIRE", "fl_gestionnaire"),
        os.getenv("DB_PASS_GESTIONNAIRE", DB_PASSWORD),
    ),
    "admin": (
        os.getenv("DB_USER_ADMIN", "fl_admin"),
        os.getenv("DB_PASS_ADMIN", DB_PASSWORD),
    ),
}

DEBUG = _parse_bool(os.getenv("DEBUG"), defaut=False)
CORS_ORIGINS = _parse_origins(os.getenv("CORS_ORIGINS"))

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "")
if not JWT_SECRET_KEY or JWT_SECRET_KEY == "change-this-secret-key-for-finance-lab-2026":
    raise RuntimeError("JWT_SECRET_KEY doit être défini avec une valeur aléatoire forte dans l'environnement ou .env")

JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "15"))
