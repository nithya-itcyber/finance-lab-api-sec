from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
import html
import re
from typing import Literal

import bcrypt
from fastapi import Depends, FastAPI, HTTPException, Path, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from pydantic import BaseModel, ConfigDict, Field, field_validator
import pymysql

import config
import depot

_debug_actif = getattr(config, "DEBUG", False)

app = FastAPI(
    title="Finance Lab API",
    version="1.0.0",
    docs_url="/docs" if _debug_actif else None,
    redoc_url="/redoc" if _debug_actif else None,
    openapi_url="/openapi.json" if _debug_actif else None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=getattr(config, "CORS_ORIGINS", ["http://127.0.0.1:8000", "http://localhost:8000"]),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)

bearer_scheme = HTTPBearer(auto_error=False)

LOGIN_PATTERN = re.compile(r"^[A-Za-z0-9._-]{3,50}$")
PHONE_PATTERN = re.compile(r"^[0-9 +]{4,20}$")
EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")
BCRYPT_PREFIXES = ("$2a$", "$2b$", "$2y$")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginRequest(StrictModel):
    login: str = Field(..., min_length=3, max_length=50)
    mot_de_passe: str = Field(..., min_length=1, max_length=100)

    @field_validator("login")
    @classmethod
    def valider_login(cls, value: str) -> str:
        if not LOGIN_PATTERN.fullmatch(value):
            raise ValueError("Le login doit contenir entre 3 et 50 caractères (lettres, chiffres, ., _, -)")
        return value


class CreationUtilisateurRequest(StrictModel):
    login: str = Field(..., min_length=3, max_length=50)
    mot_de_passe: str = Field(..., min_length=8, max_length=100)
    role: Literal["lecteur", "gestionnaire", "admin"]

    @field_validator("login")
    @classmethod
    def valider_login(cls, value: str) -> str:
        if not LOGIN_PATTERN.fullmatch(value):
            raise ValueError("Le login doit contenir entre 3 et 50 caractères (lettres, chiffres, ., _, -)")
        return value


class ClientPayload(StrictModel):
    nom: str = Field(..., min_length=1, max_length=80)
    prenom: str = Field(..., min_length=1, max_length=80)
    email: str = Field(..., min_length=5, max_length=120)
    telephone: str = Field(..., min_length=4, max_length=20)

    @field_validator("email")
    @classmethod
    def valider_email(cls, value: str) -> str:
        if len(value) > 120 or not EMAIL_PATTERN.fullmatch(value):
            raise ValueError("Adresse email invalide")
        return value.lower()

    @field_validator("telephone")
    @classmethod
    def valider_telephone(cls, value: str) -> str:
        if not PHONE_PATTERN.fullmatch(value):
            raise ValueError("Numéro de téléphone invalide")
        return value


class VirementRequest(StrictModel):
    source: int = Field(..., gt=0)
    destination: int = Field(..., gt=0)
    montant: Decimal = Field(..., gt=0, le=Decimal("10000.00"))

    @field_validator("montant")
    @classmethod
    def valider_decimales(cls, value: Decimal) -> Decimal:
        normalized = value.normalize()
        exponent = normalized.as_tuple().exponent
        if isinstance(exponent, int) and exponent < -2:
            raise ValueError("Le montant ne peut pas avoir plus de 2 décimales")
        return value


def hacher_mot_de_passe(mot_de_passe: str) -> str:
    hashed = bcrypt.hashpw(mot_de_passe.encode("utf-8"), bcrypt.gensalt())
    return hashed.decode("utf-8")


def verifier_mot_de_passe(mot_de_passe: str, hash_stocke: str | None) -> bool:
    if not hash_stocke or not hash_stocke.startswith(BCRYPT_PREFIXES):
        return False
    try:
        return bcrypt.checkpw(mot_de_passe.encode("utf-8"), hash_stocke.encode("utf-8"))
    except ValueError:
        return False


def creer_token_acces(utilisateur: dict) -> str:
    maintenant = datetime.now(timezone.utc)
    expiration = maintenant + timedelta(minutes=getattr(config, "JWT_EXPIRE_MINUTES", 15))
    payload = {
        "sub": str(utilisateur["id"]),
        "login": utilisateur["login"],
        "role": utilisateur["role"],
        "iat": int(maintenant.timestamp()),
        "exp": int(expiration.timestamp()),
    }
    return jwt.encode(
        payload,
        config.JWT_SECRET_KEY,
        algorithm=getattr(config, "JWT_ALGORITHM", "HS256"),
    )


def db_kwargs_pour_role(role: str | None) -> dict:
    creds_map = getattr(config, "DB_ROLE_CREDENTIALS", {})
    if role and role in creds_map:
        db_user, db_pass = creds_map[role]
        return {"db_user": db_user, "db_password": db_pass}
    return {
        "db_user": getattr(config, "DB_USER", "fl_lecteur"),
        "db_password": getattr(config, "DB_PASSWORD", ""),
    }


def get_utilisateur_courant(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Authentification requise")

    try:
        payload = jwt.decode(
            credentials.credentials,
            config.JWT_SECRET_KEY,
            algorithms=[getattr(config, "JWT_ALGORITHM", "HS256")],
        )
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(status_code=401, detail="Jeton expiré") from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=401, detail="Jeton invalide") from exc

    role = payload.get("role")
    login = payload.get("login")
    if not login or role not in {"lecteur", "gestionnaire", "admin"}:
        raise HTTPException(status_code=401, detail="Jeton incomplet")

    return {
        "id": payload.get("sub"),
        "login": login,
        "role": role,
    }


def exiger_roles(*roles_autorises: str):
    def dependance(utilisateur: dict = Depends(get_utilisateur_courant)) -> dict:
        if utilisateur["role"] not in roles_autorises:
            raise HTTPException(status_code=403, detail="Privilèges insuffisants pour cette action")
        return utilisateur

    return dependance


@app.exception_handler(depot.ErreurVirement)
async def gerer_erreur_virement(request, exc: depot.ErreurVirement):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})


@app.exception_handler(Exception)
async def erreur_globale(request, exc: Exception):
    if getattr(config, "DEBUG", False):
        raise exc
    return JSONResponse(status_code=500, content={"detail": "Erreur interne du serveur"})


@app.get("/")
def racine():
    return {"message": "Finance Lab API opérationnelle"}


def _executer_login(payload: LoginRequest):
    # Lookup uses the lecteur DB account before a session role is established
    utilisateur = depot.trouver_utilisateur_par_login(payload.login, **db_kwargs_pour_role("lecteur"))
    if not utilisateur or not verifier_mot_de_passe(payload.mot_de_passe, utilisateur.get("mot_de_passe")):
        raise HTTPException(status_code=401, detail="Identifiants invalides")

    token = creer_token_acces(utilisateur)
    return {
        "access_token": token,
        "token_type": "bearer",
        "id": utilisateur["id"],
        "login": utilisateur["login"],
        "role": utilisateur["role"],
    }


@app.post("/auth/login")
def login(payload: LoginRequest):
    return _executer_login(payload)


@app.post("/login")
def login_racine(payload: LoginRequest):
    return _executer_login(payload)


@app.get("/utilisateurs")
def utilisateurs(utilisateur: dict = Depends(exiger_roles("admin"))):
    return depot.lister_utilisateurs(**db_kwargs_pour_role(utilisateur["role"]))


@app.post("/utilisateurs", status_code=201)
def creer_utilisateur(
    payload: CreationUtilisateurRequest,
    utilisateur: dict = Depends(exiger_roles("admin")),
):
    db_kw = db_kwargs_pour_role(utilisateur["role"])
    if depot.trouver_utilisateur_par_login(payload.login, **db_kw):
        raise HTTPException(status_code=409, detail="Ce login existe déjà")
    mot_de_passe_hash = hacher_mot_de_passe(payload.mot_de_passe)
    user_id = depot.creer_utilisateur(payload.login, mot_de_passe_hash, payload.role, **db_kw)
    return {"id": user_id, "login": payload.login, "role": payload.role}


@app.get("/clients")
def clients(
    nom: str | None = Query(default=None, max_length=80),
    utilisateur: dict = Depends(exiger_roles("lecteur", "gestionnaire", "admin")),
):
    return depot.lister_clients(nom, **db_kwargs_pour_role(utilisateur["role"]))


@app.get("/clients/{id_client}")
def detail_client(
    id_client: int = Path(..., gt=0),
    utilisateur: dict = Depends(exiger_roles("lecteur", "gestionnaire", "admin")),
):
    client = depot.trouver_client(id_client, **db_kwargs_pour_role(utilisateur["role"]))
    if not client:
        raise HTTPException(status_code=404, detail="Client introuvable")
    return client


@app.get("/clients/{id_client}/fiche", response_class=HTMLResponse)
def fiche_client_html(
    id_client: int = Path(..., gt=0),
    utilisateur: dict = Depends(exiger_roles("lecteur", "gestionnaire", "admin")),
):
    client = depot.trouver_client(id_client, **db_kwargs_pour_role(utilisateur["role"]))
    if not client:
        raise HTTPException(status_code=404, detail="Client introuvable")

    nom_safe = html.escape(str(client["nom"]), quote=True)
    prenom_safe = html.escape(str(client["prenom"]), quote=True)
    email_safe = html.escape(str(client["email"]), quote=True)
    telephone_safe = html.escape(str(client["telephone"]), quote=True)

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="utf-8" />
  <title>Fiche client #{id_client}</title>
</head>
<body>
  <h1>Fiche client #{id_client}</h1>
  <ul>
    <li><strong>Nom :</strong> {nom_safe}</li>
    <li><strong>Prénom :</strong> {prenom_safe}</li>
    <li><strong>Email :</strong> {email_safe}</li>
    <li><strong>Téléphone :</strong> {telephone_safe}</li>
  </ul>
</body>
</html>"""


@app.post("/clients", status_code=201)
def creer_client(
    payload: ClientPayload,
    utilisateur: dict = Depends(exiger_roles("gestionnaire", "admin")),
):
    try:
        client_id = depot.creer_client(
            payload.nom,
            payload.prenom,
            payload.email,
            payload.telephone,
            **db_kwargs_pour_role(utilisateur["role"]),
        )
    except pymysql.err.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="Conflit lors de la création du client") from exc
    return {"id": client_id, **payload.model_dump()}


@app.put("/clients/{id_client}")
def modifier_client(
    payload: ClientPayload,
    id_client: int = Path(..., gt=0),
    utilisateur: dict = Depends(exiger_roles("gestionnaire", "admin")),
):
    db_kw = db_kwargs_pour_role(utilisateur["role"])
    if not depot.trouver_client(id_client, **db_kw):
        raise HTTPException(status_code=404, detail="Client introuvable")
    try:
        depot.modifier_client(id_client, payload.nom, payload.prenom, payload.email, payload.telephone, **db_kw)
    except pymysql.err.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="Conflit lors de la mise à jour du client") from exc
    return {"id": id_client, **payload.model_dump()}


@app.delete("/clients/{id_client}")
def supprimer_client(
    id_client: int = Path(..., gt=0),
    utilisateur: dict = Depends(exiger_roles("admin")),
):
    db_kw = db_kwargs_pour_role(utilisateur["role"])
    if not depot.trouver_client(id_client, **db_kw):
        raise HTTPException(status_code=404, detail="Client introuvable")
    try:
        depot.supprimer_client(id_client, **db_kw)
    except pymysql.err.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="Impossible de supprimer ce client (comptes associés)") from exc
    return {"message": "Client supprimé", "id": id_client}


@app.get("/comptes")
def comptes(utilisateur: dict = Depends(exiger_roles("lecteur", "gestionnaire", "admin"))):
    rows = depot.lister_comptes(**db_kwargs_pour_role(utilisateur["role"]))
    return [depot.formater_compte(c, utilisateur["role"]) for c in rows]


@app.get("/comptes/{id_compte}")
def detail_compte(
    id_compte: int = Path(..., gt=0),
    utilisateur: dict = Depends(exiger_roles("lecteur", "gestionnaire", "admin")),
):
    compte = depot.trouver_compte(id_compte, **db_kwargs_pour_role(utilisateur["role"]))
    if not compte:
        raise HTTPException(status_code=404, detail="Compte introuvable")
    return depot.formater_compte(compte, utilisateur["role"])


@app.get("/transactions")
def transactions(
    compte_id: int | None = Query(default=None, gt=0),
    utilisateur: dict = Depends(exiger_roles("lecteur", "gestionnaire", "admin")),
):
    return depot.lister_transactions(compte_id, **db_kwargs_pour_role(utilisateur["role"]))


@app.post("/virements")
def effectuer_virement(
    payload: VirementRequest,
    utilisateur: dict = Depends(exiger_roles("gestionnaire", "admin")),
):
    try:
        montant_dec = Decimal(str(payload.montant))
    except InvalidOperation as exc:
        raise HTTPException(status_code=422, detail="Montant invalide") from exc

    depot.virement(
        payload.source,
        payload.destination,
        montant_dec,
        **db_kwargs_pour_role(utilisateur["role"]),
    )
    return {
        "message": "Virement effectué",
        "source": payload.source,
        "destination": payload.destination,
        "montant": str(montant_dec),
    }

