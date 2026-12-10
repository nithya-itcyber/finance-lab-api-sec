from decimal import Decimal
from db import ecrire, lire, transaction


class ErreurVirement(Exception):
    def __init__(self, message: str, status_code: int = 409):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _echapper_like(valeur: str) -> str:
    return valeur.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# ---------- Utilisateurs ----------
def trouver_utilisateur_par_login(login: str, **conn_kwargs):
    sql = (
        "SELECT id, login, mot_de_passe, role "
        "FROM utilisateurs WHERE login = %s LIMIT 1"
    )
    lignes = lire(sql, (login,), **conn_kwargs)
    return lignes[0] if lignes else None


def creer_utilisateur(login: str, mot_de_passe_hash: str, role: str, **conn_kwargs):
    sql = (
        "INSERT INTO utilisateurs (login, mot_de_passe, role) "
        "VALUES (%s, %s, %s)"
    )
    return ecrire(sql, (login, mot_de_passe_hash, role), **conn_kwargs)


def lister_utilisateurs(**conn_kwargs):
    sql = "SELECT id, login, role FROM utilisateurs ORDER BY id ASC"
    return lire(sql, **conn_kwargs)


# ---------- Clients ----------
def lister_clients(nom: str | None = None, **conn_kwargs):
    if nom:
        motif = f"%{_echapper_like(nom)}%"
        sql = (
            "SELECT id, nom, prenom, email, telephone "
            "FROM clients WHERE nom LIKE %s ESCAPE '\\\\' ORDER BY id ASC"
        )
        return lire(sql, (motif,), **conn_kwargs)

    sql = "SELECT id, nom, prenom, email, telephone FROM clients ORDER BY id ASC"
    return lire(sql, **conn_kwargs)


def trouver_client(id_client: int, **conn_kwargs):
    sql = (
        "SELECT id, nom, prenom, email, telephone "
        "FROM clients WHERE id = %s LIMIT 1"
    )
    lignes = lire(sql, (id_client,), **conn_kwargs)
    return lignes[0] if lignes else None


def creer_client(nom: str, prenom: str, email: str, telephone: str, **conn_kwargs):
    sql = (
        "INSERT INTO clients (nom, prenom, email, telephone) "
        "VALUES (%s, %s, %s, %s)"
    )
    return ecrire(sql, (nom, prenom, email, telephone), **conn_kwargs)


def modifier_client(id_client: int, nom: str, prenom: str, email: str, telephone: str, **conn_kwargs):
    sql = (
        "UPDATE clients SET nom = %s, prenom = %s, email = %s, telephone = %s "
        "WHERE id = %s"
    )
    ecrire(sql, (nom, prenom, email, telephone, id_client), **conn_kwargs)


def supprimer_client(id_client: int, **conn_kwargs):
    sql = "DELETE FROM clients WHERE id = %s"
    ecrire(sql, (id_client,), **conn_kwargs)


# ---------- Comptes et transactions ----------
def lister_comptes(**conn_kwargs):
    sql = "SELECT id, client_id, iban, solde FROM comptes ORDER BY id ASC"
    return lire(sql, **conn_kwargs)


def trouver_compte(id_compte: int, **conn_kwargs):
    sql = (
        "SELECT id, client_id, iban, solde "
        "FROM comptes WHERE id = %s LIMIT 1"
    )
    lignes = lire(sql, (id_compte,), **conn_kwargs)
    return lignes[0] if lignes else None


def lister_transactions(compte_id: int | None = None, **conn_kwargs):
    if compte_id is not None:
        sql = (
            "SELECT id, compte_id, montant, libelle, date_operation "
            "FROM transactions WHERE compte_id = %s ORDER BY date_operation DESC, id DESC"
        )
        return lire(sql, (compte_id,), **conn_kwargs)

    sql = (
        "SELECT id, compte_id, montant, libelle, date_operation "
        "FROM transactions ORDER BY date_operation DESC, id DESC"
    )
    return lire(sql, **conn_kwargs)


def virement(source: int, destination: int, montant: Decimal, **conn_kwargs):
    montant_dec = Decimal(str(montant))

    if source == destination:
        raise ErreurVirement("Les comptes source et destination doivent être différents", status_code=400)
    if montant_dec <= Decimal("0"):
        raise ErreurVirement("Le montant du virement doit être strictement positif", status_code=400)

    with transaction(**conn_kwargs) as cur:
        premier_id, second_id = sorted([source, destination])
        cur.execute(
            "SELECT id, solde FROM comptes WHERE id IN (%s, %s) ORDER BY id ASC FOR UPDATE",
            (premier_id, second_id),
        )
        comptes_verrouilles = {row["id"]: Decimal(str(row["solde"])) for row in cur.fetchall()}

        if source not in comptes_verrouilles:
            raise ErreurVirement("Compte source introuvable", status_code=404)
        if destination not in comptes_verrouilles:
            raise ErreurVirement("Compte destination introuvable", status_code=404)

        solde_source = comptes_verrouilles[source]
        if solde_source < montant_dec:
            raise ErreurVirement("Solde insuffisant pour effectuer le virement", status_code=409)

        cur.execute(
            "UPDATE comptes SET solde = solde - %s WHERE id = %s",
            (montant_dec, source),
        )
        cur.execute(
            "UPDATE comptes SET solde = solde + %s WHERE id = %s",
            (montant_dec, destination),
        )
        cur.execute(
            "INSERT INTO transactions (compte_id, montant, libelle) VALUES (%s, %s, %s)",
            (source, -montant_dec, "Virement émis"),
        )
        cur.execute(
            "INSERT INTO transactions (compte_id, montant, libelle) VALUES (%s, %s, %s)",
            (destination, montant_dec, "Virement reçu"),
        )

def masquer_iban(iban: str | None) -> str | None:
    if not iban:
        return iban
    s = str(iban).strip()
    if len(s) <= 8:
        return "*" * len(s)
    return f"{s[:4]}{'*' * (len(s) - 8)}{s[-4:]}"


def formater_compte(compte: dict, role: str) -> dict:
    copie = dict(compte)
    if role == "lecteur" and "iban" in copie:
        copie["iban"] = masquer_iban(copie["iban"])
    return copie
