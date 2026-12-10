# Pull Request Description — Finance Lab API Security Hardening

## Summary of Changes
* Enforced 15-minute JWT access token expiration (`JWT_EXPIRE_MINUTES=15`), `HS256` signing, strong `JWT_SECRET_KEY` validation, and generic `401` authentication error responses.
* Implemented role-based access control (`lecteur`, `gestionnaire`, `admin`) returning `401` when unauthenticated and `403` on unauthorized role actions, plus `/login` and `/auth/login` support.
* Added `masquer_iban` and `formater_compte` in `depot.py` so `lecteur` only sees the first 4 and last 4 characters of IBANs while `gestionnaire` and `admin` see full IBANs.
* Wired per-role database credentials (`fl_lecteur`, `fl_gestionnaire`, `fl_admin`) via `db_kwargs_pour_role` and `create_db_users.sql`.
* Enforced parameterized SQL queries, escaped `LIKE` wildcards, atomic `SELECT ... FOR UPDATE` transfers (`400`/`404`/`409`/`422`), strict Pydantic models (`extra="forbid"`), HTML escaping on `/clients/{id}/fiche`, explicit `CORSMiddleware` allowlist, and `.env.example`.

## Verification
* Verified clean module imports and `JWT_EXPIRE_MINUTES: 15`.
* Verified live `/login` and `/comptes` responses for `lucas` (`lecteur` -> masked IBAN) and `marie` (`gestionnaire` -> full IBAN).
* Pushed commits through `78cb9f8` to `origin/main` while keeping `.env` and `venv/` untracked/ignored.
