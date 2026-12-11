# Security Audit Report — Finance Lab API

* **Repository:** `https://github.com/nithya-itcyber/finance-lab-api-sec` (`main`)
* **Environment:** FastAPI + MariaDB (`sup-nithya` at `192.168.11.143`), verified locally on Windows (`http://127.0.0.1:8000`)

## Findings (Ordered by Severity)

* **Finding 1 — SQL Injection via Unparameterized Queries & Dynamic Input**
  * **Route / composant:** `depot.py` and `main.py` (search, filter, lookup, and write queries)
  * **Description:** User-supplied search, filter, sort, and lookup values were concatenated or formatted directly into SQL query strings instead of using parameterized statements, and `LIKE` wildcards were unescaped.
  * **Proof:** Sending SQL metacharacters or injection payloads in search/filter/ID parameters (e.g., `GET /clients?recherche=' OR '1'='1` or malformed IDs) manipulated the resulting SQL query execution.
  * **Impact:** An attacker could bypass query filters, extract unauthorized rows from the database, or alter financial records.
  * **Severity:** High — Direct manipulation of SQL queries exposing confidential client, account, and transaction data.
  * **OWASP category:** A03:2021 — Injection
  * **Fix:** Replaced string formatting and concatenation with parameterized queries (`%s`), escaped SQL `LIKE` wildcards (`%`, `_`, `\`), and enforced strict Pydantic input types and bounds (commit `90e7e04` and commit `119e8fd`).

* **Finding 2 — Broken Access Control & Missing Role Enforcement**
  * **Route / composant:** `main.py` (`GET /clients`, `POST /clients`, `PUT /clients/{id}`, `DELETE /clients/{id}`, `GET /comptes`, `POST /virements`, and `/utilisateurs` endpoints)
  * **Description:** Protected routes did not consistently verify JWT bearer tokens (`401` on missing, invalid, or expired tokens) or enforce role-based permissions (`403` when insufficient privileges) across `lecteur`, `gestionnaire`, and `admin`.
  * **Proof:** Calling `GET http://127.0.0.1:8000/clients` without an `Authorization` header, calling `POST /clients` with a `lecteur` (`lucas`) token, or calling `GET /utilisateurs` with a `gestionnaire` (`marie`) token.
  * **Impact:** Unauthenticated callers could access protected endpoints, read-only `lecteur` users could create or modify records, and `gestionnaire` users could access user administration or delete records.
  * **Severity:** High — Unauthorized access and privilege escalation across financial and user management endpoints.
  * **OWASP category:** A01:2021 — Broken Access Control
  * **Fix:** Enforced JWT bearer authentication (`401` on missing/invalid/expired tokens) and explicit per-endpoint role checks (`403` on unauthorized roles), restricting `lecteur` to read-only routes, `gestionnaire` to client/transfer operations, and `admin` to user administration and deletion (commit `78cb9f8`).

* **Finding 3 — Over-Privileged Database Connection & Missing Per-Role Isolation**
  * **Route / composant:** `config.py`, `db.py`, `depot.py`, `main.py` (`db_kwargs_pour_role`), and `create_db_users.sql`
  * **Description:** The API connected to MariaDB using a single shared or overly privileged database account regardless of the authenticated application user's role, violating the principle of least privilege.
  * **Proof:** Inspecting database connection parameters and MariaDB grants showed that read-only (`lecteur`) requests ran under a database user with write/DDL privileges on `clients`, `comptes`, `transactions`, and `utilisateurs`.
  * **Impact:** Any query flaw or compromise during a low-privilege session could read or modify restricted tables such as `utilisateurs`.
  * **Severity:** High — Lack of database-level privilege separation across application roles.
  * **OWASP category:** A01:2021 — Broken Access Control / A04:2021 — Insecure Design
  * **Fix:** Created dedicated MariaDB accounts (`fl_lecteur`, `fl_gestionnaire`, `fl_admin`) with least-privilege table grants in `create_db_users.sql` and routed database connections dynamically by role via `db_kwargs_pour_role` (commit `78cb9f8`).

* **Finding 4 — Sensitive Data Exposure (Unmasked IBANs & Verbose Errors)**
  * **Route / composant:** `depot.py` (`masquer_iban`, `formater_compte`) and `main.py` (`GET /comptes`, `GET /comptes/{id_compte}`, global exception handler)
  * **Description:** Account endpoints returned complete unmasked IBANs to `lecteur` users, and unhandled exceptions risked exposing internal tracebacks, SQL errors, or environment details when debug behavior was active.
  * **Proof:** Authenticating as `lucas` (`lecteur`) via `POST /login` and requesting `GET http://127.0.0.1:8000/comptes` returned full IBAN strings instead of masked values, and unhandled errors exposed internal details.
  * **Impact:** Read-only `lecteur` users could view full customer IBANs, and error responses could reveal internal architecture or database details to attackers.
  * **Severity:** Medium — Exposure of sensitive banking identifiers to read-only roles and potential internal error leakage.
  * **OWASP category:** A02:2021 — Cryptographic Failures / A04:2021 — Insecure Design
  * **Fix:** Added `masquer_iban` and `formater_compte` so `lecteur` sees only the first 4 and last 4 characters of IBANs while `gestionnaire` and `admin` see full IBANs, and configured generic `500` error responses when `DEBUG` is false (commit `78cb9f8`).

* **Finding 5 — Weak Token Lifetime / Secret & Missing Explicit CORS Allowlist**
  * **Route / composant:** `config.py` and `main.py`
  * **Description:** JWT access tokens lacked a short 15-minute expiration window, secrets needed strict externalization from version control, and `CORSMiddleware` lacked an explicit allowlist of permitted origins.
  * **Proof:** Inspecting token configuration and middleware settings prior to hardening showed no 15-minute token TTL enforcement and no explicit `CORS_ORIGINS` allowlist.
  * **Impact:** Captured JWT tokens remained valid longer than necessary, and unrestricted cross-origin requests increased browser-based attack surface.
  * **Severity:** Medium — Extended token replay window and overly permissive cross-origin configuration.
  * **OWASP category:** A05:2021 — Security Misconfiguration / A07:2021 — Identification and Authentication Failures
  * **Fix:** Enforced `JWT_EXPIRE_MINUTES=15`, required a strong `JWT_SECRET_KEY` from `.env` (with `.env` ignored via `.gitignore` in commit `e41f4e0` and `.env.example` provided), and configured `CORSMiddleware` with explicit origins from `CORS_ORIGINS` (commit `78cb9f8`).

* **Finding 6 — Reflected/Stored HTML Output Risk on Client Sheet Endpoint**
  * **Route / composant:** `main.py` (`GET /clients/{id_client}/fiche`)
  * **Description:** Client fields (`nom`, `prenom`, `email`, `telephone`) were interpolated into the HTML response of the client sheet endpoint without HTML entity escaping.
  * **Proof:** Creating or updating a client with HTML/JavaScript characters (e.g., `<script>alert(1)</script>`) in `nom` and requesting `GET /clients/{id_client}/fiche` rendered raw HTML tags in the response.
  * **Impact:** Malicious JavaScript stored in a client profile could execute in the browser of an authenticated user viewing the client sheet (Stored XSS).
  * **Severity:** Low — Client-side script injection mitigated by strict input validation and HTML output escaping.
  * **OWASP category:** A03:2021 — Injection
  * **Fix:** Escaped `nom`, `prenom`, `email`, and `telephone` using `html.escape(..., quote=True)` before rendering HTML on `/clients/{id_client}/fiche` (commit `119e8fd`).
