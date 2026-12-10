# Security Audit Report — Finance Lab API

* **Finding 1 — SQL Injection via Unparameterized Queries & Dynamic Input**
  * **Severity:** High
  * **OWASP Top 10 Mapping:** A03:2021 — Injection
  * **Affected Component:** `depot.py` and `main.py` (search, filter, lookup, and write queries)
  * **Impact:** Allowed attackers to manipulate SQL query logic, read unauthorized database rows, or alter data.
  * **Remediation:** Replaced string formatting/concatenation with parameterized queries (`%s`), escaped SQL `LIKE` wildcards (`%`, `_`, `\`), and enforced strict Pydantic input types and bounds.
  * **Verification Status:** Remediated and verified via parameterized queries and API tests.

* **Finding 2 — Broken Access Control & Missing Role Enforcement**
  * **Severity:** High
  * **OWASP Top 10 Mapping:** A01:2021 — Broken Access Control
  * **Affected Component:** `main.py` (user management, client CRUD, account reads, and transfer endpoints)
  * **Impact:** Permitted unauthorized role escalation or execution of privileged operations (`admin` and `gestionnaire` actions) by lower-privilege or unauthenticated callers.
  * **Remediation:** Enforced JWT bearer authentication (`401` on missing, invalid, or expired tokens) and explicit per-endpoint role checks (`403` when unauthorized), restricting `lecteur` to read-only access, `gestionnaire` to client/transfer operations, and `admin` to user administration and client deletion.
  * **Verification Status:** Remediated and verified across `lecteur`, `gestionnaire`, and `admin` roles.

* **Finding 3 — Over-Privileged Database Connection & Missing Per-Role Isolation**
  * **Severity:** High
  * **OWASP Top 10 Mapping:** A01:2021 — Broken Access Control / A04:2021 — Insecure Design
  * **Affected Component:** `config.py`, `db.py`, `depot.py`, `main.py`, and `create_db_users.sql`
  * **Impact:** Used a shared or overly broad database identity instead of least-privilege database credentials per application role.
  * **Remediation:** Created dedicated MariaDB accounts (`fl_lecteur`, `fl_gestionnaire`, `fl_admin`) with least-privilege grants in `create_db_users.sql` and routed connections dynamically based on the authenticated user's role.
  * **Verification Status:** Remediated and verified with per-role connection arguments.

* **Finding 4 — Sensitive Data Exposure (Unmasked IBANs & Verbose Errors)**
  * **Severity:** Medium
  * **OWASP Top 10 Mapping:** A02:2021 — Cryptographic Failures / A04:2021 — Insecure Design
  * **Affected Component:** `depot.py` (`masquer_iban`, `formater_compte`) and `main.py` (`GET /comptes`, `GET /comptes/{id_compte}`, global exception handler)
  * **Impact:** Exposed full IBAN numbers to `lecteur` users and risked leaking internal stack/error details on unhandled exceptions.
  * **Remediation:** Masked IBANs for `lecteur` so only the first 4 and last 4 characters are visible while preserving full IBAN visibility for `gestionnaire` and `admin`, and returned generic `500` responses when `DEBUG` is false.
  * **Verification Status:** Remediated and verified with `lecteur` (`lucas`) and `gestionnaire` (`marie`) responses.

* **Finding 5 — Weak Token Lifetime / Secret & Missing Explicit CORS Allowlist**
  * **Severity:** Medium
  * **OWASP Top 10 Mapping:** A05:2021 — Security Misconfiguration / A07:2021 — Identification and Authentication Failures
  * **Affected Component:** `config.py` and `main.py`
  * **Impact:** Long-lived tokens increased replay exposure window, and missing explicit CORS origins left browser cross-origin policy unspecified.
  * **Remediation:** Enforced a 15-minute default JWT expiration (`JWT_EXPIRE_MINUTES=15`), required a strong `JWT_SECRET_KEY` from environment/`.env`, and configured `CORSMiddleware` with explicit allowed origins from `CORS_ORIGINS`.
  * **Verification Status:** Remediated and verified (`JWT_EXPIRE_MINUTES: 15`).

* **Finding 6 — Reflected/Stored HTML Output Risk on Client Sheet Endpoint**
  * **Severity:** Low
  * **OWASP Top 10 Mapping:** A03:2021 — Injection (Cross-Site Scripting)
  * **Affected Component:** `main.py` (`GET /clients/{id_client}/fiche`)
  * **Impact:** Special HTML characters in client fields could break HTML structure or execute scripts if rendered unescaped in a browser.
  * **Remediation:** Escaped `nom`, `prenom`, `email`, and `telephone` using `html.escape(..., quote=True)` prior to rendering HTML.
  * **Verification Status:** Remediated and verified.
