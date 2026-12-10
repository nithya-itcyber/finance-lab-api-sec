# Error Log — Finance Lab Security Hardening & Verification

1. **PowerShell Token String Interpolation (`401 Unauthorized`)**
   * **Symptom:** `urllib.request` returned `HTTP Error 401: Unauthorized` when passing `f'Bearer $lecteurTok'` inside a Python `-c` one-liner.
   * **Cause:** `$lecteurTok` was inside single/Python f-string quotes rather than passed via environment variable or inside a single Python script.
   * **Resolution:** Logged in and queried `/comptes` within a single Python execution block, confirming `200 OK` with masked IBANs for `lucas` (`lecteur`) and full IBANs for `marie` (`gestionnaire`).

2. **Missing Environment Variable in New Shell (`KeyError: 'LECTEUR_TOK'`)**
   * **Symptom:** `KeyError: 'LECTEUR_TOK'` when reading `os.environ['LECTEUR_TOK']`.
   * **Cause:** `$env:LECTEUR_TOK` was not set in that shell invocation.
   * **Resolution:** Consolidated login and endpoint verification into a single self-contained Python snippet.

3. **Database Connection Kwarg Mismatch (`user`/`password` vs `db_user`/`db_password`)**
   * **Symptom:** `db.py`'s `get_connection` expects `db_user` and `db_password` rather than `user` and `password`.
   * **Cause:** Initial helper draft returned `user` and `password` keys.
   * **Resolution:** Updated `db_kwargs_pour_role` in `main.py` to return `db_user` and `db_password`, then verified module imports (`Imports OK: Finance Lab API JWT_EXPIRE_MINUTES: 15`).

4. **Windows Line-Ending (`LF` to `CRLF`) Notices During `git add`**
   * **Symptom:** `warning: in the working copy of '...': LF will be replaced by CRLF the next time Git touches it`.
   * **Cause:** Default Git line-ending conversion on Windows.
   * **Resolution:** Proceeded with `git commit` (`78cb9f8`) and `git push -u origin main`; working tree is clean.
