# Audit of CanteenCard

## Group

| Name | GitHub login |
|---|---|
|  |  |
|  |  |
|  |  |

## Findings

One row per flaw. Every row needs an attack that **you ran yourself** on your own laptop.

| # | Flaw | Where (file and function, or URL) | How to attack (exact steps or command) | What the attacker gets | Severity | Fixed? (commit) |
|---|---|---|---|---|---|---|
| example | Name of the flaw | `web/app.py`, function `...` | The command or the steps, so that someone else can repeat it | What you could read, change or run | Critical / High / Medium / Low | `abc1234` or "no" |
| 1 | SQL injection | `web/app.py`, `search` (`/search`) | Before the fix, log in and open `/search?q=' OR 1=1 --`. It returned all users. After the fix, the same request returned `Nobody found`. Normal `/search?q=ali` still returned Alice. Evidence: `evidence/Q1/sql-injection-before.png`, `evidence/Q1/sql-injection-after.png`, and `evidence/Q1/normal-search-after-fix.png`. | Read search results outside the intended query and potentially receive internal SQL details through database errors. | High | 370c8c4 |
| 2 | IDOR / unauthorized receipt access | `web/app.py`, `api_receipt` (`/api/receipt/<id>`) | Log in as `alice` and open `/api/receipt/1`. Before the fix, it returned Bob and Carol's receipt (`evidence/Q2/receipt-1-before.png`). Open `/api/receipt/3` to check Alice's own receipt (`evidence/Q2/receipt-3-before.png`). After the fix and rebuild, `/api/receipt/1` returns `{"error": "not found"}` (`evidence/Q2/receipt-1-after.png`), while `/api/receipt/3` still returns Alice's receipt (`evidence/Q2/receipt-3-after.png`). | Read another user's transfer amount, sender, receiver, and message. | High | 88c13a1 |
| 3 | Student can top up a card | `web/app.py`, `topup` (`POST /topup`) | On the local app, log in as `alice` and record her balance. From the wallet page, POST form data `username=alice&amount=0.01` to `/topup`. Before the fix, her balance rose from 20.00 to 20.01 (`evidence/Q3/alice-before-topup.png`, `evidence/Q3/alice-after-unauthorized-topup.png`). Change the route check to `login_required("cashier")` and rebuild. Repeat as Alice: the request redirects to `/login` (`evidence/Q3/alice-topup-denied-after-fix.png`), and her balance stays at 20.01. | A student can add money to a card and create a false top-up transaction. | High | 28c65df |
| 4 | Stored XSS | `web/app.py`, `transfer`; `web/templates/wallet.html` | On the local app, Alice sent Bob 0.01 with the message `<script>alert('Q4 test')</script>`. Before the fix, opening the wallet history ran the script and displayed the `Q4 test` alert (`evidence/Q4/script-executed-before.png`). The template used `{{ t.message\|safe }}`. After removing `\|safe` and rebuilding, the message appeared as literal text once and no alert appeared (`evidence/Q4/script-escaped-after.png`). The earlier HTML check is in `evidence/Q4/html-rendered-before.png` and `evidence/Q4/html-escaped-after.png`. | Run attacker-supplied JavaScript in the browser of a user who views the transaction history. | High | 7b44622 |
| 5 | Command injection | `web/app.py`, `admin_export_info` (`/admin/export-info`) | Log in as the local test admin. Enter `transactions-2026-11.csv; echo Q5_TEST_SUCCESS` in Export file and click Show file info. Before the fix, the page displayed `Q5_TEST_SUCCESS`. After the fix, the same input returned `Invalid export filename.`. Normal input `transactions-2026-11.csv` still displayed the file information. | An authenticated admin could execute arbitrary shell commands with the web application's privileges. | High | pending commit |
| 6 | Weak password hashing | `web/app.py`, `hash_password` / `login` | Obtain a password hash from the database and run `hashcat -m 0` or `john`. Unsalted MD5 hashes can be cracked quickly offline. | Recover user passwords and log in as student, cashier, or admin accounts. | High | no |
| 7 | Hard-coded and default secrets | `web/app.py`, configuration; `docker-compose.yml`; `web/Dockerfile` | Read the repository values `JWT_SECRET=supersecret`, `SECRET_KEY=dev-session-key`, and the PostgreSQL password. Use the known JWT secret to forge an HS256 token. | Forge API identities with arbitrary `user_id` or `role`, and abuse session or token data. | Critical | no |
| 8 | Missing CSRF protection | `web/app.py`, `transfer`, `topup`, `admin_users` | While a user is logged in, make them visit an attacker page that automatically POSTs to `/transfer` or `/topup`. The state-changing routes have no CSRF token or Origin check. | Perform transfers, top-ups, or admin account changes without the user's intent. | High | no |
| 9 | Negative balance and transfer race condition | `web/app.py`, `transfer` | Log in as Alice and POST `/transfer` with `amount=999999.99`, or send several requests concurrently for more than the balance. The code does not check the balance and the three SQL writes are not one transaction. | Drive a student balance negative or create unbacked transfers and inconsistent ledger records. | High | no |
| 10 | Sensitive files and excessive permissions | `web/Dockerfile`, `docker-compose.yml` | After building the image, read `/app/config.env` and `/app/backups/cards_backup.csv` and inspect their permissions. The Dockerfile writes the database password, sets backup and log directories to `0777`, and sets config to `0666`. | A low-privilege process in the container can read database credentials and balances or alter backups and logs. | High | no |
| 11 | Debug mode exposure | `web/app.py`, `app.run` | Start the container, trigger an unhandled exception, and open the error page. The application runs with `debug=True`. | The Werkzeug debugger may expose source code, environment variables, and interactive code execution. | High | no |
| 12 | JWT tokens never expire | `web/app.py`, `make_jwt` / `verify_jwt` | Copy the token shown on the wallet page, log out or wait, then request `/api/receipt/1` again. Verification checks only the signature and never checks `exp` or revocation. | A stolen token remains usable until the JWT secret is changed. | Medium | no |

## The most severe flaw

The most severe flaw is command injection in `admin_export_info`, because an administrator-controlled filename can become an arbitrary shell command inside the web container. 
