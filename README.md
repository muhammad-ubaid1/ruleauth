# RuleAuth: Rule-Based CAPTCHA Authentication

RuleAuth is a web login system with **no password**. The user remembers a small personal
**rule** (for example "add the numbers divisible by 3"). At every login the server shows a
fresh grid of random numbers; the user applies the rule in their head and types the result.
Because the numbers change every time, the correct answer changes every time.

Built with Python 3, Flask, SQLite and the `cryptography` package.

---

## 1. How it works (the idea)

**Registration.** The user picks a rule in three steps:

| Step | Question | Example |
| --- | --- | --- |
| 1. Filter | Which numbers do I pick? | `x % 3 == 0` (multiples of 3) |
| 2. Map | What do I do to each picked number? | `x` (keep it) or `digsum(x)` (sum its digits) |
| 3. Aggregate | How do I combine the results? | `sum`, `max_minus_min`, `count`, `reverse_concat`, ... |

**Login.** Example with the rule "multiples of 3, add them":

```
Challenge shown :   7   12   4   9   16   15   ...
Rule applied    :   12, 9, 15 are multiples of 3  ->  12 + 9 + 15
Answer typed    :   36
```

The next login shows different numbers, so an observer who saw "36" learns very little.
The user must pass **2 rounds** in a row to get in.

**Forgot rule.** The user enters their e-mail, receives a 6-digit code (Gmail), enters it,
and sets a new rule.

**After login** the user sees a welcome page with **Change rule** and **Log out**.
Changing a rule first requires solving one challenge with the current rule.

---

## 2. Project structure and what each file does

```
ruleauth/
├── app.py                 Web application: all routes and session logic
├── rules.py               Rule engine: safe evaluator, aggregates, challenge generator
├── models.py              Database, encryption of rules, OTP hashing, lockout
├── mailer.py              Sends the recovery code through Gmail SMTP
├── test_mail.py           Stand-alone tool to test your Gmail settings
├── view_users.py          Admin tool: list users, optionally decrypt rules
├── requirements.txt       Python packages needed
├── .env.example           Template for your private settings (copy to .env)
├── README.md              This file
├── templates/             HTML pages (Jinja2)
│   ├── base.html            Layout, colours, animations, flash messages (all pages extend it)
│   ├── _rule_builder.html   Reusable rule form: presets, 3 steps, "Test my rule" button
│   ├── login.html           Username entry
│   ├── challenge.html       Number grid + answer box (also used for the change-rule re-check)
│   ├── dashboard.html       "Welcome, you have successfully logged in" + Change rule / Log out
│   ├── register.html        Create account (uses _rule_builder)
│   ├── change_rule.html     Choose a new rule while logged in (uses _rule_builder)
│   ├── forgot.html          Ask for the e-mail
│   ├── verify.html          Enter the 6-digit code
│   └── reset.html           Choose a new rule after the code was verified
└── tests/
    └── test_rules.py      Automated tests of the rule engine
```

Created automatically when you run the app (do not edit by hand):

| File | Purpose |
| --- | --- |
| `ruleauth.db` | SQLite database with users and recovery codes |
| `.rule_key` | Encryption key for rules, created only if `RULE_ENCRYPTION_KEY` is not set |
| `.venv/` | Your virtual environment (created by you, see section 3) |
| `.env` | Your private settings (created by you from `.env.example`) |

### app.py
Flask application. Main routes:

| Route | What it does |
| --- | --- |
| `/register` | Create account; validates username, e-mail and rule |
| `/api/test_rule` | Used by "Test my rule": returns a sample grid and the correct answer |
| `/login` | Checks that the username exists and is not locked, then starts the challenge |
| `/challenge` | Shows numbers, checks the answer, runs the 2 rounds |
| `/dashboard` | Welcome page after login |
| `/change-rule` | Step 1: solve one challenge with the current rule |
| `/change-rule/new` | Step 2: choose the new rule (only for 5 minutes after step 1) |
| `/forgot`, `/verify-code`, `/reset-rule` | Recovery by e-mailed code |
| `/logout` | Clears the session |

Key settings at the top: `ROUNDS_REQUIRED = 2`, `CHALLENGE_TTL = 120` seconds,
`CHANGE_WINDOW = 300` seconds.

### rules.py
The heart of the project.

- **Safe evaluator.** Your filter and map expressions are parsed with Python's `ast` module
  and run by a custom interpreter that only allows a whitelist. `eval()` is never used.
  - Variables: `x` (the number), `i` (its position, starting at 1), `n` (how many numbers)
  - Operators: `+ - * // %`, comparisons (`== != < <= > >=`), `and`, `or`, `not`
  - Functions: `abs()`, `digsum()` (sum of digits), `rev()` (reverse digits), `min()`, `max()`
  - Limits: 80 characters, whole-number constants up to 10000, no `**`, no attribute access
- **Aggregates:** `sum`, `max_minus_min`, `max`, `min`, `count`, `alt_sum` (a1 - a2 + a3 ...),
  `concat` (join digits), `reverse_concat`, `first`, `last`
- **Presets:** eight ready-made rules that fill the form
- **`validate_rule`:** rejects bad syntax, unknown names and weak rules (rules that almost
  never select anything, or give nearly the same answer every time)
- **`generate_challenge`:** draws 8 random numbers (1 to 99, with Python's `secrets`) until the
  rule gives a valid, non-trivial answer
- **`verify`:** recomputes the expected answer and compares it in constant time

### models.py
- Creates two tables: `users` and `reset_codes`
- **Rules are stored encrypted** with Fernet (AES + integrity check). They cannot be hashed
  because the server must run the rule to check answers
- **Recovery codes are stored hashed** (SHA-256 with a random salt), valid 10 minutes,
  5 tries, single use; a new code cancels older ones
- **Lockout:** 5 wrong answers lock the account for 5 minutes

### mailer.py
Sends the recovery code with Gmail SMTP. It tries port 587 (STARTTLS), then 465 (SSL). If
sending fails, the reason is printed in the terminal. With `DEV_PRINT_CODE=1` (default) the
code is also printed in the terminal, so you can always continue testing.

### test_mail.py
`python test_mail.py someone@gmail.com` sends a test message with the dummy code `123456`
and tells you whether Gmail accepted it. (The code `123456` appears only here. The real app
generates a new random code each time.)

### view_users.py
Shows saved users. `python view_users.py` lists usernames and e-mails;
`python view_users.py --show-rules` also decrypts and describes each rule.

### tests/test_rules.py
Run with `python -m pytest tests` (install pytest first: `python -m pip install pytest`).
Checks the example from the brief, aggregates, rejection of unsafe expressions (such as
`__import__('os')` or `x ** 99999`), and verification.

---

## 3. Setup, step by step

### 3.1 Requirements
- Python 3.10 or newer from **python.org** (3.12 is a safe choice on Windows)
- A terminal opened **inside the project folder** (the one containing `app.py`)

### 3.2 Create a virtual environment (venv)
A venv is a private copy of Python for this project, so its packages do not mix with others.

```
python -m venv .venv
```

On Windows, to choose a specific version with the `py` launcher:

```
py -3.12 -m venv .venv
```

### 3.3 Activate it
You must activate it in **every new terminal** before running the project.

| Shell | Command |
| --- | --- |
| PowerShell (Windows) | `.\.venv\Scripts\Activate.ps1` |
| Command Prompt (Windows) | `.venv\Scripts\activate.bat` |
| Git Bash (Windows) | `source .venv/Scripts/activate` |
| macOS / Linux | `source .venv/bin/activate` |

When it works, `(.venv)` appears at the start of the prompt. Check with `python --version`.

If PowerShell says "running scripts is disabled", run once:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

### 3.4 Install the packages

```
python -m pip install -r requirements.txt
```

### 3.5 Configure
Copy the template and edit it:

```
copy .env.example .env        (Windows)
cp .env.example .env          (macOS / Linux)
```

Open `.env` and set at least `FLASK_SECRET_KEY`. Gmail settings are explained in section 4.
The app also runs with no `.env` at all (sessions then reset on every restart, and recovery
codes appear only in the terminal).

### 3.6 Run

```
python app.py
```

Open **http://127.0.0.1:5000** in your browser. Stop the server with `Ctrl+C`.

### 3.7 Deactivate the venv
When you finish working:

```
deactivate
```

`(.venv)` disappears from the prompt. Your project files and packages stay as they are.

### 3.8 Delete the venv
Deactivate first, then remove the folder. Your code, database and `.env` are not touched.

| Shell | Command |
| --- | --- |
| PowerShell | `Remove-Item -Recurse -Force .venv` |
| Command Prompt | `rmdir /s /q .venv` |
| macOS / Linux / Git Bash | `rm -rf .venv` |

To start fresh, repeat 3.2 to 3.4. Do not copy `.venv` when you share or submit the project;
others recreate it from `requirements.txt`.

---

## 4. Gmail setup (for "Forgot rule")

1. Sign in to the Gmail account that will **send** the mails.
2. Turn on **2-Step Verification** (Google Account -> Security).
3. Open **https://myaccount.google.com/apppasswords**, create an App Password named
   "RuleAuth". Google shows 16 letters. Copy it immediately.
4. Put these in `.env` (no quotes):

```
GMAIL_ADDRESS=your_sender@gmail.com
GMAIL_APP_PASSWORD=abcdefghijklmnop
```

5. Test: `python test_mail.py your_other_address@gmail.com` should end with `SENT`.

Your **normal Gmail password will not work**. Google answers with error 534 "Application-specific
password required", which Python shows as "Connection unexpectedly closed".

---

## 5. Using the app

1. **Create account.** Open `/register`. Enter username and e-mail. Pick a preset or write
   your own filter, map and aggregate. Click **Test my rule** to see a sample grid and the
   correct answer. Save.
2. **Log in.** Enter your username. An unknown name gives "Invalid username". Solve 2
   challenges.
3. **Dashboard.** Shows the welcome message with **Change rule** and **Log out**.
4. **Change rule.** Solve one challenge with the current rule, then choose and test the new one.
5. **Forgot rule.** On the login page click "Forgot rule?", enter your e-mail, enter the
   code from the mail (or the terminal), then set a new rule.

---

## 6. How the pieces work together

### Login in detail
1. `POST /login`: the username is looked up. Unknown gives "Invalid username"; locked gives a
   lock message. Otherwise the session remembers `pending_user` and `round = 0`.
2. `GET /challenge`: the rule is decrypted and 8 random numbers are generated. The numbers and
   a 2-minute expiry go into the signed session cookie. The answer is **not** stored.
3. `POST /challenge`: the server recomputes the expected answer from the stored numbers and
   compares it to your input in constant time.
4. Wrong or expired: failure counter +1 (5 failures lock the account for 5 minutes), session
   cleared, back to login. Correct: next round with new numbers.
5. After 2 correct rounds the session gets `user_id` and you reach the dashboard.

### Forgot rule in detail
1. `POST /forgot`: if the e-mail exists, a random 6-digit code is made (`secrets`), its salted
   hash is stored, and the code is e-mailed. The message shown is the same whether or not the
   e-mail exists.
2. `POST /verify-code`: checks expiry, number of tries and the hash. A correct code is marked
   used.
3. `POST /reset-rule`: the new rule is validated, encrypted and stored; lockout is cleared.

### Data stored
| Table | Columns |
| --- | --- |
| `users` | id, username, email, rule_enc (encrypted), failed_attempts, locked_until, created_at |
| `reset_codes` | id, user_id, code_hash, salt, expires_at, tries, used |

---

## 7. Security summary and honest limitations

What protects the system:
- Rules encrypted at rest; recovery codes hashed; no passwords stored
- No `eval`; whitelist interpreter; length and nesting limits
- Fresh random challenge each time; single use; 2-minute expiry; 2 rounds
- Lockout after 5 failures; code expiry, tries and single use
- Constant-time comparison; random numbers from `secrets`
- Changing a rule requires re-proving the current rule

Limitations to state openly (for your report or viva):
- **Repeated observation:** a person who records many challenges with their answers could
  eventually work out the rule. This is true of every scheme a human can compute mentally.
  Rich rules, 2 rounds and lockouts reduce, but do not remove, the risk.
- **Username check:** the login page says "Invalid username", so usernames can be discovered.
  This was chosen for usability.
- **Encryption key:** whoever has both the database and the key can read rules. Keep `.env`
  and `.rule_key` private and never share them.
- **Development server:** Flask's built-in server is for learning, not production. A real
  deployment needs a production server, HTTPS, CSRF tokens and IP rate limiting.
- **Terminal code printing:** `DEV_PRINT_CODE=1` is a development aid. Set it to `0` for a
  real deployment.

---

## 8. Troubleshooting

| Problem | Cause and fix |
| --- | --- |
| `TemplateNotFound: login.html` | The `templates` folder is missing or misplaced. It must be named `templates` and sit next to `app.py` with all `.html` files inside |
| `ModuleNotFoundError: No module named 'cryptography'` | Packages not installed in the active Python. Activate the venv, then `python -m pip install -r requirements.txt` |
| `cryptography` fails to build, mentions `mingw` or Rust | Your Python is an MSYS2/MinGW build. Delete `.venv` and recreate it with the python.org Python (3.12) |
| Yellow underline on imports in VS Code | Wrong interpreter. `Ctrl+Shift+P` -> Python: Select Interpreter -> choose `.venv` |
| `Connection unexpectedly closed` when sending mail | Almost always a wrong Gmail password. Use a 16-character App Password for the address in `.env` |
| Recovery code is always `123456` | You are running `test_mail.py`. The real app makes a random code each time |
| No code in terminal | Check `DEV_PRINT_CODE` in `.env`; restart the app after changing `.env` |
| Everyone logged out after a restart | `FLASK_SECRET_KEY` is not set. Put a fixed value in `.env` |
| Rules unreadable / logins fail after deleting `.rule_key` | The key is gone. Delete `ruleauth.db` and register again; set `RULE_ENCRYPTION_KEY` in `.env` to avoid this |
| Locked account | Wait 5 minutes, or use Forgot rule |
| PowerShell blocks `Activate.ps1` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |

---

## 9. Possible viva questions

- **Why can't you hash the rule?** The server must execute the rule to compute the expected answer.
- **Why not eval?** User text would run as code. The interpreter accepts only whitelisted nodes.
- **What stops guessing?** A numeric answer needs the right rule; 2 rounds; 5-failure lockout.
- **What is the weakness?** Many recorded logins can leak the rule (section 7).
- **Why is the answer not stored?** The server recomputes it, so a stolen session contains only public numbers.
