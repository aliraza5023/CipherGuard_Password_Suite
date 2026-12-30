# CipherGuard Password Suite — PostgreSQL 18 Edition

An authentic **PostgreSQL 18** database course project combining password security analysis tools with:
- **Two dedicated auth pages before the app opens**: `signin.html` (sign in by **Full Name**, **User ID `CG-1001`**, **Username**, or **Email**) and `signup.html` (live password strength meter, automatic `CG-XXXX` ID assignment)
- **Encrypted Password Vault (`#vault`)**: AES-256-GCM encrypted password storage with categories, tags (`TEXT[]`), notes, favorites, reveal/copy logging, and window-function **reused password detection**
- **Password Search & Directory (`#search`)**: search stored passwords, full-text analysis history logs (`TSVECTOR` + GIN), and **registered users** by Name or ID (`fn_search_users`)
- **Database Insights & Audit Log (`#database`)**: live PostgreSQL server stats, table row counts, materialized view refresh, unified activity feed (`UNION ALL`), and trigger-populated `audit_log`
- **Original 5 Password Modules**: Strength Analyzer, Cryptographic Generator, Crack Time Estimator, Mutation Lab, and Entropy Checker — now wired directly to PostgreSQL!

## Quick Start (Windows — Zero Extra Installs Needed if pgAdmin 4 is Installed)

1. **Configure PostgreSQL credentials**
   Copy `.env.example` to `.env` and set your PostgreSQL `postgres` password:
   ```powershell
   Copy-Item .env.example .env
   ```
   Edit `PGPASSWORD` inside `.env` (make sure the **PostgreSQL 18** service is running in Windows Services).

2. **Initialize the database schema & demo data**
   Run using Python (or PostgreSQL 18's bundled pgAdmin Python, which already includes `psycopg`, `Flask`, `cryptography`, and `Werkzeug`):
   ```powershell
   & "C:\Program Files\PostgreSQL\18\pgAdmin 4\python\python.exe" setup_db.py
   ```
   *(Or run `db/01_schema.sql` and `db/02_seed.sql` directly inside pgAdmin 4 Query Tool.)*

3. **Start the server**
   Double-click `run_server.bat`, or run:
   ```powershell
   & "C:\Program Files\PostgreSQL\18\pgAdmin 4\python\python.exe" app.py
   ```

4. **Open in your browser**
   - Sign In: http://127.0.0.1:5000/signin.html
   - Sign Up: http://127.0.0.1:5000/signup.html
   - Demo account (after running `setup_db.py`): **`CG-1001`** (or `raza@cipherguard.edu`) / **`DemoPass@2026!`**

## Database Files
- [`db/01_schema.sql`](db/01_schema.sql) — Complete 3NF PostgreSQL 18 schema (extensions, domains, enums, sequences, 11 tables, generated columns, indexes, triggers, views, materialized view, PL/pgSQL functions)
- [`db/02_seed.sql`](db/02_seed.sql) — Lookup table seed data (`password_categories`, `attack_models`)
- [`db/03_queries_demo.sql`](db/03_queries_demo.sql) — 13 course showcase queries (JOINs, CTEs, Window Functions, JSONB, TSVECTOR, `pg_trgm`, `EXPLAIN ANALYZE`, transactions)
- [`db/SCHEMA_DESIGN.md`](db/SCHEMA_DESIGN.md) — Mermaid ER diagram, normalization breakdown & security architecture

## Installing on Another Machine
```bash
pip install -r requirements.txt
python setup_db.py
python app.py
```
