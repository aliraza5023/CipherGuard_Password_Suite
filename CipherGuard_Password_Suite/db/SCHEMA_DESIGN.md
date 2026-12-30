# CipherGuard Password Suite — PostgreSQL Schema Design

This database powers the **CipherGuard Password Suite** and is designed specifically as an authentic **PostgreSQL 18** relational database project (3NF normalized, security-hardened, and rich in native PostgreSQL features).

## Entity-Relationship Diagram (ERD)

```mermaid
erDiagram
    users ||--o{ user_sessions : "has active/past"
    users ||--o{ login_events : "generates"
    users ||--o{ stored_passwords : "owns encrypted"
    users ||--o{ password_analyses : "runs"
    users ||--o{ mutation_lab_runs : "executes"
    users ||--o{ entropy_comparisons : "compares"
    users ||--o{ audit_log : "triggers"

    password_categories ||--o{ stored_passwords : "classifies"
    attack_models ||--o{ password_analyses : "estimates"
    mutation_lab_runs ||--|{ mutation_results : "contains"

    users {
        UUID user_id PK
        VARCHAR user_code UK "CG-1001 via sequence"
        VARCHAR full_name
        CITEXT username UK
        email_address email UK "custom domain"
        TEXT password_hash "scrypt salted hash"
        user_role role "ENUM"
        TIMESTAMPTZ last_login_at
        TIMESTAMPTZ created_at
    }

    user_sessions {
        UUID session_id PK
        UUID user_id FK
        CHAR token_hash UK "SHA-256"
        INET ip_address
        TIMESTAMPTZ expires_at
        TIMESTAMPTZ revoked_at
    }

    login_events {
        BIGSERIAL event_id PK
        UUID user_id FK
        VARCHAR identifier_used
        auth_event_type event_type "ENUM"
        BOOLEAN success
        INET ip_address
        TIMESTAMPTZ occurred_at
    }

    password_categories {
        SERIAL category_id PK
        VARCHAR slug UK
        VARCHAR name UK
        CHAR color_hex
    }

    attack_models {
        SMALLSERIAL attack_model_id PK
        VARCHAR code UK
        VARCHAR label
        NUMERIC guesses_per_second
        BOOLEAN is_default
    }

    stored_passwords {
        BIGSERIAL vault_id PK
        UUID user_id FK
        INT category_id FK
        VARCHAR entry_label
        BYTEA password_ciphertext "AES-256-GCM"
        BYTEA password_nonce "12-byte GCM nonce"
        CHAR password_fingerprint "HMAC-SHA256"
        SMALLINT strength_score "0..100 domain"
        strength_rating strength_rating "ENUM"
        TEXT_ARRAY tags "GIN indexed"
        TSVECTOR search_tsv "GENERATED STORED"
        BOOLEAN is_archived
    }

    password_analyses {
        BIGSERIAL analysis_id PK
        UUID user_id FK
        SMALLINT attack_model_id FK
        analysis_source source_module "ENUM"
        VARCHAR label
        VARCHAR masked_preview
        NUMERIC effective_entropy_bits
        JSONB weaknesses "GIN indexed"
        JSONB suggestions
        TSVECTOR search_tsv "GENERATED STORED"
    }

    mutation_lab_runs {
        BIGSERIAL run_id PK
        UUID user_id FK
        VARCHAR base_masked
        NUMERIC base_entropy
        strength_rating base_rating
    }

    mutation_results {
        BIGSERIAL result_id PK
        BIGINT run_id FK
        VARCHAR strategy_name
        VARCHAR mutated_masked
        NUMERIC effective_entropy
        strength_rating strength_rating
    }

    entropy_comparisons {
        BIGSERIAL comparison_id PK
        UUID user_id FK
        VARCHAR label_a
        VARCHAR label_b
        VARCHAR winner
        NUMERIC entropy_diff_bits "GENERATED STORED"
    }

    audit_log {
        BIGSERIAL audit_id PK
        VARCHAR table_name
        TEXT record_id
        audit_action action "ENUM"
        UUID actor_user_id FK
        JSONB old_data
        JSONB new_data
        TIMESTAMPTZ changed_at
    }
```

## Normalization (1NF → 2NF → 3NF)
- **1NF**: Atomic scalar columns (no comma-separated categories or duplicated mutation columns); multi-strategy mutations live in child table `mutation_results`. Tags use native PostgreSQL `TEXT[]` with a GIN index.
- **2NF**: Every non-key column depends on the entire primary key; composite uniqueness `(run_id, strategy_name)` enforces one row per strategy per run.
- **3NF**: Lookup entities (`password_categories`, `attack_models`) are separated out so category colors/descriptions and hardware guess rates are never duplicated across thousands of rows.

## Authentic PostgreSQL Features Used
| Feature | Where Used |
|---|---|
| Extensions | `pgcrypto`, `citext`, `pg_trgm` |
| Custom Domains | `email_address`, `strength_score_domain`, `entropy_bits_domain` |
| Custom ENUMs | `user_role`, `strength_rating`, `auth_event_type`, `analysis_source`, `audit_action` |
| Sequences | `seq_user_code` generating readable IDs (`CG-1001`, `CG-1002`, ...) |
| Generated Columns | `stored_passwords.search_tsv`, `password_analyses.search_tsv`, `entropy_comparisons.entropy_diff_bits` |
| Triggers | `fn_generate_user_code`, `fn_set_updated_at`, `fn_audit_trigger` |
| Views & Materialized View | `v_vault_entries_detailed`, `v_user_security_summary`, `v_recent_activity`, `mv_global_strength_distribution` |
| Window Functions | Reuse detection (`COUNT(*) OVER (PARTITION BY user_id, password_fingerprint)`) & ranking |
| PL/pgSQL Functions | `fn_search_vault`, `fn_search_users`, `fn_get_user_dashboard`, `fn_classify_strength` |
| Specialized Indexes | Partial B-tree, GIN (`TSVECTOR`, `JSONB`, `TEXT[]`), and trigram (`pg_trgm`) |

## Security Architecture
- **Account Passwords (`users.password_hash`)**: Never stored in plaintext — hashed with salted `scrypt` via `werkzeug.security`.
- **Vault Passwords (`stored_passwords.password_ciphertext`)**: Encrypted at rest using **AES-256-GCM** with a unique 12-byte random nonce per row.
- **Password Reuse Detection (`password_fingerprint`)**: Computed via keyed **HMAC-SHA256** so PostgreSQL can detect duplicate passwords via a window function without decrypting or storing plaintext.
- **Audit Log Scrubbing**: `fn_audit_trigger()` explicitly strips `password_hash`, `password_ciphertext`, and `password_nonce` before writing JSONB snapshots to `audit_log`.
- **Sessions (`user_sessions.token_hash`)**: Only the SHA-256 hash of each session bearer token is persisted in PostgreSQL.
