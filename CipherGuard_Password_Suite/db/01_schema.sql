-- ============================================================================
-- CIPHERGUARD PASSWORD SUITE — AUTHENTIC POSTGRESQL 18 DATABASE SCHEMA
-- File: db/01_schema.sql
-- Purpose: Normalized relational schema (3NF) with extensions, domains, enums,
--          sequences, constraints, generated columns, triggers, PL/pgSQL
--          functions, partial/GIN/trigram indexes, views & materialized view.
-- ============================================================================

-- Safe re-run wrapper for course demonstrations:
-- Run inside your target database (e.g., cipherguard_db).

-- ----------------------------------------------------------------------------
-- 1. EXTENSIONS
-- ----------------------------------------------------------------------------
CREATE EXTENSION IF NOT EXISTS pgcrypto;   -- gen_random_uuid(), digest(), hmac()
CREATE EXTENSION IF NOT EXISTS citext;     -- case-insensitive text for email/username
CREATE EXTENSION IF NOT EXISTS pg_trgm;    -- trigram fuzzy search for names & labels

-- ----------------------------------------------------------------------------
-- 2. CUSTOM DOMAINS (reusable data integrity rules)
-- ----------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'email_address') THEN
        CREATE DOMAIN email_address AS CITEXT
            CHECK (VALUE ~* '^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$');
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'strength_score_domain') THEN
        CREATE DOMAIN strength_score_domain AS SMALLINT
            CHECK (VALUE >= 0 AND VALUE <= 100);
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'entropy_bits_domain') THEN
        CREATE DOMAIN entropy_bits_domain AS NUMERIC(8,2)
            CHECK (VALUE >= 0);
    END IF;
END $$;

-- ----------------------------------------------------------------------------
-- 3. CUSTOM ENUM TYPES
-- ----------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'user_role') THEN
        CREATE TYPE user_role AS ENUM ('member', 'analyst', 'admin');
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'strength_rating') THEN
        CREATE TYPE strength_rating AS ENUM ('weak', 'medium', 'strong', 'very_strong');
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'auth_event_type') THEN
        CREATE TYPE auth_event_type AS ENUM (
            'sign_up',
            'sign_in_success',
            'sign_in_failed',
            'sign_out',
            'account_locked',
            'password_changed'
        );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'analysis_source') THEN
        CREATE TYPE analysis_source AS ENUM (
            'quick_check',
            'analyzer',
            'generator',
            'crack_time',
            'mutation_lab',
            'entropy',
            'vault_save'
        );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'audit_action') THEN
        CREATE TYPE audit_action AS ENUM ('INSERT', 'UPDATE', 'DELETE', 'ARCHIVE', 'VIEW_SECRET');
    END IF;
END $$;

-- ----------------------------------------------------------------------------
-- 4. SEQUENCES
-- ----------------------------------------------------------------------------
CREATE SEQUENCE IF NOT EXISTS seq_user_code
    START WITH 1001
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

-- ----------------------------------------------------------------------------
-- 5. UTILITY TRIGGER FUNCTIONS (defined before tables that attach them)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := NOW();
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION fn_generate_user_code()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.user_code IS NULL OR BTRIM(NEW.user_code) = '' THEN
        NEW.user_code := 'CG-' || LPAD(nextval('seq_user_code')::TEXT, 4, '0');
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION fn_classify_strength(p_score INT)
RETURNS strength_rating
LANGUAGE sql
IMMUTABLE
STRICT
AS $$
    SELECT CASE
        WHEN p_score >= 85 THEN 'very_strong'::strength_rating
        WHEN p_score >= 65 THEN 'strong'::strength_rating
        WHEN p_score >= 40 THEN 'medium'::strength_rating
        ELSE 'weak'::strength_rating
    END;
$$;

-- ----------------------------------------------------------------------------
-- 6. CORE IDENTITY & AUTHENTICATION TABLES
-- ----------------------------------------------------------------------------

-- 6.1 Registered Users (stores everyone who signs up / has signed up)
CREATE TABLE IF NOT EXISTS users (
    user_id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_code             VARCHAR(16) NOT NULL UNIQUE,           -- Human-friendly ID: CG-1001
    full_name             VARCHAR(120) NOT NULL CHECK (char_length(BTRIM(full_name)) >= 2),
    username              CITEXT NOT NULL UNIQUE CHECK (username ~ '^[A-Za-z0-9_.\-]{3,40}$'),
    email                 email_address NOT NULL UNIQUE,
    password_hash         TEXT NOT NULL CHECK (char_length(password_hash) >= 32),
    role                  user_role NOT NULL DEFAULT 'member',
    department            VARCHAR(80),
    is_active             BOOLEAN NOT NULL DEFAULT TRUE,
    failed_login_attempts SMALLINT NOT NULL DEFAULT 0 CHECK (failed_login_attempts >= 0),
    locked_until          TIMESTAMPTZ,
    last_login_at         TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE users IS 'Registered CipherGuard user accounts. Account passwords are stored solely as salted scrypt/PBKDF2 hashes.';
COMMENT ON COLUMN users.user_code IS 'Readable identifier (CG-1001) generated via seq_user_code for login and lookup by ID.';

-- 6.2 Active & Historical User Sessions
CREATE TABLE IF NOT EXISTS user_sessions (
    session_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    token_hash    CHAR(64) NOT NULL UNIQUE,                      -- SHA-256 hex digest of bearer token
    ip_address    INET,
    user_agent    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at    TIMESTAMPTZ NOT NULL,
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at    TIMESTAMPTZ,
    CONSTRAINT chk_session_expiry CHECK (expires_at > created_at)
);

COMMENT ON TABLE user_sessions IS 'Tracks active and revoked login sessions using SHA-256 hashed tokens.';

-- 6.3 Authentication Event Log (sign-up, sign-in, failures, sign-out)
CREATE TABLE IF NOT EXISTS login_events (
    event_id        BIGSERIAL PRIMARY KEY,
    user_id         UUID REFERENCES users(user_id) ON DELETE SET NULL,
    identifier_used VARCHAR(160) NOT NULL,                       -- name, username, email, or CG-xxxx entered
    event_type      auth_event_type NOT NULL,
    success         BOOLEAN NOT NULL,
    ip_address      INET,
    user_agent      TEXT,
    failure_reason  VARCHAR(160),
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE login_events IS 'Chronological authentication log for security auditing and course analytics.';

-- ----------------------------------------------------------------------------
-- 7. REFERENCE / LOOKUP TABLES
-- ----------------------------------------------------------------------------

-- 7.1 Vault Categories
CREATE TABLE IF NOT EXISTS password_categories (
    category_id  SERIAL PRIMARY KEY,
    slug         VARCHAR(40) NOT NULL UNIQUE,
    name         VARCHAR(60) NOT NULL UNIQUE,
    description  TEXT,
    color_hex    CHAR(7) NOT NULL DEFAULT '#38bdf8' CHECK (color_hex ~ '^#[0-9A-Fa-f]{6}$'),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7.2 Attacker Hardware Speed Models (mirrors Crack Time Estimator UI)
CREATE TABLE IF NOT EXISTS attack_models (
    attack_model_id     SMALLSERIAL PRIMARY KEY,
    code                VARCHAR(40) NOT NULL UNIQUE,
    label               VARCHAR(140) NOT NULL,
    guesses_per_second  NUMERIC(20,0) NOT NULL CHECK (guesses_per_second > 0),
    description         TEXT,
    is_default          BOOLEAN NOT NULL DEFAULT FALSE
);

-- Ensure at most one default attack model
CREATE UNIQUE INDEX IF NOT EXISTS uq_attack_models_single_default
    ON attack_models (is_default)
    WHERE is_default = TRUE;

-- ----------------------------------------------------------------------------
-- 8. ENCRYPTED PASSWORD STORAGE (VAULT)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS stored_passwords (
    vault_id                BIGSERIAL PRIMARY KEY,
    user_id                 UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    category_id             INT NOT NULL REFERENCES password_categories(category_id) ON DELETE RESTRICT,
    entry_label             VARCHAR(120) NOT NULL CHECK (char_length(BTRIM(entry_label)) >= 1),
    service_url             TEXT,
    account_identifier      VARCHAR(160),                         -- login email/username for that external service
    password_ciphertext     BYTEA NOT NULL,                       -- AES-256-GCM encrypted password bytes
    password_nonce          BYTEA NOT NULL,                       -- 12-byte GCM nonce (unique per encryption)
    password_fingerprint    CHAR(64) NOT NULL,                    -- HMAC-SHA256 for reuse detection (never plaintext!)
    masked_preview          VARCHAR(40) NOT NULL,                 -- safe preview e.g. 'Tr******3'
    password_length         SMALLINT NOT NULL CHECK (password_length > 0),
    char_pool_size          SMALLINT NOT NULL CHECK (char_pool_size >= 0),
    raw_entropy_bits        entropy_bits_domain NOT NULL,
    effective_entropy_bits  entropy_bits_domain NOT NULL,
    strength_score          strength_score_domain NOT NULL,
    strength_rating         strength_rating NOT NULL,
    has_upper               BOOLEAN NOT NULL DEFAULT FALSE,
    has_lower               BOOLEAN NOT NULL DEFAULT FALSE,
    has_digit               BOOLEAN NOT NULL DEFAULT FALSE,
    has_symbol              BOOLEAN NOT NULL DEFAULT FALSE,
    pattern_free            BOOLEAN NOT NULL DEFAULT TRUE,
    notes                   TEXT,
    tags                    TEXT[] NOT NULL DEFAULT '{}',
    is_favorite             BOOLEAN NOT NULL DEFAULT FALSE,
    is_archived             BOOLEAN NOT NULL DEFAULT FALSE,
    last_viewed_at          TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    search_tsv              TSVECTOR GENERATED ALWAYS AS (
        setweight(to_tsvector('english', COALESCE(entry_label, '')), 'A') ||
        setweight(to_tsvector('english', COALESCE(account_identifier, '')), 'B') ||
        setweight(to_tsvector('english', COALESCE(service_url, '')), 'C') ||
        setweight(to_tsvector('english', COALESCE(notes, '')), 'D')
    ) STORED,
    CONSTRAINT chk_service_url_scheme CHECK (
        service_url IS NULL OR BTRIM(service_url) = '' OR service_url ~* '^https?://'
    ),
    CONSTRAINT chk_effective_le_raw CHECK (effective_entropy_bits <= raw_entropy_bits + 0.01)
);

COMMENT ON TABLE stored_passwords IS 'Encrypted user password vault. Passwords are stored encrypted (AES-256-GCM) with HMAC fingerprints for reuse detection.';

-- ----------------------------------------------------------------------------
-- 9. PASSWORD SEARCHING & ANALYSIS HISTORY
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS password_analyses (
    analysis_id             BIGSERIAL PRIMARY KEY,
    user_id                 UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    attack_model_id         SMALLINT REFERENCES attack_models(attack_model_id) ON DELETE SET NULL,
    source_module           analysis_source NOT NULL DEFAULT 'analyzer',
    label                   VARCHAR(120),                         -- optional user label e.g. 'Bank Test'
    masked_preview          VARCHAR(40) NOT NULL,                 -- never stores raw analyzed password
    password_fingerprint    CHAR(64) NOT NULL,                    -- HMAC-SHA256 for trend/duplicate matching
    password_length         SMALLINT NOT NULL CHECK (password_length > 0),
    char_pool_size          SMALLINT NOT NULL CHECK (char_pool_size >= 0),
    raw_entropy_bits        entropy_bits_domain NOT NULL,
    effective_entropy_bits  entropy_bits_domain NOT NULL,
    strength_score          strength_score_domain NOT NULL,
    strength_rating         strength_rating NOT NULL,
    has_upper               BOOLEAN NOT NULL DEFAULT FALSE,
    has_lower               BOOLEAN NOT NULL DEFAULT FALSE,
    has_digit               BOOLEAN NOT NULL DEFAULT FALSE,
    has_symbol              BOOLEAN NOT NULL DEFAULT FALSE,
    pattern_free            BOOLEAN NOT NULL DEFAULT TRUE,
    avg_crack_seconds       NUMERIC(38,4) CHECK (avg_crack_seconds IS NULL OR avg_crack_seconds >= 0),
    max_crack_seconds       NUMERIC(38,4) CHECK (max_crack_seconds IS NULL OR max_crack_seconds >= 0),
    weaknesses              JSONB NOT NULL DEFAULT '[]'::JSONB,
    suggestions             JSONB NOT NULL DEFAULT '[]'::JSONB,
    analyzed_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    search_tsv              TSVECTOR
);

CREATE OR REPLACE FUNCTION fn_update_analysis_tsv()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.search_tsv :=
        setweight(to_tsvector('english', COALESCE(NEW.label, '')), 'A') ||
        setweight(to_tsvector('english', COALESCE(NEW.masked_preview, '')), 'B') ||
        setweight(to_tsvector('english', COALESCE(NEW.source_module::TEXT, '')), 'C') ||
        setweight(to_tsvector('english', COALESCE(NEW.strength_rating::TEXT, '')), 'C');
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_analyses_tsv ON password_analyses;
CREATE TRIGGER trg_analyses_tsv
    BEFORE INSERT OR UPDATE ON password_analyses
    FOR EACH ROW EXECUTE FUNCTION fn_update_analysis_tsv();

COMMENT ON TABLE password_analyses IS 'Historical log of password strength checks and searches. Stores cryptographic metrics & diagnostics, never plaintext.';

-- ----------------------------------------------------------------------------
-- 10. MUTATION LAB RUNS & RESULTS (1-to-Many)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS mutation_lab_runs (
    run_id          BIGSERIAL PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    base_label      VARCHAR(100),
    base_masked     VARCHAR(40) NOT NULL,
    base_length     SMALLINT NOT NULL CHECK (base_length > 0),
    base_entropy    entropy_bits_domain NOT NULL,
    base_rating     strength_rating NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS mutation_results (
    result_id         BIGSERIAL PRIMARY KEY,
    run_id            BIGINT NOT NULL REFERENCES mutation_lab_runs(run_id) ON DELETE CASCADE,
    strategy_name     VARCHAR(120) NOT NULL,
    mutated_masked    VARCHAR(60) NOT NULL,
    mutated_length    SMALLINT NOT NULL CHECK (mutated_length > 0),
    effective_entropy entropy_bits_domain NOT NULL,
    strength_score    strength_score_domain NOT NULL,
    strength_rating   strength_rating NOT NULL,
    security_note     TEXT NOT NULL,
    UNIQUE (run_id, strategy_name)
);

-- ----------------------------------------------------------------------------
-- 11. ENTROPY COMPARISONS
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS entropy_comparisons (
    comparison_id       BIGSERIAL PRIMARY KEY,
    user_id             UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    label_a             VARCHAR(80) NOT NULL DEFAULT 'Password A',
    masked_a            VARCHAR(40) NOT NULL,
    length_a            SMALLINT NOT NULL CHECK (length_a > 0),
    pool_a              SMALLINT NOT NULL CHECK (pool_a >= 0),
    raw_entropy_a       entropy_bits_domain NOT NULL,
    effective_entropy_a entropy_bits_domain NOT NULL,
    label_b             VARCHAR(80) NOT NULL DEFAULT 'Password B',
    masked_b            VARCHAR(40) NOT NULL,
    length_b            SMALLINT NOT NULL CHECK (length_b > 0),
    pool_b              SMALLINT NOT NULL CHECK (pool_b >= 0),
    raw_entropy_b       entropy_bits_domain NOT NULL,
    effective_entropy_b entropy_bits_domain NOT NULL,
    winner              VARCHAR(20) NOT NULL CHECK (winner IN ('A', 'B', 'tie')),
    entropy_diff_bits   NUMERIC(8,2) GENERATED ALWAYS AS (ABS(effective_entropy_a - effective_entropy_b)) STORED,
    compared_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ----------------------------------------------------------------------------
-- 12. IMMUTABLE AUDIT LOG (populated by triggers)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    audit_id       BIGSERIAL PRIMARY KEY,
    table_name     VARCHAR(60) NOT NULL,
    record_id      TEXT NOT NULL,
    action         audit_action NOT NULL,
    actor_user_id  UUID REFERENCES users(user_id) ON DELETE SET NULL,
    old_data       JSONB,
    new_data       JSONB,
    changed_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE audit_log IS 'Trigger-driven immutable audit log tracking account and vault mutations with JSONB snapshots (secrets scrubbed).';

-- ----------------------------------------------------------------------------
-- 13. AUDIT TRIGGER FUNCTION (scrubs sensitive hashes/ciphertexts)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_audit_trigger()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_record_id  TEXT;
    v_actor_id   UUID;
    v_action     audit_action;
    v_old_json   JSONB;
    v_new_json   JSONB;
BEGIN
    IF TG_OP = 'INSERT' THEN
        v_action := 'INSERT';
        v_new_json := to_jsonb(NEW) - ARRAY['password_hash', 'password_ciphertext', 'password_nonce'];
        v_old_json := NULL;
        v_record_id := COALESCE(v_new_json->>'vault_id', v_new_json->>'user_id', 'unknown');
        v_actor_id := NULLIF(v_new_json->>'user_id', '')::UUID;
    ELSIF TG_OP = 'UPDATE' THEN
        v_old_json := to_jsonb(OLD) - ARRAY['password_hash', 'password_ciphertext', 'password_nonce'];
        v_new_json := to_jsonb(NEW) - ARRAY['password_hash', 'password_ciphertext', 'password_nonce'];
        IF TG_TABLE_NAME = 'stored_passwords' AND COALESCE((v_old_json->>'is_archived')::BOOLEAN, FALSE) = FALSE
           AND COALESCE((v_new_json->>'is_archived')::BOOLEAN, FALSE) = TRUE THEN
            v_action := 'ARCHIVE';
        ELSE
            v_action := 'UPDATE';
        END IF;
        v_record_id := COALESCE(v_new_json->>'vault_id', v_new_json->>'user_id', 'unknown');
        v_actor_id := NULLIF(v_new_json->>'user_id', '')::UUID;
    ELSE
        v_action := 'DELETE';
        v_old_json := to_jsonb(OLD) - ARRAY['password_hash', 'password_ciphertext', 'password_nonce'];
        v_new_json := NULL;
        v_record_id := COALESCE(v_old_json->>'vault_id', v_old_json->>'user_id', 'unknown');
        v_actor_id := NULLIF(v_old_json->>'user_id', '')::UUID;
    END IF;

    -- Skip noisy UPDATE audit rows when only last_viewed_at / last_login_at changed
    IF TG_OP = 'UPDATE' AND TG_TABLE_NAME = 'stored_passwords' THEN
        IF (v_old_json - ARRAY['last_viewed_at', 'updated_at']) = (v_new_json - ARRAY['last_viewed_at', 'updated_at']) THEN
            RETURN NEW;
        END IF;
    END IF;

    IF TG_OP = 'UPDATE' AND TG_TABLE_NAME = 'users' THEN
        IF (v_old_json - ARRAY['last_login_at', 'failed_login_attempts', 'updated_at']) =
           (v_new_json - ARRAY['last_login_at', 'failed_login_attempts', 'updated_at']) THEN
            RETURN NEW;
        END IF;
    END IF;

    INSERT INTO audit_log (table_name, record_id, action, actor_user_id, old_data, new_data)
    VALUES (TG_TABLE_NAME, v_record_id, v_action, v_actor_id, v_old_json, v_new_json);

    RETURN COALESCE(NEW, OLD);
END;
$$;

-- Attach triggers idempotently
DROP TRIGGER IF EXISTS trg_users_code ON users;
CREATE TRIGGER trg_users_code
    BEFORE INSERT ON users
    FOR EACH ROW EXECUTE FUNCTION fn_generate_user_code();

DROP TRIGGER IF EXISTS trg_users_updated_at ON users;
CREATE TRIGGER trg_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION fn_set_updated_at();

DROP TRIGGER IF EXISTS trg_users_audit ON users;
CREATE TRIGGER trg_users_audit
    AFTER INSERT OR UPDATE OR DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION fn_audit_trigger();

DROP TRIGGER IF EXISTS trg_vault_updated_at ON stored_passwords;
CREATE TRIGGER trg_vault_updated_at
    BEFORE UPDATE ON stored_passwords
    FOR EACH ROW EXECUTE FUNCTION fn_set_updated_at();

DROP TRIGGER IF EXISTS trg_vault_audit ON stored_passwords;
CREATE TRIGGER trg_vault_audit
    AFTER INSERT OR UPDATE OR DELETE ON stored_passwords
    FOR EACH ROW EXECUTE FUNCTION fn_audit_trigger();

-- ----------------------------------------------------------------------------
-- 14. INDEXES (B-Tree, Partial, GIN Full-Text/JSONB/Array, Trigram)
-- ----------------------------------------------------------------------------
-- User lookup indexes (search by name, ID, username, email)
CREATE INDEX IF NOT EXISTS idx_users_full_name_trgm
    ON users USING GIN (full_name gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_users_user_code
    ON users (UPPER(user_code));
CREATE INDEX IF NOT EXISTS idx_users_created_at
    ON users (created_at DESC);

-- Session indexes
CREATE INDEX IF NOT EXISTS idx_sessions_active_user
    ON user_sessions (user_id, expires_at DESC)
    WHERE revoked_at IS NULL;

-- Login events indexes
CREATE INDEX IF NOT EXISTS idx_login_events_user_time
    ON login_events (user_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_login_events_type_time
    ON login_events (event_type, occurred_at DESC);

-- Vault indexes
CREATE INDEX IF NOT EXISTS idx_vault_user_active
    ON stored_passwords (user_id, updated_at DESC)
    WHERE is_archived = FALSE;
CREATE INDEX IF NOT EXISTS idx_vault_user_rating
    ON stored_passwords (user_id, strength_rating)
    WHERE is_archived = FALSE;
CREATE INDEX IF NOT EXISTS idx_vault_user_fingerprint
    ON stored_passwords (user_id, password_fingerprint)
    WHERE is_archived = FALSE;
CREATE INDEX IF NOT EXISTS idx_vault_category
    ON stored_passwords (category_id);
CREATE INDEX IF NOT EXISTS idx_vault_tags_gin
    ON stored_passwords USING GIN (tags);
CREATE INDEX IF NOT EXISTS idx_vault_search_tsv
    ON stored_passwords USING GIN (search_tsv);
CREATE INDEX IF NOT EXISTS idx_vault_label_trgm
    ON stored_passwords USING GIN (entry_label gin_trgm_ops);

-- Analysis history indexes
CREATE INDEX IF NOT EXISTS idx_analyses_user_time
    ON password_analyses (user_id, analyzed_at DESC);
CREATE INDEX IF NOT EXISTS idx_analyses_rating
    ON password_analyses (strength_rating);
CREATE INDEX IF NOT EXISTS idx_analyses_tsv
    ON password_analyses USING GIN (search_tsv);
CREATE INDEX IF NOT EXISTS idx_analyses_weaknesses_gin
    ON password_analyses USING GIN (weaknesses);

-- Mutation / Comparison / Audit indexes
CREATE INDEX IF NOT EXISTS idx_mutation_runs_user_time
    ON mutation_lab_runs (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_entropy_cmp_user_time
    ON entropy_comparisons (user_id, compared_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_actor_time
    ON audit_log (actor_user_id, changed_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_table_time
    ON audit_log (table_name, changed_at DESC);

-- ----------------------------------------------------------------------------
-- 15. VIEWS & MATERIALIZED VIEW
-- ----------------------------------------------------------------------------

-- 15.1 Detailed Vault View (uses window function for password reuse detection!)
CREATE OR REPLACE VIEW v_vault_entries_detailed AS
SELECT
    sp.vault_id,
    sp.user_id,
    u.user_code,
    u.full_name AS owner_name,
    sp.category_id,
    pc.slug AS category_slug,
    pc.name AS category_name,
    pc.color_hex AS category_color,
    sp.entry_label,
    sp.service_url,
    sp.account_identifier,
    sp.masked_preview,
    sp.password_length,
    sp.char_pool_size,
    sp.raw_entropy_bits,
    sp.effective_entropy_bits,
    sp.strength_score,
    sp.strength_rating,
    sp.has_upper,
    sp.has_lower,
    sp.has_digit,
    sp.has_symbol,
    sp.pattern_free,
    sp.notes,
    sp.tags,
    sp.is_favorite,
    sp.is_archived,
    sp.last_viewed_at,
    sp.created_at,
    sp.updated_at,
    sp.search_tsv,
    COUNT(*) OVER (PARTITION BY sp.user_id, sp.password_fingerprint) AS reuse_count,
    (COUNT(*) OVER (PARTITION BY sp.user_id, sp.password_fingerprint) > 1) AS is_reused
FROM stored_passwords sp
JOIN users u ON u.user_id = sp.user_id
JOIN password_categories pc ON pc.category_id = sp.category_id
WHERE sp.is_archived = FALSE;

-- 15.2 Per-User Security Summary View (for Dashboard KPIs & User Directory)
CREATE OR REPLACE VIEW v_user_security_summary AS
WITH vault_stats AS (
    SELECT
        user_id,
        COUNT(*) AS vault_count,
        ROUND(AVG(strength_score)::NUMERIC, 1) AS avg_vault_score,
        ROUND(AVG(effective_entropy_bits)::NUMERIC, 1) AS avg_vault_entropy,
        COUNT(*) FILTER (WHERE strength_rating = 'weak') AS weak_count,
        COUNT(*) FILTER (WHERE strength_rating IN ('strong', 'very_strong')) AS strong_count,
        COUNT(*) FILTER (WHERE is_favorite) AS favorite_count,
        COUNT(*) FILTER (WHERE is_reused) AS reused_count
    FROM v_vault_entries_detailed
    GROUP BY user_id
),
analysis_stats AS (
    SELECT
        user_id,
        COUNT(*) AS analysis_count,
        MAX(analyzed_at) AS last_analysis_at
    FROM password_analyses
    GROUP BY user_id
),
mutation_stats AS (
    SELECT
        user_id,
        COUNT(*) AS mutation_runs_count
    FROM mutation_lab_runs
    GROUP BY user_id
)
SELECT
    u.user_id,
    u.user_code,
    u.full_name,
    u.username::TEXT AS username,
    u.email::TEXT AS email,
    u.role,
    u.department,
    u.is_active,
    u.last_login_at,
    u.created_at,
    COALESCE(vs.vault_count, 0) AS vault_count,
    COALESCE(vs.avg_vault_score, 0.0) AS avg_vault_score,
    COALESCE(vs.avg_vault_entropy, 0.0) AS avg_vault_entropy,
    COALESCE(vs.weak_count, 0) AS weak_count,
    COALESCE(vs.strong_count, 0) AS strong_count,
    COALESCE(vs.favorite_count, 0) AS favorite_count,
    COALESCE(vs.reused_count, 0) AS reused_count,
    COALESCE(ans.analysis_count, 0) AS analysis_count,
    ans.last_analysis_at,
    COALESCE(ms.mutation_runs_count, 0) AS mutation_runs_count
FROM users u
LEFT JOIN vault_stats vs ON vs.user_id = u.user_id
LEFT JOIN analysis_stats ans ON ans.user_id = u.user_id
LEFT JOIN mutation_stats ms ON ms.user_id = u.user_id;

-- 15.3 Unified Activity Timeline View (UNION ALL across modules)
CREATE OR REPLACE VIEW v_recent_activity AS
SELECT
    'auth'::TEXT AS activity_type,
    le.user_id,
    le.event_type::TEXT AS title,
    le.identifier_used AS detail,
    CASE WHEN le.success THEN 'ok' ELSE 'warn' END AS status,
    le.occurred_at AS event_time
FROM login_events le
UNION ALL
SELECT
    'vault'::TEXT AS activity_type,
    al.actor_user_id AS user_id,
    al.action::TEXT || ' on ' || al.table_name AS title,
    COALESCE(al.new_data->>'entry_label', al.old_data->>'entry_label', al.new_data->>'user_code', 'Record #' || al.record_id) AS detail,
    'info'::TEXT AS status,
    al.changed_at AS event_time
FROM audit_log al
UNION ALL
SELECT
    'analysis'::TEXT AS activity_type,
    pa.user_id,
    'Analyzed (' || pa.source_module::TEXT || ')' AS title,
    COALESCE(pa.label, pa.masked_preview) || ' — ' || pa.strength_score || '/100' AS detail,
    CASE WHEN pa.strength_rating = 'weak' THEN 'warn' ELSE 'ok' END AS status,
    pa.analyzed_at AS event_time
FROM password_analyses pa
UNION ALL
SELECT
    'comparison'::TEXT AS activity_type,
    ec.user_id,
    'Entropy comparison' AS title,
    ec.label_a || ' vs ' || ec.label_b || ' (diff: ' || ec.entropy_diff_bits || ' bits)' AS detail,
    'info'::TEXT AS status,
    ec.compared_at AS event_time
FROM entropy_comparisons ec;

-- 15.4 Materialized View: Global Strength Distribution (course demonstration)
DROP MATERIALIZED VIEW IF EXISTS mv_global_strength_distribution;
CREATE MATERIALIZED VIEW mv_global_strength_distribution AS
SELECT
    'vault'::TEXT AS source_type,
    strength_rating,
    COUNT(*) AS total_count,
    ROUND(AVG(strength_score)::NUMERIC, 1) AS avg_score,
    ROUND(AVG(effective_entropy_bits)::NUMERIC, 1) AS avg_entropy
FROM stored_passwords
WHERE is_archived = FALSE
GROUP BY strength_rating
UNION ALL
SELECT
    'analysis'::TEXT AS source_type,
    strength_rating,
    COUNT(*) AS total_count,
    ROUND(AVG(strength_score)::NUMERIC, 1) AS avg_score,
    ROUND(AVG(effective_entropy_bits)::NUMERIC, 1) AS avg_entropy
FROM password_analyses
GROUP BY strength_rating
WITH DATA;

CREATE UNIQUE INDEX IF NOT EXISTS uq_mv_strength_dist
    ON mv_global_strength_distribution (source_type, strength_rating);

-- ----------------------------------------------------------------------------
-- 16. PARAMETERIZED SEARCH & ANALYTICS FUNCTIONS (PL/pgSQL)
-- ----------------------------------------------------------------------------

-- 16.1 Search stored passwords by label, URL, account ID, tag, category, or rating
CREATE OR REPLACE FUNCTION fn_search_vault(
    p_user_id     UUID,
    p_query       TEXT DEFAULT NULL,
    p_category_id INT DEFAULT NULL,
    p_rating      strength_rating DEFAULT NULL,
    p_only_reused BOOLEAN DEFAULT FALSE,
    p_only_fav    BOOLEAN DEFAULT FALSE
)
RETURNS TABLE (
    vault_id                BIGINT,
    entry_label             VARCHAR(120),
    category_id             INT,
    category_name           VARCHAR(60),
    category_color          CHAR(7),
    service_url             TEXT,
    account_identifier      VARCHAR(160),
    masked_preview          VARCHAR(40),
    password_length         SMALLINT,
    char_pool_size          SMALLINT,
    raw_entropy_bits        entropy_bits_domain,
    effective_entropy_bits  entropy_bits_domain,
    strength_score          strength_score_domain,
    strength_rating         strength_rating,
    tags                    TEXT[],
    notes                   TEXT,
    is_favorite             BOOLEAN,
    reuse_count             BIGINT,
    is_reused               BOOLEAN,
    last_viewed_at          TIMESTAMPTZ,
    created_at              TIMESTAMPTZ,
    updated_at              TIMESTAMPTZ
)
LANGUAGE sql
STABLE
AS $$
    WITH q AS (
        SELECT NULLIF(BTRIM(p_query), '') AS term
    )
    SELECT
        v.vault_id,
        v.entry_label,
        v.category_id,
        v.category_name,
        v.category_color,
        v.service_url,
        v.account_identifier,
        v.masked_preview,
        v.password_length,
        v.char_pool_size,
        v.raw_entropy_bits,
        v.effective_entropy_bits,
        v.strength_score,
        v.strength_rating,
        v.tags,
        v.notes,
        v.is_favorite,
        v.reuse_count,
        v.is_reused,
        v.last_viewed_at,
        v.created_at,
        v.updated_at
    FROM v_vault_entries_detailed v
    CROSS JOIN q
    WHERE v.user_id = p_user_id
      AND (p_category_id IS NULL OR v.category_id = p_category_id)
      AND (p_rating IS NULL OR v.strength_rating = p_rating)
      AND (NOT p_only_reused OR v.is_reused = TRUE)
      AND (NOT p_only_fav OR v.is_favorite = TRUE)
      AND (
          q.term IS NULL
          OR v.entry_label ILIKE '%' || q.term || '%'
          OR COALESCE(v.account_identifier, '') ILIKE '%' || q.term || '%'
          OR COALESCE(v.service_url, '') ILIKE '%' || q.term || '%'
          OR v.vault_id::TEXT = q.term
          OR v.category_name ILIKE '%' || q.term || '%'
          OR EXISTS (SELECT 1 FROM unnest(v.tags) t WHERE t ILIKE '%' || q.term || '%')
          OR v.search_tsv @@ plainto_tsquery('english', q.term)
      )
    ORDER BY v.is_favorite DESC, v.updated_at DESC;
$$;

-- 16.2 Search registered users by Full Name, User ID (CG-1001), Username, or Email
CREATE OR REPLACE FUNCTION fn_search_users(p_query TEXT DEFAULT NULL)
RETURNS TABLE (
    user_id        UUID,
    user_code      VARCHAR(16),
    full_name      VARCHAR(120),
    username       TEXT,
    email          TEXT,
    role           user_role,
    department     VARCHAR(80),
    is_active      BOOLEAN,
    last_login_at  TIMESTAMPTZ,
    created_at     TIMESTAMPTZ,
    vault_count    BIGINT,
    analysis_count BIGINT,
    avg_vault_score NUMERIC
)
LANGUAGE sql
STABLE
AS $$
    WITH q AS (
        SELECT NULLIF(BTRIM(p_query), '') AS term
    )
    SELECT
        s.user_id,
        s.user_code,
        s.full_name,
        s.username,
        s.email,
        s.role,
        s.department,
        s.is_active,
        s.last_login_at,
        s.created_at,
        s.vault_count,
        s.analysis_count,
        s.avg_vault_score
    FROM v_user_security_summary s
    CROSS JOIN q
    WHERE q.term IS NULL
       OR s.full_name ILIKE '%' || q.term || '%'
       OR UPPER(s.user_code) ILIKE '%' || UPPER(q.term) || '%'
       OR s.username ILIKE '%' || q.term || '%'
       OR s.email ILIKE '%' || q.term || '%'
       OR COALESCE(s.department, '') ILIKE '%' || q.term || '%'
       OR s.user_id::TEXT = q.term
    ORDER BY s.created_at DESC;
$$;

-- 16.3 Return user dashboard metrics as JSONB
CREATE OR REPLACE FUNCTION fn_get_user_dashboard(p_user_id UUID)
RETURNS JSONB
LANGUAGE sql
STABLE
AS $$
    SELECT jsonb_build_object(
        'user_summary', (SELECT to_jsonb(s) FROM v_user_security_summary s WHERE s.user_id = p_user_id),
        'global_users_count', (SELECT COUNT(*) FROM users),
        'global_vault_count', (SELECT COUNT(*) FROM stored_passwords WHERE is_archived = FALSE),
        'global_analyses_count', (SELECT COUNT(*) FROM password_analyses),
        'global_audit_count', (SELECT COUNT(*) FROM audit_log),
        'rating_breakdown', COALESCE((
            SELECT jsonb_agg(jsonb_build_object(
                'rating', r.rating,
                'vault_count', COALESCE(v.cnt, 0),
                'analysis_count', COALESCE(a.cnt, 0)
            ) ORDER BY r.ord)
            FROM (VALUES
                ('weak'::strength_rating, 1),
                ('medium'::strength_rating, 2),
                ('strong'::strength_rating, 3),
                ('very_strong'::strength_rating, 4)
            ) AS r(rating, ord)
            LEFT JOIN (
                SELECT strength_rating, COUNT(*) AS cnt
                FROM stored_passwords
                WHERE user_id = p_user_id AND is_archived = FALSE
                GROUP BY strength_rating
            ) v ON v.strength_rating = r.rating
            LEFT JOIN (
                SELECT strength_rating, COUNT(*) AS cnt
                FROM password_analyses
                WHERE user_id = p_user_id
                GROUP BY strength_rating
            ) a ON a.strength_rating = r.rating
        ), '[]'::JSONB),
        'category_breakdown', COALESCE((
            SELECT jsonb_agg(jsonb_build_object(
                'name', pc.name,
                'color', pc.color_hex,
                'count', COALESCE(c.cnt, 0)
            ) ORDER BY COALESCE(c.cnt, 0) DESC, pc.name ASC)
            FROM password_categories pc
            LEFT JOIN (
                SELECT category_id, COUNT(*) AS cnt
                FROM stored_passwords
                WHERE user_id = p_user_id AND is_archived = FALSE
                GROUP BY category_id
            ) c ON c.category_id = pc.category_id
        ), '[]'::JSONB)
    );
$$;
