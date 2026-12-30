-- ============================================================================
-- CIPHERGUARD PASSWORD SUITE — POSTGRESQL COURSE SHOWCASE QUERIES
-- File: db/03_queries_demo.sql
-- Purpose: 12 authentic queries demonstrating PostgreSQL concepts for viva,
--          lab reports, and live demonstrations in pgAdmin / psql.
-- ============================================================================

-- Q1: Multi-table JOIN — All active stored passwords with owner & category
SELECT
    u.user_code,
    u.full_name,
    pc.name AS category,
    sp.entry_label,
    sp.masked_preview,
    sp.effective_entropy_bits,
    sp.strength_score,
    sp.strength_rating
FROM stored_passwords sp
JOIN users u ON u.user_id = sp.user_id
JOIN password_categories pc ON pc.category_id = sp.category_id
WHERE sp.is_archived = FALSE
ORDER BY u.user_code, sp.strength_score ASC;

-- Q2: Window Function — Detect reused passwords per user
SELECT
    user_code,
    owner_name,
    entry_label,
    category_name,
    strength_rating,
    reuse_count,
    is_reused
FROM v_vault_entries_detailed
WHERE is_reused = TRUE
ORDER BY reuse_count DESC, user_code;

-- Q3: Window Function — Rank users by average vault security score
SELECT
    user_code,
    full_name,
    vault_count,
    avg_vault_score,
    avg_vault_entropy,
    RANK() OVER (ORDER BY avg_vault_score DESC, avg_vault_entropy DESC) AS security_rank
FROM v_user_security_summary
ORDER BY security_rank;

-- Q4: CTE — Security risk breakdown per category
WITH category_metrics AS (
    SELECT
        pc.name AS category_name,
        COUNT(sp.vault_id) AS total_entries,
        COUNT(*) FILTER (WHERE sp.strength_rating = 'weak') AS weak_entries,
        COUNT(*) FILTER (WHERE sp.strength_rating IN ('strong', 'very_strong')) AS strong_entries,
        ROUND(AVG(sp.effective_entropy_bits)::NUMERIC, 1) AS avg_entropy
    FROM password_categories pc
    LEFT JOIN stored_passwords sp
        ON sp.category_id = pc.category_id AND sp.is_archived = FALSE
    GROUP BY pc.category_id, pc.name
)
SELECT
    category_name,
    total_entries,
    weak_entries,
    strong_entries,
    COALESCE(avg_entropy, 0) AS avg_entropy_bits,
    CASE
        WHEN total_entries = 0 THEN 'No Data'
        WHEN weak_entries > 0 THEN 'Needs Attention'
        ELSE 'Healthy'
    END AS status
FROM category_metrics
ORDER BY weak_entries DESC, total_entries DESC;

-- Q5: Parameterized Search Function — Find user by Name OR ID (CG-1001)
SELECT * FROM fn_search_users('CG-1001');
SELECT * FROM fn_search_users('Raza');

-- Q6: Full-Text Search (TSVECTOR + GIN index) across vault entries
SELECT
    entry_label,
    account_identifier,
    category_name,
    strength_rating
FROM v_vault_entries_detailed
WHERE search_tsv @@ plainto_tsquery('english', 'university OR github');

-- Q7: Trigram fuzzy search (pg_trgm) for misspelled names/labels
SELECT
    user_code,
    full_name,
    similarity(full_name, 'raza') AS sim_score
FROM users
ORDER BY sim_score DESC
LIMIT 5;

-- Q8: JSONB querying — Unpack most common weaknesses across password analyses
SELECT
    w.value::TEXT AS weakness_message,
    COUNT(*) AS occurrence_count
FROM password_analyses pa,
     LATERAL jsonb_array_elements_text(pa.weaknesses) AS w(value)
GROUP BY w.value
ORDER BY occurrence_count DESC
LIMIT 10;

-- Q9: Array querying (TEXT[] + GIN index) — Vault entries tagged 'critical' or 'work'
SELECT
    user_code,
    entry_label,
    tags,
    strength_rating
FROM v_vault_entries_detailed
WHERE tags && ARRAY['critical', 'university', 'work']::TEXT[];

-- Q10: Audit Log Inspection (populated automatically by PL/pgSQL triggers)
SELECT
    audit_id,
    table_name,
    record_id,
    action,
    actor_user_id,
    new_data->>'entry_label' AS label_after,
    changed_at
FROM audit_log
ORDER BY changed_at DESC
LIMIT 15;

-- Q11: Refresh Materialized View & inspect global strength distribution
REFRESH MATERIALIZED VIEW CONCURRENTLY mv_global_strength_distribution;
SELECT * FROM mv_global_strength_distribution ORDER BY source_type, strength_rating;

-- Q12: EXPLAIN ANALYZE — Prove GIN index / partial B-tree index usage
EXPLAIN ANALYZE
SELECT vault_id, entry_label, strength_rating
FROM stored_passwords
WHERE is_archived = FALSE
  AND tags @> ARRAY['work'];

-- Q13: Transaction Demo (Atomic update with ROLLBACK safety)
BEGIN;
    UPDATE stored_passwords
    SET is_favorite = TRUE
    WHERE vault_id = 1;
    SELECT vault_id, entry_label, is_favorite FROM stored_passwords WHERE vault_id = 1;
ROLLBACK;
