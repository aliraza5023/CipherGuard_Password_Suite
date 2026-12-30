-- ============================================================================
-- CIPHERGUARD PASSWORD SUITE — SEED DATA (LOOKUP TABLES)
-- File: db/02_seed.sql
-- Purpose: Populates reference/lookup tables required by the application.
--          Demo users, encrypted vault entries, analyses, and mutation runs
--          are seeded by `setup_db.py` so account hashes use real scrypt and
--          vault entries use real AES-256-GCM encryption matching the app key.
-- ============================================================================

-- 1. Password Vault Categories
INSERT INTO password_categories (slug, name, description, color_hex)
VALUES
    ('banking',       'Banking & Finance', 'Banks, wallets, brokerage, and payment gateways', '#10b981'),
    ('email',         'Email & Cloud',     'Primary email providers, Drive, iCloud, Outlook', '#38bdf8'),
    ('university',    'University & LMS',  'Student portals, LMS, library, and exam systems', '#a855f7'),
    ('social',        'Social Media',      'Social networks, messaging, and community apps',  '#ec4899'),
    ('development',   'Development',       'GitHub, GitLab, servers, databases, and APIs',    '#f59e0b'),
    ('shopping',      'Shopping',          'E-commerce accounts and subscription stores',     '#f97316'),
    ('entertainment', 'Entertainment',     'Streaming platforms, gaming, and media apps',     '#06b6d4'),
    ('other',         'Other',             'Miscellaneous accounts and shared lab logins',    '#64748b')
ON CONFLICT (slug) DO UPDATE SET
    name = EXCLUDED.name,
    description = EXCLUDED.description,
    color_hex = EXCLUDED.color_hex;

-- 2. Attacker Hardware Speed Models (aligned with Crack Time Estimator UI)
INSERT INTO attack_models (code, label, guesses_per_second, description, is_default)
VALUES
    ('online_throttled', 'Online throttled attack (100 guesses / sec)',                    100,              'Rate-limited login form with lockout/CAPTCHA defenses.',         FALSE),
    ('online_botnet',    'Online unthrottled botnet (10,000 guesses / sec)',               10000,            'Distributed credential stuffing across weak endpoints.',         FALSE),
    ('single_gpu',       'Offline fast hash, single GPU (1 billion guesses / sec)',        1000000000,       'Consumer RTX-class GPU cracking unsalted fast hashes.',          TRUE),
    ('gpu_cluster',      'Offline GPU rig cluster, MD5/NTLM (100 billion guesses / sec)',  100000000000,     'Dedicated multi-GPU cracking rig.',                              FALSE),
    ('nation_state',     'Nation-state / ASIC array (10 trillion guesses / sec)',          10000000000000,   'Massive specialized hardware cluster.',                          FALSE)
ON CONFLICT (code) DO UPDATE SET
    label = EXCLUDED.label,
    guesses_per_second = EXCLUDED.guesses_per_second,
    description = EXCLUDED.description,
    is_default = EXCLUDED.is_default;
