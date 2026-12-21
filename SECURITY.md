# Security policy

Report vulnerabilities privately through GitHub's "Report a vulnerability" (Security tab) rather
than a public issue. Expect an acknowledgement within a week.

Scope notes: ismkit downloads files over HTTPS and verifies them against pinned or git-derived
hashes before use; it treats CBOM and catalog files as untrusted data (JSON/YAML safe loading,
HTML output is escaped). Findings about the correctness of ISM interpretation are ordinary
issues, not vulnerabilities.
