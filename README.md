# repo-secret-auditor

A zero-dependency Python pre-commit scanner for catching hardcoded API keys, private keys, and database URIs before they reach a remote Git repository.

## Why This Exists

Most credential leaks happen during routine debugging—a developer temporarily pastes a staging database URI or an AWS key into a script, forgets to revert it, and pushes the commit. Heavy enterprise scanners often require Docker containers, external binaries, or complex YAML configurations just to run locally.

This tool stays deliberately minimal: it runs on standard Python 3.8+ with zero third-party packages, making it fast enough to hook directly into `.git/hooks/pre-commit`.

## Practical Edge Cases Handled

* **Extensionless Binaries:** Compiled artifacts or SQLite dumps without standard extensions are skipped by inspecting the first 1024 bytes for null bytes (`\x00`).
* **Log Redaction:** Matched strings are masked (`AKIA...MPLE`) in terminal output so running the scanner inside CI runners does not expose sensitive values in build logs.
* **Inline Suppression (`# nosec`):** Test fixtures containing dummy tokens can be explicitly bypassed by adding `nosec` to the line, reducing alert fatigue.
* **Minified Assets:** Lines over 4,096 characters (such as bundled JavaScript files) are skipped to avoid regex backtracking stalls.

## Usage

Clone the repository and run the audit against any local directory:

```bash
git clone https://github.com/Commander7X-404/repo-secret-auditor.git
cd repo-secret-auditor
python3 audit_secrets.py /path/to/target-project
```

### Sample Output

```text
Audit failed: 2 potential secret(s) detected.

[AWS Access Key ID] config/settings.py:14
    Context: AWS_ACCESS_KEY = "AKIA...MPLE"

[Database Connection URI] docker-compose.yml:28
    Context: DATABASE_URL=post...prod
```

### Exit Codes

* `0`: Scan completed with no matches.
* `1`: One or more potential secrets detected.
* `2`: Target path is invalid or unreadable.

## Running Tests

To verify detection rules and edge-case exclusions using Python's built-in test runner:

```bash
python3 -m unittest test_audit_secrets.py
```

## Known Trade-offs

* **Entropy vs. Patterns:** Regular expression matching reliably catches structured credentials (AWS keys, GitHub tokens, PEM headers), but it will miss randomly generated passwords assigned to generic variable names like `password = "x8#mK9$pL2@vQ"`.
* **Substring Suppression:** Inline suppression checks for the substring `nosec` anywhere on the line rather than parsing language-specific comment tokens, keeping the scanner language-agnostic at the cost of occasional broad exclusions.
