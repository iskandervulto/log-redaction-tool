# Log Redaction Tool

## Problem Statement
Application logs frequently capture sensitive data — emails, credit card numbers, SSNs, API keys — as a byproduct of normal logging. This creates compliance risk (GDPR, PCI-DSS, HIPAA) and exposes PII to anyone with log access, including insiders, junior developers debugging in production, and third-party vendors with SIEM access. A redaction tool scans log files and replaces sensitive data with type-labeled placeholders, producing a clean copy safe for storage, sharing, or export.

## Security Context — Who and Why

### Threat actors for log data
The biggest threat to log data isn't external hackers — it's **insiders and accidental exposure**. A junior developer pulls production logs to debug an issue and pastes them into a Slack channel. A third-party vendor has read access to your SIEM. A contractor gets log exports for analysis. None of these people are malicious, but they're all now looking at raw PII. The threat model is as much about careless handling as it is about intentional theft.

### Why "just don't log sensitive data" doesn't work
Developers log what's useful for debugging. A payment service logs the full request body because it helps trace failures — nobody stops to think "there's a credit card number in that JSON" in the moment. It's a systemic problem, not a laziness problem. Sensitive data leaks into logs because the logging happens at the code level where the priority is observability, not data protection.

### Where in the pipeline to redact
Three options, each with tradeoffs:
- **Before writing (pipeline-level):** Sensitive data never hits disk. Safest approach, but risks decontextualizing logs if redaction is too aggressive. This is what mature organizations prioritize.
- **After storage (what our tool does):** Preserves full context during writing, but creates a window where raw PII exists on disk. Valuable for auditing existing logs and cleaning before export.
- **On-demand before sharing:** Most efficient (only redact what's being used), but leaves a goldmine of PII at rest for anyone who gains access.

The industry standard is pipeline-level redaction as the primary layer, with post-storage tools like ours as a safety net for what slips through.

## Design Decisions

### Masking over tokenization
Tokenization maps sensitive values to reversible tokens stored in a vault — useful for payment processors but wrong for log redaction. If the redaction is reversible, it hasn't reduced the attack surface. Masking is a one-way operation: the original value is permanently replaced. We chose type labels (`[REDACTED_EMAIL]`) over partial masking (`j***e@g***m`) because partial masking leaks structural information (length, first/last characters) that narrows the search space for an attacker.

### Output to new file rather than in-place modification
Destructive operations on log files are risky — an overly aggressive regex could wipe legitimate data with no way to recover it. Writing to a separate `.redacted.log` file lets the user verify results before deleting the original. Principle: don't destroy data on behalf of the user.

### Sequential pattern matching with ordered patterns
Each sensitive data type has its own regex pattern, applied one at a time. This is less performant than a single combined regex (O(n*p) vs O(n)) but the difference is negligible for log-sized data. The tradeoff is maintainability — patterns can be added, removed, or debugged independently. Pattern order matters: specific patterns (API_KEY, which requires a keyword) run before broad patterns (CREDIT_CARD, which is just digits) to prevent double-matching.

### Context-based detection for unstructured secrets
Passwords and API keys have no predictable format — they can be any string. Detection relies on matching keywords (`api_key`, `token`, `secret`, `authorization`) adjacent to values, rather than matching the value itself. This is the same approach used by production secret scanners.

## Implementation Steps
1. Built CLI argument parsing and file validation (path existence, file vs directory)
2. Defined regex patterns for six data types: email, SSN, credit card, phone, IP address, API key
3. Implemented per-line redaction function that applies patterns sequentially and counts matches
4. Built file processing loop that reads input, redacts each line, writes output, and tracks affected line numbers
5. Added summary report showing total redactions, counts by type, and affected lines
6. Fixed Bearer token edge case — API key pattern wasn't matching when an intermediary word (`Bearer`) appeared between the keyword and the value

## Concepts Explored

### Regex for pattern detection
Regular expressions define the "shape" of data — an SSN is `\d{3}-\d{2}-\d{4}`, an email has `something@something.domain`. The key insight is that structured sensitive data (credit cards, SSNs, emails, phone numbers) has predictable formats, which makes regex the right detection tool. Each pattern must account for format variations — an SSN might appear as `123-45-6789`, `123 45 6789`, or `123456789`. A single rigid pattern will miss real data.

### Passwords: the undetectable secret
Unlike SSNs or credit cards, passwords have no predictable format — `monkey123` and `P@$$w0rd!` and a 64-character random string are all valid passwords. You cannot detect a password by looking at the value itself. The solution is **context-based detection**: match the keyword next to the value (`password=`, `passwd:`, `user_pw:`) rather than the value. Content is unknowable; context is matchable.

### Data protection: three distinct approaches
- **Masking** — replace with `****` or a label. One-way, permanent. Original is gone. This is what our tool does.
- **Tokenization** — replace with a random token (`tok_8f3a2b`) that maps to the original in a secure vault. Reversible via lookup. Used by payment processors like Stripe.
- **Encryption** — scramble with a key, reversible with that key.

For log redaction, masking is correct because reversibility defeats the purpose. If someone can undo the redaction, you haven't reduced the attack surface.

### Partial masking leaks information
Replacing `john.doe@gmail.com` with `j******e@g*******m` preserves the first/last characters, the length, and the domain structure. This narrows the search space significantly for an attacker. Type labels like `[REDACTED_EMAIL]` convey what *kind* of data was there (useful for investigation) without leaking any of the actual value.

### Performance: readability vs optimization
Sequential pattern scanning (one regex at a time) is O(n*p) while a combined single regex would be O(n). For log-line-sized data, the difference is negligible — you'd need millions of lines before it's measurable. The sequential approach wins on maintainability: each pattern is independent, easy to add/remove/debug. Rule of thumb: optimize for readability first, performance second, unless you've measured an actual bottleneck.

### Memory: readlines() vs streaming
`readlines()` loads the entire file into memory. A multi-gigabyte production log file would crash the tool. The alternative is line-by-line streaming (`for line in file:`), which uses constant memory regardless of file size. Our tool uses `readlines()` for simplicity, but a production version would stream.

### Known prefix detection for unlabeled secrets
Some API keys have recognizable prefixes even without labels — Stripe keys start with `sk_live_` or `pk_test_`, AWS keys start with `AKIA`, GitHub tokens start with `ghp_`. This allows detection without relying on adjacent keywords. A potential enhancement for more comprehensive coverage.

We saw this in action firsthand: our sample log contained a fake API key with a `sk_live_` prefix. When we pushed to GitHub, its **push protection** (which uses known-prefix detection) flagged the commit and blocked the push — even though the key was completely made up. We had to rewrite the git history to remove the offending commit entirely before GitHub would accept the push. A real-world demonstration that prefix-based secret scanning works, and a reminder that even test data can trigger security controls if it looks realistic enough.

## Challenges Encountered
- **Bearer token gap:** The initial API_KEY regex expected the value immediately after the keyword. `authorization: Bearer eyJhbG...` broke the pattern because of the intermediary word. Fixed by making the pattern tolerate an optional word between keyword and value.
- **Double-redaction risk:** If pattern A redacts text and pattern B matches part of the replacement string, you get nested redaction tags. Solved by ordering specific patterns before broad ones — once text is replaced, subsequent patterns don't match the placeholder.

## Lessons Learned
- **Regex as a detection tool:** Regular expressions are the right fit for structured sensitive data (SSNs, credit cards, emails) because these formats are predictable. For unstructured secrets (passwords, API keys), context-based detection using adjacent keywords is necessary.
- **Masking vs tokenization vs encryption:** Three distinct approaches to protecting data. Masking is one-way (permanent), tokenization is reversible via a lookup vault, encryption is reversible via a key. Log redaction calls for masking — reversibility defeats the purpose.
- **Redact at write time, not just at rest:** The safest approach is minimizing how long sensitive data exists in any form. Post-storage redaction (what our tool does) is valuable for catching what slipped through, but the industry standard is pipeline-level redaction before logs are written.

## References
- OWASP Logging Cheat Sheet
- PCI-DSS Requirement 3.4 (render PAN unreadable)
- GDPR Article 5(1)(f) — integrity and confidentiality principle
- Python `re` module documentation
