# Signature lists

Drop SHA-256 hash lists here (`*.txt` or `*.csv`). They are compiled into a sorted,
memory-mapped database on the next service start.

Recommended source: MalwareBazaar's full SHA-256 export
(`https://bazaar.abuse.ch/export/txt/sha256/full/`). Unzip and place `full_sha256.txt`
in this folder; one hash per line, `#` comments and quoted CSV columns are accepted.

Installed location: `/etc/sentry-core/signatures` (Linux) or
`C:\ProgramData\SentryCore\config\signatures` (Windows).
