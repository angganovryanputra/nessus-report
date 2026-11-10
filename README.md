# Nessus Report Generator

Turns Nessus `.nessus` XML into branded per-IP English PDF reports.

## Local setup

```
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"
.venv/Scripts/python -m playwright install chromium   # browser used for PDF rendering
```

## CLI

```
nessus-report generate scan.nessus --out reports/ [--client-name TEXT] [--consultant-name TEXT]
    [--cover A|B|C] [--client-logo logo.png] [--consultant-logo logo.png]
    [--hosts 10.0.0.1,10.0.0.2] [--names names.csv] [--workers N]
```

`names.csv` has columns `ip,name` (header row optional). Exit code 1: a host failed
validation (no PDF written for it); exit code 2: the file could not be parsed.
