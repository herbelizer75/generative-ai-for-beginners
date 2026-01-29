# Drop-Folder Watcher (Windows)

## Overview
This tool watches a configured drop folder on Windows, waits until new or modified files are stable, computes their SHA-256 hash, and logs a READY (or SKIP) state exactly once per unique file content.

## Requirements
- Python 3.10+
- `watchdog`
- `PyYAML`

Install dependencies (example):

```bash
pip install -r requirements.txt
```

## Usage

```bash
python watcher.py --config config.yaml
```

The run artifacts will be written to `runs/<timestamp>/` and the idempotency database to `state/state.db`.
