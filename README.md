# 🔍 DF Toolkit

A small, **dependency-free** Python CLI for everyday digital-forensics tasks:
integrity hashing, file metadata, and directory timelines. Read-only by design —
it never modifies the evidence it examines.

Built by [Mwafak Ali Al-Mustafa](https://github.com/mwafakm) — Cyber Security
Engineer, Digital Forensics.

## Features

- **`hash`** — MD5, SHA-1, SHA-256 and SHA-512 in a single read pass, for
  integrity verification and chain-of-custody records.
- **`metadata`** — size, MIME guess, permissions, and created/modified/accessed
  timestamps in UTC, as clean JSON.
- **`timeline`** — recursively walks a directory and emits a modification-time
  sorted activity timeline as JSON or CSV, ready for analysis or reporting.
- **Zero dependencies** — Python 3.10+ standard library only.
- **Unit-tested** — see `tests/`.

## Usage

```bash
# Hash evidence with every algorithm
python3 df_toolkit.py hash evidence.img

# Single algorithm
python3 df_toolkit.py hash evidence.img --algo sha256

# File metadata as JSON
python3 df_toolkit.py metadata document.pdf

# Directory timeline (JSON by default, CSV for spreadsheets)
python3 df_toolkit.py timeline ./case-files
python3 df_toolkit.py timeline ./case-files --format csv > timeline.csv
```

Example output:

```text
$ python3 df_toolkit.py hash evidence.img --algo sha256
sha256  9f2c...a41b  evidence.img
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Roadmap

- EXIF extraction for images
- Hash verification against a recorded manifest (`verify` command)
- Timeline filtering by date range and extension

## License

MIT — see [LICENSE](LICENSE).
