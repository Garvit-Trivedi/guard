# guard

`guard` is a lightweight, offline, cross-platform (Windows, Linux, macOS) command line tool for personal security and system health checks. It requires Python 3.10+, uses very little RAM, and runs without any AI models or paid services.

## Installation

```bash
pip install -r requirements.txt
```

## Usage

Run `python guard.py --help` to view all commands.

### `procs` (implemented)

Inspect running processes, sort by RAM or CPU, and flag suspicious paths or high resource usage:

```bash
# Show top 10 processes by RAM usage (default)
python guard.py procs

# Show top 20 processes
python guard.py procs --top 20

# Sort by CPU usage
python guard.py procs --sort cpu

# Sort top 5 processes by RAM and output JSON
python guard.py procs --top 5 --sort ram --json
```

Flag rules checked for each process:
- **DANGER**: Executable runs from a `Temp`, `AppData\Local\Temp`, or `/tmp` folder (`Runs from temp folder`)
- **WARNING**: Executable runs from a `Downloads` folder (`Runs from Downloads folder (is it installed properly?)`)
- **WARNING**: Executable path is missing or unreadable for a non-system process (`Cannot read program path`)
- **WARNING**: RAM usage above 1500 MB or CPU usage above 80% (`High resource usage`)

Trusted path prefixes can be added to `TRUSTED_PATH_PREFIXES` in `modules/procs.py` to skip folder rules.

### Placeholder Commands (coming later)

These subcommands are registered and currently print `Not implemented yet`:

```bash
python guard.py net
python guard.py startup
python guard.py scan
python guard.py web
python guard.py code
python guard.py watch
python guard.py explain
python guard.py fix
```

## Running Tests

```bash
python -m pytest
```

