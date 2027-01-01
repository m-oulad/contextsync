# contextsync

**One project. Every AI. Zero repeated explanations.**

[![Tests](https://github.com/m-oulad/contextsync/actions/workflows/test.yml/badge.svg)](https://github.com/m-oulad/contextsync/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)

![Terminal demo: one contextsync command scans a small FastAPI project, writes PROJECT_CONTEXT.md and copies it to the clipboard](demo.gif)

contextsync is a local command-line tool that scans a software project and writes one
structured Markdown file, `PROJECT_CONTEXT.md`, that you can hand to any AI assistant.

## The problem

Every time you switch AI tools or start a new conversation, you explain the same things
again: the folder layout, the frameworks, the dependencies, which files matter. It costs
time and tokens, and each assistant ends up with a slightly different picture.

## The solution

Run one command. contextsync reads the project, detects its technologies, picks the files
that matter most, redacts likely secrets, and writes a single document that works in Claude,
ChatGPT, Cursor, OpenCode, or anything else that accepts text.

## Why I Built This

I move between Claude, ChatGPT and Cursor all the time. Each one is good at something, but
none of them knows what I told the others. I kept typing the same introduction: this is the
stack, this is where the routes live, this is the config file, please don't touch that folder.

I wanted something small that would write that introduction for me, from the code itself, and
that I could trust to run on private projects because nothing leaves my machine. That is all
contextsync tries to do.

## Features

- **Technology detection:** languages, frameworks, package managers, build tools and dependencies.
- **Ranked source code:** entry points, manifests, routes, models and services come first,
  within a size budget.
- **Clean project tree** with depth and size limits.
- **`.gitignore` support**, including nested files and negation.
- **Secret protection:** sensitive files are skipped and likely credentials are redacted.
- **Approximate token count**, so you know what you are about to paste.
- **Clipboard copy** on Windows, macOS and Linux.
- **Optional `AGENTS.md` and `CLAUDE.md`** with short, project-specific instructions.
- **One file, no dependencies.** Python 3.9 or newer is all you need.

## Installation

```bash
git clone https://github.com/m-oulad/contextsync.git
cd contextsync
python contextsync.py --version
```

There is nothing to install. `contextsync.py` is self-contained, so you can also copy that one
file wherever you like.

## Quick Start

```bash
python contextsync.py /path/to/project                  # write PROJECT_CONTEXT.md
python contextsync.py /path/to/project --copy --force   # refresh it and copy it
python contextsync.py /path/to/project --tree-only --force   # summary without source code
```

Then paste the file into your assistant, or ask it to read `PROJECT_CONTEXT.md`.

## Options

| Argument | Description |
|---|---|
| `path` | Project directory. Defaults to the current directory. |
| `--tree-only` | Overview, technologies, tree and statistics, without source code. |
| `--max-kb N` | Largest source file to include, in KB. Default: 100. |
| `--copy` | Also copy the Markdown to the clipboard. |
| `--output FILE` | Output file, relative to the current directory. Default: `PROJECT_CONTEXT.md` inside the project. |
| `--force` | Overwrite existing output files. |
| `--agents` | Also write a concise `AGENTS.md` in the project. |
| `--claude` | Also write a concise `CLAUDE.md` in the project. |
| `--version` | Show the version. |
| `--help` | Show help. |

Exit codes: `0` success, `1` runtime error, `2` invalid arguments.

Existing files are never replaced without `--force`. An `AGENTS.md` or `CLAUDE.md` that you
wrote yourself is never replaced at all.

Clipboard support uses `clip` on Windows, `pbcopy` on macOS, and `wl-copy` or `xclip` on Linux.
If none is available, the file is still saved.

## Example output

Terminal:

```text
contextsync v1.0.0

Scanning project...
Detected: Python, FastAPI
Files included: 5
Files excluded: 1
Potential secrets redacted: 1
Estimated tokens: 561

✓ PROJECT_CONTEXT.md generated successfully.
```

`PROJECT_CONTEXT.md` (shortened):

````markdown
# Project Context: task-api

## Project Overview

- **Project name:** `task-api`
- **Root directory:** `task-api/`
- **Detected type:** Backend web application or API
- **Main languages:** Python
- **Description:** A small HTTP service that stores and lists personal tasks. (from `README.md`)

## Project Structure

```text
task-api/
├── app/
│   ├── config.py
│   └── main.py
├── tests/
│   └── test_main.py
├── README.md
└── requirements.txt
```

## Important Files

- `README.md`: Project documentation
- `requirements.txt`: Dependency manifest
- `app/main.py`: Conventional entry-point name

## Source Code Context

### `app/config.py`

```python
DATABASE_URL = "postgres://tasks:[REDACTED]@localhost:5432/tasks"
```
````

## Supported technologies

| Ecosystem | Manifests |
|---|---|
| Python | `requirements*.txt`, `pyproject.toml`, `Pipfile` |
| JavaScript / TypeScript | `package.json` |
| Rust | `Cargo.toml` |
| Go | `go.mod` |
| Java / Kotlin | `pom.xml`, `build.gradle`, `build.gradle.kts` |
| Ruby | `Gemfile` |
| PHP | `composer.json` |
| .NET | `*.csproj`, `*.fsproj`, `*.vbproj` |

Common frameworks such as Django, FastAPI, React, Next.js, Express, Spring Boot, Rails, Laravel
and ASP.NET Core are recognised from these files. Many more languages are recognised by file
extension.

## Security and privacy

contextsync makes no network requests. It never executes, installs or modifies anything in the
project it scans; it only writes the output files you ask for.

**Skipped entirely:** `.env` files, private keys, certificates, credential files, text files
named after passwords, secrets or tokens, databases, media, archives, binaries, lock files, and
folders such as `.git`, `node_modules`, `.venv` and `secrets`. Symbolic links and Windows
junctions are never followed. A folder whose `.gitignore` cannot be read is skipped too.

**Redacted:** common API key and token formats, private keys, password assignments, credentials
in connection strings, Kubernetes `Secret` values and similar patterns, replaced with
`[REDACTED]`.

### What secret detection cannot do

> **Do not rely on redaction alone. It works by matching patterns, so it will miss some secrets,
> and it sometimes hides harmless values.** Read the generated file before you share it.

In a blind check during the 1.0.0 release audit, 8 of 30 deliberately varied credential examples
were missed. Some of those forms were fixed afterwards, but expect others to exist. Typical misses:

- A secret with nothing nearby to identify it: `login("admin", "...")`, `hash("...")`,
  `echo "..." | sudo -S`, or a positional value in an SQL `INSERT`.
- A secret stored under an unrelated name, such as `x = "..."` or `value: ...`.
- A secret split into pieces, encoded, or assembled at runtime.
- Short tokens, and tokens from services whose format is not in the list.
- Obvious passwords that look like labels, such as `password = "password"`.

The safest approach is to keep real secrets out of source code altogether. If one appears in a
generated file, remove it and replace the credential.

The generated file contains your source code. Treat it with the same care as the project itself.

## Known limitations

- **`.gitignore`:** global excludes, `.git/info/exclude` and POSIX classes such as `[[:alpha:]]`
  are not supported. Files that Git already tracks are still ignored if a rule matches them.
  The built-in exclusions, including any folder named `secrets`, `build`, `env` or `vendor`,
  cannot be re-enabled with a negation rule.
- **Limits:** about 300 KB of source code in total and 20,000 files per scan. Files left out for
  size are listed in the document.
- **Repeated runs** recognise generated files by their first line. If you remove that comment from
  a file saved under a custom name, later scans treat it as ordinary documentation.
- **Token counts** assume about four characters per token. Real tokenizers will differ.
- **File importance** is guessed from names and locations, not from analysing the code.
- **Python 3.9 and 3.10** use a small built-in TOML reader that covers normal manifests, not the
  whole TOML specification.

## Roadmap

Planned, not implemented yet:

- [ ] Smart Context Mode: choose files based on the task at hand
- [ ] Incremental scanning
- [ ] Context Diff: show what changed since the last run
- [ ] AI-specific context profiles
- [ ] More framework detection
- [ ] Configurable ignore rules
- [ ] Improved token estimation
- [ ] Optional interactive mode
- [ ] Better context prioritization

## Contributing

Contributions are welcome, from typo fixes to roadmap items.

1. For larger changes, open an issue first so we can agree on the approach.
2. Fork the repository and create a branch.
3. Keep the tool dependency-free and compatible with Python 3.9.
4. Add a test for every change in behaviour, then run the suite:

   ```bash
   python -m unittest -v test_contextsync.py
   ```

5. Open a pull request that explains what changed and why.

New frameworks are an easy first contribution: most need one line in the `FRAMEWORKS` table.
If contextsync misses a secret, please open an issue with a **fake** example in the same format.

## License

[MIT](LICENSE) © 2026 Mohamed Oulad (m-oulad)
