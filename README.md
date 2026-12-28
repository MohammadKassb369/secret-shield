# secret-shield

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies](https://img.shields.io/badge/runtime%20dependencies-zero-brightgreen)
![License](https://img.shields.io/badge/license-MIT-blue)

**A zero-dependency pre-commit privacy and API-key scanner.** Catch credentials before they reach Git history; findings are masked so secrets do not end up in terminal or CI logs.

Accidentally committed API keys and database passwords can expose customer data, incur cloud charges, and require painful credential rotation. `secret-shield` scans staged additions in milliseconds, and can also scan a directory on demand.

## Install and protect a repository

On modern Linux and macOS, system Python may block global `pip install` (PEP 668). For a published install, use `pipx install secret-shield`. If you are installing from a checkout, use `pipx install .`, or install in a virtual environment:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

For development, replace the last command with `python -m pip install -e .` to install in editable mode.

```bash
cd your-repository
secret-shield install-hook
```

The hook requires the `secret-shield` command to be available in the environment used for Git commits.

## Usage

```console
$ secret-shield scan ./my-project
secret-shield: found 1 potential secret(s)
  config/settings.env:4 [OpenAI API key] sk-pro****...****abcd
    OPENAI_API_KEY=sk-pro****...****abcd

$ secret-shield staged
secret-shield: no secrets detected
Scanned 3 file(s).

$ secret-shield version
secret-shield 0.1.0
```

Exit status is `1` when findings are present, `0` when clean, and `2` for operational errors. The staged command scans only added lines from `git diff --cached --unified=0`. Full scans skip `.git` metadata and binary files.

To remove the hook, run `secret-shield uninstall-hook`. Existing pre-commit hook contents are retained; uninstall removes only the block managed by secret-shield.

## Detection coverage

| Provider / type | Detection |
| --- | --- |
| AWS | Access key IDs and high-risk credential assignments |
| OpenAI | `sk-` and project API keys |
| Anthropic | `sk-ant-` keys |
| Google | Gemini / Cloud API keys |
| GitHub | Classic and fine-grained personal access tokens |
| Stripe | Test and live secret keys |
| Slack | Workspace and bot tokens |
| Databases | Passwords embedded in PostgreSQL, MySQL, MongoDB, and Redis URLs |
| Private keys | RSA, EC, OpenSSH, and generic PEM private-key headers |
| JWT | Three-part JSON Web Tokens |
| Unknown values | Shannon entropy heuristic for high-entropy tokens |

Secret detection is heuristic: findings should be reviewed, and a clean scan is not proof that a repository contains no credentials. Rotate any credential that may already have been exposed.

## Allowlisting

Add repository-relative glob patterns to `.secretshieldignore` (one pattern per line; blank lines and lines beginning with `#` are ignored). For a single known-safe line, add `# secret-shield: ignore` or `// secret-shield: ignore`. Use bypasses sparingly and never to suppress an actual credential.

Copy `.secretshieldignore.example` as a starting point. Patterns are matched against paths relative to the scan root; simple patterns without a slash also match file basenames.

## Development

```bash
python -m unittest discover -s tests -v
python -m secret_shield version
```

The runtime uses only the Python standard library. Build/install tooling is used only for packaging.

Contributions are welcome: please add focused tests for new detection rules, false positives, masking, and ignore behavior. Keep sample values synthetic.

## Roadmap

- Improve rule coverage and false-positive tuning.
- Add optional CI examples and performance benchmarks.
- Explore a separate team CI/CD dashboard for centralized repository monitoring and leak alerts; the CLI will remain free and open source.

## License

MIT. See [LICENSE](LICENSE).
