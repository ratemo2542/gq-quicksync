# gq — Git QuickSync

`gq` is a small Python command-line tool that reviews, commits, and pushes
your work. It shows the plan and asks before it changes anything, blocks
files that look like secrets, and never force-pushes.

The program is the single file [`gq.py`](gq.py). It has no third-party
runtime dependencies.

## Requirements

- Python 3.8 or newer
- git on your `PATH`

## Install

Run it directly:

```bash
python gq.py --help
```

Or install the console script from this checkout:

```bash
python -m pip install .
gq --help
```

A shell alias works too: `alias gq="python /path/to/gq.py"`.

## Commands

| Command | What it does |
| --- | --- |
| `gq status` | List pending changes on the current branch |
| `gq check` | Scan those changes for secrets, without committing |
| `gq sync` | Show a plan, ask, then commit and push |
| `gq sync --dry-run` | Show the plan only |
| `gq sync -m "Fix parser"` | Use your own commit message |
| `gq sync --split` | One commit per top-level folder |
| `gq sync --no-push` | Commit only |
| `gq sync --remote backup` | Push to that remote |
| `gq sync --yes` | Skip the question (for scripts) |
| `gq watch` | After you stop editing, offer to sync |
| `gq watch --auto` | Sync without asking (the secret scan still blocks) |
| `gq log -n 5` | Recent commits |
| `gq -C ~/projects/notes status` | Run against another repository |
| `gq selftest` | Run the built-in test suite |

`gq --version` prints the version.

## Safety

Every commit and file is listed, then gq waits for `y`. Unattended runs have
to opt in with `--yes`, or `watch --auto`.

Before anything is committed, gq blocks:

- names such as `.env`, private keys, credential files, and cloud key stores
- AWS, GitHub, Slack, Google, and Stripe-style tokens, JWTs, private-key
  blocks, and hard-coded password assignments
- files larger than 50 MiB

Findings name the file and line, not the secret. Templates such as
`.env.example` are allowed. A line containing `gq:allow-secret` is skipped.
`sync --allow-secrets` overrides the block (that flag is not available in
`watch`). This is a safety net, not a replacement for gitleaks or GitHub
push protection, and it does not scan history.

gq refuses to run during a merge, rebase, cherry-pick, or revert, when
conflicts are unresolved, or when a nested git repository is in the tree.
A rejected push leaves the new commits on your machine. gq never
force-pushes.

The push target is chosen before any commit:

1. `--remote NAME`, if you passed one (tracking config is left as it is)
2. otherwise the branch's upstream, including a different branch name
3. otherwise `origin`, or the only remote
4. otherwise gq stops and asks you to choose with `--remote`

## Watch mode

Every few seconds gq fingerprints the changed files: path, status,
modification time, size, and a content hash for files up to 1 MiB. Any
change restarts a quiet-period timer (`--settle`, default 15 seconds). gq
offers a sync only after files stop changing. Declining that offer does not
ask again until you edit again.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success, or nothing to do |
| 1 | Error |
| 2 | You declined the plan |
| 3 | Blocked by the secret scan |
| 130 | Interrupted |

## Limitations

- A file that is moved and also edited is committed as a delete plus an add.
- The whole repository is synced. `-C` selects which repository, not a folder
  inside it.
- Paths are taken from git's NUL-separated output, so spaces, quotes, and
  newlines in file names are preserved. Review the plan: gq is a helper, not
  a guarantee.

## Development

CI installs the pinned tools in [`requirements.txt`](requirements.txt)
(pytest, ruff, pip-audit). Those are not runtime dependencies of `gq`.
Lint and tests run on Python 3.10–3.13. The dependency audit runs on
3.12: `pip-audit` pulls in `filelock`, and the releases that fix its
current advisories require Python 3.11 or newer.

```bash
python -m pip install -r requirements.txt
python -m ruff check .
python -m pytest -q
python gq.py selftest
python -m pip_audit -r requirements.txt
```

[`pyproject.toml`](pyproject.toml) is the package metadata. The version there
matches `__version__` in `gq.py`.

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 Lucky Samuel.
