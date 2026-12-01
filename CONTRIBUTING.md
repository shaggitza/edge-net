# Contributing to Edge Net

Edge Net is a developer preview: an Home Assistant integration plus an ESPHome
runtime that executes rules locally on a mesh of edge nodes. Contributions are
welcome, but please keep the project's safety boundaries intact.

## Ground rules

- **Never test on someone else's production installation or devices.** Work in
  an isolated lab: a spare Home Assistant instance and spare hardware only.
- No firmware upload to a device whose exact model and hardware profile have
  not been reviewed, and whose serial/USB recovery has not been verified.
- Do not add ways to skip board, image or size checks, and do not weaken
  authenticated recovery.
- Keep secrets, Home Assistant state, native preferences, toolchains and
  firmware artifacts out of Git.

## Architecture invariants

These are not stylistic preferences; changes that break them will be rejected.

1. Home Assistant owns the desired rules. Firmware holds an acknowledged,
   derived snapshot of them.
2. Rules live in RAM on every node. Only the small set of always-powered
   keepers elected by the mesh itself persist them to flash, and a rejoining
   node fetches its rules from its neighbours.
3. Home Assistant never takes over a mesh rule automatically, and a device being
   offline is never a reason to enable a fallback.
4. A rule returns to Home Assistant only after every enrolled node that could
   run it reports a later epoch; the guard condition on every managed
   automation must stay in place.
5. Rule validation is bounded in both Python and C++, persistence happens after
   acknowledgement, and configuration changes cancel pending timers.

## Development

Requires Python 3.14 and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --group dev      # test and lint toolchain
uv run pytest            # unit tests
uv run ruff check .      # lint
uv run ruff format .     # format
```

Firmware builds use the pinned ESPHome toolchain:

```bash
uv sync --group firmware
uv run esphome compile examples/<example>.yaml
```

The `dev` and `firmware` groups are mutually exclusive in `pyproject.toml`;
sync one at a time.

Run the checks that apply to what you changed:

| Change                  | Expected                                                       |
| ----------------------- | -------------------------------------------------------------- |
| Python integration      | `uv run pytest`, `uv run ruff check .`                          |
| Firmware C++/ESPHome    | compile the affected example, plus the native test suite         |
| Config flow / strings   | validate JSON, keep translations in sync with `strings.json`     |
| Manifest or HACS files  | hassfest-compatible keys and ordering                            |

## Pull requests

- Keep the change focused, and describe what is **simulated**, **compiled**, or
  **verified on real hardware**.
- Add or update tests for behaviour changes; a fix without a test needs a note
  explaining why.
- Update `CHANGELOG.md` under "Unreleased".
- Do not reformat unrelated files.
- Security issues go through [SECURITY.md](SECURITY.md), never a pull request.

## Licensing

By contributing you agree that your work is licensed under the Apache License
2.0, as described in [LICENSE](LICENSE).
