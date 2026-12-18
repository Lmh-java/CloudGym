# CloudGym: notes for agents

## Checks

Run `uv sync --frozen --group dev`, then `uv run pytest tests -q` and
`uv run bench run experiments/smoke.yml --dry-run`. CI runs the same three steps.
Keep a behavior change, its regression tests, and the user documentation it
affects in the same change. User documentation is `README.md`, `CONTRIBUTING.md`,
and the pages in `docs/`; keep their commands, paths, and examples consistent
with the code.

If you change a case, also run `uv run validate-case <case-dir>` and
`uv run pytest tests/cases/test_oracles.py -q`. If you change the leaderboard
site, run `npm run format:check`, `npm run build`, and `npm test` from `site/`.

## Testing

- Keep the default suite offline. Use the fake AWS services and agents the tests
  already provide, and the recorded fixtures in `tests/fixtures/` and in each
  case's `evaluator/`, instead of real AWS clients or model CLIs. CI blocks
  external networking, so a test that reaches the internet fails there.
- While working, run the focused tests listed in `CONTRIBUTING.md`. Run the full
  suite before finishing.
- Never edit an oracle fixture's expected verdict, or re-record a fixture, just to
  make a test pass. Do it only for an intended change in case behavior, and review
  the diff.
- Report skipped tests. The oracle tests skip when `opa` is not on `PATH`, and the
  bubblewrap sandbox tests skip without Linux namespace support. Two capability
  fixture tests always skip because the sandbox SCP denies those types.

## Branches

Make each change on its own branch from `main`, named `feat/<topic>` or
`fix/<topic>`. Do not merge into `main`; the maintainer merges by hand.

## Commit messages

Write each commit message as a single line, with no body or trailers. Start it
with a type prefix: `feat:`, `fix:`, `perf:`, `refactor:`, `docs:`, `test:`, or
`chore:`. For example, `fix: sweep unattached EBS volumes in sandbox cleanup`.

- Use the imperative mood, lowercase after the prefix, and no trailing period.
- Name the specific change in about 72 characters. Put the reasoning in the pull
  request.
- Make one logical change per commit, including its tests and documentation.
