# authkeyline 1.0.0 certification report

Reviewed revision: `595654019df8641ad2247f10628d3cf14d5ea927`. Neither release archive contains this report.

**Scope:** offline parsing, formatting, fingerprinting and command-line diagnostics for public key records. This is not a certification of server authorization, certificate signature verification or authentication. Five optional external integration cases were not run.

## Final scorecard

| Item | Result | Evidence |
| --- | --- | --- |
| 1 | PASS | Eleven exports, ten callable signatures and representative public results compared with PyPI 0.2.0. Changes are listed in the changelog. |
| 2 | PASS | Public exports resolve from `authkeyline`; examples use that import path. |
| 3 | PASS | 61 doctests and five README plus five GUIDE Python examples. |
| 4 | PASS | Strict mypy passed on source and tests; installed wheel includes `py.typed`. |
| 5 | PASS | Typed, bounded diagnostics do not repeat rejected arguments. Genuine output errors remain distinct from a closed reader. |
| 6 | PASS | Contracts cover public records, comments, options, signatures, hash formatting, file diagnostics and CLI exit behavior. |
| 7 | PASS | Twenty-six primary reference files verified by size and SHA-256. Independent RFC-derived public records and local fingerprint comparisons checked. |
| 8 | PASS | Separate clean install and actual PyPI 0.2.0 upgrade passed on Windows 3.13.17; external CLI, imports, pickle compatibility and pip check verified. |
| 9 | PASS | Seeded synthetic records and diagnostics, bounded errors, actual closed pipes and genuine output error controls in Windows and Ubuntu. |
| 10 | PASS | Nine available interpreters ran the offline test matrix. Verified-source supplement and remaining platform/optional omissions listed below. |
| 11 | PASS | Both native artifacts passed strict Twine; README links and static-format scope checked. |
| 12 | PASS | Dated 1.0.0 changelog records deliberate behavior changes and the first stable release. |
| 13 | PASS | Version 1.0.0, Production/Stable, Python 3.10 through 3.14, MIT metadata, project links and no runtime dependencies. |
| 14 | PASS | All 24 wheel entries and 67 sdist files inspected. License, typing marker and console entry point verified. No copied upstream documents or scratch files. |
| 15 | PASS | Ruff format and lint, strict mypy and offline pytest checks passed separately. |
| 16 | PASS | Independent reviewer checked artifacts, 26 references, nine interpreter counts and omissions, upgrade and mutation evidence. No open findings in the offline scope. |
| 17 | Ready | Release branch `release/1.0.0`; merge and registry verification are recorded separately. |
| 18 | PASS | Ten deliberate author mutations each failed a named shipped contract; baseline and restoration passed. |
| 19 | PASS | Five independent lenses converged within the stated offline scope. |

## Interpreter results

| Runtime | Base passed | Base skipped | Supplement passed |
| --- | ---: | ---: | ---: |
| Windows CPython 3.10.19 | 568 | 18 | 25 |
| Windows CPython 3.11.9 | 568 | 18 | 25 |
| Windows Blender CPython 3.11.11 | 568 | 18 | 25 |
| Windows CPython 3.12.12 | 568 | 18 | 25 |
| Windows CPython 3.13.2 | 568 | 18 | 25 |
| Windows CPython 3.13.17 | 568 | 18 | 25 |
| Windows CPython 3.14.2 | 568 | 18 | 25 |
| Windows CPython 3.14.2 free-threaded | 568 | 18 | 25 |
| Ubuntu WSL CPython 3.14.4 | 547 | 39 | 25 |

Ruff 0.17.0 format checked 58 files and lint passed; strict mypy 2.4.0 passed on 18 source files and 50 source and test files. The matrix evidence consists of the recorded terminal results.

The supplement ran against the same revision with all 26 references verified. It added 11 previously skipped cases per interpreter; its other 14 cases repeated local listing and fingerprint comparisons. Unique passes: 579 per Windows interpreter and 558 on Ubuntu. Remaining omissions: one POSIX-only test on Windows or 22 Windows-only tests on Ubuntu, one installed-wheel opt-in per row exercised separately, and five optional external integration cases on every row. The latter were not configured, run or certified. No daemon, authentication or host connection was used.

## Distribution and upgrade

The baseline wheel downloaded from public PyPI (0.2.0) had SHA-256 `48fba934977c73505f9a5d104ff623a1190eed191cdfc22c91e181388e88a16c`. The audited 1.0.0 wheel had SHA-256 `479d318a0c8fd0e307a41a98ffcbf2a18c55791e5ec969c13838fa58724522f6`; the sdist `105b67b8e0159f23e7fdfa637f12c6d32e65f1b3647fc9f008823b350ac14f73`. The wheel matches the independently installed preceding build byte for byte. The only expanded sdist changes are the changelog date and two contract files.

## Independent QA

| Lens | Result | Evidence |
| --- | --- | --- |
| A: API and docs | PASS | Five ordinary CLI modes match PyPI 0.2.0; ten document blocks and 43 focused checks on the final revision. |
| B: Correctness and references | PASS | Twenty-six fresh primary pins, 12 synthetic public records and 24 local fingerprint comparisons. Rechecked actual local fingerprints and CLI status at final revision. |
| C: Robustness | PASS | Seeded parser and diagnostic cases on Windows and Ubuntu, bounded argument errors, healthy stderr and real closed output. Final revision rechecked 18 genuine output errors and five usage controls on each platform. |
| D: Packaging and end to end | PASS | Both archives independently audited, genuine PyPI 0.2.0 upgrade and clean install, CLI subprocesses, four records and six pickle protocols. Reviewed nine interpreter records and documented omissions. |
| E: Contract strength | PASS | Eleven of eleven independent defensive mutations detected on the final revision, including mixed-case comment and original input text. All 19 package file hashes restored after each. |

## Author mutation evidence

Each baseline passed, every mutation caused an assertion failure, and the original bytes were restored after each run.

| Mutation | Test reporting FAILED |
| --- | --- |
| cli.no_choice_hint | test_cli.py::test_usage_error_does_not_repeat_input |
| cli.echo_unknown | test_cli.py::test_usage_error_does_not_repeat_input |
| cli.echo_flags | test_cli.py::test_usage_error_does_not_repeat_input |
| cli.usage_success | test_cli.py::test_usage_error_does_not_repeat_input |
| cli.json_check_lost | test_cli.py::test_check_with_json_keeps_empty_array |
| cli.problem_status_lost | test_cli.py::test_check_with_json_keeps_empty_array |
| cli.missing_input_status | test_qa_cli_round2.py::test_an_unreadable_file_then_a_broken_one_exits_2 |
| streams.no_text_flush | test_qa_round4_writer.py::test_a_text_only_stream_is_flushed_under_the_reader_check |
| streams.ignore_io | test_qa_round4_writer.py::test_an_output_error_that_is_not_a_closed_reader_is_raised |
| streams.fail_on_pipe | test_qa_round4_writer.py::test_a_text_only_stream_is_flushed_under_the_reader_check |
