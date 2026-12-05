# Harness log

Every time the agent makes the same kind of mistake twice, record it here with the permanent fix (hook, lint rule, policy, test). Real events only.

| Date | What went wrong | How it was caught | Permanent fix |
| --- | --- | --- | --- |
| 2026-12-05 | A principal exclusion `anything-but: {prefix: ".../assumed-role/terraform-ci"}` without a trailing `/` also exempted look-alike roles (`terraform-ci-backdoor`). Written once in the POC, then copied into a second rule. | Codex review of PR #1 (P1, two rules) | `tests/test_detections.py::test_no_rule_excludes_principals_by_a_loose_arn_prefix` fails any ARN exclusion prefix that does not end at `/`. |
