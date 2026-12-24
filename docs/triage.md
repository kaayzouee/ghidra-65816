# Labeling and triage

## Provision labels

After merge, a maintainer with write access runs

```bash
gh api --method POST repos/kaayzouee/ghidra-65816/dispatches -f event_type=create-triage-labels
```

Check **Actions → Create missing triage labels**. Repeat to confirm zero creations. The workflow preserves existing labels and flags conflicts.

## Classification

Opening workflows add `status: needs-triage` and eligible areas from [the catalog](../.github/triage/labels.json). Maintainers decide priority, reproduction and disposition.

PR classification uses trusted base code. Never run fork code in the privileged labeling workflow. Closed items and items with prior label removals require human review.

## Recover a failed run

1. Inspect the job summary and current labels.
2. Resolve missing labels, permissions or rate limits.
3. Re-run failed jobs. The run uses the original event revision.
4. Correct labels manually if the item changed or the rerun window expired.

## Validate changes

```bash
node --test .github/triage/classify.test.cjs
```

Use Node 24. Update both issue forms and tests when adding areas. Verify issue and PR labels after deployment, including fork PRs and manual corrections.

## Rollback

Disable the classification and provisioning workflows for immediate containment. Revert the integration through review. Existing labels remain.

See the [original operations guide](https://github.com/kaayzouee/ghidra-65816/blob/2989d7ca1fb353b324a8e40222b9cf005d69666f/docs/triage.md) for permissions, failure cases and deployment checks.
