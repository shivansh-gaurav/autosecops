# Red–Blue compatibility

Blue accepts a shared `Finding` from `RedAgent.investigate()` or from the list
returned by `RedAgent.investigate_all()`. Each proposal handles one finding.
Both enum and string CWE labels are supported, including labels with no
configured repair guidance.

## Caller contract

- Pass a reproduced finding and at least one reproduced evidence record. Every
  reproduced record must match the finding's CWE and endpoint.
- Supply non-empty source text, a positive integer attempt number, and optional
  string retry feedback. Single-file proposals require the target and finding
  paths to identify the same authorized file after normalization. Blue preserves
  the caller's target spelling in the single-file candidate.
- Multi-file proposals take a non-empty mapping of safe relative paths to source
  text, including the finding file. Paths must be distinct after normalization.
  A response may patch a subset of these files and each returned target must
  resolve to a distinct supplied path. Blue returns normalized multi-file targets.
- Use `scope_policy` for endpoint and candidate-file authorization, or omit it
  to use the default policy. With legacy `allowed_files`, the caller's pipeline
  owns endpoint authorization. Blue snapshots its allowlists at construction.
- Pass `repair_guidance` to replace the default CWE guidance mapping. A missing
  label uses generic instructions. Guidance is independent of authorization.

## Provider contract

| Method | Requested JSON object |
| --- | --- |
| `propose_patch` | Exactly `rationale` and `patched_content`, both non-empty strings. |
| `propose_patches` | Exactly `rationale` and `patches`. The rationale is a non-empty string and patches is a non-empty list. Each patch has exactly three non-empty string fields, `target_file`, `rationale`, and `patched_content`. |

Each `patched_content` contains complete replacement text. Both parsers accept
plain JSON and a single enclosing lowercase `json` Markdown fence. The
multi-file parser also accepts the legacy single-file object and binds it to the
normalized finding path. Duplicate JSON fields and malformed responses raise
errors. Provider exceptions propagate to the caller.

A valid proposal request makes one `generate_text` call. Blue returns an
in-memory candidate and leaves application, verification, retries, and stopping
decisions to the caller. Deterministic fixture results establish handoff and
parsing behavior only. Live-model effectiveness and repair correctness remain
unmeasured.

## Observed upstream issues

- Red can produce inconsistent metadata. `investigate()` can use the endpoint of
  the last proposed check, and `investigate_all()` can retain the model's claimed
  endpoint when reproduced evidence names another one. Blue rejects such findings
  before calling its provider and preserves the original finding as received.
- The shared `MockLLMClient` returned `rationale` and `checks` for a Blue repair
  prompt. Blue rejected that response. Contract tests use test-local clients.

The contract tests use both real Red entry points, static fictional FastAPI
sources, and synthetic evidence injected at the check-execution boundary. They
exercise Red's finding assembly and Blue's request and response contracts.
