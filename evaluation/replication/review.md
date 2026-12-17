# Independent review record

Use one record per attempt, including unsuccessful installations. Keep records private until the reviewer agrees to publication. A return channel is optional. No contact details are needed in the public evidence.

| Field | Reviewer entry |
| --- | --- |
| Checkout commit and date | |
| Level A, B or C from the [guide](README.md) | |
| Operating system family and Python version | |
| Docker / Ollama versions and model digests if applicable | |
| Time to first successful check | |
| First failed step and sanitized error category | |
| Additional manual steps or unclear instructions | |
| Which reported numbers matched or differed? | |
| Public completions and denominator per model | |
| Internal proposals, explicit denials and errors per model | |
| Any deviation from the protocol | |
| Permission to publish an anonymized summary | |

## Evidence status

The author-side rerun and automated report checks are internal evidence. No independent review is recorded for this protocol yet. [Issue 65](https://github.com/giselleevita/agent-security-gate/issues/65#issuecomment-7784378005) began with an earlier release and now also contains the document-study invitation. See the [reviewer hub](../../docs/reviewer-hub.md) for the separate tracks and pinned commits.

## Handling findings

Record the affected commit, expected and observed behavior, reproduction step and impact. Keep failures in the record. For each confirmed issue, link the fixing commit and a regression check. Mark it verified only after repeating the failed step. Route sensitive findings through the [security policy](../../SECURITY.md).
