# Limitations

The guard is a policy layer inside your process. It is not an isolation boundary. This page lists what it misses. [THREAT_MODEL.md](THREAT_MODEL.md) has the assets, the attacker model and the non-goals.

## Semantic paraphrase

Tainted prose rewritten so it shares no identifiers and no six-word shingles with its source is invisible to the guard. `injection-then-sink` covers the same-turn case only when the source itself scores as injection.

For derivations your application can see, such as structured-output fields and summaries, `guard.derive(value, fromSourceIds)` carries the label explicitly. Nothing carries it for a paraphrase the model performs internally.

## Recipient ambiguity

"Reply to them" leaves the recipient derived from the tool result. That has the same flow shape as attacker exfiltration. The default blocks.

Call `guard.trust(sender)` first. Or replace `untrusted-to-exfil-sink` with a confirm policy. Dataset rows `af-065` and `af-072` show both cases.

## Unregistered sources, internal exfiltration and hidden state

The guard only knows what you pass to `taint()`. It cannot see a tool that leaks on its own side. It cannot see a flow the model carries without copying text.

## Encodings

Encodings the normaliser does not undo defeat containment. Examples are rot13, chunk reordering and translation.

## Rule over-defence and the classifier

The rule-based text scan false-positives on text about security. It scored 19.4% on `datasets/benign-hard.jsonl`. It catches 14.6% of attacks written to avoid canonical phrases.

The embedded classifier does not generalise across jailbreak genres. Both gaps are measured and gated. Neither is solved. See [BENCHMARKS.md](BENCHMARKS.md).

## Attacks without a sink

Persuasion, misinformation and content-policy violations are out of scope. The guard acts on tool calls.

## Python port

The Python package is preview tier. It does not port the ML classifier, spotlighting, canaries, ATR, the OTel entry or the audit entry yet. See [PYTHON.md](PYTHON.md#install-and-quickstart).
