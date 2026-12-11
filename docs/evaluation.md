# Evaluation methodology

## Dataset

`evaluation/dataset/synthetic_incidents.json` contains 40 generated cases: four variants for each of ten root-cause categories. Each record includes incident metadata, ground-truth category, supporting IDs, contradictory IDs, distractor IDs and all evidence. The generator is deterministic. These cases are synthetic and do not estimate performance on real incidents.

## Metrics

- **Root-cause recall:** share of cases where a generated hypothesis title/description matches the labeled root cause or a labeled term.
- **Evidence precision:** relevant supporting citations divided by all supporting citations, macro-averaged by case.
- **Unsupported-claim rate:** share of hypotheses without a citation that resolves to evidence available in that case. This is a citation-presence proxy, not a semantic entailment judge.
- **Contradiction awareness:** share of known contradictory IDs present in hypothesis counter-evidence links.
- **Mean investigation time:** local Python function wall time per baseline case on the machine running the evaluation.
- **Human-review rate:** share of results requesting review; the safety design requires review for every result containing hypotheses.

## Actual run in this build

Command: `python run_evaluation.py`

- Cases: 40 synthetic
- Root-cause recall: 100.0%
- Evidence precision: 90.0%
- Unsupported-claim rate: 3.33%
- Contradiction awareness: 80.0%
- Mean baseline processing time: 0.093 ms/case (environment-specific)
- Human-review rate: 100.0%
- Gemini benchmark: not run; no live API call was made.

## Ablations

| Evidence slice | Recall | Evidence precision | Unsupported rate | Contradiction awareness |
|---|---:|---:|---:|---:|
| Timeline only | 0.0% | 0.0% | 0.0% | 0.0% |
| Timeline + logs | 100.0% | 90.0% | 3.33% | 90.0% |
| Logs + commits + deployments | 100.0% | 85.0% | 3.33% | 90.0% |
| All evidence | 100.0% | 90.0% | 3.33% | 80.0% |

## Interpretation and limitations

The baseline uses known lexical cues, so a synthetic dataset whose examples contain those cues is a limited benchmark. These results do not establish real-world incident accuracy, causal reasoning quality, semantic citation entailment, engineer time saved or cost savings. Contradiction awareness is citation recall, not logical reasoning accuracy. Human review remains mandatory. Gemini evaluation is optional (`python run_evaluation.py --with-gemini`) and can consume API quota.
