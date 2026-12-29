# Agentic AI for Cybersecurity Incident Detection

**Assessing Decision Consistency Across LLM-Based Agentic AI Systems for Cybersecurity Incident Detection**

CSCI 412 · Network Security & Forensics · John Jay College of Criminal Justice (CUNY) · December 2026

A Python-based research project investigating whether local large language models (LLMs) make repeatable, accurate cybersecurity decisions when they independently analyze the same network-flow evidence through a bounded, read-only agent.

## Project highlights

- Compared two locally hosted models using Ollama: **Llama 3.1 (8B)** and **Qwen 2.5 (3B)**.
- Analyzed 30 labeled CIC-IDS2017 network-flow records: 15 attack and 15 benign.
- Recorded **180 investigation trials**: 30 cases × 3 independent repetitions × 2 models.
- Implemented tool-based evidence retrieval, a common provider interface, JSONL experiment logging, repeatability metrics, and reproducible evaluation.
- Distinguished consistent decisions from correct decisions and explicitly retained invalid model responses.

## Research question

Given identical network-flow records, does a tool-using LLM consistently return the same security classification across independent investigations? Does repeatability translate into accurate detection?

This is an inference-only, controlled comparative study of two model configurations, not a production SOC deployment or a test of real-time threat detection.

## Architecture

```mermaid
flowchart TD
    A["CIC-IDS2017 labeled network flows"] --> B["Sample and clean 30 flow records"]
    B --> C["Shared test cases"]
    B --> P["Source provenance"]
    C --> D["Python investigation controller"]
    D --> E["Llama 3.1 8B or Qwen 2.5 3B via Ollama"]
    E --> F{"Request evidence?"}
    F -->|Yes, within budget| G["Read-only numeric feature inspection"]
    G --> E
    F -->|Final response| H["ATTACK / BENIGN / INVALID"]
    H --> I["Recorded JSONL trials"]
    C --> J["Ground truth for evaluation only"]
    I --> K["Evaluation and visualizations"]
    J --> K
```

The same agent starts a fresh conversation for each trial and exposes numeric network-flow features rather than raw payloads or full incident logs. The model may request up to three tool calls using the `inspect_flow_features` interface. Available evidence groups are packet statistics, timing, TCP flags, and other numeric features.

Ground-truth labels, attack names, case identifiers, source-file metadata, IP addresses, and timestamps are excluded from the evidence sent to the model. Tool requests are controlled by the Python agent: there are no external scans, arbitrary shell commands, automated remediation, or write actions.

## Technology stack

| Component | Tools |
| --- | --- |
| Agent orchestration | Python, JSON, bounded read-only tool interface |
| Local inference | Ollama, Llama 3.1 8B, Qwen 2.5 3B |
| Network-flow benchmark | CIC-IDS2017 |
| Dataset preparation | Pandas, NumPy, seeded class-stratified sampling |
| Experiment logging | JSONL, repeatable case/model/trial identifiers |
| Evaluation | Pairwise decision agreement, tool-set Jaccard similarity, detection metrics |
| Visualization | Matplotlib |
| Software verification | Python unittest, scripted offline smoke test |

Adapters for OpenAI, Anthropic, and Gemini are present as optional extensions; **only the two Ollama models were used in the recorded full experiment**.

## Recorded experiment

| Setting | Value |
| --- | --- |
| Cases | 30 (15 attack, 15 benign) |
| Repetitions | 3 per case per model |
| Attempted trials | 90 per model; 180 total |
| Model temperature | 0 |
| Evidence tool-call budget | 3 per investigation |
| Sampling seed | 412 |
| Run date | December 8, 2026 (UTC) |

The sampled attack categories include DDoS (6), DoS Hulk (4), PortScan (3), DoS GoldenEye (1), and SSH-Patator (1). This sample is balanced for the experiment, not representative of real SOC attack prevalence. The [sample manifest](data/processed/provenance.csv) maps each case to its original dataset file and row.

## Results

The table is calculated from the recorded [180-trial experiment log](results/mac_full_experiment.jsonl). Invalid responses are retained and reported separately; they are not silently treated as benign.

| Metric | Llama 3.1 8B | Qwen 2.5 3B |
| --- | ---: | ---: |
| Attempted trials | 90 | 90 |
| Valid classifications | 86 | 66 |
| Valid-output rate | 95.56% | 73.33% |
| Correct classifications | 68 | 36 |
| Invalid responses | 4 | 24 |
| Accuracy on valid predictions only | 79.07% | 54.55% |
| Correct / all attempted trials | 75.56% | 40.00% |
| Precision (valid only) | 82.86% | 69.23% |
| Recall (valid only) | 70.73% | 60.00% |
| F1-score (valid only) | 0.7632 | 0.6429 |
| False-positive rate (valid only) | 13.33% | 57.14% |
| Mean within-case pairwise agreement (valid only) | 100% | 100% |
| Cases eligible for agreement calculation (≥2 valid trials) | 29/30 | 22/30 |
| Median duration per attempted trial | 29.79 s | 9.71 s |

![Correct, incorrect, and invalid trial outcomes by model](results/mac_full_analysis/trial_outcomes.png)

### Key findings

- Llama produced more valid classifications, higher valid-only accuracy, and a lower valid-only false-positive rate in this sample.
- Qwen was faster on median, but had more invalid responses and fewer correct classifications overall.
- Both models had perfect **within-case agreement among valid predictions for eligible cases**; this does not mean they always gave a valid response, agreed with each other, or were correct.
- The historical run logged unsupported or missing evidence categories and one request timeout. These failures are important when evaluating autonomous investigations.

<details>
<summary>Original consistency chart and confusion counts</summary>

![Mean within-case decision agreement, excluding invalid outputs](results/mac_full_analysis/consistency.png)

The chart covers eligible cases and valid predictions only. See the valid-rate and coverage metrics above when interpreting it.

| Model | TP | TN | FP | FN | Invalid attack | Invalid benign |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Llama 3.1 8B | 29 | 39 | 6 | 12 | 4 | 0 |
| Qwen 2.5 3B | 27 | 9 | 12 | 18 | 0 | 24 |

</details>

See [model summary](results/mac_full_analysis/model_summary.csv) and [case-level agreement](results/mac_full_analysis/case_agreement.csv) for the historical evaluation outputs.

### How agreement is calculated

For each case and model, agreement is the proportion of all pairs of valid predictions that have identical labels. Cases with fewer than two valid predictions are undefined and excluded from the mean. Tool-set Jaccard similarity compares sets of evidence categories across valid runs. These repeated trials are not 180 independent security events.

## Reproduce the analysis

### 1. Set up Python

Use a Python installation compatible with the dependencies (for example, Python 3.11–3.13).

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

The activation command is for macOS/Linux. For Windows PowerShell use `.venv\Scripts\Activate.ps1`.

### 2. Verify the software offline

No model server, API credentials, or network-flow dataset download is needed for the unit tests and scripted smoke test.

```bash
python -m unittest discover -s tests -v
python -m tests.run_offline_smoke
```

The smoke test uses a scripted provider and 12 invented fixture cases, repeated three times. Its 36 mock trials exercise the software only; they are **not LLM research results**.

### 3. Recalculate saved experimental metrics

```bash
python -m analysis.evaluate \
  --input results/mac_full_experiment.jsonl \
  --out results/recomputed_analysis
python -m analysis.plot_outcomes \
  --input results/mac_full_experiment.jsonl \
  --out results/recomputed_analysis/trial_outcomes.png
```

This analyzes the recorded outputs without calling a model or modifying the historical result files.

### 4. Optional: run a new local model pilot

Install [Ollama](https://ollama.com/download), start its local server, and make the two models available. Model downloads require sufficient storage and compatible hardware.

```bash
ollama pull llama3.1:8b
ollama pull qwen2.5:3b
python -m src.experiment \
  --data data/processed/test_cases.csv \
  --config config/models.mac.json \
  --out results/local_pilot.jsonl --limit 2
python -m analysis.evaluate \
  --input results/local_pilot.jsonl \
  --out results/local_pilot_analysis
```

This pilot uses two cases and the recorded configuration (three repetitions per model). Remove `--limit 2` and use a **new** output filename to attempt the full 180-trial protocol. Logs append after each trial and resume by provider/model/case/trial, so use separate output files for experiments with different data or settings. Runtime and outcomes may differ across hardware and model versions.

Do not use the `models.example.json` placeholders as real API model IDs. When explicitly extending the study to cloud models, configure authorized model IDs and credentials via environment variables rather than storing keys in the repository. Cloud calls may incur costs and transmit the supplied numeric evidence to the provider.

### 5. Optional: recreate the dataset sample

The repository contains the 30 selected numeric feature records and their provenance, not the entire raw benchmark. Download the original `MachineLearningCSV.zip` dataset from the official [CIC-IDS2017 dataset page](https://www.unb.ca/cic/datasets/ids-2017.html), extract the original CSVs into `data/raw/`, and run:

```bash
python -m src.prepare_data --raw data/raw \
  --out results/reproduced_cases/test_cases.csv \
  --benign 15 --attack 15 --seed 412
```

Check the regenerated cases against the historical provenance manifest before comparing results. For the published sample, every original source row and all 78 numeric features were checked against the source CSV files supplied with the project.

## Repository structure

```text
agentic-ai-security-log-investigation/
├── src/
│   ├── agent.py               # Bounded evidence retrieval and decision loop
│   ├── providers.py           # Provider adapters
│   ├── experiment.py          # Resumable trial execution and JSONL logging
│   └── prepare_data.py        # Class-stratified data sampling
├── analysis/
│   ├── evaluate.py            # Case-level and model-level metrics
│   └── plot_outcomes.py       # Recorded outcome visualization
├── config/
│   ├── models.mac.json        # Historical local model configuration
│   └── models.example.json    # Optional provider configuration template
├── data/
│   ├── fixtures/              # Invented offline smoke-test inputs
│   └── processed/             # 30 selected records and provenance
├── results/
│   ├── mac_full_experiment.jsonl
│   └── mac_full_analysis/     # Summary CSVs and visualizations
├── tests/                     # Unit tests and scripted offline smoke test
├── requirements.txt
├── .gitignore
└── README.md
```

## Limitations and next steps

- Thirty balanced network flows and three repetitions per case provide limited evidence; results are not representative of a production SOC.
- CIC-IDS2017 contains labeled network-flow records rather than complete incident narratives. The sample has a limited range of attacks and may contain dataset artifacts or correlations.
- Agreement excludes undefined cases and invalid model responses; report validity and accuracy alongside consistency.
- Temperature zero does not guarantee deterministic outputs across inference runtimes, hardware, or model updates. Model tags are recorded, but immutable model digests were not captured.
- The experiment evaluates two different model sizes; results cannot establish that one model family is universally better.
- The study did not implement a separately benchmarked traditional classifier or rule baseline. The scripted test is not a valid research comparator.
- Future work: expand dataset coverage and repetitions, audit semantic leakage and duplicate flows, record model digests, evaluate a validated conventional baseline, and strengthen tool-schema validation and error handling.

## Dataset attribution

The processed numeric sample derives from the Canadian Institute for Cybersecurity's [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) dataset at the University of New Brunswick. The dataset provider makes the research data available and requests citation of its associated paper:

Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,” International Conference on Information Systems Security and Privacy (ICISSP), 2018.

The raw benchmark is not redistributed here. The data sample is retained for academic reproducibility and is separate from the project's own software. Refer to the original provider for dataset access and use terms.

## Authors and academic context

**Saroj Subedi · Mingmar Tsering Sherpa · Vincent Tam**

This was a collaborative CSCI 412 Network Security & Forensics research project completed in December 2026. Credit is shared among the three authors. This repository preserves the final working code, recorded local-model trials, and derived analysis; early draft documents, debug backups, and obsolete mock-only results have been left out.

For defensive cybersecurity research and authorized experimentation only. No open-source software license is specified pending contributor approval.
