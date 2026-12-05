# CyberXAI — Explainable Multi-Class Malicious URL & Malware Detection Platform

The [December 2026 URL checkpoint refresh](model.md#december-2026-url-checkpoint-refresh) documents the new training data, domain-disjoint split, and comparison with the previous checkpoints.

**CyberXAI** is an end-to-end, explainable cybersecurity threat intelligence platform combining **deep learning (`HybridURLNet`)**, **heterogeneous graph attention networks (`URLInfraGNN`)**, **classical soft-voting ensembles**, **malware forensics classifiers** for prepared memory, static PE, and Windows API sequence features, an **autonomous Playwright dynamic browser sandbox agent**, **CrowdStrike Falcon Sandbox (Hybrid Analysis v2)** integration, and a **Google Gemini 3.5 Flash SOC Analyst Copilot** behind a **React 19 + FastAPI** workbench.

Supported model explanations include **GradientSHAP**, **Layer-2 GAT attention** ($\alpha_{ij}$), and **TreeSHAP**. The web app supports URL classification, on-demand page inspection, and SHA-256 identification of uploaded files. Model loaders can retrieve supported missing checkpoints from the [private Hugging Face model registry](https://huggingface.co/siddudavant/cyberxai-models) through [`src/model_registry.py`](src/model_registry.py).

### Quick Project Links

| Resource | Repository / Endpoint | Visibility |
| :--- | :--- | :--- |
| **Model training and evaluation** | [model.md](model.md) | Repository guide |
| **GitHub Source Code** | [`Robotking007/Explainable-Multi-Class-Malicious-URL-Detection-Using-Hybrid-Features-and-Ensemble-Machine-Learning`](https://github.com/Robotking007/Explainable-Multi-Class-Malicious-URL-Detection-Using-Hybrid-Features-and-Ensemble-Machine-Learning) | Public |
| **Hugging Face Model Registry** | [`siddudavant/cyberxai-models`](https://huggingface.co/siddudavant/cyberxai-models) *(31 artifacts in the sync manifest)* | **Private** (`HF_TOKEN`) |
| **Kaggle Combined URL Corpus** | [`robotking007/cyberxai-combined-urls`](https://www.kaggle.com/datasets/robotking007/cyberxai-combined-urls) · [`siddudavant/cyberxai-combined-urls`](https://www.kaggle.com/datasets/siddudavant/cyberxai-combined-urls) | Private Compute Datasets |
| **Kaggle MalAPI2019 Mirror** | [`siddudavant/cyberxai-malapi2019`](https://www.kaggle.com/datasets/siddudavant/cyberxai-malapi2019) | Private Compute Dataset |

---

## Current Project Status

**Updated 4 December 2026.** The repository contains a React workbench, a FastAPI service, and local, Kaggle, and Airflow training pipelines.

### Authenticated workspace

The local React app opens the Command Center directly. FastAPI uses a dedicated workspace owner for loopback requests when local mode is enabled. Account-based API access uses opaque session tokens in HttpOnly cookies. PostgreSQL is the production database, and SQLite supports local development.

| Area | Current behavior |
| :--- | :--- |
| Account API | The backend supports registration, email verification, credential recovery, session management, preferences, export, and account deletion. Email links require SMTP. |
| Investigations | Completed URL, host, graph, dynamic, prepared malware, and hash lookup results are saved under the active workspace owner. Raw file uploads produce SHA-256 identifiers and file metadata. |
| Reports | Owner-scoped PDF and JSON snapshots, filtered CSV history exports, report preview, download, regeneration, and deletion. Combined reports include evidence explicitly linked to the same saved URL or file hash. |
| Administration | Model downloads and cache reloads require the server-side administrator role. Public registration always creates a user account. |
| Dynamic inspection | Dynamic Analysis can retrieve existing CrowdStrike Falcon Sandbox reports by URL. A verified isolated deployment can inspect pages and open an interactive Chromium preview. [Windows WSL setup](#live-windows-inspection-with-a-wsl-worker) |

### Application workflows

| Workflow | Current behavior | Dependencies and limits |
| :--- | :--- | :--- |
| URL classification | Threat Analyzer serves four classes (`benign`, `phishing`, `defacement`, `malware`). `auto` averages the class probabilities from HybridURLNet, URLInfraGNN, and the soft-voting ensemble with equal weights. Explicit DL, GNN, and ensemble modes are available. [`API implementation`](src/api/main.py) | Each model needs its matching checkpoint and preprocessing artifacts. Automatic inference returns HTTP `503` if any component is unavailable. |
| Explainability | The workbench can request a fresh URL explanation or reopen the evidence saved with an existing URL prediction. [Explainable AI workbench](frontend/src/pages/ExplainableAI.jsx) | Scan-ID lookup reads the analysis evidence owned by the current account and returns HTTP `404` when it cannot find an accessible record. |
| Host intelligence and infrastructure graph | Separate endpoints provide DNS, WHOIS, and ASN enrichment and an infrastructure graph for URL analysis. [`API implementation`](src/api/main.py) | Enrichment depends on upstream lookup availability. GNN attribution requires the GNN artifacts. |
| Dynamic URL analysis | The dedicated Dynamic Analysis workflow runs on demand and returns redirect, DOM, script-signature, and TLS observations. [`Dynamic inspection implementation`](src/url_pipeline/dynamic_agent.py) | Uses Playwright Chromium when available and falls back to HTTP retrieval. A failed inspection returns HTTP `502`. The confidence-rule helper remains available in the research module. |
| Uploaded files | Local forensics uploads return SHA-256 and file size. Limits are 100 MB for CIC-MalMem-2022, 50 MB for BODMAS/EMBER, and 25 MB for MalAPI2019. [`API implementation`](src/api/main.py) | Threat Analyzer offers opt-in MetaDefender Cloud analysis for files up to 50 MB. After consent, it checks for an existing SHA-256 report and uploads the file only when no usable report is available. It requires `METADEFENDER_API_KEY`. Dataset-backed forensics modules classify prepared features. |
| Scan history | Successful investigations are stored in the relational database and scoped to their workspace owner. The history workspace provides server-side search, filtering, pagination, and exports. [`Investigation routes`](src/api/investigations.py) | The Alembic schema upgrade is required. The local workspace starts with its own history. |
| External integrations | Settings exposes model availability and cache controls. The malware workbench exposes Hybrid Analysis feed and hash lookup. The security assistant uses scan context. [`.env.example`](.env.example) | Private model retrieval requires authorized Hugging Face access. Hybrid Analysis and Gemini depend on their respective service credentials and availability. |

### Saved evaluation results

The [model training guide](model.md) explains the datasets, feature engineering, model choices, training splits, metric definitions, per-class results, and commands for reproducing the experiments. The table includes saved local reports and the subsequent sample-grouped memory evaluation. Each URL model used its own holdout. The WHOIS ablation uses the same split for both feature configurations.

| Evaluation | Held-out or sampled records | Recorded result | Source |
| :--- | ---: | :--- | :--- |
| URLInfraGNN | 25,145 | 89.77% accuracy and 0.8947 macro F1 | `url_gnn_metrics.json` |
| HybridURLNet | 20,000 | 91.955% accuracy and 0.9191 macro F1 | `url_dl_metrics.json` |
| 90-feature URL ensemble | 509,421 | 84.83% accuracy and 0.8103 macro F1 | `url_module_b_metrics.json` |
| WHOIS ablation | 4,999 | Accuracy rose from 79.20% to 81.60%. WHOIS coverage was 73.24%. | `url_whois_ablation_metrics.json` |
| CIC-MalMem-2022 binary, sample-grouped | 11,584 | 99.97% accuracy, 3 false positives, 0 false negatives | [Grouped binary evaluation](model.md#grouped-binary-evaluation) |
| CIC-MalMem-2022 four-class, historical row split | 11,612 | 87.81% accuracy and 0.8153 macro F1 | `malware_module_a_dynamic_baseline_metrics.json` |
| BODMAS + EMBER | 146,870 internal and 199,956 external | 98.11% internal accuracy and 96.64% external accuracy | `malware_module_a_static_baseline_metrics.json` |
| MalAPI2019, historical row split | 1,422 | 67.30% accuracy, 0.6885 macro F1, and 0.9175 macro ROC-AUC | `malware_module_a_api_sequence_metrics.json` |
| WinMalD-V1, offline chronological API sequence experiment | 131 | 38.17% accuracy and 0.2525 macro F1. Three of the test families were absent from training. | [MalwareBazaar-derived evaluation](model.md#malwarebazaar-derived-api-sequence-experiment) |

The recorded HybridURLNet split contains 80,000 training rows and 20,000 held-out rows. The Airflow and Kaggle trainers report predictions from the same best-macro-F1 epoch as the saved weights. That makes the held-out split part of model selection. Both trainers drop a final singleton batch for batch normalization. [Airflow trainer](dags/tasks/model_training.py) · [Kaggle trainer](src/kaggle_kernel_train_url_dl.py) · [How to read the splits](model.md#splits-validation-and-metrics)

The [dataset catalog](#dataset-corpus--threat-feed-consolidation) lists the URL sources, threat feeds, enrichment caches, and malware benchmarks with record counts and acquisition links.

### Verification and remaining work

- **Production-readiness audit.** The frontend build, lint, and five backend tests passed. Chrome exercised 46 route and state paths at desktop and mobile widths. Live local checks covered all three URL models and their saved explanations, the prepared memory, static PE, and API-sequence classifiers, SHA-256 identification through PDF export, and account and theme controls. The audit used SQLite. A previous PostgreSQL smoke run verified migration, registration, sign-in, file identification, dashboard counts, and PDF download.
- **Live integration checks.** The December 2 checks covered Falcon Sandbox feed and hash lookup, access to the private Hugging Face registry, and a loopback-only Chromium fixture. Gemini generation returned HTTP 503 during that check. Later Windows testing verified public-page inspection and interactive Chromium preview through an isolated WSL worker. [WSL setup and verification](#live-windows-inspection-with-a-wsl-worker)
- **Model compatibility.** Across 120 fixed inputs, scikit-learn 1.9.1 matched the predicted labels produced with the respective 1.6.1 or 1.7.2 artifact versions. The largest class probability difference was about `1.79e-7`. The GNN comparison used a fixed Python hash seed because missing IP and ASN inputs use process-dependent fallback features. Changing only the hash seed changed sampled GNN class probabilities by up to `0.0015` and attention weights by up to `0.1136`. Full production parity and SHAP parity remain unverified. The current frontend lint run exits successfully with 14 warnings. CI runs workspace tests and checks Python 3.10 syntax and imports under `src/`. [CI workflow](.github/workflows/ci.yml)
- **Fresh-clone readiness.** Check `/api/health` for local checkpoint file flags, `/api/models/hf-status` for registry and cache status, and `/api/metrics` for available evaluation reports. See [Quick Start & Usage](#quick-start--usage) for setup.
- **Open implementation and evaluation work.** Raw-file classification needs feature extraction. A shared URL holdout is still needed for direct model comparison. Additional research directions are listed in [Conclusion & Future Work](#conclusion--future-work).

---

## Abstract

Malicious URLs and evasive binary malware remain primary vectors for credential phishing, drive-by payload delivery, web defacement, and enterprise compromise. Conventional security systems suffer from three recurring limitations: *(i)* brittle blacklist reactivity and single-source dataset noise (label polarity inversions, stale captures, and heavy class imbalance), *(ii)* heavy batch-ensemble memory explosion at multi-million-URL scale alongside zero native interpretability across graph and deep neural detectors, and *(iii)* fragmented tooling that isolates static URL lexicons from underlying network infrastructure, volatile memory forensics, Portable Executable (PE) telemetry, and live DOM execution behavior.

To overcome these gaps, this work presents **CyberXAI**, a unified, explainable multi-class URL and malware threat intelligence platform spanning three coordinated analytical layers. First, we engineer deterministic SQLite- and metadata-priority data consolidation pipelines merging up to **URL threat feeds and research corpora** (`13.22M` to `27.06M` deduplicated records across `benign`, `phishing`, `defacement`, and `malware`) alongside four canonical malware benchmarks (**CIC-MalMem-2022**, **BODMAS**, **EMBER-2018**, and **MalAPI2019**). Second, we design a compact `53`-feature hybrid URL vector (lexical, host, keyword, structural, information-theoretic, and live Abuse.ch IOC intelligence), a lightweight **49,348-parameter Residual Neural Network (`HybridURLNet`)**, a **15,588-parameter pure-PyTorch Heterogeneous Graph Attention Network (`URLInfraGNN`)** modeling `(URL <-> Domain <-> IP <-> ASN)` relations, and three parallel Random Forest / XGBoost malware forensics engines (**Modules A, A', A''**). Third, model-specific explainers provide **GradientSHAP**, **Layer-2 GAT edge attention ($\alpha_{ij}$)**, and **TreeSHAP**. The web app also offers on-demand **Playwright Chromium** page inspection with JavaScript signatures mapped to **MITRE ATT&CK**.

`URLInfraGNN` recorded **89.77% accuracy** (`0.8947` macro F1), and `HybridURLNet` recorded **91.955% accuracy** (`0.9191` macro F1) on their respective holdouts. The HybridURLNet result comes from a balanced 100,000-row sample with curated benign-domain examples and a stratified row split. Related URLs can appear in both partitions. On a shared 4,999-URL sample, adding WHOIS features raised ensemble accuracy by **2.40 percentage points**, from `79.20%` to `81.60%`. Module A recorded **99.97% binary accuracy** on a sample-grouped CIC-MalMem-2022 holdout and **87.81% four-class family accuracy** on the historical row split. Module A′ recorded **98.11% internal accuracy** and **96.64% external accuracy** on `199,956` EMBER-2018 test samples. Module A″ recorded **0.9175 macro ROC-AUC** on MalAPI2019 traces. [Training and evaluation details](model.md)

### Keywords

`Malicious URL Detection` · `Explainable AI (XAI)` · `Graph Attention Networks (GAT)` · `Tabular Residual Neural Networks` · `GradientSHAP` · `TreeSHAP` · `Malware Memory Forensics` · `Static PE Analysis` · `Windows API Call Sequences` · `WHOIS & BGP/ASN Threat Intelligence` · `Headless Browser Sandboxing` · `MITRE ATT&CK`

---

## Table of Contents

[Current Project Status](#current-project-status) · [Model training and evaluation](model.md)

1. [Abstract & Keywords](#abstract)
2. [Repository Layout](#repository-layout)
3. [Literature Review](#literature-review)
   - [Comparative Survey of Prior Work](#1-comparative-survey-of-prior-work)
   - [Research Gaps & CyberXAI Contributions](#2-research-gaps--cyberxai-contributions)
4. [Methodology & System Architecture](#methodology--system-architecture)
   - [End-to-End Platform Architecture](#1-end-to-end-platform-architecture)
   - [URL Classification Formulations (HybridURLNet, URLInfraGNN, Module B)](#2-url-classification-formulations)
   - [Live Host Intelligence & Dynamic Inspection (Module C)](#3-live-host-intelligence--dynamic-inspection-module-c)
   - [Malware Forensics Pipeline (Modules A, A', A'')](#4-malware-forensics-pipeline-modules-a-a-a)
   - [Quantitative Explainable AI Formulations](#5-quantitative-explainable-ai-formulations)
5. [Experimental Results, Comparison Tables & Discussion](#experimental-results-comparison-tables--discussion)
   - [URL Classification Models Comparison](#1-url-classification-models-comparison)
   - [Per-Class URL Performance Comparison](#2-per-class-url-performance-comparison)
   - [WHOIS Feature Ablation Study Comparison](#3-whois-feature-ablation-study-comparison)
   - [Malware Analysis Modules Comparison (Module A, A', A'')](#4-malware-analysis-modules-comparison-module-a-a-a)
   - [Malware Per-Class Family Breakdown](#5-malware-per-class-family-breakdown)
   - [Analytical Discussion & Error Analysis](#6-analytical-discussion--error-analysis)
6. [Detailed Explanation of All Engineered & Runtime Features](#detailed-explanation-of-all-engineered--runtime-features)
   - [Feature Architecture Overview](#feature-architecture-overview)
   - [Group 1: Lexical URL Features (15 Features)](#group-1-lexical-url-features-15-features)
   - [Group 2: Host & Domain Structure Features (11 Features)](#group-2-host--domain-structure-features-11-features)
   - [Group 3: Content-Keyword Features (4 Features)](#group-3-content-keyword-features-4-features)
   - [Group 4: Structural URL Features (7 Features)](#group-4-structural-url-features-7-features)
   - [Group 5: Statistical & Information-Theoretic Features (8 Features)](#group-5-statistical--information-theoretic-features-8-features)
   - [Group 6: Abuse.ch Threat Intelligence Features (8 Features)](#group-6-abusech-threat-intelligence-features-8-features)
   - [Group 7: URLInfraGNN Heterogeneous Graph Features](#group-7-urlinfragnns-heterogeneous-graph-features)
   - [Group 8: Live Host Intelligence Features — WHOIS & ASN/BGP (10 Features)](#group-8-live-host-intelligence-features--whois--asnbgp-10-features)
   - [Group 9: Dynamic Browser Sandbox & Autonomous AI Agent Telemetry](#group-9-dynamic-browser-sandbox--autonomous-ai-agent-telemetry)
   - [Group 10: Malware Feature Spaces (Memory, Static PE, API Sequences)](#group-10-malware-feature-spaces-memory-static-pe-api-sequences)
7. [Platform & Application Features](#platform--application-features)
   - [React 19 SOC Web Dashboard](#1-react-19-soc-web-dashboard-frontend)
   - [FastAPI Backend REST API](#2-fastapi-backend-rest-api-srcapimainpy)
   - [Explainable AI (XAI) Engine Comparison](#3-explainable-ai-xai-engine-comparison)
   - [External Threat Intelligence & AI Services](#4-external-threat-intelligence--ai-services)
8. [Dataset Corpus & Threat Feed Consolidation](#dataset-corpus--threat-feed-consolidation)
   - [Consolidated Corpus Distributions](#1-consolidated-corpus-distributions)
   - [Live Threat Intelligence Feeds & Allowlists](#2-live-threat-intelligence-feeds--allowlists)
   - [URL Benchmark Corpora, Polarity Handling & Exclusions](#3-url-benchmark-corpora-polarity-handling--exclusions)
     - [Additional and filtered URL inputs](#additional-and-filtered-url-inputs)
   - [Malware Forensics, Static PE & API Sequence Datasets](#4-malware-forensics-static-pe--api-sequence-datasets)
9. [Private Hugging Face Model Registry & Cloud Compute Links](#private-hugging-face-model-registry--cloud-compute-links)
10. [MLOps, CI/CD, Kaggle Cloud Compute & Green Computing](#mlops-cicd-kaggle-cloud-compute--green-computing)
11. [Quick Start & Usage](#quick-start--usage)
12. [Conclusion & Future Work](#conclusion--future-work)
13. [Research Paper & Benchmark Dataset References](#research-paper--benchmark-dataset-references)
    - [Literature-to-CyberXAI Module Mapping](#1-literature-to-cyberxai-module-mapping)
    - [Detailed Research Paper References](#2-detailed-research-paper-references)
    - [Threat Intelligence Feeds & Standards Links](#3-threat-intelligence-feeds--standards-links)

---

## Repository Layout

```text
Dataset/                             Multi-GB training datasets & threat feeds (gitignored)
models/                              Trained .pt, .joblib, and .json checkpoints (gitignored; synced with private HF Hub)
reports/                             Local SQLite workspace, legacy JSON history, evaluation reports and logs (gitignored)

dags/
  cyberxai_ml_training_dag.py        5-stage Apache Airflow MLOps pipeline DAG (with standalone fallback runner)
  tasks/                             data_validation.py, feature_engineering.py, model_training.py,
                                     model_evaluation.py, model_registry_sync.py

scripts/
  sync_all_models_to_hf.py           Uploads artifacts from a 31-file manifest and updates the private HF model card

src/
  api/
    main.py                          FastAPI server (URL, DL, GNN, XAI, Host Intel, Graph, Sandbox, Malware,
                                     Hybrid Analysis v2, History, Metrics, Chatbot, HF Registry)
    chatbot.py                       Google Gemini 3.5 Flash SOC assistant grounded in scan telemetry
  url_pipeline/
    features.py                      53-feature static URL + Abuse.ch extractor & char n-gram TF-IDF builder
    abuse_features.py                8-feature Abuse.ch ThreatFox + URLhaus singleton IOC matcher
    whois_features.py                5-feature live WHOIS lookup (cached per registered domain)
    asn_features.py                  5-feature live DNS + Team Cymru bulk-whois BGP/ASN lookup
    dl_model.py                      HybridURLNet (PyTorch Tabular Residual Network + INT8 dynamic quantization)
    train_dl.py / explain_dl.py      Mini-batch class-weighted PyTorch training & sub-second GradientSHAP explainer
    gnn_model.py                     URLInfraGNN (2-layer pure-PyTorch Graph Attention Network, no PyG/DGL C++ deps)
    gnn_graph_builder.py             4-node heterogeneous star-ego graph builder (URL <-> Domain <-> IP <-> ASN)
    train_gnn.py / explain_gnn.py    URLInfraGNN training & Layer-2 GAT attention attribution engine
    train.py / explain.py            Classical Soft-Voting Ensemble (RF + XGB + LR + GNB) & TreeSHAP explainer
    train_shap_surrogate.py          Shallow-RF TreeSHAP surrogate trainer for fast serving
    run_whois_ablation.py            Reproducible 5,000-URL WHOIS ablation benchmark
    build_combined_dataset.py        SQLite-backed priority-merged, deduplicated, sorted corpus builder
    merge_new_threat_data.py         Incremental deduplicated ThreatFox / PhishTank / URLhaus feed merger
    dynamic_escalation.py            Module C research helper for Chromium inspection and confidence thresholds
    dynamic_agent.py                 Autonomous dynamic security agent (Playwright + fallback HTTP, 8 JavaScript signature rules,
                                     MITRE ATT&CK mapping, DOM trap scan, TLS handshake verification, safe HTML)
    hybrid_analysis_client.py        CrowdStrike Falcon Sandbox (Hybrid Analysis API v2) client
    whois_bulk_enrich.py / asn_bulk_enrich.py   Checkpointed bulk domain enrichment pipelines
  malware_pipeline/
    train_dynamic_baseline.py        Module A: CIC-MalMem-2022 Volatility memory forensics (binary & 4-family)
    train_static_baseline.py         Module A': BODMAS + EMBER-2018 static PE analysis (2,381 features)
    train_api_sequence_baseline.py   Module A'': MalAPI2019 8-family Windows API sequence TF-IDF classifier
    explain.py / explain_static.py   TreeSHAP explainers for dynamic & static malware models
  model_registry.py                  Auto-downloads missing checkpoints from private HF Hub on demand
  upload_models.py                   CLI uploader for models/ -> private HF Hub repo
  fetch_abusech_data.py              Authenticated Abuse.ch ThreatFox + URLhaus exporter
  download_additional_datasets.py    Kaggle + OpenPhish feed downloader
  download_more_datasets.py          Kaggle + OpenPhish + Tranco Top 1M downloader
  merge_sort_datasets.py             17-source URL dataset consolidator with threat metadata & disk cleanup
  kaggle_*.py                        Self-contained Kaggle GPU/CPU training, enrichment & watcher utilities

frontend/
  src/                               React 19 + Vite 8 + Tailwind CSS 3 + ReactFlow + Recharts SOC Dashboard
  code.html                          Legacy standalone interface retained in the repository

.github/workflows/ci.yml             GitHub Actions syntax compile + full src/ import verification gate
docker-compose.airflow.yml           PostgreSQL + Apache Airflow 2.8.1 LocalExecutor stack
.env.example                         Configuration template for HF, Gemini, Abuse.ch, Kaggle, and Hybrid Analysis
model.md                            Training methods, splits, evaluation results, and reproduction commands
```

---

## Literature Review

### 1. Comparative Survey of Prior Work

Research in automated web threat intelligence and malware triage has progressed through five major paradigms: lexical heuristics, domain registration/network profiling, deep tabular/graph neural representation learning, malware static/memory/API analysis, and axiomatic explainable AI (XAI). The table below synthesizes 16 representative peer-reviewed works and benchmark datasets alongside their documented methodologies and structural limitations:

| Work | Domain / Focus | Core Methodology & Dataset Scale | Key Strengths | Observed Limitations & Open Challenges |
| :--- | :--- | :--- | :--- | :--- |
| **Ma et al. (2009)** [[R2]](#research-paper--benchmark-dataset-references) | Proactive Malicious URLs | $L_1$-regularized online linear models combining lexical tokens + host properties (`DNS`/`ASN`/WHOIS) without fetching page content | Zero drive-by infection risk; adaptive online updates; high accuracy beyond static blacklists | Pre-neural linear modeling; lacks multi-class separation (`phishing` vs `defacement` vs `malware`) |
| **Mamun et al. (2016)** [[R3]](#research-paper--benchmark-dataset-references) | Multi-Class Lexical URLs (`ISCX-URL-2016`) | 79 lexical & obfuscation features evaluated across RF, C4.5, kNN, SVM (`>110k` URLs) | Standardizes multi-class lexical formulation and entropy analysis | Static-age capture without infrastructure graph modeling or neural attribution |
| **Le Pochat et al. (2019)** [[R8]](#research-paper--benchmark-dataset-references) | Research Top-Sites (`Tranco`) | Manipulation-hardened aggregation replacing volatile Alexa/Umbrella lists | Prevents adversarial domain list poisoning and spurious allowlisting | Domain popularity list only; must be paired with threat intelligence feeds |
| **Prasad & Chandra (2024)** [[R4]](#research-paper--benchmark-dataset-references) | Phishing Framework (`PhiUSIIL`) | Security-profile similarity index + incremental learning (`235,795` URL+HTML pairs) | High contemporary phishing accuracy (`>99%`) & rich DOM profile schema | Binary polarity (`1=benign`, `0=phishing`) causes silent inversions in naive multi-source merges; requires HTML fetch |
| **Dalton et al. (2025)** [[R5]](#research-paper--benchmark-dataset-references) | Temporal Phishing (`PhreshPhish`) | Real-world verified HTML-URL corpus (`666k+` recent captures through 2025–2026) | Eliminates legacy dataset staleness and broken links | Binary phishing vs benign scope only (excludes `defacement`/`malware` C2 feeds) |
| **Vu (2026)** [[R6]](#research-paper--benchmark-dataset-references) · **Jha et al. (2025)** [[R7]](#research-paper--benchmark-dataset-references) | Localized & Stealth Phishing (`PhishVN`, `StealthPhisher2025`) | Regional impersonation taxonomy (`53k+`) & statistical/fractal complexity URLs (`336.7k`) | Mitigates TLD geographic bias and lexical obfuscation attacks | Binary scope; lacks unified host-ASN graph reasoning |
| **Khedekar & Pawar (2026)** [[R1]](#research-paper--benchmark-dataset-references) | Feature Selection & WHOIS URLs | Feature selection (RFE, Chi²) + WHOIS registration age/privacy on `5,000` URLs (`+0.20%` F1 gain) | Empirically validates WHOIS lifespan signals | Evaluated at bounded `5k` scale because live port-43 WHOIS queries rate-limit severely at `10M+` scale |
| **Veličković et al. (2018)** [[R9]](#research-paper--benchmark-dataset-references) | Graph Representation (`GAT`) | Masked multi-head self-attention $\alpha_{ij}$ over arbitrary node neighborhoods | Inductive inference & interpretable neighbor edge importance | Standard PyG/DGL C++ ops introduce heavy environment fragility on cloud/edge hosts |
| **Gorishniy et al. (2021)** [[R11]](#research-paper--benchmark-dataset-references) | Tabular Deep Learning (`ResNet` / `FT-Transformer`) | Normalized residual MLP blocks tuned systematically against GBDTs [[R12]](#research-paper--benchmark-dataset-references)[[R13]](#research-paper--benchmark-dataset-references) | Closes neural-vs-GBDT performance gap under mini-batch GPU training | Requires structured numerical normalization & minority gradient handling on imbalanced corpora |
| **Lundberg et al. (2017, 2020)** [[R15]](#research-paper--benchmark-dataset-references)[[R16]](#research-paper--benchmark-dataset-references) · **Sundararajan et al. (2017)** [[R17]](#research-paper--benchmark-dataset-references) | Explainable AI (`SHAP` / `TreeSHAP` / `IG`) | Game-theoretic additive Shapley values, exact polynomial TreeSHAP, path-integral gradients | Locally consistent & globally aggregable feature attributions | Unconstrained Random Forests suffer `60–90s` single-sample TreeSHAP latency without depth bounds or surrogates |
| **Anderson & Roth (2018)** [[R20]](#research-paper--benchmark-dataset-references) · **Yang et al. (2021)** [[R19]](#research-paper--benchmark-dataset-references) · **Harang & Rudd (2020)** [[R23]](#research-paper--benchmark-dataset-references) | Static PE Malware (`EMBER`, `BODMAS`, `SOREL-20M`) | Standardized `2,381`-dim LIEF PE feature schema (`1.1M` / `134k` / `20M` binaries) | Enables cross-corpus temporal generalization testing | `SOREL-20M` (`515 GB+` `pe_metadata`) exceeds single-node lab storage; `EMBER` includes unlabeled (`-1`) rows requiring strict filtering |
| **Carrier et al. (2022)** [[R18]](#research-paper--benchmark-dataset-references) | Memory Forensics (`CIC-MalMem-2022`) | 55 `VolMemLyzer` volatility memory dump metrics across benign, spyware, trojan, ransomware (`58k`) | High binary separation of obfuscated/fileless malware | Pre-aggregated Volatility snapshots rather than live syscall timelines; family boundaries blur under shared packers |
| **Çatak et al. (2020)** [[R21]](#research-paper--benchmark-dataset-references) · **Bošanský et al. (2022)** [[R22]](#research-paper--benchmark-dataset-references) | Dynamic API & Sandbox (`MalAPI2019`, `Avast-CTU CAPE`) | Cuckoo 8-family PE API call sequences (`7,107` samples) & `48,976` CAPEv2 reports | Captures sequential Windows runtime semantics across families | `MalAPI2019` contains zero benign samples & overlaps heavily across Trojan/Backdoor/Dropper behaviors |

### 2. Research Gaps & CyberXAI Contributions

| Identified Gap in Prior Literature | How CyberXAI Explicitly Solves It |
| :--- | :--- |
| **Gap 1 — Cross-Corpus Label Corruption & Polarity Inversions:** Naive concatenation of public URL datasets introduces duplicates, adult-content noise, generic `"malicious"` labels, and silent `0/1` flips (e.g., `PhiUSIIL`, `harisudhan411`). | Implemented SQLite priority deduplication ([`build_combined_dataset.py`](src/url_pipeline/build_combined_dataset.py)) and `LABEL_PRIORITY`-ordered metadata enrichment ([`merge_sort_datasets.py`](src/merge_sort_datasets.py)), flipping inverted schemas, dropping `3.37M` out-of-taxonomy `adult` rows, and quarantining mislabelled noisy sets. |
| **Gap 2 — SMOTE & TF-IDF Memory Explosion at 20M+ Scale:** Applying SMOTE [[R14]](#research-paper--benchmark-dataset-references) + dense `float64` n-grams on tens of millions of URLs exceeds `30 GB` RAM and kills classical ensemble jobs. | Replaced synthetic oversampling on large corpora with compact class-weighted streaming PyTorch architectures (`HybridURLNet`: `49,348` params; `URLInfraGNN`: `15,588` params), shrinking model footprints from `82.6 MB` to `72.3–208.4 KB`. Their reported accuracy exceeds the classical ensembles on separate holdouts; a shared domain-level holdout remains future work. |
| **Gap 3 — WHOIS / ASN Rate-Limiting at Production Throughput:** Live WHOIS/DNS lookups block per-URL inference by `2–5s` and bottleneck millions of training rows [[R1]](#research-paper--benchmark-dataset-references). | Decoupled zero-network static scoring (`<0.4s` inference + GradientSHAP) from asynchronous cached live WHOIS/Cymru-ASN enrichment (`lru_cache=4096`) and validated WHOIS utility on a controlled stratified `4,999`-URL ablation (`+2.40%` accuracy). |
| **Gap 4 — Static Obfuscation Evasion & Siloed URL/Malware Triage:** Static lexical features alone cannot spot dynamic JS redirects, ClickFix PowerShell lures, keyloggers, or malicious PE attachments. | Built on-demand **Playwright Chromium inspection (`Module C`)** and a separate research helper for confidence thresholds. The repository also includes three malware research pipelines (**Modules A, A', A''**) and Falcon Sandbox integration. |

---

## Methodology & System Architecture

### 1. End-to-End Platform Architecture

CyberXAI operates as a decoupled multi-modal inspection pipeline combining sub-second static neural inference, structural infrastructure graph attention, on-demand browser inspection, malware forensics, and local model explanations:

```mermaid
flowchart LR
    U["Input URL"] --> FE["Static URL feature extraction"]
    U --> SANDBOX["On-demand page inspection (redirects, DOM, TLS, script signatures)"]
    B["Uploaded file"] --> HASH["SHA-256 identification"]
    D["Prepared memory, PE, or API trace features"] --> MAL["Malware research classifiers"]
    FE --> M_DL["HybridURLNet (49,348-param ResNet)"]
    FE --> M_B["Module B Soft-Voting (RF + XGB + LR + GNB)"]
    U -->|"Live DNS + WHOIS + Cymru ASN"| GB["4-Node Star-Ego Graph (URL, Domain, IP, ASN)"]
    GB --> M_GNN["URLInfraGNN (15,588-param Pure-PyTorch GAT)"]
    M_DL --> XAI
    M_GNN --> XAI["Quantitative XAI Layer (GradientSHAP / GAT alpha_ij / TreeSHAP)"]
    M_B --> XAI
    MAL --> REP["Malware evaluation reports"]
    MAL -->|"Memory and static PE dataset samples"| API
    HASH --> API
    SANDBOX --> API
    XAI --> API["FastAPI and React SOC workbench"]
```

### 2. URL Classification Formulations

Given a normalized URL string $u$, our feature extractor constructs a deterministic vector $\mathbf{x} \in \mathbb{R}^{45}$ (or $\mathbb{R}^{53}$ when live Abuse.ch ThreatFox/URLhaus IOC signals are attached):

1. **`HybridURLNet` (Tabular Residual Neural Network — [`dl_model.py`](src/url_pipeline/dl_model.py)):**
   Standardized features $\tilde{\mathbf{x}} = (\mathbf{x} - \boldsymbol{\mu}) / \boldsymbol{\sigma}$ are projected via `Linear(45, 128) -> BatchNorm1d -> SiLU -> Dropout(0.2)` into latent state $\mathbf{h}_0 \in \mathbb{R}^{128}$, passed through a residual transformation block:
   $$\mathbf{h}_1 = \mathbf{h}_0 + \text{BatchNorm}\!\left(\mathbf{W}_2 \, \text{Dropout}\!\left(\text{SiLU}\!\left(\text{BatchNorm}(\mathbf{W}_1 \mathbf{h}_0)\right)\right)\right), \qquad \mathbf{h}_{\text{out}} = \text{SiLU}(\mathbf{h}_1)$$
   followed by a `128 -> 64 -> 4` head minimizing inverse-frequency class-weighted Cross-Entropy loss $\mathcal{L}_{\text{CE}} = -\sum_{c=0}^{3} w_c y_c \log \hat{p}_c$ under AdamW optimization and mixed-precision mini-batch streaming. Linear layers additionally support dynamic `INT8` post-training quantization (`quantize_for_inference()`).

2. **`URLInfraGNN` (Heterogeneous Graph Attention Network — [`gnn_model.py`](src/url_pipeline/gnn_model.py), [`gnn_graph_builder.py`](src/url_pipeline/gnn_graph_builder.py)):**
   Each candidate URL is lifted into a 4-node heterogeneous star-ego graph $\mathcal{G} = (\mathcal{V}, \mathcal{E})$ with bidirectional adjacency $\mathbf{A}$ (plus self-loops) linking $\mathcal{V} = \{\text{URL} (45\text{d}),\ \text{Domain} (8\text{d}),\ \text{IP} (4\text{d}),\ \text{ASN} (4\text{d})\}$. Type-specific projections (`Linear -> LayerNorm -> SiLU`) align all four node modalities into a shared hidden space ($d=64$) before two masked pure-PyTorch Graph Attention Layers (`GraphAttentionLayer`, LeakyReLU slope $0.2$, dropout $0.15$):
   $$\alpha_{ij}^{(l)} = \frac{\exp\!\left(\text{LeakyReLU}\!\left(\mathbf{a}^{(l)\top}\!\left[\mathbf{W}^{(l)} \mathbf{h}_i^{(l)} \parallel \mathbf{W}^{(l)} \mathbf{h}_j^{(l)}\right]\right)\right)}{\sum_{k \in \mathcal{N}(i)} \exp\!\left(\text{LeakyReLU}\!\left(\mathbf{a}^{(l)\top}\!\left[\mathbf{W}^{(l)} \mathbf{h}_i^{(l)} \parallel \mathbf{W}^{(l)} \mathbf{h}_k^{(l)}\right]\right)\right)}, \qquad \mathbf{h}_i^{(l+1)} = \text{LayerNorm}\!\left(\mathbf{h}_i^{(l)} + \text{ELU}\!\left(\sum_{j \in \mathcal{N}(i)} \alpha_{ij}^{(l)} \mathbf{W}^{(l)} \mathbf{h}_j^{(l)}\right)\right)$$
   Logits over the 4 threat classes are decoded from the updated URL node representation $\mathbf{h}_{\text{URL}}^{(2)}$ while exporting $\alpha_{ij}^{(2)}$ directly for infrastructure attribution.

3. **Module B (Calibrated Soft-Voting Ensemble — [`train.py`](src/url_pipeline/train.py)) & Controlled WHOIS Ablation ([`run_whois_ablation.py`](src/url_pipeline/run_whois_ablation.py)):**
   Aggregates four heterogeneous learners—Random Forest (`max_depth=30`, `max_samples=0.3`), histogram-accelerated XGBoost, L2-regularized Logistic Regression, and Gaussian Naive Bayes—via weighted probability averaging over MinMax-scaled features (`50` hybrid+WHOIS features or `90` Top-30 + `60` char 2–3 gram TF-IDF baseline features). Following Khedekar & Pawar (2026, Section 4.6) [[R1]](#research-paper--benchmark-dataset-references), the WHOIS ablation isolates the exact marginal contribution of the 5 live WHOIS attributes (`whois_available`, `domain_age_days`, `registration_length_days`, `recent_domain_flag`, `whois_private_flag`) using identical splits (`n=4,999`), concurrent 20-worker registrar lookups, and SMOTE balancing.

### 3. Live Host Intelligence & Dynamic Inspection (Module C)

FastAPI exposes DNS, WHOIS, and Team Cymru ASN data through host intelligence and graph endpoints. The dynamic inspection endpoint uses Playwright Chromium when available, with HTTP retrieval as a fallback. It collects redirect, DOM, TLS, and script-signature observations. The separate research helper recommends inspection below `0.75` confidence, or below `0.90` for phishing and malware predictions. [Dynamic inspection](src/url_pipeline/dynamic_agent.py) · [Confidence helper](src/url_pipeline/dynamic_escalation.py)

### 4. Malware Forensics Pipeline (Modules A, A', A'')

- **Module A — Volatile Memory Forensics ([`train_dynamic_baseline.py`](src/malware_pipeline/train_dynamic_baseline.py)):** Evaluates dual RF + XGBoost classifiers on all `55` `VolMemLyzer` features from `CIC-MalMem-2022` for binary screening (`Benign` vs `Malware`) and four-class family attribution (`Benign`, `Spyware`, `Trojan`, `Ransomware`). The binary audit uses a sample-grouped holdout, and the saved family report uses a stratified row split.
- **Module A' — Temporal Static PE Analysis ([`train_static_baseline.py`](src/malware_pipeline/train_static_baseline.py)):** Streams `bodmas.parquet` (`134,428` samples) plus labeled `train_ember_2018_v2_features.parquet` (`599,920` labeled rows after removing `199,992` unlabeled `-1` rows) across `2,381` LIEF features (`F1..F2381`) into RF (`max_depth=16`) and GPU/hist XGBoost ensembles, evaluated both internally (`146,870` holdout) and on the temporally separated `test_ember_2018_v2_features.parquet` (`199,956` unseen binaries).
- **Module A'' — Windows API Sequence Analysis ([`train_api_sequence_baseline.py`](src/malware_pipeline/train_api_sequence_baseline.py)):** Converts `MalAPI2019` Cuckoo trace strings (`7,107` samples) into `500` word-level `1–3` gram TF-IDF features (`~334` API opcodes) classified across 8 malware families using RF and XGBoost.

### 5. Quantitative Explainable AI Formulations

| Model Family | Attribution Mechanism | Mathematical Basis | Operational Role |
| :--- | :--- | :--- | :--- |
| **`HybridURLNet`** | `GradientExplainer` ([`explain_dl.py`](src/url_pipeline/explain_dl.py)) | Expected gradient path Shapley approximation over neutral zero baseline [[R15]](#research-paper--benchmark-dataset-references)[[R17]](#research-paper--benchmark-dataset-references) | Real-time (`<0.4s`) per-feature push toward/away from threat verdict |
| **`URLInfraGNN`** | Native GAT Attention ([`explain_gnn.py`](src/url_pipeline/explain_gnn.py)) | Exact Layer-2 attention coefficients $\alpha_{\text{URL},j}^{(2)}$ across `{Self, Domain, IP, ASN}` [[R9]](#research-paper--benchmark-dataset-references) | Infrastructure causality share (lexical URL vs domain vs hosting IP/ASN) |
| **Modules B, A, A'** | `TreeExplainer` ([`explain.py`](src/url_pipeline/explain.py), [`malware_pipeline/explain*.py`](src/malware_pipeline/explain_static.py)) | Exact polynomial-time TreeSHAP ($O(TLD^2)$) [[R16]](#research-paper--benchmark-dataset-references) + shallow `max_depth=8` RF surrogate (`<35ms`) | Audits PE header, Volatility service/handle counts, and ensemble tree paths |

---

## Experimental Results, Comparison Tables & Discussion

This section summarizes saved experiments. The 50-feature WHOIS ensemble comes from a historical run. The [training guide](model.md#url-models) identifies the fitted feature sets, the current trainer defaults, and the evaluation limits for each run.

### 1. URL Classification Models Comparison

Four URL classification models were trained and benchmarked across the 4-class URL taxonomy (`benign`, `phishing`, `defacement`, `malware`):

| Model | Architecture | Input Feature Space | Train / Test Split | Accuracy | Macro Precision | Macro Recall | Macro F1 | Weighted F1 | Artifact Checkpoint |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`URLInfraGNN`** | 2-Layer Pure-PyTorch Graph Attention Network (GAT) | 45 URL + 8 Domain + 4 IP + 4 ASN node features | 85% / 15% (`25,145` test) | **89.77%** | **89.49%** | 89.45% | **0.8947** | **0.8980** | `url_gnn_model.pt` (`72.3 KB`) |
| **`HybridURLNet`** | Tabular Residual Neural Network (Linear + BatchNorm + SiLU + Skip) | 53 engineered URL and Abuse.ch features | `80,000` training / `20,000` held out | **91.955%** | 91.96% | **91.96%** | **0.9191** | **0.9191** | `url_dl_model.pt` |
| **Soft-Voting Ensemble (Hybrid + WHOIS)** | RF + XGBoost + LogisticRegression + GaussianNB | 50 features (45 hybrid + 5 WHOIS) | `306,505` train / `76,627` test | **81.85%** | 83.19% | 81.52% | 0.8163 | 0.8148 | `url_voting_classifier.joblib` (`82.6 MB`) |
| **Soft-Voting Ensemble (90-Feat Baseline)** | RF + XGBoost + LogisticRegression + GaussianNB (SMOTE-balanced) | 90 features (Top-30 engineered + 60 char n-grams) | `4,670,696` after training-set balancing / `509,421` held out | **84.83%** | 78.32% | 87.09% | 0.8103 | 0.8455 | `reports/url_module_b_metrics.json` (Macro AUC: **0.9641**) |

> The GNN and residual network recorded the highest accuracy and macro F1 in these runs. Each model used its own holdout, so performance differences may reflect sample composition as well as model architecture. The current HybridURLNet training sample includes curated benign-domain URL variants, some of which can share a domain across the random row-level split; an untouched domain-level evaluation is still needed.

### 2. Per-Class URL Performance Comparison

| Class | Metric | `URLInfraGNN` (`n=25,145`) | `HybridURLNet` (`n=20,000`) | Voting Ensemble 50-Feat (`n=76,627`) | Voting Ensemble 90-Feat (`n=509,421`) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Benign** | Precision / Recall / **F1** | 0.8537 / 0.8712 / **0.8623** (`n=7,500`) | 0.8774 / 0.8344 / **0.8554** (`n=5,000`) | 0.6859 / 0.8058 / **0.7410** (`n=20,631`) | 0.8839 / 0.9242 / **0.9036** (`n=291,919`) |
| **Phishing** | Precision / Recall / **F1** | 0.8956 / 0.8886 / **0.8921** (`n=5,289`) | 0.9068 / 0.8930 / **0.8998** (`n=5,000`) | 0.8429 / 0.6073 / **0.7059** (`n=19,094`) | 0.8993 / 0.6545 / **0.7576** (`n=150,594`) |
| **Defacement** | Precision / Recall / **F1** | 0.8655 / 0.8728 / **0.8692** (`n=4,734`) | 0.8958 / 0.9610 / **0.9272** (`n=5,000`) | 0.8745 / 0.9911 / **0.9292** (`n=21,441`) | 0.6740 / 0.9583 / **0.7914** (`n=40,438`) |
| **Malware** | Precision / Recall / **F1** | 0.9648 / 0.9454 / **0.9550** (`n=7,622`) | 0.9984 / 0.9898 / **0.9941** (`n=5,000`) | 0.9243 / 0.8568 / **0.8893** (`n=15,461`) | 0.6756 / 0.9464 / **0.7884** (`n=26,470`) |

Error rates recorded for the 90-feature baseline (`reports/url_module_b_metrics.json`):
- **False Negative Rate (FNR):** Benign `7.58%` | Defacement `4.17%` | Malware `5.36%` | Phishing `34.55%`
- **False Positive Rate (FPR):** Benign `16.30%` | Defacement `4.00%` | Malware `2.49%` | Phishing `3.08%`

### 3. WHOIS Feature Ablation Study Comparison

Evaluated via [`src/url_pipeline/run_whois_ablation.py`](src/url_pipeline/run_whois_ablation.py) on a stratified `4,999`-URL sample (observed live WHOIS availability rate: **73.24%**):

| Configuration | Sample Size | Accuracy | Macro Precision | Macro Recall | Macro F1 | Macro ROC-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Static Hybrid Features Only (Without WHOIS)** | 4,999 | 79.20% | 0.7939 | 0.7719 | 0.7740 | 0.9154 |
| **Static Hybrid + 5 Live WHOIS Features (With WHOIS)** | 4,999 | **81.60%** | **0.8239** | **0.7978** | **0.8008** | **0.9327** |
| **Absolute Improvement ($\Delta$)** | — | **+2.40 percentage points** | **+0.0300** | **+0.0259** | **+0.0269** | **+0.0173** |

### 4. Malware Analysis Modules Comparison (Module A, A', A'')

| Module | Task & Dataset | Model Pair | Feature Space | Train / Test Split | Accuracy | Macro / Binary F1 | ROC-AUC | FNR / FPR |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Module A (Binary, sample-grouped)** | Benign vs. Malware (`Obfuscated-MalMem2022`) | RF + XGBoost | 55 Volatility memory forensics stats | `46,044` train / `11,584` holdout | **99.97%** | **0.9997 macro** | **0.9999997** | `0.00%` / `0.05%` |
| **Module A (Binary, historical row split)** | Benign vs. Malware (`Obfuscated-MalMem2022`) | RF + XGBoost | 55 Volatility memory forensics stats | `46,446` train / `11,612` test | **100.00%** | **1.0000** | **1.0000** | `0.00%` / `0.00%` |
| **Module A (Multiclass, historical row split)** | 4-Class Family (`Benign`, `Spyware`, `Trojan`, `Ransomware`) | RF + XGBoost | 55 Volatility memory forensics stats | `46,446` train / `11,612` test | **87.81%** | **0.8153** *(Weighted: 0.8779)* | **0.9729** | Class-dependent (see below) |
| **Module A' (Internal)** | Static PE Binary (`BODMAS` 134,428 + `EMBER` 599,920) | RF (`max_depth=16`) + XGBoost | 2,381 EMBER PE static features (`F1..F2381`) | `587,478` train / `146,870` holdout | **98.11%** | **0.9805** | **0.9982** | `2.29%` / `1.52%` |
| **Module A' (External)** | Unseen External Holdout (`test_ember_2018_v2`) | RF (`max_depth=16`) + XGBoost | 2,381 EMBER PE static features (`F1..F2381`) | `199,956` unseen external samples | **96.64%** | **0.9664** | **0.9942** | `3.39%` / `3.32%` |
| **Module A'' (API Seq)** | 8-Family Malware Classification (`MalAPI2019`) | RF + XGBoost | 500 word-level 1–3 gram TF-IDF API calls | `5,685` train / `1,422` test | **67.30%** | **0.6885** *(Weighted: 0.6743)* | **0.9175** | Class-dependent (see below) |

The grouped binary rerun kept known malware sample IDs and identical feature rows in one partition and excluded 430 malware rows with unverifiable IDs. Its three errors were benign rows flagged as malware. The historical 100.00% row split shared malware sample IDs across partitions. Cross-environment generalization remains unverified because both evaluations use CIC-MalMem-2022. [Grouped evaluation and follow-up checks](model.md#grouped-binary-evaluation)

### 5. Malware Per-Class Family Breakdown

#### Module A — CIC-MalMem-2022 Memory Forensics (`n = 11,612` test)

| Family Class | Support | Precision | Recall | F1-Score | FNR | FPR | Top Global SHAP Drivers |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Benign** | 5,846 | 1.0000 | 1.0000 | **1.0000** | 0.00% | 0.00% | `svcscan.nservices` (0.0393) |
| **Spyware** | 1,963 | 0.7801 | 0.8044 | **0.7921** | 19.56% | 4.61% | `svcscan.shared_process_services` (0.0330) |
| **Trojan** | 1,897 | 0.7384 | 0.7364 | **0.7374** | 26.36% | 5.10% | `handles.avg_handles_per_proc` (0.0283) |
| **Ransomware** | 1,906 | 0.7427 | 0.7209 | **0.7316** | 27.91% | 4.90% | `svcscan.kernel_drivers` (0.0272) |

#### Module A'' — MalAPI2019 Windows API Call Sequences (`n = 1,422` test)

| Malware Family | Support | Precision | Recall | F1-Score | FNR | FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Adware** | 76 | 0.9552 | 0.8421 | **0.8951** | 15.79% | 0.22% |
| **Virus** | 201 | 0.8737 | 0.8607 | **0.8672** | 13.93% | 2.05% |
| **Downloader** | 200 | 0.7561 | 0.7750 | **0.7654** | 22.50% | 4.09% |
| **Worms** | 200 | 0.6390 | 0.6550 | **0.6469** | 34.50% | 6.06% |
| **Dropper** | 178 | 0.6532 | 0.6348 | **0.6439** | 36.52% | 4.82% |
| **Backdoor** | 200 | 0.6465 | 0.6400 | **0.6432** | 36.00% | 5.73% |
| **Spyware** | 167 | 0.5602 | 0.5569 | **0.5586** | 44.31% | 5.82% |
| **Trojan** | 200 | 0.4762 | 0.5000 | **0.4878** | 50.00% | 9.00% |

### 6. Analytical Discussion & Error Analysis

1. **Phishing recall across URL experiments.** The reported phishing false-negative rates were **11.14%** for URLInfraGNN, **10.70%** for HybridURLNet, and **34.55%** for the 90-feature ensemble. A shared holdout would help quantify how much of the difference comes from the models and how much comes from sample composition.
2. **Infrastructure and URL features.** URLInfraGNN combines URL, domain, IP, and ASN nodes. HybridURLNet uses URL features and Abuse.ch signals. Their recorded cohorts differ, so a controlled graph-feature ablation on shared rows is needed to measure the contribution of infrastructure context. Both current GNN trainers fit the scaler before the split. [URL training and evaluation](model.md#url-models)
3. **WHOIS feature ablation.** On the shared 4,999-URL sample, adding WHOIS moved accuracy from **79.20%** to **81.60%** and macro ROC-AUC from **0.9154** to **0.9327**. WHOIS lookups succeeded for **73.24%** of the sample. The experiment measures the effect of the five WHOIS features as a group. [Ablation design](model.md#controlled-whois-ablation)
4. **Static PE external holdout.** The model pair trained on **587,478** rows drawn from the BODMAS and labeled EMBER training pool. Accuracy was **98.11%** on the internal holdout and **96.64%** on the separate **199,956-row** EMBER test partition. False-positive and false-negative rates both increased on the external partition. [Static PE splits](model.md#module-a--static-pe-classification)
5. **Malware family classification.** The CIC-MalMem-2022 family task recorded **0.8153 macro F1**, with ransomware at **0.7316 F1**. MalAPI2019 recorded **0.6885 macro F1**, with adware at **0.8951** and trojan at **0.4878**. The scores describe different feature sources and family taxonomies. [Malware training and results](model.md#malware-models)

---

## Detailed Explanation of All Engineered & Runtime Features

### Feature Architecture Overview

| Feature Block | Source Module | Count | Execution Mode | Primary Purpose |
| :--- | :--- | :---: | :--- | :--- |
| **Group 1: Lexical URL Features** | `src/url_pipeline/features.py` | 15 | Static / Zero-Network | Character ratios, lengths, IPv4 detection, special delimiter counts |
| **Group 2: Host & Domain Structure** | `src/url_pipeline/features.py` | 11 | Static (`tldextract` PSL) | Subdomain nesting, TLD abuse flags, domain entropy, brand spoofing |
| **Group 3: Content-Keyword Signals** | `src/url_pipeline/features.py` | 4 | Static / String Scan | Credential harvesting, brand, coercive action & PII keyword hits |
| **Group 4: Structural URL Anatomy** | `src/url_pipeline/features.py` | 7 | Static / URI Parse | Path depth, GET params, fragment/double-slash flags, path/query entropy |
| **Group 5: Statistical & Info-Theoretic** | `src/url_pipeline/features.py` | 8 | Static / Compression | Overall URL entropy, zlib compression ratio, diversity, token statistics |
| **Group 6: Abuse.ch Threat Intel** | `src/url_pipeline/abuse_features.py` | 8 | Local Indexed IOC Lookup | ThreatFox & URLhaus matches, confidence, C2/payload/online flags, TLD risk |
| **Group 7: Infrastructure Graph Nodes** | `src/url_pipeline/gnn_graph_builder.py` | 45+8+4+4 | Hybrid Static + Host Intel | Heterogeneous node embeddings for `URL <-> Domain <-> IP <-> ASN` GAT |
| **Group 8: Live WHOIS & ASN/BGP Intel** | `whois_features.py` / `asn_features.py` | 10 | Live Cached Network | Registration age, privacy redaction, resolved IP, ASN, BGP prefix, RIR |
| **Group 9: Dynamic Sandbox & Agent** | `dynamic_escalation.py` / `dynamic_agent.py` | 18+ | Isolated Chromium / HTTP | Redirect chains, 8 MITRE JavaScript signatures, DOM traps, pHash, TLS verification |
| **Group 10: Malware Feature Spaces** | `src/malware_pipeline/*.py` | 55 / 2,381 / 500 | Offline / Upload Triage | Volatility memory stats, EMBER/BODMAS PE vectors, API 1–3 gram TF-IDF |

> **Leakage Prevention (`normalize_url`):** Before static feature extraction, `normalize_url()` in `src/url_pipeline/features.py` strips URL schemes (`http://`, `https://`, etc.) and CSV wrapping single quotes. In legacy corpora, ~92% of benign rows lacked a scheme prefix while ~96–100% of malware/defacement rows included one; stripping schemes uniformly prevents models from learning a false correlation between `https://` and maliciousness.

---

### Group 1: Lexical URL Features (15 Features)

| # | Feature Name | Type | Formula / Extraction Logic | Security Rationale |
| :---: | :--- | :---: | :--- | :--- |
| 1 | `url_length` | Int | $\text{len}(s)$ | Phishing and malware delivery URLs are typically longer due to encoded tokens, redirect parameters, and deep paths. |
| 2 | `hostname_length` | Int | $\text{len}(\text{hostname})$ | Extended hostnames often reflect chained brand-impersonating subdomains or DGA strings. |
| 3 | `path_length` | Int | $\text{len}(\text{path})$ | Long URI paths conceal payloads inside compromised web directories or kit subfolders. |
| 4 | `digit_ratio` | Float | $\frac{\sum \mathbb{I}[c \in \text{0-9}]}{\max(\text{len}(s), 1)}$ | High digit density indicates randomized directory IDs, session hashes, or encoded IPs. |
| 5 | `uppercase_ratio` | Float | $\frac{\sum \mathbb{I}[c \in \text{A-Z}]}{\max(\text{len}(s), 1)}$ | Normal URLs are predominantly lowercase; uppercase spikes correlate with Base64 tokens or filter evasion. |
| 6 | `ip_in_url_flag` | Binary | IPv4 regex match on `hostname` | Raw IPv4 addresses bypass domain registration trails and DNS reputation checks (common in C2/droppers). |
| 7 | `count_at` | Int | $s.\text{count}(\text{'@'})$ | Browsers interpret text before `@` as userinfo and navigate to the host after `@`, enabling visual host spoofing. |
| 8 | `count_qmark` | Int | $s.\text{count}(\text{'?'})$ | Multiple query delimiters often indicate chained script redirections or malformed payload parameters. |
| 9 | `count_hyphen` | Int | $s.\text{count}(\text{'-'})$ | Hyphens are heavily abused in deceptive lookalike domains (e.g., `paypal-verify-account`). |
| 10 | `count_eq` | Int | $s.\text{count}(\text{'='})$ | Counts query key-value assignments used by phishing kits to carry victim tokens or redirect targets. |
| 11 | `count_dot` | Int | $s.\text{count}(\text{'.'})$ | Excessive dots reveal deep multi-level subdomain masquerading. |
| 12 | `count_slash` | Int | $s.\text{count}(\text{'/'})$ | Captures overall path nesting and directory depth. |
| 13 | `count_pct` | Int | $s.\text{count}(\text{'\%'})$ | Measures percent hex-encoding (`%20`, `%2F`) used to obfuscate URL strings against signature filters. |
| 14 | `count_amp` | Int | $s.\text{count}(\text{'\&'})$ | Tracks query parameter proliferation across tracking/redirect chains. |
| 15 | `count_colon` | Int | $s.\text{count}(\text{':'})$ | Detects explicit non-standard port numbers or nested scheme delimiters inside query parameters. |

---

### Group 2: Host & Domain Structure Features (11 Features)

Extracted via Mozilla's Public Suffix List (`tldextract`) to separate `subdomain`, registered `domain` (SLD), and `suffix` (TLD):

| # | Feature Name | Type | Extraction Logic | Security Rationale |
| :---: | :--- | :---: | :--- | :--- |
| 16 | `subdomain_count` | Int | Dot-separated token count in `subdomain` | Benign sites typically use 0–2 subdomains; phishing kits chain 3–6+ subdomains (`login.paypal.com.attacker.xyz`). |
| 17 | `domain_length` | Int | $\text{len}(\text{SLD})$ | Length of the registered second-level domain excluding subdomains and TLD. |
| 18 | `tld_length` | Int | $\text{len}(\text{suffix})$ | Character length of the public suffix (`.com` = 3 vs `.country` = 7). |
| 19 | `suspicious_tld_flag` | Binary | Suffix in 25 high-abuse TLDs: `.zip`, `.review`, `.country`, `.kim`, `.cricket`, `.science`, `.work`, `.party`, `.gq`, `.link`, `.xyz`, `.top`, `.click`, `.tk`, `.ml`, `.ga`, `.cf`, `.loan`, `.download`, `.men`, `.win`, `.bid`, `.stream`, `.date`, `.racing` | Free/low-cost registrar TLDs host a disproportionate volume of disposable phishing and malware infrastructure. |
| 20 | `hyphen_in_domain_flag` | Binary | $\mathbb{I}[\text{'-'} \in \text{domain}]$ | Flags hyphen-joined lookalike brand registrations. |
| 21 | `digit_in_domain_flag` | Binary | $\mathbb{I}[\exists c \in \text{domain}: c \text{ is digit}]$ | Detects numbered disposable infrastructure and typosquatting substitutions (`paypa1` / `host123`). |
| 22 | `domain_entropy` | Float | $H(\text{registered\_domain}) = -\sum P(c)\log_2 P(c)$ | Algorithmically generated domains (DGAs) show higher character entropy than pronounceable brand domains. |
| 23 | `subdomain_length` | Int | $\text{len}(\text{subdomain})$ | Captures abnormally long brand-stuffed subdomain prefixes. |
| 24 | `domain_token_count` | Int | Count of tokens splitting `domain` on `[.-]` | Measures hyphenated/multi-word fragmentation inside the registered SLD. |
| 25 | `brand_in_domain_flag` | Binary | Any of 12 target brands (`paypal`, `amazon`, `apple`, `google`, `microsoft`, `facebook`, `netflix`, `bank`, `instagram`, `whatsapp`, `outlook`, `icloud`) as substring of `domain` while `domain != brand` | Catches compound brand-impersonation domains like `paypal-verify-account.com` while exempting the authentic apex domain `paypal.com`. |
| 26 | `brand_in_subdomain_flag` | Binary | Brand in `subdomain` while `domain` is not that brand | Catches classic subdomain masquerading such as `paypal.com.attacker-host.tk`. |

---

### Group 3: Content-Keyword Features (4 Features)

| # | Feature Name | Type | Keyword Dictionary | Security Rationale |
| :---: | :--- | :---: | :--- | :--- |
| 27 | `phish_keyword_count` | Int | 13 terms: `login`, `signin`, `account`, `verify`, `secure`, `update`, `confirm`, `banking`, `webscr`, `password`, `credential`, `suspend`, `urgent` | Detects social-engineering urgency and credential-capture terms in URLs. |
| 28 | `brand_keyword_count` | Int | 12 brands: `paypal`, `amazon`, `apple`, `google`, `microsoft`, `facebook`, `netflix`, `bank`, `instagram`, `whatsapp`, `outlook`, `icloud` | Counts brand references in the path, query, or fragment; hostname impersonation is measured separately by the host-brand features. |
| 29 | `action_keyword_count` | Int | 7 terms: `download`, `install`, `click`, `free`, `gift`, `bonus`, `win` | Flags coercive call-to-action triggers common in drive-by downloads and scam/defacement lures. |
| 30 | `sensitive_keyword_count` | Int | 6 terms: `ssn`, `creditcard`, `cvv`, `otp`, `pin`, `wallet` | Identifies high-value financial and PII credential harvesting targets. |

---

### Group 4: Structural URL Features (7 Features)

| # | Feature Name | Type | Extraction Logic | Security Rationale |
| :---: | :--- | :---: | :--- | :--- |
| 31 | `path_depth` | Int | `path.count("/")` | Deep hierarchical paths hide malicious scripts inside compromised CMS directories. |
| 32 | `param_count` | Int | `query.count("&") + (1 if query else 0)` | Counts GET parameters often carrying base64 victims' emails, tokens, or redirect URLs. |
| 33 | `has_fragment_flag` | Binary | $\mathbb{I}[\text{bool}(\text{fragment})]$ | Detects `#` URI fragments used in client-side DOM phishing kits to evade server logs. |
| 34 | `double_slash_in_path_flag` | Binary | $\mathbb{I}[\text{'//'} \in \text{path}]$ | Identifies open-redirect chains or path-normalization evasion tricks inside URI paths. |
| 35 | `query_length` | Int | $\text{len}(\text{query})$ | Extended query payloads correlate with encoded redirect/exfiltration strings. |
| 36 | `path_entropy` | Float | $H(\text{path})$ | Distinguishes readable paths (`/docs/api`) from randomized hashes (`/x9f2a8b1`). |
| 37 | `query_entropy` | Float | $H(\text{query})$ | High entropy indicates encrypted, Base64-encoded, or randomized query blobs. |

---

### Group 5: Statistical & Information-Theoretic Features (8 Features)

| # | Feature Name | Type | Calculation | Security Rationale |
| :---: | :--- | :---: | :--- | :--- |
| 38 | `url_entropy` | Float | Shannon entropy $H(s)$ over entire normalized URL | Quantifies global randomness across hostname, path, and query. |
| 39 | `compression_ratio` | Float | $\text{len}(\text{zlib.compress}(s)) / \max(\text{len}(s), 1)$ | Random DGA/hash URLs resist DEFLATE compression (high ratio); repetitive padding compresses tightly (low ratio). |
| 40 | `char_diversity` | Float | $\lvert\text{set}(s)\rvert / \max(\text{len}(s), 1)$ | Proportion of distinct characters across the URL string. |
| 41 | `token_count` | Int | Token count splitting on `[/\-_.?=&%@:]+` | Captures total lexical token density across all URL segments. |
| 42 | `avg_token_length` | Float | Mean character length of extracted tokens | Malicious URLs often embed long encoded tokens (hashes/UUIDs/Base64 strings). |
| 43 | `max_token_length` | Int | Maximum character length among extracted tokens | Isolates single abnormally long obfuscated payload tokens. |
| 44 | `unique_token_ratio` | Float | $\lvert\text{set}(\text{tokens})\rvert / \text{len}(\text{tokens})$ | Repetitive directory/keyword stuffing lowers token uniqueness. |
| 45 | `special_char_ratio` | Float | Non-alphanumeric char count $/ \max(\text{len}(s), 1)$ | Elevated punctuation/control-character density correlates with obfuscated payloads. |

> **Additional Classical Ensemble Block (`features.py` & `train.py`):** The classical Soft-Voting Ensemble (`train.py`) also supports character-level **TF-IDF n-gram features** (`ngram_range=(2, 3)`, `max_features=100`, float32-cast before densification, fit strictly on the training split).

---

### Group 6: Abuse.ch Threat Intelligence Features (8 Features)

Implemented in [`src/url_pipeline/abuse_features.py`](src/url_pipeline/abuse_features.py) as a cached singleton index (`AbuseThreatIntelIndex`) built from authenticated **ThreatFox** (`Dataset/threatfox_full.csv`) and **URLhaus** (`Dataset/file.csv.txt`) feeds, with a **`SHARED_HOSTING_DOMAINS` safeguard** (35 legitimate platforms such as `github.com`, `google.com`, `cloudflare.com`, `dropbox.com`, `amazonaws.com`, `discord.com`) so apex-domain matches on shared CDNs/repositories never trigger false positives unless the **exact** malicious URL path matches:

| # | Feature Name | Type | Extraction Logic |
| :---: | :--- | :---: | :--- |
| 46 | `abuse_threatfox_match` | Float (0/1) | Matches normalized URL, non-shared domain, or `host:port` IP against ThreatFox IOCs. |
| 47 | `abuse_urlhaus_match` | Float (0/1) | Matches normalized URL or non-shared registered domain against URLhaus malware dumps. |
| 48 | `abuse_confidence_score` | Float [0, 1] | ThreatFox reported confidence (`0–100 / 100`, min `0.85` on match) or `0.90` (online URLhaus) / `0.70` (offline URLhaus). |
| 49 | `abuse_payload_delivery_flag` | Float (0/1) | `1.0` if ThreatFox `threat_type` contains `"payload"` or URLhaus matched. |
| 50 | `abuse_c2_flag` | Float (0/1) | `1.0` if ThreatFox `threat_type` indicates `"c2"` or `"botnet"`. |
| 51 | `abuse_online_flag` | Float (0/1) | `1.0` if URLhaus marks the exact malware distribution URL as currently `online`. |
| 52 | `abuse_tld_risk_score` | Float [0, 0.85] | Empirical abuse weighting: `0.85` for 27 high-risk TLDs, `0.0` for `.gov/.edu/.mil`, `0.05` for low-risk TLDs, else $\min(\text{tld\_count}/1000, 0.65)$. |
| 53 | `abuse_ioc_match_any` | Float (0/1) | `1.0` if matched in either ThreatFox or URLhaus. |

---

### Group 7: URLInfraGNN's Heterogeneous Graph Features

Implemented in [`src/url_pipeline/gnn_model.py`](src/url_pipeline/gnn_model.py) and [`src/url_pipeline/gnn_graph_builder.py`](src/url_pipeline/gnn_graph_builder.py) using pure PyTorch tensors (zero C++/CUDA extension dependencies):

- **Graph Attention Mechanism (2 GAT Layers + LayerNorm + Residual ELU Skip):**
  $$\alpha_{ij} = \text{softmax}_j\left(\text{LeakyReLU}\left(\mathbf{a}^T \left[\mathbf{W}h_i \parallel \mathbf{W}h_j\right]\right)\right), \qquad h_i' = \sigma\left(\sum_{j \in \mathcal{N}(i)} \alpha_{ij}\mathbf{W}h_j\right)$$
- **Bidirectional Star-Ego Adjacency Topology (with self-loops):** `URL <-> Domain <-> IP <-> ASN`.

| Node Type | Input Dim | Node Feature Vector Breakdown |
| :--- | :---: | :--- |
| **URL Node (Node 0)** | 45 | Scaled 45-dim URL lexical, host, keyword, structural, and statistical vector (with fallback support for 53-dim checkpoints) |
| **Domain Node (Node 1)** | 8 | `[domain_length/50, domain_entropy/5, suspicious_tld, hyphen_in_domain, digit_in_domain, token_count/10, domain_age_norm, whois_private_flag]` |
| **IP Node (Node 2)** | 4 | `[octet1/255, octet2/255, octet3/255, is_routable_flag]` (uses live DNS A-record when available, deterministic hostname hash offline) |
| **ASN Node (Node 3)** | 4 | `[asn_num/400000, bgp_prefix_length/32, suspicious_asn_flag, rir_code/5]` (flags high-abuse bulletproof ASNs; RIR encoded `arin=1..afrinic=5`) |

---

### Group 8: Live Host Intelligence Features — WHOIS & ASN/BGP (10 Features)

Live host-intel lookups run in real time during API predictions (in-process `lru_cache(maxsize=4096)` per registered domain) and are kept separate from 20M-row inline training because per-registrar WHOIS queries take ~2–4s each:

| Block | Feature Name | Source / Protocol | Description |
| :--- | :--- | :--- | :--- |
| **WHOIS** | `whois_available` | `python-whois` (4–5s timeout) | `1` if authoritative registrar WHOIS response returned a creation date. |
| **WHOIS** | `domain_age_days` | `creation_date` delta | Days elapsed since domain creation; disposable phishing domains are frequently `< 30–90` days old. |
| **WHOIS** | `registration_length_days` | `expiration - creation` | Multi-year enterprise registrations (`3–10 yrs`) vs throwaway `1-year` malicious registrations. |
| **WHOIS** | `recent_domain_flag` | `domain_age_days < 90` | Binary flag alerting on freshly registered infrastructure. |
| **WHOIS** | `whois_private_flag` | Privacy markers scan | `1` if WHOIS text contains `redacted`, `privacy`, `withheld`, `protect`, `whoisguard`, `private`. |
| **ASN/BGP** | `asn_available` | DNS + `whois.cymru.com:43` | `1` if DNS A-record resolved and Team Cymru bulk-whois returned an ASN mapping. |
| **ASN/BGP** | `resolved_ip` | `socket.gethostbyname` | Resolved IPv4 address (also displayed in Host Intelligence UI & graph). |
| **ASN/BGP** | `asn` | Team Cymru TCP:43 | Autonomous System Number (e.g., `15169` Google, `13335` Cloudflare). |
| **ASN/BGP** | `bgp_prefix_length` | Team Cymru BGP Prefix | CIDR mask length (`/24`, `/16`, etc.) of the announced IP block. |
| **ASN/BGP** | `registry` / `asn_country_code` | Team Cymru Metadata | Regional Internet Registry (`arin`, `ripencc`, `apnic`, `lacnic`, `afrinic`) & ISO country code. |

---

### Group 9: Dynamic Browser Sandbox & Autonomous AI Agent Telemetry

The dashboard calls [`src/url_pipeline/dynamic_agent.py`](src/url_pipeline/dynamic_agent.py) for on-demand page inspection. [`src/url_pipeline/dynamic_escalation.py`](src/url_pipeline/dynamic_escalation.py) contains a separate research helper for applying confidence thresholds.

1. **Multi-Hop Redirection & Isolation (`Chromium` via Playwright, with Requests fallback):**
   - `accept_downloads=False`, `grant_permissions([])`, hard timeouts, `try/finally` browser cleanup, document-only redirect hop tracking, cross-domain jump flagging, and `domain_changed`.
2. **DOM Structural & Visual Evasion Telemetry (Table 6.2):**
   - The API reports form and password-field counts, external form hosts, hidden iframes, external scripts, inline script ratio, normalized inline Shannon entropy, and page-title keywords. Live preview opens a separate isolated Chromium session and relays its screencast plus user input over WebSocket. DOM Source follows the current preview document and displays formatted HTML with form values omitted from live captures. The session stays open until you stop the preview, leave the page, or disconnect. Hosted reverse proxies must forward WebSocket upgrades for `/api/dynamic-analysis/preview`.
3. **Cryptographic TLS/SSL Handshake Inspection (`check_ssl_certificate`):**
   - Opens an `ssl.create_default_context()` TCP/TLS socket to extract real certificate `issuer`, `subject`, `tls_version` (`TLSv1.3`/`TLSv1.2`), and detects expired, self-signed, or plaintext HTTP endpoints.
4. **8 MITRE ATT&CK-Mapped JavaScript Threat Signatures (`MALICIOUS_JS_PATTERNS`):**

| Signature Name | Severity | Category | MITRE ATT&CK Technique |
| :--- | :---: | :--- | :--- |
| High-Entropy Obfuscated Eval | CRITICAL | Evasion / Obfuscation | `T1027` — Obfuscated Files or Information |
| ClickFix / PowerShell Delivery Hook | CRITICAL | Drive-by Malware Delivery | `T1059.001` — PowerShell Execution via ClickFix |
| Document Keylogger Listener | HIGH | Credential Harvesting | `T1056.001` — Keylogging |
| Password Field Sniffing Hook | HIGH | Credential Harvesting | `T1056` — Input Capture |
| WebAssembly / In-Browser Cryptominer | HIGH | Resource Hijacking | `T1496` — Resource Hijacking |
| C2 Webhook Exfiltration Endpoint (Discord/Telegram) | HIGH | Exfiltration | `T1567.002` — Exfiltration to Webhook |
| Anti-Debugging & DevTools Detection Loop | MEDIUM | Defense Evasion | `T1497.001` — Anti-Analysis Sandbox Evasion |
| Automated Browser Driver Sniffing (`webdriver`) | MEDIUM | Defense Evasion | `T1497` — Virtualization/Sandbox Evasion |

---

### Group 10: Malware Feature Spaces (Memory, Static PE, API Sequences)

- **Module A (`Obfuscated-MalMem2022.parquet`, 58,058 samples):** **55** Volatility memory-forensics features covering `pslist`, `dlllist`, `handles`, `ldrmodules`, `malfind` code injections, `psxview`, `modules`, `svcscan` services/kernel drivers, and `callbacks`.
- **Module A' (`bodmas.parquet` + `EMBER-2018`, 734,348 train pool + 199,956 external test):** **2,381** EMBER-v2 PE static features (`F1..F2381`) spanning byte histograms, byte-entropy histograms, PE header/optional header fields, section metadata, imported/exported APIs, and string statistics.
- **Module A'' (`MalAPI2019`, 7,107 sequences across 8 families):** **500** word-level **1–3 gram TF-IDF** features over space-joined Windows API call ID sequences (`~334` distinct API IDs).

---

## Platform & Application Features

### 1. React 19 SOC Web Dashboard (`frontend/`)

Built with **React 19**, **Vite 8**, **Tailwind CSS 3**, **ReactFlow**, **Recharts**, **Framer Motion**, and **Lucide React**:

| Page / Component | Route | Key Capabilities |
| :--- | :--- | :--- |
| **Overview Dashboard** | `/` | Live backend RTT/health, session scan counts, real risk distribution pie chart, classification bar chart, quick navigation |
| **Threat Analyzer** | `/threat-analyzer` | Dual-mode URL & Binary scanner, abortable requests, quick sample presets, direct escalation to Infrastructure Graph & Dynamic Sandbox |
| **URL Intelligence** | `/url-intelligence` | Live DNS A-record, WHOIS registrar metadata, ASN/BGP prefix lookup, URL entropy/structural feature breakdown, one-click Dynamic Sandbox launch |
| **URL model workspaces** | `/url-models/hybrid-urlnet`, `/url-models/url-infra-gnn`, `/url-models/voting-ensemble` | Fixed-model inference, architecture, saved evaluations, and model-filtered history |
| **Threat classifications** | `/threats/benign`, `/threats/phishing`, `/threats/malware`, `/threats/defacement` | Class-specific evidence, benchmark metrics, date filtering, and scoped exports |
| **Malware forensics** | `/malware/memory`, `/malware/static-pe`, `/malware/api-sequence` | Prepared dataset rows or numeric call IDs, SHA-256 file identification, and module-scoped reports |
| **Falcon Sandbox** | `/malware/falcon` | Configured Hybrid Analysis feed and hash lookup. A hash lookup shares the identifier with the external provider. |
| **Preferences and report preview** | `/profile/preferences`, `/reports/:id` | Account defaults and an owner-scoped document view with download |
| **Infrastructure Graph** | `/infrastructure-graph` | Interactive ReactFlow spatial topology (`URL -> Domain -> IP -> ASN` + `TLS Certificate`) powered by `URLInfraGNN` |
| **Dynamic Analysis Sandbox** | `/dynamic-analysis` | Inspection stages, MITRE-mapped JavaScript signatures, DOM telemetry and captured HTML, live isolated Chromium preview, redirect hops, TLS verification |
| **Explainable AI (XAI)** | `/explainable-ai` | Model and method labels, prediction summary, and feature or graph attention attributions for a URL or saved URL scan |
| **Scan History** | `/scan-history` | Persistent search, risk/type filtering, pagination, slide-over inspection drawer, CSV telemetry export |
| **AI Security Assistant** | `/security-assistant` + Floating Widget | Full-page SOC copilot + persistent floating widget backed by **Google Gemini 3.5 Flash** and grounded in active scan telemetry |
| **Settings & Status** | `/settings` | Dynamic FastAPI URL & RTT probe, **31-checkpoint Hugging Face Model Hub** sync & RAM cache warmer, Falcon Sandbox & Gemini status cards |

### 2. FastAPI Backend REST API (`src/api/main.py`)

| Category | Endpoints | Description |
| :--- | :--- | :--- |
| **Core & Health** | `GET /`, `GET /api/health`, `GET /api/metrics` | API service and checkpoint status, plus authenticated evaluation metrics from `reports/*.json` |
| **URL Classification** | `POST /api/url/predict`, `/api/analyze-url`, `/api/url/predict-dl`, `/api/url/predict-gnn` | Supports explicit DL, GNN, and ensemble modes. `auto` averages all three probability distributions and returns the individual model results. |
| **Explainable AI** | `POST /api/xai/url`, `GET /api/explainability/{scan_id}` | Recomputes model-specific GradientSHAP, TreeSHAP, or graph attention attributions for a URL or a saved URL scan |
| **Host Intel & Graph** | `POST /api/intelligence/url`, `POST /api/graph/infrastructure` | Live WHOIS/DNS/ASN profiling and ReactFlow node/edge graph from `URLInfraGNN` |
| **Dynamic Sandbox** | `POST /api/dynamic-analysis/start`, `/api/url/escalate`, `/api/sandbox/inspect` | Autonomous Dynamic Security Agent (Playwright Chromium, JavaScript signature matching, DOM & TLS verification) |
| **Falcon Sandbox (v2)** | `GET /api/hybrid-analysis/status`, `/feed`, `/hash/{sha256}`, `/environments` | Hybrid Analysis API v2 account verification, live global detonation feed, hash lookup, guest OS list |
| **Malware Triage** | `POST /api/analyze-malware`, `GET /api/malware/modules-status`, `GET /api/malware/sample`, `GET /api/malware/static_sample`, `POST /api/malware/api-sequence` | SHA-256 file identification, SHAP explanations for prepared memory/static rows, and stored MalAPI2019 results for batches of 2–2,000 numeric call IDs |
| **History & Copilot** | `GET /api/investigations`, `GET /api/history`, `POST /api/chat` | Owner-scoped SQL history and Gemini chat with optional investigation context |
| **Account & Reports** | `/api/account/*`, `/api/workspace/*`, `/api/reports/*`, `/api/exports/*` | Authentication, preferences, activity, personalized metrics, and report generation and export |
| **HF Model Registry** | `GET /api/models/hf-status`, `POST /api/models/load-from-hf`, `POST /api/models/reload-cache` | Real-time status of all 31 HF artifacts, selective/bulk pull from `siddudavant/cyberxai-models`, and in-memory warmup |

### 3. Explainable AI (XAI) Engine Comparison

| Engine | Model Target | Attribution Method | Typical Latency | Output Contract |
| :--- | :--- | :--- | :---: | :--- |
| **GradientSHAP (`explain_dl.py`)** | `HybridURLNet` (PyTorch) | `shap.GradientExplainer` over neutral zero-scaled background | **< 0.4s** | `top_features`, `base_value`, `net_push`, `probabilities` |
| **GAT Layer-2 Attention (`explain_gnn.py`)** | `URLInfraGNN` (PyTorch GAT) | Exact Layer-2 attention coefficients $\alpha_{ij}$ (`URL->Self`, `URL->Domain`, `Domain->IP`, `IP->ASN`) | **< 0.3s** | `graph_attributions`, `graph_topology`, `probabilities` |
| **TreeSHAP (`explain.py`, `malware_pipeline/explain*.py`)** | URL Voting RF, Dynamic RF, Static XGBoost | Exact `shap.TreeExplainer` (`max_depth=8` XGBoost for static PE; unconstrained RF for URL/dynamic) | `< 1s` (XGB/Dyn) / `60–90s` (Full URL RF) | `top_features` with `shap_value`, `raw_value`, `direction` |
| **Shallow Surrogate (`train_shap_surrogate.py`)** | Optional URL RF explainer | `max_depth=8, n_estimators=100` RF trained on same feature space | **< 35ms** | Fast local attribution surrogate (`url_shap_surrogate_rf.joblib`) |

### 4. External Threat Intelligence & AI Services

- **CrowdStrike Falcon Sandbox (Hybrid Analysis API v2)** ([`src/url_pipeline/hybrid_analysis_client.py`](src/url_pipeline/hybrid_analysis_client.py)): Verifies API key/quota, streams live global detonation feeds (`GET feed/latest`), queries multi-engine AV reports by SHA-256 (`GET overview/{sha256}/summary`), and lists guest OS environments (`GET system/environments`).
- **Google Gemini SOC Copilot.** Configure the API key with `GEMINI_API_KEY` and the primary model with `GEMINI_MODEL`. On a temporary provider error or timeout, the API can retry with `GEMINI_FALLBACK_MODEL`, which defaults to `gemini-3.1-flash-lite`. Set that variable to an empty value to disable the fallback. Copilot displays the serving model alongside each reply. [Copilot client](src/api/chatbot.py)

---

## Dataset Corpus & Threat Feed Consolidation

CyberXAI maintains strictly deduplicated, canonical 4-class URL corpora (`benign`, `phishing`, `defacement`, `malware`) alongside static, dynamic, and API-sequence malware benchmarks using three deterministic ingestion pipelines:

1. **[`src/url_pipeline/build_combined_dataset.py`](src/url_pipeline/build_combined_dataset.py)** streams available feeds, research datasets, and optional prior corpora through an indexed SQLite table keyed by URL. The 20.95 million URL build recorded conflicting labels for 2.16% of unique URLs and resolved them by source priority.
2. **[`src/merge_sort_datasets.py`](src/merge_sort_datasets.py) (17-Source Metadata-Enriched Merger):** Outputs `Dataset/merged_clean_urls.csv` (`1.61 GB`) and `Dataset/merged_clean_urls.pkl` (`793 MB`) enriched with `published_year`, `how_detected`, and `who_published_flags`, enforcing strict conflict priority (`LABEL_PRIORITY`: `defacement=10`, `malware=5`, `phishing=4`, `benign=1`) so specific labels never get overwritten by generic binary feeds.
3. **[`src/url_pipeline/merge_new_threat_data.py`](src/url_pipeline/merge_new_threat_data.py) & [`src/fetch_abusech_data.py`](src/fetch_abusech_data.py):** Fetches authenticated ThreatFox + URLhaus exports, deduplicates against PhishTank and `merged_clean_urls.csv`, and appends delta records to `Dataset/fresh_threat_intel_update.csv` (`163,512` delta rows).

### 1. Consolidated Corpus Distributions

Local counts come from the CSV records, Parquet metadata, and MalAPI2019 labels present in `Dataset/`. Historical counts come from the project's merge and training logs. A usable count is the number accepted by that run's source filter before cross-source deduplication. Sources can overlap, and live feed counts vary with the snapshot.

| Dataset Artifact / Pipeline | Total Rows | Class / Label Breakdown | Source or Acquisition |
| :--- | :---: | :--- | :--- |
| **`merged_clean_urls.csv` and `merged_clean_urls.pkl`** | **13,219,906** verified in the CSV | `phishing`: 6,470,775 · `benign`: 6,174,777 · `malware`: 479,613 · `defacement`: 94,741 | Generated by the [metadata merger](src/merge_sort_datasets.py) from the URL sources below. The pickle is a second export of the same corpus. |
| **`combined_urls.csv` historical build** | **20,946,068** after deduplication from **26,539,937** usable input rows | `benign`: 11,292,992 · `phishing`: 9,264,267 · `defacement`: 201,997 · `malware`: 186,812 | Generated by the [combined dataset builder](src/url_pipeline/build_combined_dataset.py). Private dataset mirrors are listed below. |
| **Large URL training snapshot** | **27,059,515** | `24,353,563` train · `2,705,952` test in the documented large-scale run | [RobotKing Kaggle mirror](https://www.kaggle.com/datasets/robotking007/cyberxai-combined-urls) · [Siddudavant Kaggle mirror](https://www.kaggle.com/datasets/siddudavant/cyberxai-combined-urls). Both require authorized access. |
| **Latest threat delta (`fresh_threat_intel_update.csv`)** | **163,512** local URLs | Deduplicated delta of PhishTank, ThreatFox, and URLhaus | Generated by the [threat update merger](src/url_pipeline/merge_new_threat_data.py). Feed sources are linked below. |
| **WHOIS domain cache (`whois_cache.csv`)** | **593,006** local cache rows · **997,994** records reported across chained runs | Registration metadata and lookup availability | Generated by the [WHOIS enrichment script](src/url_pipeline/whois_bulk_enrich.py) using registrar lookup services. [ICANN registration data lookup](https://lookup.icann.org/en) |
| **ASN/BGP domain cache** | **11,744,984** domains attempted in the historical run | **48.8%** resolved in that run | Generated by the [ASN enrichment script](src/url_pipeline/asn_bulk_enrich.py). [Team Cymru IP-to-ASN mapping](https://www.team-cymru.com/ip-asn-mapping) |

### 2. Live Threat Intelligence Feeds & Allowlists

| Feed / Source | Endpoint / Script | Role in CyberXAI | Observed Raw Scale | Deduplicated Contribution (`merged_clean_urls.csv`) |
| :--- | :--- | :--- | :---: | :---: |
| **PhishTank (`verified_online.csv`)** | [phishtank.net](https://phishtank.net/) · [Developer API](https://phishtank.net/developer_info.php) | Human-verified live `phishing` submissions & impersonated brand metadata | `61,962` URLs | `60,651` *(Priority-1 phishing)* |
| **OpenPhish (`openphish_feed.txt`)** | [Community feed](https://openphish.com/feed.txt) · [Download script](src/download_more_datasets.py) | Phishing feed consumed by the metadata merger when present | Rolling feed. No snapshot count recorded for this checkout. | Run-dependent |
| **abuse.ch ThreatFox (`threatfox_full.csv`)** | [ThreatFox exports and API](https://threatfox.abuse.ch/api/) · [Authenticated fetch script](src/fetch_abusech_data.py) | Malware indicators and runtime matching | `129,641` local IOC records · `56,839` usable records in the historical combined build | `68,324` in the documented metadata merge |
| **abuse.ch URLhaus (`file.csv.txt`)** | [URLhaus exports and API](https://urlhaus.abuse.ch/api/) · [Authenticated fetch script](src/fetch_abusech_data.py) | Malware URL feed and runtime matching | `73,237` local URL records · `56,251` usable records in the historical combined build | `72,519` in the documented metadata merge |
| **Tranco Top 1M (`tranco_top_1m.csv`)** | [tranco-list.eu](https://tranco-list.eu/) · [`top-1m.csv.zip`](https://tranco-list.eu/top-1m.csv.zip) | Research-hardened benign apex domain consensus ranking (top 50k ingested + authoritative domains) | `1,000,000` domains | `48,942` *(+ `3` root registry entries)* |
| **AlienVault OTX (`train-00000-of-00001.parquet`)** | [OTX DirectConnect API](https://otx.alienvault.com/api) · [Ingestion configuration](src/url_pipeline/build_combined_dataset.py) | Optional Parquet input filtered to URL, domain, and hostname indicators | Exact export and count unverified | No contribution count recorded |
| **Authoritative benign allowlist** | [Seed list in the metadata merger](src/merge_sort_datasets.py) | Built-in benign URLs generated from trusted domain seeds | Count depends on generated variants | `3` local rows attributed to the allowlist |

### 3. URL Benchmark Corpora, Polarity Handling & Exclusions

| Dataset / Corpus | Source Platform & Direct Link | Taxonomy / Polarity Notes | Scale / Observed Contribution |
| :--- | :--- | :--- | :--- |
| **Malicious URLs Dataset (`malicious_phish.csv`)** | [Kaggle dataset](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) | Four-class baseline (`benign`, `defacement`, `phishing`, `malware`) | `651,191` source records |
| **ISCX-URL2016** | [UNB Canadian Institute for Cybersecurity release](https://www.unb.ca/cic/datasets/url-2016.html) | Earlier research benchmark referenced by the project | About `114,000` URLs across benign, spam, phishing, malware, and defacement, based on the publisher's category counts |
| **PhiUSIIL Phishing URL Dataset (`PhiUSIIL_Phishing_URL_Dataset.csv`)** | UCI [`Dataset #967`](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) · Kaggle [`muhammadfaizanhassan/phiusiil-phishing-url-website`](https://www.kaggle.com/datasets/muhammadfaizanhassan/phiusiil-phishing-url-website) | **Inverted polarity (`1=benign`, `0=phishing`)** verified & explicitly flipped during ingestion | `235,795` raw rows (`121,776` net retained in `merged_clean_urls.csv`) |
| **PhreshPhish (`phreshphish_urls.csv`)** | Hugging Face [`phreshphish/phreshphish`](https://huggingface.co/datasets/phreshphish/phreshphish) · [arXiv:2507.10854](https://arxiv.org/abs/2507.10854) | Out-of-time 2025–2026 live HTML-URL phishing/benign benchmark | `666,315` rows (`url` & `label` ingested into `build_combined_dataset.py`) |
| **StealthPhisher2025 (`StealthPhisher2025.csv`)** | Mendeley Data [`DOI: 10.17632/m2479kmybx`](https://doi.org/10.17632/m2479kmybx) | Contemporary `legitimate`/`phishing` URL & statistical entropy corpus | `336,749` raw rows (`160,943` benign / `175,806` phishing) |
| **PhishVN v3.1.0 (`dataset_url.csv`)** | [Mendeley Data release](https://doi.org/10.17632/b97hxbxtpd) | Time-stamped Vietnamese and global `phishing`/`benign` URLs | `53,116` usable rows in the historical combined build |
| **Web Page Phishing Detection (`dataset_B_05_2020.csv` / `dataset_phishing.csv`)** | [Hannousse and Yahiouche's benchmark release](https://data.mendeley.com/datasets/c2gw7fy2j4/3) · [Kaggle copy](https://www.kaggle.com/datasets/shashwatwork/web-page-phishing-detection-dataset) | Dataset B contains extracted features. The combined builder uses the publisher filename, and the metadata merger uses the Kaggle filename. | `11,430` URLs (`5,715` per class) |
| **Phishing Site URLs** | Kaggle [`taruntiwarihp/phishing-site-urls`](https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls) | Binary `good` (`benign`) / `bad` (`phishing`) corpus | `549,346` source rows |
| **KMack Phishing URLs (`kmack_phishing_urls.csv`)** | Hugging Face [`kmack/Phishing_urls`](https://huggingface.co/datasets/kmack/Phishing_urls) | Verified `0=benign` / `1=phishing` URL split | `708,820` rows |
| **Naren1704 Phishing Dataset (`naren1704_urls.csv`)** | Hugging Face [`Naren1704/phishing-dataset`](https://huggingface.co/datasets/Naren1704/phishing-dataset) | Compiled multi-source phishing/benign `urls.json` (deduplicated against overlap) | `835,697` rows |
| **Phishing and Legitimate URLs** | Kaggle [`harisudhan411/phishing-and-legitimate-urls`](https://www.kaggle.com/datasets/harisudhan411/phishing-and-legitimate-urls) | **Inverted binary (`0=phishing`, `1=benign`)** (`new_data_urls.csv`) | `800k+` raw (`269,342` unique in `merged_clean_urls.csv`) |
| **Benign and Malicious URLs (`balanced_urls.csv`)** | [Kaggle dataset](https://www.kaggle.com/datasets/samahsadiq/benign-and-malicious-urls) | The combined builder accepts the benign subset because the remaining labels lack a four-class subtype. | `632,508` raw · `316,254` usable in the historical combined build · `90,753` retained in the documented metadata merge |
| **Malicious And Benign URLs** | Kaggle [`siddharthkumar25/malicious-and-benign-urls`](https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls) | `urldata.csv` (`benign` / `malicious`) mined from PhishTank | `450,176` rows |
| **Antony URL dataset (`data.csv`)** | [Kaggle dataset](https://www.kaggle.com/datasets/antonyj453/urldataset) | Metadata merger input | Count unverified |
| **Zhengxian phishing and legitimate links (`zhengxian_12M_urls.csv`)** | [Kaggle dataset](https://www.kaggle.com/datasets/zhengxian142857/phishing-legitimate-website-link-and-domain) | Legitimate and phishing URLs | `12,037,378` usable in the combined build · `11,055,088` retained in the documented metadata merge |
| **Somanshu Mahajan labeled URLs (`somanshumahajan_6M_urls.csv`)** | [Kaggle dataset](https://www.kaggle.com/datasets/somanshumahajan/65-lakh-urls-labelled-as-1-and-0) | `0=benign`, `1=phishing` | `6,093,263` usable in the combined build · `251,644` retained in the documented metadata merge |
| **Dhrubang Talukdar Real-World Phishing URLs (`phishing_url_dataset_unique.csv`)** | [Kaggle dataset](https://www.kaggle.com/datasets/dhrubangtalukdar/real-world-phishing-url-classification-data) | Legitimate and phishing URLs | `26,496` retained in the documented metadata merge |
| **Satyam Mishra website domains (`satyammishra_1.5M_benign_domains.csv`)** | [Kaggle release DOI](https://doi.org/10.34740/kaggle/dsv/9734207) · [Author's Hugging Face release](https://huggingface.co/datasets/bedead/website-industry-13m) | Website domains with industry labels, used as a benign seed pool | `1,500,000` usable in the project sample |
| **DomainGuard-50K (`DomainGuard-50K.csv`)** | [Mendeley Data release](https://data.mendeley.com/datasets/gdf65n9zkd) | Balanced legitimate and phishing URLs with engineered features | `50,000` records (`25,000` per class) |
| **Phishing URL dataset (`URL dataset.csv`)** | [Mendeley Data release](https://data.mendeley.com/datasets/vfszbj9b36/1) | Legitimate and phishing URLs | `450,176` records (`345,738` legitimate and `104,438` phishing) |
| **Phishing-only companion (`Phishing URLs.csv`)** | [Mendeley Data release](https://data.mendeley.com/datasets/vfszbj9b36/1) | Phishing-only file from the same release | `54,807` records |
| **LegitPhish (`url_features_extracted1.csv`)** | [Mendeley Data release](https://data.mendeley.com/datasets/hx4m73v2sf/1) | `1=legitimate`, `0=phishing` | `101,219` publisher-reported rows · `101,218` labeled rows used in the historical build |

#### Additional and filtered URL inputs

The project records the following local filenames and preprocessing rules. Where an exact upstream release could not be matched, the source is marked unverified.

| Dataset / Corpus | Record Count | Use and Provenance |
| :--- | ---: | :--- |
| `MUD_malicious_urls_2026_V2.csv` | Unverified | Four-class input recorded in merge logs. Upstream release unverified. [Combined builder](src/url_pipeline/build_combined_dataset.py) |
| `Malicious URL v3.csv` | `49,750` usable | Four-class input. Upstream release unverified. [Combined builder](src/url_pipeline/build_combined_dataset.py) |
| `Malicious URL Detection.csv` | `780,952` usable | Multi-class input. Upstream release unverified. [Combined builder](src/url_pipeline/build_combined_dataset.py) |
| `merged_urls_dataset.csv` | About `3.9M` listed historically · `518,293` usable | Out-of-taxonomy adult rows filtered. Upstream release unverified. [Combined builder](src/url_pipeline/build_combined_dataset.py) |
| `ASA_Phishing_URL_Dataset.csv` | `5,000` usable | Legitimate and phishing input. Upstream release unverified. [Combined builder](src/url_pipeline/build_combined_dataset.py) |
| `Dataset.csv` | `116,600` usable | Binary phishing input. Upstream release unverified. [Combined builder](src/url_pipeline/build_combined_dataset.py) |
| `dataset2.csv` | `149,726` usable | Binary phishing input. Upstream release unverified. [Combined builder](src/url_pipeline/build_combined_dataset.py) |
| `Dataset I.csv` | `4,000` usable | Benign records accepted. Upstream release unverified. [Combined builder](src/url_pipeline/build_combined_dataset.py) |
| `Dataset II.csv` | `2,500` usable | Benign records accepted. Upstream release unverified. [Combined builder](src/url_pipeline/build_combined_dataset.py) |
| `MyDataSET.xlsx` | Unverified | Optional workbook with `1=benign`, `0=phishing`. Upstream release unverified. [Combined builder](src/url_pipeline/build_combined_dataset.py) |
| `Phishing Website Detection Dataset/` | About `6.5M` plaintext entries in the historical review | The builder recognizes `benign_Train.txt`, `benign_Test.txt`, `malign_Train.txt`, and `malign_Test.txt`. The documented historical build excluded them after a label-quality review. Upstream release unverified. [Combined builder](src/url_pipeline/build_combined_dataset.py) |
| `robotking_dataset/combined_urls.csv` | Version-dependent | Optional curated project input. Private access is required for the [RobotKing project dataset mirror](https://www.kaggle.com/datasets/robotking007/cyberxai-combined-urls). |
| Existing `combined_urls.csv` | Version-dependent | Optional input that retains records from a prior project build. See the corpus snapshot counts above. [Combined builder](src/url_pipeline/build_combined_dataset.py) |

The download scripts also list [Samah Malicious URLs](https://www.kaggle.com/datasets/samahs/malicious-urls-dataset), [Antonio Lanza Phishing URLs](https://www.kaggle.com/datasets/antoniolanza1979/phishing-urls-dataset), and [Saurabh Shahane Cyber Security Malicious URL](https://www.kaggle.com/datasets/saurabhshahane/cyber-security-malicious-url-dataset) as candidates. Their project-specific row counts and the mapping from those downloads to historical filenames are unverified. [Download script](src/download_more_datasets.py)

### 4. Malware Forensics, Static PE & API Sequence Datasets

| Module | Dataset File (`Dataset/`) | Upstream Repository / Source | Schema & Class Distribution | Status in CyberXAI |
| :--- | :--- | :--- | :--- | :--- |
| **Module A (Dynamic Mem)** | `Obfuscated-MalMem2022.parquet` (`4.26 MB`) | [UNB CIC-MalMem-2022](https://www.unb.ca/cic/datasets/malmem-2022.html) (Carrier et al., ICISSP 2022) | **58,058 rows**, 55 Volatility features: `Benign` (`29,227`), `Spyware` (`9,815`), `Ransomware` (`9,529`), `Trojan` (`9,487`) | Historical row split of `46,446` train / `11,612` test. Grouped binary split of `46,044` train / `11,584` test after ID filtering. |
| **BODMAS (Module A')** | `bodmas.parquet` | [BODMAS project and downloads](https://whyisyoung.github.io/BODMAS/) · [Source repository](https://github.com/whyisyoung/BODMAS) | **134,428 rows** (`77,138` benign, `57,290` malware) with `2,381` PE features | Included in the `734,348`-record labeled training pool |
| **EMBER 2018 v2 train (Module A')** | `train_ember_2018_v2_features.parquet` | [EMBER release and downloads](https://github.com/elastic/ember#download) | **799,912 rows** (`299,991` benign, `299,929` malware, `199,992` unlabeled) with `2,381` PE features | `599,920` labeled rows included in the training pool. BODMAS and EMBER train together yielded `587,478` training and `146,870` internal holdout records. |
| **EMBER 2018 v2 test (Module A')** | `test_ember_2018_v2_features.parquet` | [EMBER release and downloads](https://github.com/elastic/ember#download) | **199,956 rows** (`99,985` benign, `99,971` malware) | External holdout (`96.64%` accuracy and `0.9942` ROC-AUC) |
| **Module A'' (API Seq)** | `Dataset/malapi2019/` (`labels.txt` + API trace sequences) | Kaggle [`focatak/malapi2019`](https://www.kaggle.com/datasets/focatak/malapi2019) · Mirror [`siddudavant/cyberxai-malapi2019`](https://www.kaggle.com/datasets/siddudavant/cyberxai-malapi2019) | **7,107 samples** (1,000-call Cuckoo traces, 8 families, **no benign class**): `Trojan` (1,001), `Backdoor` (1,001), `Downloader` (1,001), `Worms` (1,001), `Virus` (1,001), `Dropper` (891), `Spyware` (832), `Adware` (379) | **Active** (`5,685` train / `1,422` test) |
| **Avast-CTU Public CAPE** | CAPE execution reports | [Dataset repository](https://github.com/avast/avast-ctu-cape-dataset) | **48,976 reports** across 10 malware families | Deferred behavioral research dataset |
| **Oliveira API call sequences** | Windows API call sequence dataset | [Kaggle dataset](https://www.kaggle.com/datasets/ang3loliveira/malware-analysis-datasets-api-call-sequences) | **43,876 sequences** (`42,797` malware, `1,079` benign) | Evaluated as a candidate. Binary labels did not meet Module A''s family classification requirement. |
| **SOREL-20M** | Static PE research corpus | [Dataset repository](https://github.com/sophos/SOREL-20M) · [AWS Open Data](https://registry.opendata.aws/sorel-20m/) | **About 20 million samples** | Deferred in favor of the BODMAS and EMBER benchmarks |

Authorized project users can also obtain the prepared datasets from the [CIC-MalMem-2022 Kaggle mirror](https://www.kaggle.com/datasets/siddudavant/cyberxai-dynamic-malware) and the [BODMAS/EMBER Kaggle mirror](https://www.kaggle.com/datasets/siddudavant/cyberxai-static-malware). The table gives the counts for the prepared local files where present.

---

## Private Hugging Face Model Registry & Cloud Compute Links

The [sync script](scripts/sync_all_models_to_hf.py) lists 31 checkpoints, preprocessing files, and metrics reports for the [private Hugging Face registry](https://huggingface.co/siddudavant/cyberxai-models). Supported loaders check local artifacts first and can fetch missing files with `HF_TOKEN`. The metrics endpoint reads from `reports/`, so retain the evaluation JSONs there for the dashboard.

| Category | Synchronized Files | Engine / Format |
| :--- | :--- | :--- |
| **URL Deep Learning** | `url_dl_model.pt` (`208 KB`), `url_dl_scaler.joblib`, `url_dl_label_encoder.joblib`, `url_dl_metrics.json` | PyTorch (`HybridURLNet`) + Scikit-Learn |
| **URL Graph Neural Net** | `url_gnn_model.pt` (`72 KB`), `url_gnn_scaler.joblib`, `url_gnn_label_encoder.joblib`, `url_gnn_metrics.json` | Pure PyTorch (`URLInfraGNN`) + Scikit-Learn |
| **URL Ensemble & XAI** | `url_voting_classifier.joblib` (`82.6 MB`), `url_model.joblib` (`82.6 MB`), `url_scaler.joblib`, `url_label_encoder.joblib`, `url_ngram_vectorizer.joblib`, `url_selected_features.json`, `url_shap_surrogate_rf.joblib` (`1.71 MB`), `url_module_b_metrics.json` | Scikit-Learn + XGBoost + TreeSHAP |
| **Malware Dynamic** | `malware_dynamic_rf_multiclass_family.joblib` (`282.7 MB`), `malware_dynamic_xgb_multiclass_family.joblib` (`5.74 MB`), `malware_dynamic_rf_binary_benign_vs_malware.joblib` (`1.60 MB`), `malware_dynamic_xgb_binary_benign_vs_malware.joblib` (`279 KB`), binary & multiclass label encoders, `malware_module_a_dynamic_baseline_metrics.json` | Random Forest + XGBoost (`CIC-MalMem-2022`) |
| **Malware Static PE** | `malware_static_rf.joblib` (`531.4 MB`), `malware_static_xgb.joblib` (`2.75 MB`), `malware_module_a_static_baseline_metrics.json` | Random Forest + XGBoost (`BODMAS + EMBER`) |
| **Malware API Sequence** | `malware_api_sequence_rf.joblib` (`110.9 MB`), `malware_api_sequence_xgb.joblib` (`6.80 MB`), `malware_api_sequence_vectorizer.joblib`, `malware_api_sequence_label_encoder.joblib`, `malware_module_a_api_sequence_metrics.json` | Random Forest + XGBoost + TF-IDF (`MalAPI2019`) |

### Project Repositories & Kaggle Compute Links

| Component / Account | Direct URL | Role / Compute Scope |
| :--- | :--- | :--- |
| **GitHub Repository (`origin/master`)** | [`Robotking007/Explainable-Multi-Class-Malicious-URL-Detection-Using-Hybrid-Features-and-Ensemble-Machine-Learning`](https://github.com/Robotking007/Explainable-Multi-Class-Malicious-URL-Detection-Using-Hybrid-Features-and-Ensemble-Machine-Learning) | Source code, FastAPI API, React 19 UI, Airflow DAGs & CI workflow |
| **Private Hugging Face Model Hub** | [`siddudavant/cyberxai-models`](https://huggingface.co/siddudavant/cyberxai-models) | Private artifact store syncing all 31 serialized models & metric JSONs |
| **Kaggle Combined URL Datasets** | [`robotking007/cyberxai-combined-urls`](https://www.kaggle.com/datasets/robotking007/cyberxai-combined-urls) · [`siddudavant/cyberxai-combined-urls`](https://www.kaggle.com/datasets/siddudavant/cyberxai-combined-urls) | Staged consolidated multi-million URL training datasets |
| **Kaggle MalAPI2019 Dataset** | [`siddudavant/cyberxai-malapi2019`](https://www.kaggle.com/datasets/siddudavant/cyberxai-malapi2019) | Staged Windows API trace sequence dataset (`7,107` samples) |
| **Kaggle Kernel — `HybridURLNet` (GPU)** | [`robotking007/cyberxai-url-deep-learning-training`](https://www.kaggle.com/code/robotking007/cyberxai-url-deep-learning-training) | PyTorch residual URL classifier ([`src/kaggle_kernel_train_url_dl.py`](src/kaggle_kernel_train_url_dl.py)) |
| **Kaggle Kernel — `URLInfraGNN` (CPU)** | [`robotking007/cyberxai-url-infrastructure-gnn-training`](https://www.kaggle.com/code/robotking007/cyberxai-url-infrastructure-gnn-training) | Heterogeneous GAT URL graph trainer ([`src/kaggle_kernel_train_url_gnn.py`](src/kaggle_kernel_train_url_gnn.py)) |
| **Kaggle Kernel — Module B URL Ensemble** | [`siddhantudavant/cyberxai-url-module-b-deep-learning-training`](https://www.kaggle.com/code/siddhantudavant/cyberxai-url-module-b-deep-learning-training) | Cloud URL soft-voting & deep learning training run |
| **Kaggle Kernel — Dynamic Malware (Mod A)** | [`siddudavant/cyberxai-dynamic-malware-training`](https://www.kaggle.com/code/siddudavant/cyberxai-dynamic-malware-training) | CIC-MalMem-2022 RF/XGBoost trainer ([`src/kaggle_kernel_train_dynamic_malware.py`](src/kaggle_kernel_train_dynamic_malware.py)) |
| **Kaggle Kernel — Static Malware (Mod A')** | [`siddudavant/cyberxai-static-malware-training`](https://www.kaggle.com/code/siddudavant/cyberxai-static-malware-training) | BODMAS + EMBER-2018 RF/XGBoost trainer ([`src/kaggle_kernel_train_static_malware.py`](src/kaggle_kernel_train_static_malware.py)) |
| **Kaggle Kernel — API Sequence (Mod A'')** | [`siddudavant/cyberxai-api-sequence-training`](https://www.kaggle.com/code/siddudavant/cyberxai-api-sequence-training) | MalAPI2019 n-gram classifier ([`src/kaggle_kernel_train_api_sequence.py`](src/kaggle_kernel_train_api_sequence.py)) |

---

## MLOps, CI/CD, Kaggle Cloud Compute & Green Computing

- **Apache Airflow MLOps DAG.** The on-demand workflow validates inputs, extracts features, trains HybridURLNet, checks accuracy and macro F1, and synchronizes approved artifacts to Hugging Face. The configured DAG gate requires at least 82% accuracy and 0.78 macro F1. The standalone runner has its own settings. [DAG configuration](dags/cyberxai_ml_training_dag.py) · [Reproduction guide](model.md#reproducing-a-training-run)
- **GitHub Actions CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):** Byte-compiles every file in `src/` and verifies `importlib.import_module()` succeeds across every module on Python 3.10.
- **Kaggle Cloud Training & Multi-Account Rotation (`src/kaggle_*.py`):** Supports rotating tokens (`access_token`, `access_token_2`, `access_token_3`) for GPU training of `HybridURLNet`, `URLInfraGNN`, URL+WHOIS Ensemble, static/dynamic/API-sequence malware models, and bulk WHOIS/ASN enrichment (`11.7M` unique domains covered for ASN, `~998k` domains cached for WHOIS).
- **Green Computing & OOM Elimination:**
  - Replaced 40M-row synthetic SMOTE + float64 TF-IDF densification (which previously exceeded 30 GB RAM and triggered SIGKILL) with streaming PyTorch `DataLoader`s and class-weighted Cross-Entropy (`< 3 GB` RAM / `< 1 GB` VRAM).
  - Compact neural models (`< 50K` params for `HybridURLNet`, `hidden_dim=64` for `URLInfraGNN`) with built-in PyTorch dynamic `INT8` quantization (`model.quantize()`).
  - Optional confidence thresholds in the research helper (`should_escalate()`) let callers decide when to run browser inspection. The application exposes inspection as a separate, on-demand action.

---

## Quick Start & Usage

### 1. Environment Configuration

Use Python 3.10 to match CI. The installed Vite version requires Node.js 20.19+ on the 20.x line or Node.js 22.12+. Start from the repository root. Create `.env` from the template if it is missing. For an existing `.env`, add the workspace variables from the template and keep the current service credentials.

```bash
test -f .env || cp .env.example .env
python -m pip install -r requirements.txt
# Install Chromium for browser-based dynamic inspection
python -m playwright install chromium
```

Set `HF_TOKEN` for private model downloads, `GEMINI_API_KEY` for the assistant, and `HYBRID_ANALYSIS_API_KEY` for Falcon Sandbox lookups. Configure `ABUSE_CH_AUTH_KEY` for authenticated feed downloads and Kaggle tokens for cloud training. [Configuration template](.env.example)

Set `WHOISXML_API_KEY` for interactive domain registration lookups. Host Intelligence displays the provider, registrar, and registration dates when available. The API sends the registered domain and uses direct WHOIS as a fallback.

### 2. Launch FastAPI & Check Model Availability

```bash
python -m alembic upgrade head
# Start FastAPI from the repository root
python -m uvicorn src.api.main:app --host 127.0.0.1 --port 8000
```

Use `http://127.0.0.1:8000/docs` to inspect the API and `/api/health` to check local checkpoint files. In the React Settings page, use the model download controls to populate `models/` from Hugging Face. The training and sample workflows also need their input data under `Dataset/`. Model maintainers can publish local artifacts with `python scripts/sync_all_models_to_hf.py` using a token with write access.

### 3. Launch React 19 SOC Dashboard

```bash
cd frontend
npm ci
npm run dev
# Open http://127.0.0.1:5173
```

Vite proxies `/api` to `http://127.0.0.1:8000` by default. Set `CYBERXAI_DEV_API` before starting Vite to select another local backend. In production, serve `frontend/dist` with a single-page-app fallback and proxy `/api` to FastAPI on the same HTTPS origin. [Frontend proxy configuration](frontend/vite.config.js)

Set `CYBERXAI_LOCAL_WORKSPACE=true` in `.env` to open the Command Center without signing in. Use loopback addresses for the frontend and API. Local investigations and preferences use a dedicated workspace record in the database.

For team testing through VS Code Ports, forward the frontend port (usually `5173`). Keep FastAPI on `127.0.0.1:8000` and use the frontend's same-origin API proxy. Set `CYBERXAI_DEMO_ORIGIN` to the exact HTTPS tunnel origin, include that origin in `CYBERXAI_ALLOWED_ORIGINS` alongside the local origins, and restart FastAPI.

The configured tunnel opens a shared demo workspace without signing in. Demo visitors share their investigation history and can look up existing sandbox reports. Live browser inspection and admin actions require the local workspace or an authorized account. Clear `CYBERXAI_DEMO_ORIGIN` and restart FastAPI to disable anonymous demo access.

### 4. Deployment, database migration, and retention

- **Production database.** Set `CYBERXAI_DATABASE_URL` to a PostgreSQL URL using the `postgresql+psycopg` driver. Provision and back up that database, then run `python -m alembic upgrade head` with the same environment as the API.
- **Session and email configuration.** Set `CYBERXAI_LOCAL_WORKSPACE=false` for hosted deployments. Set `CYBERXAI_FRONTEND_ORIGIN` to the HTTPS frontend origin and restrict `CYBERXAI_ALLOWED_ORIGINS` to deployment origins. Enable `CYBERXAI_SECURE_COOKIES` and `CYBERXAI_REQUIRE_VERIFIED`. The account API supports session authentication. Configure SMTP with STARTTLS or implicit TLS if using its registration or password recovery endpoints. [Environment template](.env.example)
- **Legacy history.** Keep `reports/scan_history.json` as an offline archive. It has no trustworthy account identifiers, so the database migration leaves it untouched. Resolve ownership from verified records before any operator-managed import. Browser-only history is excluded from the new workspace.
- **Retention.** Schedule `python -m src.api.maintenance` with the deployment environment to apply per-account retention and remove expired credentials. Account and investigation deletion cascade to related stored records.
- **Dynamic analysis.** With `HYBRID_ANALYSIS_API_KEY` configured, **Find Falcon reports** retrieves existing provider results using the URL without query parameters or fragments. Successful matches are saved to Scan History as provider evidence. Fresh browser inspection requires `CYBERXAI_ENABLE_DYNAMIC_ANALYSIS=true` and `CYBERXAI_DYNAMIC_EGRESS_ISOLATED=true`. Set the isolation flag after the deployment enforces outbound restrictions for the browser, its subresources, redirects, and the HTTP fallback. The API checks that the initial target resolves to publicly routable addresses. The authenticated UI uses structured evidence and never embeds the remote page.

### Isolated Chromium check on WSL

The [fixture launcher](scripts/verify_isolated_chromium.py) creates a temporary Linux container with a private filesystem, PID namespace, and loopback-only network. It runs Chromium as an unprivileged user and checks that the inspection engine follows a local redirect and executes JavaScript with Chromium's sandbox enabled. The container exits after the check and exposes no ports.

Run this from the repository in PowerShell to reuse the verification dependencies installed in the local Ubuntu WSL instance:

```powershell
$launcher = (Resolve-Path 'scripts/verify_isolated_chromium.py').Path
$linuxPath = (wsl.exe -d Ubuntu-24.04 --exec wslpath -a $launcher).Trim()
wsl.exe -d Ubuntu-24.04 --user root --exec python3 $linuxPath /tmp/cyberxai-egress-verify/lib/python3.12/site-packages /tmp/cyberxai-egress-browsers --extra-libs /tmp/cyberxai-egress-libs/usr/lib/x86_64-linux-gnu
```

For another Linux environment, pass the site-packages directory containing Python 3.12 Playwright, requests, and Beautiful Soup, plus the matching Playwright browser directory. Supply `--extra-libs` if Chromium needs shared libraries outside the system library path. This fixture check leaves the main API configuration unchanged.

### Live Windows inspection with a WSL worker

The Windows API can run inspections in a disposable Ubuntu WSL namespace. Install `nftables` and `slirp4netns` in WSL and use the same `/tmp` dependency directories as the fixture above. The worker loads its firewall before bringing up networking. It permits public IPv4 HTTP/HTTPS and DNS via the namespace's virtual resolver. It blocks IPv6 and private IPv4 traffic and inherits no application credentials. Networks that route internal services over public address ranges need additional egress restrictions for those ranges.

From the repository root in PowerShell, verify the worker before enabling it:

```powershell
$repo = (Get-Location).Path
$linuxRepo = '/mnt/' + $repo.Substring(0,1).ToLowerInvariant() + $repo.Substring(2).Replace('\','/')
wsl.exe -d Ubuntu-24.04 --user root --exec python3 "$linuxRepo/scripts/wsl_dynamic_worker.py" --verify
```

After verification passes, set `CYBERXAI_DYNAMIC_WSL_DISTRO=Ubuntu-24.04`, `CYBERXAI_ENABLE_DYNAMIC_ANALYSIS=true`, and `CYBERXAI_DYNAMIC_EGRESS_ISOLATED=true` in `.env`. Restart the Windows API. The API starts a fresh filtered worker for each inspection. Reinstall the WSL dependencies if the `/tmp` directories are cleared.
- **Verification.** Install pytest and httpx, then run `python -m pytest tests/test_workspace.py`. Use `python -m alembic check` to validate the current database schema against the ORM.

### 5. CLI Inference, Training & MLOps Commands

For the complete set of trainers, expected inputs, split settings, and artifacts, see [Reproducing a training run](model.md#reproducing-a-training-run). The local trainers can write to the model and report paths the workbench uses. Run experiments from a separate checkout if the running app should keep its current checkpoints.

```bash
# URL inference + GradientSHAP explanation
python src/url_pipeline/explain_dl.py "https://example.com"

# URLInfraGNN graph inference + Layer-2 GAT attention weights
python src/url_pipeline/explain_gnn.py "https://example.com"

# Dynamic headless browser escalation (Playwright)
python src/url_pipeline/dynamic_escalation.py "https://example.com"

# Train HybridURLNet or URLInfraGNN locally
python src/url_pipeline/train_dl.py --data "Dataset/merged_clean_urls.csv" --sample-size 100000 --epochs 10
python src/url_pipeline/train_gnn.py --data "Dataset/merged_clean_urls.csv" --sample-size 15000 --epochs 8

# Run standalone Airflow training DAG or spin up Docker Compose stack
python dags/cyberxai_ml_training_dag.py
docker compose -f docker-compose.airflow.yml up -d
```

---

## Conclusion & Future Work

### Key Conclusions

The saved URL experiments record **89.77%** accuracy for URLInfraGNN and **91.955%** for HybridURLNet on their respective holdouts. The HybridURLNet score comes from a 100,000-row sample with curated benign-domain examples. A shared domain-grouped test would support a stronger comparison. The controlled WHOIS ablation raised accuracy by **2.40 percentage points**. For malware, BODMAS/EMBER recorded **96.64%** accuracy on the external EMBER test set, and CIC-MalMem-2022 recorded **99.97% binary accuracy** on its sample-grouped holdout, with three benign rows flagged as malware. [Evaluation limitations](model.md#limitations-and-stronger-evaluations)

### Limitations & Future Research Directions

1. **Full Integration of Cached ASN/WHOIS Infrastructure Features into Bulk Neural Training:** The historical ASN job attempted `11.74M` domains and resolved `48.8%`. WHOIS chaining reported `997,994` records, with `593,006` rows in the current local cache. Joining these caches into the training matrix would let `HybridURLNet` and `URLInfraGNN` learn from infrastructure features during batch training.
2. **Upgrading Modules A & A'' with Richer Behavioral Telemetry (`Avast-CTU CAPE`):** Incorporating `48,976` CAPEv2 JSON behavioral execution logs [[R22]](#research-paper--benchmark-dataset-references) alongside benign Windows API sequences would eliminate `MalAPI2019`'s lack of a benign class and resolve behavioral aliasing between `Trojan`, `Backdoor`, and `Spyware` sub-families.
3. **Semi-Supervised Pre-Training on Unlabeled PE Corpora:** Leveraging the `199,992` filtered unlabeled (`Label=-1`) rows inside `train_ember_2018_v2_features.parquet` via contrastive or pseudo-labeling objectives offers an immediate path to reduce static PE temporal drift even further without incurring `SOREL-20M`'s `515 GB+` metadata footprint [[R23]](#research-paper--benchmark-dataset-references).

---

## Research Paper & Benchmark Dataset References

All academic methods, benchmark datasets, and threat-intelligence protocols implemented or evaluated in CyberXAI are documented below alongside direct paper DOIs, upstream repository URLs, and architectural alignment notes.

### 1. Literature-to-CyberXAI Module Mapping

| Ref | Paper / Standard | Authors & Year | Venue / Identifier | Direct Mapping in CyberXAI |
| :---: | :--- | :--- | :--- | :--- |
| **[R1]** | *Machine learning-based malicious URL detection using feature selection techniques and WHOIS features* | Khedekar & Pawar (2026) | [*Frontiers in Computer Science*](https://doi.org/10.3389/fcomp.2026.1821417) | [`whois_features.py`](src/url_pipeline/whois_features.py) 5-feature WHOIS block & [`run_whois_ablation.py`](src/url_pipeline/run_whois_ablation.py) 5,000-URL ablation study |
| **[R2]** | *Beyond Blacklists: Learning to Detect Malicious Web Sites from Suspicious URLs* | Ma, Saul, Savage & Voelker (2009) | [*ACM SIGKDD 2009*](https://doi.org/10.1145/1557019.1557153) | [`features.py`](src/url_pipeline/features.py) non-fetching lexical design & [`asn_features.py`](src/url_pipeline/asn_features.py) BGP/ASN infrastructure block |
| **[R3]** | *Detecting Malicious URLs Using Lexical Analysis* (`ISCX-URL-2016`) | Mamun et al. (2016) | *NSS 2016* (Springer, pp. 467–482) | Canonical 4-class URL formulation & lexical entropy/obfuscation indicators underlying [`malicious_phish.csv`](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) |
| **[R4]** | *PhiUSIIL: A diverse security profile empowered phishing URL detection framework* | Prasad & Chandra (2024) | [*Computers & Security*](https://doi.org/10.1016/j.cose.2023.103545) | [`PhiUSIIL_Phishing_URL_Dataset.csv`](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) ingested with verified inverted label correction |
| **[R5]** | *PhreshPhish: A Real-World, High-Quality, Large-Scale Phishing Website Dataset and Benchmark* | Dalton et al. (2025) | [`arXiv:2507.10854`](https://arxiv.org/abs/2507.10854) | [`phreshphish/phreshphish`](https://huggingface.co/datasets/phreshphish/phreshphish) 2025–2026 temporal URL corpus in [`build_combined_dataset.py`](src/url_pipeline/build_combined_dataset.py) |
| **[R6]** | *PhishVN: A Time-Stamped Vietnamese URL Phishing Dataset with Impersonation-Scenario Labels* | Vu (2026) | [*Data in Brief*](https://doi.org/10.1016/j.dib.2026.113195) | [`PhishVN`](https://doi.org/10.17632/b97hxbxtpd) multi-regional URL coverage preventing non-`.com` geographic bias |
| **[R7]** | *StealthPhisher: A Defensive Framework against Phishing Attack using Hybrid DL & GenAI* | Jha et al. (2025) | [*Expert Systems with Applications*](https://doi.org/10.1016/j.eswa.2025.130205) | [`StealthPhisher2025`](https://doi.org/10.17632/m2479kmybx) statistical/stealth phishing dataset ingestion |
| **[R8]** | *Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation* | Le Pochat et al. (2019) | [*NDSS 2019*](https://doi.org/10.14722/ndss.2019.23386) | [`tranco-list.eu`](https://tranco-list.eu/) manipulation-resistant benign domain allowlist & corpus anchor |
| **[R9]** | *Graph Attention Networks* | Veličković et al. (2018) | [`ICLR 2018` / `arXiv:1710.10903`](https://arxiv.org/abs/1710.10903) | [`URLInfraGNN`](src/url_pipeline/gnn_model.py) masked self-attention message passing & Layer-2 $\alpha_{ij}$ explainability |
| **[R10]** | *Deep Residual Learning for Image Recognition* | He et al. (2016) | [`CVPR 2016` / `arXiv:1512.03385`](https://arxiv.org/abs/1512.03385) | Skip-connection residual block design in [`HybridURLNet`](src/url_pipeline/dl_model.py) |
| **[R11]** | *Revisiting Deep Learning Models for Tabular Data* | Gorishniy et al. (2021) | [`NeurIPS 2021` / `arXiv:2106.11959`](https://arxiv.org/abs/2106.11959) | Normalized residual tabular MLP block (`BatchNorm1d -> SiLU -> Dropout -> Skip`) in [`HybridURLNet`](src/url_pipeline/dl_model.py) |
| **[R12]** | *Random Forests* | Breiman (2001) | [*Machine Learning*, 45(1)](https://doi.org/10.1023/A:1010933404324) | Core bagging tree classifier across Module B, surrogate XAI, Module A, A', and A'' |
| **[R13]** | *XGBoost: A Scalable Tree Boosting System* | Chen & Guestrin (2016) | [*ACM SIGKDD 2016*](https://doi.org/10.1145/2939672.2939785) | Histogram-accelerated gradient boosting member in Module B & all malware modules |
| **[R14]** | *SMOTE: Synthetic Minority Over-sampling Technique* | Chawla et al. (2002) | [*JAIR*, 16](https://doi.org/10.1613/jair.953) | Minority-class balancing in [`train.py`](src/url_pipeline/train.py) & [`run_whois_ablation.py`](src/url_pipeline/run_whois_ablation.py) |
| **[R15]** | *A Unified Approach to Interpreting Model Predictions* (`SHAP`) | Lundberg & Lee (2017) | [`NeurIPS 2017` / `arXiv:1705.07874`](https://arxiv.org/abs/1705.07874) | Cooperative game-theoretic attribution & `GradientExplainer` in [`explain_dl.py`](src/url_pipeline/explain_dl.py) |
| **[R16]** | *From local explanations to global understanding with explainable AI for trees* (`TreeSHAP`) | Lundberg et al. (2020) | [*Nature Machine Intelligence*, 2](https://doi.org/10.1038/s42256-019-0138-9) | Exact polynomial-time `TreeExplainer` for Module B surrogate, Module A & Module A' |
| **[R17]** | *Axiomatic Attribution for Deep Networks* (`Integrated Gradients`) | Sundararajan et al. (2017) | [`ICML 2017` / `arXiv:1703.01365`](https://arxiv.org/abs/1703.01365) | Sensitivity & implementation-invariance foundation complementing deep gradient attributions |
| **[R18]** | *Detecting Obfuscated Malware using Memory Feature Engineering* (`CIC-MalMem-2022`) | Carrier et al. (2022) | [*ICISSP 2022*](https://doi.org/10.5220/0010908200003120) | [`Obfuscated-MalMem2022.parquet`](https://www.unb.ca/cic/datasets/malmem-2022.html) 55 Volatility memory features in Module A |
| **[R19]** | *BODMAS: An Open Dataset for Learning based Temporal Analysis of PE Malware* | Yang et al. (2021) | [*IEEE S&P Workshops (DLS) 2021*](https://doi.org/10.1109/SPW53761.2021.00020) | [`bodmas.parquet`](https://github.com/whyisyoung/BODMAS) temporal PE static feature pool in Module A' |
| **[R20]** | *EMBER: An Open Dataset for Training Static PE Malware Machine Learning Models* | Anderson & Roth (2018) | [`arXiv:1804.04637`](https://arxiv.org/abs/1804.04637) | [`elastic/ember`](https://github.com/elastic/ember) 2,381-dim LIEF schema & external holdout split in Module A' |
| **[R21]** | *Deep learning based Sequential model for malware analysis using Windows exe API Calls* (`MalAPI2019`) | Çatak et al. (2020) | [*PeerJ Computer Science*, 6, e285](https://doi.org/10.7717/peerj-cs.285) | [`MalAPI2019`](https://www.kaggle.com/datasets/focatak/malapi2019) 8-family API call sequence classifier in Module A'' |
| **[R22]** | *Avast-CTU Public CAPE Dataset* | Bošanský et al. (2022) | [`arXiv:2209.03188`](https://arxiv.org/abs/2209.03188) | Evaluated 48,976-report sandbox behavioral upgrade path for Module A & Module A'' |
| **[R23]** | *SOREL-20M: A Large Scale Benchmark Dataset for Malicious PE Detection* | Harang & Rudd (2020) | [`arXiv:2012.07634`](https://arxiv.org/abs/2012.07634) | Evaluated 20M-PE static benchmark (deferred due to `515 GB+` `pe_metadata` footprint) |

### 2. Detailed Research Paper References

#### A. Malicious URL Detection, Host Intelligence & Phishing Benchmarks

- **[R1]** Khedekar, L., & Pawar, S. (2026). *Machine learning-based malicious URL detection using feature selection techniques and WHOIS features*. **Frontiers in Computer Science**, 28 May 2026. DOI: [`10.3389/fcomp.2026.1821417`](https://doi.org/10.3389/fcomp.2026.1821417).
  - **Relevance to CyberXAI:** Directly motivates our 5-feature WHOIS enrichment block (`whois_available`, `domain_age_days`, `registration_length_days`, `recent_domain_flag`, `whois_private_flag`) in [`src/url_pipeline/whois_features.py`](src/url_pipeline/whois_features.py) and our bounded 5,000-URL controlled ablation study in [`src/url_pipeline/run_whois_ablation.py`](src/url_pipeline/run_whois_ablation.py). Crucially, missing WHOIS records (`whois_available = 0`) act as a defensive signal rather than noise, raising CyberXAI's voting ensemble on `n=4,999` URLs (`73.24%` availability) from `79.20%` to `81.60%` (`+2.40%` accuracy / `+0.0269` macro F1 vs. `+0.20%` F1 reported in the original paper).
- **[R2]** Ma, J., Saul, L. K., Savage, S., & Voelker, G. M. (2009). *Beyond Blacklists: Learning to Detect Malicious Web Sites from Suspicious URLs*. **Proceedings of the 15th ACM SIGKDD International Conference on Knowledge Discovery and Data Mining (KDD '09)**, Paris, France. DOI: [`10.1145/1557019.1557153`](https://doi.org/10.1145/1557019.1557153). *(Companion online-learning work: "Identifying Suspicious URLs: An Application of Large-Scale Online Learning", ICML 2009).*
  - **Relevance to CyberXAI:** Establishes the zero-fetch paradigm of separating static URL lexical features (zero drive-by risk, millisecond latency) from asynchronous host infrastructure telemetry (Autonomous System Numbers, BGP prefixes, DNS resolution, and RIR allocations), directly implemented across [`src/url_pipeline/features.py`](src/url_pipeline/features.py) and [`src/url_pipeline/asn_features.py`](src/url_pipeline/asn_features.py).
- **[R3]** Mamun, M. S. I., Rathore, M. A., Lashkari, A. H., Stakhanova, N., & Ghorbani, A. A. (2016). *Detecting Malicious URLs Using Lexical Analysis* (`ISCX-URL-2016`). **International Conference on Network and System Security (NSS 2016)**, Springer, pp. 467–482.
  - **Relevance to CyberXAI:** Defines the canonical multi-class lexical decomposition (length ratios, delimiter counts, obfuscation tokens, entropy) and forms the foundation of Kaggle's 4-class `malicious_phish.csv` benchmark (`benign`, `defacement`, `phishing`, `malware`).
- **[R4]** Prasad, A., & Chandra, S. (2024). *PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning*. **Computers & Security**, Elsevier, 136, 103545. DOI: [`10.1016/j.cose.2023.103545`](https://doi.org/10.1016/j.cose.2023.103545) · Dataset: [UCI #967](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset).
  - **Relevance to CyberXAI:** Supplies `235,795` modern legitimate (`134,850`) and phishing (`100,945`) URLs (`121,776` deduplicated into `merged_clean_urls.csv`), requiring explicit handling of its inverted numeric convention (`1=benign`, `0=phishing`) documented in Section 5.3.
- **[R5]** Dalton, T., Gowda, H., Rao, G., Pargi, S., Hadj Khodabakhshi, A., Rombs, J., Jou, S., & Marwah, M. (2025). *PhreshPhish: A Real-World, High-Quality, Large-Scale Phishing Website Dataset and Benchmark*. [`arXiv:2507.10854`](https://arxiv.org/abs/2507.10854) · Dataset: [`phreshphish/phreshphish`](https://huggingface.co/datasets/phreshphish/phreshphish).
  - **Relevance to CyberXAI:** Addresses temporal staleness and label noise in legacy URL datasets by contributing `666,315` verified 2025–2026 HTML-URL samples into CyberXAI's combined training pipeline.
- **[R6]** Vu, T. N. (2026). *PhishVN: A Time-Stamped Vietnamese URL Phishing Dataset with Impersonation-Scenario Labels and Confidence Tiers*. **Data in Brief**, Elsevier. Paper DOI: [`10.1016/j.dib.2026.113195`](https://doi.org/10.1016/j.dib.2026.113195) · Dataset DOI: [`10.17632/b97hxbxtpd`](https://doi.org/10.17632/b97hxbxtpd).
  - **Relevance to CyberXAI:** Supplies `53,000+` time-stamped phishing/benign URLs across regional `.vn` infrastructure so classifiers do not memorize naive TLD geographic shortcuts.
- **[R7]** Jha, T., Goswami, H., Solanki, C., Nagal, D., Yadav, V., & Prasad, A. (2025). *StealthPhisher: A Defensive Framework against Phishing Attack using Hybrid Deep Learning and GenAI*. **Expert Systems with Applications**, Elsevier. Paper DOI: [`10.1016/j.eswa.2025.130205`](https://doi.org/10.1016/j.eswa.2025.130205) · Dataset DOI: [`10.17632/m2479kmybx`](https://doi.org/10.17632/m2479kmybx).
  - **Relevance to CyberXAI:** Contributes `336,749` URLs (`160,943` benign / `175,806` phishing) engineered around evasion-resistant entropy and lexical-statistical distributions.
- **[R8]** Le Pochat, V., Van Goethem, T., Tajalizadehkhoob, S., Korczyński, M., & Joosen, W. (2019). *Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation*. **Network and Distributed System Security (NDSS) Symposium 2019**. DOI: [`10.14722/ndss.2019.23386`](https://doi.org/10.14722/ndss.2019.23386) · Service: [`tranco-list.eu`](https://tranco-list.eu/).
  - **Relevance to CyberXAI:** Prevents adversarial ranking poisoning present in deprecated single-vendor lists (Alexa Top 1M) and supplies our primary benign domain allowlist and corpus anchor.

#### B. Graph Neural Networks, Tabular Deep Learning & Classical Ensembles

- **[R9]** Veličković, P., Cucurull, G., Casanova, A., Romero, A., Liò, P., & Bengio, Y. (2018). *Graph Attention Networks*. **International Conference on Learning Representations (ICLR 2018)**. [`arXiv:1710.10903`](https://arxiv.org/abs/1710.10903).
  - **Relevance to CyberXAI:** Directly inspires the masked self-attention graph layer (`GraphAttentionLayer`) inside [`URLInfraGNN`](src/url_pipeline/gnn_model.py), enabling inductive classification across unseen `(URL <-> Domain <-> IP <-> ASN)` topologies in pure PyTorch and surfacing Layer-2 edge attention weights $\alpha_{ij}$ for infrastructure explainability.
- **[R10]** He, K., Zhang, X., Ren, S., & Sun, J. (2016). *Deep Residual Learning for Image Recognition*. **IEEE Conference on Computer Vision and Pattern Recognition (CVPR 2016)**. [`arXiv:1512.03385`](https://arxiv.org/abs/1512.03385).
- **[R11]** Gorishniy, Y., Rubachev, I., Khrulkov, V., & Babenko, A. (2021). *Revisiting Deep Learning Models for Tabular Data*. **Advances in Neural Information Processing Systems (NeurIPS 2021)**. [`arXiv:2106.11959`](https://arxiv.org/abs/2106.11959).
  - **Relevance to CyberXAI ([R10] + [R11]):** Demonstrates that residual tabular MLP blocks (`BatchNorm1d -> SiLU -> Dropout -> Residual Skip`) match or surpass specialized tabular architectures while competing cleanly with GBDTs — realized in CyberXAI's `49,348`-parameter [`HybridURLNet`](src/url_pipeline/dl_model.py) checkpoint (`url_dl_model.pt`).
- **[R12]** Breiman, L. (2001). *Random Forests*. **Machine Learning**, 45(1), 5–32. DOI: [`10.1023/A:1010933404324`](https://doi.org/10.1023/A:1010933404324).
- **[R13]** Chen, T., & Guestrin, C. (2016). *XGBoost: A Scalable Tree Boosting System*. **Proceedings of the 22nd ACM SIGKDD International Conference on Knowledge Discovery and Data Mining (KDD '16)**, pp. 785–794. DOI: [`10.1145/2939672.2939785`](https://doi.org/10.1145/2939672.2939785).
- **[R14]** Chawla, N. V., Bowyer, K. W., Hall, L. O., & Kegelmeyer, W. P. (2002). *SMOTE: Synthetic Minority Over-sampling Technique*. **Journal of Artificial Intelligence Research (JAIR)**, 16, 321–357. DOI: [`10.1613/jair.953`](https://doi.org/10.1613/jair.953).
  - **Relevance to CyberXAI ([R12]–[R14]):** Underpins Module B's calibrated Soft-Voting Ensemble (`RF + XGBoost + LR + GaussianNB`) and Modules A / A' / A'' dual-model malware baselines (`99.78%` ROC-AUC on BODMAS+EMBER), while [R14] explains minority oversampling on bounded splits ([`train.py`](src/url_pipeline/train.py)) and why PyTorch streaming instead uses inverse-frequency class weighting to avoid generating ~40M synthetic vectors.

#### C. Explainable AI (XAI) Foundations

- **[R15]** Lundberg, S. M., & Lee, S.-I. (2017). *A Unified Approach to Interpreting Model Predictions*. **Advances in Neural Information Processing Systems (NeurIPS 2017)**. [`arXiv:1705.07874`](https://arxiv.org/abs/1705.07874).
  - **Relevance to CyberXAI:** Establishes Shapley additive attributions satisfying local accuracy, missingness, and consistency, powering `shap.GradientExplainer` inside [`src/url_pipeline/explain_dl.py`](src/url_pipeline/explain_dl.py).
- **[R16]** Lundberg, S. M., Erion, G., Chen, H., DeGrave, A. J., Prutkin, J. M., Nair, B. G., Katz, R., Himmelfarb, J., Bansal, N., & Lee, S.-I. (2020). *From local explanations to global understanding with explainable AI for trees*. **Nature Machine Intelligence**, 2, 56–67. DOI: [`10.1038/s42256-019-0138-9`](https://doi.org/10.1038/s42256-019-0138-9).
  - **Relevance to CyberXAI:** Introduces exact polynomial-time `TreeExplainer`, enabling fast local & global feature attribution across Module B's surrogate Random Forest (`url_shap_surrogate_rf.joblib`), Module A's memory forensics ensemble ([`src/malware_pipeline/explain.py`](src/malware_pipeline/explain.py)), and the Static PE Module A' (`BODMAS + EMBER-2018`) `2,381`-dim XGBoost classifier ([`src/malware_pipeline/explain_static.py`](src/malware_pipeline/explain_static.py)).
- **[R17]** Sundararajan, M., Taly, A., & Yan, Q. (2017). *Axiomatic Attribution for Deep Networks*. **Proceedings of the 34th International Conference on Machine Learning (ICML 2017)**, PMLR 70, 3319–3328. [`arXiv:1703.01365`](https://arxiv.org/abs/1703.01365).
  - **Relevance to CyberXAI:** Provides the gradient-based path-attribution guarantees underlying deep attribution methods used alongside SHAP `GradientExplainer` for tabular deep models.

#### D. Malware Forensics, Static PE Headers & API Call Sequences

- **[R18]** Carrier, T., Victor, P., Tekeoglu, A., & Habibi Lashkari, A. (2022). *Detecting Obfuscated Malware using Memory Feature Engineering*. **Proceedings of the 8th International Conference on Information Systems Security and Privacy (ICISSP 2022)**, pp. 177–188. DOI: [`10.5220/0010908200003120`](https://doi.org/10.5220/0010908200003120) · Dataset: [`CIC-MalMem-2022`](https://www.unb.ca/cic/datasets/malmem-2022.html).
  - **Relevance to CyberXAI:** Defines the `VolMemLyzer` 55-feature memory-forensic representation (`pslist`, `dlllist`, `handles`, `ldrmodules`, `malfind`, `svcscan`, `callbacks`) powering CyberXAI **Module A** (`99.97%` binary accuracy on the sample-grouped holdout and `87.81%` four-class accuracy on the historical row split).
- **[R19]** Yang, L., Ciptadi, A., Laziuk, I., Ahmadzadeh, A., & Wang, G. (2021). *BODMAS: An Open Dataset for Learning based Temporal Analysis of PE Malware*. **2021 IEEE Security and Privacy Workshops (SPW / DLS)**, pp. 78–84. DOI: [`10.1109/SPW53761.2021.00020`](https://doi.org/10.1109/SPW53761.2021.00020) · Repo: [`whyisyoung/BODMAS`](https://github.com/whyisyoung/BODMAS).
- **[R20]** Anderson, H. S., & Roth, P. (2018). *EMBER: An Open Dataset for Training Static PE Malware Machine Learning Models*. [`arXiv:1804.04637`](https://arxiv.org/abs/1804.04637) · Repo: [`elastic/ember`](https://github.com/elastic/ember).
  - **Relevance to CyberXAI ([R19] + [R20]):** Share an identical `2,381`-dimensional LIEF static PE schema (byte histograms, byte entropy, headers, sections, imports/exports, strings), allowing **Module A'** to train seamlessly on `BODMAS + EMBER-2018 Train` (`734,348` labeled samples) while preserving `EMBER-2018 Test` (`199,956` samples) as a strict unseen temporal benchmark (`96.64%` external accuracy, `0.9942` ROC-AUC).
- **[R21]** Çatak, F. Ö., Yazı, A. F., Elezaj, O., & Ahmed, J. (2020). *Deep learning based Sequential model for malware analysis using Windows exe API Calls*. **PeerJ Computer Science**, 6, e285. DOI: [`10.7717/peerj-cs.285`](https://doi.org/10.7717/peerj-cs.285) · Dataset: [`focatak/malapi2019`](https://www.kaggle.com/datasets/focatak/malapi2019).
  - **Relevance to CyberXAI:** Provides Cuckoo Sandbox API trace logs across 8 malware families (`7,107` samples) for **Module A''** (`0.9175` macro ROC-AUC via word-level 1–3 gram TF-IDF + RF/XGBoost), directly validating why single-class-heavy traces (`Trojan` vs `Backdoor`/`Downloader`) benefit from full sandbox context.
- **[R22]** Bošanský, B., Kouba, D., Maňhal, O., Sick, T., Lisý, V., Kroustek, J., & Somol, P. (2022). *Avast-CTU Public CAPE Dataset*. [`arXiv:2209.03188`](https://arxiv.org/abs/2209.03188).
  - **Relevance to CyberXAI:** Documented future upgrade path (`48,976` full CAPEv2 sandbox JSON execution reports across 10 malware families) for extending Module A and Module A'' beyond aggregate memory tables and fixed API strings.
- **[R23]** Harang, R., & Rudd, E. M. (2020). *SOREL-20M: A Large Scale Benchmark Dataset for Malicious PE Detection*. [`arXiv:2012.07634`](https://arxiv.org/abs/2012.07634).
  - **Relevance to CyberXAI:** Evaluated as a large-scale static PE corpus (`20M` PE files); intentionally deferred in favor of `BODMAS + EMBER-2018` because SOREL-20M's `pe_metadata` shard alone exceeds `515 GB+`.

### 3. Threat Intelligence Feeds & Standards Links

| Threat Feed / Protocol / Framework | Official Reference URL | Operational Role in CyberXAI |
| :--- | :--- | :--- |
| **PhishTank (Cisco Talos)** | [`https://phishtank.net/`](https://phishtank.net/) · [Developer API](https://phishtank.net/developer_info.php) | Human-verified phishing feed (`verified_online.csv`) & high-priority label anchor |
| **OpenPhish** | [`https://openphish.com/`](https://openphish.com/) · [`feed.txt`](https://openphish.com/feed.txt) | Automated live zero-day phishing feed (`src/download_more_datasets.py`) |
| **abuse.ch ThreatFox** | [`https://threatfox.abuse.ch/`](https://threatfox.abuse.ch/) · [API Docs](https://threatfox.abuse.ch/api/) | Authenticated C2/IOC database powering bulk ingestion & live `abuse_features.py` lookups |
| **abuse.ch URLhaus** | [`https://urlhaus.abuse.ch/`](https://urlhaus.abuse.ch/) · [API Docs](https://urlhaus.abuse.ch/api/) | Active malware payload distribution feed & online status scoring |
| **Tranco Top 1M** | [`https://tranco-list.eu/`](https://tranco-list.eu/) · [`top-1m.csv.zip`](https://tranco-list.eu/top-1m.csv.zip) | Hardened research-grade domain consensus list (`src/download_more_datasets.py`) |
| **Team Cymru IP-to-ASN Mapping** | [`https://www.team-cymru.com/ip-asn-mapping`](https://www.team-cymru.com/ip-asn-mapping) | Authoritative DNS & port-43 bulk BGP prefix / ASN lookup engine (`src/url_pipeline/asn_features.py`) |
| **CrowdStrike Falcon Sandbox (Hybrid Analysis v2)** | [`https://www.hybrid-analysis.com/`](https://www.hybrid-analysis.com/) | Live URL hash lookup, detonation feed & MITRE ATT&CK behavioral correlation (`hybrid_analysis_client.py`) |
| **MITRE ATT&CK Enterprise Matrix** | [`https://attack.mitre.org/`](https://attack.mitre.org/) | Threat tactic/technique mapping surfaced across Hybrid Analysis & sandbox telemetry |
| **RDAP (`RFC 7480`) / Port-43 WHOIS** | [`IETF RFC 7480`](https://datatracker.ietf.org/doc/html/rfc7480) · [`RFC Editor`](https://www.rfc-editor.org/info/rfc7480) | HTTP Registration Data Access Protocol & legacy WHOIS domain registration enrichment (`whois_features.py`) |
