# CyberXAI model training and evaluation

## December 2026 URL checkpoint refresh

The refreshed URL cohort combines recent URLhaus malware URL metadata, OpenPhish community indicators, Tranco homepage candidates, and historical labeled URLs. Defacement examples came from the historical corpus. Tranco rank identifies popular domains and serves as a proxy for the benign label. The URLhaus snapshot spans November 4 through December 4, 2026 UTC. The experiment uses URL strings and metadata for offline training. [URLhaus Community API](https://urlhaus.abuse.ch/api/) · [OpenPhish feeds](https://www.openphish.com/phishing_feeds.html) · [Tranco](https://tranco-list.eu/)

The cohort contains 28,102 URLs from 23,020 domain groups. A stable hash assigns each domain group to one partition. There are 20,990 training, 3,347 validation, and 3,765 test URLs. Scalers and the n-gram vocabulary are fitted on training rows. Validation macro F1 selects the neural checkpoints. The refresh excludes feed membership and other feed-derived features from model inputs to avoid learning the source of the labels. It uses class weighting, with no SMOTE in this run.

| Model | Previous test macro F1 | Refreshed test macro F1 | Refreshed test accuracy |
| --- | ---: | ---: | ---: |
| HybridURLNet | 65.38% | 71.87% | 74.29% |
| URLInfraGNN | 70.98% | 74.45% | 76.65% |
| Soft-voting ensemble | 66.97% | 76.86% | 80.48% |

Both sets of checkpoints were evaluated on the same 3,765 URLs with offline infrastructure features. The domain split applies to the refreshed candidates. The original training domains are unavailable, so the historical portion may overlap with older training data. The fresh-source test subset has 1,624 URLs and no defacement examples. Refreshed accuracy on that subset was 91.69%, 93.84%, and 97.35% respectively. It contains only 38 OpenPhish rows, so it provides limited evidence for newer phishing campaigns.

To reproduce the candidate training, place the three feed snapshots in the same directory and run:

```powershell
python scripts/build_url_refresh.py Dataset/merged_clean_urls.csv Dataset/refresh-2026-12-05
python scripts/train_url_refresh.py Dataset/refresh-2026-12-05/url_cohort.csv Dataset/refresh-2026-12-05/candidates
```

The snapshot filenames are `urlhaus_recent.csv`, `openphish.txt`, and `tranco.zip`. The scripts write separate candidate artifacts. The original URL results below describe earlier experiments on different cohorts.

The malware classifiers still use their earlier checkpoints. CIC-MalMem-2022 is the compatible memory benchmark in this workspace. EMBER2024 adds a version 3 feature schema, while the static model expects EMBER version 2 vectors. The API sequence model expects MalAPI2019 call IDs and its malware family vocabulary. [UNB dataset catalog](https://www.unb.ca/cic/datasets/) · [EMBER2024 feature schema](https://github.com/FutureComputing4AI/EMBER2024#ember-feature-version-3)

### Subsequent abuse.ch feed check

A subsequent local Threat Analyzer refresh activated 187,126 URLhaus records and 94,230 ThreatFox URL, domain, and IP indicators. Counts are feed rows before index deduplication. The update includes 37 indicators from the ThreatFox recent query that were newer than its full export.

A later URLhaus snapshot contained 73 URL records first seen after the training snapshot cutoff. Of those, 69 were on domain groups absent from the entire training cohort. All three existing URL checkpoints classified those 69 records as malware in offline model-only inference. This was a small, malware-only check from one source. It measures performance on those examples and supplies no benign false-positive estimate or eight-family API sequence result. ThreatFox and URLhaus supply indicator metadata. MalAPI2019 training requires numeric API-call traces and family labels. [URLhaus API](https://urlhaus.abuse.ch/api/) · [ThreatFox API](https://threatfox.abuse.ch/api/)

CyberXAI trains supervised models for two related problems. The URL models classify a submitted URL as **benign**, **phishing**, **defacement**, or **malware**. The malware models classify pre-extracted memory, static executable, or Windows API sequence features. This guide describes the data used, how each model learns, how the saved scores were produced, and what those scores measure.

## Reading this guide

- [Data and feature engineering](#data-and-feature-engineering)
- [Splits, validation, and metrics](#splits-validation-and-metrics)
- [URL models](#url-models)
- [Malware models](#malware-models)
- [Explainability and inference](#explainability-and-inference)
- [Reproducing a training run](#reproducing-a-training-run)
- [Limitations and stronger evaluations](#limitations-and-stronger-evaluations)

The results below refer to saved runs. A source script can have newer defaults than the script that produced an artifact. Where they differ, the report describes the recorded result and the code describes what a new run does. Links to JSON reports refer to the local `reports/` directory. A fresh checkout can use the [README's evaluation summary](README.md#saved-evaluation-results) while those artifacts are being restored.

## Data and feature engineering

### URL corpus and labels

The URL corpus combines research benchmarks, explicit benign sources such as Tranco, community phishing feeds such as PhishTank, and malware indicator feeds such as URLhaus and ThreatFox. `benign` denotes a URL labeled legitimate by its source. `phishing` denotes deceptive content intended to obtain information or access. `defacement` denotes unauthorized alteration of a site. `malware` denotes a URL associated with malware content or delivery. These are source labels tied to a collection period. A URL can change behavior after collection, and a domain may have pages from several classes. [Dataset inventory and provenance](README.md#dataset-corpus--threat-feed-consolidation)

The combined builder ingests labeled sources, applies source-specific validation and label mapping, and deduplicates by URL using indexed SQLite storage. The separate metadata merger attaches fields such as collection year and source flags and uses label priorities to resolve conflicts. Research datasets and rolling feeds can overlap. Read each reported corpus count as a separate snapshot or build. [Combined dataset builder](src/url_pipeline/build_combined_dataset.py) · [Metadata merger](src/merge_sort_datasets.py)

| Data artifact | Scale and role |
| --- | --- |
| `merged_clean_urls.csv` | 13,219,906 rows in the documented metadata export. It contains 6,470,775 phishing, 6,174,777 benign, 479,613 malware, and 94,741 defacement URLs. |
| Historical `combined_urls.csv` build | 20,946,068 unique URLs after deduplication from 26,539,937 usable input rows. |
| Large historical training snapshot | 27,059,515 rows in a separate logged build. That build reports a 24,353,563 / 2,705,952 partition. The URL metrics table below identifies the smaller or separately sampled cohorts used for its comparisons. |
| Host intelligence caches | WHOIS and ASN caches attach domain registration or routing information where lookup results are available. Their coverage varies by snapshot and domain. |

The corpus is imbalanced. A large source with many benign or phishing examples can dominate accuracy while rare malware and defacement patterns remain poorly learned. Exact URL deduplication also leaves related URLs from the same domain or campaign in the corpus. The split strategy determines whether such related rows can appear on both sides of an evaluation.

### Representing a URL numerically

| Representation | What it captures | Where it is used |
| --- | --- | --- |
| 45 core engineered features | URL and hostname lengths, delimiter and digit counts, host and subdomain structure, suspicious keywords, path/query characteristics, and distribution statistics such as entropy | Core URL pipeline and URL node in URLInfraGNN |
| 8 additional Abuse.ch features | Indicator matches from the configured threat-intelligence snapshot, including URL or host evidence and related feed attributes | 53-feature HybridURLNet input |
| Character n-gram TF-IDF | Recurring fragments of adjacent characters, including pieces of paths, file names, and obfuscated tokens | 90-feature classical URL ensemble |
| Five WHOIS features | Record availability, domain age, registration duration, recent-domain flag, and privacy/redaction flag | WHOIS ensemble and ablation, plus selected live graph features |
| Host routing and resolution | DNS result, ASN, BGP prefix, registry, and other available network metadata | Host Intelligence and graph node features |

Lexical features measure the URL string directly. Structural features parse the host, path, and query before measuring them. Shannon entropy summarizes how spread out the character distribution is. It may rise on encoded paths or tokens and can also be high on ordinary generated identifiers. A character n-gram is a short sliding window such as `log` in `login`. TF-IDF increases the weight of fragments that recur in a URL but occur in fewer training URLs. The vocabulary is a fitted artifact and must be reused at inference so the same column keeps the same meaning. [Core URL feature extraction](src/url_pipeline/features.py) · [Abuse.ch features](src/url_pipeline/abuse_features.py) · [Feature definitions](README.md#detailed-explanation-of-all-engineered--runtime-features)

An unavailable WHOIS record is represented explicitly through `whois_available`. A zero age paired with a missing record means that age is unknown. For offline experiments, record the enrichment snapshot and its date. Interactive lookups can use WhoisXML API. Existing checkpoints and reports describe the features collected for their original runs. [WHOIS feature code](src/url_pipeline/whois_features.py)

### Malware data and representations

| Module and dataset | Input to the model | Target |
| --- | --- | --- |
| A, CIC-MalMem-2022 | 55 numerical features produced from Volatility memory-forensics artifacts | Binary benign/malware and a separate family task for Benign, Spyware, Trojan, and Ransomware |
| A′, BODMAS and EMBER 2018 v2 | 2,381 standardized static PE features covering headers, sections, imports/exports, strings, byte histograms, and byte-entropy histograms | Binary benign/malware |
| A″, MalAPI2019 | Up to 500 TF-IDF features derived from individual API calls and contiguous sequences of two or three calls | Eight malware families |

Memory statistics summarize properties of a prepared memory sample, while static PE features summarize the executable file structure and contents. API-sequence features represent observed behavior as ordered tokens. These modalities answer different questions about the same security problem, so the samples use different input contracts. [Malware datasets and preparation](README.md#4-malware-forensics-static-pe--api-sequence-datasets)

## Splits, validation, and metrics

```mermaid
flowchart LR
    A[Collect labeled data] --> B[Normalize labels and remove duplicates]
    B --> C[Define train, validation and test partitions]
    C --> D[Fit preprocessing and model on training rows]
    D --> E[Use validation metrics to select the model]
    E --> F[Evaluate the selected model on held-out data]
    E --> G[Save weights, preprocessing and feature order]
```

The diagram shows the evaluation protocol to aim for. A **training set** supplies the examples used to update parameters. A **validation set** supports choices such as the best epoch, hyperparameters, and decision threshold. An untouched **test set** measures the selected model after those choices. Several saved neural runs use a two-way row-level split and select the best epoch using its held-out partition. Their reported scores should be read as model-selection holdout scores, even when the scripts name the partition `test`.

**Stratified splitting** preserves the approximate label proportions in each partition. A seed such as `42` makes that split reproducible for the same input order and software. A row-level split can place related URLs from the same domain in several partitions. A **grouped split** assigns all rows from a domain or campaign to one partition. A **temporal split** reserves later examples to measure how a model handles change over time.

Scalers, vocabularies, feature selectors, and any learned imputations should be fitted on the training partition and applied unchanged to validation and test data. Oversampling belongs on the training partition. The metrics should describe real held-out rows, since metrics computed on synthesized or rebalanced rows would answer a different question. [Classical URL split and preprocessing](src/url_pipeline/train.py) · [HybridURLNet split and preprocessing](src/url_pipeline/train_dl.py)

`StandardScaler` converts a numerical feature to a z-score by subtracting its training mean and dividing by its training standard deviation. This keeps large-scale features from dominating smaller-scale ones in gradient-based models and helps distance-based steps such as SMOTE. `MinMaxScaler`, used in the WHOIS ablation, maps training values into a prescribed range using their training minimum and maximum. Both preserve the same fitted transformation for future rows.

| Metric | Definition and interpretation |
| --- | --- |
| Accuracy | Fraction of rows classified correctly. Useful for the overall error rate on the evaluated class mix. |
| Precision | Among predictions for a class, `TP / (TP + FP)` measures the fraction that were correct. |
| Recall | Among true examples of a class, `TP / (TP + FN)` measures the fraction recovered. Low phishing recall means more missed phishing URLs. |
| F1 | Harmonic mean `2 × precision × recall / (precision + recall)`. It drops when either precision or recall is low. |
| Macro versus weighted F1 | Macro F1 gives each class one equal vote. Weighted F1 gives classes influence proportional to their test support. A difference between them can reveal weaker performance on small classes. |
| ROC-AUC | Measures how well scores rank positive examples above negative examples across thresholds. Multiclass reports can average one-vs-rest curves. Evaluate the deployed threshold separately with its precision, recall, and false-positive rate. |
| Confusion matrix, FNR, and FPR | A confusion matrix records true class versus predicted class. Per-class false negative rate is `FN / (TP + FN)` and false positive rate is `FP / (FP + TN)` with the class treated as positive and the remaining classes as negative. |

**Support** is the number of held-out samples for each class. A strong score with small support provides less evidence than the same score with more examples. Macro F1 is especially useful for comparing minority-class behavior, provided the models share the same evaluation cohort.

## URL models

### Classical soft-voting ensemble

This model combines hand-engineered URL features with character-level text features. It gives the project a classical baseline and lets different types of classifiers contribute to the final prediction. [Local trainer](src/url_pipeline/train.py) · [Kaggle trainer](src/kaggle_kernel_train_url.py)

1. Split the labeled URL rows with class stratification. The current local and Kaggle default holdout fraction is 20%, with seed `42`.
2. Train a small random forest on training rows to rank the engineered features. Keep the top 30 for the saved 90-feature configuration. Fit a character TF-IDF vocabulary on training URLs. That run uses 60 columns, with character n-grams of length 2–3. The local trainer exposes the feature count as an argument.
3. Combine the engineered and TF-IDF columns, then standardize them with training statistics. Use SMOTE on the training set, then use the configured class sample weights for fitting. SMOTE synthesizes a feature vector between minority-class neighbors. It balances evidence in feature space rather than generating plausible new URL strings.
4. Fit Random Forest, XGBoost, multiclass Logistic Regression, and Gaussian Naive Bayes. Random Forest averages trees trained on varying bootstrap samples and feature subsets. XGBoost builds trees sequentially to reduce the loss left by prior trees. Logistic Regression learns weighted feature combinations for each class. Gaussian Naive Bayes uses per-class feature distributions and a conditional-independence assumption.
5. Average the four probability vectors and choose the highest-scoring class. Soft voting uses each model's confidence in every class, whereas hard voting uses only its winning class. Probability calibration matters because an overconfident voter can dominate the average.

The saved 90-feature report records **4,670,696 training examples** after balancing and **509,421 real held-out rows**. Split percentages refer to the input cohort before SMOTE. The run achieved **84.83% accuracy**, **0.8103 macro F1**, **0.8455 weighted F1**, and **0.9641 macro ROC-AUC**. Its phishing recall was **65.45%**, so roughly 35% of the held-out phishing rows were assigned another class. [Saved baseline metrics](reports/url_module_b_metrics.json)

The current scale-oriented classical trainer uses 300 forest trees with depth and bootstrap caps, along with 400 boosted trees at maximum depth 8 and learning rate `0.08`. The caps bound memory per tree. The saved metrics describe performance and feature counts. Use the saved estimator or exact training revision to recover the historical classifier settings. [Kaggle training configuration](src/kaggle_kernel_train_url.py)

A separate historical ensemble used the **45 core features plus five WHOIS features**. It reports an **80% / 20%** split with **306,505 training** and **76,627 held-out** rows. It achieved **81.85% accuracy** and **0.8163 macro F1**. The WHOIS Kaggle trainer joins cached domain records to URL rows, fills unavailable feature values, standardizes with the training partition, and uses class weights for the four soft voters. This historical score has its own feature schema and evaluation cohort. [WHOIS ensemble trainer](src/kaggle_kernel_train_url_whois_ensemble.py) · [Historical comparison](README.md#1-url-classification-models-comparison)

### HybridURLNet tabular residual network

HybridURLNet learns nonlinear interactions between engineered features without converting URL characters into a sequence model. For example, a keyword, a long path, and a particular threat-feed match can contribute differently in combination than they do in isolation. The saved 53-input configuration has **49,348 trainable parameters**. [Architecture](src/url_pipeline/dl_model.py)

- **Network.** The saved configuration projects 53 features into a 128-wide hidden representation, applies batch normalization and SiLU, then passes the representation through a residual block. The block learns a correction `F(x)` and adds it to `x` through a skip connection. Dropout regularizes the hidden activations. A 64-wide classification head produces four logits, and softmax converts the logits to class scores during inference.
- **Optimization.** Multiclass cross-entropy penalizes low scores on the correct class. Inverse-frequency class weights computed from training labels increase the contribution of underrepresented classes when the sample is imbalanced. AdamW updates neural weights and applies decoupled weight decay. Cosine annealing lowers the learning rate smoothly across epochs. The Kaggle path can use GPU mixed precision to reduce memory pressure.
- **Preprocessing and split.** Encode labels and use a stratified **80% / 20%** row split. Fit the `StandardScaler` on training features and apply it to the holdout. The current Kaggle configuration uses eight epochs, 1,024-row training batches, initial learning rate `0.001`, and weight decay `0.0001`. The Airflow and Kaggle trainers drop a final training batch only when it would contain one row, because batch normalization requires multiple values per channel during training.
- **Checkpoint selection.** Retain the weights from the epoch with the strongest held-out macro F1. The current Airflow and Kaggle trainers retain the corresponding predictions for the classification report. Since the holdout guides epoch selection, an independent final test would give a cleaner generalization estimate. [Local trainer](src/url_pipeline/train_dl.py) · [Kaggle trainer](src/kaggle_kernel_train_url_dl.py) · [Airflow trainer](dags/tasks/model_training.py)

The saved evaluation used **100,000 balanced rows**, including curated benign-domain examples, with **80,000 training** and **20,000 held-out** rows. The holdout contains **5,000 rows per class**. It recorded **91.955% accuracy** and **0.9191 macro F1**. The current local sample builder can seed a cohort with Abuse.ch and PhishTank rows and add protocol or host variants of curated benign domains before filling each class from the base dataset. Related benign variants can cross the row-level split. [Saved HybridURLNet metrics](reports/url_dl_metrics.json) · [Local sampling implementation](src/url_pipeline/train_dl.py) · [Evaluation context](README.md#saved-evaluation-results)

### URLInfraGNN graph attention network

URLInfraGNN is designed to combine a URL's textual attributes with the infrastructure context available for the same example. The input is a small per-URL graph with four semantic node types. The URL has 45 features, the registered domain has eight, the IP node has four, and the ASN node has four. The graph builder creates the associated edges and self-loops, and each node type has an input projection into a shared hidden space. [Graph builder](src/url_pipeline/gnn_graph_builder.py) · [GNN architecture](src/url_pipeline/gnn_model.py)

In each graph attention layer, the network computes a score for a pair of connected nodes, masks unavailable edges, and normalizes the scores over neighbors with softmax. The node representation becomes a learned weighted sum of neighbor information. Two layers operate on 64-wide representations and allow information to flow across multiple graph edges. A classification head reads out the URL node to predict one of the same four URL classes. This is supervised node-level prediction on per-URL examples, with a graph giving each example more context.

The **recorded Kaggle configuration** uses an **85% / 15%** stratified row holdout, seed `42`, eight epochs, 1,024-row batches, AdamW with initial learning rate `0.001`, and categorical cross-entropy. The current Kaggle code saves the final epoch. The **local trainer** currently uses an **80% / 20%** row split, a cosine learning-rate schedule, and selects the best held-out macro F1. Both GNN trainers fit their URL feature scaler before splitting, which lets held-out feature statistics influence preprocessing. A clean rerun would fit scaling on training rows alone and reserve an independent domain-grouped test set. [Kaggle GNN trainer](src/kaggle_kernel_train_url_gnn.py) · [Local GNN trainer](src/url_pipeline/train_gnn.py)

The saved GNN report contains **25,145 held-out rows** and records **89.77% accuracy**, **0.8947 macro F1**, and **0.8980 weighted F1**. It records class supports, precision, recall, and F1. The 85% / 15% ratio and the **15,588-parameter** architecture come from the experiment documentation. [Saved URLInfraGNN metrics](reports/url_gnn_metrics.json) · [Experiment comparison](README.md#1-url-classification-models-comparison)

### URL evaluation summary

| Saved run | Features | Held-out rows | Accuracy | Macro F1 |
| --- | --- | ---: | ---: | ---: |
| HybridURLNet | 53 | 20,000 | 91.955% | 0.9191 |
| URLInfraGNN | 45 URL features plus domain, IP, and ASN nodes | 25,145 | 89.77% | 0.8947 |
| Classical ensemble | 30 engineered + 60 character TF-IDF | 509,421 | 84.83% | 0.8103 |
| Historical WHOIS ensemble | 45 engineered + 5 WHOIS | 76,627 | 81.85% | 0.8163 |

| Class | HybridURLNet F1 and support | URLInfraGNN F1 and support | 90-feature ensemble F1 and support |
| --- | ---: | ---: | ---: |
| Benign | 0.8554 (5,000) | 0.8623 (7,500) | 0.9036 (291,919) |
| Phishing | 0.8998 (5,000) | 0.8921 (5,289) | 0.7576 (150,594) |
| Defacement | 0.9272 (5,000) | 0.8692 (4,734) | 0.7914 (40,438) |
| Malware | 0.9941 (5,000) | 0.9550 (7,622) | 0.7884 (26,470) |

These are cohort-specific observations. The balanced HybridURLNet holdout and the much larger, benign-heavy classical holdout have different difficulty and label proportions. For an architecture comparison, score the models on the same frozen rows with aligned label definitions and feature availability.

### Controlled WHOIS ablation

An ablation tests the contribution of a component by changing that component while holding the rest of the experiment fixed. The project sampled **4,999 URLs** and evaluated the same stratified **80% / 20%** split with the core 45 features and again with the five WHOIS features appended. The holdout therefore has **1,000 rows** and the training partition has **3,999 rows** before oversampling. WHOIS was available for **73.24%** of the full sample. Both configurations use the same evaluation rows, fit MinMax scaling and SMOTE on the corresponding training inputs, and train the same four kinds of soft voters. [Ablation script](src/url_pipeline/run_whois_ablation.py) · [Saved metrics](reports/url_whois_ablation_metrics.json)

| Comparison | Accuracy | Macro F1 | Macro ROC-AUC |
| --- | ---: | ---: | ---: |
| Core engineered URL features | 79.20% | 0.7740 | 0.9154 |
| Core features plus WHOIS | 81.60% | 0.8008 | 0.9327 |
| Absolute change | +2.40 percentage points | +0.0269 | +0.0173 |

The improvement is evidence that registration signals helped on this sample and split. The same comparison on newer domains or different registrars can produce different results because WHOIS coverage and missingness patterns vary.

## Malware models

All three malware pipelines fit Random Forest and XGBoost models and average the aligned class probabilities. The label encoder provides a consistent ordering so the class at a given probability index means the same thing for both models. XGBoost uses histogram-based tree construction and can use a compatible GPU. The two trees use different learning strategies, but generalization still depends on the features and data split.

### Module A — memory forensics

CIC-MalMem-2022 provides datasets of prepared memory measurements. The trainer uses 55 numeric memory statistics, including services, handles, processes, and related Volatility features. It builds a binary target from the class column and a four-class target by extracting the top-level family from the category field. Label-bearing columns such as `Category` and `Class` are dropped from the input features. Numeric parsing and zero filling produce consistent input vectors. [Memory trainer](src/malware_pipeline/train_dynamic_baseline.py)

**Primary binary result.** The ensemble reached **99.97% accuracy** on a sample-grouped holdout of **11,584** rows. It flagged **3 of 5,844 benign rows** as malware and correctly identified all **5,740 malware rows** in that holdout. The errors were false alarms on benign samples.

#### Grouped binary evaluation

The rerun used the same model configuration as the saved binary experiment, a 300-tree Random Forest and a 300-tree XGBoost classifier with maximum depth 8 and learning rate `0.1`. One fold from a five-fold stratified grouped partition with seed `42` supplied the test set. The evaluation excluded **430 malware rows** whose sample IDs could not be verified. It kept rows with the same known malware sample ID or identical feature vectors in the same partition, giving **46,044 training rows** and **11,584 held-out rows**. The holdout covered **575 distinct malware sample IDs**. Checks found zero shared malware IDs and zero identical full feature vectors across partitions.

| Binary check | Held-out rows | Accuracy | False positives | False negatives |
| --- | ---: | ---: | ---: | ---: |
| Sample-grouped ensemble, all 55 features | 11,584 | **99.97%** | 3 | 0 |
| Same grouped split, ensemble with `svcscan.nservices` removed | 11,584 | 99.98% | 2 | 0 |
| Same grouped split, decision stump using only `svcscan.nservices` | 11,584 | 99.71% | 24 | 10 |
| Ensemble with Conti, Emotet, and Gator held out within CIC-MalMem-2022 | 12,036 | 99.98% | 2 | 0 |

Service count was highly predictive on its own, and the full ensemble retained near-perfect performance after removing that feature. Other service statistics may carry related information. All checks use the same benchmark and collection conditions, so a test on independently collected memory captures is still needed to assess collection bias. [CIC-MalMem-2022 dataset description](https://www.unb.ca/cic/datasets/malmem-2022.html)

#### Historical row-split results

The saved JSON records the original stratified **80% / 20%** row split with **46,446 training rows** and **11,612 held-out rows** per task. Its **100.00% binary accuracy** is historical. In the reconstructed split, **5,670 of 5,679 held-out malware rows** with an identifiable sample ID had the same ID represented in training. The four-class results below also come from the historical row split. The current local trainer samples each class down to the smallest class before splitting, so its cohort sizes can differ. [Saved memory metrics](reports/malware_module_a_dynamic_baseline_metrics.json)

| Family class | Held-out support | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| Benign | 5,846 | 1.0000 | 1.0000 | 1.0000 |
| Ransomware | 1,906 | 0.7427 | 0.7209 | 0.7316 |
| Spyware | 1,963 | 0.7801 | 0.8044 | 0.7921 |
| Trojan | 1,897 | 0.7384 | 0.7364 | 0.7374 |

### Module A′ — static PE classification

The static trainer reads the **2,381** EMBER-format features from prepared Parquet datasets. Byte histograms describe the frequency of byte values. Byte-entropy histograms capture the combination of diversity and location across executable content. Headers and section features describe file structure, and import/export features describe which APIs or symbols an executable references. These inputs support static classification using numerical records extracted upstream. [Static PE trainer](src/malware_pipeline/train_static_baseline.py)

1. Combine **134,428 BODMAS** rows and **599,920 labeled EMBER 2018 training** rows for a pool of **734,348** examples. Unlabeled EMBER rows use `-1` and are excluded from supervised fitting.
2. Form a stratified **80% / 20%** internal split with seed `42`, giving **587,478 training** and **146,870 internal holdout** rows. Fit the Random Forest and XGBoost on the training partition.
3. Evaluate the same fitted pair on the **199,956-row external EMBER test** partition. This uses a separately provided benchmark partition with temporal separation. It provides evidence about transfer to later EMBER samples and should be read alongside the higher internal score.

The saved comparison describes the internal score as **98.11% accuracy** and the external score as **96.64% accuracy**, a drop of roughly **1.46 percentage points** using the unrounded results. The external false negative and false positive rates were also higher. These shifts matter operationally because accuracy alone can hide which kind of mistakes increased. [Saved static PE metrics](reports/malware_module_a_static_baseline_metrics.json)

The historical model comparison identifies a depth-16 Random Forest for this experiment. The current local script trains 200 trees with unconstrained depth and a 300-tree XGBoost model at depth 8 and learning rate `0.1`. An unconstrained forest can require substantial fitting memory and make exact TreeSHAP slower. [Historical configuration](README.md#4-malware-analysis-modules-comparison-module-a-a-a) · [Current static trainer](src/malware_pipeline/train_static_baseline.py)

### Module A″ — API-call sequence classification

MalAPI2019 provides Windows API-call sequences from malware samples. Each call is a token. The vectorizer uses one-, two-, and three-call sequences and retains up to **500 TF-IDF columns**. Single calls capture individual operations, while short n-grams preserve local order, such as a setup call followed by a network or process operation. The vectorizer is fitted on training sequences after splitting, then reused for held-out sequences. [API sequence trainer](src/malware_pipeline/train_api_sequence_baseline.py)

The experiment uses **7,107 labeled traces** across Adware, Backdoor, Downloader, Dropper, Spyware, Trojan, Virus, and Worms. A stratified **80% / 20%** split with seed `42` leaves **5,685 training** and **1,422 held-out** traces. It fits a 300-tree Random Forest and a 300-tree XGBoost classifier with maximum depth 8 and learning rate `0.1`. The task estimates which malware family a trace resembles. The cohort consists of malware families, so its scores describe family discrimination on malware traces.

| Family | Held-out support | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| Adware | 76 | 0.9552 | 0.8421 | 0.8951 |
| Backdoor | 200 | 0.6465 | 0.6400 | 0.6432 |
| Downloader | 200 | 0.7561 | 0.7750 | 0.7654 |
| Dropper | 178 | 0.6532 | 0.6348 | 0.6439 |
| Spyware | 167 | 0.5602 | 0.5569 | 0.5586 |
| Trojan | 200 | 0.4762 | 0.5000 | 0.4878 |
| Virus | 201 | 0.8737 | 0.8607 | 0.8672 |
| Worms | 200 | 0.6390 | 0.6550 | 0.6469 |

The pair achieved **67.30% accuracy**, **0.6885 macro F1**, and **0.9175 macro one-vs-rest ROC-AUC**. AUC measures how well family scores rank examples across thresholds, while the accuracy and F1 here use the winning class for each row. Shared API patterns and broad family boundaries are plausible reasons for the lower Trojan and Spyware F1. [Saved API sequence metrics](reports/malware_module_a_api_sequence_metrics.json)

### Malware evaluation summary

| Evaluation | Held-out rows | Accuracy | F1 | ROC-AUC | FNR / FPR |
| --- | ---: | ---: | ---: | ---: | ---: |
| A · Memory binary, sample-grouped | 11,584 | **99.97%** | 0.9997 macro | 0.9999997 | 0.00% / 0.05% |
| A · Memory binary, historical row split | 11,612 | 100.00% | 1.0000 binary | 1.0000 | 0.00% / 0.00% |
| A · Memory four-class, historical row split | 11,612 | 87.81% | 0.8153 macro | 0.9729 macro | Varies by family |
| A′ · Static PE internal | 146,870 | 98.11% | 0.9805 binary | 0.9982 | 2.29% / 1.52% |
| A′ · Static PE external | 199,956 | 96.64% | 0.9664 binary | 0.9942 | 3.39% / 3.32% |
| A″ · API sequence eight-class | 1,422 | 67.30% | 0.6885 macro | 0.9175 macro | Varies by family |

## Explainability and inference

### Understanding a prediction

| Model | Explanation returned | Interpretation |
| --- | --- | --- |
| HybridURLNet | GradientSHAP using `shap.GradientExplainer` | Estimates feature contributions to a class logit relative to a background of zero-valued standardized inputs. The standardized zero represents the training mean per feature. |
| URLInfraGNN | Second-layer graph attention | Shows the layer's relative weighting of connected nodes or edge relationships. This helps trace how context is weighted. A causal feature effect requires a separate perturbation or ablation. |
| Classical URL ensemble | TreeSHAP on the production Random Forest voter | The prediction combines four probability vectors. The explanation describes the forest component and can differ from an explanation of the full vote. |
| Malware model pairs | TreeSHAP on the Random Forest component | Attributions identify which prepared features or API n-grams moved the forest's per-class output. The delivered class is selected from the averaged forest and XGBoost probabilities. |

SHAP assigns feature contributions relative to a baseline for a specified model output. Positive and negative signs describe direction for that output. A local explanation describes one record, while global feature importance summarizes many records, often using mean absolute SHAP values. The output scale, background distribution, and explained model determine how to read the values. [Classical URL explainer](src/url_pipeline/explain.py) · [HybridURLNet explainer](src/url_pipeline/explain_dl.py) · [GNN explainer](src/url_pipeline/explain_gnn.py)

The project also includes a shallow Random Forest for experiments with faster tree explanations. Its builder uses the deployed input transforms and original dataset labels. Agreement with the full ensemble would require a separate fidelity evaluation. The current URL explainer uses the production Random Forest, where exact TreeSHAP can be expensive for deep trees. [SHAP surrogate trainer](src/url_pipeline/train_shap_surrogate.py) · [Serving explainer](src/url_pipeline/explain.py)

### From a checkpoint to a result in the workbench

The API loads model artifacts from the local `models/` directory. A compatible artifact set pairs weights or estimators with the label encoder, fitted scaler, exact feature order, and any required vectorizer. A cached model promotes those files to in-memory model objects at startup or first use. The Hugging Face registry can supply missing artifacts and the Settings sync can explicitly download them. Inference then runs locally using the loaded files. [Model registry](src/model_registry.py) · [API inference and model management](src/api/main.py)

Host Intelligence and Dynamic Analysis are additional evidence surfaces. WHOIS and ASN can enrich a result, while the isolated browser collects redirect, DOM, script-signature, and TLS observations. Browser inspection is an on-demand heuristic workflow. The local session's counters and script pattern matches are observations rather than scores produced by a fitted classifier. The prepared malware models consume their modality-specific numerical features or API traces. A general file upload currently produces identification metadata such as a SHA-256 hash. [Dynamic inspection agent](src/url_pipeline/dynamic_agent.py) · [Application workflows](README.md#application-workflows)

## Reproducing a training run

### Training paths

The repository provides local Python trainers, Kaggle jobs, and an Airflow workflow. The Kaggle jobs are separate entry points for larger corpora or GPU compute, with their own environment settings and artifact output paths. Airflow orchestrates a HybridURLNet run from input validation through feature extraction, training, an evaluation gate, and model registry sync. The DAG is currently triggered on demand. Its configured gate requires at least **82% accuracy** and **0.78 macro F1**. Passing the gate confirms those thresholds on the generated report. [Kaggle jobs and registry](README.md#private-hugging-face-model-registry--cloud-compute-links) · [Airflow DAG](dags/cyberxai_ml_training_dag.py) · [Quality gate](dags/tasks/model_evaluation.py)

From the repository root, configure the environment and place the intended inputs under `Dataset/` or provide a path supported by the trainer. The short URL commands below illustrate the local entry points with sampled datasets. The malware commands use the input filenames expected by each script. Use a separate training checkout or run directory for experiments, since the trainers can write to the same `models/` and `reports/` paths the workbench uses. [Environment setup](README.md#1-environment-configuration) · [Input and artifact layout](README.md#repository-layout)

```text
python src/url_pipeline/train.py --data-path Dataset/merged_clean_urls.csv --sample-size 10000 --ngram-features 60 --smote-target 2500
python src/url_pipeline/train_dl.py --data Dataset/merged_clean_urls.csv --sample-size 10000 --epochs 5 --batch-size 256
python src/url_pipeline/train_gnn.py --data Dataset/merged_clean_urls.csv --sample-size 15000 --epochs 8 --batch-size 256
python src/url_pipeline/run_whois_ablation.py --sample-size 5000
python src/malware_pipeline/train_dynamic_baseline.py
python src/malware_pipeline/train_static_baseline.py
python src/malware_pipeline/train_api_sequence_baseline.py
```

The ablation requests WHOIS records for its sampled domains and can be slow because registrar responses are network-dependent. The full static PE trainer is memory-intensive and streams portions of its input through disk-backed arrays. The static trainer's `--ember-train-cap` can reduce the training portion for a smoke run. A capped run yields a different cohort and should be labeled accordingly. [WHOIS ablation controls](src/url_pipeline/run_whois_ablation.py) · [Static PE training controls](src/malware_pipeline/train_static_baseline.py)

### What to retain with the results

| Artifact group | What to retain |
| --- | --- |
| Input provenance | Dataset filenames and hashes, collection dates, label mapping, source priority rules, deduplication method, sample selection rule, and enrichment snapshot dates |
| Evaluation boundaries | Split seed, split unit, exact row counts and class distributions, group or time boundaries, and the persisted list of row identifiers for each partition |
| Fitted preprocessing | Feature names and column order, label encoder, scaler, TF-IDF vocabulary, and any selected-feature list |
| Model and run configuration | Estimator files or state dict, code revision, library versions, Python version, hyperparameters, device, and selected epoch |
| Evaluation outputs | Classification report, class supports, confusion matrix where available, F1, ROC-AUC, and the chosen operating threshold for binary decisions |

For the three URL engines, the principal checkpoint filenames are `url_voting_classifier.joblib`, `url_dl_model.pt`, and `url_gnn_model.pt`. The ensemble additionally needs `url_selected_features.json`, `url_ngram_vectorizer.joblib`, its label encoder, and scaler. Each neural model needs its matching label encoder and scaler. Serve a consistent set from one run since feature schemas can vary across experiments. [Registry catalog and local layout](README.md#private-hugging-face-model-registry--cloud-compute-links)

Dynamic INT8 quantization is an optional deployment technique supported by the neural model classes for linear layers. It can reduce model size and change CPU inference cost by using lower-precision weights where supported. The reported URL accuracy and F1 values describe their evaluated checkpoints. A separately quantized deployment should record its own result comparisons and latency. [HybridURLNet quantization](src/url_pipeline/dl_model.py) · [URLInfraGNN quantization](src/url_pipeline/gnn_model.py)

## Limitations and stronger evaluations

### Leakage and bias audit of the December 2026 URL refresh

The frozen 28,102-row cohort has **zero** cross-partition matches by stored domain group, exact URL, or model-normalized URL. The training code fits scalers and TF-IDF on the training partition and excludes direct threat-feed indicators from its model inputs. Eighteen test URLs share an identical path and query of at least 12 characters with a training URL on another domain. Shared paths are a possible campaign overlap signal and do not establish common ownership or campaign membership.

The 45-feature static URL representation maps **1,864 of 3,765 test rows** to vectors also seen in training. Distinct URLs can produce identical lexical counts and flags. HybridURLNet consumes these features directly. The ensemble also uses character n-grams, and URLInfraGNN uses a separate feature builder.

HybridURLNet scored **78.22% accuracy** on rows with a static vector seen in training and **70.44%** on the 1,901 rows with new static vectors. The voting ensemble scored **86.37%** and **74.70%**, respectively. The groups have different class mixes. All 182 defacement rows are in the new-vector group, and 1,237 of the 1,864 seen-vector rows are benign. These results describe the subgroups and leave the cause of the gap unresolved.

The recent-source subset is strongly biased by how examples were collected. All 879 Tranco test URLs are homepages. The subset includes 707 URLhaus malware URLs, 38 OpenPhish URLs, and zero defacement URLs. A rule that labels the bare root path as benign and every other path as malware reaches **97.54%** on that subset and **64.41%** on the full test set. This is a diagnostic for collection bias. The recent-source accuracy should not be used as an estimate of live performance.

On the full 3,765-URL test set, the voting ensemble reached **80.48% accuracy** and **76.86% macro F1**. Its accuracy on the 2,141 historical-source test rows was **67.68%**. Its phishing recall was **58.48%** on 908 examples, versus **96.15%** defacement recall on 182 examples. The shared holdout measures unseen domain groups within this cohort. Training and test contain examples from the same feed snapshots. A future-date cohort with benign deep links and login pages, campaign grouping, and more recent phishing and defacement examples would better test deployment performance.

### API sequence overlap

Reconstructing the MalAPI2019 row split with seed 42 found **157 of 1,422 test rows (11.04%)** with an identical normalized API-call sequence in training. Seventeen of those test rows had at least one conflicting training family label for the same sequence. Scoring the existing checkpoint reproduced **67.30%** overall accuracy. It scored **92.36%** on the 157 overlapping rows and **64.19%** on the 1,265 rows whose sequences were absent from training. The filtered score is a diagnostic on the existing checkpoint. A new evaluation should group identical sequences before splitting and report label conflicts separately.

To test an **85% accuracy target**, an experiment reduced the dataset to 6,485 distinct, consistently labeled traces and excluded 33 groups with conflicting labels. It assigned 3,890 traces to training, 1,297 to validation, and 1,298 to a separate final test. The vocabulary and IDF weights were fitted on training traces. Eight SVM configurations compared n-grams from the trace body with a combination of body, first 256 calls, and last 256 calls. The configuration selected on validation reached **62.22% accuracy** and **64.12% macro F1** on the final test. The target remains unverified. The served checkpoint retains its historical benchmark. [Reproduction script](scripts/evaluate_api_sequence_refresh.py) · [Published sequence-grouped re-evaluation](https://www.mdpi.com/2073-431x/15/11/814)

### MalwareBazaar-derived API sequence experiment

WinMalD-V1 provides pre-extracted Windows API-call sequences from ten named malware families whose samples were sourced from abuse.ch MalwareBazaar. The available report dates for usable traces span February 2020 to October 2024. The model used only API names and their order as inputs. Sample hashes and report dates were used for deduplication and splitting. The published CSV comes from the dataset authors. [Pinned WinMalD-V1 source](https://github.com/tyoung81-hanyang/malware-analysis-repo/tree/bbb3f4ef1cb49347847cab7852e2f75f2ce1c879)

The CSV contained 3,357 records with valid sample IDs, including 1,091 with no API calls. We excluded 1,165 samples across 23 groups where an identical normalized trace carried conflicting labels. We removed a further 464 repeated traces, keeping the earliest dated observation for each remaining trace. This left **637 distinct traces** across ten families. TF-IDF was fitted on training traces, and eight class-weighted SVM configurations were compared on validation accuracy. Both evaluations selected a linear SVM with 1–3 call n-grams.

| Evaluation | Train / validation / test | Test accuracy | Macro F1 |
| --- | ---: | ---: | ---: |
| Stratified by family after exact deduplication | 381 / 128 / 128 | 72.66% | 0.5712 |
| Chronological by MalwareBazaar report date | 380 / 126 / 131 | 38.17% | 0.2525 |

The chronological test covers August 23 to October 11, 2024. It contains 75 traces from AgentTesla, Formbook, and RedLine, which were absent from that training period. The model correctly classified **50 of 56 traces (89.29%)** from families it had already seen. The **85% overall target remains unmet**. On the stratified test, 43 of 128 traces had cosine similarity of at least 0.99 to a training trace in the fitted feature space. Accuracy on the other 85 was 63.53%, showing that exact deduplication alone left very similar examples across partitions. The WinMalD-V1 model is an offline experiment. Its named API calls and ten-family label set differ from the numeric call IDs and eight categories accepted by the production MalAPI2019 model.

Run the [benchmark script](scripts/evaluate_winmald_api_sequences.py) on the source CSV with SHA-256 `672f07fa745b721e8e3a1869434ce5626145d941dba466760af46e5bbed28d0f` using `python scripts/evaluate_winmald_api_sequences.py Dataset/winmald/WinMalD-V1.csv reports/winmald_api_sequence_benchmark.json`.

### Static PE feature overlap

Reconstructing the uncapped BODMAS + EMBER training partition found **zero** exact matches among 146,870 internal test vectors and **13 of 199,956** external EMBER test vectors matching training across all 2,381 float32 features. The 13 matches share their labels. The local EMBER Parquet files lack binary hashes, so this audit checks exact feature equality and leaves file identity and related variants unverified. Exact feature overlap is too small to explain the reported 96.64% external accuracy.

| Evaluation issue | Why it matters | How to measure it |
| --- | --- | --- |
| URL and campaign overlap | Different paths from the same domain or variants from the same campaign can cross a row-level split. | Group URLs by registered domain or campaign before splitting, then retain a source- or time-separated set for final evaluation. |
| Different URL holdout sets | Label proportions, sampling rules, threat-feed dates, and example difficulty differ among the recorded runs. | Evaluate each URL model on the same frozen cohort and report macro and per-class metrics with class support. |
| Preprocessing and checkpoint selection | Whole-cohort scaling and repeated scoring on the reported test split can make an estimate optimistic. | Fit learned transformations on training data, choose checkpoints on validation data, and score once on a separate final holdout. |
| Threat-feed and host-intelligence leakage | A URL labeled from a feed may be matched against the same feed snapshot during feature extraction. Lookup availability can correlate with how or when data was collected. | Use time-aligned feed snapshots, keep an evaluation cohort collected after the snapshot, and compare URL-only and enriched inputs. |
| Near-duplicate malware and family overlap | Similar dumps, executables, or API traces can occur in both sides of a random split. Family labels can overlap in behavior. | Split by sample identity or lineage where available and compare against independent sources and later collection periods. |
| Perfect binary memory score | A perfect result on one benchmark can reflect readily separable artifacts or collection conditions specific to that benchmark. | Evaluate memory captures from another dataset, collection environment, or malware family and report class-specific errors. |
| Missing infrastructure data | Some GNN features use fallback values. The project's verification notes record changes in GNN scores and attention when Python's hash seed changes in those paths. | Record environment seeds and missing-data coverage, and evaluate deterministic fallback behavior separately from resolved host behavior. |
| Probabilities and decisions | A high model score is meaningful only in relation to calibration and the population being scanned. Accuracy on a balanced dataset can obscure false alerts in a mostly benign population. | Report calibration, precision-recall performance, and threshold-specific errors under a representative class mix. |

The most informative next comparison would put the three URL architectures on one domain-grouped, time-frozen holdout and publish both the shared split manifest and per-class errors. For malware, the internal/external PE results illustrate why a separate evaluation source matters: the same pair yielded different error rates when the holdout changed. The saved results and their JSON files provide a baseline for those comparisons. [Existing limitations](README.md#limitations--future-research-directions)
