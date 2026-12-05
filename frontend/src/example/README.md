# Malware forensics examples

## API Sequence Analysis

Choose **Use example** or paste the contents of [api-sequence.txt](api-sequence.txt) into **Prepared call IDs**. Select **Analyze sample** to score the example. The IDs are a synthetic test input drawn from the fitted model vocabulary. Any family prediction is a model output for this input and has no ground-truth label.

## Memory Forensics

Choose **Use example**, or select **Benign vs. malware** and enter row index **0**. Select **Analyze sample** to classify that row from the local CIC-MalMem-2022 benchmark. [memory-sample.json](memory-sample.json) records the requested task and row index. The server loads the memory features from the benchmark.

## Static PE Analysis

Choose **Use example** or enter row index **0**. Select **Analyze sample** to score the corresponding prepared PE feature row. [static-pe-sample.json](static-pe-sample.json) records the row index. The server loads the features from the local benchmark.

## File identification

Any example file can be selected with **Choose file** and submitted with **Identify file**. File identification computes a SHA-256 hash and saves metadata. To run a classifier, use the **Prepared-feature analysis** form.
