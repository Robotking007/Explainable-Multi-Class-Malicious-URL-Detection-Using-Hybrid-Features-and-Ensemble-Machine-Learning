"""Build a reproducible, domain-disjoint URL cohort from local feed snapshots."""

import argparse
import csv
import hashlib
import json
from collections import Counter
from functools import lru_cache
from io import TextIOWrapper
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZipFile

import pandas as pd
import tldextract


CLASSES = ("benign", "defacement", "malware", "phishing")
EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)


@lru_cache(maxsize=100_000)
def domain_group(host):
    try:
        return str(ip_address(host))
    except ValueError:
        ext = EXTRACT(host)
        return ext.top_domain_under_public_suffix or host


def parsed_url(value):
    value = str(value).strip()
    if not value or len(value) > 4096 or any(char.isspace() for char in value):
        return None
    try:
        parsed = urlsplit(value if "://" in value else "https://" + value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username is not None:
            return None
        _ = parsed.port
        host = parsed.hostname.rstrip(".").encode("idna").decode("ascii")
        if not host or ("." not in host and ":" not in host):
            return None
        clean = parsed._replace(netloc=parsed.netloc.lower(), path=parsed.path or "/", fragment="").geturl()
        return clean, domain_group(host)
    except (ValueError, UnicodeError):
        return None


def partition(group):
    bucket = int.from_bytes(hashlib.sha256(("cyberxai-2026-12:" + group).encode()).digest()[:4], "big") % 100
    return "train" if bucket < 75 else "validation" if bucket < 87 else "test"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    directory = args.snapshot

    rows = []
    labels_by_url = {}
    conflicts = set()
    group_counts = Counter()

    def add(raw, label, source):
        parsed = parsed_url(raw)
        if not parsed:
            return
        url, group = parsed
        key = url.split("://", 1)[1]
        if key in labels_by_url:
            if labels_by_url[key] != label:
                conflicts.add(key)
            return
        counter_key = (source, label, group)
        if group_counts[counter_key] >= 20:
            return
        group_counts[counter_key] += 1
        labels_by_url[key] = label
        rows.append((url, label, source, group, partition(group), key))

    with (directory / "urlhaus_recent.csv").open(encoding="utf-8", newline="") as feed:
        records = [row for row in csv.reader(feed) if len(row) > 5 and row[5] == "malware_download"]
        records.sort(key=lambda row: row[1], reverse=True)
        for row in records:
            add(row[2], "malware", "urlhaus_recent")
            if len(rows) >= 4500:
                break
        feed_dates = [row[1] for row in records]
    with (directory / "openphish.txt").open(encoding="utf-8") as feed:
        for url in feed:
            add(url, "phishing", "openphish")
    with ZipFile(directory / "tranco.zip") as archive:
        member = next(name for name in archive.namelist() if name.endswith(".csv"))
        with archive.open(member) as raw:
            for row in csv.reader(TextIOWrapper(raw, encoding="utf-8")):
                if len(row) == 2 and row[0].isdigit() and int(row[0]) <= 7000:
                    add("https://" + row[1], "benign", "tranco_homepage")
                else:
                    break

    for chunk in pd.read_csv(args.base, usecols=["url", "type"], chunksize=250_000, low_memory=False):
        for label in CLASSES:
            candidates = chunk.loc[chunk["type"] == label, "url"].dropna()
            for url in candidates.sample(min(len(candidates), 700), random_state=42):
                add(url, label, "historical")

    cohort = pd.DataFrame(
        (row[:-1] for row in rows if row[-1] not in conflicts),
        columns=["url", "type", "source", "group", "split"],
    )
    selected = []
    for (_, source), block in cohort.groupby(["type", "source"]):
        selected.append(block.sample(min(6500, len(block)), random_state=42) if source == "historical" else block)
    cohort = pd.concat(selected, ignore_index=True).sample(frac=1, random_state=42)
    assert cohort.groupby("group")["split"].nunique().max() == 1
    assert all(set(part["type"]) == set(CLASSES) for _, part in cohort.groupby("split"))
    cohort.to_csv(directory / "url_cohort.csv", index=False)
    summary = {
        "rows": len(cohort), "domains": cohort["group"].nunique(), "conflicting_urls_removed": len(conflicts),
        "urlhaus_snapshot_span_utc": [min(feed_dates), max(feed_dates)],
        "counts": cohort.groupby(["split", "type", "source"]).size().rename("rows").reset_index().to_dict("records"),
    }
    (directory / "cohort-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({key: value for key, value in summary.items() if key != "counts"}))
    print(cohort.groupby(["split", "type"]).size().unstack(fill_value=0))


if __name__ == "__main__":
    main()
