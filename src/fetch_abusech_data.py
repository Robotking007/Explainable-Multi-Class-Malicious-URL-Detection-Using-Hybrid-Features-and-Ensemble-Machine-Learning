"""Download and validate the abuse.ch ThreatFox and URLhaus CSV metadata exports."""

import argparse
import csv
import io
import os
import tempfile
import zipfile
from pathlib import Path

import requests
from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parents[1]
DATASET_DIR = ROOT / "Dataset"


def download_export(provider: str, key: str) -> bytes:
    endpoint = f"https://{provider}-api.abuse.ch/v2/files/exports/{key}/"
    try:
        response = requests.get(endpoint + "full.csv.zip", timeout=(10, 120), allow_redirects=False)
        if provider == "urlhaus" and response.status_code in {404, 410}:
            response = requests.get(endpoint + "recent.csv", timeout=(10, 120), allow_redirects=False)
        if response.status_code != 200:
            raise RuntimeError(f"{provider} export returned HTTP {response.status_code}")
    except requests.RequestException:
        raise RuntimeError(f"{provider} export request failed") from None
    data = response.content
    if data.startswith(b"PK"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                files = [item for item in archive.infolist() if not item.is_dir()]
                matches = [item for item in files if item.filename.lower().endswith(".csv")]
                if not matches:
                    matches = [item for item in files if item.filename.lower().endswith(".txt")]
                if len(matches) != 1 or matches[0].file_size > 120_000_000:
                    raise RuntimeError(f"{provider} returned an unexpected archive")
                data = archive.read(matches[0])
        except zipfile.BadZipFile:
            raise RuntimeError(f"{provider} returned an invalid archive") from None
    return data


def validate_export(provider: str, data: bytes) -> tuple[int, str]:
    count = 0
    newest = ""
    try:
        for row in csv.reader(io.StringIO(data.decode("utf-8-sig")), skipinitialspace=True):
            if not row or row[0].startswith("#"):
                continue
            if provider == "urlhaus" and len(row) > 5 and row[5].strip() == "malware_download":
                count += 1
                newest = max(newest, row[1].strip())
            elif provider == "threatfox" and len(row) > 9 and row[3].strip() in {"url", "domain", "ip:port"}:
                count += 1
                newest = max(newest, row[0].strip())
    except (UnicodeError, csv.Error):
        raise RuntimeError(f"{provider} returned unreadable CSV data") from None
    if not count:
        raise RuntimeError(f"{provider} returned no usable indicator rows")
    return count, newest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DATASET_DIR)
    args = parser.parse_args()
    key = os.getenv("ABUSE_CH_AUTH_KEY") or dotenv_values(ROOT / ".env").get("ABUSE_CH_AUTH_KEY")
    if not key or not key.strip():
        parser.exit(1, "ABUSE_CH_AUTH_KEY is missing\n")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(dir=args.output_dir) as temporary:
            staging = Path(temporary)
            for provider, filename in (("threatfox", "threatfox_full.csv"), ("urlhaus", "file.csv.txt")):
                data = download_export(provider, key.strip())
                count, newest = validate_export(provider, data)
                (staging / filename).write_bytes(data)
                print(f"{provider}: {count:,} indicators; newest record {newest}", flush=True)
            for path in staging.iterdir():
                path.replace(args.output_dir / path.name)
    except (RuntimeError, OSError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
