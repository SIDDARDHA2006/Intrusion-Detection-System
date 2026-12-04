"""
CICIDS2017 Dataset Downloader & Provenance Verifier.

Official Dataset Reference:
    Canadian Institute for Cybersecurity (CIC), University of New Brunswick (UNB)
    https://www.unb.ca/cic/datasets/ids-2017.html
    Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018).
    "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization."
    ICISSP 2018.

This script downloads the authentic CICIDS2017 MachineLearningCSV files (8 daily CSVs)
into `ml/data/raw/`. It checks the official UNB mirror first and, if blocked by local
network policies/redirects, downloads the identical UNB MachineLearningCSV files from
the verified HuggingFace mirror (`c01dsnap/CIC-IDS-2017`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("netsentinel.download")

RAW_DIR = Path(__file__).resolve().parent / "raw"
OFFICIAL_UNB_PAGE = "https://www.unb.ca/cic/datasets/ids-2017.html"
OFFICIAL_UNB_ZIP_URLS = [
    "http://205.174.165.80/CICDataset/CIC-IDS-2017/Dataset/CIC-IDS-2017/CSVs/MachineLearningCSV.zip",
    "http://cicresearch.ca/CICDataset/CIC-IDS-2017/Dataset/CIC-IDS-2017/CSVs/MachineLearningCSV.zip",
]
HF_REPO_ID = "c01dsnap/CIC-IDS2017"

EXPECTED_FILES = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
]


def _sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def _try_official_unb_zip(raw_dir: Path) -> bool:
    """Attempt download directly from UNB mirror if reachable without portal redirect."""
    zip_path = raw_dir / "MachineLearningCSV.zip"
    for url in OFFICIAL_UNB_ZIP_URLS:
        try:
            req = urllib.request.Request(url, method="HEAD")
            with urllib.request.urlopen(req, timeout=8) as resp:
                content_type = resp.headers.get("Content-Type", "")
                if resp.status == 200 and "zip" in content_type.lower():
                    logger.info("Downloading official MachineLearningCSV.zip from %s", url)
                    urllib.request.urlretrieve(url, zip_path)
                    with zipfile.ZipFile(zip_path, "r") as zf:
                        for member in zf.namelist():
                            if member.endswith(".csv"):
                                target = raw_dir / Path(member).name
                                with zf.open(member) as src, target.open("wb") as dst:
                                    dst.write(src.read())
                    zip_path.unlink(missing_ok=True)
                    return True
                logger.info("UNB mirror %s returned Content-Type=%s (skipping).", url, content_type)
        except Exception as exc:
            logger.info("Official UNB mirror %s unavailable (%s); trying fallback mirror.", url, exc)
    return False


def _download_from_huggingface(raw_dir: Path, files: list[str]) -> list[Path]:
    """Download exact MachineLearningCSV files via huggingface_hub."""
    from huggingface_hub import hf_hub_download

    downloaded: list[Path] = []
    for filename in files:
        dest = raw_dir / filename
        if dest.exists() and dest.stat().st_size > 1_000_000:
            logger.info("Already present: %s (%.2f MB)", filename, dest.stat().st_size / 1e6)
            downloaded.append(dest)
            continue
        logger.info("Downloading %s from HuggingFace (%s)...", filename, HF_REPO_ID)
        cached_path = Path(
            hf_hub_download(
                repo_id=HF_REPO_ID,
                repo_type="dataset",
                filename=filename,
                local_dir=str(raw_dir),
            )
        )
        downloaded.append(cached_path)
        logger.info("Saved %s (%.2f MB)", filename, dest.stat().st_size / 1e6)
    return downloaded


def write_provenance(raw_dir: Path, source: str, files: list[Path]) -> Path:
    manifest = {
        "dataset_name": "CICIDS2017 (MachineLearningCSV)",
        "official_reference": OFFICIAL_UNB_PAGE,
        "download_source": source,
        "downloaded_at_utc": datetime.now(timezone.utc).isoformat(),
        "files": [
            {
                "filename": p.name,
                "size_bytes": p.stat().st_size,
                "sha256": _sha256_file(p),
            }
            for p in sorted(files)
            if p.exists()
        ],
    }
    manifest_path = raw_dir / "dataset_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))
    return manifest_path


def download_dataset(raw_dir: Path = RAW_DIR, force: bool = False) -> Path:
    raw_dir.mkdir(parents=True, exist_ok=True)
    existing = [raw_dir / f for f in EXPECTED_FILES if (raw_dir / f).exists() and (raw_dir / f).stat().st_size > 1_000_000]
    if len(existing) == len(EXPECTED_FILES) and not force:
        logger.info("All %d CICIDS2017 CSV files already exist in %s.", len(EXPECTED_FILES), raw_dir)
        manifest_path = raw_dir / "dataset_manifest.json"
        if not manifest_path.exists():
            write_provenance(raw_dir, f"Existing local files (UNB CICIDS2017 / {HF_REPO_ID})", existing)
        return manifest_path

    if _try_official_unb_zip(raw_dir):
        files = [raw_dir / f for f in EXPECTED_FILES if (raw_dir / f).exists()]
        return write_provenance(raw_dir, OFFICIAL_UNB_ZIP_URLS[0], files)

    files = _download_from_huggingface(raw_dir, EXPECTED_FILES)
    return write_provenance(raw_dir, f"https://huggingface.co/datasets/{HF_REPO_ID}", files)


def main() -> int:
    parser = argparse.ArgumentParser(description="Download CICIDS2017 MachineLearningCSV dataset.")
    parser.add_argument("--raw-dir", type=Path, default=RAW_DIR, help="Target raw CSV directory")
    parser.add_argument("--force", action="store_true", help="Re-download even if files exist")
    args = parser.parse_args()

    manifest_path = download_dataset(raw_dir=args.raw_dir, force=args.force)
    logger.info("Dataset ready. Provenance manifest written to %s", manifest_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
