"""
Constants and canonical label mappings for CICIDS2017 preprocessing.
"""

from __future__ import annotations

# Canonical attack family grouping for clean multiclass classification while
# preserving exact original CICIDS2017 granular labels where needed.
# Note: CICIDS2017 raw CSVs contain encoding quirks in Web Attack labels
# (e.g. 'Web Attack \x96 Brute Force' or 'Web Attack  Brute Force').
RAW_LABEL_NORMALIZATION = {
    "BENIGN": "BENIGN",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
    "Bot": "Bot",
    "Infiltration": "Infiltration",
    "Heartbleed": "Heartbleed",
    "FTP-Patator": "Brute Force",
    "SSH-Patator": "Brute Force",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
}

# Prefix-based fallback for encoding-corrupted Web Attack labels in CICIDS2017
WEB_ATTACK_PREFIX = "Web Attack"

# Optional network metadata columns if present in user-uploaded CSVs
# (MachineLearningCSV does not include Src IP / Dst IP, whereas TrafficLabelling CSVs may).
OPTIONAL_METADATA_COLUMNS = [
    "Flow ID",
    "Source IP",
    "Src IP",
    "Source Port",
    "Src Port",
    "Destination IP",
    "Dst IP",
    "Protocol",
    "Timestamp",
]

# Columns with zero variance or duplicate headers in standard CICIDS2017 MachineLearningCSV
# (Note: 'Fwd Header Length' appears twice in the raw CICIDS2017 CSVs; handled dynamically).
KNOWN_CONSTANT_COLUMNS = [
    "Bwd PSH Flags",
    "Bwd URG Flags",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
]
