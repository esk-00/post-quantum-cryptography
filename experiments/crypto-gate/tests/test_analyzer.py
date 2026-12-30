import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from crypto_gate.analyzer import classify_algorithm, analyze_assets


def test_ml_kem_is_pqc():
    result = classify_algorithm("ML-KEM-768")

    assert result["classification"] == "PQC"
    assert result["pqc_related"] is True


def test_ml_dsa_is_pqc():
    result = classify_algorithm("ML-DSA-65")

    assert result["classification"] == "PQC"


def test_aes_gcm_is_classical():
    result = classify_algorithm("AES-GCM")

    assert result["classification"] == "CLASSICAL"


def test_hkdf_is_supporting():
    result = classify_algorithm("HKDF")

    assert result["classification"] == "SUPPORTING"


def test_analyze_assets_summary():
    assets = [
        {"algorithm": "ML-KEM-768"},
        {"algorithm": "ML-DSA-65"},
        {"algorithm": "AES-GCM"},
        {"algorithm": "HKDF"},
    ]

    result = analyze_assets(assets)

    assert result["total_assets"] == 4
    assert result["summary"]["PQC"] == 2
    assert result["summary"]["CLASSICAL"] == 1
    assert result["summary"]["SUPPORTING"] == 1

def test_os_csprng():
    result = classify_algorithm("OS CSPRNG")

    assert result["classification"] == "RANDOMNESS"
    assert result["pqc_related"] is False