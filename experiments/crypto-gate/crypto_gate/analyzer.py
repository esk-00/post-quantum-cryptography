import json
from pathlib import Path


# PQCとして分類するアルゴリズム
PQC_ALGORITHMS = (
    "ML-KEM",
    "ML-DSA",
    "SLH-DSA",
)

# 従来型の暗号アルゴリズム
CLASSICAL_ALGORITHMS = (
    "RSA",
    "ECDSA",
    "ECDH",
    "AES",
    "CHACHA20",
)

# 暗号処理を支える機能
SUPPORTING_ALGORITHMS = (
    "SHA",
    "HKDF",
    "HMAC",
)

# 暗号学的乱数の生成に関係するAPI
RANDOMNESS_APIS = (
    "URANDOM",
)


def classify_algorithm(algorithm: str) -> dict:
    """
    アルゴリズム名から暗号資産の分類を行う。
    """

    name = algorithm.upper()

    if any(item in name for item in PQC_ALGORITHMS):
        return {
            "classification": "PQC",
            "description": "Post-Quantum Cryptography",
            "pqc_related": True,
        }

    if any(item in name for item in CLASSICAL_ALGORITHMS):
        return {
            "classification": "CLASSICAL",
            "description": "Classical cryptographic algorithm",
            "pqc_related": False,
        }

    if any(item in name for item in SUPPORTING_ALGORITHMS):
        return {
            "classification": "SUPPORTING",
            "description": "Supporting cryptographic primitive",
            "pqc_related": False,
        }

    if any(item in name for item in RANDOMNESS_APIS):
        return {
            "classification": "RANDOMNESS",
            "description": "Randomness generation API",
            "pqc_related": False,
        }

    if "TLS" in name or "SSL" in name:
        return {
            "classification": "TRANSPORT",
            "description": "Secure communication protocol",
            "pqc_related": False,
        }

    if "AES-GCM" in name:
        return {
            "classification": "CLASSICAL",
            "description": "Authenticated symmetric encryption",
            "pqc_related": False,
        }

    if "CSPRNG" in name or "RANDOM" in name:
        return {
            "classification": "RANDOMNESS",
            "description": "Cryptographically secure random number generation",
            "pqc_related": False,
        }

    return {
        "classification": "UNKNOWN",
        "description": "Unclassified cryptographic asset",
        "pqc_related": None,
    }




def extract_assets(report: dict | list) -> list:
    """
    ScannerのJSONから暗号資産一覧を取り出す。
    ファイルごとにネストされたcrypto_assetsにも対応する。
    """

    if isinstance(report, list):
        assets = []

        for file_report in report:
            if isinstance(file_report, dict):
                assets.extend(
                    file_report.get("crypto_assets", [])
                )

        return assets

    for key in ("assets", "detected_assets", "results", "crypto_assets"):
        if key in report and isinstance(report[key], list):
            return report[key]

    raise ValueError(
        "Scanner report does not contain an asset list."
    )


def analyze_assets(assets: list[dict]) -> dict:
    """
    検出された暗号資産を分類・集計する。
    """

    analyzed_assets = []

    for asset in assets:
        algorithm = asset.get("algorithm", "UNKNOWN")
        classification = classify_algorithm(algorithm)

        analyzed_assets.append({
            **asset,
            "analysis": classification,
        })

    summary = {}

    for asset in analyzed_assets:
        category = asset["analysis"]["classification"]
        summary[category] = summary.get(category, 0) + 1

    return {
        "total_assets": len(analyzed_assets),
        "summary": summary,
        "assets": analyzed_assets,
    }


def main():
    project_dir = Path(__file__).resolve().parents[1]
    input_path = project_dir / "reports" / "crypto-assets.json"
    output_path = project_dir / "reports" / "crypto-analysis.json"

    if not input_path.exists():
        raise FileNotFoundError(
            f"Scanner report not found: {input_path}"
        )

    with input_path.open("r", encoding="utf-8") as file:
        report = json.load(file)

    assets = extract_assets(report)
    result = analyze_assets(assets)

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(result, file, indent=2, ensure_ascii=False)

    print("=== Crypto-Gate Analyzer ===")
    print(f"Input: {input_path}")
    print(f"Total assets: {result['total_assets']}")

    for category, count in result["summary"].items():
        print(f"{category}: {count}")

    print(f"Analysis report: {output_path}")


if __name__ == "__main__":
    main()