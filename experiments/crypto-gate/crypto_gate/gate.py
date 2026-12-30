import json
from pathlib import Path


def evaluate_gate(policy_results: dict) -> dict:
    """
    Policyの評価結果から最終判定を行う。
    """

    results = policy_results["results"]

    block_count = sum(
        result["status"] == "BLOCK"
        for result in results
    )

    warn_count = sum(
        result["status"] == "WARN"
        for result in results
    )

    info_count = sum(
        result["status"] == "INFO"
        for result in results
    )

    pass_count = sum(
        result["status"] == "PASS"
        for result in results
    )

    if block_count > 0:
        decision = "BLOCK"
    elif warn_count > 0:
        decision = "WARN"
    else:
        decision = "PASS"

    return {
        "gate_decision": decision,
        "total_rules": len(results),
        "block_count": block_count,
        "warn_count": warn_count,
        "info_count": info_count,
        "pass_count": pass_count,
        "policy_name": policy_results["policy_name"],
    }


def main():
    project_dir = Path(__file__).resolve().parents[1]

    input_path = project_dir / "reports" / "policy-results.json"
    output_path = project_dir / "reports" / "gate-results.json"

    if not input_path.exists():
        raise FileNotFoundError(
            f"Policy report not found: {input_path}"
        )

    with input_path.open("r", encoding="utf-8") as file:
        policy_results = json.load(file)

    result = evaluate_gate(policy_results)

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(result, file, indent=2, ensure_ascii=False)

    print("=== Crypto-Gate ===")
    print(f"Policy: {result['policy_name']}")
    print(f"Decision: {result['gate_decision']}")
    print(f"BLOCK: {result['block_count']}")
    print(f"WARN:  {result['warn_count']}")
    print(f"INFO:  {result['info_count']}")
    print(f"PASS:  {result['pass_count']}")
    print(f"Report: {output_path}")


if __name__ == "__main__":
    main()