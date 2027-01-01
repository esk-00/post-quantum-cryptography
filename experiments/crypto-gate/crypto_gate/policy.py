import json
from pathlib import Path

import yaml


def load_policy(policy_path: Path) -> dict:
    """YAML形式のPolicyを読み込む。"""

    with policy_path.open("r", encoding="utf-8") as file:
        policy = yaml.safe_load(file)

    if not isinstance(policy, dict) or "rules" not in policy:
        raise ValueError("Invalid policy format.")

    return policy


def evaluate_rule(rule: dict, analysis: dict) -> dict:
    """1つのルールを評価する。"""

    target = rule["target"]
    condition = rule["condition"]
    severity = rule["severity"]

    if target == "TOTAL":
        count = analysis["total_assets"]
    else:
        count = analysis["summary"].get(target, 0)

    if condition == "exists":
        triggered = count > 0
    elif condition == "zero":
        triggered = count == 0
    else:
        raise ValueError(f"Unsupported condition: {condition}")

    status = severity if triggered else "PASS"

    return {
        "rule_id": rule["id"],
        "name": rule["name"],
        "target": target,
        "detected_count": count,
        "condition": condition,
        "triggered": triggered,
        "severity": severity,
        "status": status,
    }


def evaluate_policy(policy: dict, analysis: dict) -> dict:
    """すべてのPolicyルールを評価する。"""

    results = [
        evaluate_rule(rule, analysis)
        for rule in policy["rules"]
    ]

    return {
        "policy_name": policy["policy"]["name"],
        "policy_version": policy["policy"]["version"],
        "total_rules": len(results),
        "results": results,
    }


def main():
    project_dir = Path(__file__).resolve().parents[1]

    analysis_path = project_dir / "reports" / "crypto-analysis.json"
    policy_path = project_dir / "policies" / "default.yaml"
    output_path = project_dir / "reports" / "policy-results.json"

    if not analysis_path.exists():
        raise FileNotFoundError(f"Analysis report not found: {analysis_path}")

    analysis = json.loads(
        analysis_path.read_text(encoding="utf-8")
    )

    policy = load_policy(policy_path)
    result = evaluate_policy(policy, analysis)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(result, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    print("=== Crypto-Gate Policy Engine ===")
    print(f"Policy: {result['policy_name']}")
    print(f"Total rules: {result['total_rules']}")

    for item in result["results"]:
        print(
            f"{item['rule_id']} | "
            f"{item['name']} | "
            f"{item['status']} | "
            f"Count: {item['detected_count']}"
        )

    print(f"Policy report: {output_path}")


if __name__ == "__main__":
    main()