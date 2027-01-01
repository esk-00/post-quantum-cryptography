import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from crypto_gate.gate import evaluate_gate


def test_gate_pass():
    results = {
        "policy_name": "Test Policy",
        "results": [
            {"status": "PASS"},
            {"status": "INFO"},
        ],
    }

    assert evaluate_gate(results)["gate_decision"] == "PASS"


def test_gate_warn():
    results = {
        "policy_name": "Test Policy",
        "results": [
            {"status": "PASS"},
            {"status": "WARN"},
        ],
    }

    assert evaluate_gate(results)["gate_decision"] == "WARN"


def test_gate_block():
    results = {
        "policy_name": "Test Policy",
        "results": [
            {"status": "WARN"},
            {"status": "BLOCK"},
        ],
    }

    assert evaluate_gate(results)["gate_decision"] == "BLOCK"


def test_block_has_priority_over_warn():
    results = {
        "policy_name": "Test Policy",
        "results": [
            {"status": "BLOCK"},
            {"status": "WARN"},
            {"status": "INFO"},
        ],
    }

    assert evaluate_gate(results)["gate_decision"] == "BLOCK"