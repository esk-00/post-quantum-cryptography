import ast
import sys
from pathlib import Path

# Add experiments/crypto-gate to Python's import path
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from crypto_gate.scanner import CryptoScanner



def scan_source(source):
    tree = ast.parse(source)
    scanner = CryptoScanner("test.py")
    scanner.visit(tree)
    return scanner.get_results()


def test_ml_kem_duplicate():
    source = '''
import oqs

with oqs.KeyEncapsulation("ML-KEM-768"):
    pass

with oqs.KeyEncapsulation("ML-KEM-768"):
    pass
'''
    assets = scan_source(source)

    kem = [
        asset for asset in assets
        if asset["algorithm"] == "ML-KEM-768"
    ]

    assert len(kem) == 1
    assert kem[0]["usage_count"] == 2


def test_ml_dsa():
    source = '''
import oqs

with oqs.Signature("ML-DSA-65"):
    pass
'''
    assets = scan_source(source)

    assert any(
        asset["algorithm"] == "ML-DSA-65"
        and asset["category"] == "Signature"
        for asset in assets
    )


def test_hkdf_sha256():
    source = '''
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

kdf = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=None,
    info=b"test"
)
'''
    assets = scan_source(source)

    hkdf = next(
        asset for asset in assets
        if asset["algorithm"] == "HKDF"
    )

    assert hkdf["parameters"]["output_length_bytes"] == 32
    assert hkdf["parameters"]["hash"] == "SHA-256"


def test_aes_gcm():
    source = '''
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

cipher = AESGCM(key)
'''
    assets = scan_source(source)

    assert any(
        asset["algorithm"] == "AES-GCM"
        for asset in assets
    )


def test_no_crypto():
    source = '''
message = "Hello World"
print(message)
'''
    assets = scan_source(source)

    assert len(assets) == 0
