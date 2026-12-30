
import ast
import json
from pathlib import Path


class CryptoScanner(ast.NodeVisitor):

    def __init__(self, file_path: str):
        self.file_path = file_path
        self.assets = {}

    def add_asset(
        self,
        algorithm,
        category,
        library,
        line,
        **details
    ):
        key = (algorithm, category, library)

        if key not in self.assets:
            self.assets[key] = {
                "algorithm": algorithm,
                "category": category,
                "library": library,
                "usage_count": 0,
                "locations": [],
                "parameters": {},
            }

        asset = self.assets[key]
        asset["usage_count"] += 1
        asset["locations"].append(line)
        asset["parameters"].update(details)

    def visit_Call(self, node):

        # liboqs-python: KEM / Signature
        if isinstance(node.func, ast.Attribute):

            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == "oqs"
            ):
                if node.func.attr in (
                    "KeyEncapsulation",
                    "Signature",
                ):
                    if node.args and isinstance(
                        node.args[0], ast.Constant
                    ):
                        algorithm = node.args[0].value

                        category = (
                            "KEM"
                            if node.func.attr == "KeyEncapsulation"
                            else "Signature"
                        )

                        self.add_asset(
                            algorithm,
                            category,
                            "liboqs-python",
                            node.lineno,
                        )

            # SHA-256
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == "hashes"
                and node.func.attr == "SHA256"
            ):
                self.add_asset(
                    "SHA-256",
                    "Hash",
                    "cryptography",
                    node.lineno,
                )

            # OS random
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == "os"
                and node.func.attr == "urandom"
            ):
                size = None

                if node.args and isinstance(
                    node.args[0], ast.Constant
                ):
                    size = node.args[0].value

                self.add_asset(
                    "OS CSPRNG",
                    "Random Number Generation",
                    "Python os",
                    node.lineno,
                    requested_bytes=size,
                )

        # HKDF
        if isinstance(node.func, ast.Name) and node.func.id == "HKDF":

            parameters = {}

            for keyword in node.keywords:
                if keyword.arg == "length":
                    if isinstance(keyword.value, ast.Constant):
                        parameters["output_length_bytes"] = (
                            keyword.value.value
                        )

                if keyword.arg == "algorithm":
                    value = keyword.value

                    if (
                        isinstance(value, ast.Call)
                        and isinstance(value.func, ast.Attribute)
                    ):
                        if value.func.attr == "SHA256":
                            parameters["hash"] = "SHA-256"

            self.add_asset(
                "HKDF",
                "KDF",
                "cryptography",
                node.lineno,
                **parameters,
            )

        # AES-GCM
        if isinstance(node.func, ast.Name) and node.func.id == "AESGCM":
            self.add_asset(
                "AES-GCM",
                "Authenticated Encryption",
                "cryptography",
                node.lineno,
            )

        # TLS / SSL context
        if isinstance(node.func, ast.Attribute):

            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == "ssl"
                and node.func.attr in (
                    "create_default_context",
                    "SSLContext",
                )
            ):
                self.add_asset(
                    "TLS/SSL Context",
                    "Transport Security",
                    "Python ssl",
                    node.lineno,
                )

            # TLS connection wrapping
            if (
                isinstance(node.func.value, ast.Attribute)
                and isinstance(node.func.value.value, ast.Name)
                and node.func.value.value.id == "context"
                and node.func.attr == "wrap_socket"
            ):
                self.add_asset(
                    "TLS Socket",
                    "Transport Security",
                    "Python ssl",
                    node.lineno,
                )

        self.generic_visit(node)

    def get_results(self):
        return list(self.assets.values())


def scan_file(file_path: Path):

    try:
        source = file_path.read_text(encoding="utf-8")
        tree = ast.parse(source)

    except (OSError, UnicodeDecodeError, SyntaxError) as error:
        return {
            "file": str(file_path),
            "error": str(error),
            "crypto_assets": [],
        }

    scanner = CryptoScanner(str(file_path))
    scanner.visit(tree)

    return {
        "file": str(file_path),
        "crypto_assets": scanner.get_results(),
    }


def scan_directory(directory: Path):

    results = []

    for file_path in sorted(directory.rglob("*.py")):
        results.append(scan_file(file_path))

    return results


def main():

    project_root = Path(__file__).resolve().parents[3]
    target = project_root / "pqc"

    results = scan_directory(target)

    output_dir = Path(__file__).resolve().parents[1] / "reports"
    output_dir.mkdir(parents=True, exist_ok=True)

    output_file = output_dir / "crypto-assets.json"

    output_file.write_text(
        json.dumps(results, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    detected = sum(
        len(result["crypto_assets"])
        for result in results
    )

    print(f"Scanned files: {len(results)}")
    print(f"Detected asset records: {detected}")
    print(f"Report: {output_file}")


if __name__ == "__main__":
    main()
