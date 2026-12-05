import oqs

with oqs.KeyEncapsulation("ML-KEM-768") as server:
    public_key = server.generate_keypair()

    results = []

    for i in range(5):
        with oqs.KeyEncapsulation("ML-KEM-768") as client:
            ciphertext, shared_secret = client.encap_secret(public_key)

        results.append((ciphertext, shared_secret))

    for i, (ciphertext, secret) in enumerate(results):
        print(f"Run {i + 1}:")
        print(f"  Ciphertext size: {len(ciphertext)}")
        print(f"  Shared secret size: {len(secret)}")

    print("\nAll ciphertexts are different:",
            len({r[0] for r in results}) == len(results))

    print("All shared secrets are different:",
            len({r[1] for r in results}) == len(results))