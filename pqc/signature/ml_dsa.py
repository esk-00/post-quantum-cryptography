import oqs

# 署名するメッセージ
message = b"Hello, Post-Quantum Cryptography!"

# A社：鍵ペアを生成
with oqs.Signature("ML-DSA-65") as signer:
    public_key = signer.generate_keypair()

    # A社：秘密鍵で署名を生成
    signature = signer.sign(message)

    # B社：公開鍵で署名を検証
    with oqs.Signature("ML-DSA-65") as verifier:
        is_valid = verifier.verify(
            message, # messageとことなるものが渡されるとsignature valid: Falseになる
            signature,
            public_key
        )

    print("Signature valid:", is_valid)
    print("Public key size:", len(public_key))
    print("Signature size:", len(signature))
    print("Message size:", len(message))