import oqs

# 署名するメッセージ
message = b"Hello, Post-Quantum Cryptography!"

# A社：鍵ペアを生成
with oqs.Signature("ML-DSA-65") as signer:
    public_key = signer.generate_keypair()

    # A社：秘密鍵で署名を生成
    signature = signer.sign(message)

    # 署名を改ざん（先頭1バイトを反転）
    tampered_signature = bytearray(signature)
    tampered_signature[0] ^= 0x01

    # B社：改ざんされた署名を検証
    with oqs.Signature("ML-DSA-65") as verifier:
        is_valid = verifier.verify(
            message,
            bytes(tampered_signature),
            public_key
        )

    # 結果を確認
    print("Original signature size:", len(signature))
    print("Tampered signature size:", len(tampered_signature))
    print(
        "Original and tampered signatures are different:",
        signature != bytes(tampered_signature)
    )
    print("Tampered signature valid:", is_valid)