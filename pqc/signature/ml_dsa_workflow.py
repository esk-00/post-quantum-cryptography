import oqs

# 送信するメッセージ
message = b"Transfer: 10000 JPY"

# 送信側：鍵ペアを作成
with oqs.Signature("ML-DSA-65") as signer:
    public_key = signer.generate_keypair()

    # 送信側：メッセージに署名
    signature = signer.sign(message)

    # 送信データを確認
    print("Message:", message)
    print("Signature size:", len(signature))
    print("Public key size:", len(public_key))

    # 受信側：改ざんされたメッセージを受け取った想定
    received_message = b"Transfer: 50000 JPY"

    # 受信側：署名を検証
    with oqs.Signature("ML-DSA-65") as verifier:
        is_valid = verifier.verify(
            received_message,
            signature,
            public_key
        )

    print("Signature valid:", is_valid)