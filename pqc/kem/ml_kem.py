import oqs

# サーバー側：鍵ペアを生成（公開鍵と秘密鍵）
with oqs.KeyEncapsulation("ML-KEM-768") as server:
    public_key = server.generate_keypair()

    # クライアント側：共有秘密を生成（公開鍵を受け取り、使用して共有秘密と暗号文を生成
    # 共有秘密は自分で保持
    with oqs.KeyEncapsulation("ML-KEM-768") as client:
        ciphertext, client_secret = client.encap_secret(public_key)

    # サーバー側：受け取った暗号文を使って共有秘密を導出
    server_secret= server.decap_secret(ciphertext)

    # 結果を確認
    print("Shared secret match:", client_secret == server_secret)
    print("Public key size:", len(public_key))
    print("Ciphertext size:", len(ciphertext))
    print("Shared secret size:", len(client_secret))