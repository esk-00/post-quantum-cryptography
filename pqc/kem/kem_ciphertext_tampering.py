import oqs

# サーバー側：鍵ペアを生成
with oqs.KeyEncapsulation("ML-KEM-768") as server:
    public_key = server.generate_keypair()

    # クライアント側：共有秘密と暗号文を生成
    with oqs.KeyEncapsulation("ML-KEM-768") as client:
        ciphertext, client_secret = client.encap_secret(public_key)

    # 暗号文を改変（先頭１バイトを反転）
    tampered_ciphertext = bytearray(ciphertext)
    tampered_ciphertext[0] ^= 0x01

    # サーバー側：改変された暗号文を処理
    server_secret = server.decap_secret(bytes(tampered_ciphertext))

    # 結果を確認
    print("Original ciphertext size:", len(ciphertext))
    print("Tampered ciphertext size:", len(tampered_ciphertext))
    print("Original and tampered ciphertext are different:",
            ciphertext != bytes(tampered_ciphertext))
    # 改ざんの結果、共有秘密の不一致を確認
    print("Original shared secret == Tampered shared secret:",
            client_secret == server_secret)