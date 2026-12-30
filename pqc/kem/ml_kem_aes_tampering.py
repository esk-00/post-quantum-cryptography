import oqs
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# 暗号化する業務データ
message = b"Transfer: 10000 JPY"

# ML-KEM：サーバー側で鍵ペアを生成
with oqs.KeyEncapsulation("ML-KEM-768") as server:
    public_key = server.generate_keypair()

    # クライアント側で共有秘密を生成
    with oqs.KeyEncapsulation("ML-KEM-768") as client:
        ciphertext, client_secret = client.encap_secret(public_key)

    # サーバー側で共有秘密を復元
    server_secret = server.decap_secret(ciphertext)

    print("Shared secret match:", client_secret == server_secret)

    # HKDF：共有秘密からAES鍵を導出
    salt = os.urandom(16)

    def derive_key(secret):
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"ML-KEM-AES-GCM"
        ).derive(secret)

    client_key = derive_key(client_secret)
    server_key = derive_key(server_secret)

    print("AES key match:", client_key == server_key)

    # AES-GCM：クライアント側で暗号化
    nonce = os.urandom(12)
    aesgcm = AESGCM(client_key)

    encrypted_message = aesgcm.encrypt(
        nonce,
        message,
        None
    )

    # 暗号文を改ざん
    tampered_message = bytearray(encrypted_message)
    tampered_message[0] ^= 0x01

    # AES-GCM：サーバー側で復号
    server_aesgcm = AESGCM(server_key)

    try:
        tampered_decrypted = server_aesgcm.decrypt(
            nonce,
            bytes(tampered_message),
            None
        )
        print("Tampered decrypted:", tampered_decrypted)

    except Exception as e:
        print("Tampering detected:", type(e).__name__)

    print("Original message:", message)
    print("Encrypted message:", encrypted_message)
    print("Tampered message:", bytes(tampered_message))