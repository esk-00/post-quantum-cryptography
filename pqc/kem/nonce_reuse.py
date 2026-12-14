from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os


# AES鍵を生成
key = AESGCM.generate_key(bit_length=256)
asegcm = AESGCM(key)

# 同じnonceを使いまわす
nonce = os.urandom(12)

# 2つの異なるメッセージ
message1 = b"Transfer: 10000 JPY"
message2 = b"Transfer: 50000 JPY"

# それぞれ初期化
ciphertext1 = asegcm.encrypt(nonce, message1, None)
ciphertext2 = asegcm.encrypt(nonce, message2, None)

print("Nonce:", nonce)
print("Ciphertext 1:", ciphertext1)
print("Ciphertext 2:", ciphertext2)