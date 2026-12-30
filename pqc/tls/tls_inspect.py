import socket
import ssl

hostname = "www.google.com"

context = ssl.create_default_context()

print("1. Connecting...", flush=True)

with socket.create_connection((hostname, 443), timeout=10) as sock:
    print("2. TCP connected!", flush=True)

    with context.wrap_socket(
        sock,
        server_hostname=hostname
    ) as tls:
        print("3. TLS connected!", flush=True)

        print("TLS Version:", tls.version())
        print("Cipher:", tls.cipher())
        print("Server Certificate:", tls.getpeercert())