from os import getenv
import socket

PORT = int(getenv("LAB6_PORT", "8080"))
TARGET = "127.0.0.1"

for port in [80, 443, PORT]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        try:
            sock.connect((TARGET, port))
            print(f"{TARGET}:{port} -> OPEN")
        except ConnectionRefusedError:
            print(f"{TARGET}:{port} -> CLOSED (refused)")
        except OSError as err:
            print(f"{TARGET}:{port} -> UNKNOWN ({err})")
