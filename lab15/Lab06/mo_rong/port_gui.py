from os import getenv
import socket
import tkinter as tk

PORT = int(getenv("LAB6_PORT", "8080"))
TARGET = "127.0.0.1"


def scan():
    output.delete("1.0", tk.END)
    for port in [80, 443, PORT]:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(3)
            try:
                sock.connect((TARGET, port))
                status = "OPEN"
            except ConnectionRefusedError:
                status = "CLOSED (refused)"
            except OSError as err:
                status = f"UNKNOWN ({err})"
            output.insert(tk.END, f"{TARGET}:{port} -> {status}\n")


root = tk.Tk()
root.title("Lab 6 - Port Scanner")
tk.Button(root, text="Quet", command=scan, width=14).pack(pady=8)
output = tk.Text(root, width=42, height=8)
output.pack(padx=12, pady=(0, 12))
root.mainloop()
