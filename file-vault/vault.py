#!/usr/bin/env python3
import base64, getpass, os, pathlib, sys
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def encrypt_file(filepath: pathlib.Path, password: str) -> None:
    salt = os.urandom(16)
    cipher = Fernet(derive_key(password, salt))
    encrypted = cipher.encrypt(filepath.read_bytes())

    out_path = filepath.with_suffix(filepath.suffix + ".enc")
    out_path.write_bytes(salt + encrypted)
    print(f"[+] Encrypted → {out_path}")


def decrypt_file(filepath: pathlib.Path, password: str) -> None:
    raw = filepath.read_bytes()
    salt, token = raw[:16], raw[16:]
    cipher = Fernet(derive_key(password, salt))

    try:
        decrypted = cipher.decrypt(token)
    except InvalidToken:
        print("[-] Decryption failed: wrong password or corrupted file.")
        return

    out_path = filepath.with_suffix("") if filepath.suffix == ".enc" else filepath.with_name("decrypted_" + filepath.name)
    out_path.write_bytes(decrypted)
    print(f"[+] Decrypted → {out_path}")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("encrypt", "decrypt"):
        print("Usage: python vault.py <encrypt|decrypt> <file_path>")
        sys.exit(1)

    mode, target = sys.argv[1], pathlib.Path(sys.argv[2])
    if not target.is_file():
        print(f"[-] File not found: {target}")
        sys.exit(1)

    pwd = getpass.getpass("Password: ")
    if mode == "encrypt":
        encrypt_file(target, pwd)
    else:
        decrypt_file(target, pwd)