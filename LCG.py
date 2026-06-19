import hashlib
import secrets
import string
from functools import reduce
from operator import xor

A = 1664525
C = 1013904223
M = 2**32
MASK = M - 1
IV = 0x6C8E9CF5

SEED_ALPHABET = string.digits

def load_plaintext() -> str:
    with open("flag.txt", "r") as f:
        return f.read().strip()

def generate_seed(length: int) -> str:
    return "".join(secrets.choice(SEED_ALPHABET) for _ in range(length))

def generate_keystream(seed: str) -> bytes:
    state = IV
    output = bytearray()

    for index, seed_char in enumerate(seed):
        state = (A * state + C + ord(seed_char) + index) & MASK
        output.append(reduce(xor, state.to_bytes(4, "big")))

    return bytes(output)

def xor_bytes(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))

def main():
    PLAINTEXT = load_plaintext()
    SECRET_SEED = generate_seed(len(PLAINTEXT))

    keystream = generate_keystream(SECRET_SEED)
    ciphertext = xor_bytes(PLAINTEXT.encode("ascii"), keystream)

    verification_input = f"{SECRET_SEED}|{PLAINTEXT}".encode("ascii")
    target_hash = hashlib.sha256(verification_input).hexdigest()

    with open("seed.txt", "w") as f:
        f.write(SECRET_SEED)

    print("==================== PUBLIC DATA ====================")
    print(f"CIPHERTEXT_HEX = {ciphertext.hex()!r}")
    print(f"TARGET_HASH    = {target_hash!r}")
    print("=====================================================")

if __name__ == "__main__":
    main()
