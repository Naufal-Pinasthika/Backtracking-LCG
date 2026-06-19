import hashlib
import time
import string

A = 1664525
C = 1013904223
M = 2**32
MASK = M - 1
IV = 0x6C8E9CF5

CIPHERTEXT = bytes.fromhex("155bb9161f4c87abaaeb772dff3a8b377532971b7858dbc3d284607c709ae1e1e7ad2e7ca9")

TARGET_HASH = "c9d8c2db361ef8c9bcffa32b457e7eb763cb42815207a9edd21b26116f23cf38"

SEED_ALPHABET = string.digits
PREFIX = "STIMA{"
INNER_CHARSET = set("abcdefghijklmnopqrstuvwxyz0123456789_")

nodes_explored = 0
branches_pruned = 0
complete_candidates = 0

def get_key_byte(state: int) -> int:
    return (
        state
        ^ (state >> 8)
        ^ (state >> 16)
        ^ (state >> 24)
    ) & 0xFF

def valid_plaintext_character(position: int, character: str) -> bool:
    message_length = len(CIPHERTEXT)

    if position < len(PREFIX):
        return character == PREFIX[position]

    if position == message_length - 1:
        return character == "}"

    return character in INNER_CHARSET

def verify(seed: str, plaintext: str) -> bool:
    candidate = f"{seed}|{plaintext}".encode("ascii")
    return hashlib.sha256(candidate).hexdigest() == TARGET_HASH

def backtrack(
    position: int,
    state: int,
    seed_prefix: list[str],
    plaintext_prefix: list[str]
) -> tuple[str, str] | None:

    global nodes_explored
    global branches_pruned
    global complete_candidates

    nodes_explored += 1

    if position == len(CIPHERTEXT):
        complete_candidates += 1

        seed = "".join(seed_prefix)
        plaintext = "".join(plaintext_prefix)

        if verify(seed, plaintext):
            return seed, plaintext

        return None

    for seed_char in SEED_ALPHABET:
        next_state = (
            A * state
            + C
            + ord(seed_char)
            + position
        ) & MASK

        key_byte = get_key_byte(next_state)
        plain_byte = CIPHERTEXT[position] ^ key_byte

        if not 32 <= plain_byte <= 126:
            branches_pruned += 1
            continue

        plain_char = chr(plain_byte)

        if not valid_plaintext_character(position, plain_char):
            branches_pruned += 1
            continue

        seed_prefix.append(seed_char)
        plaintext_prefix.append(plain_char)

        result = backtrack(
            position + 1,
            next_state,
            seed_prefix,
            plaintext_prefix
        )

        if result is not None:
            return result

        seed_prefix.pop()
        plaintext_prefix.pop()

    return None

def main():
    print("[*] Launching Structural Backtracking Attack...")

    start = time.perf_counter()
    result = backtrack(0, IV, [], [])
    elapsed = time.perf_counter() - start

    if result:
        print("\n[+] SUCCESS: Target Seed Recovered!")
        print(f"    Recovered Seed      : {result[0]}")
        print(f"    Deciphered Plaintext: {result[1]}")
    else:
        print("\n[-] FAILURE: No valid solution found.")

    print("\n=== COMPUTATIONAL METRICS ===")
    print(f"Nodes Explored      : {nodes_explored}")
    print(f"Branches Pruned     : {branches_pruned}")
    print(f"Complete Candidates : {complete_candidates}")
    print(f"Total Runtime       : {elapsed:.6f} seconds")

if __name__ == "__main__":
    main()