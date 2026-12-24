#!/opt/homebrew/bin/uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["argon2-cffi==25.1.0"]
# ///
"""Writes Argon2id reference outputs from the C reference library (via argon2-cffi), for the Rust and page code to be checked against."""
import json, sys, hashlib
import argon2
from argon2.low_level import hash_secret_raw, Type
cases = []
def add(name, password, salt_hex, m, t, p):
    out = hash_secret_raw(password.encode("utf-8"), bytes.fromhex(salt_hex), time_cost=t, memory_cost=m, parallelism=p, hash_len=96, type=Type.ID)
    cases.append({"name": name, "password": password, "salt": salt_hex, "m": m, "t": t, "p": p,
                  "enc": out[0:32].hex(), "mac": out[32:64].hex(), "verifier": hashlib.sha256(out[64:96]).hexdigest()})
add("default parameters", "correct horse battery staple", "000102030405060708090a0b0c0d0e0f", 65536, 3, 1)
add("default parameters, second salt", "correct horse battery staple", "ffeeddccbbaa99887766554433221100", 65536, 3, 1)
add("non-ASCII password", "pässwörd-日本語-🐸", "0f0e0d0c0b0a09080706050403020100", 65536, 3, 1)
add("lowest accepted memory", "a new password 9", "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf", 19456, 2, 1)
add("more lanes and passes", "a new password 9", "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf", 32768, 4, 2)
add("empty-looking but valid one-character password", "x", "11111111111111111111111111111111", 19456, 2, 1)
json.dump({"_comment": "Argon2id, version 0x13, 96-byte output split as enc[0:32] mac[32:64] verifier=sha256(out[64:96]); m in KiB. Written by tools/make-argon2-vectors.py with argon2-cffi " + argon2.__version__ + " (the C reference library). Not to be edited by hand.", "cases": cases}, open(sys.argv[1], "w"), indent=1, ensure_ascii=False)
print(len(cases), "cases")
