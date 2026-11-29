import os
import sys
import json
import time
import math
import hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import sha256ref as S
import hmacref as H
import forge as Fg
import measure as M
import passwords as P

V = {}
print("=" * 64)
print("0. Verificacion de la implementacion propia frente a hashlib")
print("=" * 64)

# Comprobacion de correctitud del hash SHA-256 propio con multiples vectores de prueba
for probe in (
    b"",
    b"abc",
    b"The quick brown fox jumps over the lazy dog",
    bytes(range(256)),
    b"x" * 1000,
):
    assert S.sha256(probe).hex() == hashlib.sha256(probe).hexdigest()
print("  SHA-256 propio == hashlib en 5 vectores  OK")

# ---------------------------------------------------------------- A: relleno
print()
print("=" * 64)
print("A1. Calculo y almacenamiento del relleno publicado (Padding FIPS 180-4)")
print("=" * 64)
V["pad"] = []
for L in (0, 3, 55, 56, 63, 64, 119, 1000):
    pb = S.padding(L)
    assert (L + len(pb)) % 64 == 0
    V["pad"].append(
        {
            "len": L,
            "pad": len(pb),
            "blocks": (L + len(pb)) // 64,
            "first": f"{pb[0]:02x}",
            "last8": pb[-8:].hex(),
        }
    )
    print(
        f"  {L:>5} bytes -> {len(pb):>2} de relleno, "
        f"{(L+len(pb))//64:>2} bloques, cola {pb[-8:].hex()}"
    )

print()
print("=" * 64)
print("A2. Hashes publicados para cadenas estandar")
print("=" * 64)
V["hashes"] = []
for t in (
    "",
    "abc",
    "cryptography",
    "Cryptography",
    "The quick brown fox jumps over the lazy dog",
):
    d = hashlib.sha256(t.encode()).hexdigest()
    assert d == S.sha256(t.encode()).hex()
    V["hashes"].append({"in": t, "out": d})
    print(f"  {t[:34]!r:38} {d[:32]}...")

print()
print("=" * 64)
print("A3. Demostracion de estado ajustable (resumible)")
print("=" * 64)
base = b"the first part"
st = S.state_from_digest(S.sha256(base))
cont = S.sha256(
    b"and the rest", state=st, already=len(base) + len(S.padding(len(base)))
)
direct = S.sha256(base + S.padding(len(base)) + b"and the rest")
assert cont == direct
V["a3"] = {
    "base": base.decode(),
    "base_hash": S.sha256(base).hex(),
    "suffix": "and the rest",
    "glue": len(S.padding(len(base))),
    "result": cont.hex(),
}
print(f'  H("{base.decode()}") = {V["a3"]["base_hash"][:32]}...')
print(f'  continuando desde ese estado: {cont.hex()[:32]}...  (coincide)')

# ---------------------------------------------------------------- HMAC
print()
print("=" * 64)
print("B. HMAC, verificacion de vectores de la RFC 4231")
print("=" * 64)
import hmac as _h

V["hmac"] = []
for k, m, label in (
    (b"\x0b" * 20, b"Hi There", "RFC 4231 case 1"),
    (b"Jefe", b"what do ya want for nothing?", "RFC 4231 case 2"),
    (b"secret", b"user=student&role=guest", "course value"),
):
    got = H.hmac(k, m).hex()
    assert got == _h.new(k, m, hashlib.sha256).hexdigest()
    V["hmac"].append(
        {
            "key": k.decode("latin1") if k != b"\x0b" * 20 else "0x0b x20",
            "msg": m.decode(),
            "out": got,
            "label": label,
        }
    )
    print(f"  {label:16} {got[:40]}...")

# ---------------------------------------------------------------- C: reto
print()
print("=" * 64)
print("C. Generacion del reto de extension de longitud")
print("=" * 64)
KEY = b"telecomunicaciones"  # 18 bytes, clave secreta no publicada
MSG = b"user=student&role=guest&expires=2026-12-31"
SUF = b"&role=admin"
tag = H.naive_mac(KEY, MSG)
ext, forged = Fg.forge(MSG, tag, len(KEY), SUF)
assert H.naive_verify(KEY, ext, forged)
V["challenge"] = {
    "msg": MSG.decode(),
    "tag": tag.hex(),
    "keylen": len(KEY),
    "suffix": SUF.decode(),
    "glue": len(S.padding(len(KEY) + len(MSG))),
    "ext_hex": ext.hex(),
    "ext_len": len(ext),
    "forged
