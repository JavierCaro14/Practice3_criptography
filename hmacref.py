"""HMAC-SHA256 sobre sha256ref, y el MAC ingenuo H(k || m) que se rompe en la
parte C. Solucion del profesor para la Practica 3."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import sha256ref as S

BLOCK = 64
IPAD, OPAD = 0x36, 0x5C


def naive_mac(key: bytes, msg: bytes) -> bytes:
    """H(k || m). Parece razonable y es forjable: ver forge.py."""
    return S.sha256(key + msg)


def naive_verify(key: bytes, msg: bytes, tag: bytes) -> bool:
    return compare_digest(naive_mac(key, msg), tag)


def hmac(key: bytes, msg: bytes) -> bytes:
    """HMAC-SHA256, RFC 2104."""
    if len(key) > BLOCK:
        key = S.sha256(key)
    key = key + b'\x00' * (BLOCK - len(key))
    inner = S.sha256(bytes(b ^ IPAD for b in key) + msg)
    return S.sha256(bytes(b ^ OPAD for b in key) + inner)


def compare_digest(a: bytes, b: bytes) -> bool:
    """Comparacion en tiempo constante: nunca sale antes de tiempo."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def leaky_compare(a: bytes, b: bytes) -> bool:
    """La version mala, para el apartado D4. Sale en la primera diferencia."""
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if x != y:
            return False
    return True


if __name__ == '__main__':
    import hmac as _h, hashlib
    # vectores de la RFC 4231
    V = [(b'\x0b' * 20, b'Hi There',
          'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7'),
         (b'Jefe', b'what do ya want for nothing?',
          '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'),
         (b'\xaa' * 20, b'\xdd' * 50,
          '773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe')]
    for k, m, want in V:
        got = hmac(k, m).hex()
        assert got == want, (got, want)
        assert got == _h.new(k, m, hashlib.sha256).hexdigest()
    print(f'HMAC: {len(V)} vectores de la RFC 4231  OK')
    assert compare_digest(b'abc', b'abc') and not compare_digest(b'abc', b'abd')
    print('comparacion en tiempo constante  OK')
