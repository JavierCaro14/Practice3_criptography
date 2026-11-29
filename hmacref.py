import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import sha256ref as S

BLOCK = 64
IPAD, OPAD = 0x36, 0x5C


def naive_mac(key: bytes, msg: bytes) -> bytes:
    """Construccion MAC ingenua H(k || m). 
    Aparentemente intuitiva pero vulnerable a ataques de extension de longitud (ver forge.py).
    """
    return S.sha256(key + msg)


def naive_verify(key: bytes, msg: bytes, tag: bytes) -> bool:
    """Verifica el MAC ingenuo utilizando comparacion en tiempo constante."""
    return compare_digest(naive_mac(key, msg), tag)


def hmac(key: bytes, msg: bytes) -> bytes:
    """Implementacion estandar de HMAC-SHA256 segun la RFC 2104."""
    if len(key) > BLOCK:
        key = S.sha256(key)
    key = key + b"\x00" * (BLOCK - len(key))
    inner = S.sha256(bytes(b ^ IPAD for b in key) + msg)
    return S.sha256(bytes(b ^ OPAD for b in key) + inner)


def compare_digest(a: bytes, b: bytes) -> bool:
    """Comparacion segura en tiempo constante para prevenir ataques de temporizacion (timing attacks).
    Recorre todos los bytes sin retornar antes de tiempo ante la primera diferencia.
    """
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def leaky_compare(a: bytes, b: bytes) -> bool:
    """Version insegura de comparacion (vulnerable a analisis de temporizacion),
    utilizada para ilustrar los riesgos en el apartado D4. 
    Sale inmediatamente en cuanto encuentra el primer byte distinto.
    """
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if x != y:
            return False
    return True


if __name__ == "__main__":
    import hashlib
    import hmac as _h

    # Vectores de prueba oficiales definidos en la RFC 4231 para HMAC-SHA256
    V = [
        (
            b"\x0b" * 20,
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            b"\xaa" * 20,
            b"\xdd" * 50,
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        ),
    ]
    
    # Validar la implementacion propia frente a los vectores RFC 4231 y la libreria nativa de Python
    for k, m, want in V:
        got = hmac(k, m).hex()
        assert got == want, (got, want)
        assert got == _h.new(k, m, hashlib.sha256).hexdigest()
    print(f"HMAC: {len(V)} vectores de la RFC 4231  OK")
    
    # Comprobar el funcionamiento correcto de la funcion de comparacion en tiempo constante
    assert compare_digest(b"abc", b"abc") and not compare_digest(b"abc", b"abd")
    print("comparacion en tiempo constante  OK")
