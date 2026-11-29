"""Extension de longitud contra H(k || m). Solucion del profesor, Practica 3 parte C.

El atacante conoce el mensaje, su etiqueta y la LONGITUD de la clave. No la clave."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import sha256ref as S
import hmacref as H


def glue(msglen: int) -> bytes:
    """El relleno que SHA-256 anadiria a un mensaje de msglen bytes."""
    return S.padding(msglen)


def forge(msg: bytes, tag: bytes, keylen: int, suffix: bytes):
    """Devuelve (mensaje_extendido, etiqueta_falsificada) sin tocar la clave.

    mensaje_extendido es lo que el servidor vera: msg || relleno || suffix.
    """
    absorbed = keylen + len(msg)
    g = glue(absorbed)
    extended = msg + g + suffix
    state = S.state_from_digest(tag)
    forged = S.sha256(suffix, state=state, already=absorbed + len(g))
    return extended, forged


def attack_without_keylen(msg, tag, suffix, maxlen=64):
    """Si no se conoce la longitud de la clave, se prueban todas."""
    out = []
    for k in range(1, maxlen + 1):
        ext, t = forge(msg, tag, k, suffix)
        out.append((k, ext, t))
    return out


if __name__ == '__main__':
    KEY = b'a-secret-of-some-length'
    MSG = b'user=student&role=guest'
    SUF = b'&role=admin'
    tag = H.naive_mac(KEY, MSG)

    ext, forged = forge(MSG, tag, len(KEY), SUF)
    real = H.naive_mac(KEY, ext)
    assert forged == real, 'la forja no cuadra'
    assert H.naive_verify(KEY, ext, forged)
    print('forja con longitud conocida  OK')
    print(f'  etiqueta original    {tag.hex()}')
    print(f'  etiqueta falsificada {forged.hex()}')
    print(f'  el servidor la acepta: {H.naive_verify(KEY, ext, forged)}')

    # sin saber la longitud: una de las 64 cuela
    hits = [k for k, e, t in attack_without_keylen(MSG, tag, SUF)
            if H.naive_verify(KEY, e, t)]
    assert hits == [len(KEY)], hits
    print(f'sin conocer la longitud: acierta en el intento {hits[0]} de 64  OK')

    # HMAC no se deja
    htag = H.hmac(KEY, MSG)
    ext2, f2 = forge(MSG, htag, len(KEY), SUF)
    assert f2 != H.hmac(KEY, ext2)
    print('el mismo ataque contra HMAC falla  OK')
