import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hmacref as H
import sha256ref as S


def glue(msglen: int) -> bytes:
    """Calcula el relleno (padding) que SHA-256 anadiria a un mensaje de msglen bytes
    segun el estandar FIPS 180-4 (bit '1' seguido de ceros y la longitud en bits).
    """
    return S.padding(msglen)


def forge(msg: bytes, tag: bytes, keylen: int, suffix: bytes):
    """Realiza el ataque de extension de longitud.
    
    Permite generar una etiqueta valida para un mensaje extendido (msg || relleno || suffix)
    sin conocer el valor de la clave secreta, utilizando unicamente la longitud de la clave
    y el hash original (tag).
    """
    # Total de bytes procesados antes del sufijo (clave + mensaje original + relleno del mensaje original)
    absorbed = keylen + len(msg)
    g = glue(absorbed)
    extended = msg + g + suffix
    
    # Inicializa el estado interno de SHA-256 usando la etiqueta (digest) conocida como vector de inicializacion
    state = S.state_from_digest(tag)
    
    # Continuar el calculo del hash absorbiendo el sufijo, ajustando el contador de bytes absorbidos
    forged = S.sha256(suffix, state=state, already=absorbed + len(g))
    return extended, forged


def attack_without_keylen(msg, tag, suffix, maxlen=64):
    """Ataque cuando la longitud de la clave es desconocida.
    
    Se evalua el ataque iterando sobre un rango probable de longitudes de clave (por defecto de 1 a 64 bytes),
    intentando forjar el mensaje para cada longitud candidata.
    """
    out = []
    for k in range(1, maxlen + 1):
        ext, t = forge(msg, tag, k, suffix)
        out.append((k, ext, t))
    return out


if __name__ == "__main__":
    KEY = b"a-secret-of-some-length"
    MSG = b"user=student&role=guest"
    SUF = b"&role=admin"
    tag = H.naive_mac(KEY, MSG)

    # Prueba 1: Forzando con la longitud de clave conocida
    ext, forged = forge(MSG, tag, len(KEY), SUF)
    real = H.naive_mac(KEY, ext)
    assert forged == real, "la forja no cuadra"
    assert H.naive_verify(KEY, ext, forged)
    print("forja con longitud conocida  OK")
    print(f"  etiqueta original    {tag.hex()}")
    print(f"  etiqueta falsificada {forged.hex()}")
    print(f"  el servidor la acepta: {H.naive_verify(KEY, ext, forged)}")

    # Prueba 2: Sin conocer la longitud exacta, buscando entre las 64 longitudes posibles cual es la correcta
    hits = [
        k
        for k, e, t in attack_without_keylen(MSG, tag, SUF)
        if H.naive_verify(KEY, e, t)
    ]
    assert hits == [len(KEY)], hits
    print(f"sin conocer la longitud: acierta en el intento {hits[0]} de 64  OK")

    # Prueba 3: Demostrar que HMAC es robusto frente a este ataque (el ataque falla)
    htag = H.hmac(KEY, MSG)
    ext2, f2 = forge(MSG, htag, len(KEY), SUF)
    assert f2 != H.hmac(KEY, ext2)
    print("el mismo ataque contra HMAC falla  OK")
