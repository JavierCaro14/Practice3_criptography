import os
import sys
import time
import math
import random
import hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def truncate(digest: bytes, nbits: int) -> int:
    """Extrae los nbits mas significativos del resumen hash (digest) convirtiendolos en un valor entero,
    lo cual es util para evaluar colisiones o preimágenes truncadas de menor espacio de claves.
    """
    return int.from_bytes(digest, "big") >> (len(digest) * 8 - nbits)


def h(data: bytes) -> bytes:
    """Funcion hash base utilizada para las pruebas (SHA-256)."""
    return hashlib.sha256(data).digest()


# ------------------------------------------------------------------ avalancha
def avalanche(trials=2000, msglen=32, seed=20357):
    """Evalúa el efecto avalancha (propiedad de difusión criptográfica):
    voltea un unico bit de la entrada y cuenta cuantos bits cambian en el resumen de salida (digest).
    Un buen hash debe promediar un cambio de 128 bits (la mitad de los 256 bits totales).
    """
    R = random.Random(seed)
    out = []
    for _ in range(trials):
        m = bytes(R.getrandbits(8) for _ in range(msglen))
        i = R.randrange(msglen * 8)
        m2 = bytearray(m)
        m2[i // 8] ^= 1 << (i % 8)
        a, b = h(m), h(bytes(m2))
        out.append(sum(bin(x ^ y).count("1") for x, y in zip(a, b)))
    return out


def histogram(counts, lo=96, hi=160, step=8):
    """Distribuye las cuentas de bits modificados en intervalos (cajas o bins)
    para facilitar su analisis estadistico y representacion en tablas para el informe.
    """
    bins = {}
    for c in counts:
        k = lo + (max(lo, min(hi - 1, c)) - lo) // step * step
        bins[k] = bins.get(k, 0) + 1
    return bins


# ------------------------------------------------------- cota del cumpleanos
def find_collision(nbits: int, limit=1 << 26):
    """Busca una colision real en SHA-256 truncado a nbits probando cadenas secuenciales ("0", "1", "2", ...).
    Es un proceso determinista y permite comprobar experimentally el efecto de la paradoja del cumpleanos.
    Devuelve (cadena_a, cadena_b, numero_de_intentos).
    """
    seen = {}
    for i in range(limit):
        m = str(i).encode()
        t = truncate(h(m), nbits)
        if t in seen:
            return seen[t].decode(), m.decode(), i + 1
        seen[t] = m
    raise RuntimeError(f"sin colision en {limit} intentos")


def birthday_table(widths=(16, 20, 24, 28, 32, 36)):
    """Genera una tabla comparativa midiendo el esfuerzo empirico (intentos) requerido para hallar colisiones
    frente a la prediccion teorica basada en la paradoja del cumpleaños ($O(2^{n/2})$).
    """
    rows = []
    for n in widths:
        t0 = time.time()
        a, b, tried = find_collision(n)
        dt = time.time() - t0
        exp = math.sqrt(math.pi / 2) * 2 ** (n / 2)
        assert truncate(h(a.encode()), n) == truncate(h(b.encode()), n) and a != b
        rows.append(
            {
                "bits": n,
                "a": a,
                "b": b,
                "tried": tried,
                "expected": round(exp),
                "ratio": round(tried / exp, 2),
                "secs": round(dt, 2),
            }
        )
    rows_data = rows
    return rows_data


# ------------------------------------------------------------ preimagen
def find_preimage(target: int, nbits: int, limit=1 << 26):
    """Busca la primera cadena numerica decimal cuyo hash truncado coincida con un valor objetivo (target).
    Simula el coste de encontrar una preimagen ($O(2^n)$).
    """
    for i in range(limit):
        if truncate(h(str(i).encode()), nbits) == target:
            return str(i), i + 1
    raise RuntimeError("sin preimagen")


def preimage_table(widths=(12, 16, 20, 24)):
    """Genera una tabla con los resultados de la busqueda de preimagenes,
    comparando los intentos reales con el valor esperado teoricamente ($2^n$).
    """
    rows = []
    for n in widths:
        target = truncate(h(b"cryptography"), n)
        t0 = time.time()
        s, tried = find_preimage(target, n)
        dt = time.time() - t0
        assert truncate(h(s.encode()), n) == target
        # Cada intento acierta con probabilidad 2^-n (distribucion geometrica de media 2^n).
        # Al realizar una sola busqueda existe alta varianza, lo cual debe reflejarse en las conclusiones.
        rows.append(
            {
                "bits": n,
                "target": target,
                "found": s,
                "tried": tried,
                "expected": 2 ** n,
                "ratio": round(tried / 2 ** n, 2),
                "secs": round(dt, 3),
            }
        )
    return rows


if __name__ == "__main__":
    # Ejecucion de pruebas de verificacion directa al ejecutar el modulo de forma independiente
    av = avalanche(500)
    print(
        f"avalancha: media {sum(av)/len(av):.1f} de 256 bits, "
        f"rango {min(av)}-{max(av)}"
    )
    for r in birthday_table((16, 24)):
        print(
            f'  {r["bits"]:>2} bits: "{r["a"]}" y "{r["b"]}" en {r["tried"]:,} '
            f'intentos (esperado {r["expected"]:,}, x{r["ratio"]})'
        )
    for r in preimage_table((12, 16)):
        print(
            f'  preimagen de {r["bits"]:>2} bits: "{r["found"]}" en '
            f'{r["tried"]:,} intentos (esperado {r["expected"]:,})'
        )
