"""Mediciones sobre la funcion hash: avalancha, cota del cumpleanos y coste de
preimagen. Solucion del profesor, Practica 3 parte B."""
import os, sys, time, math, random, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def truncate(digest: bytes, nbits: int) -> int:
    """Los nbits mas significativos del digest, como entero."""
    return int.from_bytes(digest, 'big') >> (len(digest) * 8 - nbits)


def h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# ------------------------------------------------------------------ avalancha
def avalanche(trials=2000, msglen=32, seed=20357):
    """Voltea un bit de la entrada y cuenta los bits de salida que cambian."""
    R = random.Random(seed)
    out = []
    for _ in range(trials):
        m = bytes(R.getrandbits(8) for _ in range(msglen))
        i = R.randrange(msglen * 8)
        m2 = bytearray(m); m2[i // 8] ^= 1 << (i % 8)
        a, b = h(m), h(bytes(m2))
        out.append(sum(bin(x ^ y).count('1') for x, y in zip(a, b)))
    return out


def histogram(counts, lo=96, hi=160, step=8):
    """Reparte las cuentas en cajas, para la tabla del informe."""
    bins = {}
    for c in counts:
        k = lo + (max(lo, min(hi - 1, c)) - lo) // step * step
        bins[k] = bins.get(k, 0) + 1
    return bins


# ------------------------------------------------------- cota del cumpleanos
def find_collision(nbits: int, limit=1 << 26):
    """Colision real en SHA-256 truncado: hashea "0", "1", "2", ... y guarda.

    Devuelve (a, b, intentos). Determinista: la misma entrada da lo mismo.
    """
    seen = {}
    for i in range(limit):
        m = str(i).encode()
        t = truncate(h(m), nbits)
        if t in seen:
            return seen[t].decode(), m.decode(), i + 1
        seen[t] = m
    raise RuntimeError(f'sin colision en {limit} intentos')


def birthday_table(widths=(16, 20, 24, 28, 32, 36)):
    rows = []
    for n in widths:
        t0 = time.time()
        a, b, tried = find_collision(n)
        dt = time.time() - t0
        exp = math.sqrt(math.pi / 2) * 2 ** (n / 2)
        assert truncate(h(a.encode()), n) == truncate(h(b.encode()), n) and a != b
        rows.append({'bits': n, 'a': a, 'b': b, 'tried': tried,
                     'expected': round(exp), 'ratio': round(tried / exp, 2),
                     'secs': round(dt, 2)})
    return rows


# ------------------------------------------------------------ preimagen
def find_preimage(target: int, nbits: int, limit=1 << 26):
    """Primera cadena decimal cuyo hash truncado vale target."""
    for i in range(limit):
        if truncate(h(str(i).encode()), nbits) == target:
            return str(i), i + 1
    raise RuntimeError('sin preimagen')


def preimage_table(widths=(12, 16, 20, 24)):
    rows = []
    for n in widths:
        target = truncate(h(b'cryptography'), n)
        t0 = time.time()
        s, tried = find_preimage(target, n)
        dt = time.time() - t0
        assert truncate(h(s.encode()), n) == target
        # cada intento acierta con probabilidad 2^-n, asi que el numero de
        # intentos es geometrico de media 2^n. Una sola busqueda tiene mucha
        # varianza: el informe debe decirlo.
        rows.append({'bits': n, 'target': target, 'found': s, 'tried': tried,
                     'expected': 2 ** n, 'ratio': round(tried / 2 ** n, 2),
                     'secs': round(dt, 3)})
    return rows


if __name__ == '__main__':
    av = avalanche(500)
    print(f'avalancha: media {sum(av)/len(av):.1f} de 256 bits, '
          f'rango {min(av)}-{max(av)}')
    for r in birthday_table((16, 24)):
        print(f'  {r["bits"]:>2} bits: "{r["a"]}" y "{r["b"]}" en {r["tried"]:,} '
              f'intentos (esperado {r["expected"]:,}, x{r["ratio"]})')
    for r in preimage_table((12, 16)):
        print(f'  preimagen de {r["bits"]:>2} bits: "{r["found"]}" en '
              f'{r["tried"]:,} intentos (esperado {r["expected"]:,})')
