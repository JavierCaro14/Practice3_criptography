import struct

# Constantes de compresion iniciales de SHA-256 (raices cubicas de los primeros 64 numeros primos)
K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

# Vector de inicializacion estandar (IV) de SHA-256 (raices cuadradas de los primeros 8 numeros primos)
IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

M = 0xFFFFFFFF
# Funcion auxiliar para desplazamiento ciclico a la derecha (rotacion de bits)
rr = lambda x, n: ((x >> n) | (x << (32 - n))) & M


def compress(state, block):
    """Funcion de compresion de SHA-256: procesa un bloque de 64 bytes
    actualizando el vector de estado interno de 8 registros de 32 bits.
    """
    w = list(struct.unpack('>16I', block))
    for i in range(16, 64):
        s0 = rr(w[i-15], 7) ^ rr(w[i-15], 18) ^ (w[i-15] >> 3)
        s1 = rr(w[i-2], 17) ^ rr(w[i-2], 19) ^ (w[i-2] >> 10)
        w.append((w[i-16] + s0 + w[i-7] + s1) & M)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        S1 = rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = (h + S1 + ch + K[i] + w[i]) & M
        S0 = rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & M
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M, c, b, a, (t1 + t2) & M
    return [(x + y) & M for x, y in zip(state, [a, b, c, d, e, f, g, h])]


def padding(msglen):
    """Calcula el relleno (padding) que SHA-256 anade a un mensaje de msglen bytes
    segun FIPS 180-4 (bit '1' seguido de ceros y la longitud total en bits en formato big-endian de 8 bytes).
    """
    pad = b'\x80' + b'\x00' * ((55 - msglen) % 64) + struct.pack('>Q', msglen * 8)
    return pad


def sha256(data, state=None, already=0):
    """Calcula el hash SHA-256 de los datos de entrada. 
    Permite inicializar con un estado personalizado (state) y especificar los bytes ya absorbidos previamente (already),
    lo cual habilita la ejecucion de ataques de extension de longitud al reanudar el calculo hash desde un digest previo.
    """
    st = list(state) if state else list(IV)
    msg = data + padding(already + len(data))
    for i in range(0, len(msg), 64):
        st = compress(st, msg[i:i+64])
    return b''.join(struct.pack('>I', x) for x in st)


def state_from_digest(dg):
    """Convierte una etiqueta (digest) binaria de 32 bytes en una lista de 8 enteros de 32 bits
    para ser utilizada como estado interno inicial (state) en la funcion sha256.
    """
    return list(struct.unpack('>8I', dg))
