import os
import sys
import time
import hashlib
import random

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# Diccionario reproducible: contraseñas reales mas comunes utilizadas como base para pruebas de fuerza bruta
TOP = [
    '123456', 'password', '123456789', 'qwerty', 'abc123', 'letmein',
    'monkey', 'dragon', 'football', 'iloveyou', 'admin', 'welcome',
    'sunshine', 'princess', 'baseball', 'shadow', 'master', 'trustno1'
]


def make_dictionary(n=200_000, seed=20357):
    """Genera un diccionario determinista de n candidatos a contraseña,
    anteponiendo las contraseñas mas comunes del listado base.
    """
    R = random.Random(seed)
    words = list(TOP)
    alpha = 'abcdefghijklmnopqrstuvwxyz'
    while len(words) < n:
        L = R.randint(5, 8)
        words.append(''.join(R.choice(alpha) for _ in range(L)))
    return words[:n]


def make_database(users, dictionary, salted, seed=7):
    """Simula una base de datos de usuarios almacenando pares de credenciales:
    devuelve una lista de tuplas (usuario, sal, hash, contraseña_en_texto_plano).
    Si salted=False, la sal se establece como un valor vacio.
    """
    R = random.Random(seed)
    rows = []
    for u in range(users):
        pwd = R.choice(dictionary[:5000]).encode()
        salt = os.urandom(8) if salted else b''
        rows.append((
            f'user{u:04d}',
            salt,
            hashlib.sha256(salt + pwd).hexdigest(),
            pwd.decode()
        ))
    return rows


# --------------------------------------------------------------- sin sal
def crack_unsalted(rows, dictionary):
    """Ataque de diccionario contra contraseñas almacenadas SIN sal.
    Permite realizar un precalculo: una sola pasada del diccionario sirve para descifrar
    toda la base de datos de forma masiva construyendo una tabla hash inversa.
    """
    t0 = time.time()
    table = {}
    for w in dictionary:
        table[hashlib.sha256(w.encode()).hexdigest()] = w
    hashes = len(dictionary)
    found = [(u, table[hh]) for u, s, hh, _ in rows if hh in table]
    return {
        'found': len(found),
        'of': len(rows),
        'hashes': hashes,
        'secs': round(time.time() - t0, 2)
    }


# --------------------------------------------------------------- con sal
def crack_salted(rows, dictionary, budget=None):
    """Ataque de diccionario contra contraseñas almacenadas CON sal unica por usuario.
    Al utilizar una sal diferente por cada cuenta, las tablas precalculadas (rainbow tables) quedan neutralizadas,
    obligando al atacante a recalcular el hash de todo el diccionario para cada usuario de forma independiente.
    """
    t0 = time.time()
    hashes = 0
    found = 0
    for u, salt, hh, _ in rows:
        for w in dictionary:
            hashes += 1
            if hashlib.sha256(salt + w.encode()).hexdigest() == hh:
                found += 1
                break
            if budget and hashes >= budget:
                break
        if budget and hashes >= budget:
            break
    return {
        'found': found,
        'of': len(rows),
        'hashes': hashes,
        'secs': round(time.time() - t0, 2)
    }


# ----------------------------------------------------------- hash lento
def sha_rate(seconds=1.0):
    """Mide la tasa de rendimiento (hashes de SHA-256 por segundo) en la maquina local,
    evidenciando cuan rapido puede operar un atacante con funciones hash rapidas no diseñadas para almacenamiento de claves.
    """
    pwd = b'correct horse battery staple'
    t0 = time.time()
    n = 0
    while time.time() - t0 < seconds:
        for _ in range(2000):
            hashlib.sha256(pwd).digest()
        n += 2000
    return int(n / (time.time() - t0))


def calibrate_pbkdf2(target_ms=250, probe=50_000):
    """Calibra el numero de iteraciones necesarias en PBKDF2-HMAC-SHA256
    para que una operacion de verificacion tome un tiempo objetivo (por defecto 250 ms),
    aumentando intencionalmente el coste computacional para frenar ataques de fuerza bruta.
    """
    pwd, salt = b'correct horse battery staple', b'0123456789abcdef'
    t0 = time.time()
    hashlib.pbkdf2_hmac('sha256', pwd, salt, probe)
    per_iter = (time.time() - t0) / probe
    iters = int(target_ms / 1000 / per_iter)
    t0 = time.time()
    hashlib.pbkdf2_hmac('sha256', pwd, salt, iters)
    actual = (time.time() - t0) * 1000
    return {
        'target_ms': target_ms,
        'iterations': iters,
        'measured_ms': round(actual, 1)
    }


def scrypt_cost(n_log2=14):
    """Mide el tiempo de ejecucion de scrypt, una funcion de derivacion de claves resistente a hardware ASIC/GPU
    mediante el uso intensivo de memoria (memory-hard function).
    """
    pwd, salt = b'correct horse battery staple', b'0123456789abcdef'
    t0 = time.time()
    hashlib.scrypt(
        pwd, salt=salt, n=2 ** n_log2, r=8, p=1, dklen=32,
        maxmem=256 * 1024 * 1024
    )
    return round((time.time() - t0) * 1000, 1)


if __name__ == '__main__':
    # Pruebas de funcionamiento y calibracion al ejecutar el modulo de forma independiente
    d = make_dictionary(50_000)
    rows = make_database(200, d, salted=False)
    print('sin sal: ', crack_unsalted(rows, d))
    rows_s = make_database(200, d, salted=True)
    print('con sal: ', crack_salted(rows_s[:5], d))
    print('tasa SHA-256:', f'{sha_rate(0.5):,}/s')
    print('PBKDF2:', calibrate_pbkdf2(250, 20_000))
    print('scrypt N=2^14:', scrypt_cost(), 'ms')
