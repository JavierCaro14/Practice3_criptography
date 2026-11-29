"""Almacenamiento de contrasenas: ataque de diccionario, sal y hash lento.
Solucion del profesor, Practica 3 parte D."""
import os, sys, time, hashlib, random
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# diccionario reproducible: las contrasenas mas usadas mas relleno generado
TOP = ['123456', 'password', '123456789', 'qwerty', 'abc123', 'letmein',
       'monkey', 'dragon', 'football', 'iloveyou', 'admin', 'welcome',
       'sunshine', 'princess', 'baseball', 'shadow', 'master', 'trustno1']


def make_dictionary(n=200_000, seed=20357):
    """Diccionario determinista de n candidatos, con las comunes al principio."""
    R = random.Random(seed)
    words = list(TOP)
    alpha = 'abcdefghijklmnopqrstuvwxyz'
    while len(words) < n:
        L = R.randint(5, 8)
        words.append(''.join(R.choice(alpha) for _ in range(L)))
    return words[:n]


def make_database(users, dictionary, salted, seed=7):
    """Base de datos filtrada: (usuario, sal, hash). salted=False -> sal vacia."""
    R = random.Random(seed)
    rows = []
    for u in range(users):
        pwd = R.choice(dictionary[:5000]).encode()
        salt = os.urandom(8) if salted else b''
        rows.append((f'user{u:04d}', salt,
                     hashlib.sha256(salt + pwd).hexdigest(), pwd.decode()))
    return rows


# --------------------------------------------------------------- sin sal
def crack_unsalted(rows, dictionary):
    """Una sola pasada del diccionario sirve para toda la base de datos."""
    t0 = time.time()
    table = {}
    for w in dictionary:
        table[hashlib.sha256(w.encode()).hexdigest()] = w
    hashes = len(dictionary)
    found = [(u, table[hh]) for u, s, hh, _ in rows if hh in table]
    return {'found': len(found), 'of': len(rows), 'hashes': hashes,
            'secs': round(time.time() - t0, 2)}


# --------------------------------------------------------------- con sal
def crack_salted(rows, dictionary, budget=None):
    """Con sal hay que rehacer el diccionario por usuario."""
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
    return {'found': found, 'of': len(rows), 'hashes': hashes,
            'secs': round(time.time() - t0, 2)}


# ----------------------------------------------------------- hash lento
def sha_rate(seconds=1.0):
    """Hashes de SHA-256 por segundo en esta maquina."""
    pwd = b'correct horse battery staple'
    t0 = time.time(); n = 0
    while time.time() - t0 < seconds:
        for _ in range(2000):
            hashlib.sha256(pwd).digest()
        n += 2000
    return int(n / (time.time() - t0))


def calibrate_pbkdf2(target_ms=250, probe=50_000):
    """Iteraciones que hacen que una verificacion tarde target_ms."""
    pwd, salt = b'correct horse battery staple', b'0123456789abcdef'
    t0 = time.time()
    hashlib.pbkdf2_hmac('sha256', pwd, salt, probe)
    per_iter = (time.time() - t0) / probe
    iters = int(target_ms / 1000 / per_iter)
    t0 = time.time()
    hashlib.pbkdf2_hmac('sha256', pwd, salt, iters)
    actual = (time.time() - t0) * 1000
    return {'target_ms': target_ms, 'iterations': iters,
            'measured_ms': round(actual, 1)}


def scrypt_cost(n_log2=14):
    pwd, salt = b'correct horse battery staple', b'0123456789abcdef'
    t0 = time.time()
    hashlib.scrypt(pwd, salt=salt, n=2 ** n_log2, r=8, p=1, dklen=32,
                   maxmem=256 * 1024 * 1024)
    return round((time.time() - t0) * 1000, 1)


if __name__ == '__main__':
    d = make_dictionary(50_000)
    rows = make_database(200, d, salted=False)
    print('sin sal: ', crack_unsalted(rows, d))
    rows_s = make_database(200, d, salted=True)
    print('con sal: ', crack_salted(rows_s[:5], d))
    print('tasa SHA-256:', f'{sha_rate(0.5):,}/s')
    print('PBKDF2:', calibrate_pbkdf2(250, 20_000))
    print('scrypt N=2^14:', scrypt_cost(), 'ms')
