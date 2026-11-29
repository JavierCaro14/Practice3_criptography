"""Produce TODOS los valores publicados de la Practica 3 y las tablas medidas
de la guia de correccion. Escribe p3_values.json. Semillas fijas."""
import os, sys, json, time, math, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import sha256ref as S
import hmacref as H
import forge as Fg
import measure as M
import passwords as P

V = {}
print('=' * 64); print('0. la implementacion propia contra hashlib'); print('=' * 64)
for probe in (b'', b'abc', b'The quick brown fox jumps over the lazy dog',
              bytes(range(256)), b'x' * 1000):
    assert S.sha256(probe).hex() == hashlib.sha256(probe).hexdigest()
print('  SHA-256 propio == hashlib en 5 vectores  OK')

# ---------------------------------------------------------------- A: relleno
print(); print('=' * 64); print('A1. relleno publicado'); print('=' * 64)
V['pad'] = []
for L in (0, 3, 55, 56, 63, 64, 119, 1000):
    pb = S.padding(L)
    assert (L + len(pb)) % 64 == 0
    V['pad'].append({'len': L, 'pad': len(pb), 'blocks': (L + len(pb)) // 64,
                     'first': f'{pb[0]:02x}', 'last8': pb[-8:].hex()})
    print(f'  {L:>5} bytes -> {len(pb):>2} de relleno, '
          f'{(L+len(pb))//64:>2} bloques, cola {pb[-8:].hex()}')

print(); print('=' * 64); print('A2. hashes publicados'); print('=' * 64)
V['hashes'] = []
for t in ('', 'abc', 'cryptography', 'Cryptography',
          'The quick brown fox jumps over the lazy dog'):
    d = hashlib.sha256(t.encode()).hexdigest()
    assert d == S.sha256(t.encode()).hex()
    V['hashes'].append({'in': t, 'out': d})
    print(f'  {t[:34]!r:38} {d[:32]}...')

print(); print('=' * 64); print('A3. estado ajustable'); print('=' * 64)
base = b'the first part'
st = S.state_from_digest(S.sha256(base))
cont = S.sha256(b'and the rest', state=st,
                already=len(base) + len(S.padding(len(base))))
direct = S.sha256(base + S.padding(len(base)) + b'and the rest')
assert cont == direct
V['a3'] = {'base': base.decode(), 'base_hash': S.sha256(base).hex(),
           'suffix': 'and the rest', 'glue': len(S.padding(len(base))),
           'result': cont.hex()}
print(f'  H("{base.decode()}") = {V["a3"]["base_hash"][:32]}...')
print(f'  continuando desde ese estado: {cont.hex()[:32]}...  (coincide)')

# ---------------------------------------------------------------- HMAC
print(); print('=' * 64); print('B. HMAC, vectores de la RFC 4231'); print('=' * 64)
import hmac as _h
V['hmac'] = []
for k, m, label in ((b'\x0b' * 20, b'Hi There', 'RFC 4231 case 1'),
                    (b'Jefe', b'what do ya want for nothing?', 'RFC 4231 case 2'),
                    (b'secret', b'user=student&role=guest', 'course value')):
    got = H.hmac(k, m).hex()
    assert got == _h.new(k, m, hashlib.sha256).hexdigest()
    V['hmac'].append({'key': k.decode('latin1') if k != b'\x0b' * 20 else '0x0b x20',
                      'msg': m.decode(), 'out': got, 'label': label})
    print(f'  {label:16} {got[:40]}...')

# ---------------------------------------------------------------- C: reto
print(); print('=' * 64); print('C. el reto de extension de longitud'); print('=' * 64)
KEY = b'telecomunicaciones'          # 18 bytes, NO se publica
MSG = b'user=student&role=guest&expires=2026-12-31'
SUF = b'&role=admin'
tag = H.naive_mac(KEY, MSG)
ext, forged = Fg.forge(MSG, tag, len(KEY), SUF)
assert H.naive_verify(KEY, ext, forged)
V['challenge'] = {
    'msg': MSG.decode(), 'tag': tag.hex(), 'keylen': len(KEY),
    'suffix': SUF.decode(),
    'glue': len(S.padding(len(KEY) + len(MSG))),
    'ext_hex': ext.hex(), 'ext_len': len(ext), 'forged': forged.hex(),
    'key': KEY.decode()}
print(f'  mensaje  {MSG.decode()}')
print(f'  etiqueta {tag.hex()}')
print(f'  longitud de clave publicada: {len(KEY)} bytes')
print(f'  -> relleno pegamento {V["challenge"]["glue"]} bytes, '
      f'mensaje extendido {len(ext)} bytes')
print(f'  -> etiqueta falsificada {forged.hex()}')
# y HMAC resiste
htag = H.hmac(KEY, MSG)
e2, f2 = Fg.forge(MSG, htag, len(KEY), SUF)
assert f2 != H.hmac(KEY, e2)
V['challenge']['hmac_tag'] = htag.hex()
print(f'  con HMAC la misma forja falla  OK')

# ---------------------------------------------------------------- D: claves
print(); print('=' * 64); print('D. hashes de contrasenas publicados'); print('=' * 64)
# OJO: ninguna de estas puede aparecer en claro en el enunciado. La ilustracion
# de la sal del apartado D2 usa "123456", asi que esa NO puede estar aqui.
# ni "password" ni "admin": son palabras corrientes en un enunciado sobre
# contrasenas, asi que aparecerian solas y la comprobacion de filtracion no
# podria distinguirlas del secreto
CRACK = ['football', 'sunshine', 'trustno1', 'dragon', 'iloveyou',
         'qwerty', 'monkey', 'letmein']
_D2_ILLUSTRATION = '123456'
assert _D2_ILLUSTRATION not in CRACK, 'una de las ocho viene regalada en D2'
V['crackme'] = [{'hash': hashlib.sha256(w.encode()).hexdigest(), 'pwd': w}
                for w in CRACK]
for r in V['crackme']:
    print(f'  {r["hash"]}  ({r["pwd"]})')
# dos usuarios con la misma contrasena, sin sal
V['same'] = {'pwd': '123456',
             'hash': hashlib.sha256(b'123456').hexdigest()}
s1, s2 = bytes.fromhex('a3f1c0d94e2b7865'), bytes.fromhex('7b2e4f81cc09a512')
V['salted'] = {'s1': s1.hex(), 's2': s2.hex(),
               'h1': hashlib.sha256(s1 + b'123456').hexdigest(),
               'h2': hashlib.sha256(s2 + b'123456').hexdigest()}
assert V['salted']['h1'] != V['salted']['h2']
print(f'  misma contrasena, dos sales -> {V["salted"]["h1"][:24]}... y '
      f'{V["salted"]["h2"][:24]}...')

# ================================================================ MEDICIONES
print(); print('=' * 64); print('MEDIDAS para la guia de correccion'); print('=' * 64)
t0 = time.time()
av = M.avalanche(2000)
V['avalanche'] = {'trials': 2000, 'mean': round(sum(av) / len(av), 1),
                  'pct': round(sum(av) / len(av) / 256 * 100, 1),
                  'min': min(av), 'max': max(av),
                  'hist': {str(k): v for k, v in sorted(M.histogram(av).items())}}
print(f'  avalancha: media {V["avalanche"]["mean"]} ({V["avalanche"]["pct"]} %), '
      f'rango {min(av)}-{max(av)}')
for k, v in sorted(M.histogram(av).items()):
    print(f'    {k:>3}-{k+7:<3} {"#" * (v * 40 // len(av))} {v}')

V['birthday'] = M.birthday_table((16, 20, 24, 28, 32, 36))
print('  cota del cumpleanos:')
for r in V['birthday']:
    print(f'    {r["bits"]:>2} bits: "{r["a"]}" y "{r["b"]}"  {r["tried"]:>9,} '
          f'intentos, esperado {r["expected"]:>9,}, x{r["ratio"]:<5} {r["secs"]}s')
rat = [r['ratio'] for r in V['birthday']]
V['ratio_mean'] = round(sum(rat) / len(rat), 2)
# pendiente ajustada: log2(intentos) contra bits
xs = [r['bits'] for r in V['birthday']]
ys = [math.log2(r['tried']) for r in V['birthday']]
mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)
V['slope'] = round(slope, 3)
print(f'    media de los cocientes {V["ratio_mean"]}, pendiente ajustada '
      f'{slope:.3f} bits de trabajo por bit de salida (la teoria dice 0.5)')

V['preimage'] = M.preimage_table((12, 16, 20, 24))
print('  preimagen:')
for r in V['preimage']:
    print(f'    {r["bits"]:>2} bits: {r["tried"]:>9,} intentos, '
          f'esperado {r["expected"]:>9,}')

print('  contrasenas:')
D = P.make_dictionary(200_000)
rows_u = P.make_database(500, D, salted=False)
res_u = P.crack_unsalted(rows_u, D)
V['crack_unsalted'] = res_u
print(f'    sin sal: {res_u["found"]}/{res_u["of"]} en {res_u["hashes"]:,} '
      f'hashes ({res_u["secs"]} s)')
rows_s = P.make_database(500, D, salted=True)
res_s = P.crack_salted(rows_s[:20], D)
V['crack_salted'] = res_s
print(f'    con sal: {res_s["found"]}/{res_s["of"]} en {res_s["hashes"]:,} '
      f'hashes ({res_s["secs"]} s)')
# el coste estructural: sin sal el diccionario se hashea UNA vez para toda la
# base de datos; con sal, una vez POR USUARIO. El factor es el numero de
# usuarios, no la posicion media del acierto que mide el bucle con salida
# temprana.
V['salt_factor'] = res_u['of']
V['salt_worst'] = res_u['of'] * len(D)
V['salted_avg_pos'] = round(res_s['hashes'] / res_s['of'])
print(f'    sin sal son {len(D):,} hashes para los {res_u["of"]} usuarios')
print(f'    con sal son hasta {len(D):,} por usuario: '
      f'{V["salt_worst"]:,} en total, un factor de x{V["salt_factor"]}')
print(f'    (el bucle sale al acertar, de ahi los {res_s["hashes"]:,} medidos: '
      f'posicion media {V["salted_avg_pos"]:,} en el diccionario)')

V['rate'] = P.sha_rate(1.0)
V['pbkdf2'] = [P.calibrate_pbkdf2(ms, 20_000) for ms in (100, 250)]
V['scrypt_ms'] = P.scrypt_cost(14)
print(f'    SHA-256 a {V["rate"]:,}/s')
for r in V['pbkdf2']:
    print(f'    PBKDF2 para {r["target_ms"]} ms: {r["iterations"]:,} '
          f'iteraciones (medido {r["measured_ms"]} ms)')
print(f'    scrypt N=2^14: {V["scrypt_ms"]} ms')
V['slowdown'] = int(V['rate'] * V['scrypt_ms'] / 1000)
print(f'    scrypt frena por un factor de {V["slowdown"]:,}')

json.dump(V, open(HERE + '/p3_values.json', 'w'), indent=1)
print(); print(f'-> p3_values.json   ({time.time()-t0:.0f} s de medicion)')
