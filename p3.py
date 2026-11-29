"""CLI de la Practica 3. Solucion del profesor.

    python p3.py hash      --text "abc"
    python p3.py hash      --in message.txt
    python p3.py hmac      --key secret --text "hello"
    python p3.py forge     --msg "user=student" --tag <hex> --keylen 14 --append "&admin=1"
    python p3.py collide   --bits 24
    python p3.py preimage  --bits 16 --target <int>
    python p3.py avalanche --trials 500
    python p3.py calibrate --ms 250
"""
import os, sys, argparse
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import sha256ref as S
import hmacref as H
import forge as Fg
import measure as M
import passwords as P


def read_input(args):
    if args.text is not None:
        return args.text.encode()
    if args.infile:
        return open(args.infile, 'rb').read()
    return sys.stdin.buffer.read()


def main(argv=None):
    ap = argparse.ArgumentParser(prog='p3.py')
    sub = ap.add_subparsers(dest='cmd', required=True)

    p = sub.add_parser('hash'); p.add_argument('--text'); p.add_argument('--in', dest='infile')
    p = sub.add_parser('hmac'); p.add_argument('--key', required=True)
    p.add_argument('--text'); p.add_argument('--in', dest='infile')
    p = sub.add_parser('naive-mac'); p.add_argument('--key', required=True)
    p.add_argument('--text'); p.add_argument('--in', dest='infile')

    p = sub.add_parser('forge')
    p.add_argument('--msg', required=True); p.add_argument('--tag', required=True)
    p.add_argument('--keylen', type=int, required=True)
    p.add_argument('--append', required=True)

    p = sub.add_parser('collide'); p.add_argument('--bits', type=int, default=24)
    p = sub.add_parser('preimage'); p.add_argument('--bits', type=int, default=16)
    p.add_argument('--target', type=int, required=True)
    p = sub.add_parser('avalanche'); p.add_argument('--trials', type=int, default=500)
    p = sub.add_parser('calibrate'); p.add_argument('--ms', type=int, default=250)

    a = ap.parse_args(argv)

    if a.cmd == 'hash':
        print(S.sha256(read_input(a)).hex())
    elif a.cmd == 'hmac':
        print(H.hmac(a.key.encode(), read_input(a)).hex())
    elif a.cmd == 'naive-mac':
        print(H.naive_mac(a.key.encode(), read_input(a)).hex())
    elif a.cmd == 'forge':
        ext, tag = Fg.forge(a.msg.encode(), bytes.fromhex(a.tag),
                            a.keylen, a.append.encode())
        print(f'extended message ({len(ext)} bytes, hex):')
        print(f'  {ext.hex()}')
        print(f'forged tag:\n  {tag.hex()}')
    elif a.cmd == 'collide':
        x, y, tried = M.find_collision(a.bits)
        import math
        exp = math.sqrt(math.pi / 2) * 2 ** (a.bits / 2)
        print(f'collision at {a.bits} bits: "{x}" and "{y}"')
        print(f'  hashes computed {tried:,}   expected {exp:,.0f}   '
              f'ratio {tried/exp:.2f}')
    elif a.cmd == 'preimage':
        s, tried = M.find_preimage(a.target, a.bits)
        print(f'preimage: "{s}" after {tried:,} hashes '
              f'(expected {2**(a.bits-1):,})')
    elif a.cmd == 'avalanche':
        c = M.avalanche(a.trials)
        print(f'mean {sum(c)/len(c):.1f} of 256 bits  '
              f'({sum(c)/len(c)/256*100:.1f} %)   range {min(c)}-{max(c)}')
    elif a.cmd == 'calibrate':
        print(P.calibrate_pbkdf2(a.ms))
    return 0


if __name__ == '__main__':
    sys.exit(main())
