"""
ECC Digital Signature (ECDSA)

Curve:  y^2 = x^3 + a*x + b  over Z_p        (NIST P-256)
Follows the course notes: Figure 2 (point addition rule),
Figure 6 (key generation, signing, verification).

Usage:
    python main.py
    python main.py keygen
    python main.py sign   --key <d-hex>  --msg "hello"
    python main.py verify --pub <Q-hex>  --msg "hello" --sig <sig-hex>
"""

import argparse
import hashlib
import json
import secrets
import sys

p  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
a  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
b  = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
Gx = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
Gy = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
n  = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G  = (Gx, Gy)


def check_curve_parameters():
    """p > 3 and 4a^3 + 27b^2 != 0 (mod p), otherwise the curve is singular."""
    if p <= 3:
        raise ValueError("p must be a prime greater than 3")
    if (4 * a ** 3 + 27 * b ** 2) % p == 0:
        raise ValueError("singular curve: 4a^3 + 27b^2 = 0 (mod p)")
    if not on_curve(G):
        raise ValueError("generator point is not on the curve")


def point_double(P):
    """2P. If y = 0 the tangent is vertical and 2P = O; also 2O = O."""
    if P is None:
        return None

    x1, y1 = P
    if y1 % p == 0:
        return None

    lam = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    x3 = (lam * lam - 2 * x1) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def point_add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P

    x1, y1 = P
    x2, y2 = Q

    if x1 == x2 and (y1 + y2) % p == 0:
        return None

    if P == Q:
        return point_double(P)

    lam = (y2 - y1) * pow(x2 - x1, -1, p) % p

    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def scalar_mul(k, P):
    """Double-and-add: R = O, A = P; while k > 0: if k is odd R += A; A = 2A; k //= 2."""
    R = None
    A = P
    while k > 0:
        if k & 1:
            R = point_add(R, A)
        A = point_double(A)
        k >>= 1
    return R


def on_curve(P):
    """Evaluate the curve equation with the point's coordinates."""
    if P is None:
        return True
    x, y = P
    return 0 <= x < p and 0 <= y < p and (y * y - (x * x * x + a * x + b)) % p == 0


def hash_message(msg):
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")


def generate_keys():
    d = secrets.randbelow(n - 1) + 1          # d in {1, ..., n-1}
    Q = scalar_mul(d, G)
    return d, Q



def sign(d, msg):
    z = hash_message(msg)
    while True:
        k = secrets.randbelow(n - 1) + 1
        x1, _ = scalar_mul(k, G)
        r = x1 % n

        if r == 0:
            continue

        s = pow(k, -1, n) * (z + d * r) % n
        if s == 0:
            continue

        return (r, s)


def verify(Q, msg, signature):
    r, s = signature
    if not (1 <= r < n and 1 <= s < n):
        return False

    z = hash_message(msg)
    w = pow(s, -1, n)
    u1 = z * w % n
    u2 = r * w % n

    X = point_add(scalar_mul(u1, G), scalar_mul(u2, Q))
    if X is None:
        return False
    
    return X[0] % n == r


def _check_hex(text, length, what):
    if len(text) != length or any(c not in "0123456789abcdefABCDEF" for c in text):
        raise ValueError(f"invalid {what}: expected {length} hex characters")


def key_to_hex(Q):
    return f"{Q[0]:064x}{Q[1]:064x}"


def key_from_hex(text):
    _check_hex(text, 128, "public key")
    Q = (int(text[:64], 16), int(text[64:], 16))
    if not on_curve(Q):
        raise ValueError("invalid public key: point is not on the curve")

    return Q


def private_key_from_hex(text):
    _check_hex(text, 64, "private key")
    d = int(text, 16)
    if not 1 <= d < n:
        raise ValueError("invalid private key: out of range")

    return d


def sig_to_hex(signature):
    return f"{signature[0]:064x}{signature[1]:064x}"


def sig_from_hex(text):
    _check_hex(text, 128, "signature")
    return (int(text[:64], 16), int(text[64:], 16))


# --- Addresses, transactions, node ------------------------------------------

def address_of(Q):
    """Address = first 20 bytes of SHA-256(public key)."""
    return hashlib.sha256(key_to_hex(Q).encode()).hexdigest()[:40]


class Transaction:
    """Transfer of `amount` from the owner of `sender_pub` to `recipient`."""

    def __init__(self, sender_pub, recipient, amount, nonce, signature=None):
        self.sender_pub = sender_pub      
        self.recipient = recipient        
        self.amount = amount
        self.nonce = nonce                
        self.signature = signature       

    @property
    def sender(self):
        return address_of(key_from_hex(self.sender_pub))

    def payload(self):
        return json.dumps(
            {
                "sender_pub": self.sender_pub,
                "recipient": self.recipient,
                "amount": self.amount,
                "nonce": self.nonce,
            },
            sort_keys=True,
        ).encode()

    def sign(self, d):
        self.signature = sig_to_hex(sign(d, self.payload()))

    def has_valid_signature(self):
        try:
            Q = key_from_hex(self.sender_pub)
            signature = sig_from_hex(self.signature or "")
        except ValueError:
            return False

        return verify(Q, self.payload(), signature)


class Node:
    """Accepts a transaction only if its signature checks out."""

    def __init__(self):
        self.accepted = []
        self._seen = set()                

    def accept(self, tx):
        if not (isinstance(tx.amount, int) and tx.amount > 0):
            return False, "invalid amount"

        if not tx.has_valid_signature():
            return False, "invalid signature"

        key = (tx.sender, tx.nonce)
        if key in self._seen:
            return False, "replayed transaction (nonce already used)"

        self._seen.add(key)
        self.accepted.append(tx)
        return True, "accepted"


def demo():
    message = b"Hello World!"

    d, Q = generate_keys()
    print("Curve      : NIST P-256  (y^2 = x^3 + ax + b mod p)")
    print("Message    :", message.decode())
    print()
    print("Private key d :", f"{d:064x}")
    print("Public key  Q :", key_to_hex(Q))
    print("Address       :", address_of(Q))
    print()

    signature = sign(d, message)
    print("Signature r :", f"{signature[0]:064x}")
    print("Signature s :", f"{signature[1]:064x}")
    print()

    print("Verify original message :", verify(Q, message, signature))
    print("Verify altered message  :", verify(Q, b"Hello", signature))

    print()
    print("--- Transactions ---")
    alice_d, alice_Q = generate_keys()
    _, bob_Q = generate_keys()
    mallory_d, _ = generate_keys()
    node = Node()

    tx = Transaction(key_to_hex(alice_Q), address_of(bob_Q), 50, nonce=1)
    tx.sign(alice_d)
    print("Alice -> Bob 50, signed by Alice   :", node.accept(tx))

    tampered = Transaction(tx.sender_pub, address_of(bob_Q), 5000, tx.nonce, tx.signature)
    print("Same signature, amount changed     :", node.accept(tampered))

    forged = Transaction(key_to_hex(alice_Q), address_of(bob_Q), 50, nonce=2)
    forged.sign(mallory_d)
    print("Mallory signs as Alice             :", node.accept(forged))

    print("Replay of Alice's first transaction:", node.accept(tx))


def main():
    parser = argparse.ArgumentParser(description="ECC digital signature (ECDSA)")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("keygen", help="generate a key pair")

    p_sign = sub.add_parser("sign", help="sign a message")
    p_sign.add_argument("--key", required=True, help="private key in hex")
    p_sign.add_argument("--msg", required=True, help="message to sign")

    p_verify = sub.add_parser("verify", help="verify a signature")
    p_verify.add_argument("--pub", required=True, help="public key in hex")
    p_verify.add_argument("--msg", required=True, help="the signed message")
    p_verify.add_argument("--sig", required=True, help="signature in hex")

    args = parser.parse_args()

    try:
        if args.command is None:
            demo()

        elif args.command == "keygen":
            d, Q = generate_keys()
            print("private key:", f"{d:064x}")
            print("public key :", key_to_hex(Q))
            print("address    :", address_of(Q))

        elif args.command == "sign":
            d = private_key_from_hex(args.key)
            print(sig_to_hex(sign(d, args.msg.encode())))

        elif args.command == "verify":
            Q = key_from_hex(args.pub)
            signature = sig_from_hex(args.sig)
            ok = verify(Q, args.msg.encode(), signature)

            print("VALID" if ok else "INVALID")
            sys.exit(0 if ok else 1)

    except ValueError as e:
        sys.exit(f"error: {e}")


check_curve_parameters()

if __name__ == "__main__":
    main()
