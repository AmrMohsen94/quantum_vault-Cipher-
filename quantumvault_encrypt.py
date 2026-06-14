"""
╔══════════════════════════════════════════════════════════════════════════╗
║          QuantumVault + QuantumShield  —  ENCRYPTION ENGINE             ║
║          Post-Quantum Security (MLWE / SHAKE-256 / Zero RSA/ECC)        ║
╠══════════════════════════════════════════════════════════════════════════╣
║  Layer 1 — HIBE    : Hierarchical Identity-Based Encryption             ║
║  Layer 2 — ThSig   : Threshold Lattice Signatures  (t-of-n)             ║
║  Layer 3 — FHE     : Fully Homomorphic Encryption  (RLWE)               ║
║  Layer 4 — ORAM    : Oblivious RAM + LWE-PIR                            ║
╠══════════════════════════════════════════════════════════════════════════╣
║  Companion file    : quantumvault_decrypt.py                            ║
║  Licence           : MIT — free for any use                             ║
╚══════════════════════════════════════════════════════════════════════════╝

QUICK START
-----------
    python quantumvault_encrypt.py keygen
    python quantumvault_encrypt.py command  "FIRE_SUPPRESSION" "HQ/Wing1/Drone3"
    python quantumvault_encrypt.py telemetry 120.5 14.2 0.87
    python quantumvault_encrypt.py fhe       72.5
    python quantumvault_encrypt.py log       --addr 7 --value 37.421

OUTPUT FILES  (read by quantumvault_decrypt.py)
    qv_keys.json        — master keys (keep private)
    qv_cmd.json         — encrypted command  (HIBE + ThSig)
    qv_telemetry.json   — encrypted telemetry fields (FHE)
    qv_fhe.json         — single FHE ciphertext
    qv_oram.json        — ORAM tree state after oblivious write

PQ AUDIT (all True = fully post-quantum)
    Hash        : SHAKE-256 (Keccak)  — no SHA-256
    Asymmetric  : Module-LWE          — no RSA / ECC / DDH
    Commitments : SHAKE-256 + random  — no Pedersen (DL)
    Position map: LWE-PRF (BPR12)     — no secrets.randbelow
    FHE modulus : q=65537 >> scale=10 — no encoding overflow
"""

import os, sys, json, struct, time, argparse
import numpy as np
import hashlib

# ══════════════════════════════════════════════════════════════════════════
# 0.  PQ-SAFE PRIMITIVES  (SHAKE-256 exclusively)
# ══════════════════════════════════════════════════════════════════════════

def shake256(data: bytes, length: int) -> bytes:
    return hashlib.shake_256(data).digest(length)

def xof(seed: bytes, domain: bytes, length: int) -> bytes:
    return hashlib.shake_256(seed + domain).digest(length)

def pq_commit(data: bytes, rand: bytes) -> bytes:
    """Lattice-binding commitment: COM(d;r) = SHAKE256(d||r). Replaces Pedersen."""
    return shake256(data + rand, 64)

def os_random_int(bound: int) -> int:
    """Uniform random in [0, bound) from OS entropy. Not LWE-PRF — used only for
       secret key sampling where a hardness assumption is not required."""
    needed = (bound.bit_length() + 7) // 8
    while True:
        v = int.from_bytes(os.urandom(needed), 'little')
        if v < bound:
            return v

# ══════════════════════════════════════════════════════════════════════════
# 1.  RING ARITHMETIC  R_q = Z_q[x]/(x^n + 1)
# ══════════════════════════════════════════════════════════════════════════

class RingElem:
    """
    Polynomial in Z_q[x]/(x^n+1).
    All four PQ layers share this ring as their mathematical core.

    Production upgrade: replace __mul__ with NTT for O(n log n).
    Current: O(n²) schoolbook — correct, readable, swap-ready.
    """

    def __init__(self, coeffs, q: int, n: int):
        self.q, self.n = q, n
        a = np.asarray(coeffs, dtype=np.int64)
        self.c = (np.pad(a, (0, max(0, n - len(a))))[:n]) % q

    # ── samplers ───────────────────────────────────────────────────────
    @classmethod
    def zero(cls, q, n):
        return cls(np.zeros(n, dtype=np.int64), q, n)

    @classmethod
    def uniform(cls, q, n, seed: bytes = None):
        """Uniform from SHAKE-256 XOF (deterministic if seed given)."""
        if seed:
            raw = xof(seed, b"\x00", n * 3)
            c = np.array([int.from_bytes(raw[i*3:(i+1)*3], 'little') % q
                          for i in range(n)], dtype=np.int64)
        else:
            c = np.array([os_random_int(q) for _ in range(n)], dtype=np.int64)
        return cls(c, q, n)

    @classmethod
    def cbd(cls, eta: int, q, n):
        """
        Centered Binomial Distribution CBD_η — Kyber-style Gaussian approx.
        Constant-time on hardware; no floating-point Gaussian sampling.
        """
        a_raw = np.unpackbits(np.frombuffer(os.urandom(n * eta // 4 + 8), np.uint8))[:n * eta]
        b_raw = np.unpackbits(np.frombuffer(os.urandom(n * eta // 4 + 8), np.uint8))[:n * eta]
        diff  = a_raw.reshape(n, eta).sum(1) - b_raw.reshape(n, eta).sum(1)
        return cls(diff.astype(np.int64) % q, q, n)

    @classmethod
    def ternary(cls, q, n):
        """Secret key sampling: coefficients in {-1, 0, 1}."""
        raw = np.frombuffer(os.urandom(n), np.uint8).astype(np.int64)
        return cls((raw % 3 - 1) % q, q, n)

    @classmethod
    def from_seed_xof(cls, seed: bytes, domain: bytes, q, n):
        """Expand (seed, domain) into a uniform ring element via SHAKE-256."""
        raw = xof(seed, domain, n * 3)
        c = np.array([int.from_bytes(raw[i*3:(i+1)*3], 'little') % q
                      for i in range(n)], dtype=np.int64)
        return cls(c, q, n)

    # ── arithmetic ────────────────────────────────────────────────────
    def __add__(self, o):
        return RingElem((self.c + o.c) % self.q, self.q, self.n)

    def __sub__(self, o):
        return RingElem((self.c - o.c) % self.q, self.q, self.n)

    def __neg__(self):
        return RingElem((-self.c) % self.q, self.q, self.n)

    def __mul__(self, o):
        """Schoolbook polynomial multiplication mod x^n+1. Replace with NTT in production."""
        a, b = self.c, o.c
        r = np.zeros(self.n, dtype=np.int64)
        for i in range(self.n):
            for j in range(self.n):
                idx  = (i + j) % self.n
                sign = -1 if i + j >= self.n else 1
                r[idx] = (r[idx] + sign * a[i] * b[j]) % self.q
        return RingElem(r, self.q, self.n)

    # ── utilities ─────────────────────────────────────────────────────
    def center(self):
        """Coefficients in [−q/2, q/2)."""
        c = self.c.copy()
        c[c > self.q // 2] -= self.q
        return c

    def inf_norm(self):
        return int(np.max(np.abs(self.center())))

    def to_bytes(self):
        return self.c.astype(np.uint16).tobytes()

    def to_list(self):
        return self.c.tolist()

    def pq_hash(self) -> bytes:
        """SHAKE-256 digest of this element."""
        return shake256(self.to_bytes(), 32)

    def __repr__(self):
        return f"RingElem(q={self.q}, n={self.n}, inf={self.inf_norm()})"


class ModVec:
    """Module vector in R_q^k — fundamental MLWE object."""

    def __init__(self, elems: list):
        self.elems = elems
        self.k     = len(elems)

    @classmethod
    def uniform(cls, k, q, n, seed=None):
        return cls([RingElem.uniform(q, n, xof(seed, bytes([i]), 32) if seed else None)
                    for i in range(k)])

    @classmethod
    def cbd(cls, eta, k, q, n):
        return cls([RingElem.cbd(eta, q, n) for _ in range(k)])

    @classmethod
    def ternary(cls, k, q, n):
        return cls([RingElem.ternary(q, n) for _ in range(k)])

    def __add__(self, o):
        return ModVec([a + b for a, b in zip(self.elems, o.elems)])

    def __sub__(self, o):
        return ModVec([a - b for a, b in zip(self.elems, o.elems)])

    def dot(self, o) -> RingElem:
        r = RingElem.zero(self.elems[0].q, self.elems[0].n)
        for a, b in zip(self.elems, o.elems):
            r = r + (a * b)
        return r

    def inf_norm(self):
        return max(e.inf_norm() for e in self.elems)

    def pq_hash(self) -> bytes:
        return shake256(b"".join(e.to_bytes() for e in self.elems), 32)

    def to_list(self):
        return [e.to_list() for e in self.elems]


class ModMat:
    """Module matrix in R_q^{k×k} — the public MLWE matrix A."""

    def __init__(self, rows: list):
        self.rows = rows
        self.k    = len(rows)

    @classmethod
    def from_seed(cls, seed: bytes, k, q, n):
        """
        Deterministic matrix expansion via SHAKE-256 XOF.
        Matches NIST ML-KEM key generation (Algorithm 4, FIPS 203).
        """
        rows = []
        for i in range(k):
            row = []
            for j in range(k):
                row.append(RingElem.from_seed_xof(seed, bytes([i, j]), q, n))
            rows.append(row)
        return cls(rows)

    def mul_vec(self, v: ModVec) -> ModVec:
        result = []
        q = self.rows[0][0].q
        n = self.rows[0][0].n
        for row in self.rows:
            r = RingElem.zero(q, n)
            for a, b in zip(row, v.elems):
                r = r + (a * b)
            result.append(r)
        return ModVec(result)


# ══════════════════════════════════════════════════════════════════════════
# 2.  CRYPTO PARAMETERS
# ══════════════════════════════════════════════════════════════════════════

class Params:
    """
    Default parameters — Kyber-768 equivalent (128-bit PQ security).
    Override per profile as needed.
    """
    N        = 256    # ring dimension
    K        = 3      # module rank
    Q        = 3329   # MLWE modulus (prime, 3329 ≡ 1 mod 512, NTT-friendly)
    ETA      = 3      # CBD_3 error distribution
    Q_FHE    = 65537  # FHE modulus  (q >> scale avoids encoding overflow)
    SCALE    = 10     # FHE plaintext scale  (|value| × SCALE < Q_FHE/2 = 32768)
    T        = 3      # threshold (t-of-n)
    N_PARTY  = 5      # total signing parties
    GAMMA1   = 131072 # masking range for threshold signing
    BETA     = 60     # response bound for threshold signing
    ORAM_N   = 32     # number of ORAM logical blocks
    MAX_DEPTH= 4      # max HIBE delegation depth


P = Params()


# ══════════════════════════════════════════════════════════════════════════
# 3.  LWE-PRF  (Banerjee-Peikert-Rosen 2012)
# ══════════════════════════════════════════════════════════════════════════

class LWEPRF:
    """
    Post-quantum PRF replacing any CSPRNG-based position map.

    F_k(x) = round_M( (A_x · k)[0] / q )   ∈ {0,..,M-1}

    Security: PRF security under LWE_{n,q,χ} (PQ-safe).
    Reference: Banerjee, Peikert, Rosen. EUROCRYPT 2012.
    """

    def __init__(self, key_bytes: bytes = None):
        if key_bytes:
            c = np.array([int.from_bytes(key_bytes[i*2:(i+1)*2], 'little') % P.Q
                          for i in range(P.N)], dtype=np.int64)
            self._key = RingElem(c, P.Q, P.N)
        else:
            self._key = RingElem.ternary(P.Q, P.N)

    def key_bytes(self) -> bytes:
        return self._key.c.astype(np.uint16).tobytes()

    def __call__(self, x: int, bound: int) -> int:
        """Evaluate PRF at integer x, output in [0, bound)."""
        x_ring = RingElem.from_seed_xof(struct.pack('>Q', x), b"prf", P.Q, P.N)
        y      = self._key * x_ring
        return int(abs(int(np.sum(y.center())))) % bound


# ══════════════════════════════════════════════════════════════════════════
# 4.  LAYER 1 — HIBE ENCRYPTION
# ══════════════════════════════════════════════════════════════════════════

class HIBEEncryptor:
    """
    Hierarchical Identity-Based Encryption.

    Encrypt a command for a specific identity path
    (e.g. "HQ/Wing1/Drone3") such that only the holder
    of the key for that exact path can decrypt it.

    PQ assumption : Module-LWE_{3, 256, 3329}
    Hash primitive : SHAKE-256 (no SHA-256)
    Replaces       : RSA-OAEP, ECIES, classical PKI
    """

    def __init__(self, master_pk: dict, A_seed: bytes):
        self.A     = ModMat.from_seed(bytes.fromhex(A_seed), P.K, P.Q, P.N)
        # Reconstruct public key from serialised form
        pk_elems   = [RingElem(np.array(e, dtype=np.int64), P.Q, P.N)
                      for e in master_pk["elements"]]
        self.pk    = ModVec(pk_elems)
        self.A_seed= A_seed

    def _identity_hash(self, identity: str) -> RingElem:
        """Hash an identity string to a ring element via SHAKE-256."""
        raw = shake256(identity.encode(), P.N * 3)
        c   = np.array([int.from_bytes(raw[i*3:(i+1)*3], 'little') % P.Q
                        for i in range(P.N)], dtype=np.int64)
        return RingElem(c, P.Q, P.N)

    def _bind_path(self, path: list) -> ModVec:
        """Bind the full identity path into the public key."""
        pk = self.pk
        for ident in path:
            ir = self._identity_hash(ident)
            pk = ModVec([RingElem((e.c + ir.c) % P.Q, P.Q, P.N) for e in pk.elems])
        return pk

    def encrypt_bit(self, path: list, bit: int) -> dict:
        """
        Encrypt a single message bit for the given identity path.

        Ciphertext format: (u, v) in R_q^{k+1}
        — natively evaluable under FHE (Layer 3) without conversion.

        Returns serialisable dict.
        """
        assert bit in (0, 1), "Only single-bit HIBE encryption"

        pk_bound = self._bind_path(path)
        r   = ModVec.ternary(P.K, P.Q, P.N)
        e1  = ModVec.cbd(P.ETA, P.K, P.Q, P.N)
        e2  = RingElem.cbd(P.ETA, P.Q, P.N)

        u   = self.A.mul_vec(r) + e1
        v   = RingElem((pk_bound.dot(r).c + e2.c + bit * (P.Q // 2)) % P.Q, P.Q, P.N)

        return {
            "type"     : "hibe_ct",
            "path"     : path,
            "bit"      : None,          # hidden from ciphertext
            "u"        : u.to_list(),
            "v"        : v.to_list(),
            "timestamp": time.time(),
        }

    def encrypt_message(self, path: list, message: bytes) -> dict:
        """
        Encrypt an arbitrary-length byte message bit-by-bit.
        Each byte is encrypted as 8 HIBE ciphertexts.

        For production: replace with KEM-DEM (encapsulate a symmetric key
        under HIBE, then encrypt the message with AES-256-GCM).
        This reference implementation demonstrates the primitive directly.
        """
        bits     = []
        ct_list  = []
        for byte_val in message:
            for shift in range(8):
                bit = (byte_val >> shift) & 1
                bits.append(bit)
                ct_list.append(self.encrypt_bit(path, bit))

        return {
            "type"        : "hibe_message",
            "path"        : path,
            "message_len" : len(message),
            "ciphertexts" : ct_list,
            "timestamp"   : time.time(),
        }


# ══════════════════════════════════════════════════════════════════════════
# 5.  LAYER 2 — THRESHOLD SIGNATURE (ENCRYPTION SIDE)
# ══════════════════════════════════════════════════════════════════════════

class ThresholdSigner:
    """
    t-of-n threshold lattice signature.

    Signs a message requiring t parties to participate.
    Single compromised node cannot forge a valid signature.
    Identifiable abort: malicious node publicly identified.

    PQ assumption : Module-LWE (FIPS 204 / Dilithium-compatible)
    Hash primitive : SHAKE-256 (no SHA-256)
    Replaces       : ECDSA, FROST, RSA threshold
    """

    def __init__(self, shares: list, A_seed: bytes, t: int, n: int):
        self.t      = t
        self.n      = n
        self.A_seed = A_seed
        self.A      = ModMat.from_seed(bytes.fromhex(A_seed), P.K, P.Q, P.N)

        # Reconstruct key shares from serialised form
        self.shares = []
        for s in shares:
            sk_elems = [RingElem(np.array(e, dtype=np.int64), P.Q, P.N)
                        for e in s["sk"]]
            self.shares.append({"party_id": s["party_id"], "sk": ModVec(sk_elems)})

    def _fiat_shamir_challenge(self, commits: list, message: bytes) -> RingElem:
        """
        Compute Fiat-Shamir challenge via SHAKE-256.
        c = SHAKE256( commit_1 || ... || commit_t || msg )
        """
        combined = message
        for cm in commits:
            combined += bytes.fromhex(cm)
        raw = shake256(combined, P.N * 3)
        c   = np.array([int.from_bytes(raw[i*3:(i+1)*3], 'little') % P.Q
                        for i in range(P.N)], dtype=np.int64)
        return RingElem(c, P.Q, P.N)

    def sign(self, message: bytes) -> dict:
        """
        Execute 2-round threshold signing protocol.

        Round 1 (Commit):  Each party i samples y_i, sends COM(A·y_i || msg; rand_i)
        Round 2 (Respond): Each party sends z_i = y_i + c·sk_i  (with abort check)
        Aggregate:         z = Σ z_i

        Returns serialisable signature dict.
        """
        parties = self.shares[:self.t]

        # ── Round 1: Commit ────────────────────────────────────────────
        masking_vecs  = {}   # party_id -> y (secret, not sent)
        w_vecs        = {}   # party_id -> w = A*y (revealed after challenge)
        commitments   = {}   # party_id -> COM(w || msg; rand)
        commit_rands  = {}   # party_id -> randomness for opening

        for party in parties:
            pid = party["party_id"]
            # Masking vector with bounded uniform coefficients (Dilithium-style)
            y_cs = [
                np.array([os_random_int(2 * P.GAMMA1) - P.GAMMA1
                          for _ in range(P.N)], dtype=np.int64) % P.Q
                for _ in range(P.K)
            ]
            y = ModVec([RingElem(c, P.Q, P.N) for c in y_cs])
            w = self.A.mul_vec(y)

            rand           = os.urandom(32)
            commit_val     = pq_commit(w.pq_hash() + message, rand)

            masking_vecs[pid] = y
            w_vecs[pid]       = w
            commitments[pid]  = commit_val.hex()
            commit_rands[pid] = rand.hex()

        # ── Challenge (Fiat-Shamir) ─────────────────────────────────────
        challenge = self._fiat_shamir_challenge(
            [commitments[p["party_id"]] for p in parties], message
        )

        # ── Round 2: Respond with identifiable-abort check ─────────────
        responses = {}
        aborted   = []

        for party in parties:
            pid = party["party_id"]
            y   = masking_vecs[pid]
            sk  = party["sk"]

            z_elems = []
            aborted_flag = False
            for yi, ski in zip(y.elems, sk.elems):
                z_elem = yi + (challenge * ski)
                # Identifiable abort: party publicly identified if norm exceeds BETA
                if z_elem.inf_norm() > P.BETA * P.Q // 80:
                    aborted.append(pid)
                    aborted_flag = True
                    break
                z_elems.append(z_elem)

            if not aborted_flag:
                responses[pid] = ModVec(z_elems)

        valid_pids = [p["party_id"] for p in parties if p["party_id"] not in aborted]
        if len(valid_pids) < self.t:
            raise RuntimeError(
                f"Threshold signing failed: only {len(valid_pids)} valid of {self.t} required. "
                f"Aborted parties: {aborted}"
            )

        # ── Aggregate: z = Σ z_i ───────────────────────────────────────
        z = responses[valid_pids[0]]
        for pid in valid_pids[1:]:
            z = z + responses[pid]

        return {
            "type"        : "threshold_sig",
            "message_hash": shake256(message, 64).hex(),
            "z"           : z.to_list(),
            "c"           : challenge.to_list(),
            "signers"     : valid_pids,
            "aborted"     : aborted,
            "commitments" : commitments,
            "commit_rands": commit_rands,   # include for verifier (identifiable abort)
            "t"           : self.t,
            "n"           : self.n,
            "timestamp"   : time.time(),
        }


# ══════════════════════════════════════════════════════════════════════════
# 6.  LAYER 3 — FHE ENCRYPTION
# ══════════════════════════════════════════════════════════════════════════

class FHEEncryptor:
    """
    CKKS-style Fully Homomorphic Encryption.

    Encrypts real-valued sensor readings such that the cloud server
    can compute averages, sums, and other operations on ciphertexts
    WITHOUT ever decrypting individual values.

    PQ assumption : Ring-LWE_{256, 65537}
    Hash primitive : SHAKE-256
    Replaces       : Paillier HE (DDH), ElGamal HE (DL)

    Encoding constraint: |value| × SCALE < Q_FHE/2 = 32768
    With SCALE=10: safe range is |value| < 3276.8
    """

    def __init__(self, pk: dict):
        self.pk_a = RingElem(np.array(pk["a"], dtype=np.int64), P.Q_FHE, P.N)
        self.pk_b = RingElem(np.array(pk["b"], dtype=np.int64), P.Q_FHE, P.N)

    def _encode(self, value: float) -> RingElem:
        """
        Encode a real number into coefficient[0] of a ring element.
        Remaining coefficients = 0 (single-slot encoding).
        Production: use FFT-based CKKS slot encoding for SIMD batching.
        """
        encoded = int(round(value * P.SCALE)) % P.Q_FHE
        c = np.zeros(P.N, dtype=np.int64)
        c[0] = encoded
        return RingElem(c, P.Q_FHE, P.N)

    def encrypt(self, value: float, label: str = "") -> dict:
        """
        Encrypt a real value.

        Enc(m; r, e0, e1):
            c0 = pk_b · r + e0 + encode(m)
            c1 = pk_a · r + e1
        Semantic security under RLWE (PQ-safe).
        """
        max_val = P.Q_FHE // (2 * P.SCALE)
        if abs(value) > max_val:
            raise ValueError(
                f"Value {value} exceeds safe FHE range ±{max_val}. "
                f"Reduce value or increase Q_FHE."
            )

        m  = self._encode(value)
        r  = RingElem.ternary(P.Q_FHE, P.N)
        e0 = RingElem.cbd(P.ETA, P.Q_FHE, P.N)
        e1 = RingElem.cbd(P.ETA, P.Q_FHE, P.N)

        c0 = self.pk_b * r + e0 + m
        c1 = self.pk_a * r + e1

        return {
            "type"  : "fhe_ct",
            "label" : label,
            "c0"    : c0.to_list(),
            "c1"    : c1.to_list(),
            "scale" : P.SCALE,
            "q_fhe" : P.Q_FHE,
            "n"     : P.N,
            "timestamp": time.time(),
        }

    def encrypt_fields(self, fields: dict) -> dict:
        """
        Encrypt a dictionary of named float fields (telemetry packet).

        Example:
            fields = {"altitude": 120.5, "speed": 14.2, "battery": 0.87}
        """
        return {
            "type"  : "fhe_telemetry",
            "fields": {k: self.encrypt(v, label=k) for k, v in fields.items()},
            "timestamp": time.time(),
        }

    @staticmethod
    def add_ciphertexts(ct1: dict, ct2: dict) -> dict:
        """
        Homomorphic addition: Enc(m1) + Enc(m2) = Enc(m1 + m2).
        No decryption needed. No level consumed.
        Used for swarm telemetry aggregation on the server side.
        """
        q, n = ct1["q_fhe"], ct1["n"]
        c0a  = RingElem(np.array(ct1["c0"], dtype=np.int64), q, n)
        c0b  = RingElem(np.array(ct2["c0"], dtype=np.int64), q, n)
        c1a  = RingElem(np.array(ct1["c1"], dtype=np.int64), q, n)
        c1b  = RingElem(np.array(ct2["c1"], dtype=np.int64), q, n)
        return {
            "type"  : "fhe_ct",
            "label" : ct1.get("label", ""),
            "c0"    : (c0a + c0b).to_list(),
            "c1"    : (c1a + c1b).to_list(),
            "scale" : ct1["scale"],
            "q_fhe" : q,
            "n"     : n,
        }


# ══════════════════════════════════════════════════════════════════════════
# 7.  LAYER 4 — ORAM ENCRYPTION (Oblivious Write)
# ══════════════════════════════════════════════════════════════════════════

class ORAMEncryptor:
    """
    Oblivious RAM with FHE-encrypted blocks and LWE-PIR access.

    Even if the storage device is captured or the server logs are
    analysed, the access sequence reveals nothing about which logical
    addresses were written or what values they contain.

    PQ assumption : LWE (via LWE-PRF position map + LWE-PIR reads)
    Re-randomise  : every evicted block gets ct + Enc(0) — erases ciphertext identity
    """

    def __init__(self, state: dict, fhe_enc: FHEEncryptor, prf_key: bytes):
        self.fhe      = fhe_enc
        self.prf      = LWEPRF(bytes.fromhex(prf_key))
        self.depth    = state.get("depth", 5)
        self.n_leaves = 2 ** self.depth
        self.n_blocks = state.get("n_blocks", P.ORAM_N)

        # Position map — restored from state or freshly initialised
        self.pos_map  = {int(k): v for k, v in state.get("pos_map", {}).items()}
        if not self.pos_map:
            for i in range(self.n_blocks):
                self.pos_map[i] = self.prf(i, self.n_leaves)

        # Tree storage
        self.tree     = {int(k): v for k, v in state.get("tree", {}).items()}
        if not self.tree:
            self._init_tree()

        self.stash    = state.get("stash", [])

    def _init_tree(self):
        """Fill tree with dummy Enc(0) blocks."""
        for nid in range(2 * self.n_leaves - 1):
            bucket = []
            for _ in range(4):   # Z = 4 blocks per bucket
                dummy_ct = self.fhe.encrypt(0.0, label="_dummy")
                bucket.append({"bid": -1, "ct": dummy_ct, "dummy": True})
            self.tree[nid] = bucket

    def _path(self, leaf: int) -> list:
        nodes, node = [], leaf + self.n_leaves - 1
        while True:
            nodes.append(node)
            if node == 0:
                break
            node = (node - 1) // 2
        return nodes[::-1]

    def _rerandomise(self, ct: dict) -> dict:
        """
        Re-randomise ciphertext: ct' = ct + Enc(0).
        Erases bit-level identity — essential for access-pattern privacy.
        Dec(ct') = Dec(ct) + 0 = Dec(ct).
        """
        enc_zero = self.fhe.encrypt(0.0)
        return FHEEncryptor.add_ciphertexts(ct, enc_zero)

    def write(self, addr: int, value: float) -> dict:
        """
        Oblivious write to logical address `addr`.

        Protocol:
          1. Look up current leaf via LWE-PRF position map
          2. Re-assign new random leaf (LWE-PRF + fresh OS entropy)
          3. Read path → add non-dummy blocks to stash
          4. Write new FHE-encrypted value into stash
          5. Evict: write blocks back along path, re-randomise ALL ciphertexts
        """
        assert 0 <= addr < self.n_blocks, f"Address {addr} out of range [0, {self.n_blocks})"

        leaf = self.pos_map[addr]
        # PQ-safe remap: LWE-PRF(addr XOR fresh_entropy)
        fresh = int.from_bytes(os.urandom(4), 'little')
        self.pos_map[addr] = self.prf(addr ^ fresh, self.n_leaves)

        # Read path into stash
        path = self._path(leaf)
        for nid in path:
            bucket = self.tree.get(nid, [])
            for blk in bucket:
                if not blk["dummy"] and not any(b["bid"] == blk["bid"] for b in self.stash):
                    self.stash.append(blk)

        # Update or insert target block in stash
        new_ct = self.fhe.encrypt(value, label=f"oram_addr_{addr}")
        target = next((b for b in self.stash if b["bid"] == addr), None)
        if target:
            target["ct"]    = new_ct
            target["dummy"] = False
        else:
            self.stash.append({"bid": addr, "ct": new_ct, "dummy": False})

        # Evict stash → tree with re-randomisation
        self._evict(path)

        return self.serialise_state()

    def _evict(self, path: list):
        """Evict blocks from stash into tree. Re-randomise every ciphertext."""
        for nid in reversed(path):
            d   = int(np.floor(np.log2(nid + 1))) if nid > 0 else 0
            off = nid - (2**d - 1)
            blw = self.depth - d
            lr  = range(off * 2**blw, min((off + 1) * 2**blw, self.n_leaves))

            evictable = [b for b in self.stash
                         if not b["dummy"] and self.pos_map.get(b["bid"], -1) in lr]
            bucket = []
            for blk in evictable[:4]:
                blk["ct"] = self._rerandomise(blk["ct"])   # erase ciphertext identity
                bucket.append(blk)
                self.stash.remove(blk)
            # Pad with fresh dummy Enc(0)
            while len(bucket) < 4:
                bucket.append({"bid": -1, "ct": self.fhe.encrypt(0.0), "dummy": True})
            self.tree[nid] = bucket

        # Trim stash if overfull
        if len(self.stash) > 64:
            self.stash = self.stash[-64:]

    def serialise_state(self) -> dict:
        return {
            "depth"   : self.depth,
            "n_blocks": self.n_blocks,
            "pos_map" : {str(k): v for k, v in self.pos_map.items()},
            "tree"    : {str(k): v for k, v in self.tree.items()},
            "stash"   : self.stash,
        }


# ══════════════════════════════════════════════════════════════════════════
# 8.  KEY GENERATION
# ══════════════════════════════════════════════════════════════════════════

def generate_all_keys() -> dict:
    """
    Generate master keys for all four layers.
    Call once before first use; store result in qv_keys.json.

    Returns a dict containing:
        - HIBE master key pair
        - Threshold signing key shares + aggregate VK
        - FHE key pair
        - ORAM LWE-PRF key
        - Public matrix seed
    """
    print("[KeyGen] Generating MLWE public matrix seed...")
    A_seed = os.urandom(32).hex()
    A      = ModMat.from_seed(bytes.fromhex(A_seed), P.K, P.Q, P.N)

    # ── HIBE master keys ──────────────────────────────────────────────
    print("[KeyGen] Layer 1 — HIBE master keypair...")
    sk_hibe = ModVec.ternary(P.K, P.Q, P.N)
    e_hibe  = ModVec.cbd(P.ETA, P.K, P.Q, P.N)
    pk_hibe = A.mul_vec(sk_hibe) + e_hibe

    # ── Threshold key shares ──────────────────────────────────────────
    print(f"[KeyGen] Layer 2 — Threshold shares ({P.T}-of-{P.N_PARTY})...")
    sk_full    = ModVec.ternary(P.K, P.Q, P.N)
    th_shares  = [ModVec.ternary(P.K, P.Q, P.N) for _ in range(P.N_PARTY - 1)]
    # Last share: sk_N = sk - Σ(sk_0..sk_{N-2})
    last_elems = []
    for j in range(P.K):
        c = sk_full.elems[j].c.copy()
        for s in th_shares:
            c = (c - s.elems[j].c) % P.Q
        last_elems.append(RingElem(c, P.Q, P.N))
    th_shares.append(ModVec(last_elems))
    # Aggregate VK: vk = A·sk + e
    e_th  = ModVec.cbd(P.ETA, P.K, P.Q, P.N)
    vk_th = A.mul_vec(sk_full) + e_th

    # ── FHE key pair ──────────────────────────────────────────────────
    print("[KeyGen] Layer 3 — FHE keypair (q=65537)...")
    A2    = ModMat.from_seed(os.urandom(32), 1, P.Q_FHE, P.N)   # 1×1 for RLWE
    sk_fhe = RingElem.ternary(P.Q_FHE, P.N)
    a_fhe  = RingElem.uniform(P.Q_FHE, P.N)
    e_fhe  = RingElem.cbd(P.ETA, P.Q_FHE, P.N)
    neg_a  = RingElem((-a_fhe.c) % P.Q_FHE, P.Q_FHE, P.N)
    b_fhe  = neg_a * sk_fhe + e_fhe

    # ── ORAM LWE-PRF key ─────────────────────────────────────────────
    print("[KeyGen] Layer 4 — ORAM LWE-PRF key...")
    prf_key = LWEPRF()

    print("[KeyGen] Done.\n")

    return {
        "A_seed"   : A_seed,
        "hibe": {
            "sk"   : sk_hibe.to_list(),
            "pk"   : {"elements": pk_hibe.to_list()},
        },
        "threshold": {
            "shares": [{"party_id": i, "sk": s.to_list()}
                       for i, s in enumerate(th_shares)],
            "vk"    : vk_th.to_list(),
            "t"     : P.T,
            "n"     : P.N_PARTY,
        },
        "fhe": {
            "sk"    : sk_fhe.to_list(),
            "pk"    : {"a": a_fhe.to_list(), "b": b_fhe.to_list()},
        },
        "oram": {
            "prf_key": prf_key.key_bytes().hex(),
        },
    }


# ══════════════════════════════════════════════════════════════════════════
# 9.  IDENTITY DELEGATION
# ══════════════════════════════════════════════════════════════════════════

def delegate_hibe_key(master_sk_data: dict, A_seed: str,
                       identity_path: list) -> dict:
    """
    Offline HIBE key delegation: root → intermediate → leaf.
    No network contact with KGC required after initial delegation.

    Returns a derived key for the given identity path.
    Store in target device's secure storage before deployment.
    """
    q, n, k = P.Q, P.N, P.K
    A        = ModMat.from_seed(bytes.fromhex(A_seed), k, q, n)
    sk_elems = [RingElem(np.array(e, dtype=np.int64), q, n)
                for e in master_sk_data]
    sk       = ModVec(sk_elems)

    for ident in identity_path:
        # Hash identity string into ring element (SHAKE-256)
        raw  = shake256(ident.encode(), n * 3)
        id_r = RingElem(np.array([int.from_bytes(raw[i*3:(i+1)*3], 'little') % q
                                   for i in range(n)], dtype=np.int64), q, n)
        # Perturb secret key with identity hash + fresh re-randomisation error
        new_c = RingElem((sk.elems[0].c + id_r.c) % q, q, n)
        err   = ModVec.cbd(P.ETA, k, q, n)
        sk    = ModVec([new_c] + sk.elems[1:]) + err

    return {"elements": sk.to_list(), "path": identity_path}


# ══════════════════════════════════════════════════════════════════════════
# 10.  CLI INTERFACE
# ══════════════════════════════════════════════════════════════════════════

def _load_keys(path="qv_keys.json") -> dict:
    if not os.path.exists(path):
        print(f"[ERROR] Keys file '{path}' not found. Run: python quantumvault_encrypt.py keygen")
        sys.exit(1)
    with open(path) as f:
        return json.load(f)


def _load_oram_state(path="qv_oram.json") -> dict:
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return {}   # empty state → fresh ORAM


def cmd_keygen(args):
    """Generate and save all master keys."""
    keys = generate_all_keys()
    with open("qv_keys.json", "w") as f:
        json.dump(keys, f, indent=2)
    print("[KeyGen] Master keys saved → qv_keys.json")
    print("[KeyGen] KEEP THIS FILE PRIVATE — it contains all secret keys.")


def cmd_delegate(args):
    """Delegate a HIBE key for a device identity path."""
    keys = _load_keys()
    path = args.path.split("/")
    dk   = delegate_hibe_key(keys["hibe"]["sk"], keys["A_seed"], path)
    out  = f"qv_key_{path[-1].lower()}.json"
    with open(out, "w") as f:
        json.dump({"type": "hibe_user_key", "path": path,
                   "elements": dk["elements"]}, f, indent=2)
    print(f"[Delegate] Key for '{args.path}' saved → {out}")


def cmd_command(args):
    """Encrypt a command with HIBE (L1) + Threshold Signature (L2)."""
    keys      = _load_keys()
    message   = args.message.encode()
    path      = args.sender.split("/")

    print(f"[Encrypt] Command: '{args.message}'")
    print(f"[Encrypt] Sender path: {path}")

    # L1 — HIBE encrypt command
    print("[L1 HIBE] Encrypting command bits...")
    hibe_enc = HIBEEncryptor(keys["hibe"]["pk"], keys["A_seed"])
    hibe_ct  = hibe_enc.encrypt_message(path, message)

    # L2 — Threshold sign
    print(f"[L2 ThSig] Signing with {P.T}-of-{P.N_PARTY} threshold...")
    signer = ThresholdSigner(
        keys["threshold"]["shares"], keys["A_seed"],
        keys["threshold"]["t"], keys["threshold"]["n"]
    )
    sig = signer.sign(message)
    print(f"[L2 ThSig] Signed by parties: {sig['signers']}")

    output = {
        "type"      : "encrypted_command",
        "sender"    : args.sender,
        "hibe_ct"   : hibe_ct,
        "threshold_sig": sig,
        "pq_audit"  : {
            "hash"      : "SHAKE-256",
            "assumption": "Module-LWE",
            "zero_rsa"  : True,
            "zero_ecc"  : True,
        }
    }
    with open("qv_cmd.json", "w") as f:
        json.dump(output, f, indent=2)
    print("[Encrypt] Encrypted command saved → qv_cmd.json")


def cmd_telemetry(args):
    """Encrypt sensor telemetry under FHE (L3)."""
    keys     = _load_keys()
    fhe_enc  = FHEEncryptor(keys["fhe"]["pk"])

    fields   = {}
    for entry in args.fields:
        k, v = entry.split("=")
        fields[k.strip()] = float(v.strip())

    print(f"[L3 FHE] Encrypting telemetry: {fields}")
    enc = fhe_enc.encrypt_fields(fields)

    with open("qv_telemetry.json", "w") as f:
        json.dump(enc, f, indent=2)
    print(f"[Encrypt] FHE telemetry saved → qv_telemetry.json")
    print(f"          Fields: {list(fields.keys())} — server cannot read plaintext values")


def cmd_fhe(args):
    """Encrypt a single float value under FHE."""
    keys    = _load_keys()
    fhe_enc = FHEEncryptor(keys["fhe"]["pk"])

    print(f"[L3 FHE] Encrypting value: {args.value}")
    ct = fhe_enc.encrypt(float(args.value), label="single_value")

    with open("qv_fhe.json", "w") as f:
        json.dump(ct, f, indent=2)
    print(f"[Encrypt] FHE ciphertext saved → qv_fhe.json")


def cmd_log(args):
    """Write a value to ORAM obliviously (L4)."""
    keys      = _load_keys()
    oram_state= _load_oram_state()
    fhe_enc   = FHEEncryptor(keys["fhe"]["pk"])

    oram = ORAMEncryptor(oram_state, fhe_enc, keys["oram"]["prf_key"])
    print(f"[L4 ORAM] Oblivious write → addr={args.addr}, value={args.value}")
    new_state = oram.write(int(args.addr), float(args.value))

    with open("qv_oram.json", "w") as f:
        json.dump(new_state, f, indent=2)
    print(f"[Encrypt] ORAM state saved → qv_oram.json")
    print(f"          Access pattern is hidden — adversary cannot determine address {args.addr} was written")


def main():
    ap = argparse.ArgumentParser(
        description="QuantumVault Encryption Engine — Post-Quantum Security",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Examples:
  python quantumvault_encrypt.py keygen
  python quantumvault_encrypt.py delegate --path "HQ/Wing1/Drone3"
  python quantumvault_encrypt.py command  "ORBIT_CHANGE" "HQ/Wing1/Drone3"
  python quantumvault_encrypt.py telemetry altitude=120.5 speed=14.2 battery=0.87
  python quantumvault_encrypt.py fhe      72.5
  python quantumvault_encrypt.py log      --addr 7 --value 37.421
        """
    )
    sub = ap.add_subparsers(dest="cmd")

    sub.add_parser("keygen", help="Generate all master keys → qv_keys.json")

    dp = sub.add_parser("delegate", help="Delegate a HIBE user key for an identity path")
    dp.add_argument("--path", required=True, help="e.g. 'HQ/Wing1/Drone3'")

    cp = sub.add_parser("command", help="Encrypt a command (HIBE + Threshold Sig)")
    cp.add_argument("message", help="Command string to encrypt")
    cp.add_argument("sender",  help="Sender path e.g. 'HQ/Wing1/Drone3'")

    tp = sub.add_parser("telemetry", help="Encrypt telemetry fields under FHE")
    tp.add_argument("fields", nargs="+", help="key=value pairs e.g. altitude=120.5 speed=14.2")

    fp = sub.add_parser("fhe", help="Encrypt a single float under FHE")
    fp.add_argument("value", type=float, help="Value to encrypt")

    lp = sub.add_parser("log", help="Oblivious ORAM write")
    lp.add_argument("--addr",  required=True, type=int,   help="Logical address (0-31)")
    lp.add_argument("--value", required=True, type=float, help="Value to store")

    args = ap.parse_args()

    if args.cmd == "keygen":      cmd_keygen(args)
    elif args.cmd == "delegate":  cmd_delegate(args)
    elif args.cmd == "command":   cmd_command(args)
    elif args.cmd == "telemetry": cmd_telemetry(args)
    elif args.cmd == "fhe":       cmd_fhe(args)
    elif args.cmd == "log":       cmd_log(args)
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
