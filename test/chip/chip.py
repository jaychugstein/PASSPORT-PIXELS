# A pretend e-passport chip for testing Passport Pixels on a computer. Written separately from the app's own crypto
# (pycryptodome for DES/AES/CMAC, python-ecdsa for the curves, cryptography + asn1crypto for the signed EF.SOD), so a
# mistake in the app can't hide behind the same mistake here. Talks over stdin/stdout: one APDU per line in hex.
import sys, os, hashlib, random
from Crypto.Cipher import DES3, AES, DES
from Crypto.Hash import CMAC
from ecdsa import curves, ellipticcurve
from asn1crypto import cms, core, x509 as ax509, algos
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
import datetime

opts = dict(a.split('=') for a in sys.argv[2:] if '=' in a)
img = open(sys.argv[1], 'rb').read()
MODE = opts.get('mode', 'bac')            # bac: BAC and PACE both; pace: PACE only; baconly: no EF.CardAccess
CIPHER = int(opts.get('cipher', '2'))     # 1 3DES, 2 AES-128, 3 AES-192, 4 AES-256
PARAM = int(opts.get('param', '13'))
SIG = opts.get('sig', 'rsa')              # rsa, pss, ecdsa (brainpool), ecdsa-p256
TAMPER = opts.get('tamper', '')           # 'dg1': the signed hash of DG1 won't match
EXTRAS = opts.get('extras', '1') == '1'
rng = random.Random(7)

def tlv(tag, val):
    t = tag.to_bytes((tag.bit_length() + 7) // 8, 'big')
    l = len(val)
    if l < 128: L = bytes([l])
    elif l < 256: L = bytes([0x81, l])
    elif l < 65536: L = bytes([0x82, l >> 8, l & 255])
    else: L = bytes([0x83, l >> 16, (l >> 8) & 255, l & 255])
    return t + L + val

def cd(t):
    v = lambda c: int(c) if c.isdigit() else (ord(c) - 55 if c.isalpha() else 0)
    return str(sum(v(c) * w for c, w in zip(t, [7, 3, 1] * 20)) % 10)
NUM, DOB, EXP = opts.get('num', 'L898902C3'), '740812', '120415'
L2 = NUM + cd(NUM) + 'UTO' + DOB + cd(DOB) + 'F' + EXP + cd(EXP) + 'ZE184226B<<<<<'
L2 = L2 + cd(L2[:10] + L2[13:20] + L2[21:43]) if len(L2) == 42 else L2
L2 = (L2 + '<' * 44)[:44] if len(L2) != 44 else L2
MRZ = 'P<UTOERIKSSON<<ANNA<MARIA'.ljust(44, '<') + L2
KEY = NUM + cd(NUM) + DOB + cd(DOB) + EXP + cd(EXP)
DG1 = tlv(0x61, tlv(0x5F1F, MRZ.encode()))
face = tlv(0x5F2E, b'FAC\x00010\x00' + bytes(38) + img)
DG2 = tlv(0x75, tlv(0x7F61, bytes([2, 1, 1]) + tlv(0x7F60, tlv(0xA1, bytes([0x80, 1, 1])) + face)))
files = {0x0101: DG1, 0x0102: DG2}
tags = [0x61, 0x75]
if EXTRAS:
    from PIL import Image, ImageDraw
    import io
    im = Image.new('L', (240, 80), 255); d = ImageDraw.Draw(im)
    for i in range(0, 200, 3): d.line([(20 + i, 50 + int(15 * __import__('math').sin(i / 12))), (23 + i, 50 + int(15 * __import__('math').sin((i + 3) / 12)))], fill=0, width=3)
    b = io.BytesIO(); im.save(b, 'JPEG', quality=70)
    files[0x0107] = tlv(0x67, bytes([2, 1, 1]) + tlv(0x5F43, b.getvalue())); tags.append(0x67)
    files[0x010B] = tlv(0x6B, tlv(0x5C, bytes.fromhex('5F0E5F115F2B')) + tlv(0x5F0E, b'ERIKSSON<<ANNA<MARIA') + tlv(0x5F11, b'ZENITH<UTOPIA') + tlv(0x5F2B, b'19740812')); tags.append(0x6B)
    files[0x010C] = tlv(0x6C, tlv(0x5C, bytes.fromhex('5F195F26')) + tlv(0x5F19, b'PASSPORT OFFICE<ZENITH') + (tlv(0x5F26, bytes.fromhex('20020415')) if opts.get('bcd') == '1' else tlv(0x5F26, b'20020415'))); tags.append(0x6C)
files[0x011E] = tlv(0x60, tlv(0x5F01, b'0107') + tlv(0x5F36, b'040000') + tlv(0x5C, bytes(tags)))

# ---- EF.SOD: hashes of the files, signed by a made-up document signer
def make_sod():
    halg = 'sha256'
    class DGH(core.Sequence): _fields = [('n', core.Integer), ('h', core.OctetString)]
    class DGHs(core.SequenceOf): _child_spec = DGH
    class LSO(core.Sequence): _fields = [('version', core.Integer), ('alg', algos.DigestAlgorithm), ('hashes', DGHs)]
    lso = LSO({'version': 0, 'alg': {'algorithm': halg}, 'hashes': [{'n': fid & 0xFF, 'h': (bytes(32) if (TAMPER == 'dg1' and fid == 0x0101) else hashlib.sha256(files[fid]).digest())} for fid in sorted(files) if fid != 0x011E]}).dump()
    if SIG == 'rsa' or SIG == 'pss': key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    elif SIG == 'ecdsa-p256': key = ec.generate_private_key(ec.SECP256R1())
    else: key = ec.generate_private_key(ec.BrainpoolP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, 'UT'), x509.NameAttribute(NameOID.COMMON_NAME, 'Utopia Document Signer')])
    now = datetime.datetime(2020, 1, 1)
    cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(7).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=4000)).sign(key, hashes.SHA256())
    cder = cert.public_bytes(serialization.Encoding.DER)
    md = hashlib.sha256(lso).digest()
    attrs = cms.CMSAttributes([cms.CMSAttribute({'type': 'content_type', 'values': ['1.2.840.113549.1.7.1']}), cms.CMSAttribute({'type': 'message_digest', 'values': [md]})])
    tbs = attrs.dump()  # SET OF
    if SIG == 'rsa': sig = key.sign(tbs, padding.PKCS1v15(), hashes.SHA256()); salg = {'algorithm': 'sha256_rsa'}
    elif SIG == 'pss':
        sig = key.sign(tbs, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        salg = {'algorithm': 'rsassa_pss', 'parameters': {'hash_algorithm': {'algorithm': 'sha256'}, 'mask_gen_algorithm': {'algorithm': 'mgf1', 'parameters': {'algorithm': 'sha256'}}, 'salt_length': 32, 'trailer_field': 'trailer_field_bc'}}
    else: sig = key.sign(tbs, ec.ECDSA(hashes.SHA256())); salg = {'algorithm': 'sha256_ecdsa'}
    if TAMPER == 'sig': sig = sig[:-6] + bytes(6) if SIG.startswith('ecdsa') else bytes([sig[0] ^ 1]) + sig[1:]
    acert = ax509.Certificate.load(cder)
    si = cms.SignerInfo({'version': 'v1', 'sid': cms.SignerIdentifier({'issuer_and_serial_number': {'issuer': acert.issuer, 'serial_number': 7}}),
        'digest_algorithm': {'algorithm': 'sha256'}, 'signed_attrs': attrs, 'signature_algorithm': salg, 'signature': sig})
    sd = cms.SignedData({'version': 'v3', 'digest_algorithms': [{'algorithm': 'sha256'}], 'encap_content_info': {'content_type': '2.23.136.1.1.1', 'content': lso},
        'certificates': [acert], 'signer_infos': [si]})
    ci = cms.ContentInfo({'content_type': 'signed_data', 'content': sd}).dump()
    if opts.get('ber') == '1':   # indefinite length, like US passports
        hl = 2 + (ci[1] & 0x7F if ci[1] & 0x80 else 0)
        ci = b'\x30\x80' + ci[hl:] + b'\x00\x00'
    return tlv(0x77, ci)
files[0x011D] = make_sod()

# ---- EF.CardAccess: one PACEInfo
def oid_body(c): return bytes([0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, c])
CA = tlv(0x31, tlv(0x30, tlv(0x06, oid_body(CIPHER)) + tlv(0x02, b'\x02') + tlv(0x02, bytes([PARAM]))))
CURVES = {12: curves.NIST256p, 13: curves.BRAINPOOLP256r1, 15: curves.NIST384p, 16: curves.BRAINPOOLP384r1, 17: curves.BRAINPOOLP512r1, 18: curves.NIST521p}

# ---- state
st = dict(app=False, sel=None, sm=None, ssc=None, kenc=None, kmac=None, klen=16, rnd_ic=None, pace={})
def sw(r, s): return r + bytes([s >> 8, s & 255])
def pad(b, k): b = b + b'\x80'; return b + bytes((-len(b)) % k)
def unpad(b): b = b.rstrip(b'\x00'); assert b[-1:] == b'\x80'; return b[:-1]
def parity(k): return bytes(((x & 0xFE) | (0 if bin(x & 0xFE).count('1') % 2 else 1)) for x in k)
def kdf(K, c, cipher):
    d = K + c.to_bytes(4, 'big')
    if cipher <= 2:
        k = hashlib.sha1(d).digest()[:16]
        return parity(k) if cipher == 1 else k
    h = hashlib.sha256(d).digest(); return h[:24] if cipher == 3 else h
def retail(k, m):
    h = bytes(8); a = DES.new(k[:8], DES.MODE_ECB); b = DES.new(k[8:16], DES.MODE_ECB)
    for i in range(0, len(m), 8): h = a.encrypt(bytes(x ^ y for x, y in zip(h, m[i:i+8])))
    return a.encrypt(b.decrypt(h))
def cmac8(k, m): c = CMAC.new(k, ciphermod=AES); c.update(m); return c.digest()[:8]
def tdes(k): return DES3.new(k + k[:8], DES3.MODE_CBC, bytes(8))

def sm_unwrap(a):
    aes = st['sm'] == 'aes'; B = 16 if aes else 8
    st['ssc'] = (int.from_bytes(st['ssc'], 'big') + 1).to_bytes(B, 'big')
    lc = a[4]; body = a[5:5+lc]; p = 0; dos = b''; d87 = None; le = None; mac = None
    while p < len(body):
        t = body[p]; l = body[p+1]; u = 2
        if l == 0x81: l = body[p+2]; u = 3
        v = body[p+u:p+u+l]
        if t == 0x8E: mac = v; break
        dos += body[p:p+u+l]
        if t in (0x87, 0x85): d87 = (t, v)
        if t == 0x97: le = v[0]
        p += u + l
    m = st['ssc'] + pad(a[:4], B) + (pad(dos, B) if dos else b'')
    want = cmac8(st['kmac'], m) if aes else retail(st['kmac'], m)
    if mac != want: return None
    data = b''
    if d87:
        c = d87[1][1:] if d87[0] == 0x87 else d87[1]
        if aes: iv = AES.new(st['kenc'], AES.MODE_ECB).encrypt(st['ssc']); data = unpad(AES.new(st['kenc'], AES.MODE_CBC, iv).decrypt(c))
        else: data = unpad(tdes(st['kenc']).decrypt(c))
    return data, le
def sm_wrap(data, status, odd=False):
    aes = st['sm'] == 'aes'; B = 16 if aes else 8
    st['ssc'] = (int.from_bytes(st['ssc'], 'big') + 1).to_bytes(B, 'big')
    r = b''
    if data:
        p = pad(data, B)
        if aes: iv = AES.new(st['kenc'], AES.MODE_ECB).encrypt(st['ssc']); e = AES.new(st['kenc'], AES.MODE_CBC, iv).encrypt(p)
        else: e = tdes(st['kenc']).encrypt(p)
        r += tlv(0x85, e) if odd else tlv(0x87, b'\x01' + e)
    r += bytes([0x99, 2, status >> 8, status & 255])
    m = pad(st['ssc'] + r, B)
    r += bytes([0x8E, 8]) + (cmac8(st['kmac'], m) if aes else retail(st['kmac'], m))
    return sw(r, status)

def point(c, P):
    n = (c.curve.p().bit_length() + 7) // 8
    return b'\x04' + P.x().to_bytes(n, 'big') + P.y().to_bytes(n, 'big')
def unpoint(c, b):
    n = (len(b) - 1) // 2; x = int.from_bytes(b[1:1+n], 'big'); y = int.from_bytes(b[1+n:], 'big')
    assert c.curve.contains_point(x, y); return ellipticcurve.PointJacobi(c.curve, x, y, 1, c.order)

def handle(a):
    cla, ins, p1, p2 = a[:4]
    if st['sm'] is None or (cla & 0x0C) != 0x0C:
        if ins == 0xA4 and p1 == 0x04:
            st['app'] = a[5:12] == bytes.fromhex('A0000002471001'); st['sel'] = None; st['sm'] = None
            return sw(b'', 0x9000 if st['app'] else 0x6A82)
        if ins == 0xA4 and p1 == 0x02:
            fid = int.from_bytes(a[5:7], 'big')
            if fid == 0x011C and not st['app'] and MODE != 'baconly': st['sel'] = CA; return sw(b'', 0x9000)
            return sw(b'', 0x6A82)
        if ins == 0xB0 and st['sel'] is CA:
            off = (p1 << 8) | p2; n = a[4] or 256; return sw(CA[off:off+n], 0x9000)
        if ins == 0x84:
            if MODE == 'pace' or not st['app']: return sw(b'', 0x6985)
            st['rnd_ic'] = bytes(rng.randrange(256) for _ in range(8)); return sw(st['rnd_ic'], 0x9000)
        if ins == 0x82:
            h = hashlib.sha1(KEY.encode()).digest()[:16]; ke = kdf(h, 1, 1); km = kdf(h, 2, 1)
            e, m = a[5:37], a[37:45]
            if retail(km, pad(e, 8)) != m: return sw(b'', 0x6300)
            s = tdes(ke).decrypt(e)
            if s[8:16] != st['rnd_ic']: return sw(b'', 0x6300)
            kic = bytes(rng.randrange(256) for _ in range(16)); r = tdes(ke).encrypt(st['rnd_ic'] + s[:8] + kic)
            seed = bytes(x ^ y for x, y in zip(s[16:32], kic))
            st.update(sm='3des', kenc=kdf(seed, 1, 1), kmac=kdf(seed, 2, 1), ssc=st['rnd_ic'][4:] + s[4:8])
            return sw(r + retail(km, pad(r, 8)), 0x9000)
        if ins == 0x22:   # MSE:Set AT
            if a[2:4] != b'\xC1\xA4': return sw(b'', 0x6A86)
            st['pace'] = dict(step=0); return sw(b'', 0x9000)
        if ins == 0x86:
            P = st['pace']; c = CURVES[PARAM]
            data = a[5:5+a[4]]; assert data[0] == 0x7C
            inner = data[2:] if data[1] < 0x80 else data[3:]
            if P.get('step') == 0:
                P['s'] = bytes(rng.randrange(256) for _ in range(16))
                kpi = kdf(hashlib.sha1(KEY.encode()).digest(), 3, CIPHER)
                z = tdes(kpi).encrypt(P['s']) if CIPHER == 1 else AES.new(kpi, AES.MODE_CBC, bytes(16)).encrypt(P['s'])
                P['step'] = 1; return sw(tlv(0x7C, tlv(0x80, z)), 0x9000)
            tag = inner[0]; l = inner[1]; u = 2
            if l == 0x81: l = inner[2]; u = 3
            v = inner[u:u+l]
            if P['step'] == 1 and tag == 0x81:
                pt = unpoint(c, v); k = rng.randrange(1, c.order); P['kmap'] = k
                H = pt * k; s = int.from_bytes(P['s'], 'big'); P['G'] = c.generator * s + H
                P['step'] = 2; return sw(tlv(0x7C, tlv(0x82, point(c, c.generator * k))), 0x9000)
            if P['step'] == 2 and tag == 0x83:
                pt = unpoint(c, v); k = rng.randrange(1, c.order); mine = P['G'] * k
                K = pt * k; n = (c.curve.p().bit_length() + 7) // 8; kx = K.x().to_bytes(n, 'big')
                P.update(ke=kdf(kx, 1, CIPHER), km=kdf(kx, 2, CIPHER), my=point(c, mine), their=v, step=3)
                return sw(tlv(0x7C, tlv(0x84, P['my'])), 0x9000)
            if P['step'] == 3 and tag == 0x85:
                oid = oid_body(CIPHER)
                def pk(pt): return tlv(0x7F49, tlv(0x06, oid) + tlv(0x86, pt))
                tok = (lambda d: retail(P['km'], pad(d, 8))) if CIPHER == 1 else (lambda d: cmac8(P['km'], d))
                if tok(pk(P['my'])) != v: return sw(b'', 0x6300)
                st.update(sm='3des' if CIPHER == 1 else 'aes', kenc=P['ke'], kmac=P['km'], ssc=bytes(8 if CIPHER == 1 else 16), app=False)
                return sw(tlv(0x7C, tlv(0x86, tok(pk(P['their'])))), 0x9000)
            return sw(b'', 0x6985)
        return sw(b'', 0x6982 if st['sm'] is None else 0x6988)
    u = sm_unwrap(a)
    if u is None: st['sm'] = None; return sw(b'', 0x6988)
    data, le = u
    if ins == 0xA4 and p1 == 0x04:
        st['app'] = data == bytes.fromhex('A0000002471001'); return sm_wrap(b'', 0x9000 if st['app'] else 0x6A82)
    if ins == 0xA4:
        fid = int.from_bytes(data[:2], 'big')
        if not st['app'] or fid not in files: st['sel'] = None; return sm_wrap(b'', 0x6A82)
        st['sel'] = files[fid]; return sm_wrap(b'', 0x9000)
    if ins in (0xB0, 0xB1):
        if st['sel'] is None: return sm_wrap(b'', 0x6986)
        want = le or 256
        if ins == 0xB0: off = (p1 << 8) | p2; return sm_wrap(st['sel'][off:off+want], 0x9000)
        off = int.from_bytes(data[2:2+data[1]], 'big'); chunk = st['sel'][off:off+want-4]
        return sm_wrap(tlv(0x53, chunk), 0x9000, odd=True)
    return sm_wrap(b'', 0x6D00)

for line in sys.stdin:
    line = line.strip()
    if line == 'RESET': st.update(app=False, sel=None, sm=None, pace={}); print('OK', flush=True); continue
    try: r = handle(bytes.fromhex(line))
    except Exception as e: sys.stderr.write('chip error: %r\n' % e); r = bytes([0x6F, 0x00])
    print(r.hex(), flush=True)
