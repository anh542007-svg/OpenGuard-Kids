"""AES-GCM for aliases and audit IPs. The lab key is wrapped by the Windows user's DPAPI."""
import base64
import os
from functools import lru_cache
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@lru_cache(maxsize=1)
def cipher():
    from server.db import DATA
    supplied=os.environ.get("OGK_DATA_KEY")
    if supplied:
        return AESGCM(base64.b64decode(supplied,validate=True))
    if os.name!="nt":
        raise RuntimeError("Linux: set OGK_DATA_KEY to a persistent base64 AES-256 key")
    import win32crypt
    path=DATA/"privacy.dpapi"
    if not path.exists():
        raw=AESGCM.generate_key(bit_length=256)
        wrapped=win32crypt.CryptProtectData(raw,"OGK server key",None,None,None,0)
        temp=path.with_suffix(".tmp")
        temp.write_bytes(wrapped)
        temp.replace(path)
    return AESGCM(win32crypt.CryptUnprotectData(path.read_bytes(),None,None,None,0)[1])


def seal(value,field):
    nonce=os.urandom(12)
    return "gcm."+base64.b64encode(nonce+cipher().encrypt(nonce,value.encode(),field.encode())).decode()


def reveal(value,field):
    data=base64.b64decode(value[4:],validate=True)
    return cipher().decrypt(data[:12],data[12:],field.encode()).decode()
