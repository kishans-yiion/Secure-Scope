"""TLS verified SSL context builder for Windows and Linux environments."""

import ssl
from typing import List


def create_verified_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    try:
        import certifi
        ctx.load_verify_locations(cafile=certifi.where())
    except Exception:
        pass
    if hasattr(ssl, "enum_certificates"):
        try:
            pem_blocks: List[str] = []
            for store in ("ROOT", "CA"):
                for cert, encoding, trust in ssl.enum_certificates(store):
                    if encoding == "x509_asn" and (trust is True or "1.3.6.1.5.5.7.3.1" in trust):
                        pem_blocks.append(ssl.DER_cert_to_PEM_cert(cert))
            if pem_blocks:
                ctx.load_verify_locations(cadata="\n".join(pem_blocks))
        except Exception:
            pass
    return ctx
