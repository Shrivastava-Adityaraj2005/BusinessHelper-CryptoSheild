import ssl
import socket
from cryptography import x509
from cryptography.hazmat.backends import default_backend

def get_tls_certificate(domain):

    try:
        ctx = ssl.create_default_context()

        with socket.create_connection((domain,443),timeout=3) as sock:
            with ctx.wrap_socket(sock,server_hostname=domain) as ssock:

                cert_bin = ssock.getpeercert(True)

                cert = x509.load_der_x509_certificate(
                    cert_bin,
                    default_backend()
                )

                subject = cert.subject.rfc4514_string()
                issuer = cert.issuer.rfc4514_string()

                return {
                    "domain":domain,
                    "issuer":issuer,
                    "subject":subject
                }

    except:
        return None