from OpenSSL import crypto

def create_self_signed_cert():
    # Create key
    key = crypto.PKey()
    key.generate_key(crypto.TYPE_RSA, 2048)

    # Create certificate
    cert = crypto.X509()
    cert.get_subject().CN = "localhost"
    cert.set_serial_number(1000)
    cert.gmtime_adj_notBefore(0)
    cert.gmtime_adj_notAfter(365*24*60*60)  # 1 year
    cert.set_issuer(cert.get_subject())
    cert.set_pubkey(key)
    cert.sign(key, 'sha256')

    with open("cert.pem", "wb") as f:
        f.write(crypto.dump_certificate(crypto.FILETYPE_PEM, cert))
    with open("key.pem", "wb") as f:
        f.write(crypto.dump_privatekey(crypto.FILETYPE_PEM, key))

    print("✅ Sertifikat yaratildi: cert.pem va key.pem")
    print("📍 Papka: C:\\Users\\admin\\secure_web_system")

if __name__ == "__main__":
    create_self_signed_cert()