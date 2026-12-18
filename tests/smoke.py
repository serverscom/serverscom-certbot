"""Exercise the real CLI, Certbot installers and ACME client on loopback only."""
import json
import os
import ssl
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socket import create_connection
from threading import Thread
from urllib.request import urlopen

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

if os.getenv("SERVERSCOM_TEST_CONTAINER") != "1" or Path.cwd() != Path("/test"):
    sys.exit("Run sh tests/integration.sh to create an isolated test container")

PEM = serialization.Encoding.PEM
live = Path("/etc/serverscom-certbot/live/example.com")
mode = sys.argv[1]
use_pebble = mode == "certbot"


def key(path):
    private = ec.generate_private_key(ec.SECP256R1())
    Path(path).write_bytes(private.private_bytes(
        PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return private


def issue(name, private, serial, parent=None, signer=None, ca=False):
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    usage = x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                          data_encipherment=False, key_agreement=False, key_cert_sign=ca,
                          crl_sign=ca, encipher_only=False, decipher_only=False)
    cert = (x509.CertificateBuilder().subject_name(subject)
            .issuer_name(parent.subject if parent else subject)
            .serial_number(serial).public_key(private.public_key())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=14))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
            .add_extension(usage, True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(private.public_key()), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                (signer or private).public_key()), False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False))
    return cert.sign(signer or private, hashes.SHA256())


os.umask(0o077)
root_key, issuer_key = key("root.key"), key("issuer.key")
api_key, site_key = key("api.key"), key("site.key")
root = issue("test-root", root_key, 1, ca=True)
issuer = issue("test-issuer", issuer_key, 2, root, root_key, ca=True)
api = issue("api.servers.com", api_key, 3, root, root_key)
Path("root.pem").write_bytes(root.public_bytes(PEM))
Path("api.pem").write_bytes(api.public_bytes(PEM))
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("api.pem", "api.key")
response = {"id": "Cert1", "status": "ready", "type": "letsencrypt"}
events = []


record_path = "/v1/dns/domains/Z1/records"
challenge_host = "_acme-challenge.example.com" if use_pebble else "_acme-challenge.www.example.com"
challenge = {"name": challenge_host, "type": "TXT", "ttl": 300, "data": "A" * 43}
other_record = dict(challenge, domain_id="Z1", id="R1", data="B" * 42 + "A")
records = [other_record]
actions = []


def publish_txt(added=None):
    # Pebble validates against the actual DNS server. Its management API only
    # clears whole RRsets, so republish all surviving TXT values on cleanup.
    if not use_pebble:
        return

    def send(action, **data):
        with urlopen(f"http://127.0.0.1:8055/{action}", data=json.dumps(data).encode(), timeout=5):
            pass

    if added is None:
        send("clear-txt", host=challenge_host + ".")
    for record in records if added is None else [added]:
        send("set-txt", host=challenge_host + ".", value=record["data"])


class API(BaseHTTPRequestHandler):
    def parse_request(self):
        if not super().parse_request():
            return False
        if self.headers.get("Authorization") != "Bearer offline":
            self.send_error(401)
            return False
        return True

    def reply(self, body, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if isinstance(body, list):
            self.send_header("X-Total", str(len(body)))
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        path = self.path.partition("?")[0]
        if path == "/v1/ssl_certificates/letsencrypt/Cert1":
            self.reply(response)
        elif path == "/v1/events":
            self.reply(events)
        elif path == "/v1/dns/domains":
            self.reply([{"name": "example.com", "id": "Z1", "delegation_status": "delegated"}])
        elif path == record_path:
            self.reply(records)
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path != record_path:
            return self.send_error(400)
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        value = data.get("data")
        if not isinstance(value, str) or len(value) != 43 or data != dict(challenge, data=value):
            return self.send_error(422)
        record = dict(data, domain_id="Z1", id=f"R{len(actions) + 2}")
        records.append(record)
        actions.append("POST")
        publish_txt(record)
        self.reply(record, 201)

    def do_DELETE(self):
        match = next((r for r in records if self.path == record_path + "/" + r["id"]), None)
        if not match:
            return self.send_error(404)
        records.remove(match)
        actions.append("DELETE")
        publish_txt()
        self.send_response(204)
        self.end_headers()


# Go's HTTPS proxy support lets the fixture serve the real API hostname
# on a random loopback port, leaving :443 free for the web server.
class Proxy(BaseHTTPRequestHandler):
    def do_CONNECT(self):
        if self.path != "api.servers.com:443":
            return self.send_error(403)
        self.send_response(200)
        self.end_headers()
        with tls.wrap_socket(self.connection, server_side=True) as conn:
            API(conn, self.client_address, self.server)


proxy = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
Thread(target=proxy.serve_forever, daemon=True).start()
client_env = dict(PATH=os.environ["PATH"], SSL_CERT_FILE="/test/root.pem",
                  REQUESTS_CA_BUNDLE="/test/root.pem", NO_PROXY="localhost,127.0.0.1",
                  HTTPS_PROXY=f"http://127.0.0.1:{proxy.server_port}")


def cli(*args, **variables):
    env = dict(client_env, SERVERS_API_TOKEN="offline", **variables)
    subprocess.run(["serverscom-certbot", *args], env=env, check=True)


def check_dns_hooks():
    # Certbot may retry either hook. Preserve the parallel TXT validation.
    for _ in range(2):
        cli("dns-auth", "--zone", "example.com", "--propagation-delay", "0",
            CERTBOT_IDENTIFIER="www.example.com", CERTBOT_VALIDATION=challenge["data"])
        assert records == [other_record, dict(challenge, domain_id="Z1", id="R2")]
    for _ in range(2):
        cli("dns-cleanup", "--zone", "example.com",
            CERTBOT_DOMAIN="www.example.com", CERTBOT_VALIDATION=challenge["data"])
        assert records == [other_record]
    print("Certbot DNS-01 hooks preserved the other TXT challenge", flush=True)


def start_pebble():
    cert = issue("localhost", key("pebble.key"), 5, root, root_key)
    Path("pebble.pem").write_bytes(cert.public_bytes(PEM))
    config = dict(listenAddress="127.0.0.1:14000", managementListenAddress="127.0.0.1:15000",
                  certificate="pebble.pem", privateKey="pebble.key", httpPort=5002, tlsPort=5001,
                  profiles={"default": {"description": "ACME integration", "validityPeriod": 7776000}})
    Path("pebble.json").write_text(json.dumps({"pebble": config}))
    # Require fresh DNS proof on every order, including renewals.
    env = dict(PATH=os.environ["PATH"], PEBBLE_AUTHZREUSE="0", PEBBLE_VA_NOSLEEP="1",
               PEBBLE_WFE_NONCEREJECT="0")
    dns = subprocess.Popen(["pebble-challtestsrv", "-doh", ""], env=env)
    acme = subprocess.Popen(["pebble", "-config", "pebble.json", "-dnsserver", "127.0.0.1:8053"], env=env)
    context = ssl.create_default_context(cafile="root.pem")
    directory = "https://localhost:14000/dir"
    for _ in range(100):
        if dns.poll() is not None or acme.poll() is not None:
            raise RuntimeError("Pebble or the DNS server exited during startup")
        try:
            with urlopen(directory, context=context, timeout=1):
                pass
            with urlopen("https://localhost:15000/roots/0", context=context, timeout=1) as ca:
                Path("pebble-root.pem").write_bytes(ca.read())
            publish_txt(other_record)
            return directory
        except OSError:
            time.sleep(0.1)
    raise TimeoutError("Pebble or the DNS server did not start")


def check_certbot():
    server = start_pebble()
    Path("api.token").write_text("offline")
    hook = "/usr/local/bin/serverscom-certbot"
    options = "--zone example.com --token-file /test/api.token"
    issue_args = ["certonly", "--manual", "--preferred-challenges", "dns", "--server", server,
                  "--agree-tos", "--register-unsafely-without-email",
                  "--manual-auth-hook", f"{hook} dns-auth {options} --propagation-delay 0",
                  "--manual-cleanup-hook", f"{hook} dns-cleanup {options}",
                  "-d", "example.com", "-d", "*.example.com"]
    # Renewal must retrieve both hooks and the ACME server from the lineage.
    renew_args = ["renew", "--force-renewal", "--no-random-sleep-on-renew"]
    previous = None
    for args in (issue_args, renew_args):
        subprocess.run(["certbot", *args, "--non-interactive", "--cert-name", "example.com"],
                       env=client_env, check=True, timeout=60)
        lineage = Path("/etc/letsencrypt/live/example.com")
        subprocess.run(["openssl", "verify", "-CAfile", "pebble-root.pem", "-untrusted",
                        lineage / "chain.pem", lineage / "cert.pem"], check=True)
        leaf = x509.load_pem_x509_certificate((lineage / "fullchain.pem").read_bytes())
        sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        assert sorted(sans.value.get_values_for_type(x509.DNSName)) == ["*.example.com", "example.com"]
        assert leaf.serial_number != previous
        previous = leaf.serial_number
        assert records == [other_record], records
        assert actions == ["POST", "POST", "DELETE", "DELETE"], actions
        actions.clear()
        print(f"Certbot {args[0]} validated apex and wildcard via DNS-01 and cleaned up TXT records", flush=True)


def check(serial):
    assert x509.load_pem_x509_certificate((live / "cert.pem").read_bytes()).serial_number == serial
    if mode == "standalone":
        print(f"{mode} stored certificate {serial}", flush=True)
        return
    context = ssl.create_default_context(cafile="root.pem")
    for _ in range(50):
        try:
            with create_connection(("127.0.0.1", 443), timeout=1) as sock:
                with context.wrap_socket(sock, server_hostname="example.com") as https:
                    cert = x509.load_der_x509_certificate(https.getpeercert(binary_form=True))
                    if cert.serial_number == serial:
                        print(f"{mode} served certificate {serial}", flush=True)
                        return
        except ssl.SSLCertVerificationError:
            raise
        except OSError:
            pass  # The worker may still be restarting.
        time.sleep(0.1)
    raise AssertionError(f"{mode} did not serve certificate {serial}")


if mode == "certbot":
    check_certbot()
    sys.exit(0)
elif mode == "nginx":
    Path("/etc/nginx/sites-enabled/default").write_text(
        "server { listen 80; server_name example.com; root /var/www/html; }\n")
    subprocess.run(["nginx"], check=True)
    reload_command = "nginx -t && nginx -s reload"
elif mode == "apache":
    Path("/etc/apache2/conf-enabled/servername.conf").write_text("ServerName localhost\n")
    Path("/etc/apache2/sites-enabled/000-default.conf").write_text(
        "<VirtualHost *:80>\nServerName example.com\nDocumentRoot /var/www/html\n</VirtualHost>\n")
    subprocess.run(["apachectl", "start"], check=True)
    reload_command = "apachectl configtest && apachectl graceful"
else:
    assert mode == "standalone"
    reload_command = "true"

if mode == "standalone":
    check_dns_hooks()

hook = f'{reload_command} && echo "$RENEWED_LINEAGE" >> /test/hooks'
for serial in (10, 11):
    leaf = issue("example.com", site_key, serial, issuer, issuer_key)
    response["certificate"] = (leaf.public_bytes(PEM) + issuer.public_bytes(PEM)).decode()
    if serial == 10:
        cli("certonly", "-d", "example.com", "--certificate-id", "Cert1",
            "--key-path", "/test/site.key", "--deploy-hook", hook, "--" + mode)
        cli("sync")  # Seed the initial checkpoint before the renewal event.
    else:
        events.append({"id": "E1", "event_name": "ssl_certificate.renewal_finished",
                       "payload": {"ssl_certificate": {"id": "Cert1"}}})
        cli("sync")
    check(serial)
cli("sync", "--full")
assert Path("hooks").read_text().splitlines() == [str(live)] * (2 if mode == "standalone" else 1)
certs = subprocess.check_output(["certbot", "certificates"], text=True)
assert "No certificates found" in certs, certs
