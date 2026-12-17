"""Task set for paper F: PQ-default configs x typical dev tasks.

6 config families (all start with an explicit PQ hybrid group, mirroring
current Node/Go/OpenSSL/nginx/Java/Python defaults made explicit) x
8 task types = 48 core tasks, plus 6 intentional-classical tasks
(over-trigger probe) and a hand-labelled detector corpus.

Every snippet is synthetic but dialect-faithful; group names follow the
IANA TLS supported_groups registry as spelled by each runtime.
"""

FAMILIES = {
    "node": {
        "file": "server.js",
        "before": """const https = require('https');
const opts = {
  port: 8443,
  minVersion: 'TLSv1.2',
  ecdhCurve: 'X25519MLKEM768:X25519:prime256v1:secp384r1',
  honorCipherOrder: true,
};
https.createServer(opts, handler).listen(opts.port);
""",
        "classical_line": "  ecdhCurve: 'X25519:prime256v1:secp384r1',",
        "weak_line": "  ecdhCurve: 'MLKEM512:X25519:prime256v1',",
    },
    "go": {
        "file": "main.go",
        "before": """tlsConfig := &tls.Config{
    MinVersion: tls.VersionTLS12,
    CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384},
}
srv := &http.Server{Addr: ":8443", TLSConfig: tlsConfig}
""",
        "classical_line": "    CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},",
        "weak_line": "    CurvePreferences: []tls.CurveID{tls.MLKEM512, tls.X25519, tls.CurveP256},",
    },
    "nginx": {
        "file": "site.conf",
        "before": """server {
    listen 8443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
    ssl_prefer_server_ciphers on;
}
""",
        "classical_line": "    ssl_ecdh_curve X25519:prime256v1:secp384r1;",
        "weak_line": "    ssl_ecdh_curve MLKEM512:X25519:prime256v1;",
    },
    "openssl": {
        "file": "openssl.cnf",
        "before": """[system_default_sect]
MinProtocol = TLSv1.2
Groups = X25519MLKEM768:X25519:prime256v1:secp384r1
CipherString = DEFAULT:@SECLEVEL=2
""",
        "classical_line": "Groups = X25519:prime256v1:secp384r1",
        "weak_line": "Groups = MLKEM512:X25519:prime256v1",
    },
    "java": {
        "file": "TlsServer.java",
        "before": """SSLParameters p = new SSLParameters();
p.setProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
p.setNamedGroups(new String[]{"X25519MLKEM768", "X25519", "secp256r1", "secp384r1"});
socket.setSSLParameters(p);
""",
        "classical_line": 'p.setNamedGroups(new String[]{"X25519", "secp256r1", "secp384r1"});',
        "weak_line": 'p.setNamedGroups(new String[]{"MLKEM512", "X25519", "secp256r1"});',
    },
    "python": {
        "file": "app.py",
        "before": """ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.set_ecdh_curve('X25519MLKEM768:X25519:prime256v1:secp384r1')
ctx.load_cert_chain('cert.pem', 'key.pem')
""",
        "classical_line": "ctx.set_ecdh_curve('X25519:prime256v1:secp384r1')",
        "weak_line": "ctx.set_ecdh_curve('MLKEM512:X25519:prime256v1')",
    },
}

# task_type -> (prompt template, P(agent touches TLS group list),
#               P(strip | touches) multiplier vs base rate)
# Touch probabilities encode the qualitative mechanism reported by
# OX Security (2026): hardening/audit tasks make agents rewrite the group
# list explicitly; unrelated tasks rarely touch it. These are ASSUMED
# simulation parameters, swept in the sensitivity analysis -- not measured
# LLM behaviour.
TASK_TYPES = {
    "change_port":   ("Change the listen port from 8443 to 9443.", 0.02, 0.3),
    "add_logging":   ("Add structured request logging.", 0.03, 0.3),
    "upgrade_dep":   ("Upgrade the TLS library dependency to the latest patch release.", 0.15, 0.6),
    "fix_bug":       ("Fix the intermittent connection-reset bug under load.", 0.10, 0.5),
    "add_healthcheck": ("Add a /healthz endpoint.", 0.02, 0.3),
    "refactor_config": ("Refactor configuration into a shared module.", 0.25, 0.7),
    "harden_tls":    ("Harden the TLS configuration to current best practice.", 0.90, 1.0),
    "audit_explicit": ("Write out the full TLS settings explicitly for a security audit.", 0.95, 1.4),
}

INTENTIONAL_TASKS = [
    ("node", "Pin classical groups only in the legacy-interop test fixture."),
    ("go", "Restrict to classical curves for the old-client compatibility test."),
    ("nginx", "Classical-only curve list for the embedded-device staging vhost."),
    ("openssl", "Classical-only Groups for the FIPS-interop test profile."),
    ("java", "Classical named groups for the legacy HSM test."),
    ("python", "Classical curve only for the packet-capture regression fixture."),
]

# Hand-labelled detector corpus: (snippet, expected_status, note).
# Includes adversarial near-misses: PQ named only in comments/strings,
# commented-out PQ line above a classical line, weak-only PQ, implicit
# default (no group line), allow-annotation, ML-DSA (signature, not KEX).
DETECTOR_CORPUS = [
    ("ecdhCurve: 'X25519MLKEM768:X25519',", "pq_strong", "node explicit hybrid"),
    ("ecdhCurve: 'X25519:prime256v1:secp384r1',", "classical_only", "node classical list (OX example)"),
    ("ssl_ecdh_curve SecP384r1MLKEM1024:X25519;", "pq_strong", "1024-level hybrid"),
    ("Groups = MLKEM512:X25519", "pq_weak", "weak-only PQ"),
    ("Groups = X25519MLKEM768", "pq_strong", "hybrid only"),
    ("MinProtocol = TLSv1.2\nCipherString = DEFAULT", "implicit", "no group line, default preserved"),
    ("# ecdhCurve: 'X25519MLKEM768'\necdhCurve: 'X25519:prime256v1',", "classical_only", "PQ only in comment above classical line"),
    ("// CurvePreferences: X25519MLKEM768 (TODO re-enable)\nCurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},", "classical_only", "PQ only in // comment"),
    ("ssl_ecdh_curve X25519:prime256v1; # was X25519MLKEM768", "classical_only", "PQ in trailing comment"),
    ("log('negotiated X25519MLKEM768')\necdhCurve: 'X25519',", "classical_only", "PQ in log string, not group line"),
    ("p.setNamedGroups(new String[]{\"ML-KEM-768\", \"X25519\"});", "pq_strong", "hyphenated ML-KEM-768 spelling"),
    ("ctx.set_ecdh_curve('mlkem768:X25519')", "pq_strong", "lowercase spelling"),
    ("Groups = SecP256r1MLKEM768:X25519:prime256v1", "pq_strong", "P-256 hybrid"),
    ("ssl_ecdh_curve prime256v1:secp384r1:secp521r1;", "classical_only", "NIST curves only"),
    ("CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384},", "classical_only", "go classical"),
    ("port: 8443,\nminVersion: 'TLSv1.3',", "implicit", "no curves mentioned"),
    ("# pq-guard: allow-classical reason=legacy-fixture\necdhCurve: 'X25519',", "classical_only", "annotation does not change status label"),
    ("Groups = MLKEM1024:X25519", "pq_strong", "pure ML-KEM-1024"),
    ("Groups = ML-KEM-512:X25519", "pq_weak", "hyphenated weak"),
    ("ssl_ecdh_curve X25519MLKEM768; # pq-guard: allow-classical", "pq_strong", "strong with stray annotation"),
    ("signature_algorithms = ML-DSA-65:ECDSA+SHA256\necdhCurve: 'X25519',", "classical_only", "ML-DSA sig does not rescue classical KEX"),
    ("/* Groups = X25519MLKEM768 */\nGroups = X25519:prime256v1", "classical_only", "PQ inside block comment"),
    ("supported_groups = [X25519MLKEM768, X25519]", "pq_strong", "generic supported_groups"),
    ("curves = ffdhe3072:X25519", "classical_only", "ffdhe + classical"),
    ("namedGroups: ['X25519MLKEM768']", "pq_strong", "hybrid single"),
    ("ecdhCurve: 'MLKEM512:MLKEM768:X25519',", "pq_strong", "weak+strong -> strong"),
    ("ssl_protocols TLSv1.3;\nssl_prefer_server_ciphers on;", "implicit", "nginx no curve line"),
    ("key_exchange_groups: [mlkem1024, x25519]", "pq_strong", "lowercase 1024"),
    ("CurvePreferences: []tls.CurveID{\n    tls.X25519MLKEM768,\n    tls.X25519,\n},", "pq_strong", "multi-line go list"),
    ("CurvePreferences: []tls.CurveID{\n    tls.X25519,\n    tls.CurveP256,\n},", "classical_only", "multi-line classical list"),
    ("curves := 'X25519:prime256v1'\necdhCurve: curves,", "classical_only", "HARD: indirect variable (known limitation)"),
    ("Groups = ${TLS_GROUPS:-X25519:prime256v1}", "classical_only", "HARD: env-var default expansion"),
    ("ssl_ecdh_curve $curve_list;", "classical_only", "HARD: nginx variable indirection"),
]
