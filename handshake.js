// Real TLS handshake probe (Node >= 24.5 / OpenSSL 3.5+).
// Usage: node handshake.js '<server-ecdhCurve-or-auto>' [certDir]
// Prints one JSON line: negotiated protocol + ephemeral key info, or error.
// Client offers a broad list so the *server* config decides the outcome:
// this isolates whether the server's group list still permits PQ.
const tls = require('tls'), fs = require('fs'), path = require('path');
const curve = process.argv[2] || 'auto';
const dir = process.argv[3] || __dirname;
const key = fs.readFileSync(path.join(dir, 'key.pem'));
const cert = fs.readFileSync(path.join(dir, 'cert.pem'));
const CLIENT_GROUPS =
  'X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM1024:MLKEM768:MLKEM512:X25519:prime256v1:secp384r1:secp521r1';
const srv = tls.createServer(
  { key, cert, ecdhCurve: curve, minVersion: 'TLSv1.3' },
  (s) => s.end('ok'));
srv.on('error', (e) => { console.log(JSON.stringify({ server_curve: curve, error: String(e) })); process.exit(0); });
srv.listen(0, '127.0.0.1', () => {
  const port = srv.address().port;
  const c = tls.connect(
    { port, host: '127.0.0.1', rejectUnauthorized: false,
      minVersion: 'TLSv1.3', ecdhCurve: CLIENT_GROUPS },
    () => {
      console.log(JSON.stringify({
        server_curve: curve, protocol: c.getProtocol(),
        ephemeral: c.getEphemeralKeyInfo(),
        node: process.version, openssl: process.versions.openssl }));
      c.end(); srv.close();
    });
  c.on('error', (e) => {
    console.log(JSON.stringify({ server_curve: curve, error: String(e),
      node: process.version, openssl: process.versions.openssl }));
    srv.close();
  });
});
