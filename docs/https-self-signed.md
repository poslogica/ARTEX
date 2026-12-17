# HTTPS with a self-signed certificate (nginx)

This is an internal-only HTTPS setup. nginx terminates TLS with a self-signed
certificate and keeps proxying to ARTEX over HTTP on `127.0.0.1:8787`. ARTEX
itself does not change its listener. Browsers show the normal self-signed
certificate warning; choose **Advanced → Proceed** to use the app.

For the complete nginx block — forwarded headers, SSE buffering off, upload
limits, the HTTP→HTTPS redirect, and `ARTEX_TRUSTED_PROXIES` — use the
[reverse proxy deployment guide](../README.md#reverse-proxy-deployment-https--exposing-only-443).
This page only adds the certificate and its nginx settings.

## 1. Generate the certificate

The generator is [scripts/generate_tls_cert.py](../scripts/generate_tls_cert.py).
It needs Python and an `openssl` executable:

- **Linux:** Python 3 and OpenSSL from the distribution.
- **macOS:** Python 3 and the system `openssl` (LibreSSL works).
- **Windows:** Python 3 plus OpenSSL. Git for Windows includes `openssl.exe`;
  install OpenSSL or point the script at the executable with `--openssl` or
  `ARTEX_OPENSSL` if it is not on PATH.

From the repository root:

```sh
python3 scripts/generate_tls_cert.py --host artex.internal
```

Add every hostname or IP users put in the browser URL:

```sh
python3 scripts/generate_tls_cert.py \
  --host artex.internal --host localhost \
  --ip 127.0.0.1 --ip 192.168.1.50
```

If no `--host`/`--ip` is given, the certificate covers `localhost`, this
machine's hostname, and the loopback addresses `127.0.0.1` / `::1`.

The script writes:

- `certs/artex-selfsigned.crt` — the certificate
- `certs/artex-selfsigned.key` — its private key (`0600` on POSIX)

It refuses to overwrite an existing pair unless `--force` is passed; `--days`
sets the lifetime (default 365). The whole `certs/` directory is ignored by git
and is excluded from the Docker build context — **never commit a generated
certificate or key**. On Windows, restrict the key file's ACL as for any private
key; `os.chmod` cannot express Windows ACLs.

The certificate is valid only for the names and IP addresses supplied to the
script. With a self-signed certificate a name mismatch still produces a browser
warning, so list the names users actually use.

## 2. Enable it in nginx

Point the TLS server block at the generated pair (use absolute paths; nginx
resolves relative paths against its own configuration directory):

```nginx
server {
    listen 443 ssl;
    server_name artex.internal;

    ssl_certificate     /path/to/ARTEX/certs/artex-selfsigned.crt;
    ssl_certificate_key /path/to/ARTEX/certs/artex-selfsigned.key;

    # ... the proxy_pass and headers from the reverse proxy guide ...
}
```

If nginx runs in a container, mount only the certificate directory read-only,
for example `-v "$PWD/certs:/etc/nginx/certs:ro"`, and use those container
paths in the two `ssl_certificate*` lines. Do not copy the key into an image.

Keep the rest of the reverse proxy setup from the README:

- `proxy_set_header Host $host;`
- `proxy_set_header X-Forwarded-Proto $scheme;`
- `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`
- set `ARTEX_TRUSTED_PROXIES` to the address ARTEX sees nginx connect from
  (this keeps the per-client login rate limit correct and enables HSTS)
- `proxy_buffering off`, the long `proxy_read_timeout`, `proxy_http_version 1.1`
  and `proxy_set_header Connection ""` for SSE
- `client_max_body_size 513m` and `proxy_request_buffering off` for uploads
- the port-80 `return 301 https://$host$request_uri;` redirect

Check and reload nginx after editing:

```sh
sudo nginx -t
sudo nginx -s reload
```

## 3. Verify

```sh
curl -k https://artex.internal/api/health     # {"ok":true}
curl -kI https://artex.internal/              # web UI response
```

Then open `https://artex.internal/` in a browser, proceed past the certificate
warning, log in, and confirm that a live page (for example the task/activity
stream) updates. A page that loads but never receives live updates means nginx
is buffering the SSE response — check the README settings above.

This setup encrypts the connection but does not prove the server's identity to
the browser; use it only on networks where that is acceptable.

## 4. Renew or replace

Re-run the generator with the same names and `--force`, then test and reload
nginx. No ARTEX restart is required:

```sh
python3 scripts/generate_tls_cert.py --host artex.internal --force
sudo nginx -t && sudo nginx -s reload
```
