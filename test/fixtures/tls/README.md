# Throwaway TLS key for the tests

`key.pem` and `cert.pem` are a self-signed certificate for `localhost` (EC P-256, valid until 2126), made only so
`test/pqprobe.test.ts` can run a real `node:tls` server (OpenSSL) and check that the scanner's TLS hello is one a real
TLS stack answers. They protect nothing, are used nowhere else, and are not secret.

Made with:

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout key.pem -out cert.pem -days 36500 -subj "/CN=localhost"
