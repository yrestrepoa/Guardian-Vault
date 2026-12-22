export default {
  // WebAuthn needs a secure context and a domain: use http://localhost.
  server: { host: 'localhost', port: 5173, strictPort: true },
  build: { target: 'es2023' },
};
