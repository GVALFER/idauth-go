# Authentication boundaries

Keep raw passwords, password hashes, tokens, cookies, OAuth credentials and provider responses out of logs. Use HTTPS. Supply a high-entropy server-only secret of at least 32 bytes. Separate services may share it only if they belong to the same authentication trust boundary.

The optional signed context cache is readable by its holder. Only include public account data. GET and HEAD requests can continue to read a revoked or changed account until the cache TTL elapses. Leave caching disabled when immediate read revocation is required. Renewals, unsafe requests, logout and direct session operations consult storage. Never treat a database error as a valid session.

The default client check compares the entire User-Agent. Bind IP only with an application-supplied trusted source. These checks complement application security. The application owns proxy trust, TLS, CSRF, CORS, authorization, reauthentication, rate limits and appropriate limits on concurrent password work. The default Argon2id settings allocate about 64 MiB per operation.

OAuth links accounts by verified email when no existing provider link is present. Enable this only when local email ownership is verified. Protect registration endpoints and validate custom fields. Make registration idempotent and enforce unique email and provider constraints in storage. Signed transaction cookies expire after ten minutes and carry readable data. Never use a provider token as a session.

Report suspected issues privately to the maintainers. Avoid including real credentials or customer data.
