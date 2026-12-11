# Local API

Run `slopguard serve` to bind to `127.0.0.1:7331`. The API rejects non-loopback bind addresses because this implementation has no authentication or authorization.

- `GET /api/v1/health` returns local service status.
- `POST /api/v1/scans` accepts JSON `{ "files": [{"path": "requirements.txt", "content": "requests>=2"}], "offline": false }` and returns the same decision report used by the CLI.

The API analyzes only the submitted source text. It does not open server filesystem paths or fetch arbitrary URLs. Requests are limited to 2 MB, 128 file entries, 500 KB per file, and 256 extracted references. Scans are not persisted, progress events are not streamed, and user-specific authorization is not provided. Keep the service bound to loopback; it is not designed for remote or multi-user access.
