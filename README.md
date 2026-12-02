# Network Freedom

A small, cross-platform connectivity diagnostics toolkit. It measures DNS resolution, TCP connection setup and verified TLS handshakes to a single user-selected endpoint. No administrator access, packet interception or operating-system network changes are required.

## Install and run

Python 3.10+; no runtime dependencies.

```sh
python -m network_freedom example.com
python -m network_freedom example.com --json
python -m network_freedom localhost --port 8000 --no-tls
```

Optional editable installation: `python -m pip install -e .`.

## Architecture

- `probe.py`: input validation, timing and network checks.
- `__main__.py`: CLI, JSON reporting and exit codes.
- `tests/`: mocked checks, independent of internet availability.
- [Interpretation and limitations](docs/methodology.md).

## Tests

`python -m unittest discover -s tests -v`

## Scope

This is a diagnostic tool, not a VPN, proxy, packet manipulation driver or GoodbyeDPI replacement. DNS errors and TLS failures can have many causes; the results do not establish censorship. Only test endpoints you are permitted to access. Reports can contain IP addresses and hostnames, so review them before sharing.

## License

MIT.