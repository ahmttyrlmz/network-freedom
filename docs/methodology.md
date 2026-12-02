# Diagnostic methodology

The tool runs DNS first using the operating system resolver, then TCP and finally TLS if requested. Each stage reports wall-clock elapsed time. A successful TLS check uses the standard certificate trust store and hostname verification; it does not disable certificate validation.

## Interpretation

- DNS failure: possible typo, unavailable resolver, DNS configuration issue or network restriction.
- TCP failure: possible routing problem, firewall policy, unavailable service or timeout.
- TLS failure: possible clock or certificate error, protocol mismatch, interception or server configuration problem.

A single observation does not identify the cause. Compare with an authorized known-good endpoint and repeat under controlled conditions. DNS resolution uses the OS resolver, whose timeout is independent of the socket timeout. TCP and TLS are separate connections, so each may resolve a different address. The tool does not collect packets or transmit reports to a telemetry service.

## Reproducibility

Unit tests replace network operations with mocks. Real-world performance and compatibility require separate testing on Windows, Linux and macOS; no throughput or censorship-circumvention claims are made.