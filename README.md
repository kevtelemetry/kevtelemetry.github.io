# kevtelemetry

Telemetry from known exploited vulnerabilities, recorded in an isolated lab next to normal use of the same server. For people who write and test detections.

Read it at **https://kevtelemetry.github.io**

- `rules/<CVE>/`: Sigma, Suricata, YARA and osquery detections
- `telemetry/<CVE>.zip`: logs, network traffic (JSON and pcap), rules and checksums
- `tools/`: the scripts that clean the recordings

Everything is provided "as is", without warranty. Test detections before production use. You are responsible for how you use them. See [DISCLAIMER.md](DISCLAIMER.md).

Rules and scripts are under the [MIT License](LICENSE). Articles and telemetry are under [CC BY 4.0](LICENSE-CONTENT).
