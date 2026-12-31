# Hunter Network Security 2.0.0

Plugin for Purpur/Paper 1.21.4 and Java 21.

## Included
- Account registration and login with PBKDF2-HMAC-SHA256 password hashes.
- Login attempt limits and login timeout.
- IP intelligence lookup, configurable cache, proxy/hosting checks and fail-open/fail-closed behavior.
- Staff permission bypasses, security audit log (`plugins/HunterNetworkSecurity/security.log`) and staff alerts.
- Shared account database through MySQL for multiple backend servers.

**Anti-Bot and join-flood protection are intentionally not included.**

## Installation
1. Download the shaded JAR from the GitHub Actions artifact.
2. Put the JAR in the `plugins` folder of each Purpur backend that should use the account system.
3. Start each backend once to generate `config.yml`, then stop it.
4. For one backend only, leave MySQL disabled (local SQLite).
5. For Lobby + Survival + other backends, create a MySQL database and dedicated user. Set the same `storage.mysql.enabled: true`, JDBC URL, username and password on every backend.
6. Start the backends and verify the plugin startup log.

Do not expose MySQL publicly. Restrict its network access to the Minecraft backend hosts and use a strong unique password. Use TLS for database connections.

## Permissions
- `dmdsecurity.admin` — reload configuration.
- `dmdsecurity.alerts` — receive security alerts.
- `dmdsecurity.bypass.auth` — bypass account authentication.
- `dmdsecurity.bypass.account` — bypass account registration IP limits.
- IP bypasses can be configured under `settings.bypass.ips` using individual addresses or CIDR ranges.

## Network requirements
The plugin is a Bukkit/Purpur backend plugin, not a Velocity proxy plugin. Install it on every backend where you need its checks. Shared MySQL makes account records available across those backends; in-memory login sessions and IP cache remain local to each backend.

For premium account bypass, use `online-mode=true` or correctly configured Velocity modern forwarding with a secret, and prevent direct public access to backend ports. Never rely on UUID version alone as proof of authentication.

## IP lookup notes
The default endpoint is ip-api.com and may have rate limits or service availability limitations. IP reputation checks are not perfect and can produce false positives/negatives. The default `fail-mode: open` allows a connection when the lookup service is unavailable. Change to `closed` only if you accept rejecting players during provider outages.
