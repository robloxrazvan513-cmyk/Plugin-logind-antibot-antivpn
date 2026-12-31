# DMD Security

Premium authentication, anti-bot and anti-proxy plugin for Paper/Spigot.

## Build
Requires JDK 21 and Maven 3.9+.

```bash
mvn clean package
```

The shaded plugin is generated at `target/dmd-security-1.0.0.jar`. GitHub Actions also builds it on every push; download the artifact from the Actions run.

## Install
1. Copy the JAR into the server's `plugins/` directory.
2. Start the server once to generate `plugins/DMDSecurity/config.yml` and the SQLite database.
3. Review the config and restart the server.
4. Give administrators `dmdsecurity.admin`.

Commands: `/register <password> <confirm>`, `/login <password>`, `/dmdsecurity reload`.

Passwords are stored as PBKDF2-HMAC-SHA256 hashes with a unique random salt. The anti-proxy lookup is performed during asynchronous pre-login, never on the main server thread. The default IP reputation endpoint is ip-api.com; review its terms and configure a suitable provider for your use case.

## Compatibility
Built against Paper API 1.21.4 and Java 21. Other server versions are not guaranteed. The requested value “26.4.1” is not a recognized Java version or Paper API coordinate, so this initial build targets the stable Paper 1.21.4 API.
