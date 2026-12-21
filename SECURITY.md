# Fiber NOC V5.1 Security Edition

## Upgrade from V5
Run in the existing project directory. Stop the service before backing up the SQLite database. Keep backups private (they contain passwords and subscriber records).

```sh
docker compose down
(umask 077; cp -a data "data-backup-$(date +%Y%m%d-%H%M%S)")
```
Extract the archive over the project, never overwrite `data/config.json` with the example. The new container runs as UID/GID 10001. On ordinary Linux Docker (not rootless/userns-remap), grant ownership to this UID:

```sh
sudo chown -R 10001:10001 data
sudo chmod 700 data
sudo chmod 600 data/config.json
docker compose up -d --build
docker compose logs --tail=100 panel
```
For rootless or remapped Docker, use the mapped host UID instead. If SQLite cannot open the file, check directory and database ownership, not world-writable permissions. Check backups' ownership/permissions too.

## Access: loopback by default
Port 8080 binds to 127.0.0.1 on the server, not the public network. From your workstation, use an SSH tunnel (verify the server SSH host key):

```sh
ssh -N -L 8080:127.0.0.1:8080 YOUR_SSH_USER@SERVER_IP
```
Open http://127.0.0.1:8080 in your workstation browser. The remote segment travels inside SSH. This is not native HTTPS. Do not expose HTTP on a public interface. Docker/host firewalls must also be checked, especially on old Docker releases.

## Password hashing and roles
Existing admin password continues to work; migrate it to PBKDF2-HMAC-SHA256 (600000 iterations, random salt) by setting a new strong password. This also supports additional users without passing passwords in shell arguments. Run while the normal container is stopped:

```sh
docker compose stop panel
docker compose run --rm --no-deps panel python /app/manage_users.py admin --config /data/config.json
docker compose run --rm --no-deps panel python /app/manage_users.py technician --role technician --config /data/config.json
docker compose run --rm --no-deps panel python /app/manage_users.py viewer --role viewer --config /data/config.json
docker compose up -d panel
```
Replace `admin` with the existing web.user if different. Existing plaintext web passwords continue to work until changed. Additional accounts may be removed from web.users while stopped. Roles: admin = all; technician = dashboard and diagnostics; viewer = read-only dashboard/details. Access restrictions are enforced server-side; existing navigation can still show forbidden links (403). Device credentials remain plaintext in protected config.json; password hashing applies to web accounts only. Backups may contain previous plaintext passwords.

## Optional native HTTPS
Use a trusted certificate whose SAN matches the IP/DNS name used in the browser. Place cert and key in `data/` with ownership 10001 and restrictive permissions. Merge these keys into the existing config (do not replace the entire web object):

```json
{"web":{"tls":{"cert":"/data/tls.crt","key":"/data/tls.key"}},"security":{"require_https":true}}
```
Restart. For remote direct HTTPS access only on your management network, configure `NOC_BIND_IP=YOUR_MANAGEMENT_IP` in the project's `.env`; recreate the container and restrict host firewall and upstream ACL. Then use `https://YOUR_MANAGEMENT_IP:8080` (valid trusted cert required). Do not disable certificate validation. The application intentionally does not trust forwarded proxy headers; use native TLS or SSH tunnel rather than an HTTPS-terminating proxy without additional trusted-proxy configuration.

## Optional CIDR allowlists
Merge into `security` in data/config.json; examples only:

```json
{"security":{"device_networks":["192.168.100.0/24"],"client_networks":[],"require_https":false}}
```
Empty lists preserve compatibility (no application-level CIDR filter). Configure real management CIDRs before exposing the service. With device_networks enabled, device addresses must be literal IPs within those CIDRs. Invalid devices cause startup refusal. Client filter uses actual ASGI peer, not X-Forwarded-For; Docker or SSH forwarding can change visible source. Test before enabling to avoid lockout. It is not a substitute for firewall/egress ACL. Keep Telnet/SNMP on isolated management VLAN, restrict read-only SNMP and RouterOS accounts to monitoring server, avoid privileged credentials where firmware permits.

## Optional MikroTik API TLS
Enable API-SSL with a trusted server certificate on RouterOS separately. For each existing NAS in config.json add `"tls": true, "port": 8729, "ca_file": "/data/router-ca.pem"`. The host must match certificate SAN (IP SAN if literal IP). Uses default certificate and hostname verification, no insecure fallback. Existing API 8728 configurations remain unchanged until you opt in. Do not disable existing API service until TLS has been validated. No equipment settings are changed by this software.

## Limits / residual risks
- Basic authentication remains; 8 failed requests per observed source IP lead to a temporary 5-minute lockout (in-memory, resets on restart, can affect shared IPs). CSRF tokens are per-user/per-process plus same-origin checks. Security headers and no-store are applied. Web action logs record user/role/path/status, not passwords or bodies. Docker rotates stdout logs (10 MB x 3); not a tamper-proof audit log.
- Read-only container root filesystem, all Linux capabilities dropped, no-new-privileges, non-root, private data mount. Existing collector schedules and DB schema unchanged. Raw Telnet debug disabled. Manual diagnostics retain V5 rate limits; no independent request queue cap was added.
- Not implemented: device-secret encryption, 2FA, automated backups, dependency lockfile/CVE audit, SNMP community hiding from process arguments. Telnet/SNMPv2c and legacy API are still cleartext. Use network isolation. HTTPS and RouterOS TLS require your certificates/configuration.
- Tests: 16 local unit/integration-style tests (including synthetic 5000 ONU, mocked device dependency, ASGI middleware tests). No actual Docker build, live network, full browser or penetration test performed here. Test installation on a staging instance before production.

## V6.4 update
Browser login uses server-side expiring sessions; explicit non-browser HTTP Basic remains available. Only Admin and Viewer are exposed (legacy Technician is treated as Viewer). The previous blanket statement that the app never writes to OLT applies to monitoring only: guarded, manually enabled Admin actions now include ONU reboot and access VLAN 3000 on UNI1. They are off by default, require confirmation and live identity verification, and never execute arbitrary CLI input or save flash automatically. Running-config backups may contain plaintext secrets; mode 0600 in the 0700 backup directory, download restricted to Admin. Do not expose HTTP/Telnet to the public Internet.
