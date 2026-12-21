# Fiber NOC 6 — development preview (based on v5.1 security)
This is an additive update, not a replacement of the architecture. Existing data/config remain authoritative.

## Changes
- Multiple named RouterOS NAS/BGP sources can be added or edited in Settings. Existing single MikroTik config is preserved on migration to the multiple-device format. No RouterOS write RPCs.
- Bind an OLT to one or more NAS names (include BGP where applicable), to limit MAC/VLAN matching to those sources. An empty list retains previous behavior.
- Subscriber matching from a UTF-8 CSV billing export, using fresh MAC+VLAN correlated data, NAS, and IP/MAC. Conflicting IP/MAC or ambiguous IDs do not attach automatically. This is an import adapter, not a live billing DB integration.
- Subscriber name/search and ONU/OLT Rx in overview; billing card on ONU detail.
- VLAN preview validates target, ONU identity, freshness and range. No configuration commands sent. Current VLAN is FDB observation, not configured UNI VLAN. Public IP and DHCP leases are exclusively managed by billing.
- Existing read-only collectors, auth, throttled workers, and DB schema preserved. No new production secrets or sample records included.

## Update
Back up existing source and data while the service is stopped. Extract this ZIP to the existing project folder, preserving your existing docker-compose.yml if customized and all data/ files, especially config.json and onu.db. Rebuild with `docker compose up -d --build`. Default Compose security/bind is the v5.1 version; **keep your actual working port configuration**. Follow SECURITY.md and maintain management-only access. UID/GID 10001 must be able to read data and write config/database.

## Billing integration (temporary export)
The read-only export adapter reads `data/subscribers.csv` if present. See subscribers.example.csv for columns (demo data only). Export UTF-8, use atomic file replacement, keep permissions 0600 and ownership readable by container UID 10001. Fields id,name,nas,ip,mac mandatory (ip or mac may be empty); fields contract,address,tariff,balance,status optional. NAS names must match configuration. Do not publish subscriber data. CSV file timestamp is shown; data is not necessarily live. To connect to the real DB, provide database engine, sanitized schema and agreed read-only query/view. Never send production passwords in chat.
 
## Remaining work / no live changes
Live VLAN changes are deliberately disabled: exact BDCOM UNI VLAN syntax and existing configuration not yet verified. Need output of an ONU's current config and supported command help plus a test ONU. Need a safe read/verify/rollback protocol and separate credentials before enabling. This version is a development preview, not production validated. No OLT or MikroTik contacted in tests.
