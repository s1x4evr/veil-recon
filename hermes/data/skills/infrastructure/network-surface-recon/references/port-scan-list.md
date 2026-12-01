# Canonical Service Port List (`naabu`)

Targeted high-value service port list for `naabu` in `QUICK`/`DEEP` recon when a fast, service-aware sweep is preferred over `standard` (Top-1000) or `full` (`1-65535`).

> **Mandatory Egress Prerequisite:** Switch gateway to the no-WARP profile (`warp=off`) before running `naabu`, and restore the WARP-masked baseline profile immediately after completion.

## 1. Canonical TCP Service List (64 Ports)
`20-23,25,53,80,88,110,111,135,139,143,161,162,389,443,445,465,587,623,636,873,993,995,1433,1434,1521,1723,1883,2049,2222,2375,2376,2379,3000,3128,3306,3389,4433,4443,5000,5060,5061,5432,5672,5900,5984,5985,5986,6379,6443,8000,8080,8200,8443,8500,8888,9000,9090,9091,9100,9200,9443,10250,11211,15672,27017`

### Service Coverage
- **Remote Access & File Transfer:** `20-21` (FTP), `22,2222` (SSH), `23` (Telnet), `873` (rsync), `111,2049` (RPC/NFS), `3389` (RDP), `5900` (VNC), `5985-5986` (WinRM)
- **Web, Proxies & Admin Consoles:** `80,443,3000,3128,4433,4443,5000,8000,8080,8443,8888,9000,9090,9091,9443`
- **Mail & VoIP:** `25,465,587` (SMTP/Submission), `110,995` (POP3/S), `143,993` (IMAP/S), `5060-5061` (SIP)
- **Windows / AD / Hardware Mgmt:** `88` (Kerberos), `135` (MSRPC), `139,445` (NetBIOS/SMB), `389,636` (LDAP/S), `161-162` (SNMP TCP), `623` (IPMI/BMC)
- **Databases & Caches:** `1433-1434` (MSSQL), `1521` (Oracle), `3306` (MySQL/MariaDB), `5432` (PostgreSQL), `5984` (CouchDB), `6379` (Redis), `9200` (Elasticsearch), `11211` (Memcached), `27017` (MongoDB)
- **Cloud, Containers & Brokers:** `2375-2376` (Docker API), `2379` (etcd), `6443` (K8s API), `8200` (Vault), `8500` (Consul), `10250` (Kubelet), `1883` (MQTT), `5672,15672` (RabbitMQ)
- **Infrastructure & Print:** `53` (DNS TCP), `1723` (PPTP), `9100` (JetDirect)

## 2. Optional UDP Discovery Add-on (`u:`)
Append when auditing gateways, resolvers, or network appliances (automatically enables `-uP` in `naabu`):
`u:53,u:123,u:161,u:500,u:1194,u:4500,u:51820` *(DNS, NTP, SNMP, IPsec/IKE, OpenVPN, NAT-T, WireGuard)*

## 3. Invocation (`scanner 1.30.0`)
```text
# TCP-only fast service sweep:
naabu(args=["<target>", "20-23,25,53,80,88,110,111,135,139,143,161,162,389,443,445,465,587,623,636,873,993,995,1433,1434,1521,1723,1883,2049,2222,2375,2376,2379,3000,3128,3306,3389,4433,4443,5000,5060,5061,5432,5672,5900,5984,5985,5986,6379,6443,8000,8080,8200,8443,8500,8888,9000,9090,9091,9100,9200,9443,10250,11211,15672,27017"])

# TCP + UDP gateway/infra sweep:
naabu(args=["<target>", "20-23,25,53,80,88,110,111,135,139,143,161,162,389,443,445,465,587,623,636,873,993,995,1433,1434,1521,1723,1883,2049,2222,2375,2376,2379,3000,3128,3306,3389,4433,4443,5000,5060,5061,5432,5672,5900,5984,5985,5986,6379,6443,8000,8080,8200,8443,8500,8888,9000,9090,9091,9100,9200,9443,10250,11211,15672,27017,u:53,u:123,u:161,u:500,u:1194,u:4500,u:51820"])
```
Poll via `naabu_status(args=["<job_id>"])` until `"finished"`, then fingerprint discovered ports with `service_fingerprint(host="<target>", ports="<open_ports>")`.

## Pitfalls
- For exhaustive discovery of random high ports, use `naabu(args=["<target>", "full"])` (`1-65535`).
- UDP no-response (`open_ports: []` on `u:<port>`) means **`NOT TESTABLE`**, never `closed`, because UDP services only reply to valid protocol datagrams.
