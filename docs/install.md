# Installation

Two VMs on pve2, deliberately separated: the web tier faces the lab's existing
nginx edge, and the worker — the only component that makes outbound requests to
customer websites — sits on its own network with no route to anything else in the
lab.

| | Web | Worker |
|---|---|---|
| VM | 120 `tce-scan-web-01` | 121 `tce-scan-worker-01` |
| Network | vmbr0, 192.168.1.120/24 | vmbr60, 192.168.60.10/24 |
| Runs | Next.js, PostgreSQL | Python worker |
| Inbound | 3000 from the nginx edge only | none |
| Outbound | none required | 80/443 to public addresses, 53 to the configured resolvers, 5432 to the web VM |

## 1. Provision

```
ops/provision-web.sh      # creates VM120 from the Ubuntu cloud template
ops/provision-worker.sh   # creates VM121 and its isolated bridge
```

Both scripts are idempotent, create nothing that already exists, and never touch
an existing VM. Read them before running: they print every `qm` command they
will issue and stop on the first failure.

`provision-worker.sh` refuses to run until `vmbr60` exists; it prints the stanza
to add to the host's `/etc/network/interfaces` rather than editing host
networking itself. That stanza masquerades `192.168.60.0/24` out of `vmbr0`,
with one exception that must come first:

```
post-up iptables -t nat -A POSTROUTING -s 192.168.60.0/24 -d 192.168.1.120 -j RETURN
```

Without it the worker reaches the database as the hypervisor's own address, and
the web VM's policy — which admits 5432 from the worker alone — drops it. The
exception keeps the worker's source address intact, so the web VM needs a route
back to the worker network through the hypervisor:

```
ip route add 192.168.60.0/24 via <pve2 vmbr0 address>
```

## 2. Configure

On each VM:

```
git clone https://github.com/tcecure/url-scanner.git /opt/tcescan
cd /opt/tcescan
cp .env.example .env
```

Fill in `.env`. At minimum:

- `POSTGRES_PASSWORD` and a matching `DATABASE_URL` (web VM: `@db:5432`; worker
  VM: `@192.168.1.120:5432`).
- `IP_HASH_SALT` — `openssl rand -hex 32`. Changing it later makes existing
  hashed submitter addresses uncomparable, which is acceptable but noted.
- `DB_BIND=192.168.1.120` on the web VM so PostgreSQL is reachable from the
  worker network and nowhere else. Never `0.0.0.0`.
- `WEB_BIND=192.168.1.120` on the web VM so the nginx edge can reach the
  application. Published container ports bypass the host's input chain, so pair
  it with `ops/web-nftables.conf`, which admits 3000 from the edge and 5432 from
  the worker only.
- `MAIL_TRANSPORT`. Leave as `log` until a TCecure sending identity exists;
  messages are still written to `email_outbox` so the flow is complete and
  auditable, but nothing leaves the network. See [mail](#mail) for the live
  transport.

No secret belongs in the repository, in a report, or in a log line. The mail
password is read from the environment only.

### Mail

Production sends through the Google Workspace SMTP relay, which authorizes by
source address rather than by password, so no mailbox credential exists and no
individual's address appears on scanner mail:

```
MAIL_TRANSPORT=smtp
SMTP_HOST=smtp-relay.gmail.com
SMTP_PORT=587
SMTP_USER=
SMTP_PASSWORD=
MAIL_FROM=site-scan-no-reply@tcecure.com
MAIL_REPLY_TO=info@tcecure.com
MAIL_FROM_NAME=TCecure
```

The mailer only calls `login()` when `SMTP_USER` is set, so leaving both blank
is what selects unauthenticated relay; STARTTLS and certificate verification
still apply. `MAIL_FROM` need not be a mailbox — replies go to `MAIL_REPLY_TO`.

The relay is configured in the Workspace admin console under Apps → Google
Workspace → Gmail → Routing → SMTP relay service: senders restricted to the
domain, TLS required, SMTP authentication off, and the worker's egress address
allowed as a `/32`. Omitting the mask is rejected as
`550 5.7.0 Mail relay denied`, which reads like a credential problem but is the
source address not matching. An address change on the worker's egress therefore
breaks sending until the console entry is updated.

The worker needs TCP 587 outbound; `ops/worker-nftables.conf` admits it.

## 3. Start

Web VM:

```
docker compose up -d --build
```

This runs the migrations (a one-shot `migrate` service that must exit cleanly
before `web` starts) and then the application on 127.0.0.1:3000.

Worker VM:

```
docker compose -f docker-compose.worker.yml up -d --build
```

## 4. Create a reviewer

```
read -rs -p 'Reviewer password: ' STAFF_PASSWORD; echo; export STAFF_PASSWORD
docker compose run --rm -e STAFF_PASSWORD migrate \
  npm run staff -- add reviewer@tcecure.com "Reviewer Name" reviewer
unset STAFF_PASSWORD
```

The password is typed into a silent prompt and passed by name, so it appears
neither in shell history nor in the argument list of any process on the host.
Only `@tcecure.com` addresses are accepted.

## 5. Edge

Install `ops/nginx/scan.tcecure.com.conf` on the existing edge host
(192.168.1.55), then:

```
# 1. The certificate first: the vhost below references files that do not exist
#    yet, so installing it before this point makes `nginx -t` fail.
certbot certonly --webroot -w /var/www/html -d scan.tcecure.com

# 2. Then the vhost.
ln -s /etc/nginx/sites-available/scan.tcecure.com /etc/nginx/sites-enabled/
nginx -t && systemctl reload nginx
```

The port 80 server block above serves `/.well-known/acme-challenge/` from
`/var/www/html`, so the webroot challenge works before any TLS exists. Renewals
use the same path and need no further changes.

Certbot needs `scan.tcecure.com` to resolve publicly first. Until the DNS record
exists, the vhost serves the staging name with a self-signed certificate and an
allow-list of lab addresses — see [operations.md](operations.md).

## 6. Confirm

```
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:3000/      # 200
docker compose logs --tail 20 web
docker compose -f docker-compose.worker.yml logs --tail 20 worker     # "queue empty"
```

Then walk one request through end to end against a TCecure-owned domain, as
described in [operations.md](operations.md#verifying-a-deployment). Never point
the service at a domain TCecure does not own or has not been authorized for.
