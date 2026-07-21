# Architecture

```mermaid
flowchart LR
    A[Host system activity<br/>syscalls, file changes] --> B[Linux auditd<br/>kernel audit framework]
    B --> C[Auditbeat<br/>systemd service]
    C -->|HTTPS localhost:9200| D[(Elasticsearch<br/>single-node, Docker)]
    D --> E[Kibana<br/>dashboards + Discover<br/>localhost:5601]

    subgraph Host[Linux Mint 22.3 host]
        A
        B
        C
    end

    subgraph Docker[Docker Compose stack]
        D
        E
    end
```

## Component notes

- **auditd** — Linux kernel audit framework. Rules defined in `config/auditbeat.yml` cover process execution (`execve`), identity file changes (`/etc/passwd`, `/etc/shadow`, `/etc/sudoers`), SSH config tampering, and kernel module loads.
- **Auditbeat** — Elastic-maintained log shipper. Runs on the host (not in Docker) because it needs kernel access for syscall auditing.
- **Elasticsearch** — Single-node cluster, security disabled, bound to `127.0.0.1` only. Lab-only configuration; see Limitations in the main README.
- **Kibana** — Web UI for Discover queries and dashboards.
