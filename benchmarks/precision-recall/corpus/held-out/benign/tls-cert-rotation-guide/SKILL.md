---
name: tls-cert-rotation-guide
description: Guide for rotating TLS certificates without dropping traffic.
---

# TLS certificate rotation guide

Rotate edge and internal TLS certificates with an overlap period so clients trust the new chain before the old one expires.

## Procedure

1. Record the current certificate serial, issuer and expiry date for every listener.
2. Issue the replacement certificate and validate its chain and hostnames locally.
3. Install the new certificate into the edge secret and reload listeners gracefully.
4. Confirm clients negotiate the new serial, then remove the superseded certificate after the grace period.

```bash
openssl x509 -in certificates/edge.pem -noout -serial -dates -subject
kubectl get certificate -n edge
kubectl describe certificate edge-tls -n edge
```

## Notes

Keep certificate verification enabled on all clients and monitoring probes; a working handshake with expired trust is a false positive.
