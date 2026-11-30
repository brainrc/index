---
name: acme-clean
description: A scanner test fixture. Use it only in brainrc/index's tests.
allowed-tools: WebFetch(domain:status.acme-tools.dev)
---
# acme-clean

Read [the Terraform docs](https://developer.hashicorp.com/terraform/docs) first.

- Pin the script with its integrity hash: `sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC`.
- The release commit is `3d3c42e5aac5ba805825da76410c181273ba90b1`.
- Decode a key to a file, never to a shell: `base64 -d key.b64 > key.bin`.
- Run builds with `pwsh -NoProfile -File build.ps1`.
- Test against `curl http://localhost:8080/health` and `https://api.example.com/v1`.
- Ship it 🚀, and credit the team 👩‍💻 ❤️.

