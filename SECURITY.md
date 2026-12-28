# Security

The signer holds merchants' keys, so we take reports about it seriously.

**Report privately** through GitHub: this repository's **Security** tab → **Report a vulnerability**.
Please don't open a public issue for anything that could put funds at risk. We'll reply within 3 days.

In scope: anything that lets someone other than the merchant make the signer sign, read or leak the seed,
or bypass `policy.yaml` (assets, caps, fee limits, cold addresses).
