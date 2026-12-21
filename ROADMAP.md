# Roadmap

Delivered in 0.1: catalog layer, rule layer and the `cbom-crypto` module.

Planned (not built):

1. `sbom-vuln`: map SBOM and vulnerability data to ISM patching controls.
2. `config-hardening`: sshd, TLS server and Wi-Fi configuration checks (picks up the controls
   the CBOM module can only send to manual review).
3. `essential-eight`: use the Essential Eight OSCAL profiles for maturity levels 1 to 3.
4. `ssp`: generate OSCAL system security plan and assessment plan documents.
5. Rule pack coverage beyond cryptography; a shared evidence model across modules.
6. PyPI release once the repository is public.
