# Threat model

SlopGuard treats scanned files, paths, package references, and registry responses as untrusted. It skips symlinks in recursive tree scans, limits individual file reads to 2 MB, disables HTTP redirects, sets a request timeout, and never invokes project package managers or scripts. Staged scans read content from Git's index. Reports contain extracted package references, not full source files. Credentials embedded in Python direct-URL and VCS requirements are omitted from finding references.

Remaining security considerations include bounded registry response bodies, retry behavior, caching, safe rich HTML reports, durable audit history, and CI release-signature verification. SlopGuard is not a comprehensive malware or vulnerability scanner. Do not treat ALLOW as proof of package safety.
