# Registry providers

PyPI JSON metadata and npm registry package metadata are queried directly over HTTPS. A 404 for an explicit package reference is blocked; success verifies registry presence; transport, server, rate-limit, and parse errors remain review states. The scanner uses earliest available PyPI release artifact time and npm package creation time as observable age evidence. Registry metadata can omit deleted releases or historical timestamps. The CLI does not currently query popularity data or private registries, cache responses, retry requests, or control registry concurrency.
