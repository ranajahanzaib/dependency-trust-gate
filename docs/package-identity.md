# Package identity

Python import names and PyPI distribution names differ. The CLI maps a small set of common aliases (`sklearn`, `PIL`, `cv2`, `yaml`, `bs4`, `dotenv`, `dateutil`, and `Crypto`). In particular, `cv2` can come from several distributions; the default mapping is a heuristic, not a guaranteed replacement. npm scoped package roots are retained while subpaths are removed. Internal registries and organization-specific aliases are not supported.
