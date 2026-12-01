# EMBER v2 extractor

Origin: Elastic/Endgame EMBER, commit d97a0b523de02f3fe5ea6089d080abacab6ee931.
Upstream: https://github.com/elastic/ember
Source-code license: GNU AGPL version 3, as stated in the upstream LICENSE.txt.
The separate downloadable dataset has an MIT license; that does not make the
extractor source MIT. Preserve LICENSE.txt and the full AGPL-3.0.txt text.

ember_features.py is the compatibility-adjusted extractor already used in this
project's legacy environment. It is now versioned in the repository instead of
depending on undocumented changes inside site-packages.

Compatibility changes relative to upstream include selecting feature objects
rather than dictionary keys, handling LIEF API differences and singleton input
for string FeatureHasher. The numerical feature order remains EMBER v2 (2381).

Both training and worker import this same file. Its SHA-256 is stored in the
native model manifest and checked against the worker response. Changing its
feature semantics requires revalidation and a new model manifest; never merely
edit a checksum to bypass compatibility checks.
