# Bundles Signed by Rugix 1.5.1

Rugix Bundler 1.5.1 created and signed these bundles. Tests use them to check that
bundles and signature configurations of earlier releases verify as before.

- `unsigned.rugixb`: a bundle with one execute payload and no signatures.
- `ecdsa.rugixb`: `unsigned.rugixb` signed with an ECDSA P-256 key issued by
  `ecdsa-root.crt`.
- `hybrid.rugixb`: `ecdsa.rugixb` additionally signed with an ML-DSA-65 key issued by
  `ml-dsa-root.crt`.
- `other-root.crt`: an unrelated ECDSA P-256 root that signed none of the bundles.

The root and signer certificates are valid until November 2126. The private keys
were discarded.
