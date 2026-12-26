# test

The [Chromium fixtures](https://chromium.googlesource.com/chromium/src/+/6dc9bc3bdaea5c35ed6d41fceab2f7a3a2227c4f/components/test/data/crx_file/)
in `chromium/` cover production, test and absent publisher proofs. They come from
Chromium 157.0.8103.79 and retain the [Chromium license](chromium/LICENSE).
The expected results follow [Chromium's verifier tests](https://chromium.googlesource.com/chromium/src/+/6dc9bc3bdaea5c35ed6d41fceab2f7a3a2227c4f/components/crx_file/crx_verifier_unittest.cc).

Create an RSA private key

```
$ openssl genrsa -out rsa2048-key.pem 2048
```

Create a EC private key using the NIST P-256 curve

```
$ openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out ec256-key.pem
```
