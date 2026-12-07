# Loopback transport certificates

These locally generated EC P-256 certificates and the deliberately public test
server key are fixtures for the private loopback TLS server. They do not identify
an application user. The leaf covers only `localhost` and is valid for ten years
from fixture generation (September 2026). Tests explicitly supply `ca.der` to the
private test connector. Production `connect` always uses the WebPKI root store;
there is no environment variable, setting, or public API to install this CA.
