gp-saml-cli
============

`gp-saml-cli` is a Go CLI for interactive GlobalProtect SAML login flows that end in an OpenConnect command you can run from a terminal.

The current implementation uses a Chromium-family browser running with remote debugging enabled. It does not embed a GUI toolkit and it no longer ships Python helpers.

Build
=====

```sh
go build -o gp-saml-cli .
```

Usage
=====

Default mode is gateway mode. Point it at a gateway host and it will walk the SAML flow, then print an OpenConnect command using the returned cookie.

```sh
./gp-saml-cli vpn.company.com
```

If your VPN only exposes a portal first, use `--portal`. Portal mode does not try to connect directly. It logs in to the portal and prints the available gateways so you can rerun the command against a real gateway host.

```sh
./gp-saml-cli --portal portal.company.com
```

The browser must already be running with remote debugging enabled on the port the CLI expects.

```sh
google-chrome --remote-debugging-port=9222
```

Useful flags:

- `--portal`: query a portal and list available gateways
- `--gateway`: force gateway mode explicitly
- `--clientos=Windows`: useful when a VPN only advertises SAML for supported client OS values
- `--remote-debugging-port=PORT`: use a non-default DevTools port
- `--no-verify`: ignore invalid TLS certificates
- `--allow-insecure-crypto`: allow legacy TLS behavior when the VPN requires it
- `--`: pass remaining arguments through to the generated `openconnect` command

Example
=======

```sh
./gp-saml-cli vpn.company.com -- --csd-wrapper=hip-report.sh
```

Typical output in gateway mode is an OpenConnect command similar to:

```sh
echo 'cookie-value' |
    sudo openconnect --protocol=gp --user='user@example.com' --os=linux-64 --usergroup=gateway:prelogin-cookie --passwd-on-stdin vpn.company.com --csd-wrapper=hip-report.sh
```

License
=======

GPLv3 or newer
