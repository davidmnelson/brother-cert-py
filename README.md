# brother-cert-py
A lightweight Python utility for automating TLS certificate installation and renewal on Brother printers. Useful for shorter-lived certs obtained through services like Let's Encrypt and ZeroSSL. 

Known working models:
* HL-L3280CDW

## Command-line options

| Option | Required | Description |
| ------ | -------- | ----------- |
| `--hostname HOST` | Yes | Hostname of the printer. Use one that is valid for the TLS cert. |
| `--list` | No | List existing certificates. |
| `--cert FILE` | Conditional | Path to certificate file, preferably fullchain. |
| `--key FILE` | Conditional | Path to private key file. |
| `--password-file FILE` | No | Path to a text file containing your printer's password. As an alternative you can set an environment variable BROTHER_CERT_PASSWORD. If neither is set, then you will be prompted for the password. |
| `--insecure` | No | Disable TLS verification. Useful for initial setup where the printer has a self-signed cert, or cases where it has expired. |
| `--help` | No | Display usage information. |