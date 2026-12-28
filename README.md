# brother-cert-py
A lightweight Python utility for automating TLS certificate installation on Brother printers. Useful for shorter-lived certs obtained through services like Let's Encrypt and ZeroSSL. Inspired by Greg Wallace's brother-cert, originally for MFC-L2710DW: https://github.com/gregtwallace/brother-cert

## Known compatible models:
* HL-L3280CDW

## Command-line options

- **`--hostname HOST`**

  Hostname of the printer. Use one that is valid for the TLS cert.

- **`--list`**

  List existing certificates.

- **`--cert FILE`**

  Path to certificate file, preferably fullchain.

- **`--key FILE`**

  Conditional | Path to private key file.

- **`--password-file FILE`**

  Path to a text file containing your printer's password. As an alternative you can set an environment variable BROTHER_CERT_PASSWORD. If neither is set, then you will be prompted for the password.

- **`--insecure`**

  Disable TLS verification. Useful for initial setup where the printer has a self-signed cert, or cases where it has expired.

- **`--help`**

  Display usage information.