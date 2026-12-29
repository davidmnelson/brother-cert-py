# brother-cert-py
A lightweight Python utility for automating TLS certificate installation on Brother printers. Useful for shorter-lived certs obtained through services like Let's Encrypt and ZeroSSL. Inspired by Greg Wallace's brother-cert, originally in Go and targeting the MFC-L2710DW: https://github.com/gregtwallace/brother-cert

**AI disclaimer:** I used ChatGPT to help reimplement the original brother-cert project in Python and adapt its functionality for my printer and its newer firmware.

## Known compatible models:
Others may work but only those below have been tested. Let me know which ones you've successfully tried and I'll add them.
* HL-L3280CDW (MAIN 1.41; SUB3 2412091906)

## Command-line options

- **`--hostname HOST`**

  Hostname of the printer. Use one that matches the subject/SAN on the TLS cert to be installed. This is always required, otherwise we won't know which printer to reach out to.

- **`--list`**

  List existing certificates installed on the target printer.

- **`--cert FILE`**

  Path to base64-encoded PEM file containing the certificate. Preferably fullchain for maximum compatibility, as there is no separate option for root or intermediate certs.

- **`--key FILE`**

  Path to base64-encoded PEM file containing the private key.

- **`--password-file FILE`**

  Path to a text file containing your printer's password. An alternative is to set an environment variable `BROTHER_CERT_PASSWORD` containing the password. If neither is set then you will be prompted for the password, but that's only good for initial setup and testing, not automation.

- **`--delete-old`**

  Removes old/unused certificates. Recommend including this in your normal scripted run to clean up old certs after renewal.

- **`--insecure`**

  Disable TLS verification. Useful for initial setup where the printer has a self-signed cert, or cases where it has expired.

- **`--help`**

  Display usage information.


## Example usage

### Show installed certificates

_Prints out list of installed certificates and indicates which one is active. Also useful for initial validation that your password is correct and the printer is reachable._

`brother-cert.py --host printer.example.com --password-file brotherpassword.txt --list`

### Initial replacement of stock self-signed cert

_`--insecure` flag is passed because the existing cert is not trusted by the client, and `--delete-old` ensures the old cert is removed after._

`brother-cert.py --key privkey.pem --cert fullchain.pem --host printer.example.com --password-file brotherpassword.txt --insecure --delete-old`

### Install renewed certificate

_We don't need the `--insecure` flag because the cert currently installed is valid and trusted, and `--delete-old` ensures the old cert is removed._

`brother-cert.py --key privkey.pem --cert fullchain.pem --host printer.example.com --password-file brotherpassword.txt --delete-old`

### Clean up extra certs after testing or previous failed removal

_You can pass `--delete-old` without providing a new cert if you need to remove old/reundant certs that we not previously removed. Useful for cleanup after testing or prior failed removal._

`brother-cert.py --host printer.example.com --password-file brotherpassword.txt --delete-old`


## FAQ

### What certificate am I supposed to be installing?

This script assumes you have already obtained a suitable certificate via a service like Let's Encrypt, ZeroSSL, and the like.

The ins and outs of that are beyond the scope of this readme, but I recommend using the DNS-01 challenge and a tool like acme.sh. Your printer does not need to be, and _should not be_, accessible to the Internet.

You could also install a certificate issued by an internal CA. However the lifetime of those certs can be much longer, making this kind of automation less valuable.

### How and when should I run this?

You could make a bash script that runs brother-cert.py with all your desired flags, then invoke that as the reload command that runs after a successful renewal by acme.sh. Or you could periodically run it as a cron job. If the local cert matches the installed one, nothing happens.

### But why?

For me it's just the principle of the thing. I want trusted certs everywhere I can get them. If you think this is a pointless and stupid endeavor, you're probably right.