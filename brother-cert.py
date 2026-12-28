#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Inspired by Greg Wallace's brother-cert, originally for MFC-L2710DW:
# https://github.com/gregtwallace/brother-cert
# This version tested on HL-L3280CDW. Other models may use different form fields.
# Requires Python 3, requests, and OpenSSL. 

import argparse
import getpass
import html
import os
import re
import socket
import ssl
import subprocess
import time
import requests
from pathlib import Path

LOGIN = "/home/status.html"
CERTS = "/net/security/certificate/certificate.html"
IMPORT = "/net/security/certificate/import.html"
SETTINGS = "/net/net/certificate/http.html"
DELETE = "/net/security/certificate/delete.html"
VIEW = "/net/security/certificate/view.html"


def input_attr(page, selector, attribute):
    """Find an input tag and read one attribute, independent of order."""
    for tag in re.findall(r"<input\b[^>]*>", page, re.I):
        if re.search(selector, tag, re.I):
            match = re.search(r'\s' + attribute + r'=["\']([^"\']+)["\']', tag)
            if match:
                return html.unescape(match.group(1))
    raise RuntimeError(f"Missing HTML field: {selector} / {attribute}")


def csrf(page):
    return input_attr(page, r'\bid=["\']CSRFToken["\']', "value")


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE, check=True).stdout


def live_cert(host, insecure=False):
    context = ssl._create_unverified_context() if insecure else ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=10) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            return tls.getpeercert(binary_form=True)


def serial(der):
    output = openssl("x509", "-inform", "DER", "-noout", "-serial", data=der)
    return int(output.decode().strip().split("=", 1)[1], 16)


class Printer:
    def __init__(self, host, password, insecure=False):
        self.url = "https://" + host
        self.session = requests.Session()
        self.session.trust_env = False     # Do not send printer secrets via a proxy.
        self.session.verify = not insecure
        self.session.headers["User-Agent"] = "Mozilla/5.0"
        field = input_attr(self.get(LOGIN), r'\btype=["\']password["\']', "name")
        response = self.session.post(
            self.url + LOGIN, 
            data={field: password, "loginurl": LOGIN},
            timeout=30, 
            allow_redirects=False
        )
        response.raise_for_status()
        if not any(c.name == "AuthCookie" and c.value for c in self.session.cookies):
            raise RuntimeError("Login failed: no AuthCookie received.")

    def cert_info(self, cert_id):
        """Return certificate details as a dictionary."""
    
        page = self.get(VIEW, params={"idx": cert_id})
        info = {}
    
        for label, value in re.findall(
            r"<dt\b[^>]*>(.*?)</dt>\s*<dd\b[^>]*>(.*?)</dd>",
            page, re.I | re.S,
        ):
            label = html.unescape(re.sub(r"<[^>]+>", "", label)).strip()
            value = html.unescape(re.sub(r"<[^>]+>", "", value)).strip()
    
            info[label] = value
    
        return info


    def get(self, path, **kwargs):
        return self.request("GET", path, **kwargs)

    def post(self, path, data, **kwargs):
        return self.request("POST", path, data=data, **kwargs)

    def request(self, method, path, **kwargs):
        response = self.session.request(
            method, self.url + path,
            timeout=30,
            allow_redirects=False,
            **kwargs
        )
        if response.status_code != 200:
            raise RuntimeError(f"{method} {path}: HTTP {response.status_code}")
        return response.text

    def ids(self):
        page = self.get(CERTS)
        return {html.unescape(i) for i in
                re.findall(r'href=["\']view\.html\?idx=([^"\']+)["\']', page)}

    def id_for_serial(self, number):
        matches = []
        for cert_id in self.ids():
            page = html.unescape(self.get(VIEW, params={"idx": cert_id}))
            match = re.search(r"<dt>Serial\s+Number</dt>\s*<dd>([\da-f:]+)</dd>", page, re.I)
            if match and int(match.group(1).replace(":", ""), 16) == number:
                matches.append(cert_id)
        return matches[0] if len(matches) == 1 else None

    def upload(self, p12):
        before = self.ids()
        page = self.get(IMPORT)
    
        # Find the certificate import form.
        form = re.search(
            r'<form\b[^>]*action="[^"]*import\.html"[^>]*>.*?</form>',
            page, re.I | re.S,
        )
    
        if not form:
            raise RuntimeError("Certificate import form not found")
    
        fields = []
        file_found = False
    
        # Extract the input fields in their original order.
        for tag in re.findall(r"<input\b[^>]*>", form.group(), re.I):
            attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', tag))
    
            name = attrs.get("name")
            field_type = attrs.get("type")
    
            if not name:
                continue
    
            if field_type == "hidden":
                value = html.unescape(attrs.get("value", ""))
                fields.append((name, (None, value)))
    
            elif field_type == "file":
                fields.append(
                    (name, ("certkey.p12", p12, "application/octet-stream"))
                )
                file_found = True
    
            elif field_type == "password":
                fields.append((name, (None, "")))
    
        if not file_found:
            raise RuntimeError("Certificate upload field not found")
    
        if not any(name == "CSRFToken" for name, _ in fields):
            fields.insert(1, ("CSRFToken", (None, csrf(page))))
    
        self.post(IMPORT, None, files=fields)
    
        time.sleep(10)
    
        added = self.ids() - before
    
        if len(added) != 1:
            raise RuntimeError(f"Could not identify new certificate: {added}")
    
        return added.pop()

    def activate(self, cert_id):
        page = self.get(SETTINGS)
   
        form = re.search(
            r'<form\b[^>]*id="http_setting"[^>]*>(.*?)</form>',
            page, re.I | re.S
        )
   
        if not form:
            raise RuntimeError("HTTP settings form not found")
   
        # Preserve the existing enabled form controls.
        data = {}
   
        for tag in re.findall(r"<input\b[^>]*>", form.group(1), re.I):
            attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', tag))
   
            if "name" not in attrs:
                continue
   
            if re.search(r"\sdisabled\b", tag):
                continue
   
            field_type = attrs.get("type", "text")
   
            if field_type in ("submit", "button"):
                continue
   
            if field_type in ("checkbox", "radio"):
                if not re.search(r"\schecked\b", tag):
                    continue
   
            data[attrs["name"]] = attrs.get("value", "on")
   
        # Select the new certificate and request a restart.
        data.update({
            "pageid": "427",
            "CSRFToken": csrf(page),
            "B623": cert_id,
            "B6bd": "1",
            "http_page_mode": "0",
        })
   
        page = self.post(SETTINGS, data)
   
        # Confirm the restart without automatically changing
        # other protocols to secure-only operation.
        self.post(SETTINGS, {
            "pageid": "427",
            "CSRFToken": csrf(page),
            "http_page_mode": "4",
        })


    def delete(self, cert_id):
        if not cert_id or cert_id == "0" or cert_id not in self.ids():
            raise RuntimeError("Refusing to delete unknown or preset certificate")
   
        page = self.get(DELETE, params={"idx": cert_id})
   
        for phase in ("1", "2"):
            form = re.search(
                r'<form\b[^>]*action="[^"]*delete\.html"[^>]*>.*?</form>',
                page, re.I | re.S
            )
   
            if not form:
                time.sleep(10)
                remaining = self.ids()
           
                if remaining and cert_id not in remaining:
                    print(f"Old certificate {cert_id} successfully deleted.")
                    return
           
                raise RuntimeError("Certificate deletion form not found")
   
            data = {}
   
            for tag in re.findall(r"<input\b[^>]*>", form.group(), re.I):
                attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', tag))
   
                if attrs.get("type") == "hidden" and "name" in attrs:
                    data[attrs["name"]] = attrs.get("value", "")
   
            if data.get("hidden_certificate_idx") != cert_id:
                raise RuntimeError("Unexpected certificate ID")
   
            if data.get("hidden_certificate_process_control") != phase:
                raise RuntimeError("Unexpected deletion phase")
   
            data["CSRFToken"] = csrf(page)
   
            page = self.post(DELETE, data)
   
        time.sleep(10)
   
        if cert_id in self.ids():
            raise RuntimeError("Old certificate still present")


def main():
    parser = argparse.ArgumentParser(description="Install a certificate on a Brother printer.")
    parser.add_argument(
        "--hostname",
        dest="host",
        required=True,
        type=lambda s: s.removeprefix("https://").removeprefix("http://").rstrip("/"),
        help="Printer DNS hostname (no https://)",
    )
    parser.add_argument(
        "--cert",
        nargs="?",
        help="Path to file containing PEM certificate, preferably fullchain",
    )
    parser.add_argument(
        "--key",
        help="Path to file containing PEM private key",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="Test login and list IDs only",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Skip initial TLS verification for a self-signed or expired certificate",
    )
    parser.add_argument(
        "--delete-old",
        action="store_true",
        help="Delete only the previous active certificate after verification",
    )
    parser.add_argument(
        "--password-file",
        type=Path,
        help="Path to file containing the printer password",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Attempt installation even if the certificate is already active",
    )
    args = parser.parse_args()
    if not args.list and (not args.cert or not args.key):
        parser.error("--cert and --key are required unless using --list")

    if args.password_file:
        password = args.password_file.expanduser().read_text().rstrip("\r\n")
    else:
        password = os.getenv("BROTHER_CERT_PASSWORD") or getpass.getpass("Printer password: ")
    printer = Printer(args.host, password, args.insecure)
    if args.list:
        active_id = printer.id_for_serial(
            serial(live_cert(args.host, args.insecure))
        )
    
        for cert_id in sorted(printer.ids()):
            active = " (Active)" if cert_id == active_id else ""
            print(f"Certificate ID: {cert_id}{active}")
    
            for label, value in printer.cert_info(cert_id).items():
                print(f"  {label}: {value}")
    
            print()
    
        return

    # OpenSSL 3 defaults to modern PKCS#12 encryption. Keep the bundle in memory.
    # The Brother import form expects an empty PKCS#12 password.
    expected = openssl("x509", "-in", args.cert, "-outform", "DER")
    old = live_cert(args.host, args.insecure)
    if old == expected and not args.force:
        # Ensure the certificate is trusted even if initial verification was skipped.
        live_cert(args.host)
        print("Requested certificate is already active.")
        return

    old_id = printer.id_for_serial(serial(old)) if args.delete_old else None
    p12 = openssl("pkcs12", "-export", "-in", args.cert, "-inkey", args.key, "-passout", "pass:")
    print("Uploading certificate...", flush=True)
    new_id = printer.upload(p12)
    print(f"Activating certificate {new_id}; printer will restart...", flush=True)
    try:
        printer.activate(new_id)
    except requests.ConnectionError:
        # Some firmware may close the connection during its reboot.
        pass

    # Only report success or delete anything after verifying both the HTTPS
    # trust chain/hostname and the actual certificate bytes served by the printer.
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            if live_cert(args.host) == expected:
                break
        except OSError:
            pass
        time.sleep(5)
    else:
        raise RuntimeError("New trusted certificate was not observed after restart. "
                           "Old certificates were left alone.")

    print("New certificate installed and verified.")
    if args.delete_old and old_id and old_id not in ("0", new_id):
        print(f"Deleting previously active certificate {old_id}...", flush=True)
        Printer(args.host, password).delete(old_id)
    elif args.delete_old:
        print("Previous certificate was preset or could not be identified; leaving it alone.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, requests.RequestException, subprocess.CalledProcessError) as e:
        raise SystemExit(f"Error: {e}")