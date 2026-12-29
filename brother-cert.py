#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Inspired by Greg Wallace's brother-cert, originally for MFC-L2710DW:
# https://github.com/gregtwallace/brother-cert
# Runtime form discovery; adapted from the HL-L3280CDW-tested version.
# Other firmware versions require testing.
# Requires Python 3, requests, and OpenSSL.

# Standard library
import argparse
import getpass
import html
import os
import re
import socket
import ssl
import subprocess
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, urljoin, urlsplit

# Third-party dependencies
import requests

LOGIN_PATHS = ("/home/status.html", "/general/status.html")
CERTS = "/net/security/certificate/certificate.html"
IMPORT = "/net/security/certificate/import.html"
SETTINGS = "/net/net/certificate/http.html"
DELETE = "/net/security/certificate/delete.html"
VIEW = "/net/security/certificate/view.html"


class Page(HTMLParser):
    """Read forms and their fields in document order using the standard library."""

    def __init__(self, source):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.inputs = []
        self.links = []
        self.scripts = []
        self.form = None
        self.select = None
        self.script = None
        self.feed(source)
        self.close()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.form = {"attrs": attrs, "fields": []}
            self.forms.append(self.form)
        elif tag == "input":
            field = {"tag": tag, "attrs": attrs}
            self.inputs.append(field)
            if self.form is not None:
                self.form["fields"].append(field)
        elif tag == "select" and self.form is not None:
            self.select = {"tag": tag, "attrs": attrs, "options": []}
            self.form["fields"].append(self.select)
        elif tag == "option" and self.select is not None:
            self.select["options"].append(attrs)
        elif tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])
        elif tag == "script":
            self.script = {"attrs": attrs, "code": ""}
            self.scripts.append(self.script)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag == "form":
            self.form = None
            self.select = None
        elif tag == "select":
            self.select = None
        elif tag == "script":
            self.script = None

    def handle_data(self, data):
        if self.script is not None:
            self.script["code"] += data


def enabled_fields(form):
    """Yield named, enabled fields, preserving their original order."""
    for field in form["fields"]:
        attrs = field["attrs"]
        if attrs.get("name") and "disabled" not in attrs:
            yield field


def input_type(field):
    return field["attrs"].get("type", "text").lower()


def selected_values(field):
    """Return the selected option values; a single select defaults to its first option."""
    options = [opt for opt in field["options"] if "disabled" not in opt]
    selected = [opt for opt in options if "selected" in opt]
    if "multiple" not in field["attrs"] and not selected:
        selected = options[:1]
    return [opt.get("value") for opt in selected]


def form_data(form, hidden_only=False):
    """Collect the inputs and select values a browser would normally submit."""
    data = {}
    for field in enabled_fields(form):
        attrs = field["attrs"]
        name = attrs["name"]
        if field["tag"] == "select":
            if not hidden_only:
                values = selected_values(field)
                if values and all(value is not None for value in values):
                    data[name] = values if "multiple" in attrs else values[0]
            continue
        kind = input_type(field)
        if kind == "hidden":
            data[name] = attrs.get("value", "")
        elif not hidden_only:
            if kind in ("text", "password", "number"):
                data[name] = attrs.get("value", "")
            elif kind in ("checkbox", "radio") and "checked" in attrs:
                data[name] = attrs.get("value", "on")
    return data


def csrf(page, form=None):
    """Prefer the primary CSRF token; fall back to the form token."""

    # Prefer the primary page-level token.
    for field in page.inputs:
        attrs = field["attrs"]
        if attrs.get("id") == "CSRFToken" and attrs.get("value"):
            return attrs["value"]

    # Fall back to discovering the token within the form.
    fields = form["fields"] if form else []

    for candidates in (fields, page.inputs):
        tokens = {
            field["attrs"].get("value")
            for field in candidates
            if field["tag"] == "input"
            and (field["attrs"].get("name") == "CSRFToken"
                 or field["attrs"].get("id") == "CSRFToken")
            and field["attrs"].get("value")
        }

        if len(tokens) == 1:
            return tokens.pop()

        if len(tokens) > 1:
            raise RuntimeError("Multiple conflicting CSRF tokens")

    raise RuntimeError("CSRF token not found")


def certificate_selector(form, cert_ids):
    """Find the certificate dropdown by its behavior or its option values."""
    selects = [field for field in enabled_fields(form) if field["tag"] == "select"]
    # The newer firmware identifies this control through its onchange handler.
    semantic = [
        field for field in selects
        if re.search(r"cert.*select|select.*cert",
                     field["attrs"].get("onchange", ""), re.I)
    ]
    if len(semantic) == 1:
        return semantic[0]
    if semantic:
        raise RuntimeError("Multiple possible certificate selectors")

    # On firmware without that handler, only use an unambiguous match of
    # certificate slot values. The preset certificate is slot 0.
    matching = []
    for field in selects:
        values = {opt.get("value") for opt in field["options"]}
        if cert_ids and cert_ids <= values and values <= cert_ids | {"0"}:
            matching.append(field)
    if len(matching) == 1:
        return matching[0]
    return None


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE, check=True).stdout


def live_cert(host, insecure=False):
    if insecure:
        context = ssl._create_unverified_context()
    else:
        context = ssl.create_default_context(
            cafile=requests.certs.where()
        )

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
        self.session.trust_env = False
        self.session.verify = not insecure
        self.session.headers["User-Agent"] = "Mozilla/5.0"
        self.login(password)

    def local_path(self, current_path, target):
        """Resolve a URL only if it remains on this printer over HTTPS."""
        if not target:
            target = current_path
        url = urlsplit(urljoin(self.url + current_path, target))
        origin = urlsplit(self.url)
        if (url.scheme, url.netloc) != (origin.scheme, origin.netloc):
            raise RuntimeError("Refusing to send a request outside the printer")
        return url.path + ("?" + url.query if url.query else "")

    def login(self, password):
        """Find the login form and use its actual action and password field."""
        for path in LOGIN_PATHS:
            # Older firmware may use a different status page. Follow only
            # same-origin GET redirects, never forward credentials elsewhere.
            response = None
            for _ in range(5):
                response = self.session.get(
                    self.url + path, timeout=30, allow_redirects=False,
                )
                if response.status_code not in (301, 302, 303, 307, 308):
                    break
                path = self.local_path(path, response.headers.get("Location"))
            if response.status_code != 200:
                continue

            page = Page(response.text)
            for form in page.forms:
                passwords = [
                    field for field in enabled_fields(form)
                    if field["tag"] == "input" and input_type(field) == "password"
                ]
                if len(passwords) != 1:
                    continue
                action = self.local_path(path, form["attrs"].get("action"))
                if urlsplit(action).path not in LOGIN_PATHS:
                    continue
                data = form_data(form, hidden_only=True)
                data.setdefault("loginurl", path)
                data[passwords[0]["attrs"]["name"]] = password

                response = self.session.post(
                    self.url + action, data=data, timeout=30,
                    allow_redirects=False,
                )
                response.raise_for_status()
                if not any(c.name == "AuthCookie" and c.value
                           for c in self.session.cookies):
                    raise RuntimeError("Login failed: no AuthCookie received.")
                return

        raise RuntimeError("Login form not found on either status page")

    def get(self, path, **kwargs):
        return self.request("GET", path, **kwargs)

    def post(self, path, data, **kwargs):
        return self.request("POST", path, data=data, **kwargs)

    def request(self, method, path, **kwargs):
        response = self.session.request(
            method, self.url + path, timeout=30,
            allow_redirects=False, **kwargs,
        )
        if response.status_code != 200:
            raise RuntimeError(f"{method} {path}: HTTP {response.status_code}")
        return response.text

    def find_form(self, page, path, predicate=None):
        """Find a unique form posting to the expected printer endpoint."""
        matches = []
        for form in page.forms:
            attrs = form["attrs"]
            if attrs.get("method", "get").lower() != "post":
                continue
            try:
                action = self.local_path(path, attrs.get("action"))
            except RuntimeError:
                continue
            if urlsplit(action).path != urlsplit(path).path:
                continue
            if predicate is None or predicate(form):
                matches.append(form)
        if len(matches) != 1:
            return None
        return matches[0]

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

    def ids(self):
        """Find certificate slots from the links to their detail pages."""
        page = Page(self.get(CERTS))
        ids = set()
        for href in page.links:
            try:
                path = self.local_path(CERTS, href)
            except RuntimeError:
                continue
            parts = urlsplit(path)
            if parts.path == VIEW:
                ids.update(value for value in parse_qs(parts.query).get("idx", [])
                           if value)
        return ids

    def id_for_serial(self, number):
        matches = []
        for cert_id in self.ids():
            value = self.cert_info(cert_id).get("Serial Number", "")
            value = re.sub(r"[:\s]", "", value)
            if re.fullmatch(r"[0-9a-f]+", value, re.I) and int(value, 16) == number:
                matches.append(cert_id)
        return matches[0] if len(matches) == 1 else None

    def settings_form(self, cert_ids):
        page = Page(self.get(SETTINGS))
        form = self.find_form(
            page, SETTINGS,
            lambda f: certificate_selector(f, cert_ids) is not None,
        )
        if form is None:
            raise RuntimeError("HTTP settings certificate selector not found")
        return page, form, certificate_selector(form, cert_ids)

    def active_cert_id(self):
        """Return the actual selected certificate slot, even with duplicates."""
        cert_ids = self.ids()
        page = Page(self.get(SETTINGS))
        form = self.find_form(
            page, SETTINGS,
            lambda f: certificate_selector(f, cert_ids) is not None,
        )
        if form is None:
            return None
        selected = selected_values(certificate_selector(form, cert_ids))
        if len(selected) == 1 and selected[0] in cert_ids | {"0"}:
            return selected[0]
        return None

    def upload(self, p12):
        """Discover the import form and submit its original multipart fields."""
        before = self.ids()
        page = Page(self.get(IMPORT))
        form = self.find_form(
            page, IMPORT,
            lambda f: any(field["tag"] == "input" and input_type(field) == "file"
                          for field in enabled_fields(f)),
        )
        if form is None:
            raise RuntimeError("Certificate import form not found")

        fields = []
        file_count = 0
        for field in enabled_fields(form):
            if field["tag"] != "input":
                continue
            attrs = field["attrs"]
            name = attrs["name"]
            kind = input_type(field)
            if kind == "hidden":
                fields.append((name, (None, attrs.get("value", ""))))
            elif kind == "file":
                fields.append(
                    (name, ("certkey.p12", p12, "application/octet-stream")),
                )
                file_count += 1
            elif kind == "password":
                fields.append((name, (None, "")))

        if file_count != 1:
            raise RuntimeError("Expected exactly one certificate file field")

        token = csrf(page, form)
        # Some firmware places the token elsewhere in the page. Put it
        # directly after pageid in that case, as Brother's older form does.
        if any(name == "CSRFToken" for name, _ in fields):
            fields = [(name, (None, token) if name == "CSRFToken" else value)
                      for name, value in fields]
        else:
            pos = next((i + 1 for i, (name, _) in enumerate(fields)
                        if name == "pageid"), 0)
            fields.insert(pos, ("CSRFToken", (None, token)))

        hidden = form_data(form, hidden_only=True)
        if not hidden.get("pageid"):
            raise RuntimeError("Import page ID not found")
        if hidden.get("hidden_certificate_process_control") != "1":
            raise RuntimeError("Unexpected certificate import phase")

        self.post(IMPORT, None, files=fields)

        time.sleep(10)
        added = self.ids() - before
        if len(added) != 1:
            raise RuntimeError(
                f"Could not identify new certificate: {added}. "
                f"Previously occupied certificate slots: {sorted(before)}. "
                "Check for a full certificate list or import error."
            )
        return added.pop()

    def restart_field(self, page, form):
        """Extract the restart flag name from the firmware's JavaScript."""
        handler = form["attrs"].get("onsubmit", "")
        callback = re.search(r"([\w$]+)\s*\(\s*this\s*,", handler)
        if not callback:
            # Older firmware can request the restart through the settings
            # POST even without this explicit client-side flag.
            return None
        if callback.group(1) != "netews_set_restart_flag":
            raise RuntimeError("Unrecognized HTTP settings restart handler")

        code = "\n".join(script["code"] for script in page.scripts)
        for script in page.scripts:
            source = script["attrs"].get("src", "")
            if source and urlsplit(source).path.rsplit("/", 1)[-1] == "restart_flag.js":
                code += "\n" + self.get(self.local_path(SETTINGS, source))

        # Brother's restart function assigns the change flag (flg) to
        # form.<opaque field>.value. Validate it is an input in this form.
        matches = set(re.findall(
            r"\bform\.([\w$]+)\.value\s*=\s*flg\b", code,
        ))
        hidden_names = set(form_data(form, hidden_only=True))
        matches &= hidden_names
        if len(matches) != 1:
            raise RuntimeError("Could not identify the restart flag from JavaScript")
        return matches.pop()

    def activate(self, cert_id):
        """Change only the certificate selection and request a restart."""
        cert_ids = self.ids()
        if cert_id not in cert_ids:
            raise RuntimeError("Certificate to activate is not installed")
        page, form, selector = self.settings_form(cert_ids)
        if cert_id not in {opt.get("value") for opt in selector["options"]}:
            raise RuntimeError("New certificate is not offered in the selector")

        restart = self.restart_field(page, form)
        # A fresh page gives us the latest settings and CSRF token after
        # reading external JavaScript. Do not execute its onchange handler:
        # on the HL-L3280CDW that would turn off ordinary IPP/HTTP.
        if restart:
            page, form, selector = self.settings_form(cert_ids)
            if restart not in form_data(form, hidden_only=True):
                raise RuntimeError("Restart flag disappeared from settings form")

        data = form_data(form)
        pageid = data.get("pageid")
        if not pageid:
            raise RuntimeError("HTTP settings page ID not found")
        data[selector["attrs"]["name"]] = cert_id
        data["CSRFToken"] = csrf(page, form)
        if restart:
            data[restart] = "1"
        # Initial settings mode used on both observed firmware generations.
        data["http_page_mode"] = "0"
        response = Page(self.post(SETTINGS, data))

        # Preserve the known confirmation operation: mode 4 restarts without
        # applying secure-only defaults to other protocols. The page ID is
        # obtained from the live form, not assumed to be a model constant.
        confirmation = self.find_form(response, SETTINGS)
        confirmation_data = form_data(confirmation, hidden_only=True) if confirmation else {}
        if not confirmation_data.get("pageid"):
            ids = {
                field["attrs"].get("value")
                for field in response.inputs
                if field["attrs"].get("name") == "pageid"
                and field["attrs"].get("value")
            }
            if len(ids) > 1:
                raise RuntimeError("Ambiguous restart confirmation page ID")
            confirmation_data["pageid"] = ids.pop() if ids else pageid

        self.post(SETTINGS, {
            "pageid": confirmation_data["pageid"],
            "CSRFToken": csrf(response, confirmation),
            "http_page_mode": "4",
        })

    def delete(self, cert_id):
        """Delete one identified non-active certificate, handling either flow."""
        if not cert_id or cert_id == "0" or cert_id not in self.ids():
            raise RuntimeError("Refusing to delete unknown or preset certificate")

        active = self.active_cert_id()
        if active is None or active == cert_id:
            raise RuntimeError("Cannot safely establish that the certificate is inactive")

        page = Page(self.get(DELETE, params={"idx": cert_id}))
        for phase in ("1", "2"):
            form = self.find_form(page, DELETE)
            if not form:
                time.sleep(10)
                remaining = self.ids()
                if active in remaining and cert_id not in remaining:
                    print(f"Old certificate {cert_id} successfully deleted.")
                    return
                raise RuntimeError("Certificate deletion form not found")

            data = form_data(form, hidden_only=True)
            if data.get("hidden_certificate_idx") != cert_id:
                raise RuntimeError("Unexpected certificate ID")
            if data.get("hidden_certificate_process_control") != phase:
                raise RuntimeError("Unexpected deletion phase")
            if not data.get("pageid"):
                raise RuntimeError("Certificate deletion page ID not found")

            data["CSRFToken"] = csrf(page, form)
            page = Page(self.post(DELETE, data))

        time.sleep(10)
        remaining = self.ids()
        if active not in remaining or cert_id in remaining:
            raise RuntimeError("Could not verify certificate deletion")
        print(f"Old certificate {cert_id} successfully deleted.")
    
    def delete_inactive(self):
        """Delete all certificates except the active certificate."""
    
        active_id = self.active_cert_id()
        cert_ids = self.ids()
    
        if active_id not in cert_ids:
            raise RuntimeError("Could not safely identify active certificate")
    
        inactive_ids = cert_ids - {active_id, "0"}
    
        if not inactive_ids:
            print("No inactive certificates to delete.")
    
        for cert_id in sorted(inactive_ids):
            print(f"Deleting inactive certificate {cert_id}...")
            self.delete(cert_id)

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
        help="Path to file containing PEM certificate, preferably fullchain",
    )
    parser.add_argument(
        "--key",
        help="Path to file containing PEM private key",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List installed certificates and identify the active certificate",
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
    
    if bool(args.cert) != bool(args.key):
        parser.error("--cert and --key must be supplied together")
    
    if not args.list and not args.delete_old and not args.cert:
        parser.error("--cert and --key are required unless using --list or --delete-old")
    
    if args.force and not args.cert:
        parser.error("--force requires --cert and --key")

    if args.password_file:
        password = args.password_file.expanduser().read_text().rstrip("\r\n")
    else:
        password = os.getenv("BROTHER_CERT_PASSWORD") or getpass.getpass("Printer password: ")
    printer = Printer(args.host, password, args.insecure)
    if args.list:
        active_id = printer.active_cert_id()

        if active_id is None:
            active_id = printer.id_for_serial(
                serial(live_cert(args.host, args.insecure))
            )

        for cert_id in sorted(printer.ids()):
            active = " (Active)" if cert_id == active_id else ""
            print(f"Certificate ID: {cert_id}{active}")

            for label, value in printer.cert_info(cert_id).items():
                if not label or label == "Extensions":
                    continue
            
                print(f"  {label}: {value}")

            print()

        return
    
    if args.delete_old and not args.cert:
        current = Printer(args.host, password)
        current.delete_inactive()
        return


    # OpenSSL 3 defaults to modern PKCS#12 encryption. Keep the bundle in memory.
    # The Brother import form expects an empty PKCS#12 password.
    expected = openssl("x509", "-in", args.cert, "-outform", "DER")
    old = live_cert(args.host, args.insecure)
    if old == expected and not args.force:
        if live_cert(args.host) != expected:
            raise RuntimeError("Active certificate verification failed")
    
        print("Requested certificate is already active.")
    
        if args.delete_old:
            current = Printer(args.host, password)
            active_id = current.active_cert_id()
            cert_ids = current.ids()
    
            if active_id not in cert_ids:
                raise RuntimeError("Could not safely identify active certificate")
    
            inactive_ids = cert_ids - {active_id, "0"}
    
            if not inactive_ids:
                print("No inactive certificates to delete.")
    
            for cert_id in sorted(inactive_ids):
                print(f"Deleting inactive certificate {cert_id}...")
                current.delete(cert_id)
    
        return

    if old == expected and args.force and args.delete_old:
        raise RuntimeError("Do not combine --force and --delete-old with an identical certificate.")

    old_id = None
    if args.delete_old:
        old_id = printer.active_cert_id()
        if old_id is None:
            old_id = printer.id_for_serial(serial(old))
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
                # Identical certificates share the same TLS bytes. A forced
                # reinstall must also verify that the newly imported slot
                # is actually active, not just that the old cert still works.
                if old != expected or Printer(args.host, password).active_cert_id() == new_id:
                    break
        except (OSError, requests.RequestException, RuntimeError):
            pass
        time.sleep(5)
    else:
        raise RuntimeError("New trusted certificate was not observed after restart. "
                           "Old certificates were left alone.")

    print("New certificate installed and verified.")
    if args.delete_old and old_id and old_id not in ("0", new_id):
        current = Printer(args.host, password)
        if current.active_cert_id() != new_id:
            raise RuntimeError("New certificate is trusted, but its active slot could not "
                               "be verified; old certificate was left alone.")
        print(f"Deleting previously active certificate {old_id}...", flush=True)
        current.delete(old_id)
    elif args.delete_old:
        print("Previous certificate was preset or could not be identified; leaving it alone.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, requests.RequestException, subprocess.CalledProcessError) as e:
        raise SystemExit(f"Error: {e}")
