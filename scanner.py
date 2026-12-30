import argparse
import re
from email import message_from_string
from email.utils import parseaddr

BANNER = r"""
     /\
    /  \     BLACK DIAMEN PHISH SCANNER
   /    \    Scam signs in links and emails
   \    /
    \  /
     \/
"""

BRANDS = ["paypal", "apple", "amazon", "microsoft", "google", "netflix",
          "github", "chase", "wellsfargo", "bankofamerica", "irs", "usps", "fedex"]
URGENT_WORDS = ["urgent", "immediately", "suspended", "verify your account",
                "within 24 hours", "unusual activity", "act now", "final notice", "password"]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "rb.gy", "cutt.ly"]


def domain_of(url):
    url = re.sub(r"^\w+://", "", url.strip())
    host = url.split("/")[0].split("@")[-1].split(":")[0]
    return host.lower()


def base_domain(host):
    parts = host.split(".")
    return ".".join(parts[-2:])


def is_ip(host):
    return re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host) is not None


def lookalike(host):
    plain = host.replace("1", "l").replace("0", "o").replace("5", "s").replace("-", "")
    for brand in BRANDS:
        if brand in plain and base_domain(host) != brand + ".com":
            return brand
    return None


def check_link(url, signs):
    host = domain_of(url)
    if is_ip(host):
        signs.append((3, "link goes to a raw IP address: " + host))
    if host in SHORTENERS:
        signs.append((2, "link uses a URL shortener that hides the real address: " + host))
    if url.startswith("http://"):
        signs.append((1, "link is not encrypted (http, not https): " + url))
    brand = lookalike(host)
    if brand:
        signs.append((3, "lookalike domain pretending to be " + brand + ": " + host))


def scan_email(text):
    signs = []
    msg = message_from_string(text)
    name, address = parseaddr(msg.get("From", ""))
    from_domain = address.split("@")[-1].lower()
    for brand in BRANDS:
        if brand in name.lower() and brand not in from_domain:
            signs.append((3, "sender name says " + name + " but the address is " + address))
            break
    brand = lookalike(from_domain)
    if brand:
        signs.append((3, "sender domain is a lookalike of " + brand + ": " + from_domain))
    reply = parseaddr(msg.get("Reply-To", ""))[1]
    if reply and reply.split("@")[-1].lower() != from_domain:
        signs.append((2, "replies go to a different address: " + reply))

    body = text.lower()
    found = [w for w in URGENT_WORDS if w in body]
    if found:
        signs.append((min(len(found), 3), "pressure words: " + ", ".join(found)))

    for href, shown in re.findall(r'<a href="(.*?)">(.*?)</a>', text):
        if shown.startswith("http") and base_domain(domain_of(href)) != base_domain(domain_of(shown)):
            signs.append((3, "link text shows " + shown + " but really goes to " + href))
    for url in set(re.findall(r'https?://[^\s"<>]+', text)):
        check_link(url, signs)
    return signs


def verdict(score):
    if score >= 5:
        return "SHATTERED", "this looks like phishing, do not click anything"
    if score >= 2:
        return "CLOUDED", "something is off, check carefully before trusting it"
    return "DIAMOND CLEAR", "no scam signs found"


def main():
    parser = argparse.ArgumentParser(description="Black Diamen Phish Scanner: check emails and links for scam signs.")
    parser.add_argument("email", nargs="?", help="path to a saved email (.eml or .txt)")
    parser.add_argument("--url", help="check a single link instead of an email")
    args = parser.parse_args()

    print(BANNER)
    if args.url:
        signs = []
        check_link(args.url, signs)
    elif args.email:
        with open(args.email) as f:
            signs = scan_email(f.read())
    else:
        parser.error("give an email file or --url")

    for points, reason in signs:
        print("+" + str(points), "|", reason)
    score = sum(points for points, reason in signs)
    level, meaning = verdict(score)
    print()
    print("Score:", score)
    print("Verdict:", level, "-", meaning)


if __name__ == "__main__":
    main()
