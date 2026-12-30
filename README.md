# Black Diamen Phish Scanner

A Python tool that checks saved emails and links for scam signs and gives a verdict. Pure Python standard library, nothing to install.

## Verdicts
- DIAMOND CLEAR: no scam signs (score 0 or 1)
- CLOUDED: something is off, check carefully (score 2 to 4)
- SHATTERED: looks like phishing, do not click (score 5 or more)

## What it checks
- Sender name that does not match the real address (example: "PayPal" from a random domain)
- Lookalike domains like paypa1 or amaz0n
- Reply-To going to a different address
- Pressure words like urgent, suspended, verify your account
- Link text that shows one site but really goes to another
- Links to raw IP addresses, URL shorteners, and plain http

## How to run
1. python3 scanner.py samples/phish.eml
2. python3 scanner.py samples/safe.eml
3. python3 scanner.py --url http://example.com

## Results on the samples
- phish.eml: score 21, SHATTERED
- safe.eml: score 0, DIAMOND CLEAR

## What I learned
- Reading email headers with the email module
- Pulling links out of text with regex
- Scoring risk with simple, explainable rules

## Limits
Simple keyword and pattern rules. It can miss clever phishing and can flag odd but safe emails. Use it as a second opinion, not the final word.

## Roadmap
- Unit tests and GitHub Actions
- Check attachments for risky file types
- Read SPF, DKIM and DMARC results from headers

## License
MIT
