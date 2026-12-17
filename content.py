"""Learning examples and quiz questions. Edit this file to change the content."""

EXAMPLES = [
    {"url": "https://www.wikipedia.org", "label": "Example of a familiar public website", "kind": "legitimate"},
    {"url": "https://www.python.org", "label": "Example of a familiar public website", "kind": "legitimate"},
    {"url": "http://secure-login-example.test/account/verify", "label": "Training example: urgency and account-verification wording", "kind": "training"},
    {"url": "http://bank-support-check.test/login?confirm=1", "label": "Training example: brand-like wording and a login path", "kind": "training"},
]

QUESTIONS = [
    {"q": "A message says your bank account will close in 10 minutes unless you sign in through its link. What is the safest response?",
     "options": ["Open the link quickly", "Use the bank's official app or type its known address yourself", "Reply with your account number"],
     "answer": 1, "why": "Urgency is a common pressure tactic. Reach the organisation through a trusted route instead."},
    {"q": "The address begins with HTTPS. Does that guarantee the website is legitimate?",
     "options": ["Yes, always", "No. HTTPS encrypts the connection but does not prove the site is genuine", "Only on mobile phones"],
     "answer": 1, "why": "A phishing website can also use HTTPS. Check the actual domain and context."},
    {"q": "What should you do with an unexpected attachment from an unknown sender?",
     "options": ["Open it to see what it is", "Forward it to friends", "Do not open it; verify the sender through another channel"],
     "answer": 2, "why": "Unexpected attachments may contain malware or lead to credential theft."},
    {"q": "Which part of a web address is most important to verify?",
     "options": ["The actual registered domain name", "The colour of the page", "The logo shown on the page"],
     "answer": 0, "why": "Logos and page design can be copied. Carefully inspect the domain name."},
    {"q": "You entered a password on a page you now suspect is fake. What should you do first?",
     "options": ["Ignore it", "Change the password from the official site and enable MFA", "Send the password to support"],
     "answer": 1, "why": "Change the exposed password using the genuine service and enable multi-factor authentication."},
]
