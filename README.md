# PhishGuard – Phishing Website Awareness Simulator

**Area:** Online Safety

**Problem Statement:** Users often fail to identify phishing websites, leading to data theft and scams.

**Project Idea:** A web application that demonstrates phishing versus legitimate websites and educates users about online safety.

PhishGuard is a Flask-based web application designed to improve cybersecurity awareness. It includes a URL pattern analyser, safe training examples, a phishing-awareness quiz and a local activity history.

## Features

- **Website URL Analyser:** Checks for common warning signs such as HTTP, raw IP addresses, URL shorteners, punycode, unusually long addresses, suspicious wording and confusing URL structures.
- **Risk Indicator:** Provides a Low, Medium or High risk indicator with explanations of detected warning signs.
- **Learning Examples:** Displays familiar public website addresses alongside reserved `.test` training examples.
- **Awareness Quiz:** Includes five interactive questions with explanations and saved results.
- **Activity History:** Stores recent URL checks and quiz attempts using a local SQLite database.
- **Responsive Interface:** Provides a user-friendly experience on desktop and mobile devices.

## Technology Used

- Python 3
- Flask
- SQLite
- HTML5
- CSS3
- JavaScript
- Python standard libraries (`urllib.parse`, `ipaddress`, `sqlite3`)

## Run the Application

1. Install Python 3.10 or newer.
2. Extract the ZIP file and open the `PhishGuard_Project` folder in VS Code.
3. Open the terminal inside the project folder.
4. Create and activate a virtual environment.

**Windows:**
```powershell
py -m venv .venv
.venv\Scripts\activate
```

**macOS/Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

5. Install the required dependencies:
```bash
pip install -r requirements.txt
```

6. Start the application:
```bash
python app.py
```

7. Open your browser and visit:

`http://127.0.0.1:5000`

The SQLite database is created automatically when the application starts.

## Run the Tests

```bash
python -m unittest discover -v
```

## Security Measures

- CSRF protection on forms.
- Content Security Policy and additional protective response headers.
- Sensitive URL information is hidden before URLs are displayed or saved.
- Parameterised SQL queries and automatic HTML escaping.
- Debug mode is disabled by default.
- A random secret key is generated at startup, or a custom `SECRET_KEY` can be configured.

The application does not include user authentication. All users accessing the same server share the activity history. Local usage is recommended.

## Suggested Demonstration

1. Open the Overview page and explore the dashboard.
2. Analyse `https://www.python.org` and understand why HTTPS alone does not guarantee website legitimacy.
3. Analyse `http://secure-login-example.test/account/verify` to demonstrate multiple warning signs. This is a reserved training domain, not a real phishing website.
4. Open the Learn page and explore the training examples.
5. Complete the phishing-awareness quiz and review the explanations.
6. Open Activity to view saved URL checks and quiz results.

## Important Limitations and Safe Usage

- The analyser checks the URL text only. It does not open, crawl or send requests to the submitted website.
- It does not inspect website content, certificate chains, domain registration details, website reputation or live threat-intelligence databases.
- Risk scores are based on educational heuristics and may produce false positives or false negatives.
- A Low risk result does not guarantee that a website is safe.
- Only use training examples or website addresses you are authorised to assess.
- Never enter passwords or personal information into suspicious websites.
- This application is intended for cybersecurity awareness and educational use, not professional security decisions.

## Project Structure

```text
PhishGuard_Project/
├── app.py
├── analyzer.py
├── content.py
├── tests/
│   └── test_app.py
├── requirements.txt
├── README.md
├── PROJECT_REPORT.docx
├── .gitignore
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── result.html
│   ├── learn.html
│   ├── quiz.html
│   ├── history.html
│   └── about.html
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── main.js
└── screenshots/
    └── README.txt
```

## Open Source Repository

1. Create a public GitHub repository named `PhishGuard`.
2. Upload all project source files and folders.
3. Do not upload `.venv` or `phishguard.db`.
4. Include the README file with installation and usage instructions.
5. Add the GitHub repository URL to the project documentation.

## Future Scope

- Integration with trusted URL reputation and threat-intelligence APIs.
- Development of a browser extension for real-time suspicious-link warnings.
- Improved domain analysis using DNS, domain age and certificate information.
- Additional quiz levels and multilingual awareness content.
- Downloadable security analysis reports.
- Advanced dashboards for monitoring awareness and learning progress.

## Conclusion

PhishGuard provides an interactive platform for understanding phishing website warning signs and improving online safety awareness. By combining URL analysis, educational examples, quizzes and activity tracking, the application encourages users to identify suspicious links and develop safer browsing habits.