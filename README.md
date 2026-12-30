# PrivacyGuard – Privacy-Aware LLM Chatbot

**PrivacyGuard** is a Python-based privacy-aware conversational AI application that identifies sensitive information in user prompts, sanitizes detected data locally, and sends the redacted prompt to a Large Language Model (LLM).

It combines local privacy detection with Generative AI to provide conversational responses while performing background privacy analysis.

## Features

- **Sensitive Information Detection:** Identifies email addresses, phone numbers, Aadhaar numbers, PAN numbers, credit card numbers, and API keys using regular expressions.
- **Local Data Sanitization:** Replaces detected sensitive values with dynamically generated placeholders before sending prompts to Gemini.
- **Credit Card Validation:** Implements the Luhn algorithm to validate credit card number candidates.
- **Streaming AI Responses:** Uses LangChain and Google Gemini to generate chatbot responses progressively.
- **Structured Privacy Analysis:** Uses Pydantic to obtain structured privacy assessments.
- **Concurrent Processing:** Runs privacy analysis in a background thread without blocking chatbot response generation.
- **Persistent Reporting:** Stores privacy analysis results and performance metrics in JSON.
- **Automated Testing:** Includes unit tests for sensitive-data detection, false positives, and credit card validation.
- **Performance Monitoring:** Measures first-token latency, chatbot generation time, and privacy-analysis duration.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application |
| LangChain | LLM integration and streaming |
| Google Gemini | Conversational AI and privacy analysis |
| Pydantic | Structured output validation |
| Regular Expressions | Sensitive information detection |
| Threading | Concurrent processing |
| JSON | Persistent report storage |
| Unittest | Automated testing |
| python-dotenv | Environment configuration |

## Project Structure

```text
PrivacyGuard/
│
├── main.py
├── test_privacyguard.py
├── README.md
├── .env
├── .gitignore
│
└── reports/
    └── privacyguard_reports.json
```

## Installation

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd PrivacyGuard
```

### 2. Install dependencies

Using uv:

```bash
uv add langchain langchain-google-genai pydantic python-dotenv
```

### 3. Configure API credentials

Create a `.env` file in the project root:

```env
GOOGLE_API_KEY=your_google_api_key
```

Never commit your API key to GitHub.

### 4. Run the application

```bash
uv run python main.py
```

## How It Works

```text
             User Input
                 |
                 v
       Local Privacy Detection
                 |
                 v
         Data Sanitization
                 |
                 v
          Redacted Prompt
                 |
          +------+------+
          |             |
          v             v
      Gemini LLM    Privacy Analysis
          |          (Background)
          v             |
    Streamed Answer     v
          |        Structured Output
          |             |
          +------+------+
                 |
                 v
          Privacy Report
                 |
                 v
            JSON Storage
```

### Privacy Detection

PrivacyGuard scans user prompts locally for predefined sensitive information patterns.

Detected values are replaced with dynamically generated placeholders.

Example:

**Input:**

```text
My email is example@gmail.com
```

**Sanitized prompt:**

```text
My email is [EMAIL_a82f91c2]
```

The original-to-placeholder mapping remains local and is not included in the prompt sent to Gemini.

### Privacy Analysis

The redacted prompt and locally detected categories are analyzed using Gemini with a Pydantic schema.

The analysis includes:

- Detected categories
- Sharing purpose
- Suspicious activity
- Privacy explanation
- Recommended action: ALLOW, WARN, or REVIEW

### Performance Monitoring

PrivacyGuard records:

- First-token latency
- Total chatbot generation time
- Privacy-analysis duration
- Estimated sequential and concurrent completion times

## Running Tests

Execute the automated test suite:

```bash
uv run python -m unittest test_privacyguard -v
```

The tests cover:

- Email detection
- Phone number detection
- PAN detection
- Aadhaar detection
- Valid credit card detection
- Invalid credit card rejection
- Luhn algorithm validation
- False-positive checks
- Known detection limitations

## Privacy and Security Considerations

- Sensitive information matching predefined patterns is redacted locally before LLM submission.
- Original sensitive prompts are not stored in persistent reports.
- API credentials are managed through environment variables.
- Reports contain redacted prompts and analysis results.

## Limitations

- Detection depends on predefined regular expressions and may miss unknown sensitive-data formats.
- False positives are possible.
- Luhn validation checks the mathematical validity of card-number candidates, not whether a card is active or genuine.
- Destination applications and user consent are not independently verified.
- Privacy recommendations are advisory and do not guarantee complete data protection.
- The project is a privacy-aware LLM prototype, not a complete data-loss prevention system.

## Future Enhancements

- Named Entity Recognition for detecting additional personal information.
- Context-aware sensitive information classification.
- Destination and permission verification.
- SQLite-based report management.
- More comprehensive detection benchmarks.
- Improved privacy-preserving evaluation and security testing.

## Author

**Aditi**

Developed as a practical exploration of Generative AI, LLM application development, and privacy-aware prompt processing.