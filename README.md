# Kisan-safe 🛡️🌾

**Kisan-safe** is a web-based cybersecurity and link verification application designed primarily to protect **farmers and non-technical / rural users** from online fraud, phishing scams, and cybercrimes. 

While anyone can use this tool to stay safe online, it was specifically built with farmers in mind—providing instant **Telugu text alerts and voice output** so users can easily understand whether a link is safe or fraudulent without needing technical knowledge.

---

## 🌟 Key Features
- **Fraud & Phishing Link Detection (`checker.py`):** Paste any suspicious SMS, WhatsApp, or website link to instantly verify if it is safe or a potential scam.
- **Telugu Alert Messages:** Displays clear, easy-to-understand safety results in **Telugu**, making it accessible for farmers and local users.
- **Voice Assistance (`app.js`):** Automatically reads out the safety warning or confirmation via **voice output**, helping users who may have difficulty reading.
- **User Authentication:** Secure user registration, login, and password recovery (`register.html`, `login.html`, `forgot.html`).
- **Farmer Safety Dashboard (`dashboard.html`):** Clean and simple interface to check links and view safety status.

---

## 🛠️ Tech Stack
- **Backend:** Python (`app.py`, `checker.py`)
- **Frontend:** HTML5, CSS3 (`style.css`), JavaScript (`app.js` - including Web Speech/Voice synthesis)
- **Database:** SQLite (`farmers.db`)

---

## 📂 Project Structure
```text
Kisan-safe/
├── app.js                  # Frontend logic & Telugu voice output
├── app.py                  # Main Python web server & routing
├── base.html               # Base HTML layout template
├── checker.py              # URL/Link fraud detection logic
├── dashboard.html          # Main link-checking dashboard
├── farmers.db              # SQLite database for user data
├── forgot.html             # Password recovery page
├── login.html              # User login page
├── register.html           # New user registration page
├── requirements.txt        # Required Python libraries
└── style.css               # Application styling
```

---

## 🚀 How to Run Locally

1. **Clone the repository:**
   ```bash
   git clone https://github.com
   cd Kisan-safe
   ```

2. **Install required dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Start the application:**
   ```bash
   python app.py
   ```

4. **Open in your browser:**
   Go to `http://127.0.0.1:5000`, log in, paste any link into the dashboard, and get instant Telugu text and voice feedback.

---

## 🎯 Purpose
Cyber fraud targeting farmers (such as fake government scheme links, loan scams, and phishing messages) is rapidly increasing. **Kisan-safe** bridges the digital literacy gap by combining automated link checking with native Telugu language and voice support.
