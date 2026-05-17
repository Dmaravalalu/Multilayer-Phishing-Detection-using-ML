Act as an expert Full-Stack Software Engineer and Cybersecurity Machine Learning Architect. I am building a multi-layer Phishing Detection Web Application featuring Explainable AI (XAI). I need you to generate the exact, production-ready code structure, utility functions, and component logic for this project, broken down into 5 sequential phases. 

For each phase, provide the exactcode, file names, directory paths, and detailed explanations of how the components connect.

Here is the precise architectural blueprint of my system:
1. Data Preprocessing & Core ML Layer: Text processing using NLP (tokenization, normalization, stop-word removal via NLTK/SpaCy) and TF-IDF feature extraction. Classifies text using a Supervised ML model (Logistic Regression or Naive Bayes).
2. URL & Domain Analysis Layer: Extracts links from emails and checks for: mismatched anchor text, IP-based URLs, insecure protocols (HTTP), and irregular domain structures.
3. Behavioral Analysis Layer: Checks for social engineering indicators (urgency language, excessive links, abnormal formatting like capitalization/symbols, attachment indicators, and sender-vs-domain mismatches) to calculate a behavioral risk score.
4. Hybrid Decision Engine & XAI Layer: A centralized engine that combines weights from the ML classifier, URL layer, and Behavioral layer to output a single final risk score. It passes the ML model to SHAP or LIME to extract feature-level words and formats all layer indicators into a clean JSON explanation payload.
5. FastAPI & React Full-Stack Integration: A FastAPI backend that serves this engine, stores scan history in PostgreSQL, and a React/Tailwind frontend that displays the results, visually highlighting the flagged words and structured risk factors (e.g., "Urgent language detected", "Suspicious link found").

Please guide me through the implementation by generating the code phase by phase:

---

### PHASE 1: Data Preprocessing & Core ML Classifier
1. Provide a Python script (`train_model.py`) that uses NLTK/SpaCy to clean text and builds a Scikit-learn Pipeline (TF-IDF Vectorizer + Logistic Regression or Naive Bayes) using a mock or public phishing dataset.
2. Show how to serialize and save both the trained pipeline/model and the vectorizer using `joblib` so that feature names remain accessible for XAI later.

### PHASE 2: URL & Behavioral Analysis Modules
1. Write a Python module (`analyzers.py`). Inside, implement a `URLAnalyzer` class using `urllib` and `re` to parse links and flag: HTTP, IP addresses, and anchor text mismatches.
2. Implement a `BehavioralAnalyzer` class that uses regex and text matching to scan for: urgency keywords (e.g., "act now", "verify immediately"), excessive capitalization, symbol ratios, and sender-to-domain mismatches. Return a structured dictionary of flagged heuristics and a normalized behavioral score.

### PHASE 3: Hybrid Decision Engine & XAI Integration
1. Write a Python module (`decision_engine.py`) that loads the Phase 1 model and imports the Phase 2 analyzers.
2. Create a function `evaluate_email(sender, email_text, html_content)` that runs all three layers parallelly. 
3. Implement a mathematical weighting system to combine the ML probability, URL risk, and behavioral risk into a final score between 0 and 100.
4. Integrate LIME or SHAP (using `LimeTextExplainer`) within this engine to extract the top 5 words driving the ML classification. 
5. Output a final, comprehensive JSON structure containing: `final_score`, `classification`, `ml_important_words` (with weights), `url_alerts`, and `behavioral_alerts`.

### PHASE 4: FastAPI Backend & Database Setup
1. Provide the complete `main.py` FastAPI implementation. Set up CORS for a React frontend.
2. Create a SQLAlchemy or SQLModel database schema for PostgreSQL to log every incoming scan request (`id`, `sender`, `timestamp`, `final_score`, `classification`, and the raw `xai_payload` JSON).
3. Create an asynchronous POST endpoint `/api/v1/scan` that accepts the email data, runs the Hybrid Decision Engine, saves the transaction to PostgreSQL, and returns the response.

### PHASE 5: React.js Frontend UI & Visual XAI Highlighting
1. Provide the complete code for a React component (`Dashboard.jsx`) styled with Tailwind CSS.
2. Include a text area input for the email body and input fields for the sender/HTML.
3. Write the frontend logic to handle the API response. Crucially, show how to map over the submitted email text and dynamically highlight words in red/orange based on the token weights returned in the `ml_important_words` JSON payload.
4. Render a clean sidebar display listing the structured behavioral and URL alerts (e.g., displaying a warning badge if "Urgent language detected").