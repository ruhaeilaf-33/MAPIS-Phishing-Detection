from flask import Flask, render_template, request
import re
from urllib.parse import urlparse
import requests
from bs4 import BeautifulSoup
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split


app = Flask(__name__)

# ===== Feature Function =====
def extract_features(url):
    features = []

    features.append(len(url))
    features.append(1 if "@" in url else 0)
    features.append(url.count('.'))

    ip_pattern = r'(\d{1,3}\.){3}\d{1,3}'
    features.append(1 if re.search(ip_pattern, url) else 0)

    parsed = urlparse(url)
    features.append(1 if parsed.scheme == "https" else 0)

    suspicious_words = ["login", "verify", "secure", "account", "update", "bank"]
    features.append(1 if any(word in url.lower() for word in suspicious_words) else 0)

    features.append(1 if "-" in url else 0)

    return features


# ===== Website Scanner =====
def scan_website(url):
    try:
        response = requests.get(url, timeout=5)
        content = response.text.lower()

        keywords = [
            "verify your account",
            "account suspended",
            "confirm identity",
            "security alert",
            "unusual activity",
            "urgent action required"
        ]

        score = sum(1 for word in keywords if word in content)

        return score
    except:
        return 0


# ===== Train Model =====
df = pd.read_csv("data.csv")
df = df.sample(frac=1).reset_index(drop=True)

X = [extract_features(url) for url in df['url']]
y = df['label']

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.5, random_state=42)

# Train model
model = RandomForestClassifier(n_estimators=50, max_depth=5)
model.fit(X_train, y_train)

# Calculate accuracy
accuracy = model.score(X_test, y_test)
accuracy_percent = round(accuracy * 100, 2)


# ===== Routes =====
@app.route("/", methods=["GET", "POST"])
def home():
    result = ""

    if request.method == "POST":
        url = request.form["url"]

        features = extract_features(url)
        content_score = scan_website(url)
        prediction = model.predict([features])

        if prediction[0] == 1 or content_score > 1:
            result = "🚨 Phishing Website!"
        else:
            result = "✅ Safe Website"

    return render_template("index.html", result=result, accuracy=accuracy_percent)


if __name__ == "__main__":
    app.run(debug=True)