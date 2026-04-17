import pandas as pd
import re
from urllib.parse import urlparse
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
import requests
from bs4 import BeautifulSoup


def extract_features(url):
    features = []

    # 1. URL length
    features.append(len(url))

    # 2. @ symbol
    features.append(1 if "@" in url else 0)

    # 3. Number of dots
    features.append(url.count('.'))

    # 4. IP address in URL
    ip_pattern = r'(\d{1,3}\.){3}\d{1,3}'
    features.append(1 if re.search(ip_pattern, url) else 0)

    # 5. HTTPS usage
    parsed = urlparse(url)
    features.append(1 if parsed.scheme == "https" else 0)

    # 6. Suspicious words
    suspicious_words = ["login", "verify", "secure", "account", "update", "bank"]
    features.append(1 if any(word in url.lower() for word in suspicious_words) else 0)

    # 7. Hyphen in URL
    features.append(1 if "-" in url else 0)

    return features


# Load dataset
df = pd.read_csv("data.csv")

X = []
y = df['label']

for url in df['url']:
    X.append(extract_features(url))

# Split data
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2)

# Train model
model = LogisticRegression()
model.fit(X_train, y_train)

# Accuracy
accuracy = model.score(X_test, y_test)
print("Model Accuracy:", accuracy)
# Test with new URL

def scan_website(url):
    try:
        response = requests.get(url, timeout=5)
        content = response.text.lower()

        suspicious_keywords = [
            "verify your account",
            "urgent",
            "login",
            "password",
            "bank",
            "confirm identity"
        ]

        score = 0

        for word in suspicious_keywords:
            if word in content:
                score += 1

        return score

    except:
        return 0
    
test_url = input("Enter URL: ")

features = extract_features(test_url)
content_score = scan_website(test_url)

print("Content Suspicion Score:", content_score)

prediction = model.predict([features])

if prediction[0] == 1 or content_score > 2:
    print("🚨 Phishing Website!")
else:
    print("✅ Safe Website")

