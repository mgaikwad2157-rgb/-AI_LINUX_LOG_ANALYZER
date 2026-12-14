
import json
import urllib.request
import urllib.error

url = "http://localhost:11434/api/generate"

payload = {
    "model": "qwen2.5:3b",
    "prompt": "Explain a database connection timeout in two sentences.",
    "stream": False
}

data = json.dumps(payload).encode("utf-8")

request = urllib.request.Request(
    url,
    data=data,
    headers={"Content-Type": "application/json"}
)

try:
    print("Connecting to Ollama...")

    with urllib.request.urlopen(request, timeout=600) as response:
        result = json.loads(response.read().decode("utf-8"))

    print("\nOllama response:")
    print(result.get("response", "No response received"))

    print("\nPython and Ollama connection successful.")

except urllib.error.URLError as error:
    print("Ollama connection error:", error)

except TimeoutError:
    print("Request timed out. Ollama may need more time.")

except Exception as error:
    print("Unexpected error:", error)
